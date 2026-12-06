use std::{
    collections::HashMap,
    io::{self, IoSlice},
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

use axum::serve::Listener;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
};

use crate::security::{Security, normalize};

const MAX_RATE_CLIENTS: usize = 16_384;
const RATE_IDLE: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Stats {
    pub connections: usize,
    pub uploaded: u64,
    pub downloaded: u64,
}

#[derive(Debug, Default)]
pub(crate) struct ServiceTraffic {
    connections: AtomicUsize,
    uploaded: AtomicU64,
    downloaded: AtomicU64,
}

impl ServiceTraffic {
    pub(crate) fn stats(&self) -> Stats {
        Stats {
            connections: self.connections.load(Ordering::Relaxed),
            uploaded: self.uploaded.load(Ordering::Relaxed),
            downloaded: self.downloaded.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Default)]
struct MeterState {
    service: Option<Arc<ServiceTraffic>>,
    pending_upload: u64,
    pending_download: u64,
    closed: bool,
}

#[derive(Debug, Default)]
pub(crate) struct ConnectionMeter(Mutex<MeterState>);

impl ConnectionMeter {
    // Only a validated, configured Host may attribute this connection. Synchronize
    // the initial byte transfer with IO so early headers/TLS bytes are counted once.
    pub(crate) fn bind(&self, service: Arc<ServiceTraffic>) -> bool {
        let mut state = self.0.lock().expect("meter lock poisoned");
        if state.closed {
            return false;
        }
        if let Some(current) = &state.service {
            return Arc::ptr_eq(current, &service);
        }
        service.connections.fetch_add(1, Ordering::Relaxed);
        service
            .uploaded
            .fetch_add(state.pending_upload, Ordering::Relaxed);
        service
            .downloaded
            .fetch_add(state.pending_download, Ordering::Relaxed);
        state.pending_upload = 0;
        state.pending_download = 0;
        state.service = Some(service);
        true
    }

    fn record(&self, uploaded: u64, downloaded: u64) {
        if uploaded == 0 && downloaded == 0 {
            return;
        }
        let mut state = self.0.lock().expect("meter lock poisoned");
        if let Some(service) = &state.service {
            service.uploaded.fetch_add(uploaded, Ordering::Relaxed);
            service.downloaded.fetch_add(downloaded, Ordering::Relaxed);
        } else {
            state.pending_upload += uploaded;
            state.pending_download += downloaded;
        }
    }

    fn close(&self) {
        let mut state = self.0.lock().expect("meter lock poisoned");
        if !state.closed
            && let Some(service) = &state.service
        {
            service.connections.fetch_sub(1, Ordering::Relaxed);
        }
        state.closed = true;
    }
}

#[derive(Default)]
struct Connections {
    total: usize,
    ips: HashMap<IpAddr, usize>,
}

struct Bucket {
    tokens: f64,
    updated: Instant,
}

#[derive(Default)]
struct RateState {
    buckets: HashMap<IpAddr, Bucket>,
    cleaned: Option<Instant>,
}

#[derive(Default)]
pub(crate) struct Traffic {
    requests_per_second: u32,
    connections: Mutex<Connections>,
    rate: Mutex<RateState>,
}

impl Traffic {
    pub(crate) fn new(requests_per_second: u32) -> Self {
        Self {
            requests_per_second,
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub(crate) fn connections(&self) -> usize {
        self.connections
            .lock()
            .expect("connections lock poisoned")
            .total
    }

    pub(crate) fn acquire(
        self: &Arc<Self>,
        ip: IpAddr,
        per_ip: u32,
        total: u32,
    ) -> Option<ConnectionGuard> {
        let ip = normalize(ip);
        let mut connections = self.connections.lock().expect("connections lock poisoned");
        let current = connections.ips.get(&ip).copied().unwrap_or(0);
        if (total > 0 && connections.total >= total as usize)
            || (per_ip > 0 && current >= per_ip as usize)
        {
            return None;
        }
        connections.total += 1;
        connections.ips.insert(ip, current + 1);
        Some(ConnectionGuard {
            traffic: Arc::clone(self),
            ip,
            meter: Arc::new(ConnectionMeter::default()),
        })
    }

    pub(crate) fn allow_request(&self, ip: IpAddr) -> bool {
        if self.requests_per_second == 0 {
            return true;
        }
        self.allow_at(normalize(ip), Instant::now())
    }

    fn allow_at(&self, ip: IpAddr, now: Instant) -> bool {
        let rate = f64::from(self.requests_per_second);
        let mut state = self.rate.lock().expect("rate lock poisoned");
        // Keep attacker-controlled state bounded, and sweep at most once per minute.
        if state
            .cleaned
            .is_none_or(|time| now.duration_since(time) >= RATE_IDLE)
        {
            state
                .buckets
                .retain(|_, bucket| now.duration_since(bucket.updated) < RATE_IDLE);
            state.cleaned = Some(now);
        }
        if !state.buckets.contains_key(&ip) && state.buckets.len() >= MAX_RATE_CLIENTS {
            return false;
        }
        let bucket = state.buckets.entry(ip).or_insert(Bucket {
            tokens: rate,
            updated: now,
        });
        bucket.tokens =
            (bucket.tokens + now.duration_since(bucket.updated).as_secs_f64() * rate).min(rate);
        bucket.updated = now;
        if bucket.tokens < 1.0 {
            return false;
        }
        bucket.tokens -= 1.0;
        true
    }
}

pub(crate) struct ConnectionGuard {
    traffic: Arc<Traffic>,
    ip: IpAddr,
    meter: Arc<ConnectionMeter>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.meter.close();
        let mut connections = self
            .traffic
            .connections
            .lock()
            .expect("connections lock poisoned");
        connections.total -= 1;
        let count = connections
            .ips
            .get_mut(&self.ip)
            .expect("connection was registered");
        *count -= 1;
        if *count == 0 {
            connections.ips.remove(&self.ip);
        }
    }
}

// The guard follows ownership of the socket through TLS and WebSocket upgrades.
// Count actual bytes accepted by the transport, never buffer the request/response.
pub(crate) struct TrackedIo<S> {
    inner: S,
    guard: ConnectionGuard,
}

impl<S> TrackedIo<S> {
    pub(crate) fn new(inner: S, guard: ConnectionGuard) -> Self {
        Self { inner, guard }
    }
    pub(crate) fn get_ref(&self) -> &S {
        &self.inner
    }
    pub(crate) fn meter(&self) -> Arc<ConnectionMeter> {
        Arc::clone(&self.guard.meter)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TrackedIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(()))) {
            this.guard
                .meter
                .record((buf.filled().len() - before) as u64, 0);
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TrackedIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(count)) = result {
            this.guard.meter.record(0, count as u64);
        }
        result
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(count)) = result {
            this.guard.meter.record(0, count as u64);
        }
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub(crate) struct HttpListener {
    pub tcp: TcpListener,
    pub security: Arc<Security>,
}

impl Listener for HttpListener {
    type Io = TrackedIo<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            // Reuse Axum's accept-error handling and backoff.
            let (tcp, peer) = Listener::accept(&mut self.tcp).await;
            if let Some(stream) = self.security.track(tcp, peer) {
                return (stream, peer);
            }
            tokio::task::yield_now().await;
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.tcp.local_addr()
    }
}

pub(crate) fn format_bytes(bytes: u64) -> String {
    let mut size = bytes as f64;
    let units = ["B", "KB", "MB", "GB", "TB", "PB", "EB"];
    let mut index = 0;
    while size >= 1000.0 && index < units.len() - 1 {
        size /= 1000.0;
        index += 1;
    }
    if index == 0 {
        return format!("{bytes}B");
    }
    if size.round() >= 1000.0 && index < units.len() - 1 {
        size /= 1000.0;
        index += 1;
    }
    if size >= 100.0 {
        format!("{size:.0}{}", units[index])
    } else {
        format!("{size:.1}{}", units[index])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn request_rate_refills_smoothly_and_is_isolated_per_ip() {
        let traffic = Traffic::new(2);
        let start = Instant::now();
        let first = ip("192.0.2.1");
        assert!(traffic.allow_at(first, start));
        assert!(traffic.allow_at(first, start));
        assert!(!traffic.allow_at(first, start));
        assert!(traffic.allow_at(ip("192.0.2.2"), start));
        assert!(!traffic.allow_at(first, start + Duration::from_millis(499)));
        assert!(traffic.allow_at(first, start + Duration::from_millis(500)));
        assert!(!traffic.allow_at(first, start + Duration::from_millis(500)));
        assert!(traffic.allow_at(first, start + Duration::from_secs(10)));
        assert!(traffic.allow_at(first, start + Duration::from_secs(10)));
        assert!(!traffic.allow_at(first, start + Duration::from_secs(10)));
        assert!(Traffic::default().allow_request(first));
        let mapped = Traffic::new(1);
        assert!(mapped.allow_request(first));
        assert!(!mapped.allow_request(ip("::ffff:192.0.2.1")));
    }

    #[test]
    fn rate_state_has_a_fixed_ceiling_and_reclaims_idle_clients() {
        let traffic = Traffic::new(1);
        let start = Instant::now();
        for index in 0..MAX_RATE_CLIENTS {
            assert!(traffic.allow_at(IpAddr::V4((index as u32).into()), start));
        }
        let another = ip("203.0.113.1");
        assert!(!traffic.allow_at(another, start));
        assert_eq!(traffic.rate.lock().unwrap().buckets.len(), MAX_RATE_CLIENTS);
        assert!(traffic.allow_at(another, start + RATE_IDLE));
        assert_eq!(traffic.rate.lock().unwrap().buckets.len(), 1);
    }

    #[test]
    fn connection_guards_enforce_shared_caps_and_release_exactly_once() {
        let traffic = Arc::new(Traffic::default());
        let first = traffic.acquire(ip("192.0.2.1"), 1, 2).unwrap();
        assert!(traffic.acquire(ip("::ffff:192.0.2.1"), 1, 2).is_none());
        let second = traffic.acquire(ip("192.0.2.2"), 1, 2).unwrap();
        assert!(traffic.acquire(ip("192.0.2.3"), 1, 2).is_none());
        assert_eq!(traffic.connections(), 2);
        drop(first);
        assert!(traffic.acquire(ip("192.0.2.3"), 1, 1).is_none());
        let third = traffic.acquire(ip("192.0.2.1"), 1, 2).unwrap();
        assert_eq!(traffic.connections(), 2);
        drop((second, third));
        assert_eq!(traffic.connections(), 0);
        assert!(traffic.connections.lock().unwrap().ips.is_empty());

        let handles: Vec<_> = (0..32)
            .map(|_| {
                let traffic = Arc::clone(&traffic);
                std::thread::spawn(move || traffic.acquire(ip("192.0.2.1"), 8, 10))
            })
            .collect();
        let guards: Vec<_> = handles
            .into_iter()
            .filter_map(|h| h.join().unwrap())
            .collect();
        assert_eq!(guards.len(), 8);
        assert_eq!(traffic.connections(), 8);
        drop(guards);
        assert_eq!(traffic.connections(), 0);
    }

    #[tokio::test]
    async fn io_counts_actual_bytes_including_partial_writes_and_releases_on_drop() {
        let traffic = Arc::new(Traffic::default());
        let service = Arc::new(ServiceTraffic::default());
        let (server, mut client) = tokio::io::duplex(4);
        let guard = traffic.acquire(ip("192.0.2.1"), 0, 0).unwrap();
        let mut server = TrackedIo::new(server, guard);
        assert!(server.meter().bind(Arc::clone(&service)));
        client.write_all(b"test").await.unwrap();
        let mut buffer = [0; 4];
        server.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"test");
        assert_eq!(service.stats().uploaded, 4);
        let count = server.write(b"download").await.unwrap();
        assert_eq!(count, 4);
        assert_eq!(service.stats().downloaded, 4);
        assert!(
            tokio::time::timeout(Duration::from_millis(10), server.write(b"blocked"))
                .await
                .is_err()
        );
        assert_eq!(service.stats().downloaded, 4);
        client.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"down");
        let count = server
            .write_vectored(&[IoSlice::new(b"a"), IoSlice::new(b"bcdef")])
            .await
            .unwrap();
        assert!(count > 0 && count <= 4);
        assert_eq!(service.stats().downloaded, 4 + count as u64);
        drop(server);
        assert_eq!(traffic.connections(), 0);
        assert_eq!(service.stats().uploaded, 4);
    }

    #[test]
    fn service_binding_counts_early_bytes_once_and_cannot_switch_services() {
        let traffic = Arc::new(Traffic::default());
        let first = Arc::new(ServiceTraffic::default());
        let second = Arc::new(ServiceTraffic::default());
        let guard = traffic.acquire(ip("192.0.2.1"), 0, 0).unwrap();
        let meter = Arc::clone(&guard.meter);
        meter.record(17, 29);
        assert_eq!(first.stats().uploaded, 0);
        assert!(meter.bind(Arc::clone(&first)));
        assert!(meter.bind(Arc::clone(&first)));
        assert!(!meter.bind(Arc::clone(&second)));
        meter.record(3, 5);
        assert_eq!(first.stats().connections, 1);
        assert_eq!(first.stats().uploaded, 20);
        assert_eq!(first.stats().downloaded, 34);
        assert_eq!(second.stats().connections, 0);
        assert_eq!(second.stats().uploaded, 0);
        drop(guard);
        assert_eq!(first.stats().connections, 0);
        assert!(!meter.bind(Arc::clone(&first)));
    }

    #[test]
    fn binding_and_concurrent_io_never_lose_or_double_count_bytes() {
        let traffic = Arc::new(Traffic::default());
        let service = Arc::new(ServiceTraffic::default());
        let guard = traffic.acquire(ip("192.0.2.1"), 0, 0).unwrap();
        let meter = Arc::clone(&guard.meter);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                let meter = Arc::clone(&meter);
                scope.spawn(move || {
                    for _ in 0..1000 {
                        meter.record(2, 3);
                    }
                });
            }
            assert!(meter.bind(Arc::clone(&service)));
        });
        assert_eq!(service.stats().uploaded, 8000);
        assert_eq!(service.stats().downloaded, 12000);
        drop(guard);
        assert_eq!(service.stats().connections, 0);
    }
}
