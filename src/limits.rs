//! Request rate and concurrent connection limits for the proxy listeners.

use std::{
    collections::HashMap,
    io::{self, IoSlice},
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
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
pub(crate) struct Limits {
    requests_per_second: u32,
    connections: Mutex<Connections>,
    rate: Mutex<RateState>,
}

impl Limits {
    pub(crate) fn new(requests_per_second: u32) -> Self {
        Self {
            requests_per_second,
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub(crate) fn active_connections(&self) -> usize {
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
            limits: Arc::clone(self),
            ip,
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
    limits: Arc<Limits>,
    ip: IpAddr,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        let mut connections = self
            .limits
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

// Retain the connection limit slot for the socket lifetime, including TLS and WebSocket upgrades.
pub(crate) struct LimitedIo<S> {
    inner: S,
    _guard: ConnectionGuard,
}

impl<S> LimitedIo<S> {
    pub(crate) fn new(inner: S, guard: ConnectionGuard) -> Self {
        Self {
            inner,
            _guard: guard,
        }
    }
    pub(crate) fn get_ref(&self) -> &S {
        &self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for LimitedIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for LimitedIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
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

pub(crate) struct LimitedHttpListener {
    pub tcp: TcpListener,
    pub security: Arc<Security>,
}

impl Listener for LimitedHttpListener {
    type Io = LimitedIo<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            // Reuse Axum's accept-error handling and backoff.
            let (tcp, peer) = Listener::accept(&mut self.tcp).await;
            if let Some(stream) = self.security.admit_connection(tcp, peer) {
                return (stream, peer);
            }
            tokio::task::yield_now().await;
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.tcp.local_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn request_rate_refills_smoothly_and_is_isolated_per_ip() {
        let limits = Limits::new(2);
        let start = Instant::now();
        let first = ip("192.0.2.1");
        assert!(limits.allow_at(first, start));
        assert!(limits.allow_at(first, start));
        assert!(!limits.allow_at(first, start));
        assert!(limits.allow_at(ip("192.0.2.2"), start));
        assert!(!limits.allow_at(first, start + Duration::from_millis(499)));
        assert!(limits.allow_at(first, start + Duration::from_millis(500)));
        assert!(!limits.allow_at(first, start + Duration::from_millis(500)));
        assert!(limits.allow_at(first, start + Duration::from_secs(10)));
        assert!(limits.allow_at(first, start + Duration::from_secs(10)));
        assert!(!limits.allow_at(first, start + Duration::from_secs(10)));
        assert!(Limits::default().allow_request(first));
        let mapped = Limits::new(1);
        assert!(mapped.allow_request(first));
        assert!(!mapped.allow_request(ip("::ffff:192.0.2.1")));
    }

    #[test]
    fn rate_state_has_a_fixed_ceiling_and_reclaims_idle_clients() {
        let limits = Limits::new(1);
        let start = Instant::now();
        for index in 0..MAX_RATE_CLIENTS {
            assert!(limits.allow_at(IpAddr::V4((index as u32).into()), start));
        }
        let another = ip("203.0.113.1");
        assert!(!limits.allow_at(another, start));
        assert_eq!(limits.rate.lock().unwrap().buckets.len(), MAX_RATE_CLIENTS);
        assert!(limits.allow_at(another, start + RATE_IDLE));
        assert_eq!(limits.rate.lock().unwrap().buckets.len(), 1);
    }

    #[test]
    fn connection_guards_enforce_shared_caps_and_release_exactly_once() {
        let limits = Arc::new(Limits::default());
        let first = limits.acquire(ip("192.0.2.1"), 1, 2).unwrap();
        assert!(limits.acquire(ip("::ffff:192.0.2.1"), 1, 2).is_none());
        let second = limits.acquire(ip("192.0.2.2"), 1, 2).unwrap();
        assert!(limits.acquire(ip("192.0.2.3"), 1, 2).is_none());
        assert_eq!(limits.active_connections(), 2);
        drop(first);
        assert!(limits.acquire(ip("192.0.2.3"), 1, 1).is_none());
        let third = limits.acquire(ip("192.0.2.1"), 1, 2).unwrap();
        assert_eq!(limits.active_connections(), 2);
        drop((second, third));
        assert_eq!(limits.active_connections(), 0);
        assert!(limits.connections.lock().unwrap().ips.is_empty());

        let handles: Vec<_> = (0..32)
            .map(|_| {
                let limits = Arc::clone(&limits);
                std::thread::spawn(move || limits.acquire(ip("192.0.2.1"), 8, 10))
            })
            .collect();
        let guards: Vec<_> = handles
            .into_iter()
            .filter_map(|h| h.join().unwrap())
            .collect();
        assert_eq!(guards.len(), 8);
        assert_eq!(limits.active_connections(), 8);
        drop(guards);
        assert_eq!(limits.active_connections(), 0);
    }
}
