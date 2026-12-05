use axum::{
    extract::connect_info::Connected,
    serve::{IncomingStream, Listener},
};
use rustls::{
    ServerConfig,
    client::verify_server_name,
    crypto::{CryptoProvider, ring},
    pki_types::{CertificateDer, DnsName, PrivateKeyDer, ServerName, pem::PemObject},
    server::{ClientHello, NoServerSessionStorage, ParsedCertificate, ResolvesServerCert},
    sign::CertifiedKey,
};
use sha2::{Digest, Sha256};
use std::{
    io,
    net::SocketAddr,
    path::PathBuf,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::{JoinHandle, JoinSet, spawn_blocking},
    time::{self, Instant},
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

use crate::config_io::read_regular;

const REFRESH_INTERVAL: Duration = Duration::from_secs(5 * 60);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_PENDING_HANDSHAKES: usize = 64;
const MAX_FULLCHAIN_BYTES: u64 = 256 * 1024;
const MAX_PRIVATE_KEY_BYTES: u64 = 64 * 1024;

#[derive(Clone, Debug)]
pub(crate) struct DataConnection {
    pub peer: SocketAddr,
    pub server_name: Option<String>,
}

impl Connected<IncomingStream<'_, DataListener>> for DataConnection {
    fn connect_info(stream: IncomingStream<'_, DataListener>) -> Self {
        Self {
            peer: *stream.remote_addr(),
            server_name: match stream.io() {
                DataStream::Tls(tls) => tls.get_ref().1.server_name().map(str::to_owned),
                DataStream::Http(_) => None,
            },
        }
    }
}

pub(crate) enum DataStream {
    Tls(Box<TlsStream<TcpStream>>),
    Http(TcpStream),
}

impl AsyncRead for DataStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tls(tls) => Pin::new(tls.as_mut()).poll_read(cx, buf),
            Self::Http(tcp) => Pin::new(tcp).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for DataStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tls(tls) => Pin::new(tls.as_mut()).poll_write(cx, buf),
            Self::Http(tcp) => Pin::new(tcp).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tls(tls) => Pin::new(tls.as_mut()).poll_flush(cx),
            Self::Http(tcp) => Pin::new(tcp).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tls(tls) => Pin::new(tls.as_mut()).poll_shutdown(cx),
            Self::Http(tcp) => Pin::new(tcp).poll_shutdown(cx),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Tls(tls) => tls.is_write_vectored(),
            Self::Http(tcp) => tcp.is_write_vectored(),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tls(tls) => Pin::new(tls.as_mut()).poll_write_vectored(cx, bufs),
            Self::Http(tcp) => Pin::new(tcp).poll_write_vectored(cx, bufs),
        }
    }
}

type Accepted = (DataStream, SocketAddr);
type CertPaths = (PathBuf, PathBuf);
type CertSource = dyn Fn() -> io::Result<CertPaths> + Send + Sync;

pub(crate) struct DataListener {
    tcp: TcpListener,
    allow_http: bool,
    config: watch::Receiver<Arc<ServerConfig>>,
    refresh: JoinHandle<()>,
    handshakes: JoinSet<Option<Accepted>>,
    accept_after: Instant,
}

impl DataListener {
    pub(crate) async fn bind_with_source(
        addr: SocketAddr,
        allow_http: bool,
        source: impl Fn() -> io::Result<CertPaths> + Send + Sync + 'static,
    ) -> io::Result<Self> {
        let source: Arc<CertSource> = Arc::new(source);
        let mut loaded = read_config(Arc::clone(&source), None).await?;
        let tcp = TcpListener::bind(addr).await?;
        let (publish, config) = watch::channel(Arc::clone(&loaded.config));
        let refresh = tokio::spawn(async move {
            let mut last_error = None;
            loop {
                time::sleep(REFRESH_INTERVAL).await;
                match read_config(Arc::clone(&source), Some(loaded.clone())).await {
                    Ok(next) => {
                        last_error = None;
                        if !Arc::ptr_eq(&next.config, &loaded.config) {
                            if publish.send(Arc::clone(&next.config)).is_err() {
                                break;
                            }
                            tracing::info!("TLS certificate reloaded");
                        }
                        loaded = next;
                    }
                    Err(err) => {
                        let error = err.to_string();
                        if last_error.as_ref() != Some(&error) {
                            tracing::warn!(%error, "Unable to refresh TLS certificate; keeping last good certificate");
                            last_error = Some(error);
                        }
                    }
                }
            }
        });
        Ok(Self {
            tcp,
            allow_http,
            config,
            refresh,
            handshakes: JoinSet::new(),
            accept_after: Instant::now(),
        })
    }
}

impl Listener for DataListener {
    type Io = DataStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> Accepted {
        loop {
            let room = self.handshakes.len() < MAX_PENDING_HANDSHAKES;
            let accept_after = self.accept_after;
            tokio::select! {
                biased;
                Some(result) = self.handshakes.join_next() => {
                    match result {
                        Ok(Some(connection)) => return connection,
                        Ok(None) => (),
                        Err(err) => tracing::warn!(error = %err, "TLS handshake task failed"),
                    }
                }
                result = async {
                    if accept_after > Instant::now() {
                        time::sleep_until(accept_after).await;
                    }
                    self.tcp.accept().await
                }, if room => {
                    match result {
                        Ok((tcp, peer)) => {
                            let acceptor = TlsAcceptor::from(Arc::clone(&self.config.borrow()));
                            let allow_http = self.allow_http;
                            self.handshakes.spawn(async move {
                                // Protocol detection and the handshake share one time limit.
                                let stream = time::timeout(HANDSHAKE_TIMEOUT, async {
                                    if allow_http {
                                        let mut first = [0];
                                        if tcp.peek(&mut first).await.ok()? == 0 {
                                            return None;
                                        }
                                        // TLS ClientHello starts with record type 0x16. HTTP/1
                                        // methods start with a token; Axum parses the full request.
                                        if first[0] != 0x16 {
                                            return Some(DataStream::Http(tcp));
                                        }
                                    }
                                    let tls = match acceptor.accept(tcp).await {
                                        Ok(tls) => tls,
                                        Err(error) => {
                                            tracing::debug!(%peer, %error, "TLS handshake rejected");
                                            return None;
                                        }
                                    };
                                    tls.get_ref().1.server_name()?;
                                    Some(DataStream::Tls(Box::new(tls)))
                                }).await.ok()??;
                                Some((stream, peer))
                            });
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "Unable to accept proxy connection");
                            self.accept_after = Instant::now() + Duration::from_secs(1);
                        }
                    }
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.tcp.local_addr()
    }
}

impl Drop for DataListener {
    fn drop(&mut self) {
        self.refresh.abort();
    }
}

#[derive(Debug)]
struct CertResolver(Arc<CertifiedKey>);

impl ResolvesServerCert for CertResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = ServerName::DnsName(DnsName::try_from(hello.server_name()?).ok()?);
        (covers_server_name(&self.0, &name)
            && self
                .0
                .key
                .choose_scheme(hello.signature_schemes())
                .is_some())
        .then(|| Arc::clone(&self.0))
    }
}

fn covers_server_name(pair: &CertifiedKey, name: &ServerName<'_>) -> bool {
    pair.end_entity_cert()
        .and_then(ParsedCertificate::try_from)
        .is_ok_and(|leaf| verify_server_name(&leaf, name).is_ok())
}

#[derive(Clone)]
struct LoadedConfig {
    config: Arc<ServerConfig>,
    fingerprint: [u8; 32],
}

async fn read_config(
    source: Arc<CertSource>,
    previous: Option<LoadedConfig>,
) -> io::Result<LoadedConfig> {
    spawn_blocking(move || load_if_changed(source()?, previous.as_ref()))
        .await
        .map_err(io::Error::other)?
}

pub(crate) fn load_config(paths: CertPaths) -> io::Result<Arc<ServerConfig>> {
    load_if_changed(paths, None).map(|loaded| loaded.config)
}

fn load_if_changed(paths: CertPaths, previous: Option<&LoadedConfig>) -> io::Result<LoadedConfig> {
    let (cert, key) = paths;
    let chain = read_regular(&cert, MAX_FULLCHAIN_BYTES)?;
    let pem = read_regular(&key, MAX_PRIVATE_KEY_BYTES)?;
    let mut fingerprint = Sha256::new();
    for bytes in [chain.as_slice(), pem.as_slice()] {
        fingerprint.update((bytes.len() as u64).to_be_bytes());
        fingerprint.update(bytes);
    }
    let fingerprint: [u8; 32] = fingerprint.finalize().into();
    if let Some(previous) = previous.filter(|previous| previous.fingerprint == fingerprint) {
        return Ok(previous.clone());
    }

    #[allow(deprecated)]
    let provider = Arc::new(ring::default_provider());
    let cert = Arc::new(load_pair(&chain, &pem, &provider)?);
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(CertResolver(cert)));
    config.alpn_protocols = vec![b"http/1.1".to_vec()];

    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok(LoadedConfig {
        config: Arc::new(config),
        fingerprint,
    })
}

fn load_pair(chain: &[u8], pem: &[u8], provider: &CryptoProvider) -> io::Result<CertifiedKey> {
    let chain = CertificateDer::pem_slice_iter(chain)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid_data("invalid data TLS fullchain PEM"))?;
    if chain.is_empty() {
        return Err(invalid_data("data TLS fullchain PEM has no certificates"));
    }
    for cert in &chain {
        ParsedCertificate::try_from(cert)
            .map_err(|_| invalid_data("invalid certificate in data TLS fullchain"))?;
    }

    let mut keys = PrivateKeyDer::pem_slice_iter(pem);
    let key = keys
        .next()
        .transpose()
        .map_err(|_| invalid_data("invalid data TLS private key PEM"))?
        .ok_or_else(|| invalid_data("data TLS private key PEM has no supported key"))?;
    if keys.next().is_some() {
        return Err(invalid_data(
            "data TLS private key PEM must contain one key",
        ));
    }
    CertifiedKey::from_der(chain, key, provider)
        .map_err(|err| invalid_data(format!("invalid data TLS certificate/key pair: {err}")))
}

fn invalid_data(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn certificate_paths_are_read_again_and_must_be_bounded_regular_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fullchain.pem");
        fs::write(&path, b"first").unwrap();
        assert_eq!(read_regular(&path, 5).unwrap(), b"first");
        fs::write(&path, b"renewed").unwrap();
        assert_eq!(
            read_regular(&path, 5).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(read_regular(&path, 7).unwrap(), b"renewed");
        assert_eq!(
            read_regular(dir.path(), 7).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn missing_and_malformed_certificates_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("fullchain.pem");
        let key = dir.path().join("privkey.pem");
        assert!(load_config((cert.clone(), key.clone())).is_err());
        fs::write(
            &cert,
            b"-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        fs::write(&key, b"not a key").unwrap();
        let err = load_config((cert, key)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            err.to_string()
                .contains("invalid certificate in data TLS fullchain")
        );
    }
}
