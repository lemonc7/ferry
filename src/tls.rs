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
use std::{
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
    task::{JoinHandle, JoinSet, spawn_blocking},
    time::{self, Instant},
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

use crate::read_regular;

const REFRESH_INTERVAL: Duration = Duration::from_secs(30);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_PENDING_HANDSHAKES: usize = 64;
const MAX_CERT_PAIRS: usize = 64;
const MAX_FULLCHAIN_BYTES: u64 = 256 * 1024;
const MAX_PRIVATE_KEY_BYTES: u64 = 64 * 1024;

/// Peer metadata from the TCP and TLS layers, not from HTTP headers.
#[derive(Clone, Debug)]
pub(crate) struct DataConnection {
    pub peer: SocketAddr,
    pub server_name: String,
}

impl Connected<IncomingStream<'_, DataListener>> for DataConnection {
    fn connect_info(stream: IncomingStream<'_, DataListener>) -> Self {
        Self {
            peer: *stream.remote_addr(),
            // DataListener admits only successful handshakes with an SNI name.
            server_name: stream.io().get_ref().1.server_name().unwrap().to_owned(),
        }
    }
}

type Accepted = (TlsStream<TcpStream>, SocketAddr);
type CertPaths = Vec<(PathBuf, PathBuf)>;
type CertSource = dyn Fn() -> io::Result<CertPaths> + Send + Sync;

pub(crate) struct DataListener {
    tcp: TcpListener,
    config: watch::Receiver<Arc<ServerConfig>>,
    refresh: JoinHandle<()>,
    handshakes: JoinSet<Option<Accepted>>,
    accept_after: Instant,
}

impl DataListener {
    /// The trusted source supplies ordered (fullchain, private key) path pairs.
    /// It is called off the async executor at startup and for each refresh. If
    /// several certs cover an SNI name, the first with a compatible key wins.
    pub(crate) async fn bind_with_source(
        addr: SocketAddr,
        source: impl Fn() -> io::Result<CertPaths> + Send + Sync + 'static,
    ) -> io::Result<Self> {
        let source: Arc<CertSource> = Arc::new(source);
        let initial = read_config(Arc::clone(&source)).await?;
        let tcp = TcpListener::bind(addr).await?;
        let (publish, config) = watch::channel(initial);
        let refresh = tokio::spawn(async move {
            loop {
                time::sleep(REFRESH_INTERVAL).await;
                match read_config(Arc::clone(&source)).await {
                    Ok(next) => {
                        if publish.send(next).is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        eprintln!("refresh data TLS certificates (keeping last good set): {err}");
                    }
                }
            }
        });
        Ok(Self {
            tcp,
            config,
            refresh,
            handshakes: JoinSet::new(),
            accept_after: Instant::now(),
        })
    }
}

impl Listener for DataListener {
    type Io = TlsStream<TcpStream>;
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
                        Err(err) => eprintln!("data TLS handshake task failed: {err}"),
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
                            let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
                            self.handshakes.spawn(async move {
                                // Untrusted handshake failures are deliberately not logged.
                                let tls = time::timeout_at(deadline, acceptor.accept(tcp))
                                    .await
                                    .ok()?
                                    .ok()?;
                                tls.get_ref().1.server_name()?;
                                Some((tls, peer))
                            });
                        }
                        Err(err) => {
                            eprintln!("accept data TLS connection: {err}");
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
        // Dropping the JoinSet aborts any remaining handshakes.
    }
}

#[derive(Debug)]
struct CertResolver(Vec<Arc<CertifiedKey>>);

impl ResolvesServerCert for CertResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = ServerName::DnsName(DnsName::try_from(hello.server_name()?).ok()?);
        self.0
            .iter()
            .find(|pair| {
                covers_server_name(pair, &name)
                    && pair.key.choose_scheme(hello.signature_schemes()).is_some()
            })
            .cloned()
    }
}

fn covers_server_name(pair: &CertifiedKey, name: &ServerName<'_>) -> bool {
    pair.end_entity_cert()
        .and_then(ParsedCertificate::try_from)
        .is_ok_and(|leaf| verify_server_name(&leaf, name).is_ok())
}

async fn read_config(source: Arc<CertSource>) -> io::Result<Arc<ServerConfig>> {
    spawn_blocking(move || load_config(source()?))
        .await
        .map_err(io::Error::other)?
}

fn load_config(paths: CertPaths) -> io::Result<Arc<ServerConfig>> {
    if paths.is_empty() || paths.len() > MAX_CERT_PAIRS {
        return Err(invalid_data("invalid number of data TLS certificate pairs"));
    }
    let provider = Arc::new(ring::default_provider());
    let certs = paths
        .iter()
        .map(|(cert, key)| load_pair(cert, key, &provider).map(Arc::new))
        .collect::<io::Result<Vec<_>>>()?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(CertResolver(certs)));
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    // Every accepted connection must undergo explicit SNI certificate selection.
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok(Arc::new(config))
}

fn load_pair(cert: &Path, key: &Path, provider: &CryptoProvider) -> io::Result<CertifiedKey> {
    let chain = read_regular(cert, MAX_FULLCHAIN_BYTES)?;
    let chain = CertificateDer::pem_slice_iter(&chain)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid_data("invalid data TLS fullchain PEM"))?;
    if chain.is_empty() {
        return Err(invalid_data("data TLS fullchain PEM has no certificates"));
    }
    for cert in &chain {
        ParsedCertificate::try_from(cert)
            .map_err(|_| invalid_data("invalid certificate in data TLS fullchain"))?;
    }

    let pem = read_regular(key, MAX_PRIVATE_KEY_BYTES)?;
    let mut keys = PrivateKeyDer::pem_slice_iter(&pem);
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
    fn empty_and_malformed_certificate_sets_are_rejected() {
        assert!(load_config(Vec::new()).is_err());
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("fullchain.pem");
        let key = dir.path().join("privkey.pem");
        fs::write(
            &cert,
            b"-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        fs::write(&key, b"not a key").unwrap();
        let err = load_config(vec![(cert, key)]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            err.to_string()
                .contains("invalid certificate in data TLS fullchain")
        );
    }
}
