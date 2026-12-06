mod certificate_access;
mod config_io;
mod dashboard;
mod fnos_certs;
mod gateway;
mod http_redirect;
mod https_config;
mod proxy;
mod security;
mod store;
mod tls;
mod traffic;

use axum::{
    Router,
    extract::{ConnectInfo, Request, State},
    response::IntoResponse,
    serve::Listener,
};
use gateway::Gateway;
use proxy::ProxyEngine;
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    net::SocketAddr,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::Duration,
};
use store::Store;
use tokio::{
    net::TcpListener,
    signal::unix::{SignalKind, signal},
    sync::watch,
};

pub(crate) const APP_PREFIX: &str = "/app/ferry";

#[derive(Clone)]
pub(crate) struct AppState {
    pub(crate) store: Result<Arc<Store>, Arc<str>>,
    pub(crate) csrf_key: [u8; 32],
    pub(crate) https: HttpsStatus,
    pub(crate) security: Arc<security::Security>,
}

#[derive(Clone)]
pub(crate) enum HttpsStatus {
    Disabled,
    Listening(SocketAddr),
    Failed(Arc<str>),
}

#[derive(Clone)]
struct DataState {
    store: Arc<Store>,
    port: u16,
    security: Arc<security::Security>,
}

struct DataListeners {
    tls: tls::DataListener,
    http: Option<traffic::HttpListener>,
    port: u16,
}

fn app(state: AppState) -> Router {
    dashboard::routes().with_state(state)
}

fn proxy_app(state: DataState) -> Router {
    Router::new().fallback(data_request).with_state(state)
}

async fn data_request(
    State(state): State<DataState>,
    ConnectInfo(connection): ConnectInfo<tls::DataConnection>,
    req: Request,
) -> axum::response::Response {
    if let Some(response) = attribute_connection(&req, &connection, &state.store) {
        return response;
    }
    if let Some(denial) = state.security.denial(connection.peer.ip()) {
        return denial;
    }
    if connection.server_name.is_some() {
        proxy::handle(State(state.store), ConnectInfo(connection), req).await
    } else {
        http_redirect::respond(req, &state.store, state.port)
    }
}

fn attribute_connection(
    req: &Request,
    connection: &tls::DataConnection,
    store: &Store,
) -> Option<axum::response::Response> {
    let meter = connection.meter.as_ref()?;
    let (host, _) = proxy::request_host(req.headers())?;
    if connection
        .server_name
        .as_ref()
        .is_some_and(|name| !host.eq_ignore_ascii_case(name))
    {
        return None;
    }
    let service = store.service(&host)?;
    (!meter.bind(service)).then(|| axum::http::StatusCode::MISDIRECTED_REQUEST.into_response())
}

#[tokio::main]
async fn main() -> ExitCode {
    let level = env::var("FERRY_LOG_LEVEL")
        .ok()
        .and_then(|value| {
            value
                .parse::<tracing_subscriber::filter::LevelFilter>()
                .ok()
        })
        .unwrap_or(tracing_subscriber::filter::LevelFilter::INFO);
    tracing_subscriber::fmt()
        .with_max_level(level)
        .with_ansi(false)
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();
    let arguments: Vec<_> = env::args().skip(1).collect();
    let result = match arguments.as_slice() {
        [] => {
            tracing::info!(version = env!("CARGO_PKG_VERSION"), "Starting Ferry");
            run().await
        }
        [command] => certificate_access::run(command),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Ferry arguments",
        )),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            tracing::error!(error = %err, "Ferry stopped with an error");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> io::Result<()> {
    let app_dir = directory("TRIM_APPDEST")?;
    let data_dir = directory("TRIM_PKGVAR")?;
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(data_dir.join(".lock"))?;
    lock.try_lock().map_err(io::Error::from)?;

    tracing::debug!(app_dir = %app_dir.display(), data_dir = %data_dir.display(), "Application directories resolved");
    let store = open_rules(&data_dir);
    let security = Arc::new(security::Security::open(data_dir.join("https.json")));
    let security_refresh = tokio::spawn(Arc::clone(&security).run());
    let mut csrf_key = [0; 32];
    getrandom::fill(&mut csrf_key).map_err(|err| io::Error::other(err.to_string()))?;
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let gateway = Gateway::bind(app_dir.join("app.sock"))?;
    let https_file = data_dir.join("https.json");
    let (data, https) = if let Ok(store) = &store {
        match open_data_listener(&https_file, Arc::clone(&security)).await {
            Ok(Some(listeners)) => {
                let addr = listeners.tls.local_addr()?;
                tracing::info!(https = %addr, http = %listeners.http_addr()?, "Proxy listeners ready");
                let status = HttpsStatus::Listening(addr);
                (Some((listeners, Arc::clone(store))), status)
            }
            Ok(None) => {
                tracing::info!("HTTPS not configured; management remains available");
                (None, HttpsStatus::Disabled)
            }
            Err(err) => {
                tracing::error!(error = %err, "Unable to start HTTPS proxy; management remains available");
                (None, HttpsStatus::Failed(err.to_string().into()))
            }
        }
    } else {
        (None, HttpsStatus::Disabled)
    };
    let management = app(AppState {
        store,
        csrf_key,
        https,
        security: Arc::clone(&security),
    });
    let (stop, stopped) = watch::channel(());
    let stopped_data = stopped.clone();
    let data_server = async move {
        let Some((listeners, store)) = data else {
            return Ok(());
        };
        let state = DataState {
            store,
            port: listeners.port,
            security,
        };
        let https = axum::serve(
            listeners.tls,
            proxy_app(state.clone()).into_make_service_with_connect_info::<tls::DataConnection>(),
        )
        .with_graceful_shutdown(shutdown(stopped_data.clone()));
        let http = async move {
            if let Some(listener) = listeners.http {
                axum::serve(
                    listener,
                    proxy_app(state).into_make_service_with_connect_info::<tls::DataConnection>(),
                )
                .with_graceful_shutdown(shutdown(stopped_data))
                .await?;
            }
            Ok(())
        };
        tokio::try_join!(https.into_future(), http)?;
        Ok(())
    };
    let mut server = std::pin::pin!(async move {
        let management = axum::serve(gateway, management).with_graceful_shutdown(shutdown(stopped));
        tokio::try_join!(management.into_future(), data_server)?;
        Ok(())
    });
    let _pid = PidFile::publish(&data_dir)?;
    tracing::info!(socket = %app_dir.join("app.sock").display(), "Management gateway ready");
    tokio::select! {
        result = &mut server => return result,
        _ = term.recv() => (),
        _ = interrupt.recv() => (),
    }
    tracing::info!("Stopping Ferry");
    security_refresh.abort();
    let _ = stop.send(());
    match tokio::time::timeout(Duration::from_secs(5), &mut server).await {
        Ok(result) => result,
        Err(_) => {
            tracing::warn!("Shutdown deadline reached; closing remaining connections");
            Ok(())
        }
    }
}

async fn shutdown(mut stopped: watch::Receiver<()>) {
    let _ = stopped.changed().await;
}

fn open_rules(dir: &Path) -> Result<Arc<Store>, Arc<str>> {
    let result = ProxyEngine::new().and_then(|engine| Store::open(dir.join("rules.json"), engine));
    result.map(Arc::new).map_err(|err| {
        tracing::error!(error = %err, "Unable to load proxy rules; HTTPS disabled");
        err.to_string().into()
    })
}

async fn open_data_listener(
    path: &Path,
    security: Arc<security::Security>,
) -> io::Result<Option<DataListeners>> {
    let Some(config) = https_config::HttpsConfig::open(path)
        .map_err(|err| io::Error::new(err.kind(), format!("{path:?}: {err}")))?
    else {
        return Ok(None);
    };
    let addr = SocketAddr::from(([0, 0, 0, 0], config.port));
    let http_addr = config
        .http_port()
        .map(|port| SocketAddr::new(addr.ip(), port));
    bind_data_listeners(
        addr,
        http_addr,
        move || config.certificate_paths(),
        security,
    )
    .await
    .map(Some)
}

// 443 使用标准的 80 → 443；自定义端口同时接收 HTTP 和 HTTPS。
async fn bind_data_listeners(
    addr: SocketAddr,
    http_addr: Option<SocketAddr>,
    source: impl Fn() -> io::Result<(PathBuf, PathBuf)> + Send + Sync + 'static,
    security: Arc<security::Security>,
) -> io::Result<DataListeners> {
    let http = if let Some(addr) = http_addr {
        let tcp = TcpListener::bind(addr).await.map_err(|err| {
            io::Error::new(err.kind(), format!("HTTP redirect listener {addr}: {err}"))
        })?;
        Some(traffic::HttpListener {
            tcp,
            security: Arc::clone(&security),
        })
    } else {
        None
    };
    let tls = tls::DataListener::bind_with_source(addr, http.is_none(), source, security)
        .await
        .map_err(|err| io::Error::new(err.kind(), format!("HTTPS data listener {addr}: {err}")))?;
    let port = tls.local_addr()?.port();
    Ok(DataListeners { tls, http, port })
}

impl DataListeners {
    fn http_addr(&self) -> io::Result<SocketAddr> {
        match &self.http {
            Some(http) => http.local_addr(),
            None => self.tls.local_addr(),
        }
    }
}

fn directory(key: &str) -> io::Result<PathBuf> {
    let value = env::var_os(key)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute());
    value.filter(|file| file.is_dir()).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{key} must be an existing absolute directory"),
        )
    })
}

struct PidFile(PathBuf, File);

impl PidFile {
    fn publish(dir: &Path) -> io::Result<Self> {
        let path = dir.join("service.pid");
        let mut temp = tempfile::NamedTempFile::new_in(dir)?;
        writeln!(temp, "{}", std::process::id())?;
        let file = temp.persist(&path).map_err(|err| err.error)?;
        Ok(Self(path, file))
    }
}

impl Drop for PidFile {
    fn drop(&mut self) {
        if let (Ok(owned), Ok(current)) = (self.1.metadata(), fs::symlink_metadata(&self.0))
            && owned.ino() == current.ino()
            && owned.dev() == current.dev()
        {
            let _ = fs::remove_file(&self.0);
        }
    }
}

#[cfg(test)]
mod tests;
