#![forbid(unsafe_code)]

mod dashboard;
mod gateway;
mod https_config;
mod proxy;
mod store;
mod tls;

use axum::{Router, serve::Listener};
use gateway::Gateway;
use proxy::ProxyEngine;
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    net::SocketAddr,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::Duration,
};
use store::Store;
use tokio::signal::unix::{SignalKind, signal};

pub(crate) const APP_PREFIX: &str = "/app/ferry";

#[derive(Clone)]
pub(crate) struct AppState {
    pub(crate) store: Arc<Store>,
    pub(crate) csrf_key: [u8; 32],
    pub(crate) https: HttpsStatus,
}

#[derive(Clone)]
pub(crate) enum HttpsStatus {
    Disabled,
    Listening(SocketAddr),
    Failed(Arc<str>),
}

fn app(state: AppState) -> Router {
    dashboard::routes().with_state(state)
}

fn proxy_app(store: Arc<Store>) -> Router {
    Router::new().fallback(proxy::handle).with_state(store)
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("start fnOS proxy: {err}");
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

    let engine = ProxyEngine::new()?;
    let rules = data_dir.join("rules.json");
    let store = Arc::new(
        Store::open(rules, engine)
            .map_err(|err| io::Error::new(err.kind(), format!("load rules.json: {err}")))?,
    );
    let mut csrf_key = [0; 32];
    getrandom::fill(&mut csrf_key).map_err(|err| io::Error::other(err.to_string()))?;
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let gateway = Gateway::bind(app_dir.join("app.sock"))?;
    let (data, https) = match open_data_listener(&data_dir).await {
        Ok(Some((listener, addr))) => {
            eprintln!("HTTPS proxy is listening on {addr}");
            (Some(listener), HttpsStatus::Listening(addr))
        }
        Ok(None) => (None, HttpsStatus::Disabled),
        Err(err) => {
            eprintln!("HTTPS proxy is disabled: {err}");
            (None, HttpsStatus::Failed(err.to_string().into()))
        }
    };
    let management = app(AppState {
        store: Arc::clone(&store),
        csrf_key,
        https,
    });
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let (stop_data, stopped_data) = tokio::sync::oneshot::channel();
    let data_server = async move {
        let Some(listener) = data else {
            return Ok(());
        };
        axum::serve(
            listener,
            proxy_app(store).into_make_service_with_connect_info::<tls::DataConnection>(),
        )
        .with_graceful_shutdown(async move {
            let _ = stopped_data.await;
        })
        .await
    };
    let mut server = std::pin::pin!(async move {
        let management = axum::serve(gateway, management).with_graceful_shutdown(async move {
            let _ = stopped.await;
        });
        tokio::try_join!(management.into_future(), data_server)?;
        Ok(())
    });
    let _pid = PidFile::publish(&data_dir)?;
    eprintln!("fnOS gateway is ready on app.sock");
    tokio::select! {
        result = &mut server => return result,
        _ = term.recv() => (),
        _ = interrupt.recv() => (),
    }
    let _ = stop.send(());
    let _ = stop_data.send(());
    match tokio::time::timeout(Duration::from_secs(5), &mut server).await {
        Ok(result) => result,
        Err(_) => {
            eprintln!("shutdown deadline reached; closing remaining connections");
            Ok(())
        }
    }
}

async fn open_data_listener(dir: &Path) -> io::Result<Option<(tls::DataListener, SocketAddr)>> {
    let path = dir.join("https.json");
    let Some(config) = https_config::HttpsConfig::open(&path)
        .map_err(|err| io::Error::new(err.kind(), format!("{path:?}: {err}")))?
    else {
        return Ok(None);
    };
    let addr = config.listen;
    let listener = tls::DataListener::bind_with_source(addr, move || config.certificates.load())
        .await
        .map_err(|err| io::Error::new(err.kind(), format!("HTTPS data listener {addr}: {err}")))?;
    let addr = listener.local_addr()?;
    Ok(Some((listener, addr)))
}

fn read_regular(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let read = || {
        let check = |meta: fs::Metadata| {
            if !meta.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "expected a regular file",
                ));
            }
            if meta.len() > limit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "file exceeds size limit",
                ));
            }
            Ok(())
        };
        check(fs::metadata(path)?)?;
        let file = File::open(path)?;
        check(file.metadata()?)?;
        let mut bytes = Vec::new();
        file.take(limit + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "file exceeds size limit",
            ));
        }
        Ok(bytes)
    };
    read().map_err(|err| io::Error::new(err.kind(), format!("read {path:?}: {err}")))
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
