use axum::{
    extract::Request,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
    serve::Listener,
};
use std::{
    fs, io,
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::net::{UnixListener, UnixStream, unix::SocketAddr};

// Deployment assumption: the fnOS gateway connects as root. This is distinct
// from the NAS user's identity which arrives in each HTTP request.
const GATEWAY_UID: u32 = 0;

#[derive(Clone, Copy)]
pub(crate) struct Admin(pub u32);

pub(crate) async fn require_admin(mut request: Request, next: Next) -> Response {
    let Some(admin) = admin_from(request.headers()) else {
        let mut response = (StatusCode::FORBIDDEN, "需要飞牛管理员权限。").into_response();
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return response;
    };
    request.extensions_mut().insert(admin);
    next.run(request).await
}

fn admin_from(headers: &HeaderMap) -> Option<Admin> {
    if exactly_one(headers, "x-trim-isadmin")?.as_bytes() != b"true" {
        return None;
    }
    let uid = exactly_one(headers, "x-trim-userid")?.to_str().ok()?;
    if uid.is_empty() || !uid.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    uid.parse().ok().map(Admin)
}

fn exactly_one<'a>(headers: &'a HeaderMap, name: &'static str) -> Option<&'a HeaderValue> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

pub(crate) struct Gateway {
    inner: UnixListener,
    path: PathBuf,
}

impl Gateway {
    pub(crate) fn bind(path: PathBuf) -> io::Result<Self> {
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_socket() => fs::remove_file(&path)?,
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "gateway path is occupied by a non-socket",
                ));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => (),
            Err(err) => return Err(err),
        }
        let inner = UnixListener::bind(&path)?;
        let socket = Self { inner, path };
        fs::set_permissions(&socket.path, fs::Permissions::from_mode(0o600))?;
        Ok(socket)
    }
}

impl Listener for Gateway {
    type Io = UnixStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.inner.accept().await {
                Ok((conn, addr)) if trusted(&conn) => return (conn, addr),
                Ok(_) => (),
                Err(err) => {
                    eprintln!("accept gateway connection: {err}");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        unlink_socket(&self.path);
    }
}

fn trusted(conn: &UnixStream) -> bool {
    conn.peer_cred().is_ok_and(|cred| cred.uid() == GATEWAY_UID)
}

fn unlink_socket(path: &Path) {
    if fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_socket()) {
        let _ = fs::remove_file(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn peer_credential_is_checked_by_kernel() {
        let (left, _right) = UnixStream::pair().unwrap();
        let credentials = left.peer_cred().unwrap();
        assert_eq!(trusted(&left), credentials.uid() == GATEWAY_UID);
        if credentials.uid() != GATEWAY_UID {
            assert!(!trusted(&left));
        }
    }

    #[tokio::test]
    async fn socket_permissions_cleanup_and_non_socket_safety() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("app.sock");
        fs::write(&path, b"existing").unwrap();
        assert!(Gateway::bind(path.clone()).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"existing");
        fs::remove_file(&path).unwrap();
        let gateway = Gateway::bind(path.clone()).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        drop(gateway);
        assert!(!path.exists());
    }

    #[test]
    fn admin_requires_single_well_formed_headers() {
        let mut headers = HeaderMap::new();
        assert!(admin_from(&headers).is_none());
        headers.insert("x-trim-userid", HeaderValue::from_static("1000"));
        headers.insert("x-trim-isadmin", HeaderValue::from_static("false"));
        assert!(admin_from(&headers).is_none());
        headers.insert("x-trim-isadmin", HeaderValue::from_static("true"));
        assert_eq!(admin_from(&headers).unwrap().0, 1000);
        headers.append("x-trim-isadmin", HeaderValue::from_static("true"));
        assert!(admin_from(&headers).is_none());
        headers.insert("x-trim-isadmin", HeaderValue::from_static("true"));
        headers.append("x-trim-userid", HeaderValue::from_static("1000"));
        assert!(admin_from(&headers).is_none());
        headers.insert("x-trim-userid", HeaderValue::from_static("+1000"));
        assert!(admin_from(&headers).is_none());
    }
}
