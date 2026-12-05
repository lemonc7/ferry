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
    path::PathBuf,
    time::Duration,
};
use tokio::net::{UnixListener, UnixStream, unix::SocketAddr};

const GATEWAY_UID: u32 = 0;

#[derive(Clone, Copy)]
pub(crate) struct Admin(pub u32);

pub(crate) async fn require_admin(mut request: Request, next: Next) -> Response {
    // 校验管理员
    let Some(admin) = admin_from(request.headers()) else {
        let mut response = (StatusCode::FORBIDDEN, "需要飞牛管理员权限。").into_response();
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return response;
    };
    // 注入请求
    request.extensions_mut().insert(admin);
    // 交给后续请求
    next.run(request).await
}

fn admin_from(headers: &HeaderMap) -> Option<Admin> {
    // 确保是管理员用户
    if exactly_one(headers, "x-trim-isadmin")?.as_bytes() != b"true" {
        return None;
    }
    // 取出用户id
    let uid = exactly_one(headers, "x-trim-userid")?.to_str().ok()?;
    // 确保非空，并且是纯数字
    if uid.is_empty() || !uid.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // 返回Admin类型
    uid.parse().ok().map(Admin)
}

fn exactly_one<'a>(headers: &'a HeaderMap, name: &'static str) -> Option<&'a HeaderValue> {
    // 获取所有的header值
    let mut values = headers.get_all(name).iter();
    // 取第一个
    let value = values.next()?;
    // 如果只有一个，才返回这个值
    values.next().is_none().then_some(value)
}

pub(crate) struct Gateway {
    inner: UnixListener, // 监听的tokio对象
    path: PathBuf,       // socket路径
}

impl Gateway {
    pub(crate) fn bind(path: PathBuf) -> io::Result<Self> {
        // 查看路径本身，不跟随符号链接
        match fs::symlink_metadata(&path) {
            // 路径已存在，并且本身是socket，删掉它，再继续绑定
            Ok(meta) if meta.file_type().is_socket() => fs::remove_file(&path)?,
            // 已存在但不是socket，直接报错
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "gateway path is occupied by a non-socket",
                ));
            }
            // 路径不存在，可以继续
            Err(err) if err.kind() == io::ErrorKind::NotFound => (),
            Err(err) => return Err(err),
        }
        // 创建并监听unix socket
        let inner = UnixListener::bind(&path)?;
        let socket = Self { inner, path };
        // 设置读写权限给文件所有者
        fs::set_permissions(&socket.path, fs::Permissions::from_mode(0o600))?;
        Ok(socket)
    }
}

impl Listener for Gateway {
    // 告诉axum这里连接是UnixStream
    type Io = UnixStream;
    // 告诉axum这里地址类型是unix socket
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        // 需要返回一条可用连接，所以遇到拒绝或错误时，需要继续等
        loop {
            match self.inner.accept().await {
                // 接收到连接，而且trusted返回true才交给axum
                Ok((conn, addr)) if trusted(&conn) => return (conn, addr),
                // 接收到了连接，但是身份不可信
                Ok(_) => (),
                Err(err) => {
                    tracing::warn!(error = %err, "Unable to accept gateway connection");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

// drop时清理socket文件
impl Drop for Gateway {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|meta| meta.file_type().is_socket()) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn trusted(conn: &UnixStream) -> bool {
    // 从内核读取对端凭据，root UID是0
    conn.peer_cred().is_ok_and(|cred| cred.uid() == GATEWAY_UID)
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
