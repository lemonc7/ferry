use std::{
    collections::{HashMap, HashSet},
    io,
    net::Ipv6Addr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};

use axum::{
    body::{Body, Bytes},
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, Version, header},
    response::{IntoResponse, Response},
};
use axum_reverse_proxy::{HostBehaviour, ProxyPolicy, ReverseProxy, XForwardedFor};
use http_body::{Body as HttpBody, Frame, SizeHint};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioTimer},
};

use crate::{
    store::{INVALID_HOST, Rule, Store, canonical_host},
    tls::DataConnection,
};

// TCP连接上游
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
// 等上游WebSocket握手
const WEBSOCKET_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
// 等上游响应头
const RESPONSE_HEADERS_TIMEOUT: Duration = Duration::from_secs(120);
// 根据已校验的信息重新填写
const FORWARDED_SCHEME: HeaderName = HeaderName::from_static("x-forwarded-proto");
const FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
const FORWARDED_IP: HeaderName = HeaderName::from_static("x-forwarded-for");

// 在TCP连接器外部包一层，支持HTTP和HTTPS
type Connector = HttpsConnector<HttpConnector>;
pub(crate) type HttpClient = Client<Connector, Body>;

pub(crate) struct ProxyEngine {
    client: HttpClient, // 多条规则共用的上游客户端，带连接池
}

// 一条编译好的转发规则
pub(crate) type ProxyRoute = ReverseProxy<Connector>;

impl ProxyEngine {
    // 创建客户端和连接池
    pub(crate) fn new() -> io::Result<Self> {
        Ok(Self {
            client: http_client()?,
        })
    }

    // 将配置规则变成[域名 -> 代理对象]
    pub(crate) fn compile(
        &self,
        rules: &[Rule],
    ) -> Result<HashMap<String, Arc<ProxyRoute>>, String> {
        let policy = ProxyPolicy::new()
            .with_host_behaviour(HostBehaviour::Preserve) // 上游收到业务域名, 而不是内网ip
            .with_x_forwarded_for(XForwardedFor::Preserve) // 保留应用设置的客户端ip
            .with_websocket_connect_timeout(WEBSOCKET_HANDSHAKE_TIMEOUT)
            .with_upstream_timeout(RESPONSE_HEADERS_TIMEOUT)
            .with_via("fnos-web-proxy"); // 标识请求经过这个代理
        // 用于请求查找的路由表
        let mut routes = HashMap::new();
        // 所有已检查的域名，包括停用规则
        let mut seen = HashSet::new();

        for rule in rules {
            let host = canonical_host(&rule.host).ok_or(INVALID_HOST)?;

            if !seen.insert(host.clone()) {
                return Err(format!("主机名已存在：{host}"));
            }

            if host != rule.host {
                return Err(format!("保存的主机名必须使用小写：{host}"));
            }

            if rule.name.trim().is_empty()
                || rule.name.len() > 240
                || rule.name.chars().any(char::is_control)
            {
                return Err(format!(
                    "规则「{host}」的名称不能为空、包含控制字符或超过 240 字节。"
                ));
            }

            validate_upstream(&rule.upstream).map_err(|err| format!("规则「{host}」：{err}"))?;

            if rule.enabled {
                let proxy =
                    ReverseProxy::new_with_client("", rule.upstream.as_str(), self.client.clone())
                        .with_policy(policy.clone());
                // 只有启用的规则进入实际路由表
                routes.insert(host, Arc::new(proxy));
            }
        }
        Ok(routes)
    }
}

pub(crate) fn http_client() -> io::Result<HttpClient> {
    let mut tcp = HttpConnector::new();
    // 不在这层限死为HTTP
    tcp.enforce_http(false);
    // 建TCP连接，最多等3s
    tcp.set_connect_timeout(Some(CONNECT_TIMEOUT));
    // 开TCP_NODELAY，减少小包等待
    tcp.set_nodelay(true);

    let connector = HttpsConnectorBuilder::new()
        .with_native_roots()? // 用系统信任的根证书验证HTTPS上游
        .https_or_http() // 允许连HTTP和HTTPS
        .enable_http1() // 使用HTTP/1
        .wrap_connector(tcp);

    Ok(Client::builder(TokioExecutor::new()) // 将后台任务交给tokio
        .pool_timer(TokioTimer::new()) // 连接池用tokio计时
        .pool_idle_timeout(Duration::from_secs(60)) // 空闲连接保留最多60s
        .pool_max_idle_per_host(8) // 每个上游最多留8条空闲连接
        .retry_canceled_requests(false) // 关闭客户端自动重试行为
        .build(connector))
}

// 限制上游地址格式
pub(crate) fn validate_upstream(raw: &str) -> Result<(), &'static str> {
    const ORIGIN: &str =
        "upstream must be an HTTP(S) origin without credentials, path, query or fragment";
    let uri: Uri = raw.parse().map_err(|_| ORIGIN)?;
    let authority = uri.authority().ok_or(ORIGIN)?;

    if !matches!(uri.scheme_str(), Some("http" | "https")) // 只接收HTTP和HTTPS
        || uri.path() != "/" // 不收/web等路径
        || uri.query().is_some() // 不收?a=1这种查询参数
        || raw.contains('#')
        || authority.as_str().contains('@')
    {
        return Err(ORIGIN);
    }

    // 取主机部分
    let host = authority.host();
    let valid_host = if let Some(ip) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        ip.parse::<Ipv6Addr>().is_ok()
    } else {
        // 允许DNS名末尾有一个点
        let name = host.strip_suffix('.').unwrap_or(host);
        !name.is_empty()
            && name.len() <= 253
            && name.split('.').all(|label| {
                let bytes = label.as_bytes();
                bytes.len() <= 63
                    && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
                    && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
                    && bytes
                        .iter()
                        .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
            })
    };

    if !valid_host {
        return Err("invalid upstream hostname");
    }

    if authority.as_str() != host {
        let port = authority
            .as_str()
            .strip_prefix(host)
            .and_then(|rest| rest.strip_prefix(':'));

        if !port.is_some_and(|port| {
            port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|port| port > 0)
        }) {
            return Err("invalid upstream port");
        }
    }

    Ok(())
}

pub(crate) async fn handle(
    State(store): State<Arc<Store>>,
    ConnectInfo(connection): ConnectInfo<DataConnection>,
    req: Request,
) -> Response {
    dispatch(req, &connection, |host| store.route(host)).await
}

async fn dispatch(
    mut req: Request,
    connection: &DataConnection,
    lookup: impl FnOnce(&str) -> Option<Arc<ProxyRoute>>,
) -> Response {
    // 拒绝隧道和请求回显
    if matches!(*req.method(), Method::CONNECT | Method::TRACE) {
        return (StatusCode::METHOD_NOT_ALLOWED, "method is not supported").into_response();
    }
    if !is_origin_target(req.uri()) {
        return (StatusCode::BAD_REQUEST, "invalid proxy request target").into_response();
    }
    let Some((host, authority)) = request_host(req.headers()) else {
        return (StatusCode::BAD_REQUEST, "missing or invalid Host").into_response();
    };

    // 检查HTTP host和TLS握手域名是否一致
    if !connection
        .server_name
        .as_ref()
        .is_some_and(|name| host.eq_ignore_ascii_case(name))
    {
        return StatusCode::MISDIRECTED_REQUEST.into_response();
    }

    // 查找启用的规则
    let Some(route) = lookup(&host) else {
        return StatusCode::NOT_FOUND.into_response();
    };

    // 检查websocket
    let Ok(websocket) = websocket_request(&req) else {
        return (
            StatusCode::BAD_REQUEST,
            "unsupported or invalid HTTP upgrade",
        )
            .into_response();
    };

    // 清理请求
    sanitize_request(req.headers_mut(), websocket, authority, connection);
    let req = if websocket {
        req
    } else {
        req.map(without_trailers)
    };
    // 执行转发
    let response = match route.proxy_request(req).await {
        Ok(response) => response,
        Err(never) => match never {},
    };

    if response.status().is_server_error() {
        tracing::warn!(%host, status = response.status().as_u16(), "Upstream returned server error");
    }
    sanitize_response(response)
}

// 提取路由域名和转发用host
pub(crate) fn request_host(headers: &HeaderMap) -> Option<(String, HeaderValue)> {
    let raw = singleton(headers, "host")?.to_str().ok()?;
    let (host, port) = match raw.split_once(':') {
        Some((host, digits)) if digits.bytes().all(|b| b.is_ascii_digit()) => {
            let port = digits.parse::<u16>().ok()?;
            if port == 0 {
                return None;
            }
            (host, Some(port))
        }
        Some(_) => return None,
        None => (raw, None),
    };
    let host = canonical_host(host)?;
    let authority = match port {
        None | Some(443) => HeaderValue::from_str(&host).ok()?,
        Some(port) => HeaderValue::from_str(&format!("{host}:{port}")).ok()?,
    };
    Some((host, authority))
}

pub(crate) fn is_origin_target(uri: &Uri) -> bool {
    uri.scheme().is_none()
        && uri.authority().is_none()
        && uri.path_and_query().is_some_and(|target| {
            let path = target.path();
            path.starts_with('/') && crate::security::safe_path(path)
        })
}

fn tokens<'a>(headers: &'a HeaderMap, name: &'static str) -> impl Iterator<Item = &'a str> {
    headers
        .get_all(name)
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
        .filter_map(|token| std::str::from_utf8(token.trim_ascii()).ok())
}

fn singleton<'a>(headers: &'a HeaderMap, name: &'static str) -> Option<&'a HeaderValue> {
    let values = headers.get_all(name);
    let mut values = values.iter();
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

fn websocket_request(req: &Request) -> Result<bool, ()> {
    let headers = req.headers();
    let connection_upgrade =
        tokens(headers, "connection").any(|t| t.eq_ignore_ascii_case("upgrade"));
    if !connection_upgrade && !headers.contains_key(header::UPGRADE) {
        return Ok(false);
    }
    if !connection_upgrade
        || !singleton(headers, "upgrade")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"))
        || req.method() != Method::GET
        || req.version() != Version::HTTP_11
        || !req.body().is_end_stream()
        || singleton(headers, "sec-websocket-version").is_none_or(|v| v != "13")
        || !singleton(headers, "sec-websocket-key").is_some_and(|v| websocket_key(v.as_bytes()))
        || tokens(headers, "connection").any(|t| {
            t.eq_ignore_ascii_case("sec-websocket-key")
                || t.eq_ignore_ascii_case("sec-websocket-version")
        })
    {
        return Err(());
    }
    Ok(true)
}

fn websocket_key(bytes: &[u8]) -> bool {
    bytes.len() == 24
        && bytes[22..] == *b"=="
        && bytes[..21]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
        && matches!(bytes[21], b'A' | b'Q' | b'g' | b'w')
}

fn sanitize_request(
    headers: &mut HeaderMap,
    websocket: bool,
    authority: HeaderValue,
    connection: &DataConnection,
) {
    let remove: Vec<_> = headers
        .keys()
        .filter(|name| {
            let name = name.as_str();
            name.starts_with("x-trim-") || name.starts_with("x-forwarded-")
        })
        .cloned()
        .collect();
    for name in remove {
        headers.remove(name);
    }

    let nominated: Vec<_> = tokens(headers, "connection")
        .filter_map(|value| HeaderName::from_bytes(value.as_bytes()).ok())
        .collect();
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        header::PROXY_AUTHORIZATION,
        header::FORWARDED,
        HeaderName::from_static("x-real-ip"),
        header::TE,
        header::TRAILER,
        header::CONNECTION,
        header::UPGRADE,
    ] {
        headers.remove(name);
    }
    if websocket {
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    }
    headers.insert(header::HOST, authority.clone());
    headers.insert(FORWARDED_HOST, authority);
    headers.insert(FORWARDED_SCHEME, HeaderValue::from_static("https"));
    headers.insert(
        FORWARDED_IP,
        HeaderValue::from_str(&connection.peer.ip().to_string()).expect("IP is an HTTP value"),
    );
}

fn sanitize_response(mut response: Response) -> Response {
    let headers = response.headers_mut();
    for name in [
        "alt-svc",
        "proxy-authenticate",
        "proxy-authentication-info",
        "te",
        "trailer",
    ] {
        headers.remove(name);
    }
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        response
    } else {
        response.map(without_trailers)
    }
}

struct DataOnly(Body);

fn without_trailers(body: Body) -> Body {
    if body.is_end_stream() {
        body
    } else {
        Body::new(DataOnly(body))
    }
}

impl HttpBody for DataOnly {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let body = &mut self.get_mut().0;
        loop {
            match ready!(Pin::new(&mut *body).poll_frame(cx)) {
                Some(Ok(frame)) if !frame.is_data() => continue,
                frame => return Poll::Ready(frame),
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.0.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, extract::ws::WebSocketUpgrade, routing::get};
    use futures_util::{SinkExt, StreamExt, stream};
    use http_body_util::BodyExt;
    use std::{convert::Infallible, net::SocketAddr};
    use tokio::{net::TcpListener, task::JoinHandle, time::timeout};

    const LIMIT: Duration = Duration::from_secs(5);
    const HOST: &str = "jellyfin.example.test";

    struct Server(SocketAddr, JoinHandle<()>);

    impl Server {
        async fn start(router: Router) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let security = Arc::new(crate::security::Security::open(
                dir.path().join("https.json"),
            ));
            Self::start_with_security(router, security).await
        }

        async fn start_with_security(
            router: Router,
            security: Arc<crate::security::Security>,
        ) -> Self {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = tcp.local_addr().unwrap();
            let listener = crate::limits::LimitedHttpListener { tcp, security };
            Self(
                addr,
                tokio::spawn(async move {
                    axum::serve(
                        listener,
                        router.into_make_service_with_connect_info::<DataConnection>(),
                    )
                    .await
                    .unwrap()
                }),
            )
        }

        fn origin(&self) -> String {
            format!("http://{}", self.0)
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            self.1.abort();
        }
    }

    fn connection(name: &str) -> DataConnection {
        DataConnection {
            peer: "192.0.2.10:41234".parse().unwrap(),
            server_name: Some(name.into()),
        }
    }

    fn rule(host: &str, upstream: &str) -> Rule {
        Rule {
            name: host.into(),
            host: host.into(),
            upstream: upstream.into(),
            enabled: true,
        }
    }

    #[test]
    fn validates_http_origins() {
        for origin in [
            "http://localhost",
            "https://example.test.:443/",
            "http://[::1]:1234",
            "http://127.0.0.1:9/",
        ] {
            assert!(validate_upstream(origin).is_ok(), "rejected {origin}");
        }
        for origin in [
            "file:///tmp/foo",
            "//localhost",
            "http://user:password@localhost",
            "http://localhost/path",
            "http://localhost/?",
            "http://localhost/#",
            "http://localhost:",
            "http://localhost:0",
            "http://localhost:65536",
            "http://a..b",
            "http://-a",
            "http://[fe80::1%25eth0]",
        ] {
            assert!(validate_upstream(origin).is_err(), "accepted {origin}");
        }
    }

    #[tokio::test]
    async fn refuses_invalid_targets_and_unmatched_or_disabled_hosts() {
        for target in [
            "*",
            "example.test:443",
            "https://example.test/",
            "//evil.example/",
        ] {
            let req = axum::http::Request::builder()
                .uri(target)
                .body(Body::empty())
                .unwrap();
            assert_eq!(
                dispatch(req, &connection(HOST), |_| panic!("routed {target}"))
                    .await
                    .status(),
                StatusCode::BAD_REQUEST
            );
        }
        for (method, target) in [(Method::CONNECT, "example.test:443"), (Method::TRACE, "/")] {
            let req = axum::http::Request::builder()
                .method(method)
                .uri(target)
                .body(Body::empty())
                .unwrap();
            assert_eq!(
                dispatch(req, &connection(HOST), |_| panic!(
                    "routed forbidden method"
                ))
                .await
                .status(),
                StatusCode::METHOD_NOT_ALLOWED
            );
        }

        let mut disabled = rule("off.example.test", "http://localhost");
        disabled.enabled = false;
        let routes = ProxyEngine::new()
            .unwrap()
            .compile(&[rule(HOST, "http://localhost"), disabled])
            .unwrap();
        for (sni, hosts, status) in [
            (HOST, vec![], StatusCode::BAD_REQUEST),
            (HOST, vec![HOST, HOST], StatusCode::BAD_REQUEST),
            (
                HOST,
                vec!["user@jellyfin.example.test"],
                StatusCode::BAD_REQUEST,
            ),
            (
                HOST,
                vec!["jellyfin.example.test:0"],
                StatusCode::BAD_REQUEST,
            ),
            (
                "other.example.test",
                vec![HOST],
                StatusCode::MISDIRECTED_REQUEST,
            ),
            (
                "off.example.test",
                vec!["off.example.test"],
                StatusCode::NOT_FOUND,
            ),
            (
                "missing.example.test",
                vec!["missing.example.test"],
                StatusCode::NOT_FOUND,
            ),
        ] {
            let mut builder = axum::http::Request::builder();
            for host in hosts {
                builder = builder.header(header::HOST, host);
            }
            let req = builder.body(Body::empty()).unwrap();
            assert_eq!(
                dispatch(req, &connection(sni), |host| routes.get(host).cloned())
                    .await
                    .status(),
                status
            );
        }
        let req = axum::http::Request::builder()
            .header(header::HOST, HOST)
            .header(header::UPGRADE, "h2c")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            dispatch(req, &connection(HOST), |host| routes.get(host).cloned())
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn forwards_original_url_and_upstream_session_but_replaces_identity_headers() {
        async fn echo(req: Request) -> Response {
            assert_eq!(req.method(), Method::PATCH);
            for (key, value) in [
                ("host", HOST),
                ("x-forwarded-host", HOST),
                ("x-forwarded-proto", "https"),
                ("x-forwarded-for", "192.0.2.10"),
                ("cookie", "jellyfin=1"),
                ("authorization", "MediaBrowser Token=example"),
            ] {
                assert_eq!(req.headers().get_all(key).iter().count(), 1);
                assert_eq!(req.headers()[key], value);
            }
            for key in [
                "x-trim-userid",
                "x-forwarded-arbitrary",
                "x-real-ip",
                "forwarded",
                "x-hop",
                "trailer",
            ] {
                assert!(!req.headers().contains_key(key), "leaked {key}");
            }
            let path = req.uri().path_and_query().unwrap().to_string();
            let body = req.into_body().collect().await.unwrap();
            assert!(body.trailers().is_none());
            assert_eq!(body.to_bytes(), "payload");
            (
                [
                    (header::SET_COOKIE, "jellyfin=2; Path=/"),
                    (header::ALT_SVC, "h3=\":443\""),
                ],
                path,
            )
                .into_response()
        }
        let upstream = Server::start(Router::new().fallback(echo)).await;
        let routes = ProxyEngine::new()
            .unwrap()
            .compile(&[rule(HOST, &upstream.origin())])
            .unwrap();
        let target = "/web/a%20b/item%2F1?q=%2f+%5C&x=&x=b";
        let req = axum::http::Request::builder()
            .method(Method::PATCH)
            .uri(target)
            .header(header::HOST, "Jellyfin.Example.Test:443")
            .header(header::COOKIE, "jellyfin=1")
            .header(header::AUTHORIZATION, "MediaBrowser Token=example")
            .header("x-trim-userid", "1000")
            .header("x-forwarded-for", "192.0.2.1")
            .header("x-forwarded-host", "wrong.example")
            .header("x-forwarded-proto", "http")
            .header("x-forwarded-arbitrary", "fake")
            .header("x-real-ip", "192.0.2.1")
            .header("forwarded", "for=192.0.2.1")
            .header("x-hop", "discard")
            .header(header::CONNECTION, "host, x-forwarded-proto, x-hop")
            .header(header::TRAILER, "x-trim-userid")
            .body(Body::from("payload"))
            .unwrap();
        let response = timeout(
            LIMIT,
            dispatch(req, &connection(HOST), |host| routes.get(host).cloned()),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::SET_COOKIE], "jellyfin=2; Path=/");
        assert!(!response.headers().contains_key(header::ALT_SVC));
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            target
        );
    }

    #[tokio::test]
    async fn discards_trailer_frames_and_streams_upstream_sse() {
        use http_body_util::StreamBody;
        let upstream = Server::start(Router::new().route(
            "/events",
            get(|| async {
                let first = stream::once(async {
                    Ok::<_, Infallible>(Bytes::from_static(b"data: first\n\n"))
                });
                (
                    [(header::CONTENT_TYPE, "text/event-stream")],
                    Body::from_stream(first.chain(stream::pending())),
                )
            }),
        ))
        .await;
        let routes = ProxyEngine::new()
            .unwrap()
            .compile(&[rule(HOST, &upstream.origin())])
            .unwrap();
        let req = axum::http::Request::builder()
            .uri("/events")
            .header(header::HOST, HOST)
            .body(Body::empty())
            .unwrap();
        let response = timeout(
            LIMIT,
            dispatch(req, &connection(HOST), |host| routes.get(host).cloned()),
        )
        .await
        .unwrap();
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "text/event-stream"
        );
        let first = timeout(LIMIT, response.into_body().frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(first.into_data().unwrap(), "data: first\n\n");

        let frames: Vec<Result<_, Infallible>> = vec![
            Ok(Frame::data(Bytes::from_static(b"payload"))),
            Ok(Frame::trailers(HeaderMap::new())),
        ];
        let body = Body::new(StreamBody::new(stream::iter(frames)));
        let collected = sanitize_response(Response::new(body))
            .into_body()
            .collect()
            .await
            .unwrap();
        assert!(collected.trailers().is_none());
        assert_eq!(collected.to_bytes(), "payload");
    }

    #[tokio::test]
    async fn websocket_passes_session_and_subprotocol_and_holds_connection_slot() {
        use tokio_tungstenite::{
            connect_async,
            tungstenite::{Message, client::IntoClientRequest},
        };
        let upstream = Server::start(Router::new().route(
            "/socket",
            get(|headers: HeaderMap, ws: WebSocketUpgrade| async move {
                assert_eq!(headers[header::COOKIE], "jellyfin=1");
                ws.protocols(["echo"]).on_upgrade(|mut socket| async move {
                    while let Some(Ok(message)) = socket.recv().await {
                        if socket.send(message).await.is_err() {
                            break;
                        }
                    }
                })
            }),
        ))
        .await;
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(
            Store::open(dir.path().join("rules.json"), ProxyEngine::new().unwrap()).unwrap(),
        );
        store
            .replace(vec![rule(HOST, &upstream.origin())], "0")
            .await
            .unwrap();
        let security = crate::security::Security::for_test(
            dir.path().join("https.json"),
            crate::security::SecurityConfig {
                connections_per_ip: 1,
                ..Default::default()
            },
        );
        let state = crate::DataState {
            store,
            port: 443,
            security: Arc::clone(&security),
        };
        let proxy = Server::start_with_security(
            Router::new().fallback(
                move |ConnectInfo(mut connection): ConnectInfo<DataConnection>, req: Request| {
                    let state = state.clone();
                    async move {
                        connection.server_name = Some(HOST.into());
                        crate::data_request(State(state), ConnectInfo(connection), req).await
                    }
                },
            ),
            Arc::clone(&security),
        )
        .await;
        let mut req = format!("ws://{}/socket", proxy.0)
            .into_client_request()
            .unwrap();
        req.headers_mut()
            .insert(header::HOST, HeaderValue::from_static(HOST));
        req.headers_mut()
            .insert(header::COOKIE, HeaderValue::from_static("jellyfin=1"));
        req.headers_mut()
            .insert("sec-websocket-protocol", HeaderValue::from_static("echo"));
        let (mut socket, response) = timeout(LIMIT, connect_async(req)).await.unwrap().unwrap();
        assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
        assert_eq!(response.headers()["sec-websocket-protocol"], "echo");
        assert_eq!(security.active_connections(), 1);
        socket.send(Message::text("hello")).await.unwrap();
        let message = timeout(LIMIT, socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(message, Message::text("hello"));
        assert_eq!(security.active_connections(), 1);
        drop(socket);
        timeout(LIMIT, async {
            while security.active_connections() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
}
