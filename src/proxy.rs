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

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const WEBSOCKET_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const RESPONSE_HEADERS_TIMEOUT: Duration = Duration::from_secs(120);
const FORWARDED_SCHEME: HeaderName = HeaderName::from_static("x-forwarded-proto");
const FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
const FORWARDED_IP: HeaderName = HeaderName::from_static("x-forwarded-for");

type Connector = HttpsConnector<HttpConnector>;

pub(crate) struct ProxyEngine {
    client: Client<Connector, Body>,
}

pub(crate) type ProxyRoute = ReverseProxy<Connector>;

impl ProxyEngine {
    pub(crate) fn new() -> io::Result<Self> {
        let mut tcp = HttpConnector::new();
        tcp.enforce_http(false);
        tcp.set_connect_timeout(Some(CONNECT_TIMEOUT));
        tcp.set_nodelay(true);
        let connector = HttpsConnectorBuilder::new()
            .with_native_roots()?
            .https_or_http()
            .enable_http1()
            .wrap_connector(tcp);
        Ok(Self {
            client: Client::builder(TokioExecutor::new())
                .pool_timer(TokioTimer::new())
                .pool_idle_timeout(Duration::from_secs(60))
                .pool_max_idle_per_host(8)
                .retry_canceled_requests(false)
                .build(connector),
        })
    }

    pub(crate) fn compile(
        &self,
        rules: &[Rule],
    ) -> Result<HashMap<String, Arc<ProxyRoute>>, String> {
        // The TLS listener supplies the peer address; preserve the forwarding
        // headers we set ourselves after discarding requester-supplied values.
        let policy = ProxyPolicy::new()
            .with_host_behaviour(HostBehaviour::Preserve)
            .with_x_forwarded_for(XForwardedFor::Preserve)
            .with_websocket_connect_timeout(WEBSOCKET_HANDSHAKE_TIMEOUT)
            .with_upstream_timeout(RESPONSE_HEADERS_TIMEOUT)
            .with_via("fnos-web-proxy");
        let mut routes = HashMap::new();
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
                routes.insert(host, Arc::new(proxy));
            }
        }
        Ok(routes)
    }
}

fn validate_upstream(raw: &str) -> Result<(), &'static str> {
    const ORIGIN: &str =
        "upstream must be an HTTP(S) origin without credentials, path, query or fragment";
    let uri: Uri = raw.parse().map_err(|_| ORIGIN)?;
    let authority = uri.authority().ok_or(ORIGIN)?;
    if !matches!(uri.scheme_str(), Some("http" | "https"))
        || uri.path() != "/"
        || uri.query().is_some()
        || raw.contains('#')
        || authority.as_str().contains('@')
    {
        return Err(ORIGIN);
    }

    let host = authority.host();
    let valid_host = if let Some(ip) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        ip.parse::<Ipv6Addr>().is_ok()
    } else {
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

/// Only mounted on the public TLS listener. Authentication belongs to the
/// upstream application; the management router is not reachable here.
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
    if req.method() == Method::CONNECT {
        return (StatusCode::METHOD_NOT_ALLOWED, "CONNECT is not supported").into_response();
    }
    if !is_origin_target(req.uri()) {
        return (StatusCode::BAD_REQUEST, "invalid proxy request target").into_response();
    }
    let Some((host, authority)) = request_host(req.headers()) else {
        return (StatusCode::BAD_REQUEST, "missing or invalid Host").into_response();
    };
    if !host.eq_ignore_ascii_case(&connection.server_name) {
        return StatusCode::MISDIRECTED_REQUEST.into_response();
    }
    let Some(route) = lookup(&host) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(websocket) = websocket_request(&req) else {
        return (
            StatusCode::BAD_REQUEST,
            "unsupported or invalid HTTP upgrade",
        )
            .into_response();
    };

    // Host routing has already happened. Proxy the original path/query;
    // there is no app prefix to remove, and no need to decode or re-encode.
    sanitize_request(req.headers_mut(), websocket, authority, connection);
    let req = if websocket {
        req
    } else {
        req.map(without_trailers)
    };
    let response = match route.proxy_request(req).await {
        Ok(response) => response,
        Err(never) => match never {},
    };
    sanitize_response(response)
}

fn request_host(headers: &HeaderMap) -> Option<(String, HeaderValue)> {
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

fn is_origin_target(uri: &Uri) -> bool {
    uri.scheme().is_none()
        && uri.authority().is_none()
        && uri.path_and_query().is_some_and(|target| {
            let path = target.path();
            path.starts_with('/') && !path.starts_with("//")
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

// RFC 6455: the key is base64 of exactly 16 bytes (22 characters and "==").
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
    // Consume Connection nominations before injecting our own HTTPS signal, so
    // a client cannot suppress it by nominating x-forwarded-proto as hop-by-hop.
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
    // The proxy crate has already validated and attached the WebSocket tunnel.
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        response
    } else {
        response.map(without_trailers)
    }
}

// Axum's data stream would also discard trailers, but loses the original size
// hint. Preserve it so Hyper can still frame fixed-size bodies correctly.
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
#[path = "proxy_tests.rs"]
mod tests;
