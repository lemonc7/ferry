use std::{
    borrow::Cow,
    future::poll_fn,
    io,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    pin::Pin,
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

use axum::{
    body::Body,
    http::{Request, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use http_body::Body as _;
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;

use crate::{
    https_config::HttpsConfig,
    proxy::{HttpClient, http_client, validate_upstream},
    traffic::{TrackedIo, Traffic},
};

const MAX_LIST: usize = 256 * 1024;
const MAX_ENTRIES: usize = 10_000;
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
const REFRESH_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
// Allow the scheduled fetch to finish before expiring the previous snapshot.
const MAX_AGE: Duration = REFRESH_INTERVAL.saturating_add(Duration::from_secs(60));

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SecurityConfig {
    pub url: String,
    pub requests_per_second: u32,
    pub connections_per_ip: u32,
    pub max_connections: u32,
}

impl SecurityConfig {
    fn enabled(&self) -> bool {
        !self.url.is_empty()
    }

    pub(crate) fn from_wizard(
        mut read: impl FnMut(&str) -> io::Result<Option<String>>,
    ) -> io::Result<Self> {
        let fields = [
            "wizard_allowlist_url",
            "wizard_requests_per_second",
            "wizard_connections_per_ip",
            "wizard_max_connections",
        ];
        let values = fields
            .map(&mut read)
            .into_iter()
            .collect::<io::Result<Vec<_>>>()?;
        let value = |index: usize| values[index].as_deref().unwrap_or("").trim();
        let number = |index| -> io::Result<u32> {
            let raw = value(index);
            if raw.is_empty() {
                return Ok(0);
            }
            if !raw.bytes().all(|b| b.is_ascii_digit()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "限流和连接上限须为非负整数，0 表示不限。",
                ));
            }
            raw.parse().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "限流或连接上限数值过大。")
            })
        };
        let config = Self {
            url: value(0).into(),
            requests_per_second: number(1)?,
            connections_per_ip: number(2)?,
            max_connections: number(3)?,
        };
        config
            .validate()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
        Ok(config)
    }

    pub(crate) fn validate(&self) -> Result<(), String> {
        if self.requests_per_second > 10_000
            || self.connections_per_ip > 10_000
            || self.max_connections > 100_000
        {
            return Err(
                "每 IP 每秒请求数和连接数最多为 10000，全局连接数最多为 100000；0 表示不限。"
                    .into(),
            );
        }
        if self.url.is_empty() {
            return Ok(());
        }
        let invalid = "请填写有效的 HTTP(S) 白名单地址，不含用户名、密码或片段。";
        let uri: Uri = self.url.parse().map_err(|_| invalid)?;
        let authority = uri.authority().ok_or(invalid)?;
        if self.url.len() > 4096
            || !matches!(uri.scheme_str(), Some("http" | "https"))
            || authority.host().is_empty()
            || authority.as_str().contains('@')
            || self.url.contains(['#', '\\'])
        {
            return Err(invalid.into());
        }
        validate_upstream(&format!(
            "{}://{authority}",
            uri.scheme_str().ok_or(invalid)?
        ))
        .map_err(|_| invalid)?;
        Ok(())
    }
}

struct Snapshot {
    entries: Vec<Network>,
    fetched: Option<Instant>,
    error: Option<String>,
}

pub(crate) struct Security {
    config: SecurityConfig,
    current: RwLock<Snapshot>,
    client: Option<Result<HttpClient, String>>,
    pub(crate) traffic: Arc<Traffic>,
}

impl Security {
    pub(crate) fn open(file: PathBuf) -> Self {
        let loaded = HttpsConfig::open(&file).map(|settings| {
            settings
                .map(|settings| settings.security)
                .unwrap_or_default()
        });
        let (config, error) = match loaded {
            Ok(config) => (config, None),
            Err(_) => {
                tracing::error!(
                    "Unable to load application security settings; proxy access denied until settings are repaired"
                );
                (
                    SecurityConfig::default(),
                    Some("安全配置无法读取或无效，请在飞牛应用设置中重新保存。".into()),
                )
            }
        };
        Self {
            traffic: Arc::new(Traffic::new(config.requests_per_second)),
            client: config
                .enabled()
                .then(|| http_client().map_err(|_| "无法初始化白名单 HTTPS 客户端。".into())),
            config,
            current: RwLock::new(Snapshot {
                entries: vec![],
                fetched: None,
                error,
            }),
        }
    }

    pub(crate) fn status(&self) -> Option<String> {
        let state = self.current.read().expect("security lock poisoned");
        let status = if let Some(error) = &state.error {
            format!("{error} 当前拒绝所有业务访问。")
        } else if !self.config.enabled() {
            return None;
        } else if state.fetched.is_some_and(|time| time.elapsed() < MAX_AGE) {
            format!(
                "已加载 {} 条 IP / CIDR，每天更新一次。",
                state.entries.len()
            )
        } else {
            "白名单尚未加载或已过期，当前拒绝所有业务访问。".into()
        };
        Some(status)
    }

    pub(crate) fn allows(&self, ip: IpAddr) -> bool {
        let state = self.current.read().expect("security lock poisoned");
        state.error.is_none()
            && (!self.config.enabled()
                || (state.fetched.is_some_and(|time| time.elapsed() < MAX_AGE)
                    && state.entries.iter().any(|network| network.contains(ip))))
    }

    pub(crate) fn denial(&self, ip: IpAddr) -> Option<Response> {
        if !self.allows(ip) {
            return Some(
                (
                    StatusCode::FORBIDDEN,
                    [(header::CACHE_CONTROL, "no-store")],
                    "IP access denied",
                )
                    .into_response(),
            );
        }
        if !self.traffic.allow_request(ip) {
            return Some(
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    [
                        (header::CACHE_CONTROL, "no-store"),
                        (header::RETRY_AFTER, "1"),
                    ],
                    "IP request rate exceeded",
                )
                    .into_response(),
            );
        }
        None
    }

    pub(crate) fn track(
        self: &Arc<Self>,
        tcp: TcpStream,
        peer: SocketAddr,
    ) -> Option<TrackedIo<TcpStream>> {
        let guard = self.traffic.acquire(
            peer.ip(),
            self.config.connections_per_ip,
            self.config.max_connections,
        )?;
        Some(TrackedIo::new(tcp, guard))
    }

    pub(crate) async fn run(self: Arc<Self>) {
        if !self.config.enabled() {
            return;
        }
        loop {
            self.refresh().await;
            tokio::time::sleep(REFRESH_INTERVAL).await;
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test(file: PathBuf, config: SecurityConfig) -> Arc<Self> {
        config.validate().unwrap();
        let mut settings = HttpsConfig::new(443, "*.example.test".into()).unwrap();
        settings.security = config;
        settings.save(&file).unwrap();
        Arc::new(Self::open(file))
    }

    async fn refresh(&self) {
        let Some(client) = &self.client else {
            return;
        };
        let result = match client {
            Ok(client) => fetch(client, &self.config.url).await,
            Err(err) => Err(err.clone()),
        };
        let mut state = self.current.write().expect("security lock poisoned");
        match result {
            Ok(entries) => {
                if state.error.is_some() || state.fetched.is_none() {
                    tracing::info!(entries = entries.len(), "IP allowlist loaded");
                }
                state.entries = entries;
                state.fetched = Some(Instant::now());
                state.error = None;
            }
            Err(error) => {
                if state.error.as_ref() != Some(&error) {
                    // Errors are fixed messages: never log the URL or its query tokens.
                    tracing::warn!(%error, "IP allowlist refresh failed; proxy access denied");
                }
                state.entries.clear();
                state.fetched = None;
                state.error = Some(error);
            }
        }
    }
}

async fn fetch(client: &HttpClient, url: &str) -> Result<Vec<Network>, String> {
    tokio::time::timeout(FETCH_TIMEOUT, async {
        let request = Request::builder()
            .uri(url)
            .header(header::ACCEPT, "text/plain, application/json")
            .header(header::ACCEPT_ENCODING, "identity")
            .header(header::USER_AGENT, "Ferry/IP-Allowlist")
            .body(Body::empty())
            .map_err(|_| "白名单地址无效。")?;
        // Hyper does not follow redirects or use ambient proxy credentials.
        let response = client
            .request(request)
            .await
            .map_err(|_| "白名单连接失败。")?;
        if response.status() != StatusCode::OK {
            return Err("白名单必须返回 HTTP 200，且不允许重定向。".into());
        }
        if response
            .headers()
            .get(header::CONTENT_ENCODING)
            .is_some_and(|v| v != "identity")
        {
            return Err("白名单不支持压缩响应。".into());
        }
        let mut body = response.into_body();
        let mut bytes = Vec::new();
        while let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
            let frame = frame.map_err(|_| "白名单响应未完整读取。")?;
            if let Ok(data) = frame.into_data() {
                if bytes.len() + data.len() > MAX_LIST {
                    return Err("白名单超过 256 KiB。".into());
                }
                bytes.extend_from_slice(&data);
            }
        }
        parse_list(&bytes)
    })
    .await
    .map_err(|_| "白名单请求超过 10 秒。".to_string())?
}

#[derive(Clone, Debug)]
struct Network {
    ip: IpAddr,
    prefix: u8,
}

pub(crate) fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(ip) => ip
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(ip)),
        _ => ip,
    }
}

impl Network {
    fn parse(value: &str) -> Result<Self, String> {
        let (address, prefix) = value
            .split_once('/')
            .map_or((value, None), |(ip, p)| (ip, Some(p)));
        let ip: IpAddr = address.parse().map_err(|_| "白名单含无效 IP / CIDR。")?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let mut prefix = match prefix {
            Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
                p.parse::<u8>().map_err(|_| "白名单 CIDR 前缀无效。")?
            }
            Some(_) => return Err("白名单 CIDR 前缀无效。".into()),
            None => max,
        };
        if prefix > max {
            return Err("白名单 CIDR 前缀无效。".into());
        }
        let normalized = normalize(ip);
        if normalized.is_ipv4() && ip.is_ipv6() {
            if prefix < 96 {
                return Err("IPv4 映射地址的前缀须至少为 96。".into());
            }
            prefix -= 96;
        }
        Ok(Self {
            ip: normalized,
            prefix,
        })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (self.ip, normalize(ip)) {
            (IpAddr::V4(network), IpAddr::V4(ip)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(network) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(network), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(network) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

fn parse_list(bytes: &[u8]) -> Result<Vec<Network>, String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| "白名单须为 UTF-8 文本或 JSON 字符串数组。")?
        .trim();
    let values: Vec<String> = if text.starts_with('[') {
        serde_json::from_str(text).map_err(|_| "白名单 JSON 须为 IP / CIDR 字符串数组。")?
    } else {
        text.lines()
            .map(|line| line.split('#').next().unwrap_or("").trim())
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect()
    };
    if values.len() > MAX_ENTRIES {
        return Err("白名单超过 10000 条。".into());
    }
    // Empty lists deliberately allow nobody; a single invalid entry rejects the whole response.
    values
        .iter()
        .map(|value| Network::parse(value.trim()))
        .collect()
}

// Inspect decoded copies only. Never normalize the URI sent to the upstream.
pub(crate) fn safe_path(path: &str) -> bool {
    let mut bytes = Cow::Borrowed(path.as_bytes());
    for round in 0..=8 {
        if bytes.starts_with(b"//")
            || bytes.iter().any(|b| *b == b'\\' || *b < 32 || *b == 127)
            || bytes.split(|b| *b == b'/').any(|segment| {
                let segment = segment.split(|b| *b == b';').next().unwrap_or_default();
                let segment = segment.trim_ascii_end();
                segment == b"." || segment == b".."
            })
        {
            return false;
        }
        if !bytes.contains(&b'%') {
            return true;
        }
        let mut decoded = Vec::with_capacity(bytes.len());
        let mut i = 0;
        let mut changed = false;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                let pair = bytes.get(i + 1..i + 3).and_then(|p| {
                    Some(
                        (char::from(p[0]).to_digit(16)? * 16 + char::from(p[1]).to_digit(16)?)
                            as u8,
                    )
                });
                if let Some(byte) = pair {
                    decoded.push(byte);
                    i += 3;
                    changed = true;
                    continue;
                } else if round == 0 {
                    return false;
                }
            }
            decoded.push(bytes[i]);
            i += 1;
        }
        if !changed {
            return true;
        }
        bytes = Cow::Owned(decoded);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, extract::Request as AxumRequest, response::Redirect, routing::get};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::{net::TcpListener, task::JoinHandle};

    struct Source {
        url: String,
        task: JoinHandle<()>,
    }

    impl Source {
        async fn start(router: Router) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
            Self { url, task }
        }
    }

    impl Drop for Source {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }
    fn config(url: String) -> SecurityConfig {
        SecurityConfig {
            url,
            ..SecurityConfig::default()
        }
    }

    #[test]
    fn rejects_traversal_encodings_without_rewriting_legitimate_paths_or_queries() {
        for path in [
            "/../etc/passwd",
            "/a/./b",
            "/a/%2e%2E/b",
            "/a%2f..%2fb",
            "/%252e%252e/etc/passwd",
            "/%25252e%25252e/secret",
            "/a/..;x/b",
            "/a/.%2e%3bx/b",
            "/a/..%20/b",
            "/a\\..\\b",
            "/a%5cb",
            "/a%255Cb",
            "/a%00b",
            "/a%0db",
            "/a%7fb",
            "/%2felsewhere",
            "/%252felsewhere",
            "/bad%",
            "/bad%2",
            "/bad%GG",
            "//evil.example",
        ] {
            assert!(!safe_path(path), "accepted {path}");
            let uri: Uri = path.parse().unwrap();
            assert!(!crate::proxy::is_origin_target(&uri), "accepted URI {path}");
        }
        for target in [
            "/",
            "/a..b/.well-known/test",
            "/web/a%20b/item%2F1?q=%2f+%5C&x=&x=b",
            "/100%25",
            "/%E4%B8%AD%E6%96%87",
            "/items?redirect=../foo&file=%00",
        ] {
            let uri: Uri = target.parse().unwrap();
            assert!(crate::proxy::is_origin_target(&uri), "rejected {target}");
            assert_eq!(uri.path_and_query().unwrap().as_str(), target);
        }
        // Excessively nested percent encodings are rejected even without traversal.
        let mut nested = "%2e%2e".to_string();
        for _ in 0..12 {
            nested = nested.replace('%', "%25");
        }
        assert!(!safe_path(&format!("/{nested}/secret")));
    }

    #[test]
    fn parses_text_and_json_with_precise_cidr_and_mapped_ipv4_matching() {
        for bytes in [
            b"# trusted clients\n192.0.2.10\r\n198.51.100.0/24 # office\n2001:db8::/32\n"
                .as_slice(),
            br#"["192.0.2.10", "198.51.100.0/24", "2001:db8::/32"]"#,
        ] {
            let entries = parse_list(bytes).unwrap();
            for allowed in [
                "192.0.2.10",
                "198.51.100.0",
                "198.51.100.255",
                "2001:db8::1",
                "::ffff:192.0.2.10",
            ] {
                assert!(entries.iter().any(|n| n.contains(ip(allowed))), "{allowed}");
            }
            for denied in ["192.0.2.11", "198.51.101.0", "2001:db9::1", "::1"] {
                assert!(!entries.iter().any(|n| n.contains(ip(denied))), "{denied}");
            }
        }
        assert!(
            Network::parse("0.0.0.0/0")
                .unwrap()
                .contains(ip("203.0.113.1"))
        );
        assert!(Network::parse("::/0").unwrap().contains(ip("2001:db8::1")));
        assert!(
            Network::parse("::ffff:192.0.2.0/120")
                .unwrap()
                .contains(ip("192.0.2.1"))
        );
        assert!(parse_list(b"[]").unwrap().is_empty());
        assert!(parse_list(b"# none\n").unwrap().is_empty());
        for bad in [
            b"192.0.2.1\nnot-an-ip".as_slice(),
            b"[1]",
            b"{\"ips\":[]}",
            b"null",
            b"192.0.2.1/33",
            b"::1/129",
            b"::ffff:192.0.2.1/95",
            b"192.0.2.1/-1",
            b"192.0.2.1/",
            b"\xff",
        ] {
            assert!(parse_list(bad).is_err(), "{bad:?}");
        }
        assert!(parse_list("192.0.2.1\n".repeat(MAX_ENTRIES + 1).as_bytes()).is_err());
    }

    #[test]
    fn source_url_rejects_unsafe_protocols_credentials_fragments_and_ports() {
        for url in [
            "",
            "https://example.com/list?token=secret",
            "http://127.0.0.1:8080/list",
            "http://[::1]/list",
        ] {
            assert!(config(url.into()).validate().is_ok(), "{url}");
        }
        for url in [
            "file:///etc/passwd",
            "ftp://example.com",
            "//example.com/list",
            "https://u:p@example.com/list",
            "https://example.com/list#fragment",
            "http://example.com:",
            "http://example.com:abc",
            "http://example.com:0",
            "http://example.com:65536",
            "http://example.com/\\list",
        ] {
            assert!(config(url.into()).validate().is_err(), "accepted {url}");
        }
    }

    #[test]
    fn wizard_values_make_the_allowlist_optional_and_validate_all_limits_before_saving() {
        fn wizard(values: &[(&str, &str)]) -> io::Result<SecurityConfig> {
            SecurityConfig::from_wizard(|name| {
                Ok(values
                    .iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| (*value).into()))
            })
        }
        assert!(!wizard(&[]).unwrap().enabled());
        let off = wizard(&[
            ("wizard_requests_per_second", "20"),
            ("wizard_connections_per_ip", "30"),
            ("wizard_max_connections", "1000"),
        ])
        .unwrap();
        assert!(!off.enabled());
        assert!(off.url.is_empty());
        assert_eq!(off.requests_per_second, 20);
        assert_eq!(off.connections_per_ip, 30);
        assert_eq!(off.max_connections, 1000);
        let on = wizard(&[(
            "wizard_allowlist_url",
            " https://example.com/list?token=abc ",
        )])
        .unwrap();
        assert!(on.enabled());
        assert_eq!(on.url, "https://example.com/list?token=abc");
        assert_eq!(on.max_connections, 0);
        let blank = wizard(&[
            ("wizard_allowlist_url", "  "),
            ("wizard_requests_per_second", ""),
        ])
        .unwrap();
        assert!(!blank.enabled());
        assert_eq!(blank.requests_per_second, 0);
        for (field, value) in [
            ("wizard_allowlist_url", "file:///etc/passwd"),
            (
                "wizard_allowlist_url",
                "https://user:secret@example.com/list",
            ),
            ("wizard_requests_per_second", "10001"),
            ("wizard_connections_per_ip", "10001"),
            ("wizard_max_connections", "100001"),
            ("wizard_requests_per_second", "-1"),
            ("wizard_requests_per_second", "+1"),
            ("wizard_requests_per_second", "1.5"),
            ("wizard_max_connections", "99999999999999999999999999"),
        ] {
            assert!(
                wizard(&[(field, value)]).is_err(),
                "{field} accepted {value}"
            );
        }
    }

    #[tokio::test]
    async fn corrupted_settings_fail_closed_and_can_be_repaired_without_overwriting_on_open() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("https.json");
        let fresh = Security::open(file.clone());
        assert!(fresh.allows(ip("192.0.2.1")));
        for bad in [
            "{",
            "null",
            "{}",
            r#"{"enabled":false,"url":"","unknown":true}"#,
        ] {
            std::fs::write(&file, bad).unwrap();
            let security = Arc::new(Security::open(file.clone()));
            assert!(!security.allows(ip("192.0.2.1")));
            assert_eq!(std::fs::read_to_string(&file).unwrap(), bad);
            let restarted = Security::for_test(file.clone(), SecurityConfig::default());
            assert!(restarted.allows(ip("192.0.2.1")));
            assert!(!security.allows(ip("192.0.2.1")));
        }
    }

    #[tokio::test]
    async fn fetch_validates_whole_response_status_encoding_and_size() {
        let source = Source::start(
            Router::new()
                .route(
                    "/text",
                    get(|req: AxumRequest| async move {
                        assert_eq!(req.method(), "GET");
                        assert_eq!(req.headers()[header::ACCEPT_ENCODING], "identity");
                        assert!(!req.headers().contains_key(header::AUTHORIZATION));
                        "192.0.2.1\n"
                    }),
                )
                .route("/json", get(|| async { r#"["2001:db8::1"]"# }))
                .route("/bad", get(|| async { "192.0.2.1\nbad" }))
                .route("/redirect", get(|| async { Redirect::temporary("/text") }))
                .route("/status", get(|| async { StatusCode::NO_CONTENT }))
                .route(
                    "/compressed",
                    get(|| async { ([(header::CONTENT_ENCODING, "gzip")], "192.0.2.1") }),
                )
                .route("/large", get(|| async { " ".repeat(MAX_LIST + 1) })),
        )
        .await;
        let client = http_client().unwrap();
        for path in ["/text", "/json"] {
            assert_eq!(
                fetch(&client, &format!("{}{path}", source.url))
                    .await
                    .unwrap()
                    .len(),
                1
            );
        }
        for path in ["/bad", "/redirect", "/status", "/compressed", "/large"] {
            assert!(
                fetch(&client, &format!("{}{path}", source.url))
                    .await
                    .is_err(),
                "{path}"
            );
        }
    }

    #[tokio::test]
    async fn total_timeout_covers_stalled_response_body() {
        let source = Source::start(Router::new().fallback(|| async {
            Body::from_stream(futures_util::stream::pending::<
                Result<axum::body::Bytes, io::Error>,
            >())
        }))
        .await;
        let err = fetch(&http_client().unwrap(), &source.url)
            .await
            .unwrap_err();
        assert!(err.contains("10 秒"));
    }

    #[tokio::test]
    async fn refresh_failure_expiry_source_change_and_restart_never_open_access() {
        let dir = tempfile::tempdir().unwrap();
        let mode = Arc::new(AtomicUsize::new(0));
        let handler_mode = Arc::clone(&mode);
        let source = Source::start(Router::new().fallback(move || {
            let mode = Arc::clone(&handler_mode);
            async move {
                if mode.load(Ordering::SeqCst) == 0 {
                    "192.0.2.1"
                } else {
                    "invalid"
                }
            }
        }))
        .await;
        let file = dir.path().join("https.json");
        let security = Security::for_test(file.clone(), config(source.url.clone()));
        assert!(!security.allows(ip("192.0.2.1")));
        security.refresh().await;
        assert!(security.allows(ip("192.0.2.1")));
        assert!(!security.allows(ip("192.0.2.2")));
        security.current.write().unwrap().fetched =
            Some(Instant::now() - Duration::from_secs(12 * 60 * 60));
        assert!(security.allows(ip("192.0.2.1")));
        security.current.write().unwrap().fetched = Some(Instant::now() - MAX_AGE);
        assert!(!security.allows(ip("192.0.2.1")));
        security.refresh().await;
        mode.store(1, Ordering::SeqCst);
        security.refresh().await;
        assert!(!security.allows(ip("192.0.2.1")));
        mode.store(0, Ordering::SeqCst);
        security.refresh().await;
        assert!(security.allows(ip("192.0.2.1")));
        assert!(!Security::open(file.clone()).allows(ip("192.0.2.1")));
        let restarted = Security::for_test(file, config(format!("{}/new", source.url)));
        assert!(!restarted.allows(ip("192.0.2.1")));
    }

    #[tokio::test]
    async fn background_worker_downloads_on_start_and_does_not_write_configuration() {
        let dir = tempfile::tempdir().unwrap();
        let source = Source::start(Router::new().fallback(|| async { "192.0.2.1" })).await;
        let file = dir.path().join("https.json");
        let security = Security::for_test(file.clone(), config(source.url.clone()));
        let original = std::fs::read(&file).unwrap();
        let worker = tokio::spawn(Arc::clone(&security).run());
        tokio::time::timeout(Duration::from_secs(3), async {
            while !security.allows(ip("192.0.2.1")) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), original);
        worker.abort();
    }

    #[tokio::test]
    async fn all_data_entries_check_socket_ip_despite_spoofed_headers() {
        use crate::{
            DataState,
            proxy::ProxyEngine,
            store::{Rule, Store},
            tls::DataConnection,
        };
        use axum::extract::ConnectInfo;
        use std::net::SocketAddr;
        use tower::ServiceExt;
        let dir = tempfile::tempdir().unwrap();
        let source = Source::start(
            Router::new()
                .route("/list", get(|| async { "192.0.2.1" }))
                .fallback(|| async { "backend" }),
        )
        .await;
        let security = Security::for_test(
            dir.path().join("https.json"),
            config(format!("{}/list", source.url)),
        );
        security.refresh().await;
        let store = Arc::new(
            Store::open(dir.path().join("rules.json"), ProxyEngine::new().unwrap()).unwrap(),
        );
        store
            .replace(
                vec![Rule {
                    name: "Test".into(),
                    host: "test.example.com".into(),
                    upstream: source.url.clone(),
                    enabled: true,
                }],
                "0",
            )
            .await
            .unwrap();
        let state = DataState {
            store,
            port: 9443,
            security,
        };
        for (tls, allowed_status) in [
            (true, StatusCode::OK),
            (false, StatusCode::TEMPORARY_REDIRECT),
        ] {
            let router = crate::proxy_app(state.clone());
            for (peer_ip, claimed_ip, status) in [
                ("192.0.2.1", "192.0.2.2", allowed_status),
                ("192.0.2.2", "192.0.2.1", StatusCode::FORBIDDEN),
            ] {
                let peer: SocketAddr = format!("{peer_ip}:1234").parse().unwrap();
                let response = router
                    .clone()
                    .oneshot(
                        Request::builder()
                            .uri("/ok")
                            .header(header::HOST, "test.example.com")
                            .header("x-forwarded-for", claimed_ip)
                            .header("x-real-ip", claimed_ip)
                            .header("forwarded", format!("for={claimed_ip}"))
                            .extension(ConnectInfo(DataConnection {
                                peer,
                                server_name: tls.then(|| "test.example.com".into()),
                                meter: None,
                            }))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(response.status(), status);
                if status == StatusCode::FORBIDDEN {
                    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
                }
            }
            let peer: SocketAddr = "192.0.2.1:1234".parse().unwrap();
            for target in ["/../etc/passwd", "/%252e%252e/secret", "/a%5cb", "/a%00b"] {
                let response = router
                    .clone()
                    .oneshot(
                        Request::builder()
                            .uri(target)
                            .header(header::HOST, "test.example.com")
                            .extension(ConnectInfo(DataConnection {
                                peer,
                                server_name: tls.then(|| "test.example.com".into()),
                                meter: None,
                            }))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{target}");
            }
        }
    }
}
