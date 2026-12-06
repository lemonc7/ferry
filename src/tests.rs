use super::*;
use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
    response::Response,
};
use tower::ServiceExt;

fn state(dir: &std::path::Path) -> AppState {
    let engine = proxy::ProxyEngine::new().unwrap();
    AppState {
        store: Ok(Arc::new(
            store::Store::open(dir.join("rules.json"), engine).unwrap(),
        )),
        csrf_key: [12; 32],
        https: HttpsStatus::Disabled,
        security: Arc::new(security::Security::open(dir.join("https.json"))),
    }
}

fn admin_request(path: &str) -> axum::http::request::Builder {
    Request::builder()
        .uri(path)
        .header("x-trim-userid", "1000")
        .header("x-trim-isadmin", "true")
}

#[tokio::test]
async fn administrator_is_required_on_all_mounted_routes() {
    let dir = tempfile::tempdir().unwrap();
    let router = app(state(dir.path()));
    for (method, path) in [
        ("GET", "/app/ferry/"),
        ("GET", "/app/ferry/assets/app.css"),
        ("GET", "/app/ferry/assets/icon.png"),
        ("GET", "/app/ferry/assets/app.js"),
        ("POST", "/app/ferry/manage"),
        ("GET", "/app/ferry/traffic"),
    ] {
        for identity in [None, Some("false"), Some("true,false")] {
            let mut request = Request::builder().method(method).uri(path);
            if let Some(value) = identity {
                request = request
                    .header("x-trim-userid", "1000")
                    .header("x-trim-isadmin", value);
            }
            assert_eq!(
                router
                    .clone()
                    .oneshot(request.body(Body::empty()).unwrap())
                    .await
                    .unwrap()
                    .status(),
                StatusCode::FORBIDDEN,
                "{method} {path}"
            );
        }
    }
}

#[tokio::test]
async fn dashboard_has_no_security_editor_and_no_security_write_endpoint() {
    let dir = tempfile::tempdir().unwrap();
    let config_file = dir.path().join("https.json");
    security::Security::for_test(config_file.clone(), security::SecurityConfig::default());
    let original = std::fs::read(&config_file).unwrap();
    let mut state = state(dir.path());
    state.store = Err("规则损坏".into());
    let router = app(state);
    let html = dashboard(&router, "/app/ferry/?settings=1").await;
    for removed in [
        "security-title",
        "security-form",
        "name=\"url\"",
        "?settings=1",
    ] {
        assert!(!html.contains(removed), "{removed}");
    }
    assert!(!html.contains("traffic-panel"));
    let response = router
        .oneshot(
            admin_request("/app/ferry/security")
                .method("POST")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("enabled=1&url=https://example.com/list"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(std::fs::read(&config_file).unwrap(), original);
}

#[tokio::test]
async fn request_rate_is_shared_across_hosts_and_uses_the_socket_ip_on_every_entry() {
    let dir = tempfile::tempdir().unwrap();
    security::Security::for_test(
        dir.path().join("https.json"),
        security::SecurityConfig {
            requests_per_second: 1,
            ..Default::default()
        },
    );
    let management = state(dir.path());
    let state = DataState {
        store: management.store.as_ref().unwrap().clone(),
        port: 443,
        security: management.security.clone(),
    };
    for (index, tls) in [true, false].into_iter().enumerate() {
        let router = proxy_app(state.clone());
        let peer: SocketAddr = format!("192.0.2.{}:1234", index + 1).parse().unwrap();
        for (host, expected) in [
            ("test.example.com", StatusCode::NOT_FOUND),
            ("other.example.com", StatusCode::TOO_MANY_REQUESTS),
        ] {
            let response = router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/")
                        .header(header::HOST, host)
                        .header("x-forwarded-for", "198.51.100.1")
                        .header("x-real-ip", "198.51.100.1")
                        .extension(ConnectInfo(tls::DataConnection {
                            peer,
                            server_name: tls.then(|| host.into()),
                            meter: None,
                        }))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), expected);
            if expected == StatusCode::TOO_MANY_REQUESTS {
                assert_eq!(response.headers()[header::RETRY_AFTER], "1");
                assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            }
        }
    }
    // Exhausted business quotas never restrict the administrator routes.
    assert_eq!(
        app(management)
            .oneshot(
                admin_request("/app/ferry/traffic")
                    .body(Body::empty())
                    .unwrap()
            )
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn actual_tcp_connections_are_limited_counted_and_released_and_traffic_excludes_management() {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
    };
    async fn wait_connections(security: &security::Security, count: usize) {
        tokio::time::timeout(Duration::from_secs(3), async {
            while security.traffic.connections() != count {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
    }
    let dir = tempfile::tempdir().unwrap();
    security::Security::for_test(
        dir.path().join("https.json"),
        security::SecurityConfig {
            connections_per_ip: 1,
            ..Default::default()
        },
    );
    let management = state(dir.path());
    let security = management.security.clone();
    let store = management.store.as_ref().unwrap().clone();
    store
        .replace(
            vec![
                store::Rule {
                    name: "Test".into(),
                    host: "test.example.com".into(),
                    upstream: "http://127.0.0.1:1".into(),
                    enabled: true,
                },
                store::Rule {
                    name: "Second".into(),
                    host: "second.example.com".into(),
                    upstream: "http://127.0.0.1:1".into(),
                    enabled: true,
                },
            ],
            "0",
        )
        .await
        .unwrap();
    let listener = traffic::HttpListener {
        tcp: TcpListener::bind("127.0.0.1:0").await.unwrap(),
        security: security.clone(),
    };
    let addr = listener.local_addr().unwrap();
    let state = DataState {
        store: store.clone(),
        port: 443,
        security: security.clone(),
    };
    let task = tokio::spawn(async move {
        axum::serve(
            listener,
            proxy_app(state).into_make_service_with_connect_info::<tls::DataConnection>(),
        )
        .await
        .unwrap();
    });
    let first = TcpStream::connect(addr).await.unwrap();
    wait_connections(&security, 1).await;
    let mut refused = TcpStream::connect(addr).await.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(3), refused.read(&mut [0; 1]))
        .await
        .unwrap();
    assert!(matches!(result, Ok(0)) || result.is_err());
    assert_eq!(security.traffic.connections(), 1);
    drop(first);
    wait_connections(&security, 0).await;

    let mut client = TcpStream::connect(addr).await.unwrap();
    let request = b"GET /ok HTTP/1.1\r\nHost: test.example.com\r\n\r\n";
    client.write_all(request).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(response.starts_with(b"HTTP/1.1 307"));
    wait_connections(&security, 0).await;
    let stats = store.service_stats()["test.example.com"];
    assert_eq!(stats.uploaded, request.len() as u64);
    assert_eq!(stats.downloaded, response.len() as u64);
    assert_eq!(store.service_stats()["second.example.com"].uploaded, 0);
    let mut second = TcpStream::connect(addr).await.unwrap();
    let request = b"GET /second?q=1 HTTP/1.1\r\nHost: second.example.com\r\n\r\n";
    second.write_all(request).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), second.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    wait_connections(&security, 0).await;
    assert_eq!(
        store.service_stats()["second.example.com"].uploaded,
        request.len() as u64
    );
    assert_eq!(
        store.service_stats()["second.example.com"].downloaded,
        response.len() as u64
    );
    assert_eq!(
        store.service_stats()["test.example.com"].uploaded,
        stats.uploaded
    );
    assert_eq!(
        store.service_stats()["test.example.com"].downloaded,
        stats.downloaded
    );

    let router = app(management);
    let response = router
        .clone()
        .oneshot(
            admin_request("/app/ferry/traffic")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert!(
        response.headers()[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("application/json")
    );
    let json: serde_json::Value = serde_json::from_str(&read_html(response).await).unwrap();
    assert_eq!(json["services"]["test.example.com"]["connections"], 0);
    assert_eq!(
        json["services"]["test.example.com"]["uploaded"],
        traffic::format_bytes(stats.uploaded)
    );
    assert_eq!(
        json["services"]["test.example.com"]["downloaded"],
        traffic::format_bytes(stats.downloaded)
    );
    let html = dashboard(&router, "/app/ferry/").await;
    assert!(html.contains("data-traffic-connections"));
    assert!(html.contains("累计上传"));
    assert!(!html.contains("traffic-note"));
    assert_eq!(
        store.service_stats()["test.example.com"].uploaded,
        stats.uploaded
    );
    assert_eq!(
        store.service_stats()["test.example.com"].downloaded,
        stats.downloaded
    );
    task.abort();
}

#[tokio::test]
async fn management_router_has_no_data_routes_or_legacy_rules_api() {
    let dir = tempfile::tempdir().unwrap();
    let state = state(dir.path());
    let (_, revision) = state.store.as_ref().unwrap().snapshot();
    state
        .store
        .as_ref()
        .unwrap()
        .replace(
            vec![store::Rule {
                name: "Local".into(),
                host: "local.example.com".into(),
                upstream: "http://localhost:8080".into(),
                enabled: true,
            }],
            &revision,
        )
        .await
        .unwrap();
    assert!(
        state
            .store
            .as_ref()
            .unwrap()
            .route("local.example.com")
            .is_some()
    );
    let router = app(state);
    for path in [
        "/",
        "/p/local",
        "/app/ferry/p/local",
        "/app/ferry/p/local/",
        "/app/ferry/p/local/path",
        "/app/ferry/api/rules",
        "/app/ferry/https",
    ] {
        let response = router
            .clone()
            .oneshot(
                admin_request(path)
                    .header(header::HOST, "local.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    }
}

#[tokio::test]
async fn service_list_shows_statistics_below_the_service_name_with_only_four_columns() {
    let dir = tempfile::tempdir().unwrap();
    let mut state = state(dir.path());
    state.https = HttpsStatus::Listening("0.0.0.0:443".parse().unwrap());
    state
        .store
        .as_ref()
        .unwrap()
        .replace(
            vec![store::Rule {
                name: "Media".into(),
                host: "media.example.com".into(),
                upstream: "http://127.0.0.1:8096".into(),
                enabled: true,
            }],
            "0",
        )
        .await
        .unwrap();
    let router = app(state);
    let html = dashboard(&router, "/app/ferry/").await;
    assert!(html.contains("<title>Ferry</title>"));
    assert!(!html.contains("id=\"https-form\""));
    assert!(!html.contains("HTTPS 端口"));
    assert!(!html.contains("飞牛系统证书"));
    let removed = router
        .clone()
        .oneshot(
            admin_request("/app/ferry/https")
                .method("POST")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(removed.status(), StatusCode::NOT_FOUND);
    assert_eq!(html.matches("scope=\"col\"").count(), 4);
    assert!(html.contains("role=\"switch\""));
    assert!(html.contains("aria-checked=\"true\""));
    assert!(html.contains("?edit=media.example.com"));
    for removed in [
        "运行中",
        "自动跳转",
        "app-footer",
        "class=\"tabs\"",
        "lemonc7",
        "role=\"status\"",
        "message success",
    ] {
        assert!(!html.contains(removed), "unexpected {removed}");
    }
}

#[tokio::test]
async fn dashboard_crud_validates_csrf_hosts_and_stale_revisions_without_javascript() {
    let dir = tempfile::tempdir().unwrap();
    let state = state(dir.path());
    let router = app(state.clone());
    let html = dashboard(&router, "/app/ferry/?new=1").await;
    assert!(html.contains("<dialog open"));
    let token = field(&html, "csrf");
    let revision = field(&html, "revision");
    let save = |csrf: &str, revision: &str, original: &str, host: &str| {
        format!(
            "action=save&csrf={csrf}&revision={revision}&original={original}&name=Local&host={host}&upstream=http%3A%2F%2Flocalhost%3A8080&enabled=1"
        )
    };
    let response = submit(
        &router,
        save("malformed", revision, "", "local.example.com"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = submit(&router, save(token, revision, "", "bad-host!")).await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let response = submit(&router, save(token, revision, "", "+Local.Example.COM+")).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/app/ferry/");
    assert!(
        state
            .store
            .as_ref()
            .unwrap()
            .route("local.example.com")
            .is_some()
    );

    let response = submit(&router, save(token, revision, "", "stale.example.com")).await;
    assert_eq!(response.status(), StatusCode::PRECONDITION_FAILED);
    let stale = read_html(response).await;
    assert!(stale.contains("<fieldset disabled"));
    assert!(stale.contains("stale.example.com"));
    assert!(
        state
            .store
            .as_ref()
            .unwrap()
            .route("stale.example.com")
            .is_none()
    );

    let html = dashboard(&router, "/app/ferry/?edit=local.example.com").await;
    assert!(!html.contains("href=\"https://local.example.com/\""));
    assert!(!html.contains("/app/ferry/p/"));
    let revision = field(&html, "revision");
    let original = field(&html, "original");
    assert_eq!(original, "local.example.com");
    let response = submit(&router, save(token, revision, "", "LOCAL.EXAMPLE.COM")).await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let response = submit(&router, save(token, revision, original, "new.example.com")).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/app/ferry/");
    assert!(
        state
            .store
            .as_ref()
            .unwrap()
            .route("local.example.com")
            .is_none()
    );
    assert!(
        state
            .store
            .as_ref()
            .unwrap()
            .route("new.example.com")
            .is_some()
    );

    let html = dashboard(&router, "/app/ferry/").await;
    let revision = field(&html, "revision");
    let response = submit(
        &router,
        format!("action=toggle&csrf={token}&revision={revision}&original=new.example.com"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(!state.store.as_ref().unwrap().snapshot().0[0].enabled);
    assert!(
        state
            .store
            .as_ref()
            .unwrap()
            .route("new.example.com")
            .is_none()
    );

    let html = dashboard(&router, "/app/ferry/?remove=new.example.com").await;
    let revision = field(&html, "revision");
    let original = field(&html, "original");
    let response = submit(
        &router,
        format!("action=remove&csrf={token}&revision={revision}&original={original}"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(state.store.as_ref().unwrap().snapshot().0.is_empty());
}

#[tokio::test]
async fn partial_toggle_returns_updated_html_without_redirect_and_keeps_csrf_and_revision_checks() {
    let dir = tempfile::tempdir().unwrap();
    let mut state = state(dir.path());
    state.https = HttpsStatus::Listening("0.0.0.0:443".parse().unwrap());
    let store = state.store.as_ref().unwrap().clone();
    store
        .replace(
            vec![store::Rule {
                name: "Media".into(),
                host: "media.example.com".into(),
                upstream: "http://localhost:8096".into(),
                enabled: true,
            }],
            "0",
        )
        .await
        .unwrap();
    let router = app(state);
    let html = dashboard(&router, "/app/ferry/").await;
    let token = field(&html, "csrf");
    let revision = field(&html, "revision");
    let post = |csrf: &str, revision: &str| {
        router.clone().oneshot(
            admin_request("/app/ferry/manage")
                .method("POST")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("x-ferry-partial", "1")
                .body(Body::from(format!(
                    "action=toggle&csrf={csrf}&revision={revision}&original=media.example.com"
                )))
                .unwrap(),
        )
    };
    assert_eq!(
        post("invalid", revision).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    assert!(store.snapshot().0[0].enabled);
    let response = post(token, revision).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!response.headers().contains_key(header::LOCATION));
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let updated = read_html(response).await;
    assert!(updated.contains("aria-checked=\"false\""));
    assert!(!updated.contains("href=\"https://media.example.com/\""));
    assert_eq!(field(&updated, "revision"), "2");
    let conflict = post(token, revision).await.unwrap();
    assert_eq!(conflict.status(), StatusCode::PRECONDITION_FAILED);
    let conflict = read_html(conflict).await;
    assert!(conflict.contains("data-rule-error"));
    assert!(!store.snapshot().0[0].enabled);
    let response = post(token, "2").await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let enabled = read_html(response).await;
    assert!(enabled.contains("aria-checked=\"true\""));
    assert!(enabled.contains("href=\"https://media.example.com/\""));
    assert_eq!(field(&enabled, "revision"), "3");
}

#[tokio::test]
async fn partial_save_and_remove_render_results_and_preserve_invalid_or_stale_drafts() {
    let dir = tempfile::tempdir().unwrap();
    let state = state(dir.path());
    let store = state.store.as_ref().unwrap().clone();
    let router = app(state);
    let html = dashboard(&router, "/app/ferry/?new=1").await;
    let token = field(&html, "csrf");
    let post = |body: String| {
        router.clone().oneshot(
            admin_request("/app/ferry/manage")
                .method("POST")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("x-ferry-partial", "1")
                .body(Body::from(body))
                .unwrap(),
        )
    };
    let save = |revision: &str, original: &str, name: &str, host: &str| {
        format!(
            "action=save&csrf={token}&revision={revision}&original={original}&name={name}&host={host}&upstream=http%3A%2F%2Flocalhost%3A8080&enabled=1"
        )
    };
    let invalid = post(save("0", "", "Draft", "invalid!")).await.unwrap();
    assert_eq!(invalid.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let invalid = read_html(invalid).await;
    assert!(invalid.contains("<dialog open"));
    assert!(invalid.contains("value=\"Draft\""));
    assert!(!invalid.contains("<fieldset disabled"));
    assert!(store.snapshot().0.is_empty());

    let created = post(save("0", "", "Local", "local.example.com"))
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::OK);
    assert!(!created.headers().contains_key(header::LOCATION));
    assert_eq!(created.headers()[header::CACHE_CONTROL], "no-store");
    let created = read_html(created).await;
    assert!(created.contains("data-home=\"/app/ferry/\""));
    assert!(!created.contains("<dialog"));
    assert_eq!(field(&created, "revision"), "1");

    let edited = post(save("1", "local.example.com", "Renamed", "new.example.com"))
        .await
        .unwrap();
    assert_eq!(edited.status(), StatusCode::OK);
    assert!(!edited.headers().contains_key(header::LOCATION));
    let edited = read_html(edited).await;
    assert!(edited.contains(">Renamed</a>"));
    assert_eq!(store.snapshot().0[0].host, "new.example.com");

    let stale = post(save(
        "1",
        "local.example.com",
        "Old+draft",
        "old.example.com",
    ))
    .await
    .unwrap();
    assert_eq!(stale.status(), StatusCode::PRECONDITION_FAILED);
    let stale = read_html(stale).await;
    assert!(stale.contains("value=\"Old draft\""));
    assert!(stale.contains("<fieldset disabled"));
    assert!(!stale.contains("value=\"save\""));
    assert_eq!(store.snapshot().0[0].name, "Renamed");

    let stale = post(format!(
        "action=remove&csrf={token}&revision=1&original=new.example.com"
    ))
    .await
    .unwrap();
    assert_eq!(stale.status(), StatusCode::PRECONDITION_FAILED);
    assert_eq!(store.snapshot().0.len(), 1);
    let removed = post(format!(
        "action=remove&csrf={token}&revision=2&original=new.example.com"
    ))
    .await
    .unwrap();
    assert_eq!(removed.status(), StatusCode::OK);
    assert!(!removed.headers().contains_key(header::LOCATION));
    assert!(read_html(removed).await.contains("暂无服务"));
    assert!(store.snapshot().0.is_empty());
}

#[tokio::test]
async fn redirects_use_one_configured_port_for_all_enabled_hosts() {
    let dir = tempfile::tempdir().unwrap();
    let store = state(dir.path()).store.unwrap();
    store
        .replace(
            vec![
                store::Rule {
                    name: "Media".into(),
                    host: "media.example.com".into(),
                    upstream: "http://127.0.0.1:222".into(),
                    enabled: true,
                },
                store::Rule {
                    name: "Photos".into(),
                    host: "photos.example.com".into(),
                    upstream: "http://127.0.0.1:333".into(),
                    enabled: true,
                },
                store::Rule {
                    name: "Off".into(),
                    host: "off.example.com".into(),
                    upstream: "http://127.0.0.1:9".into(),
                    enabled: false,
                },
            ],
            "0",
        )
        .await
        .unwrap();
    for port in [443, 9443] {
        let state = DataState {
            store: store.clone(),
            port,
            security: Arc::new(security::Security::open(dir.path().join("https.json"))),
        };
        let router = proxy_app(state);
        let request = |method: &str, uri: &str, host: &str| {
            Request::builder()
                .method(method)
                .uri(uri)
                .header(header::HOST, host)
                .header("X-Forwarded-Host", "untrusted.example.com")
                .header("X-Forwarded-Port", "1234")
                .extension(ConnectInfo(tls::DataConnection {
                    peer: "127.0.0.1:1234".parse().unwrap(),
                    server_name: None,
                    meter: None,
                }))
                .body(Body::empty())
                .unwrap()
        };
        for domain in ["media.example.com", "photos.example.com"] {
            let authority = if port == 443 {
                domain.to_owned()
            } else {
                format!("{domain}:{port}")
            };
            let location = format!("https://{authority}/a%2Fb?q=1");
            for suffix in ["", ":80", ":00080", ":443", ":9443", ":65535"] {
                let host = format!("{}{suffix}", domain.to_uppercase());
                let response = router
                    .clone()
                    .oneshot(request("GET", "/a%2Fb?q=1", &host))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
                assert_eq!(response.headers()[header::LOCATION], location);
                assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
                assert_eq!(response.headers()[header::CONNECTION], "close");
            }
        }
        for (method, target, host, expected) in [
            (
                "HEAD",
                "/",
                "media.example.com",
                StatusCode::TEMPORARY_REDIRECT,
            ),
            ("GET", "/", "off.example.com", StatusCode::NOT_FOUND),
            ("GET", "/", "other.example.com", StatusCode::NOT_FOUND),
            (
                "GET",
                "http://untrusted.example.com/",
                "media.example.com",
                StatusCode::BAD_REQUEST,
            ),
            (
                "GET",
                "//untrusted.example.com/",
                "media.example.com",
                StatusCode::BAD_REQUEST,
            ),
            ("GET", "/", "media.example.com:0", StatusCode::BAD_REQUEST),
            (
                "POST",
                "/",
                "media.example.com",
                StatusCode::METHOD_NOT_ALLOWED,
            ),
        ] {
            assert_eq!(
                router
                    .clone()
                    .oneshot(request(method, target, host))
                    .await
                    .unwrap()
                    .status(),
                expected
            );
        }
    }
}

#[test]
fn standard_and_custom_ports_derive_http_listener_automatically() {
    for (port, http_port) in [(443, Some(80)), (9443, None), (65535, None)] {
        let config = https_config::HttpsConfig::new(port, "*.example.test".into()).unwrap();
        assert_eq!(config.http_port(), http_port);
    }
}

#[tokio::test]
async fn invalid_rules_leave_management_accessible_without_writing_rules() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rules.json");
    fs::write(&path, "invalid rules").unwrap();
    let clean = tempfile::tempdir().unwrap();
    let mut state = state(clean.path());
    state.store = open_rules(dir.path());
    assert!(state.store.is_err());
    let router = app(state);
    let html = dashboard(&router, "/app/ferry/?new=1").await;
    assert!(html.contains("无法加载代理规则"));
    assert!(!html.contains("id=\"https-form\""));
    assert!(!html.contains("新建服务"));
    assert_eq!(fs::read_to_string(path).unwrap(), "invalid rules");
}

async fn dashboard(router: &Router, path: &str) -> String {
    let response = router
        .clone()
        .oneshot(admin_request(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    read_html(response).await
}

async fn read_html(response: Response) -> String {
    String::from_utf8(
        to_bytes(response.into_body(), 128 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap()
}

async fn submit(router: &Router, body: String) -> Response {
    router
        .clone()
        .oneshot(
            admin_request("/app/ferry/manage")
                .method("POST")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap()
}

fn field<'a>(html: &'a str, name: &str) -> &'a str {
    let start = html
        .find("id=\"rule-form\"")
        .or_else(|| html.find("data-rule-form=\"\""))
        .expect("missing rule form");
    input_field(html[start..].split("</form>").next().unwrap(), name)
}

fn input_field<'a>(html: &'a str, name: &str) -> &'a str {
    let input = html
        .split('<')
        .find(|tag| {
            tag.starts_with("input ")
                && tag
                    .split('>')
                    .next()
                    .unwrap_or(tag)
                    .contains(&format!("name=\"{name}\""))
        })
        .unwrap_or_else(|| panic!("missing {name} input"));
    input
        .split_once("value=\"")
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap()
}
