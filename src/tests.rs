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
        https_settings: Arc::new(https_config::HttpsSettings::new(dir.join("https.json"))),
        csrf_key: [12; 32],
        https: HttpsStatus::Disabled,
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
        ("POST", "/app/ferry/https"),
        ("POST", "/app/ferry/manage"),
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
async fn management_router_has_no_data_routes_or_json_api() {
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
async fn single_page_contains_https_settings_and_four_rule_columns() {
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
    assert!(html.contains("id=\"https-form\""));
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
async fn https_settings_require_csrf_and_a_readable_system_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("https.json");
    let router = app(state(dir.path()));
    let html = dashboard(&router, "/app/ferry/").await;
    assert!(html.contains("飞牛系统证书"));
    assert!(html.contains("HTTPS 端口"));
    assert!(!html.contains("HTTP → HTTPS"));
    for removed in [
        "name=\"enabled\"",
        "name=\"listen\"",
        "name=\"public_port\"",
        "name=\"redirect_mode\"",
        "name=\"domains\"",
    ] {
        assert!(!html.contains(removed));
    }
    let token = https_field(&html, "csrf");
    let revision = https_field(&html, "revision");
    let post = |token: &str, certificate: &str| {
        admin_request("/app/ferry/https")
            .method("POST")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "csrf={token}&revision={revision}&port=9443&certificate={certificate}"
            )))
            .unwrap()
    };
    assert_eq!(
        router
            .clone()
            .oneshot(post("invalid", ""))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert!(!path.exists());
    for certificate in ["", "nonexistent-ferry-test.invalid"] {
        assert_eq!(
            router
                .clone()
                .oneshot(post(token, certificate))
                .await
                .unwrap()
                .status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert!(!path.exists());
    }
    assert!(open_data_listener(&path).await.unwrap().is_none());
}

#[tokio::test]
async fn stale_https_form_keeps_draft_and_requires_reloading_latest_settings() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("https.json");
    let router = app(state(dir.path()));
    let html = dashboard(&router, "/app/ferry/").await;
    let token = https_field(&html, "csrf");
    let revision = https_field(&html, "revision");
    let post = |revision: &str| {
        admin_request("/app/ferry/https")
            .method("POST")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!("csrf={token}&revision={revision}&port=7443&certificate=nonexistent-ferry-test.invalid")))
            .unwrap()
    };
    // Simulate a newer configuration saved while the original page was open.
    https_config::HttpsConfig::new(9443, "*.example.test".into())
        .unwrap()
        .save(&path)
        .unwrap();
    let original = fs::read(&path).unwrap();
    let response = router.clone().oneshot(post(revision)).await.unwrap();
    assert_eq!(response.status(), StatusCode::PRECONDITION_FAILED);
    let draft = read_html(response).await;
    assert!(draft.contains("<fieldset disabled"));
    assert!(draft.contains("重新加载最新设置"));
    assert!(draft.contains("value=\"7443\""));
    assert_eq!(https_field(&draft, "revision"), revision);
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(
        router
            .clone()
            .oneshot(post(https_field(&draft, "revision")))
            .await
            .unwrap()
            .status(),
        StatusCode::PRECONDITION_FAILED
    );
    let latest = dashboard(&router, "/app/ferry/").await;
    assert!(!latest.contains("<fieldset disabled"));
    assert_ne!(https_field(&latest, "revision"), revision);
    // With a fresh revision, certificate validation is reached. A missing
    // system certificate must still leave the existing file untouched.
    assert_eq!(
        router
            .oneshot(post(https_field(&latest, "revision")))
            .await
            .unwrap()
            .status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(fs::read(&path).unwrap(), original);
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
        };
        for router in [proxy_app(state.clone()), redirect_app(state.clone())] {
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
    state.https_settings = Arc::new(https_config::HttpsSettings::new(
        dir.path().join("https.json"),
    ));
    state.store = open_rules(dir.path());
    assert!(state.store.is_err());
    let router = app(state);
    let html = dashboard(&router, "/app/ferry/?new=1").await;
    assert!(html.contains("无法加载代理规则"));
    assert!(html.contains("HTTPS 设置"));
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

fn https_field<'a>(html: &'a str, name: &str) -> &'a str {
    let start = html.find("id=\"https-form\"").expect("missing HTTPS form");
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
