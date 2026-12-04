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
        store: Arc::new(store::Store::open(dir.join("rules.json"), engine).unwrap()),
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
    let (_, revision) = state.store.snapshot();
    state
        .store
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
    assert!(state.store.route("local.example.com").is_some());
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
async fn dashboard_labels_management_and_https_listener_separately() {
    let dir = tempfile::tempdir().unwrap();
    let mut state = state(dir.path());
    state.https = HttpsStatus::Listening("0.0.0.0:8443".parse().unwrap());
    let router = app(state);
    let html = dashboard(&router, "/app/ferry/").await;
    assert!(html.contains("飞牛反向代理管理"));
    assert!(html.contains("0.0.0.0:8443"));
    assert!(html.contains("公网 443"));
    assert!(!html.contains("$TRIM_PKGVAR/https.json"));
}

#[tokio::test]
async fn dashboard_crud_validates_csrf_hosts_and_stale_revisions_without_javascript() {
    let dir = tempfile::tempdir().unwrap();
    let state = state(dir.path());
    let router = app(state.clone());
    let html = dashboard(&router, "/app/ferry/?new=1").await;
    assert!(!html.to_ascii_lowercase().contains("<script"));
    assert!(html.contains("$TRIM_PKGVAR/https.json"));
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
    assert!(state.store.route("local.example.com").is_some());

    let response = submit(&router, save(token, revision, "", "stale.example.com")).await;
    assert_eq!(response.status(), StatusCode::PRECONDITION_FAILED);
    let stale = read_html(response).await;
    assert!(stale.contains("<fieldset disabled"));
    assert!(stale.contains("stale.example.com"));
    assert!(state.store.route("stale.example.com").is_none());

    let html = dashboard(&router, "/app/ferry/?edit=local.example.com").await;
    assert!(html.contains("href=\"https://local.example.com/\""));
    assert!(!html.contains("/app/ferry/p/"));
    let revision = field(&html, "revision");
    let original = field(&html, "original");
    assert_eq!(original, "local.example.com");
    let response = submit(&router, save(token, revision, "", "LOCAL.EXAMPLE.COM")).await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let response = submit(&router, save(token, revision, original, "new.example.com")).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(state.store.route("local.example.com").is_none());
    assert!(state.store.route("new.example.com").is_some());

    let html = dashboard(&router, "/app/ferry/").await;
    let revision = field(&html, "revision");
    let response = submit(
        &router,
        format!("action=toggle&csrf={token}&revision={revision}&original=new.example.com"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(!state.store.snapshot().0[0].enabled);
    assert!(state.store.route("new.example.com").is_none());

    let html = dashboard(&router, "/app/ferry/?remove=new.example.com").await;
    let revision = field(&html, "revision");
    let original = field(&html, "original");
    let response = submit(
        &router,
        format!("action=remove&csrf={token}&revision={revision}&original={original}"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(state.store.snapshot().0.is_empty());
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
