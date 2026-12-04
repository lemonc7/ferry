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
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        Self(
            listener.local_addr().unwrap(),
            tokio::spawn(async move { axum::serve(listener, router).await.unwrap() }),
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
        server_name: name.into(),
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
    let connect = axum::http::Request::builder()
        .method(Method::CONNECT)
        .uri("example.test:443")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        dispatch(connect, &connection(HOST), |_| panic!("routed CONNECT"))
            .await
            .status(),
        StatusCode::METHOD_NOT_ALLOWED
    );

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
            let first =
                stream::once(async { Ok::<_, Infallible>(Bytes::from_static(b"data: first\n\n")) });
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
async fn websocket_passes_session_and_subprotocol() {
    use tokio_tungstenite::{
        connect_async,
        tungstenite::{Message, client::IntoClientRequest},
    };
    let upstream = Server::start(Router::new().route(
        "/socket",
        get(|headers: HeaderMap, ws: WebSocketUpgrade| async move {
            assert_eq!(headers[header::COOKIE], "jellyfin=1");
            ws.protocols(["echo"]).on_upgrade(|mut socket| async move {
                if let Some(Ok(message)) = socket.recv().await {
                    socket.send(message).await.unwrap();
                }
            })
        }),
    ))
    .await;
    let routes = Arc::new(
        ProxyEngine::new()
            .unwrap()
            .compile(&[rule(HOST, &upstream.origin())])
            .unwrap(),
    );
    let proxy = Server::start(Router::new().fallback(move |req: Request| {
        let routes = routes.clone();
        async move { dispatch(req, &connection(HOST), |host| routes.get(host).cloned()).await }
    }))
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
    socket.send(Message::text("hello")).await.unwrap();
    let message = timeout(LIMIT, socket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(message, Message::text("hello"));
}
