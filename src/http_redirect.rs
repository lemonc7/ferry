use axum::{
    extract::Request,
    http::{Method, StatusCode, header},
    response::{IntoResponse, Response},
};

use crate::{proxy, store::Store};

pub(crate) fn respond(req: Request, store: &Store, port: u16) -> Response {
    // 确保方法是GET或HEAD
    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, "GET, HEAD")],
        )
            .into_response();
    }
    // 要求请求目标是普通路径
    if !proxy::is_origin_target(req.uri()) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    // 解析host
    let Some((host, _)) = proxy::request_host(req.headers()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    // 检查这条域名有没有启动代理规则，未启用，直接返回404，不重定向
    if store.route(&host).is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }
    // 取出原始路径和查询参数，例如/abc?q=1
    let target = req.uri().path_and_query().expect("validated origin target");

    // 所有业务域名使用统一的 HTTPS 端口，默认 443 省略。
    let authority = if port == 443 {
        host
    } else {
        format!("{host}:{port}")
    };
    let location = format!("https://{authority}{target}");

    (
        StatusCode::TEMPORARY_REDIRECT, // 307重定向
        [
            (header::CONNECTION, "close"),       // HTTP连接用完关闭
            (header::CACHE_CONTROL, "no-store"), // 不存储这里跳转响应
        ],
        [(header::LOCATION, location)], // 从Location取出新的HTTPS地址
    )
        .into_response()
}
