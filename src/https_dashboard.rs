use crate::dashboard::{
    csrf_token, home, html_response, message, saved_redirect, stylesheet_path, valid_csrf,
};
use crate::{
    APP_PREFIX, AppState, fnos_certs,
    gateway::Admin,
    https_config::{HttpsConfig, SettingsError},
};
use axum::{
    Extension, Form,
    extract::{State, rejection::FormRejection},
    http::StatusCode,
    response::Response,
    routing::{MethodRouter, get},
};
use serde::Deserialize;
use topcoat::{
    context::Cx,
    view::{ViewExt, view},
};

pub(crate) fn routes() -> MethodRouter<AppState> {
    get(show).post(save)
}

#[derive(Deserialize)]
struct HttpsForm {
    csrf: String,
    revision: String,
    port: u16,
    certificate: String,
}

async fn show(State(state): State<AppState>, Extension(admin): Extension<Admin>) -> Response {
    render_https(&state, admin, None, StatusCode::OK, None).await
}

async fn render_https(
    state: &AppState,
    admin: Admin,
    draft: Option<HttpsForm>,
    status: StatusCode,
    error: Option<String>,
) -> Response {
    let settings = state.https_settings.clone();
    let result =
        tokio::task::spawn_blocking(move || (settings.snapshot(), fnos_certs::domains())).await;
    let (snapshot, catalog) = match result {
        Ok((Ok(snapshot), catalog)) => (snapshot, catalog),
        _ => {
            return message(
                StatusCode::INTERNAL_SERVER_ERROR,
                "无法读取 HTTPS 设置，原文件未修改。",
            );
        }
    };
    let stale = draft
        .as_ref()
        .is_some_and(|form| form.revision != snapshot.revision);
    let revision = draft
        .as_ref()
        .map(|form| form.revision.as_str())
        .unwrap_or(&snapshot.revision)
        .to_owned();
    let mut port = 443;
    let mut certificate = String::new();
    let mut config_error = None;
    match snapshot.config {
        Ok(Some(config)) => {
            port = config.port;
            certificate = config.certificate;
        }
        Ok(None) => (),
        Err(err) => config_error = Some(err.to_string()),
    }
    if let Some(draft) = draft {
        port = draft.port;
        certificate = draft.certificate;
    }
    let catalog = catalog.as_deref().unwrap_or_default();
    let selected_missing = !certificate.is_empty() && !catalog.contains(&certificate);
    let cx = &Cx::new();
    let document = view! {
        <!DOCTYPE html>
        <html lang="zh-CN">
            <head>
                <meta charset="utf-8">
                <meta name="viewport" content="width=device-width, initial-scale=1">
                <title>"HTTPS 设置 · 飞牛反向代理"</title>
                <link rel="stylesheet" href=(stylesheet_path())>
            </head>
            <body><main class="dashboard">
                <header class="page-header"><h1>"HTTPS 设置"</h1><a href=(home())>"返回代理规则"</a></header>
                if let Some(error) = &error {
                    <p class="message error" role="alert">(error.as_str())</p>
                }
                if let Some(error) = &config_error {
                    <p class="message error" role="alert">"现有 HTTPS 设置无效，保存会替换它：" (error.as_str())</p>
                }
                if stale {
                    <p class="message error" role="alert">"HTTPS 设置已有更新，草稿未保存。" <a href=(format!("{APP_PREFIX}/https"))>"重新加载最新设置"</a></p>
                }
                <section class="panel">
                    <div class="panel-header"><h2>"飞牛系统证书"</h2></div>
                    <div class="rule-form">
                        <p>"复用飞牛系统已有的证书。Ferry 只读取选中的证书及对应私钥，不更改系统设置。"</p>
                        <form action=(format!("{APP_PREFIX}/https")) method="post">
                            <input type="hidden" name="csrf" value=(csrf_token(&state.csrf_key, admin))>
                            <input type="hidden" name="revision" value=(revision.as_str())>
                            <fieldset disabled=(stale)>
                                <div class="field-grid">
                                    <label>"统一反代端口"<input type="number" name="port" value=(port.to_string()) min="1" max="65535" required=""></label>
                                    <label>"飞牛系统证书"
                                        <select name="certificate" required="">
                                            <option value="" selected=(certificate.is_empty()) disabled="">"请选择证书"</option>
                                            if selected_missing {
                                                <option value=(certificate.as_str()) selected="">(certificate.as_str()) "（当前未找到）"</option>
                                            }
                                            for domain in catalog {
                                                <option value=(domain.as_str()) selected=(domain == &certificate)>(domain.as_str())</option>
                                            }
                                        </select>
                                    </label>
                                    <p class="wide">"所有代理域名共用此端口和证书。例如选择 *.example.com 后，可添加 a.example.com、b.example.com 等业务规则。"</p>
                                    <p class="wide">"HTTP 自动跳转始终开启：端口为 443 时监听 80 → 443；其他端口同时接收 HTTP 和 HTTPS，例如 http://a.example.com:9443 跳到 https://a.example.com:9443。"</p>
                                </div>
                                <div class="actions"><button class="button primary" type="submit">"保存设置"</button></div>
                            </fieldset>
                        </form>
                        if catalog.is_empty() {
                            <p class="message">"未找到可用的飞牛系统证书。请先在飞牛中申请证书；若已有证书，请检查应用读取系统证书的权限。"</p>
                        }
                    </div>
                </section>
                <p class="message">"保存后需在应用中心重启 Ferry。公网与 NAS 使用相同端口进行转发；使用 443 时还需转发 80。所需端口必须空闲，应用不会修改飞牛系统端口。"</p>
            </main></body>
        </html>
    };
    match document.single().await {
        Ok(doc) => html_response(status, doc.render(cx)),
        Err(err) => {
            eprintln!("render HTTPS settings: {err}");
            message(StatusCode::INTERNAL_SERVER_ERROR, "无法渲染 HTTPS 设置。")
        }
    }
}

async fn save(
    State(state): State<AppState>,
    Extension(admin): Extension<Admin>,
    form: Result<Form<HttpsForm>, FormRejection>,
) -> Response {
    let Form(form) = match form {
        Ok(form) => form,
        Err(err) => return message(err.status(), "无法读取 HTTPS 设置表单。"),
    };
    if !valid_csrf(&state.csrf_key, admin, &form.csrf) {
        return message(StatusCode::FORBIDDEN, "表单已失效，请重新打开管理页。");
    }
    let config = match HttpsConfig::new(form.port, form.certificate.clone()) {
        Ok(config) => config,
        Err(err) => {
            return render_https(
                &state,
                admin,
                Some(form),
                StatusCode::UNPROCESSABLE_ENTITY,
                Some(err.to_string()),
            )
            .await;
        }
    };
    let settings = state.https_settings.clone();
    let revision = form.revision.clone();
    let result = tokio::task::spawn_blocking(move || settings.save(config, &revision)).await;
    match result {
        Ok(Ok(())) => saved_redirect("https_saved"),
        Ok(Err(err)) => {
            let (status, text) = match err {
                SettingsError::Stale => (
                    StatusCode::PRECONDITION_FAILED,
                    "HTTPS 设置已有更新，请重新加载后再保存。".into(),
                ),
                SettingsError::Invalid(err) => (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    format!("HTTPS 设置无效或无法加载所选证书：{err}。未保存。"),
                ),
                SettingsError::Io(err) => {
                    eprintln!("save HTTPS settings: {err}");
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "无法保存 HTTPS 设置，请查看应用日志。".into(),
                    )
                }
            };
            render_https(&state, admin, Some(form), status, Some(text)).await
        }
        Err(_) => message(StatusCode::INTERNAL_SERVER_ERROR, "无法保存 HTTPS 设置。"),
    }
}
