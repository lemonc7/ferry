use axum::{
    Extension, Form, Router,
    extract::{
        DefaultBodyLimit, Query, State,
        rejection::{FormRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode, header},
    middleware,
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::Sha256;
use topcoat::{
    context::Cx,
    view::{ViewExt, view},
};

use crate::{
    APP_PREFIX, AppState, HttpsStatus,
    gateway::{self, Admin},
    store::{INVALID_HOST, Rule, SaveError, canonical_host},
    traffic::{Stats, format_bytes},
};

const STALE: &str = "规则列表已有更新。请从下方列表重新打开规则，确认最新配置后再提交。";
const PAGE_CSP: &str = "default-src 'none'; style-src 'self'; img-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'self'";

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route(&home(), get(show))
        .route(&manage(), post(submit))
        .route(&format!("{APP_PREFIX}/traffic"), get(traffic_stats))
        .route(&stylesheet_path(), get(stylesheet))
        .route(&format!("{APP_PREFIX}/assets/app.js"), get(script))
        .route(&format!("{APP_PREFIX}/assets/icon.png"), get(icon))
        .layer(DefaultBodyLimit::max(32 * 1024))
        .route_layer(middleware::from_fn(gateway::require_admin))
}

fn home() -> String {
    format!("{APP_PREFIX}/")
}

fn manage() -> String {
    format!("{APP_PREFIX}/manage")
}

fn stylesheet_path() -> String {
    format!("{APP_PREFIX}/assets/app.css")
}

fn app_header(cx: &Cx, allow_new: bool) -> topcoat::view::BoxView<'_> {
    view! {
        <header class="app-header">
            <a class="brand" href=(home())>
                <img src=(format!("{APP_PREFIX}/assets/icon.png")) width="36" height="36" alt="">
                <h1>"Ferry"</h1>
            </a>
            if allow_new {
                <a class="button primary" href=(format!("{}?new=1", home()))>"＋ 新建服务"</a>
            }
        </header>
    }
    .boxed()
}

type CsrfMac = Hmac<Sha256>;

fn csrf_mac(key: &[u8; 32], admin: Admin) -> CsrfMac {
    let mut mac = CsrfMac::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(b"ferry/dashboard/csrf/v1\0");
    mac.update(&admin.0.to_be_bytes());
    mac
}

fn csrf_token(key: &[u8; 32], admin: Admin) -> String {
    hex::encode(csrf_mac(key, admin).finalize().into_bytes())
}

fn valid_csrf(key: &[u8; 32], admin: Admin, token: &str) -> bool {
    let mut decoded = [0; 32];
    hex::decode_to_slice(token, &mut decoded).is_ok()
        && csrf_mac(key, admin).verify_slice(&decoded).is_ok()
}

struct Page {
    home: String,
    manage: String,
    css: String,
    csrf: String,
    revision: String,
    https: HttpsStatus,
    rows: Vec<Rule>,
    editor: Option<Editor>,
    remove: Option<Rule>,
    stale: bool,
    error: String,
    rules_error: Option<std::sync::Arc<str>>,
    security_status: Option<String>,
    traffic: std::collections::HashMap<String, Stats>,
}

struct Editor {
    rule: Rule,
    original: String,
}

impl Page {
    fn new(
        rules: Vec<Rule>,
        revision: String,
        csrf: String,
        https: HttpsStatus,
        security_status: Option<String>,
    ) -> Self {
        Self {
            home: home(),
            manage: manage(),
            css: stylesheet_path(),
            csrf,
            revision,
            https,
            rows: rules,
            editor: None,
            remove: None,
            stale: false,
            error: String::new(),
            rules_error: None,
            security_status,
            traffic: Default::default(),
        }
    }

    async fn render(self) -> topcoat::Result<String> {
        let cx = &Cx::new();
        let page = &self;
        let document = view! {
            <!DOCTYPE html>
            <html lang="zh-CN">
                <head>
                    <meta charset="utf-8">
                    <meta name="viewport" content="width=device-width, initial-scale=1">
                    <title>"Ferry"</title>
                    <link rel="stylesheet" href=(page.css.as_str())>
                    <link rel="icon" type="image/png" href=(format!("{APP_PREFIX}/assets/icon.png"))>
                    <script src=(format!("{APP_PREFIX}/assets/app.js")) defer=""></script>
                </head>
                <body>
                    <main class="dashboard" data-home=(page.home.as_str())>
                        (app_header(cx, page.rules_error.is_none()))
                        if let HttpsStatus::Failed(reason) = &page.https {
                            <p class="message error" role="alert">"HTTPS 未启动："(reason.as_ref())"。请在飞牛应用设置中检查证书、端口与安全选项。"</p>
                        }
                        if let Some(reason) = &page.rules_error {
                            <div class="message error" role="alert">
                                <p>"无法加载代理规则，请检查 ferry.log。"</p>
                                <details><summary>"查看原因"</summary><p>(reason.as_ref())</p></details>
                            </div>
                        }
                        if !page.error.is_empty() && page.editor.is_none() && page.remove.is_none() {
                            <p class="message error" role="alert" data-rule-error="">(page.error.as_str())</p>
                        }
                        if page.rules_error.is_none() {
                            (list_view(cx, page))
                        }
                        if let Some(status) = &page.security_status {
                            <p class="security-status muted">(status.as_str())</p>
                        }
                        if let Some(draft) = &page.editor {
                            (editor_view(cx, page, draft))
                        } else if let Some(row) = &page.remove {
                            (remove_view(cx, page, row))
                        }
                    </main>
                </body>
            </html>
        };
        Ok(document.single().await?.render(cx))
    }

    async fn render_status(self, status: StatusCode) -> Response {
        let body = match self.render().await {
            Ok(body) => body,
            Err(err) => {
                tracing::error!(error = %err, "Unable to render dashboard");
                return message(StatusCode::INTERNAL_SERVER_ERROR, "无法渲染管理页。");
            }
        };
        html_response(status, body)
    }
}

fn home_redirect() -> Response {
    ([(header::CACHE_CONTROL, "no-store")], Redirect::to(&home())).into_response()
}

async fn traffic_stats(State(state): State<AppState>) -> Response {
    let Ok(store) = state.store else {
        return message(StatusCode::SERVICE_UNAVAILABLE, "规则尚未加载。");
    };
    let services: serde_json::Map<_, _> = store.service_stats().into_iter().map(|(host, stats)| (host,
        serde_json::json!({ "connections": stats.connections, "uploaded": format_bytes(stats.uploaded), "downloaded": format_bytes(stats.downloaded) })
    )).collect();
    (
        [
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        serde_json::json!({ "services": services }).to_string(),
    )
        .into_response()
}

fn html_response(status: StatusCode, body: String) -> Response {
    (
        status,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::CONTENT_SECURITY_POLICY, PAGE_CSP),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        Html(body),
    )
        .into_response()
}

fn editor_view<'a>(cx: &'a Cx, page: &'a Page, draft: &'a Editor) -> topcoat::view::BoxView<'a> {
    let title = if page.stale {
        "未保存的草稿"
    } else if draft.original.is_empty() {
        "新建服务"
    } else {
        "编辑服务"
    };
    view! {
        <dialog open="" class="rule-dialog" aria-labelledby="editor-title">
            <header class="dialog-header">
                <h2 id="editor-title">(title)</h2>
                <a class="close-button" href=(page.home.as_str()) aria-label="关闭">"×"</a>
            </header>
            if !page.error.is_empty() {
                <p class="message error" role="alert">(page.error.as_str())</p>
            }
            <form id="rule-form" data-rule-form="" action=(page.manage.as_str()) method="post">
                if !page.stale { (tokens(cx, page, &draft.original)) }
                <fieldset disabled=(page.stale) class="field-grid">
                    <label>"服务名称"<input name="name" value=(draft.rule.name.as_str()) placeholder="媒体库" required="" autofocus=""></label>
                    <label>"域名"<input class="mono" name="host" value=(draft.rule.host.as_str()) placeholder="media.example.com" maxlength="253" autocapitalize="none" spellcheck="false" required=""></label>
                    <label>"目标地址"<input class="mono" type="url" name="upstream" value=(draft.rule.upstream.as_str()) placeholder="http://192.168.1.20:8096" required=""></label>
                    <input type="hidden" name="enabled" value=(if draft.rule.enabled { "1" } else { "" })>
                </fieldset>
                <div class="dialog-actions">
                    if !draft.original.is_empty() && !page.stale {
                        <a class="button delete-button" href=(format!("{}?remove={}", page.home, draft.original))>"删除"</a>
                    }
                    <div class="actions">
                        <a class="button" href=(page.home.as_str())>"取消"</a>
                        if !page.stale {
                            <button class="button primary" type="submit" name="action" value="save">"保存"</button>
                        }
                    </div>
                </div>
            </form>
        </dialog>
    }.boxed()
}

fn remove_view<'a>(cx: &'a Cx, page: &'a Page, rule: &'a Rule) -> topcoat::view::BoxView<'a> {
    view! {
        <dialog open="" class="rule-dialog confirm-dialog" aria-labelledby="remove-title">
            <header class="dialog-header"><h2 id="remove-title">"删除"</h2><a class="close-button" href=(page.home.as_str()) aria-label="关闭">"×"</a></header>
            <p>"确认删除「"(rule.name.as_str())"」？"</p>
            if !page.error.is_empty() {
                <p class="message error" role="alert">(page.error.as_str())</p>
            }
            <form id="rule-form" data-rule-form="" action=(page.manage.as_str()) method="post" class="actions">
                (tokens(cx, page, &rule.host))
                <a class="button" href=(page.home.as_str())>"取消"</a>
                <button class="button danger" type="submit" name="action" value="remove">"删除"</button>
            </form>
        </dialog>
    }.boxed()
}

fn tokens<'a>(cx: &'a Cx, page: &'a Page, original: &'a str) -> topcoat::view::BoxView<'a> {
    view! {
        <input type="hidden" name="csrf" value=(page.csrf.as_str())>
        <input type="hidden" name="revision" value=(page.revision.as_str())>
        <input type="hidden" name="original" value=(original)>
    }
    .boxed()
}

fn list_view<'a>(cx: &'a Cx, page: &'a Page) -> topcoat::view::BoxView<'a> {
    view! {
        <section class="rules-panel" aria-label="代理服务" data-traffic-url=(format!("{APP_PREFIX}/traffic"))>
            if page.rows.is_empty() {
                <div class="empty"><p>"暂无服务"</p></div>
            } else {
                <div class="table-scroll">
                    <table class="rules-table">
                        <thead><tr><th scope="col">"服务"</th><th scope="col">"域名"</th><th scope="col">"目标地址"</th><th scope="col" class="switch-cell">"开关"</th></tr></thead>
                        <tbody>
                            for rule in &page.rows { (row_view(cx, page, rule)) }
                        </tbody>
                    </table>
                </div>
            }
        </section>
    }.boxed()
}

fn row_view<'a>(cx: &'a Cx, page: &'a Page, rule: &'a Rule) -> topcoat::view::BoxView<'a> {
    let url = match page.https {
        HttpsStatus::Listening(addr) if rule.enabled && addr.port() == 443 => {
            Some(format!("https://{}/", rule.host))
        }
        HttpsStatus::Listening(addr) if rule.enabled => {
            Some(format!("https://{}:{}/", rule.host, addr.port()))
        }
        _ => None,
    };
    let stats = page.traffic.get(&rule.host).copied().unwrap_or_default();
    view! {
        <tr>
            <th scope="row" class="service-cell">
                <a class="service-link" href=(format!("{}?edit={}", page.home, rule.host))>(rule.name.as_str())</a>
                <div class="service-traffic" data-traffic-host=(rule.host.as_str())>
                    <span class="traffic-item connection-count" title="当前连接数"><span aria-hidden="true">"⇄"</span><span class="sr-only">"当前连接数 "</span><span data-traffic-connections="">(stats.connections)</span></span>
                    <span class="traffic-item" title="累计上传：客户端 → Ferry"><span aria-hidden="true">"↑"</span><span class="sr-only">"累计上传 "</span><span data-traffic-uploaded="">(format_bytes(stats.uploaded))</span></span>
                    <span class="traffic-item" title="累计下载：Ferry → 客户端"><span aria-hidden="true">"↓"</span><span class="sr-only">"累计下载 "</span><span data-traffic-downloaded="">(format_bytes(stats.downloaded))</span></span>
                </div>
            </th>
            <td class="domain-cell">
                if let Some(url) = &url {
                    <a href=(url.as_str()) target="_blank" rel="noopener noreferrer">(rule.host.as_str())</a>
                } else { <span class="muted">(rule.host.as_str())</span> }
            </td>
            <td class="upstream-cell"><code>(rule.upstream.as_str())</code></td>
            <td class="switch-cell">
                <form data-rule-form="" action=(page.manage.as_str()) method="post">
                    (tokens(cx, page, &rule.host))
                    <button class="switch" role="switch" type="submit" name="action" value="toggle" aria-checked=(rule.enabled.to_string()) aria-label=(format!("{}{}", if rule.enabled { "停用" } else { "启用" }, rule.name))><span></span></button>
                </form>
            </td>
        </tr>
    }.boxed()
}

fn message(status: StatusCode, text: &'static str) -> Response {
    (status, [(header::CACHE_CONTROL, "no-store")], text).into_response()
}

async fn stylesheet() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        include_str!("../assets/dashboard.css"),
    )
        .into_response()
}

async fn icon() -> Response {
    (
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        include_bytes!("../fpk/app/ui/images/icon_64.png").as_slice(),
    )
        .into_response()
}

async fn script() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        include_str!("../assets/dashboard.js"),
    )
        .into_response()
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ShowQuery {
    new: String,
    edit: String,
    remove: String,
}

async fn show(
    State(state): State<AppState>,
    Extension(admin): Extension<Admin>,
    query: Result<Query<ShowQuery>, QueryRejection>,
) -> Response {
    let Ok(Query(query)) = query else {
        return message(StatusCode::BAD_REQUEST, "无法读取管理页参数。");
    };
    let token = csrf_token(&state.csrf_key, admin);
    let store = match &state.store {
        Ok(store) => store,
        Err(reason) => {
            let mut page = Page::new(
                vec![],
                String::new(),
                token,
                state.https.clone(),
                state.security.status(),
            );
            page.rules_error = Some(reason.clone());
            return page.render_status(StatusCode::OK).await;
        }
    };
    let (rules, revision) = store.snapshot();
    let mut editor = None;
    let mut remove = None;
    let mut missing = false;
    if !query.new.is_empty() {
        editor = Some(Editor {
            original: String::new(),
            rule: Rule {
                enabled: true,
                ..Rule::default()
            },
        });
    } else if !query.edit.is_empty() {
        if let Some(rule) = rules.iter().find(|rule| rule.host == query.edit) {
            editor = Some(Editor {
                rule: rule.clone(),
                original: query.edit,
            });
        } else {
            missing = true;
        }
    } else if !query.remove.is_empty() {
        if let Some(rule) = rules.iter().find(|rule| rule.host == query.remove) {
            remove = Some(rule.clone());
        } else {
            missing = true;
        }
    }

    let mut page = Page::new(
        rules,
        revision,
        token,
        state.https.clone(),
        state.security.status(),
    );
    page.traffic = store.service_stats();
    page.editor = editor;
    page.remove = remove;
    if missing {
        page.error = "这条规则已不存在，请从当前列表选择。".into();
    }
    page.render_status(StatusCode::OK).await
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Submission {
    action: String,
    csrf: String,
    revision: String,
    original: String,
    name: String,
    host: String,
    upstream: String,
    enabled: String,
}

impl Submission {
    fn editor(&self) -> Editor {
        // Keep the entered values for error screens; normalize only the saved copy.
        Editor {
            original: self.original.clone(),
            rule: Rule {
                name: self.name.clone(),
                host: self.host.clone(),
                upstream: self.upstream.clone(),
                enabled: self.enabled == "1",
            },
        }
    }
}

fn replacement(form: &Submission, mut rules: Vec<Rule>) -> Result<Vec<Rule>, SaveError> {
    let index = rules.iter().position(|rule| rule.host == form.original);
    match form.action.as_str() {
        "save" => {
            if !form.original.is_empty() && index.is_none() {
                return Err(SaveError::Conflict);
            }
            let name = form.name.trim();
            if name.is_empty() {
                return Err(SaveError::Invalid("请填写规则名称。".into()));
            }
            let rule = Rule {
                name: name.into(),
                host: canonical_host(form.host.trim())
                    .ok_or_else(|| SaveError::Invalid(INVALID_HOST.into()))?,
                upstream: form.upstream.trim().into(),
                enabled: form.enabled == "1",
            };
            if let Some(i) = index {
                rules[i] = rule;
            } else {
                rules.push(rule);
            }
        }
        "toggle" => {
            let i = index.ok_or(SaveError::Conflict)?;
            rules[i].enabled = !rules[i].enabled;
        }
        "remove" => {
            rules.remove(index.ok_or(SaveError::Conflict)?);
        }
        _ => unreachable!("submit validates the action"),
    }
    Ok(rules)
}

async fn submit(
    State(state): State<AppState>,
    Extension(admin): Extension<Admin>,
    headers: HeaderMap,
    form: Result<Form<Submission>, FormRejection>,
) -> Response {
    let Form(form) = match form {
        Ok(form) => form,
        Err(err) => return message(err.status(), "无法读取表单。"),
    };
    if !valid_csrf(&state.csrf_key, admin, &form.csrf) {
        return message(StatusCode::FORBIDDEN, "表单已失效，请重新打开管理页。");
    }
    if !matches!(form.action.as_str(), "save" | "toggle" | "remove") {
        return message(StatusCode::BAD_REQUEST, "无法识别操作。");
    }
    let partial = headers
        .get("x-ferry-partial")
        .is_some_and(|value| value == "1");

    let Ok(store) = &state.store else {
        return message(
            StatusCode::SERVICE_UNAVAILABLE,
            "规则未加载，原文件未修改。请恢复后重启应用。",
        );
    };
    let (rules, revision) = store.snapshot();
    let err = if form.revision != revision {
        SaveError::Conflict
    } else {
        match replacement(&form, rules) {
            Ok(rules) => match store.replace(rules, &form.revision).await {
                Ok(()) => {
                    tracing::info!(admin = admin.0, action = %form.action, host = %if form.host.is_empty() { &form.original } else { &form.host }, "Proxy rules updated");
                    if partial {
                        return show(
                            State(state.clone()),
                            Extension(admin),
                            Ok(Query(ShowQuery::default())),
                        )
                        .await;
                    }
                    return home_redirect();
                }
                Err(err) => err,
            },
            Err(err) => err,
        }
    };

    let (rules, revision) = store.snapshot();
    let mut page = Page::new(
        rules,
        revision,
        csrf_token(&state.csrf_key, admin),
        state.https.clone(),
        state.security.status(),
    );
    page.traffic = store.service_stats();
    if form.action == "save" {
        page.editor = Some(form.editor());
    }
    // Another update can land while rendering a failed save. Never rebase an old draft
    // silently onto that update: present it read-only alongside the new list instead.
    page.stale = form.revision != page.revision || matches!(&err, SaveError::Conflict);
    let status = match err {
        SaveError::Conflict => {
            page.error = STALE.into();
            StatusCode::PRECONDITION_FAILED
        }
        SaveError::Invalid(text) => {
            page.error = format!("规则校验失败：{text}");
            StatusCode::UNPROCESSABLE_ENTITY
        }
        SaveError::Io(err) => {
            tracing::error!(error = %err, "Unable to save proxy rules");
            page.error = "规则未能保存。请查看应用日志。".into();
            StatusCode::INTERNAL_SERVER_ERROR
        }
    };
    if page.stale && status != StatusCode::PRECONDITION_FAILED {
        page.error.push(' ');
        page.error.push_str(STALE);
    }
    page.render_status(status).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csrf_is_bound_to_admin_and_key() {
        let key = [7; 32];
        let token = csrf_token(&key, Admin(1234));
        assert_eq!(token.len(), 64);
        assert!(valid_csrf(&key, Admin(1234), &token));
        assert!(!valid_csrf(&key, Admin(1235), &token));
        assert!(!valid_csrf(&[8; 32], Admin(1234), &token));
        assert!(!valid_csrf(&key, Admin(1234), "invalid"));
        assert!(!valid_csrf(&key, Admin(1234), &token[..62]));
    }

    #[test]
    fn mutations_save_rename_toggle_and_remove() {
        let mut form = Submission {
            action: "save".into(),
            name: " Media ".into(),
            host: " Media.Example.COM ".into(),
            upstream: "http://127.0.0.1:8096".into(),
            enabled: "1".into(),
            ..Submission::default()
        };
        let rules = replacement(&form, vec![]).unwrap();
        assert_eq!(rules[0].name, "Media");
        assert!(rules[0].enabled);
        assert_eq!(rules[0].host, "media.example.com");

        form.original = "media.example.com".into();
        form.host = "library.example.com".into();
        let rules = replacement(&form, rules).unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].host, "library.example.com");

        form.action = "toggle".into();
        assert!(matches!(
            replacement(&form, rules.clone()),
            Err(SaveError::Conflict)
        ));
        form.original = "library.example.com".into();
        let rules = replacement(&form, rules).unwrap();
        assert!(!rules[0].enabled);

        form.action = "remove".into();
        assert!(replacement(&form, rules).unwrap().is_empty());
    }

    #[test]
    fn blank_name_is_invalid_and_draft_is_preserved() {
        let form = Submission {
            action: "save".into(),
            name: "  ".into(),
            ..Submission::default()
        };
        assert!(matches!(
            replacement(&form, vec![]),
            Err(SaveError::Invalid(_))
        ));
        assert_eq!(form.editor().rule.name, "  ");
    }

    #[tokio::test]
    async fn page_escapes_values_and_blocks_stale_editor_submission() {
        let form = Submission {
            name: "\"><script>alert(1)</script>".into(),
            ..Submission::default()
        };
        let mut page = Page::new(
            vec![],
            "new-revision".into(),
            "token".into(),
            HttpsStatus::Disabled,
            None,
        );
        page.editor = Some(form.editor());
        page.error = STALE.into();
        page.stale = true;
        let html = page.render().await.unwrap();
        // Topcoat escapes quotes in quoted attributes, where angle brackets
        // are inert. The only script-looking bytes must remain inside value.
        assert!(html.contains("value=\"&quot;><script>alert(1)</script>\""));
        assert_eq!(html.matches("<script").count(), 2);
        assert!(!html.contains("hx-"));
        assert!(html.contains("<fieldset disabled"));
        assert!(!html.contains("name=\"action\" value=\"save\""));
    }
}
