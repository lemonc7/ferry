use axum::{
    Extension, Form, Router,
    extract::{
        DefaultBodyLimit, Query, State,
        rejection::{FormRejection, QueryRejection},
    },
    http::{StatusCode, header},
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
    https_dashboard,
    store::{INVALID_HOST, Rule, SaveError, canonical_host},
};

const STALE: &str = "规则列表已有更新。请从下方列表重新打开规则，确认最新配置后再提交。";
const PAGE_CSP: &str = "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'self'";

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route(&home(), get(show))
        .route(&manage(), post(submit))
        .route(&format!("{APP_PREFIX}/https"), https_dashboard::routes())
        .route(&stylesheet_path(), get(stylesheet))
        .layer(DefaultBodyLimit::max(32 * 1024))
        .route_layer(middleware::from_fn(gateway::require_admin))
}

pub(crate) fn home() -> String {
    format!("{APP_PREFIX}/")
}

fn manage() -> String {
    format!("{APP_PREFIX}/manage")
}

pub(crate) fn stylesheet_path() -> String {
    format!("{APP_PREFIX}/assets/app.css")
}

type CsrfMac = Hmac<Sha256>;

fn csrf_mac(key: &[u8; 32], admin: Admin) -> CsrfMac {
    let mut mac = CsrfMac::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(b"ferry/dashboard/csrf/v1\0");
    mac.update(&admin.0.to_be_bytes());
    mac
}

pub(crate) fn csrf_token(key: &[u8; 32], admin: Admin) -> String {
    hex::encode(csrf_mac(key, admin).finalize().into_bytes())
}

pub(crate) fn valid_csrf(key: &[u8; 32], admin: Admin, token: &str) -> bool {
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
    count: usize,
    enabled_count: usize,
    editor: Option<Editor>,
    remove: Option<Rule>,
    saved: bool,
    stale: bool,
    error: String,
    rules_error: Option<std::sync::Arc<str>>,
    https_saved: bool,
}

struct Editor {
    rule: Rule,
    original: String,
}

impl Page {
    fn new(rules: Vec<Rule>, revision: String, csrf: String, https: HttpsStatus) -> Self {
        Self {
            home: home(),
            manage: manage(),
            css: stylesheet_path(),
            csrf,
            revision,
            https,
            count: rules.len(),
            enabled_count: rules.iter().filter(|rule| rule.enabled).count(),
            rows: rules,
            editor: None,
            remove: None,
            saved: false,
            stale: false,
            error: String::new(),
            rules_error: None,
            https_saved: false,
        }
    }

    async fn render(self) -> topcoat::Result<String> {
        // Use only static SSR. Axum still owns the HTTP response, and the browser
        // submits ordinary HTML forms without scripts or client runtime.
        let cx = &Cx::new();
        let page = &self;
        let document = view! {
            <!DOCTYPE html>
            <html lang="zh-CN">
                <head>
                    <meta charset="utf-8">
                    <meta name="viewport" content="width=device-width, initial-scale=1">
                    <title>"飞牛反向代理管理"</title>
                    <link rel="stylesheet" href=(page.css.as_str())>
                </head>
                <body>
                    <main class="dashboard">
                        <header class="page-header">
                            <div>
                                <h1>"飞牛反向代理管理"</h1>
                                <p>"此管理页仅供飞牛管理员使用；代理流量按主机名通过独立 HTTPS 入口转发。"</p>
                                if let HttpsStatus::Listening(https, http) = &page.https {
                                    <p>"HTTPS 统一入口：" <code>(https.to_string())</code></p>
                                    <p>"HTTP 自动跳转入口：" <code>(http.to_string())</code></p>
                                } else if let HttpsStatus::Failed(reason) = &page.https {
                                    <p class="message error" role="alert">"HTTPS 未启动：" (reason.as_ref()) "。修正配置后请重启应用。"</p>
                                } else {
                                    <p>"HTTPS 未监听。请在 HTTPS 设置中选择飞牛已有证书。"</p>
                                }
                            </div>
                            <div class="row-actions">
                                <a class="button" href=(format!("{APP_PREFIX}/https"))>"HTTPS 设置"</a>
                                if page.rules_error.is_none() {
                                    <a class="button primary" href=(format!("{}?new=1", page.home))>"新建规则"</a>
                                }
                            </div>
                        </header>
                        if page.https_saved {
                            <p class="message success" role="status">"HTTPS 设置已保存。请在飞牛应用中心重启应用以应用更改。"</p>
                        }
                        if let Some(reason) = &page.rules_error {
                            <p class="message error" role="alert">"无法加载代理规则，业务入口未启动。原文件未修改。请检查 " <code>"$TRIM_PKGVAR/rules.json"</code> " 或恢复备份后重启：" (reason.as_ref())</p>
                        }
                        if !page.error.is_empty() {
                            <p class="message error" role="alert">(page.error.as_str())</p>
                        } else if page.saved {
                            <p class="message success" role="status">"规则已更新。"</p>
                        }
                        if let Some(draft) = &page.editor {
                            (editor_view(cx, page, draft))
                        }
                        if let Some(row) = &page.remove {
                            (remove_view(cx, page, row))
                        }
                        if page.rules_error.is_none() {
                            (list_view(cx, page))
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
                eprintln!("render dashboard: {err}");
                return message(StatusCode::INTERNAL_SERVER_ERROR, "无法渲染管理页。");
            }
        };
        html_response(status, body)
    }
}

pub(crate) fn saved_redirect(parameter: &str) -> Response {
    (
        [(header::CACHE_CONTROL, "no-store")],
        Redirect::to(&format!("{}?{parameter}=1", home())),
    )
        .into_response()
}

pub(crate) fn html_response(status: StatusCode, body: String) -> Response {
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
        "新建规则"
    } else {
        "编辑规则"
    };
    view! {
        <section class="panel" aria-labelledby="editor-title">
            <header class="panel-header">
                <h2 id="editor-title">(title)</h2>
                <a href=(page.home.as_str())>"关闭"</a>
            </header>
            <form action=(page.manage.as_str()) method="post" class="rule-form">
                if !page.stale {
                    (tokens(cx, page, &draft.original))
                }
                <fieldset disabled=(page.stale)>
                    <div class="field-grid">
                        <label>"规则名称"
                            <input name="name" value=(draft.rule.name.as_str()) placeholder="媒体服务" required="">
                        </label>
                        <label>"HTTPS 主机名"
                            <input class="mono" name="host" value=(draft.rule.host.as_str()) placeholder="media.example.com" maxlength="253" autocapitalize="none" spellcheck="false" required="" aria-describedby="host-hint">
                            <small id="host-hint">(INVALID_HOST)</small>
                        </label>
                        <label class="wide">"上游地址"
                            <input class="mono" type="url" name="upstream" value=(draft.rule.upstream.as_str()) placeholder="http://127.0.0.1:8096" required="" aria-describedby="upstream-hint">
                            <small id="upstream-hint">"填写 HTTP(S) 源地址，可带端口，不要包含路径、查询参数或凭据。"</small>
                        </label>
                        <label class="check">
                            <input type="checkbox" name="enabled" value="1" checked=(draft.rule.enabled)>
                            "启用规则"
                        </label>
                    </div>
                </fieldset>
                if !page.stale {
                    <div class="actions">
                        <a class="button" href=(page.home.as_str())>"取消"</a>
                        <button class="button primary" type="submit" name="action" value="save">"保存规则"</button>
                    </div>
                }
            </form>
        </section>
    }.boxed()
}

fn remove_view<'a>(cx: &'a Cx, page: &'a Page, rule: &'a Rule) -> topcoat::view::BoxView<'a> {
    view! {
        <section class="panel confirm" aria-labelledby="remove-title">
            <h2 id="remove-title">"删除规则"</h2>
            <p>"删除「" (rule.name.as_str()) "」后，该规则的访问入口会停止转发。"</p>
            <form action=(page.manage.as_str()) method="post" class="actions">
                (tokens(cx, page, &rule.host))
                <a class="button" href=(page.home.as_str())>"取消"</a>
                <button class="button danger" type="submit" name="action" value="remove">"确认删除"</button>
            </form>
        </section>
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
        <section class="panel" aria-labelledby="rules-title">
            <header class="panel-header">
                <h2 id="rules-title">"代理规则"</h2>
                <span>(format!("{} 条规则 · {} 条启用", page.count, page.enabled_count))</span>
            </header>
            if page.rows.is_empty() {
                <div class="empty">
                    <p>"这里还没有规则。"</p>
                    <a href=(format!("{}?new=1", page.home))>"新建一条规则"</a>
                </div>
            } else {
                <div class="table-scroll" tabindex="0" role="region" aria-labelledby="rules-title">
                    <table class="rules-table">
                        <thead>
                            <tr>
                                <th scope="col">"规则"</th>
                                <th scope="col">"HTTPS 访问入口"</th>
                                <th scope="col">"上游"</th>
                                <th scope="col">"状态"</th>
                                <th scope="col">"操作"</th>
                            </tr>
                        </thead>
                        <tbody>
                            for rule in &page.rows {
                                (row_view(cx, page, rule))
                            }
                        </tbody>
                    </table>
                </div>
            }
        </section>
    }
    .boxed()
}

fn row_view<'a>(cx: &'a Cx, page: &'a Page, rule: &'a Rule) -> topcoat::view::BoxView<'a> {
    let url = match page.https {
        HttpsStatus::Listening(addr, _) if rule.enabled && addr.port() == 443 => {
            Some(format!("https://{}/", rule.host))
        }
        HttpsStatus::Listening(addr, _) if rule.enabled => {
            Some(format!("https://{}:{}/", rule.host, addr.port()))
        }
        _ => None,
    };
    view! {
        <tr>
            <th scope="row">(rule.name.as_str())</th>
            <td>
                if let Some(url) = &url {
                    <a href=(url.as_str()) target="_blank" rel="noopener noreferrer"><code>(url.as_str())</code></a>
                } else {
                    <code>(rule.host.as_str())</code>
                }
            </td>
            <td><code>(rule.upstream.as_str())</code></td>
            <td>
                if rule.enabled {
                    <span class="pill on">"已启用"</span>
                } else {
                    <span class="pill">"已停用"</span>
                }
            </td>
            <td>
                <div class="row-actions">
                    <a href=(format!("{}?edit={}", page.home, rule.host))>"编辑"</a>
                    <form action=(page.manage.as_str()) method="post">
                        (tokens(cx, page, &rule.host))
                        <button class="text-button" type="submit" name="action" value="toggle">
                            (if rule.enabled { "停用" } else { "启用" })
                        </button>
                    </form>
                    <a class="delete-link" href=(format!("{}?remove={}", page.home, rule.host))>"删除"</a>
                </div>
            </td>
        </tr>
    }.boxed()
}

pub(crate) fn message(status: StatusCode, text: &'static str) -> Response {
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

#[derive(Default, Deserialize)]
#[serde(default)]
struct ShowQuery {
    new: String,
    edit: String,
    remove: String,
    saved: String,
    https_saved: String,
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
            let mut page = Page::new(vec![], String::new(), token, state.https.clone());
            page.rules_error = Some(reason.clone());
            page.https_saved = query.https_saved == "1";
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

    let mut page = Page::new(rules, revision, token, state.https.clone());
    page.editor = editor;
    page.remove = remove;
    page.saved = query.saved == "1";
    page.https_saved = query.https_saved == "1";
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
                    return saved_redirect("saved");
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
    );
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
            eprintln!("save dashboard rules: {err}");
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
        );
        page.editor = Some(form.editor());
        page.error = STALE.into();
        page.stale = true;
        let html = page.render().await.unwrap();
        // Topcoat escapes quotes in quoted attributes, where angle brackets
        // are inert. The only script-looking bytes must remain inside value.
        assert!(html.contains("value=\"&quot;><script>alert(1)</script>\""));
        assert_eq!(html.matches("<script").count(), 1);
        assert!(!html.contains("hx-"));
        assert!(html.contains("<fieldset disabled"));
        assert!(!html.contains("name=\"action\" value=\"save\""));
    }
}
