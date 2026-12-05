use crate::{
    APP_PREFIX, AppState, dashboard, fnos_certs,
    gateway::Admin,
    https_config::{HttpsConfig, SettingsError},
};
use axum::{
    Extension, Form,
    extract::{State, rejection::FormRejection},
    http::StatusCode,
    response::Response,
};
use serde::Deserialize;
use topcoat::{
    context::Cx,
    view::{ViewExt, view},
};

#[derive(Deserialize)]
pub(crate) struct HttpsForm {
    csrf: String,
    revision: String,
    port: u16,
    certificate: String,
}

pub(crate) struct SettingsView {
    form: HttpsForm,
    catalog: Vec<String>,
    error: Option<String>,
    stale: bool,
}

impl SettingsView {
    pub(crate) async fn load(
        state: &AppState,
        admin: Admin,
        draft: Option<HttpsForm>,
        error: Option<String>,
    ) -> Result<Self, String> {
        let settings = state.https_settings.clone();
        let (snapshot, catalog) =
            tokio::task::spawn_blocking(move || (settings.snapshot(), fnos_certs::domains()))
                .await
                .map_err(|err| err.to_string())?;
        let snapshot = snapshot.map_err(|err| err.to_string())?;
        let (port, certificate, config_error) = match snapshot.config {
            Ok(Some(config)) => (config.port, config.certificate, None),
            Ok(None) => (443, String::new(), None),
            Err(err) => (443, String::new(), Some(format!("HTTPS 配置无效：{err}"))),
        };
        let stale = draft
            .as_ref()
            .is_some_and(|form| form.revision != snapshot.revision);
        let form = draft.unwrap_or(HttpsForm {
            csrf: dashboard::csrf_token(&state.csrf_key, admin),
            revision: snapshot.revision,
            port,
            certificate,
        });
        let catalog = catalog.unwrap_or_else(|err| {
            tracing::warn!(error = %err, "Unable to read fnOS certificate catalog");
            Vec::new()
        });
        Ok(Self {
            form,
            catalog,
            error: error.or(config_error),
            stale,
        })
    }

    pub(crate) fn view<'a>(&'a self, cx: &'a Cx) -> topcoat::view::BoxView<'a> {
        let form = &self.form;
        let missing = !form.certificate.is_empty() && !self.catalog.contains(&form.certificate);
        view! {
            <section class="settings-panel" aria-label="HTTPS 设置">
                <form id="https-form" action=(format!("{APP_PREFIX}/https")) method="post">
                    <input type="hidden" name="csrf" value=(form.csrf.as_str())>
                    <input type="hidden" name="revision" value=(form.revision.as_str())>
                    <fieldset disabled=(self.stale) class="https-fields">
                        <label>"HTTPS 端口"<input type="number" name="port" value=(form.port.to_string()) min="1" max="65535" required=""></label>
                        <label>"飞牛系统证书"
                            <span class="select-control"><select name="certificate" required="">
                                <option value="" selected=(form.certificate.is_empty()) disabled="">"请选择证书"</option>
                                if missing {
                                    <option value=(form.certificate.as_str()) selected="">(form.certificate.as_str()) "（不可用）"</option>
                                }
                                for domain in &self.catalog {
                                    <option value=(domain.as_str()) selected=(domain == &form.certificate)>(domain.as_str())</option>
                                }
                            </select></span>
                        </label>
                        <button class="button" type="submit">"保存设置"</button>
                    </fieldset>
                </form>
                if self.stale {
                    <p class="field-error">"设置已有更新，草稿未保存。"<a href=(dashboard::home())>"重新加载最新设置"</a></p>
                }
                if let Some(error) = &self.error {
                    <p class="field-error" role="alert">(error.as_str())</p>
                } else if self.catalog.is_empty() {
                    <p class="field-note">"未找到系统证书，请先在飞牛申请或检查读取权限。"</p>
                }
            </section>
        }.boxed()
    }
}

pub(crate) async fn save(
    State(state): State<AppState>,
    Extension(admin): Extension<Admin>,
    form: Result<Form<HttpsForm>, FormRejection>,
) -> Response {
    let Form(form) = match form {
        Ok(form) => form,
        Err(err) => return dashboard::message(err.status(), "无法读取 HTTPS 设置表单。"),
    };
    if !dashboard::valid_csrf(&state.csrf_key, admin, &form.csrf) {
        return dashboard::message(StatusCode::FORBIDDEN, "表单已失效，请重新打开管理页。");
    }
    let config = match HttpsConfig::new(form.port, form.certificate.clone()) {
        Ok(config) => config,
        Err(err) => {
            return dashboard::https_response(
                state,
                admin,
                form,
                StatusCode::UNPROCESSABLE_ENTITY,
                err.to_string(),
            )
            .await;
        }
    };
    let settings = state.https_settings.clone();
    let revision = form.revision.clone();
    let result = tokio::task::spawn_blocking(move || settings.save(config, &revision)).await;
    match result {
        Ok(Ok(())) => {
            tracing::info!(admin = admin.0, port = form.port, certificate = %form.certificate, "HTTPS settings saved; restart required");
            dashboard::home_redirect()
        }
        Ok(Err(err)) => {
            let (status, text) = match err {
                SettingsError::Stale => (
                    StatusCode::PRECONDITION_FAILED,
                    "设置已更新，请重新加载。".into(),
                ),
                SettingsError::Invalid(err) => {
                    tracing::warn!(error = %err, "HTTPS settings rejected");
                    (
                        StatusCode::UNPROCESSABLE_ENTITY,
                        format!("证书或端口无效：{err}"),
                    )
                }
                SettingsError::Io(err) => {
                    tracing::error!(error = %err, "Unable to save HTTPS settings");
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "保存失败，请查看 ferry.log。".into(),
                    )
                }
            };
            dashboard::https_response(state, admin, form, status, text).await
        }
        Err(err) => {
            tracing::error!(error = %err, "HTTPS settings task failed");
            dashboard::message(
                StatusCode::INTERNAL_SERVER_ERROR,
                "保存失败，请查看 ferry.log。",
            )
        }
    }
}
