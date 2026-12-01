use std::path::PathBuf;
use std::sync::Arc;

use crate::api::{JSON_CONTENT_TYPE, control_error_to_http, serde_json_to_string};
use crate::autostart::AutostartBackend;
use crate::config::ConfigStore;
use crate::control::ControlError;
use crate::control::autostart::{
    AutostartUpdateRequest, apply_autostart_update, apply_autostart_update_with_backend,
    get_autostart_status, get_autostart_status_with_backend, resolve_default_config_path,
};
use crate::i18n::{Locale, json_error};

pub(super) async fn handle_autostart_status(
    config_store: Option<Arc<ConfigStore>>,
    backend_override: Option<Arc<dyn AutostartBackend>>,
    locale: Locale,
) -> (&'static str, &'static str, String) {
    let cfg_path: PathBuf =
        resolve_default_config_path(config_store.as_deref().map(ConfigStore::path));
    let join_res = tokio::task::spawn_blocking(move || match backend_override {
        Some(backend) => {
            let exe = std::env::current_exe().ok();
            get_autostart_status_with_backend(backend.as_ref(), exe.as_deref(), Some(&cfg_path))
        }
        None => get_autostart_status(&cfg_path),
    })
    .await;

    match join_res {
        Ok(Ok(status)) => ("200 OK", JSON_CONTENT_TYPE, serde_json_to_string(&status)),
        Ok(Err(err)) => control_error_to_http(err, locale),
        Err(join_err) => control_error_to_http(
            ControlError::internal_with_detail(
                "ERR_AUTOSTART_STATUS_FAILED",
                "error.autostart_status_failed",
                format!("Autostart status background task failed: {join_err}"),
            ),
            locale,
        ),
    }
}

pub(super) async fn handle_autostart_update(
    req_body: &str,
    config_store: Option<Arc<ConfigStore>>,
    backend_override: Option<Arc<dyn AutostartBackend>>,
    locale: Locale,
) -> (&'static str, &'static str, String) {
    let req = match serde_json::from_str::<AutostartUpdateRequest>(req_body) {
        Ok(r) => r,
        Err(_) => {
            return (
                "400 Bad Request",
                JSON_CONTENT_TYPE,
                json_error(
                    locale,
                    "ERR_INVALID_AUTOSTART_BODY",
                    "error.invalid_autostart_body",
                ),
            );
        }
    };

    let cfg_path: PathBuf =
        resolve_default_config_path(config_store.as_deref().map(ConfigStore::path));
    let join_res = tokio::task::spawn_blocking(move || match backend_override {
        Some(backend) => {
            let exe =
                std::env::current_exe().unwrap_or_else(|_| PathBuf::from(r"C:\FlowX\flowx.exe"));
            apply_autostart_update_with_backend(backend.as_ref(), req, &exe, &cfg_path)
        }
        None => apply_autostart_update(req, &cfg_path),
    })
    .await;

    match join_res {
        Ok(Ok(status)) => ("200 OK", JSON_CONTENT_TYPE, serde_json_to_string(&status)),
        Ok(Err(err)) => control_error_to_http(err, locale),
        Err(join_err) => control_error_to_http(
            ControlError::internal_with_detail(
                "ERR_AUTOSTART_APPLY_FAILED",
                "error.autostart_apply_failed",
                format!("Autostart update background task failed: {join_err}"),
            ),
            locale,
        ),
    }
}
