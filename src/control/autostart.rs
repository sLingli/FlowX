use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::autostart::{
    AutostartBackend, AutostartError, AutostartModePreference, AutostartStatus, apply_autostart,
    apply_autostart_with_backend, query_status, query_status_with_backend,
};
use crate::control::ControlError;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutostartUpdateRequest {
    pub enabled: bool,
    pub mode: Option<String>,
    pub hidden_console: Option<bool>,
}

pub fn resolve_default_config_path(config_store_path: Option<&Path>) -> PathBuf {
    if let Some(p) = config_store_path {
        return p.to_path_buf();
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        return dir.join("flowx.xml");
    }
    PathBuf::from("flowx.xml")
}

pub fn parse_mode_preference(raw: Option<&str>) -> Result<AutostartModePreference, ControlError> {
    match raw {
        None => Ok(AutostartModePreference::Auto),
        Some(s) => AutostartModePreference::parse(s).ok_or_else(|| {
            ControlError::bad_request("ERR_AUTOSTART_INVALID_MODE", "error.autostart_invalid_mode")
        }),
    }
}

fn map_autostart_error(err: AutostartError, is_query: bool) -> ControlError {
    match err {
        AutostartError::RequiresAdmin(detail) => ControlError::conflict_with_detail(
            "ERR_AUTOSTART_REQUIRES_ADMIN",
            "error.autostart_requires_admin",
            detail,
        ),
        AutostartError::LowIntegrity(detail) => ControlError::conflict_with_detail(
            "ERR_AUTOSTART_LOW_INTEGRITY",
            "error.autostart_low_integrity",
            detail,
        ),
        AutostartError::InvalidPath(detail) => ControlError::bad_request_with_detail(
            "ERR_AUTOSTART_INVALID_PATH",
            "error.autostart_invalid_path",
            detail,
        ),
        AutostartError::BackendFailed(detail) => {
            if is_query {
                ControlError::internal_with_detail(
                    "ERR_AUTOSTART_STATUS_FAILED",
                    "error.autostart_status_failed",
                    detail,
                )
            } else {
                ControlError::internal_with_detail(
                    "ERR_AUTOSTART_APPLY_FAILED",
                    "error.autostart_apply_failed",
                    detail,
                )
            }
        }
    }
}

pub fn get_autostart_status(config_path: &Path) -> Result<AutostartStatus, ControlError> {
    query_status(config_path).map_err(|e| map_autostart_error(e, true))
}

pub fn get_autostart_status_with_backend(
    backend: &dyn AutostartBackend,
    exe_path: Option<&Path>,
    config_path: Option<&Path>,
) -> Result<AutostartStatus, ControlError> {
    query_status_with_backend(backend, exe_path, config_path, None)
        .map_err(|e| map_autostart_error(e, true))
}

pub fn apply_autostart_update(
    req: AutostartUpdateRequest,
    config_path: &Path,
) -> Result<AutostartStatus, ControlError> {
    let mode_pref = parse_mode_preference(req.mode.as_deref())?;
    let hidden_console = req.hidden_console.unwrap_or(true);
    apply_autostart(req.enabled, mode_pref, hidden_console, config_path)
        .map_err(|e| map_autostart_error(e, false))
}

pub fn apply_autostart_update_with_backend(
    backend: &dyn AutostartBackend,
    req: AutostartUpdateRequest,
    exe_path: &Path,
    config_path: &Path,
) -> Result<AutostartStatus, ControlError> {
    let mode_pref = parse_mode_preference(req.mode.as_deref())?;
    let hidden_console = req.hidden_console.unwrap_or(true);
    apply_autostart_with_backend(
        backend,
        req.enabled,
        mode_pref,
        hidden_console,
        exe_path,
        config_path,
    )
    .map_err(|e| map_autostart_error(e, false))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autostart::AutostartMode;
    use crate::autostart::test_support::MockAutostartBackend;
    use crate::control::ControlErrorKind;

    #[test]
    fn test_control_autostart_validation_and_error_mapping() {
        let exe = PathBuf::from(r"C:\FlowX\flowx.exe");
        let cfg = PathBuf::from(r"C:\FlowX\flowx.xml");
        let backend = MockAutostartBackend::new(false, false);

        // 1. Invalid mode returns 400 ERR_AUTOSTART_INVALID_MODE
        let bad_mode = apply_autostart_update_with_backend(
            &backend,
            AutostartUpdateRequest {
                enabled: true,
                mode: Some("bogus".to_string()),
                hidden_console: None,
            },
            &exe,
            &cfg,
        )
        .unwrap_err();
        assert_eq!(bad_mode.kind, ControlErrorKind::BadRequest);
        assert_eq!(bad_mode.code, "ERR_AUTOSTART_INVALID_MODE");

        // 2. Standard auto-select defaults hidden_console=true
        let enabled = apply_autostart_update_with_backend(
            &backend,
            AutostartUpdateRequest {
                enabled: true,
                mode: None,
                hidden_console: None,
            },
            &exe,
            &cfg,
        )
        .unwrap();
        assert!(enabled.enabled);
        assert_eq!(enabled.mode, Some(AutostartMode::Standard));
        assert!(enabled.hidden_console);

        // 3. Elevated request without admin returns 409 ERR_AUTOSTART_REQUIRES_ADMIN
        let need_admin = apply_autostart_update_with_backend(
            &backend,
            AutostartUpdateRequest {
                enabled: true,
                mode: Some("elevated".to_string()),
                hidden_console: Some(true),
            },
            &exe,
            &cfg,
        )
        .unwrap_err();
        assert_eq!(need_admin.kind, ControlErrorKind::Conflict);
        assert_eq!(need_admin.code, "ERR_AUTOSTART_REQUIRES_ADMIN");
        assert!(need_admin.detail.is_some());

        // 4. Low integrity returns 409 ERR_AUTOSTART_LOW_INTEGRITY
        let low_il = MockAutostartBackend::new(false, true);
        let low_err = apply_autostart_update_with_backend(
            &low_il,
            AutostartUpdateRequest {
                enabled: true,
                mode: Some("standard".to_string()),
                hidden_console: Some(true),
            },
            &exe,
            &cfg,
        )
        .unwrap_err();
        assert_eq!(low_err.kind, ControlErrorKind::Conflict);
        assert_eq!(low_err.code, "ERR_AUTOSTART_LOW_INTEGRITY");

        // 5. Untrusted UNC path returns 400 ERR_AUTOSTART_INVALID_PATH
        let unc_err = apply_autostart_update_with_backend(
            &backend,
            AutostartUpdateRequest {
                enabled: true,
                mode: Some("standard".to_string()),
                hidden_console: Some(true),
            },
            Path::new(r"\\attacker\share\flowx.exe"),
            &cfg,
        )
        .unwrap_err();
        assert_eq!(unc_err.kind, ControlErrorKind::BadRequest);
        assert_eq!(unc_err.code, "ERR_AUTOSTART_INVALID_PATH");
        assert!(unc_err.detail.is_some());

        // 6. Status query backend error maps to ERR_AUTOSTART_STATUS_FAILED (not APPLY_FAILED),
        //    and task_query_warning propagates cleanly into AutostartStatus.warning
        let warn_backend = MockAutostartBackend::new(false, false);
        warn_backend.state.lock().unwrap().task_query_warning =
            Some("COM task inspection denied (0x80070005)".to_string());
        let warn_st =
            get_autostart_status_with_backend(&warn_backend, Some(&exe), Some(&cfg)).unwrap();
        assert!(
            warn_st
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("0x80070005")),
            "task_query_warning must propagate to AutostartStatus.warning: {:?}",
            warn_st.warning
        );

        warn_backend.faults.lock().unwrap().fail_query_state = Some(
            crate::autostart::AutostartError::BackendFailed("advapi32 registry failure".into()),
        );
        let status_err =
            get_autostart_status_with_backend(&warn_backend, Some(&exe), Some(&cfg)).unwrap_err();
        assert_eq!(status_err.kind, ControlErrorKind::Internal);
        assert_eq!(status_err.code, "ERR_AUTOSTART_STATUS_FAILED");
        assert_eq!(status_err.message_key, "error.autostart_status_failed");
        assert!(
            status_err
                .detail
                .as_deref()
                .is_some_and(|d| d.contains("advapi32 registry failure"))
        );
    }
}
