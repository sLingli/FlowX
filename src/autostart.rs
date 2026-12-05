mod windows;

use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::transparent::quote_windows_arg;
use crate::transparent::windivert_ffi::is_trusted_local_absolute_path;

pub use windows::{
    AsyncLogFlusher, AsyncRotatingLogWriter, BackgroundReadyNotifier, MAX_BACKGROUND_LOG_BYTES,
    RotatingLogFile, WindowsAutostartBackend, WindowsEndSessionMonitor, open_background_log_file,
    open_background_log_file_in, open_background_log_writer, open_background_log_writer_in,
    spawn_background_worker,
};

pub const AUTOSTART_RUN_VALUE_NAME: &str = "FlowX";
pub const AUTOSTART_TASK_NAME: &str = r"\FlowX\AutoStart";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AutostartMode {
    /// HKCU\Software\Microsoft\Windows\CurrentVersion\Run（标准用户，无需管理员权限）
    Standard,
    /// Windows 任务计划程序 \FlowX\AutoStart（ONLOGON + HighestAvailable，免 UAC 管理员自启）
    Elevated,
}

impl AutostartMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Elevated => "elevated",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutostartModePreference {
    Auto,
    Standard,
    Elevated,
}

impl AutostartModePreference {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "standard" | "run" | "registry" => Some(Self::Standard),
            "elevated" | "task" | "admin" => Some(Self::Elevated),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutostartConfigTarget {
    pub exe_path: PathBuf,
    pub config_path: PathBuf,
    pub hidden_console: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AutostartStatus {
    pub supported: bool,
    /// 是否处于实际生效自启动状态（已注册且未被 Windows 任务管理器或任务计划程序禁用）
    pub enabled: bool,
    /// 当前生效模式（`"standard"` | `"elevated"` | `null`）
    pub mode: Option<AutostartMode>,
    /// 注册项存在但被 Windows 任务管理器 `StartupApproved` 或任务计划禁用
    pub blocked_by_windows: bool,
    /// 注册表项与计划任务同时存在（建议重新启用收敛为单一模式）
    pub conflict_dual_entries: bool,
    /// 当前进程是否具备配置/管理提权计划任务的管理员权限
    pub can_configure_elevated: bool,
    /// 当前进程是否运行在 Windows 低完整性级别
    pub low_integrity: bool,
    pub executable_path: Option<String>,
    pub config_path: Option<String>,
    pub hidden_console: bool,
    pub command_line: Option<String>,
    pub task_name: Option<String>,
    /// 已注册的可执行文件或配置文件路径与当前实例不一致
    pub path_mismatch: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutostartError {
    RequiresAdmin(String),
    LowIntegrity(String),
    InvalidPath(String),
    BackendFailed(String),
}

impl fmt::Display for AutostartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RequiresAdmin(m)
            | Self::LowIntegrity(m)
            | Self::InvalidPath(m)
            | Self::BackendFailed(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for AutostartError {}

#[derive(Debug, Clone, Default)]
pub struct RawAutostartState {
    pub run_command: Option<String>,
    /// `HKCU\...\Run\FlowX` 值存在但不是有效非空字符串（例如空串或非 REG_SZ/REG_EXPAND_SZ 类型）
    pub run_value_exists: bool,
    pub run_startup_approved: Option<Vec<u8>>,
    pub task_xml: Option<String>,
    pub task_query_warning: Option<String>,
    pub is_elevated: bool,
    pub is_low_integrity: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAutostartEntry {
    pub executable_path: String,
    pub config_path: Option<String>,
    pub hidden_console: bool,
    pub enabled_in_task: bool,
}

pub trait AutostartBackend: Send + Sync {
    fn query_state(&self) -> Result<RawAutostartState, AutostartError>;
    fn set_run_entry(&self, command_line: &str) -> Result<(), AutostartError>;
    fn remove_run_entry(&self) -> Result<(), AutostartError>;
    fn clear_startup_approved(&self) -> Result<(), AutostartError>;
    fn install_elevated_task(&self, target: &AutostartConfigTarget) -> Result<(), AutostartError>;
    /// 按原样 XML 回滚恢复既有计划任务（保留原 `<Enabled>` 开关、无 `--config` 或自定义参数等完整定义）
    fn restore_elevated_task_xml(&self, raw_xml: &str) -> Result<(), AutostartError>;
    fn remove_elevated_task(&self) -> Result<(), AutostartError>;
}

/// 剥离 `\\?\` 磁盘前缀并清理 `..`/`.` 后的可信本地绝对路径（用于固化进启动命令与任务计划 XML）
fn normalize_trusted_local_path(raw: &Path, label: &str) -> Result<PathBuf, AutostartError> {
    let abs = std::path::absolute(raw).map_err(|e| {
        AutostartError::InvalidPath(format!(
            "Failed to resolve absolute {label} path '{}': {e}",
            raw.display()
        ))
    })?;
    let abs_str = abs.to_string_lossy();
    let cleaned = abs_str
        .strip_prefix(r"\\?\")
        .filter(|rest| {
            let b = rest.as_bytes();
            b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
        })
        .map(PathBuf::from)
        .unwrap_or(abs);

    if !is_trusted_local_absolute_path(&cleaned) {
        return Err(AutostartError::InvalidPath(format!(
            "Refusing to register untrusted {label} path '{}' (must be a local Windows disk path without UNC, traversal, or control characters)",
            cleaned.display()
        )));
    }
    if cleaned.to_string_lossy().contains('%') {
        return Err(AutostartError::InvalidPath(format!(
            "Refusing to register {label} path '{}' containing '%' because Windows Task Scheduler expands environment variable tokens",
            cleaned.display()
        )));
    }
    Ok(cleaned)
}

pub fn resolve_autostart_target(
    config_path: &Path,
    hidden_console: bool,
) -> Result<AutostartConfigTarget, AutostartError> {
    let exe = std::env::current_exe().map_err(|e| {
        AutostartError::InvalidPath(format!("Failed to locate current flowx.exe path: {e}"))
    })?;
    resolve_autostart_target_with_exe(&exe, config_path, hidden_console)
}

pub fn resolve_autostart_target_with_exe(
    exe_path: &Path,
    config_path: &Path,
    hidden_console: bool,
) -> Result<AutostartConfigTarget, AutostartError> {
    let norm_exe = normalize_trusted_local_path(exe_path, "executable")?;
    let norm_cfg = normalize_trusted_local_path(config_path, "config")?;
    Ok(AutostartConfigTarget {
        exe_path: norm_exe,
        config_path: norm_cfg,
        hidden_console,
    })
}

/// 构造 `HKCU\...\Run` 的完整命令行（`flowx.exe serve --config <ABS> [--background]`）
pub fn build_run_command_line(target: &AutostartConfigTarget) -> String {
    let mut parts = vec![
        quote_windows_arg(&target.exe_path.to_string_lossy()),
        "serve".to_string(),
        "--config".to_string(),
        quote_windows_arg(&target.config_path.to_string_lossy()),
    ];
    if target.hidden_console {
        parts.push("--background".to_string());
    }
    parts.join(" ")
}

/// 构造计划任务 `<Arguments>` 字符串
pub fn build_task_arguments(target: &AutostartConfigTarget) -> String {
    let mut parts = vec![
        "serve".to_string(),
        "--config".to_string(),
        quote_windows_arg(&target.config_path.to_string_lossy()),
    ];
    if target.hidden_console {
        parts.push("--background".to_string());
    }
    parts.join(" ")
}

/// 按 Windows `CommandLineToArgvW` 词法拆分命令行参数，与 `quote_windows_arg` 互逆
pub fn parse_windows_command_line(cmd: &str) -> Vec<String> {
    let mut args = Vec::new();
    let chars: Vec<char> = cmd.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        while i < chars.len() && matches!(chars[i], ' ' | '\t') {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let mut arg = String::new();
        let mut in_quotes = false;
        while i < chars.len() {
            match chars[i] {
                ' ' | '\t' if !in_quotes => break,
                '\\' => {
                    let mut slashes = 0usize;
                    while i < chars.len() && chars[i] == '\\' {
                        slashes += 1;
                        i += 1;
                    }
                    if i < chars.len() && chars[i] == '"' {
                        for _ in 0..(slashes / 2) {
                            arg.push('\\');
                        }
                        if slashes % 2 == 1 {
                            arg.push('"');
                        } else {
                            in_quotes = !in_quotes;
                        }
                        i += 1;
                    } else {
                        for _ in 0..slashes {
                            arg.push('\\');
                        }
                    }
                }
                '"' => {
                    in_quotes = !in_quotes;
                    i += 1;
                }
                c => {
                    arg.push(c);
                    i += 1;
                }
            }
        }
        args.push(arg);
    }
    args
}

pub fn parse_run_command_line(raw: &str) -> Option<ParsedAutostartEntry> {
    let argv = parse_windows_command_line(raw);
    let exe = argv.first()?.trim().to_string();
    if exe.is_empty() {
        return None;
    }
    let mut config_path = None;
    let mut hidden_console = false;
    let mut i = 1usize;
    while i < argv.len() {
        if argv[i] == "--config" {
            if let Some(v) = argv.get(i + 1) {
                config_path = Some(v.clone());
            }
            i += 2;
            continue;
        }
        if let Some(v) = argv[i].strip_prefix("--config=") {
            config_path = Some(v.to_string());
        } else if argv[i] == "--background" || argv[i] == "--background-worker" {
            hidden_console = true;
        }
        i += 1;
    }
    Some(ParsedAutostartEntry {
        executable_path: exe,
        config_path,
        hidden_console,
        enabled_in_task: true,
    })
}

/// 解析 Windows `Explorer\StartupApproved\Run` 12 字节二进制标记：
/// 首字节为奇数（常见 `0x03`、`0x07`）表示用户已在任务管理器「启动应用」中禁用该项；
/// 首字节为偶数（常见 `0x02`、`0x06`）或无记录表示启用。
pub fn is_startup_approved_disabled(raw_bytes: &[u8]) -> bool {
    raw_bytes.first().is_some_and(|&b| b & 1 == 1)
}

fn xml_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// 生成符合 Windows Task Scheduler 1.2 规范的 UTF-16LE 任务定义 XML
pub fn build_scheduled_task_xml(target: &AutostartConfigTarget, user_sid: &str) -> String {
    let exe_str = target.exe_path.to_string_lossy();
    let args_str = build_task_arguments(target);
    let work_dir = target
        .config_path
        .parent()
        .or_else(|| target.exe_path.parent())
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();

    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>FlowX Transparent Proxy and Process Routing Engine (Auto-start on logon)</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user_sid}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user_sid}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{command}</Command>
      <Arguments>{arguments}</Arguments>
      <WorkingDirectory>{work_dir}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"#,
        user_sid = xml_escape(user_sid),
        command = xml_escape(&exe_str),
        arguments = xml_escape(&args_str),
        work_dir = xml_escape(&work_dir),
    )
}

/// 使用 `quick_xml` 解析 `schtasks /Query /XML` 输出的计划任务定义
pub fn parse_scheduled_task_xml(xml: &str) -> Option<ParsedAutostartEntry> {
    use quick_xml::Reader;
    use quick_xml::events::Event;

    let mut reader = Reader::from_str(xml);
    let mut stack: Vec<String> = Vec::new();
    let mut text_buf = String::new();
    let mut command: Option<String> = None;
    let mut arguments: Option<String> = None;
    let mut settings_enabled = true;
    let mut logon_trigger_enabled = true;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                stack.push(local);
                text_buf.clear();
            }
            Ok(Event::Text(t)) => {
                let chunk = t.unescape().ok()?;
                text_buf.push_str(&chunk);
            }
            Ok(Event::CData(c)) => {
                text_buf.push_str(&String::from_utf8_lossy(c.as_ref()));
            }
            Ok(Event::End(_)) => {
                let trimmed = text_buf.trim();
                if !trimmed.is_empty() {
                    let path: Vec<&str> = stack.iter().map(String::as_str).collect();
                    match path.as_slice() {
                        [.., "Exec", "Command"] => command = Some(trimmed.to_string()),
                        [.., "Exec", "Arguments"] => arguments = Some(trimmed.to_string()),
                        [.., "Settings", "Enabled"] => {
                            settings_enabled = !trimmed.eq_ignore_ascii_case("false");
                        }
                        [.., "LogonTrigger", "Enabled"] => {
                            logon_trigger_enabled = !trimmed.eq_ignore_ascii_case("false");
                        }
                        _ => {}
                    }
                }
                text_buf.clear();
                stack.pop();
            }
            Ok(Event::Eof) => break,
            Err(_) => return None,
            _ => {}
        }
    }

    let raw_cmd = command?.trim().to_string();
    if raw_cmd.is_empty() {
        return None;
    }
    // 兼容 <Command> 被额外引号包裹或未包裹两种形式
    let exe_clean = raw_cmd.trim_matches('"').to_string();
    let combined = match arguments
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(args) => format!("{} {}", quote_windows_arg(&exe_clean), args),
        None => quote_windows_arg(&exe_clean),
    };
    let mut parsed = parse_run_command_line(&combined)?;
    parsed.enabled_in_task = settings_enabled && logon_trigger_enabled;
    Some(parsed)
}

fn normalize_path_for_compare(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"');
    let stripped = trimmed
        .strip_prefix(r"\\?\")
        .filter(|rest| {
            let b = rest.as_bytes();
            b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
        })
        .unwrap_or(trimmed);
    let slash_norm = stripped.replace('/', "\\");
    let no_trailing = if slash_norm.len() > 3 {
        slash_norm.trim_end_matches('\\')
    } else {
        slash_norm.as_str()
    };
    no_trailing.to_lowercase()
}

fn compute_path_mismatch(
    entry: &ParsedAutostartEntry,
    current_exe: Option<&Path>,
    current_config: Option<&Path>,
) -> bool {
    if let Some(cur_exe) = current_exe {
        let cur_norm = normalize_path_for_compare(&cur_exe.to_string_lossy());
        let reg_norm = normalize_path_for_compare(&entry.executable_path);
        if cur_norm != reg_norm {
            return true;
        }
    }
    if let Some(cur_cfg) = current_config {
        let cur_cfg_abs = std::path::absolute(cur_cfg).unwrap_or_else(|_| cur_cfg.to_path_buf());
        let cur_norm = normalize_path_for_compare(&cur_cfg_abs.to_string_lossy());
        match entry.config_path.as_deref() {
            Some(reg_cfg) => {
                if cur_norm != normalize_path_for_compare(reg_cfg) {
                    return true;
                }
            }
            None => return true,
        }
    }
    false
}

pub fn query_status_with_backend(
    backend: &dyn AutostartBackend,
    current_exe: Option<&Path>,
    current_config: Option<&Path>,
    extra_warning: Option<String>,
) -> Result<AutostartStatus, AutostartError> {
    let raw = backend.query_state()?;
    let run_entry = raw.run_command.as_deref().and_then(parse_run_command_line);
    let task_entry = raw.task_xml.as_deref().and_then(parse_scheduled_task_xml);

    let has_run = run_entry.is_some() || raw.run_value_exists;
    let has_task = task_entry.is_some();
    let conflict_dual_entries = has_run && has_task;

    let mut warnings: Vec<String> = Vec::new();
    if let Some(w) = raw.task_query_warning {
        warnings.push(w);
    }
    if raw.run_value_exists && run_entry.is_none() {
        warnings.push(
            "Malformed or non-string HKCU\\...\\Run\\FlowX registry value detected; re-apply or disable auto-start to clean it up."
                .to_string(),
        );
    }
    if let Some(w) = extra_warning {
        warnings.push(w);
    }

    let run_blocked = raw
        .run_startup_approved
        .as_deref()
        .is_some_and(is_startup_approved_disabled);

    let format_task_cmd = |te: &ParsedAutostartEntry| -> String {
        match te.config_path.as_deref().filter(|s| !s.is_empty()) {
            Some(cfg) => format!(
                "{} {}",
                quote_windows_arg(&te.executable_path),
                build_task_arguments(&AutostartConfigTarget {
                    exe_path: PathBuf::from(&te.executable_path),
                    config_path: PathBuf::from(cfg),
                    hidden_console: te.hidden_console,
                })
            ),
            None => {
                let mut parts = vec![quote_windows_arg(&te.executable_path), "serve".to_string()];
                if te.hidden_console {
                    parts.push("--background".to_string());
                }
                parts.join(" ")
            }
        }
    };

    let (enabled, mode, blocked_by_windows, active_entry, command_line, task_name) = match (
        task_entry, run_entry,
    ) {
        // 双项并存且提权计划任务被禁用、但 HKCU\Run 仍处于激活状态：
        // 实际登录仍会以标准用户启动，绝不能误报为 enabled=false / blocked_by_windows=true。
        (Some(te), Some(re)) if !te.enabled_in_task && !run_blocked => {
            warnings.push(
                    "Disabled elevated scheduled task (\\FlowX\\AutoStart) coexists with an active HKCU Run entry; run as Administrator to converge or remove the stale task."
                        .to_string(),
                );
            (
                true,
                Some(AutostartMode::Standard),
                false,
                Some(re),
                raw.run_command.clone(),
                None,
            )
        }
        (Some(te), _) => {
            let blocked = !te.enabled_in_task;
            let cmd = format_task_cmd(&te);
            (
                !blocked,
                Some(AutostartMode::Elevated),
                blocked,
                Some(te),
                Some(cmd),
                Some(AUTOSTART_TASK_NAME.to_string()),
            )
        }
        (None, Some(re)) => (
            !run_blocked,
            Some(AutostartMode::Standard),
            run_blocked,
            Some(re),
            raw.run_command.clone(),
            None,
        ),
        (None, None) => (false, None, false, None, None, None),
    };

    let path_mismatch = active_entry
        .as_ref()
        .is_some_and(|entry| compute_path_mismatch(entry, current_exe, current_config));

    let warning = if warnings.is_empty() {
        None
    } else {
        Some(warnings.join(" | "))
    };

    Ok(AutostartStatus {
        supported: true,
        enabled,
        mode,
        blocked_by_windows,
        conflict_dual_entries,
        can_configure_elevated: raw.is_elevated,
        low_integrity: raw.is_low_integrity,
        executable_path: active_entry.as_ref().map(|e| e.executable_path.clone()),
        config_path: active_entry.as_ref().and_then(|e| e.config_path.clone()),
        hidden_console: active_entry.as_ref().is_none_or(|e| e.hidden_console),
        command_line,
        task_name,
        path_mismatch,
        warning,
    })
}

fn attach_rollback_errors(
    primary: AutostartError,
    rollback_failures: Vec<String>,
) -> AutostartError {
    if rollback_failures.is_empty() {
        return primary;
    }
    let suffix = format!(
        " (rollback also failed: {}; autostart entries may require manual repair)",
        rollback_failures.join("; ")
    );
    match primary {
        AutostartError::RequiresAdmin(m) => AutostartError::RequiresAdmin(format!("{m}{suffix}")),
        AutostartError::LowIntegrity(m) => AutostartError::LowIntegrity(format!("{m}{suffix}")),
        AutostartError::InvalidPath(m) => AutostartError::InvalidPath(format!("{m}{suffix}")),
        AutostartError::BackendFailed(m) => AutostartError::BackendFailed(format!("{m}{suffix}")),
    }
}

pub fn apply_autostart_with_backend(
    backend: &dyn AutostartBackend,
    enabled: bool,
    mode_pref: AutostartModePreference,
    hidden_console: bool,
    current_exe: &Path,
    current_config: &Path,
) -> Result<AutostartStatus, AutostartError> {
    let raw = backend.query_state()?;
    if raw.is_low_integrity {
        return Err(AutostartError::LowIntegrity(
            "Current process is running at Windows Low Mandatory Integrity Level and cannot modify Windows startup entries; move FlowX to a standard directory or run from a normal/Administrator terminal.".to_string(),
        ));
    }

    let prev_task_xml = raw.task_xml.as_deref();
    let has_task = prev_task_xml.is_some();
    let task_state_uncertain = !has_task && raw.task_query_warning.is_some();
    let has_run = raw.run_command.is_some() || raw.run_value_exists;
    let mut extra_warning: Option<String> = None;

    if !enabled {
        if (has_task || task_state_uncertain) && !raw.is_elevated {
            let detail = if has_task {
                "Administrator privileges are required to remove the elevated Windows scheduled task (\\FlowX\\AutoStart)."
                    .to_string()
            } else {
                format!(
                    "Unable to verify whether the elevated Windows scheduled task (\\FlowX\\AutoStart) exists without Administrator privileges ({}); run as Administrator to disable auto-start safely.",
                    raw.task_query_warning.as_deref().unwrap_or("query failed")
                )
            };
            return Err(AutostartError::RequiresAdmin(detail));
        }
        if has_task || task_state_uncertain {
            backend.remove_elevated_task()?;
        }
        if has_run {
            backend.remove_run_entry()?;
        }
        if raw.run_startup_approved.is_some()
            && let Err(e) = backend.clear_startup_approved()
        {
            extra_warning = Some(format!(
                "Auto-start disabled, but failed to clear stale StartupApproved metadata: {e}"
            ));
        }
        return query_status_with_backend(
            backend,
            Some(current_exe),
            Some(current_config),
            extra_warning,
        );
    }

    let target = resolve_autostart_target_with_exe(current_exe, current_config, hidden_console)?;
    let chosen_mode = match mode_pref {
        AutostartModePreference::Auto => {
            if raw.is_elevated {
                AutostartMode::Elevated
            } else {
                AutostartMode::Standard
            }
        }
        AutostartModePreference::Standard => AutostartMode::Standard,
        AutostartModePreference::Elevated => AutostartMode::Elevated,
    };

    match chosen_mode {
        AutostartMode::Elevated => {
            if !raw.is_elevated {
                return Err(AutostartError::RequiresAdmin(
                    "Administrator privileges are required to enable elevated auto-start (Windows Task Scheduler ONLOGON with HighestAvailable).".to_string(),
                ));
            }
            backend.install_elevated_task(&target)?;
            // 严格清理残留的普通注册表启动项；若清理失败：
            // - 计划任务为本次新建（!has_task）则删除该新任务；
            // - 原先已存在双项（has_task && has_run）则按原 XML 逐字回滚恢复原计划任务（保留原启用态/参数）；
            // 任何回滚失败均显式合并进返回错误，绝不静默吞掉。
            if has_run && let Err(err) = backend.remove_run_entry() {
                let mut rb_errors = Vec::new();
                if !has_task {
                    if let Err(rb_err) = backend.remove_elevated_task() {
                        rb_errors.push(format!("failed to remove newly created task: {rb_err}"));
                    }
                } else if let Some(orig_xml) = prev_task_xml
                    && let Err(rb_err) = backend.restore_elevated_task_xml(orig_xml)
                {
                    rb_errors.push(format!(
                        "failed to restore previous elevated task: {rb_err}"
                    ));
                }
                return Err(attach_rollback_errors(err, rb_errors));
            }
            // Run 项已移除后 StartupApproved\Run 对提权计划任务无影响；清理失败降级为非致命告警而非在删除 Run 后报错
            if raw.run_startup_approved.is_some()
                && let Err(e) = backend.clear_startup_approved()
            {
                extra_warning = Some(format!(
                    "Elevated auto-start enabled, but failed to clear stale StartupApproved metadata: {e}"
                ));
            }
        }
        AutostartMode::Standard => {
            if (has_task || task_state_uncertain) && !raw.is_elevated {
                let detail = if has_task {
                    "An elevated auto-start task (\\FlowX\\AutoStart) is currently active; Administrator privileges are required to remove it before switching to standard mode."
                        .to_string()
                } else {
                    format!(
                        "Unable to confirm whether an elevated auto-start task (\\FlowX\\AutoStart) exists without Administrator privileges ({}); run as Administrator before switching to standard mode to prevent dual startup entries.",
                        raw.task_query_warning.as_deref().unwrap_or("query failed")
                    )
                };
                return Err(AutostartError::RequiresAdmin(detail));
            }
            if has_task || task_state_uncertain {
                // 先删除旧提权计划任务再写 HKCU\Run，防止删除失败时残留双启动项
                backend.remove_elevated_task()?;
            }
            let cmd_line = build_run_command_line(&target);
            if let Err(err) = backend.set_run_entry(&cmd_line) {
                let mut rb_errors = Vec::new();
                if let Some(orig_xml) = prev_task_xml
                    && let Err(rb_err) = backend.restore_elevated_task_xml(orig_xml)
                {
                    rb_errors.push(format!(
                        "failed to restore previous elevated task: {rb_err}"
                    ));
                }
                return Err(attach_rollback_errors(err, rb_errors));
            }
            if let Some(ref approved_bytes) = raw.run_startup_approved
                && let Err(err) = backend.clear_startup_approved()
            {
                if is_startup_approved_disabled(approved_bytes) {
                    // 任务管理器禁用标记未清除会导致标准自启实际无法生效：回滚 Run 与原计划任务（原样 XML）并上报所有回滚故障
                    let mut rb_errors = Vec::new();
                    if let Some(ref prev_cmd) = raw.run_command {
                        if let Err(rb_err) = backend.set_run_entry(prev_cmd) {
                            rb_errors.push(format!(
                                "failed to restore previous HKCU Run entry: {rb_err}"
                            ));
                        }
                    } else if let Err(rb_err) = backend.remove_run_entry() {
                        rb_errors.push(format!(
                            "failed to remove newly written HKCU Run entry: {rb_err}"
                        ));
                    }
                    if let Some(orig_xml) = prev_task_xml
                        && let Err(rb_err) = backend.restore_elevated_task_xml(orig_xml)
                    {
                        rb_errors.push(format!(
                            "failed to restore previous elevated task: {rb_err}"
                        ));
                    }
                    return Err(attach_rollback_errors(err, rb_errors));
                }
                extra_warning = Some(format!(
                    "Standard auto-start enabled, but failed to clear non-blocking StartupApproved metadata: {err}"
                ));
            }
        }
    }

    query_status_with_backend(
        backend,
        Some(current_exe),
        Some(current_config),
        extra_warning,
    )
}

fn env_windivert_override_warning(config_path: &Path) -> Option<String> {
    let env_dll = std::env::var("FLOWX_WINDIVERT_DLL").ok()?;
    let trimmed = env_dll.trim();
    if trimmed.is_empty() {
        return None;
    }
    // 若当前通过包装器环境变量 FLOWX_WINDIVERT_DLL 加载自定义驱动，但 XML 未持久化 <DllPath>，
    // 提醒用户开机直启 flowx.exe 不会继承包装器注入的环境变量。
    let has_xml_dll = std::fs::read_to_string(config_path)
        .ok()
        .and_then(|xml| crate::config::ProfileConfig::from_xml(&xml).ok())
        .and_then(|cfg| cfg.transparent_proxy)
        .and_then(|tp| tp.dll_path)
        .is_some_and(|p| !p.trim().is_empty());
    if has_xml_dll {
        return None;
    }
    Some(format!(
        "FLOWX_WINDIVERT_DLL ('{trimmed}') is active in this session but not saved in flowx.xml <DllPath>; run `flowx transparent config --dll-path` if WinDivert is not in flowx.exe's directory."
    ))
}

pub fn query_status(config_path: &Path) -> Result<AutostartStatus, AutostartError> {
    let exe = std::env::current_exe().ok();
    let backend = WindowsAutostartBackend;
    query_status_with_backend(
        &backend,
        exe.as_deref(),
        Some(config_path),
        env_windivert_override_warning(config_path),
    )
}

pub fn apply_autostart(
    enabled: bool,
    mode_pref: AutostartModePreference,
    hidden_console: bool,
    config_path: &Path,
) -> Result<AutostartStatus, AutostartError> {
    let exe = std::env::current_exe().map_err(|e| {
        AutostartError::InvalidPath(format!("Failed to locate current flowx.exe path: {e}"))
    })?;
    let backend = WindowsAutostartBackend;
    let mut status = apply_autostart_with_backend(
        &backend,
        enabled,
        mode_pref,
        hidden_console,
        &exe,
        config_path,
    )?;
    if status.enabled
        && status.warning.is_none()
        && let Some(w) = env_windivert_override_warning(config_path)
    {
        status.warning = Some(w);
    }
    Ok(status)
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::sync::Mutex;
    use std::time::Duration;

    #[derive(Debug, Default)]
    pub struct MockAutostartFaults {
        pub fail_query_state: Option<AutostartError>,
        pub fail_set_run: Option<AutostartError>,
        pub fail_remove_run: Option<AutostartError>,
        pub fail_clear_approved: Option<AutostartError>,
        pub fail_install_task: Option<AutostartError>,
        pub fail_restore_task: Option<AutostartError>,
        pub fail_remove_task: Option<AutostartError>,
        pub apply_delay: Option<Duration>,
    }

    #[derive(Debug, Default)]
    pub struct MockAutostartBackend {
        pub state: Mutex<RawAutostartState>,
        pub faults: Mutex<MockAutostartFaults>,
        pub call_count: std::sync::atomic::AtomicUsize,
    }

    impl MockAutostartBackend {
        pub fn new(is_elevated: bool, is_low_integrity: bool) -> Self {
            Self {
                state: Mutex::new(RawAutostartState {
                    is_elevated,
                    is_low_integrity,
                    ..Default::default()
                }),
                faults: Mutex::new(MockAutostartFaults::default()),
                call_count: std::sync::atomic::AtomicUsize::new(0),
            }
        }

        pub fn total_calls(&self) -> usize {
            self.call_count.load(std::sync::atomic::Ordering::Acquire)
        }
    }

    impl AutostartBackend for MockAutostartBackend {
        fn query_state(&self) -> Result<RawAutostartState, AutostartError> {
            self.call_count
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            if let Some(err) = self.faults.lock().unwrap().fail_query_state.clone() {
                return Err(err);
            }
            Ok(self.state.lock().unwrap().clone())
        }

        fn set_run_entry(&self, command_line: &str) -> Result<(), AutostartError> {
            self.call_count
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            let delay = self.faults.lock().unwrap().apply_delay;
            if let Some(d) = delay {
                std::thread::sleep(d);
            }
            if let Some(err) = self.faults.lock().unwrap().fail_set_run.clone() {
                return Err(err);
            }
            let mut st = self.state.lock().unwrap();
            st.run_command = Some(command_line.to_string());
            st.run_value_exists = true;
            Ok(())
        }

        fn remove_run_entry(&self) -> Result<(), AutostartError> {
            self.call_count
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            if let Some(err) = self.faults.lock().unwrap().fail_remove_run.clone() {
                return Err(err);
            }
            let mut st = self.state.lock().unwrap();
            st.run_command = None;
            st.run_value_exists = false;
            Ok(())
        }

        fn clear_startup_approved(&self) -> Result<(), AutostartError> {
            self.call_count
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            if let Some(err) = self.faults.lock().unwrap().fail_clear_approved.clone() {
                return Err(err);
            }
            self.state.lock().unwrap().run_startup_approved = None;
            Ok(())
        }

        fn install_elevated_task(
            &self,
            target: &AutostartConfigTarget,
        ) -> Result<(), AutostartError> {
            self.call_count
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            let delay = self.faults.lock().unwrap().apply_delay;
            if let Some(d) = delay {
                std::thread::sleep(d);
            }
            if let Some(err) = self.faults.lock().unwrap().fail_install_task.clone() {
                return Err(err);
            }
            let xml = build_scheduled_task_xml(target, "S-1-5-21-1000-2000-3000-1001");
            self.state.lock().unwrap().task_xml = Some(xml);
            Ok(())
        }

        fn restore_elevated_task_xml(&self, raw_xml: &str) -> Result<(), AutostartError> {
            self.call_count
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            let faults = self.faults.lock().unwrap();
            if let Some(err) = faults
                .fail_restore_task
                .clone()
                .or_else(|| faults.fail_install_task.clone())
            {
                return Err(err);
            }
            drop(faults);
            self.state.lock().unwrap().task_xml = Some(raw_xml.to_string());
            Ok(())
        }

        fn remove_elevated_task(&self) -> Result<(), AutostartError> {
            self.call_count
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            if let Some(err) = self.faults.lock().unwrap().fail_remove_task.clone() {
                return Err(err);
            }
            self.state.lock().unwrap().task_xml = None;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::MockAutostartBackend;
    use super::*;

    #[test]
    fn test_run_command_line_roundtrip_and_quoting() {
        let target = AutostartConfigTarget {
            exe_path: PathBuf::from(r"C:\Program Files\FlowX\flowx.exe"),
            config_path: PathBuf::from(r"D:\My Profiles\work flowx.xml"),
            hidden_console: true,
        };
        let cmd = build_run_command_line(&target);
        assert_eq!(
            cmd,
            r#""C:\Program Files\FlowX\flowx.exe" serve --config "D:\My Profiles\work flowx.xml" --background"#
        );
        let parsed = parse_run_command_line(&cmd).unwrap();
        assert_eq!(parsed.executable_path, r"C:\Program Files\FlowX\flowx.exe");
        assert_eq!(
            parsed.config_path.as_deref(),
            Some(r"D:\My Profiles\work flowx.xml")
        );
        assert!(parsed.hidden_console);

        let visible_target = AutostartConfigTarget {
            hidden_console: false,
            ..target
        };
        let cmd_vis = build_run_command_line(&visible_target);
        assert!(!cmd_vis.contains("--background"));
        let parsed_vis = parse_run_command_line(&cmd_vis).unwrap();
        assert!(!parsed_vis.hidden_console);
    }

    #[test]
    fn test_scheduled_task_xml_roundtrip_and_escaping() {
        let target = AutostartConfigTarget {
            exe_path: PathBuf::from(r"C:\Tools\R&D\flowx.exe"),
            config_path: PathBuf::from(r"C:\Users\O'Connor & Co\flowx.xml"),
            hidden_console: true,
        };
        let xml = build_scheduled_task_xml(&target, "S-1-5-21-111-222-333-1001");
        assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(xml.contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"));
        assert!(xml.contains("<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>"));
        assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        assert!(xml.contains("<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>"));
        assert!(xml.contains("R&amp;D"));
        assert!(xml.contains("O&apos;Connor &amp; Co"));

        let parsed = parse_scheduled_task_xml(&xml).expect("must parse task XML");
        assert_eq!(parsed.executable_path, r"C:\Tools\R&D\flowx.exe");
        assert_eq!(
            parsed.config_path.as_deref(),
            Some(r"C:\Users\O'Connor & Co\flowx.xml")
        );
        assert!(parsed.hidden_console);
        assert!(parsed.enabled_in_task);

        let disabled_xml = xml.replace("<Enabled>true</Enabled>", "<Enabled>false</Enabled>");
        let parsed_disabled = parse_scheduled_task_xml(&disabled_xml).unwrap();
        assert!(!parsed_disabled.enabled_in_task);
    }

    #[test]
    fn test_startup_approved_disabled_flags() {
        assert!(!is_startup_approved_disabled(&[]));
        assert!(!is_startup_approved_disabled(&[
            2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
        ]));
        assert!(!is_startup_approved_disabled(&[
            6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
        ]));
        assert!(is_startup_approved_disabled(&[
            3, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8
        ]));
        assert!(is_startup_approved_disabled(&[
            7, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8
        ]));
    }

    #[test]
    fn test_dual_mode_state_machine_and_fail_closed_boundaries() {
        let exe = PathBuf::from(r"C:\FlowX\flowx.exe");
        let cfg = PathBuf::from(r"C:\FlowX\flowx.xml");

        // 1. Standard user: Auto selects Standard (HKCU Run) and rejects Elevated
        let std_backend = MockAutostartBackend::new(false, false);
        let st = apply_autostart_with_backend(
            &std_backend,
            true,
            AutostartModePreference::Auto,
            true,
            &exe,
            &cfg,
        )
        .unwrap();
        assert!(st.enabled);
        assert_eq!(st.mode, Some(AutostartMode::Standard));
        assert!(st.hidden_console);
        assert!(!st.path_mismatch);
        assert!(!st.blocked_by_windows);

        let err_elev = apply_autostart_with_backend(
            &std_backend,
            true,
            AutostartModePreference::Elevated,
            true,
            &exe,
            &cfg,
        )
        .unwrap_err();
        assert!(matches!(err_elev, AutostartError::RequiresAdmin(_)));

        // 2. Task Manager StartupApproved disable sets blocked_by_windows=true & enabled=false;
        //    re-enabling clears StartupApproved override cleanly
        std_backend.state.lock().unwrap().run_startup_approved =
            Some(vec![3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let blocked =
            query_status_with_backend(&std_backend, Some(&exe), Some(&cfg), None).unwrap();
        assert!(!blocked.enabled);
        assert!(blocked.blocked_by_windows);
        assert_eq!(blocked.mode, Some(AutostartMode::Standard));

        let recovered = apply_autostart_with_backend(
            &std_backend,
            true,
            AutostartModePreference::Standard,
            true,
            &exe,
            &cfg,
        )
        .unwrap();
        assert!(recovered.enabled);
        assert!(!recovered.blocked_by_windows);

        // 3. Path mismatch detected when current config or exe moves
        let moved_cfg = PathBuf::from(r"D:\Other\flowx.xml");
        let mismatch =
            query_status_with_backend(&std_backend, Some(&exe), Some(&moved_cfg), None).unwrap();
        assert!(mismatch.path_mismatch);

        // 4. Elevated admin: Auto selects Elevated, removes old HKCU Run entry cleanly
        std_backend.state.lock().unwrap().is_elevated = true;
        let elev_st = apply_autostart_with_backend(
            &std_backend,
            true,
            AutostartModePreference::Auto,
            true,
            &exe,
            &cfg,
        )
        .unwrap();
        assert!(elev_st.enabled);
        assert_eq!(elev_st.mode, Some(AutostartMode::Elevated));
        assert_eq!(elev_st.task_name.as_deref(), Some(AUTOSTART_TASK_NAME));
        assert!(!elev_st.conflict_dual_entries);
        assert!(std_backend.state.lock().unwrap().run_command.is_none());

        // 5. Dropping admin privileges while Elevated task exists -> disable/switch fails closed with RequiresAdmin
        std_backend.state.lock().unwrap().is_elevated = false;
        assert!(matches!(
            apply_autostart_with_backend(
                &std_backend,
                false,
                AutostartModePreference::Auto,
                true,
                &exe,
                &cfg,
            ),
            Err(AutostartError::RequiresAdmin(_))
        ));
        assert!(matches!(
            apply_autostart_with_backend(
                &std_backend,
                true,
                AutostartModePreference::Standard,
                true,
                &exe,
                &cfg,
            ),
            Err(AutostartError::RequiresAdmin(_))
        ));

        // 6. Regaining admin privileges allows switching back to Standard or Disabling completely
        std_backend.state.lock().unwrap().is_elevated = true;
        let back_std = apply_autostart_with_backend(
            &std_backend,
            true,
            AutostartModePreference::Standard,
            false,
            &exe,
            &cfg,
        )
        .unwrap();
        assert!(back_std.enabled);
        assert_eq!(back_std.mode, Some(AutostartMode::Standard));
        assert!(!back_std.hidden_console);
        assert!(std_backend.state.lock().unwrap().task_xml.is_none());

        let disabled = apply_autostart_with_backend(
            &std_backend,
            false,
            AutostartModePreference::Auto,
            true,
            &exe,
            &cfg,
        )
        .unwrap();
        assert!(!disabled.enabled);
        assert_eq!(disabled.mode, None);

        // 7. Low integrity process rejected fail-closed; untrusted UNC path rejected
        let low_backend = MockAutostartBackend::new(false, true);
        assert!(matches!(
            apply_autostart_with_backend(
                &low_backend,
                true,
                AutostartModePreference::Standard,
                true,
                &exe,
                &cfg,
            ),
            Err(AutostartError::LowIntegrity(_))
        ));

        let unc_cfg = PathBuf::from(r"\\fileserver\share\flowx.xml");
        assert!(matches!(
            apply_autostart_with_backend(
                &std_backend,
                true,
                AutostartModePreference::Standard,
                true,
                &exe,
                &unc_cfg,
            ),
            Err(AutostartError::InvalidPath(_))
        ));

        // 8. 非管理员查询计划任务因权限不足/异常返回 task_query_warning 时（task_xml=None），
        //    disable 与切 standard 必须严格 fail-closed 返回 RequiresAdmin 且绝不写入注册表造成双启动项
        let uncertain_backend = MockAutostartBackend::new(false, false);
        uncertain_backend.state.lock().unwrap().task_query_warning = Some(
            "Unable to inspect scheduled task \\FlowX\\AutoStart without Administrator privileges."
                .to_string(),
        );
        assert!(matches!(
            apply_autostart_with_backend(
                &uncertain_backend,
                false,
                AutostartModePreference::Auto,
                true,
                &exe,
                &cfg,
            ),
            Err(AutostartError::RequiresAdmin(_))
        ));
        assert!(matches!(
            apply_autostart_with_backend(
                &uncertain_backend,
                true,
                AutostartModePreference::Standard,
                true,
                &exe,
                &cfg,
            ),
            Err(AutostartError::RequiresAdmin(_))
        ));
        assert!(
            uncertain_backend
                .state
                .lock()
                .unwrap()
                .run_command
                .is_none(),
            "uncertain scheduled task state must not blindly add HKCU Run entry"
        );
    }

    #[test]
    fn test_p2_p3_autostart_transitions_dual_entries_percent_and_xml_chunks() {
        let exe = PathBuf::from(r"C:\FlowX\flowx.exe");
        let cfg = PathBuf::from(r"C:\FlowX\flowx.xml");

        // 1. 拒绝含 '%' 的可执行文件或配置路径（防 Windows Task Scheduler 环境变量展开）
        let backend = MockAutostartBackend::new(true, false);
        let pct_cfg = PathBuf::from(r"C:\Tools\%USERPROFILE%\flowx.xml");
        assert!(matches!(
            apply_autostart_with_backend(
                &backend,
                true,
                AutostartModePreference::Elevated,
                true,
                &exe,
                &pct_cfg,
            ),
            Err(AutostartError::InvalidPath(_))
        ));
        let pct_exe = PathBuf::from(r"C:\FlowX\%TEMP%\flowx.exe");
        assert!(matches!(
            apply_autostart_with_backend(
                &backend,
                true,
                AutostartModePreference::Standard,
                true,
                &pct_exe,
                &cfg,
            ),
            Err(AutostartError::InvalidPath(_))
        ));

        // 2. 分段文本 / XML 注释 / CDATA 拼接在 parse_scheduled_task_xml 中不得互相覆盖或丢空格
        let chunked_xml = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>
  <Settings><Enabled>true</Enabled></Settings>
  <Actions Context="Author">
    <Exec>
      <Command>C:\Tools &amp; Dev<!-- split --><![CDATA[\FlowX\flowx.exe]]></Command>
      <Arguments>serve --config "D:\Work &amp; Play<!-- split -->\flowx.xml" --background</Arguments>
    </Exec>
  </Actions>
</Task>"#;
        let parsed = parse_scheduled_task_xml(chunked_xml).expect("chunked XML must parse");
        assert_eq!(parsed.executable_path, r"C:\Tools & Dev\FlowX\flowx.exe");
        assert_eq!(
            parsed.config_path.as_deref(),
            Some(r"D:\Work & Play\flowx.xml")
        );
        assert!(parsed.hidden_console);
        assert!(parsed.enabled_in_task);

        // 3. 禁用态计划任务 + 启用态 HKCU Run 共存时，必须如实报告 Standard 生效且 conflict_dual_entries=true
        let dual_backend = MockAutostartBackend::new(false, false);
        let disabled_task_xml = chunked_xml.replace(
            "<Settings><Enabled>true</Enabled></Settings>",
            "<Settings><Enabled>false</Enabled></Settings>",
        );
        {
            let mut st = dual_backend.state.lock().unwrap();
            st.task_xml = Some(disabled_task_xml);
            st.run_command = Some(build_run_command_line(&AutostartConfigTarget {
                exe_path: exe.clone(),
                config_path: cfg.clone(),
                hidden_console: true,
            }));
            st.run_value_exists = true;
        }
        let dual_st =
            query_status_with_backend(&dual_backend, Some(&exe), Some(&cfg), None).unwrap();
        assert!(dual_st.enabled, "active HKCU Run must report enabled=true");
        assert_eq!(dual_st.mode, Some(AutostartMode::Standard));
        assert!(!dual_st.blocked_by_windows);
        assert!(dual_st.conflict_dual_entries);
        assert!(dual_st.warning.is_some());

        // 4. Standard -> Elevated 时若清理旧 HKCU Run 失败，必须回滚新建计划任务并向上暴露错误，绝不留下双项
        let s2e = MockAutostartBackend::new(true, false);
        apply_autostart_with_backend(
            &s2e,
            true,
            AutostartModePreference::Standard,
            true,
            &exe,
            &cfg,
        )
        .unwrap();
        s2e.faults.lock().unwrap().fail_remove_run =
            Some(AutostartError::BackendFailed("reg delete denied".into()));
        let s2e_err = apply_autostart_with_backend(
            &s2e,
            true,
            AutostartModePreference::Elevated,
            true,
            &exe,
            &cfg,
        )
        .unwrap_err();
        assert!(matches!(s2e_err, AutostartError::BackendFailed(_)));
        assert!(
            s2e.state.lock().unwrap().task_xml.is_none(),
            "failed Standard->Elevated cleanup must roll back newly created task"
        );
        assert!(
            s2e.state.lock().unwrap().run_command.is_some(),
            "original Standard entry must stay intact after rollback"
        );

        // 5. Elevated -> Standard 时必须先删计划任务；若删任务失败绝不写入 HKCU Run 造成双项
        let e2s = MockAutostartBackend::new(true, false);
        apply_autostart_with_backend(
            &e2s,
            true,
            AutostartModePreference::Elevated,
            true,
            &exe,
            &cfg,
        )
        .unwrap();
        e2s.faults.lock().unwrap().fail_remove_task = Some(AutostartError::BackendFailed(
            "schtasks delete denied".into(),
        ));
        let e2s_err = apply_autostart_with_backend(
            &e2s,
            true,
            AutostartModePreference::Standard,
            true,
            &exe,
            &cfg,
        )
        .unwrap_err();
        assert!(matches!(e2s_err, AutostartError::BackendFailed(_)));
        assert!(
            e2s.state.lock().unwrap().run_command.is_none(),
            "failed Elevated->Standard task deletion must not write HKCU Run"
        );
        assert!(e2s.state.lock().unwrap().task_xml.is_some());

        // 6. 非字符串/空串残留的 HKCU Run 值（run_value_exists=true, run_command=None）应产生告警并在禁用时被清理
        let malformed = MockAutostartBackend::new(false, false);
        malformed.state.lock().unwrap().run_value_exists = true;
        let mal_st = query_status_with_backend(&malformed, Some(&exe), Some(&cfg), None).unwrap();
        assert!(!mal_st.enabled);
        assert!(mal_st.warning.is_some());
        apply_autostart_with_backend(
            &malformed,
            false,
            AutostartModePreference::Auto,
            true,
            &exe,
            &cfg,
        )
        .unwrap();
        assert!(!malformed.state.lock().unwrap().run_value_exists);

        // 7. Elevated -> Standard 时若写 HKCU\Run 失败，必须回滚恢复原提权计划任务，不能把用户自启清空为 Off
        let e2s_rb = MockAutostartBackend::new(true, false);
        apply_autostart_with_backend(
            &e2s_rb,
            true,
            AutostartModePreference::Elevated,
            true,
            &exe,
            &cfg,
        )
        .unwrap();
        e2s_rb.faults.lock().unwrap().fail_set_run =
            Some(AutostartError::BackendFailed("reg set denied".into()));
        let e2s_rb_err = apply_autostart_with_backend(
            &e2s_rb,
            true,
            AutostartModePreference::Standard,
            false,
            &exe,
            &cfg,
        )
        .unwrap_err();
        assert!(matches!(e2s_rb_err, AutostartError::BackendFailed(_)));
        assert!(
            e2s_rb.state.lock().unwrap().task_xml.is_some(),
            "failed Elevated->Standard set_run_entry must restore previous elevated task"
        );
        assert!(e2s_rb.state.lock().unwrap().run_command.is_none());

        // 8. Elevated -> Standard 时若存在阻塞型 StartupApproved(0x03) 且清理失败，回滚 Run 与原计划任务并返回 Err
        e2s_rb.faults.lock().unwrap().fail_set_run = None;
        e2s_rb.state.lock().unwrap().run_startup_approved =
            Some(vec![3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        e2s_rb.faults.lock().unwrap().fail_clear_approved = Some(AutostartError::BackendFailed(
            "StartupApproved delete denied".into(),
        ));
        let e2s_sa_err = apply_autostart_with_backend(
            &e2s_rb,
            true,
            AutostartModePreference::Standard,
            true,
            &exe,
            &cfg,
        )
        .unwrap_err();
        assert!(matches!(e2s_sa_err, AutostartError::BackendFailed(_)));
        assert!(e2s_rb.state.lock().unwrap().task_xml.is_some());
        assert!(e2s_rb.state.lock().unwrap().run_command.is_none());

        // 9. Standard -> Elevated 收尾清理 StartupApproved 失败降级为非致命告警，已生效的提权任务不被报错掩盖
        let s2e_warn = MockAutostartBackend::new(true, false);
        apply_autostart_with_backend(
            &s2e_warn,
            true,
            AutostartModePreference::Standard,
            true,
            &exe,
            &cfg,
        )
        .unwrap();
        s2e_warn.state.lock().unwrap().run_startup_approved =
            Some(vec![3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        s2e_warn.faults.lock().unwrap().fail_clear_approved = Some(AutostartError::BackendFailed(
            "StartupApproved locked by GPO".into(),
        ));
        let s2e_st = apply_autostart_with_backend(
            &s2e_warn,
            true,
            AutostartModePreference::Elevated,
            true,
            &exe,
            &cfg,
        )
        .unwrap();
        assert!(s2e_st.enabled);
        assert_eq!(s2e_st.mode, Some(AutostartMode::Elevated));
        assert!(s2e_warn.state.lock().unwrap().run_command.is_none());
        assert!(
            s2e_st
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("StartupApproved")),
            "non-fatal StartupApproved cleanup failure should surface as warning: {:?}",
            s2e_st.warning
        );
    }

    #[test]
    fn test_p2_3_dual_entry_task_restore_and_rollback_error_surfacing() {
        let old_exe = PathBuf::from(r"C:\OldFlowX\flowx.exe");
        let old_cfg = PathBuf::from(r"C:\OldFlowX\old.xml");
        let new_exe = PathBuf::from(r"C:\NewFlowX\flowx.exe");
        let new_cfg = PathBuf::from(r"C:\NewFlowX\new.xml");

        // 1. 原先已存在双项（has_task && has_run）：切 Elevated 时若删除旧 Run 失败，
        //    必须把刚覆写的计划任务回滚恢复为旧计划任务（old.xml），绝不留下新任务+旧 Run 的畸形双态
        let dual = MockAutostartBackend::new(true, false);
        let old_target = AutostartConfigTarget {
            exe_path: old_exe.clone(),
            config_path: old_cfg.clone(),
            hidden_console: false,
        };
        {
            let mut st = dual.state.lock().unwrap();
            st.task_xml = Some(build_scheduled_task_xml(
                &old_target,
                "S-1-5-21-1000-2000-3000-1001",
            ));
            st.run_command = Some(build_run_command_line(&old_target));
            st.run_value_exists = true;
        }
        dual.faults.lock().unwrap().fail_remove_run =
            Some(AutostartError::BackendFailed("reg delete locked".into()));

        let err = apply_autostart_with_backend(
            &dual,
            true,
            AutostartModePreference::Elevated,
            true,
            &new_exe,
            &new_cfg,
        )
        .unwrap_err();
        assert!(err.to_string().contains("reg delete locked"));
        assert!(
            !err.to_string().contains("rollback also failed"),
            "successful rollback must not claim rollback failure: {err}"
        );
        let restored_xml = dual.state.lock().unwrap().task_xml.clone().unwrap();
        let restored_parsed = parse_scheduled_task_xml(&restored_xml).unwrap();
        assert_eq!(restored_parsed.executable_path, r"C:\OldFlowX\flowx.exe");
        assert_eq!(
            restored_parsed.config_path.as_deref(),
            Some(r"C:\OldFlowX\old.xml")
        );
        assert!(!restored_parsed.hidden_console);

        // 2. 双故障回滚（Standard -> Elevated：删 Run 失败 + 回滚删新任务也失败）：
        //    必须同时暴露主错误与回滚失败详情，绝不 let _ 静默吞错
        let df_s2e = MockAutostartBackend::new(true, false);
        apply_autostart_with_backend(
            &df_s2e,
            true,
            AutostartModePreference::Standard,
            true,
            &old_exe,
            &old_cfg,
        )
        .unwrap();
        {
            let mut f = df_s2e.faults.lock().unwrap();
            f.fail_remove_run = Some(AutostartError::BackendFailed("reg delete denied".into()));
            f.fail_remove_task = Some(AutostartError::BackendFailed("task rollback denied".into()));
        }
        let df_s2e_err = apply_autostart_with_backend(
            &df_s2e,
            true,
            AutostartModePreference::Elevated,
            true,
            &new_exe,
            &new_cfg,
        )
        .unwrap_err()
        .to_string();
        assert!(df_s2e_err.contains("reg delete denied"), "{df_s2e_err}");
        assert!(df_s2e_err.contains("rollback also failed"), "{df_s2e_err}");
        assert!(df_s2e_err.contains("task rollback denied"), "{df_s2e_err}");

        // 3. 双故障回滚（Elevated -> Standard：写 Run 失败 + 回滚重装原计划任务也失败）
        let df_e2s = MockAutostartBackend::new(true, false);
        apply_autostart_with_backend(
            &df_e2s,
            true,
            AutostartModePreference::Elevated,
            true,
            &old_exe,
            &old_cfg,
        )
        .unwrap();
        {
            let mut f = df_e2s.faults.lock().unwrap();
            f.fail_set_run = Some(AutostartError::BackendFailed("reg write denied".into()));
            f.fail_install_task = Some(AutostartError::BackendFailed("task restore denied".into()));
        }
        let df_e2s_err = apply_autostart_with_backend(
            &df_e2s,
            true,
            AutostartModePreference::Standard,
            true,
            &new_exe,
            &new_cfg,
        )
        .unwrap_err()
        .to_string();
        assert!(df_e2s_err.contains("reg write denied"), "{df_e2s_err}");
        assert!(df_e2s_err.contains("rollback also failed"), "{df_e2s_err}");
        assert!(df_e2s_err.contains("task restore denied"), "{df_e2s_err}");

        // 4. 双故障回滚（Elevated -> Standard：清阻塞型 StartupApproved 失败 + 回滚 Run 与原任务均失败）
        let df_sa = MockAutostartBackend::new(true, false);
        apply_autostart_with_backend(
            &df_sa,
            true,
            AutostartModePreference::Elevated,
            true,
            &old_exe,
            &old_cfg,
        )
        .unwrap();
        df_sa.state.lock().unwrap().run_startup_approved =
            Some(vec![3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        {
            let mut f = df_sa.faults.lock().unwrap();
            f.fail_clear_approved = Some(AutostartError::BackendFailed("sa clear denied".into()));
            f.fail_remove_run = Some(AutostartError::BackendFailed("run cleanup failed".into()));
            f.fail_install_task = Some(AutostartError::BackendFailed("task restore failed".into()));
        }
        let df_sa_err = apply_autostart_with_backend(
            &df_sa,
            true,
            AutostartModePreference::Standard,
            true,
            &new_exe,
            &new_cfg,
        )
        .unwrap_err()
        .to_string();
        assert!(df_sa_err.contains("sa clear denied"), "{df_sa_err}");
        assert!(df_sa_err.contains("rollback also failed"), "{df_sa_err}");
        assert!(df_sa_err.contains("run cleanup failed"), "{df_sa_err}");
        assert!(df_sa_err.contains("task restore failed"), "{df_sa_err}");

        // 5. P2-4 原样 XML 回滚：
        //    5a) 既有禁用态任务（<Enabled>false</Enabled>）在 Elevated->Standard 写 Run 失败后回滚，
        //        必须原样保留 <Enabled>false</Enabled>，绝不可被静默重新激活为 true！
        let disabled_orig_xml =
            build_scheduled_task_xml(&old_target, "S-1-5-21-1000-2000-3000-1001")
                .replace("<Enabled>true</Enabled>", "<Enabled>false</Enabled>");
        let dis_rb = MockAutostartBackend::new(true, false);
        dis_rb.state.lock().unwrap().task_xml = Some(disabled_orig_xml.clone());
        dis_rb.faults.lock().unwrap().fail_set_run =
            Some(AutostartError::BackendFailed("reg set denied".into()));
        let dis_err = apply_autostart_with_backend(
            &dis_rb,
            true,
            AutostartModePreference::Standard,
            true,
            &new_exe,
            &new_cfg,
        )
        .unwrap_err()
        .to_string();
        assert!(!dis_err.contains("rollback also failed"), "{dis_err}");
        let restored_dis_xml = dis_rb.state.lock().unwrap().task_xml.clone().unwrap();
        assert_eq!(restored_dis_xml, disabled_orig_xml);
        assert!(
            !parse_scheduled_task_xml(&restored_dis_xml)
                .unwrap()
                .enabled_in_task,
            "rolling back a previously disabled scheduled task must NOT re-enable it"
        );

        //    5b) 缺少 `--config` 的自定义旧计划任务（parse 后 config_path == None）在双项切换失败时，
        //        仍可原样无损恢复原 XML，绝不丢失任务或误报解析失败
        let no_cfg_xml = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><LogonTrigger><Enabled>false</Enabled></LogonTrigger></Triggers>
  <Settings><Enabled>false</Enabled></Settings>
  <Actions Context="Author"><Exec><Command>C:\Legacy\flowx.exe</Command><Arguments>serve --background</Arguments></Exec></Actions>
</Task>"#;
        let nocfg_rb = MockAutostartBackend::new(true, false);
        {
            let mut st = nocfg_rb.state.lock().unwrap();
            st.task_xml = Some(no_cfg_xml.to_string());
            st.run_command = Some(build_run_command_line(&old_target));
            st.run_value_exists = true;
        }
        nocfg_rb.faults.lock().unwrap().fail_remove_run =
            Some(AutostartError::BackendFailed("reg delete blocked".into()));
        let nocfg_err = apply_autostart_with_backend(
            &nocfg_rb,
            true,
            AutostartModePreference::Elevated,
            true,
            &new_exe,
            &new_cfg,
        )
        .unwrap_err()
        .to_string();
        assert!(nocfg_err.contains("reg delete blocked"), "{nocfg_err}");
        assert!(!nocfg_err.contains("rollback also failed"), "{nocfg_err}");
        assert_eq!(
            nocfg_rb.state.lock().unwrap().task_xml.as_deref(),
            Some(no_cfg_xml),
            "custom/configless prior task XML must be restored verbatim on dual-entry rollback"
        );

        // 6. P2-6 双项并存（has_task && has_run）双故障回滚：
        //    Standard -> Elevated 覆盖计划任务成功，删 Run 失败，随后回滚 restore_elevated_task_xml 也失败，
        //    必须同时暴露主错误与回滚恢复失败详情
        let df_dual = MockAutostartBackend::new(true, false);
        {
            let mut st = df_dual.state.lock().unwrap();
            st.task_xml = Some(build_scheduled_task_xml(
                &old_target,
                "S-1-5-21-1000-2000-3000-1001",
            ));
            st.run_command = Some(build_run_command_line(&old_target));
            st.run_value_exists = true;
        }
        {
            let mut f = df_dual.faults.lock().unwrap();
            f.fail_remove_run = Some(AutostartError::BackendFailed(
                "dual reg delete denied".into(),
            ));
            f.fail_restore_task = Some(AutostartError::BackendFailed(
                "dual com restore failed".into(),
            ));
        }
        let df_dual_err = apply_autostart_with_backend(
            &df_dual,
            true,
            AutostartModePreference::Elevated,
            true,
            &new_exe,
            &new_cfg,
        )
        .unwrap_err()
        .to_string();
        assert!(
            df_dual_err.contains("dual reg delete denied"),
            "{df_dual_err}"
        );
        assert!(
            df_dual_err.contains("rollback also failed"),
            "{df_dual_err}"
        );
        assert!(
            df_dual_err.contains("dual com restore failed"),
            "{df_dual_err}"
        );
    }
}
