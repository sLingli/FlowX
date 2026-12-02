use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use crate::cli::args::{ArgSpec, GlobalCliOpts, parse_flags_with_spec};
use crate::cli::bridge::control_err_to_cli;
use crate::cli::http_client::{api_request_or_offline, api_request_strict, ensure_api_ok};
use crate::control::AutostartUpdateRequest;
use crate::control::autostart::{
    apply_autostart_update, get_autostart_status, parse_mode_preference,
};

fn print_autostart_status(st: &Value, scope_label: &str) {
    let enabled = st["enabled"].as_bool().unwrap_or(false);
    let mode = st["mode"].as_str().unwrap_or("none");
    let hidden = st["hidden_console"].as_bool().unwrap_or(false);
    println!(
        "Auto-Start ({}): enabled={} mode={} hidden_console={}",
        scope_label, enabled, mode, hidden
    );
    println!(
        "Privileges:     can_configure_elevated={} low_integrity={}",
        st["can_configure_elevated"].as_bool().unwrap_or(false),
        st["low_integrity"].as_bool().unwrap_or(false),
    );
    if let Some(task) = st["task_name"].as_str() {
        println!("Task Name:      {}", task);
    }
    if let Some(exe) = st["executable_path"].as_str() {
        println!("Executable:     {}", exe);
    }
    if let Some(cfg) = st["config_path"].as_str() {
        println!("Config Path:    {}", cfg);
    }
    if let Some(cmd) = st["command_line"].as_str() {
        println!("Command Line:   {}", cmd);
    }
    if st["blocked_by_windows"].as_bool().unwrap_or(false) {
        println!(
            "Warning:        Startup entry is currently disabled in Windows Task Manager or Task Scheduler."
        );
    }
    if st["conflict_dual_entries"].as_bool().unwrap_or(false) {
        println!(
            "Warning:        Both Registry Run and Scheduled Task entries exist; re-run `flowx autostart enable` to converge to a single entry."
        );
    }
    if st["path_mismatch"].as_bool().unwrap_or(false) {
        println!(
            "Warning:        Registered executable/config path differs from the current FlowX instance."
        );
    }
    if let Some(warn) = st["warning"].as_str().filter(|s| !s.is_empty()) {
        println!("Note:           {}", warn);
    }
}

pub(super) async fn cmd_autostart(opts: &GlobalCliOpts) -> Result<()> {
    let sub = opts.rest.get(1).map(|s| s.as_str()).unwrap_or("status");
    let tail = if opts.rest.len() > 2 {
        &opts.rest[2..]
    } else {
        &[]
    };

    match sub {
        "status" => {
            let _ = parse_flags_with_spec(
                tail,
                ArgSpec {
                    cmd_label: "flowx autostart status",
                    value_flags: &[],
                    bool_flags: &[],
                    min_pos: 0,
                    max_pos: 0,
                },
            )?;
            if let Some((status, raw)) =
                api_request_or_offline(opts, "GET", "/api/autostart/status", None).await?
            {
                let v = ensure_api_ok(status, raw)?;
                if opts.json_output {
                    println!("{}", serde_json::to_string_pretty(&v)?);
                } else {
                    print_autostart_status(&v, "ONLINE");
                }
                return Ok(());
            }

            let cfg_path = PathBuf::from(&opts.config_path);
            let locale = opts.locale;
            let st = tokio::task::spawn_blocking(move || get_autostart_status(&cfg_path))
                .await
                .context("Autostart status background task failed")?
                .map_err(|e| control_err_to_cli(e, locale))?;
            let v = serde_json::to_value(&st)?;
            if opts.json_output {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                print_autostart_status(&v, "OFFLINE");
            }
            Ok(())
        }
        "enable" | "on" => {
            let (_, flags) = parse_flags_with_spec(
                tail,
                ArgSpec {
                    cmd_label: "flowx autostart enable",
                    value_flags: &["mode"],
                    bool_flags: &["background", "no-background"],
                    min_pos: 0,
                    max_pos: 0,
                },
            )?;
            let mode_raw = flags.get("mode").cloned();
            let _ = parse_mode_preference(mode_raw.as_deref())
                .map_err(|e| control_err_to_cli(e, opts.locale))?;
            let hidden_console = !flags.contains_key("no-background");
            let payload = json!({
                "enabled": true,
                "mode": mode_raw,
                "hidden_console": hidden_console,
            });

            if let Some((status, raw)) =
                api_request_or_offline(opts, "POST", "/api/autostart", Some(&payload)).await?
            {
                let v = ensure_api_ok(status, raw)?;
                if opts.json_output {
                    println!("{}", serde_json::to_string_pretty(&v)?);
                } else {
                    print_autostart_status(&v, "ONLINE");
                }
                return Ok(());
            }

            let cfg_path = PathBuf::from(&opts.config_path);
            let locale = opts.locale;
            let req = AutostartUpdateRequest {
                enabled: true,
                mode: mode_raw,
                hidden_console: Some(hidden_console),
            };
            let st = tokio::task::spawn_blocking(move || apply_autostart_update(req, &cfg_path))
                .await
                .context("Autostart enable background task failed")?
                .map_err(|e| control_err_to_cli(e, locale))?;
            let v = serde_json::to_value(&st)?;
            if opts.json_output {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                print_autostart_status(&v, "OFFLINE");
            }
            Ok(())
        }
        "disable" | "off" => {
            let _ = parse_flags_with_spec(
                tail,
                ArgSpec {
                    cmd_label: "flowx autostart disable",
                    value_flags: &[],
                    bool_flags: &[],
                    min_pos: 0,
                    max_pos: 0,
                },
            )?;
            let payload = json!({ "enabled": false });
            if let Some((status, raw)) =
                api_request_or_offline(opts, "POST", "/api/autostart", Some(&payload)).await?
            {
                let v = ensure_api_ok(status, raw)?;
                if opts.json_output {
                    println!("{}", serde_json::to_string_pretty(&v)?);
                } else {
                    print_autostart_status(&v, "ONLINE");
                }
                return Ok(());
            }

            let cfg_path = PathBuf::from(&opts.config_path);
            let locale = opts.locale;
            let req = AutostartUpdateRequest {
                enabled: false,
                mode: None,
                hidden_console: None,
            };
            let st = tokio::task::spawn_blocking(move || apply_autostart_update(req, &cfg_path))
                .await
                .context("Autostart disable background task failed")?
                .map_err(|e| control_err_to_cli(e, locale))?;
            let v = serde_json::to_value(&st)?;
            if opts.json_output {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                print_autostart_status(&v, "OFFLINE");
            }
            Ok(())
        }
        other => bail!(
            "Unknown autostart subcommand '{}'. Expected: status | enable | disable",
            other
        ),
    }
}

const STOP_WAIT_TIMEOUT: Duration = Duration::from_secs(10);
const STOP_POLL_INTERVAL: Duration = Duration::from_millis(50);

enum PidWaitOutcome {
    ConfirmedExited,
    TimedOut,
    FallbackToPortPoll,
}

async fn wait_for_daemon_pid_exit(pid: u32, timeout: Duration) -> PidWaitOutcome {
    if pid == 0 || pid == std::process::id() {
        return PidWaitOutcome::FallbackToPortPoll;
    }
    tokio::task::spawn_blocking(move || {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_SYNCHRONIZE, WaitForSingleObject,
        };

        const STILL_ACTIVE: u32 = 259;
        const ERROR_ACCESS_DENIED: i32 = 5;

        struct HandleGuard(HANDLE);
        impl Drop for HandleGuard {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    unsafe {
                        CloseHandle(self.0);
                    }
                }
            }
        }

        // 优先使用 PROCESS_SYNCHRONIZE + WaitForSingleObject，内核在进程完整退出
        // （释放 1053/40001/40080 端口、WinDivert 与 flowx.log 句柄）瞬间精准唤醒
        let sync_handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
        if !sync_handle.is_null() {
            let _guard = HandleGuard(sync_handle);
            let timeout_ms = timeout.as_millis().min(u32::MAX as u128) as u32;
            let rc = unsafe { WaitForSingleObject(sync_handle, timeout_ms) };
            return if rc == WAIT_OBJECT_0 {
                PidWaitOutcome::ConfirmedExited
            } else if rc == WAIT_TIMEOUT {
                PidWaitOutcome::TimedOut
            } else {
                PidWaitOutcome::FallbackToPortPoll
            };
        }

        // 跨提权边界（标准用户 stop 管理员守护进程）时 OpenProcess(PROCESS_SYNCHRONIZE) 会返回拒绝访问，
        // 降级尝试 PROCESS_QUERY_LIMITED_INFORMATION + GetExitCodeProcess 轮询目标进程退出码
        let os_err = std::io::Error::last_os_error().raw_os_error();
        if os_err == Some(ERROR_ACCESS_DENIED) {
            let query_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
            if !query_handle.is_null() {
                let _guard = HandleGuard(query_handle);
                let deadline = std::time::Instant::now() + timeout;
                loop {
                    let mut exit_code: u32 = STILL_ACTIVE;
                    let ok = unsafe { GetExitCodeProcess(query_handle, &mut exit_code) };
                    if ok == 0 {
                        return PidWaitOutcome::FallbackToPortPoll;
                    }
                    if exit_code != STILL_ACTIVE {
                        return PidWaitOutcome::ConfirmedExited;
                    }
                    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                    if remaining.is_zero() {
                        return PidWaitOutcome::TimedOut;
                    }
                    std::thread::sleep(STOP_POLL_INTERVAL.min(remaining));
                }
            }
        }

        PidWaitOutcome::FallbackToPortPoll
    })
    .await
    .unwrap_or(PidWaitOutcome::FallbackToPortPoll)
}

async fn wait_for_api_port_closed(api_addr: &str, deadline: tokio::time::Instant) -> Result<()> {
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            bail!(
                "FlowX shutdown was requested at http://{}, but the daemon did not stop in time",
                api_addr
            );
        }
        let attempt_timeout = Duration::from_secs(3).min(deadline.saturating_duration_since(now));
        match tokio::time::timeout(attempt_timeout, tokio::net::TcpStream::connect(api_addr)).await
        {
            Ok(Err(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionRefused
                        | std::io::ErrorKind::AddrNotAvailable
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::ConnectionReset
                ) =>
            {
                return Ok(());
            }
            Ok(Ok(stream)) => {
                drop(stream);
            }
            Ok(Err(_)) | Err(_) => {}
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            continue;
        }
        tokio::time::sleep(STOP_POLL_INTERVAL.min(remaining)).await;
    }
}

async fn wait_for_daemon_shutdown(
    api_addr: &str,
    daemon_pid: Option<u32>,
    timeout: Duration,
) -> Result<()> {
    let deadline = tokio::time::Instant::now() + timeout;
    if let Some(pid) = daemon_pid {
        match wait_for_daemon_pid_exit(pid, timeout).await {
            PidWaitOutcome::ConfirmedExited => return Ok(()),
            PidWaitOutcome::TimedOut => {
                bail!(
                    "FlowX shutdown was requested at http://{} (PID {}), but the daemon process did not exit within {}s",
                    api_addr,
                    pid,
                    timeout.as_secs()
                );
            }
            PidWaitOutcome::FallbackToPortPoll => {}
        }
    }
    wait_for_api_port_closed(api_addr, deadline).await
}

pub(super) async fn cmd_stop(opts: &GlobalCliOpts) -> Result<()> {
    if opts.offline {
        bail!("`flowx stop` requires a running FlowX daemon and cannot be used with --offline");
    }
    let tail = if opts.rest.len() > 1 {
        &opts.rest[1..]
    } else {
        &[]
    };
    let (_, flags) = parse_flags_with_spec(
        tail,
        ArgSpec {
            cmd_label: "flowx stop",
            value_flags: &[],
            bool_flags: &["no-wait"],
            min_pos: 0,
            max_pos: 0,
        },
    )?;
    let no_wait = flags.contains_key("no-wait");

    let (status, raw) = api_request_strict(
        &opts.api_addr,
        opts.locale,
        "POST",
        "/api/system/shutdown",
        None,
    )
    .await?;
    let v = ensure_api_ok(status, raw)?;
    if !no_wait {
        let daemon_pid = v["pid"]
            .as_u64()
            .and_then(|p| u32::try_from(p).ok())
            .filter(|&p| p > 0);
        wait_for_daemon_shutdown(&opts.api_addr, daemon_pid, STOP_WAIT_TIMEOUT).await?;
    }
    if opts.json_output {
        println!("{}", serde_json::to_string_pretty(&v)?);
    } else if no_wait {
        println!("FlowX core shutdown requested (http://{}).", opts.api_addr);
    } else {
        println!("FlowX core stopped (http://{}).", opts.api_addr);
    }
    Ok(())
}
