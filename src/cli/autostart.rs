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

/// 判断规范化后的 `--api` 地址是否指向本机回环（`127.0.0.0/8`、`::1` 或 `localhost`）。
/// 仅对本机回环 API 允许用返回的 PID 辅助等待本机进程退出，避免远程/容器节点返回远端 PID 误撞本机无关进程。
pub(crate) fn is_loopback_api_addr(api_addr: &str) -> bool {
    let trimmed = api_addr.trim();
    if let Ok(sock) = trimmed.parse::<std::net::SocketAddr>() {
        return sock.ip().is_loopback();
    }
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        match rest.split_once("]:") {
            Some((h, _)) => h,
            None => return false,
        }
    } else {
        match trimmed.rsplit_once(':') {
            Some((h, _)) => h,
            None => return false,
        }
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

pub(crate) fn is_flowx_process_image_path(
    image_path: &str,
    current_exe_name: Option<&str>,
) -> bool {
    let file_name = image_path.rsplit(['\\', '/']).next().unwrap_or("").trim();
    if file_name.is_empty() {
        return false;
    }
    if file_name.eq_ignore_ascii_case("flowx.exe") {
        return true;
    }
    current_exe_name
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .is_some_and(|cur| file_name.eq_ignore_ascii_case(cur))
}

fn query_process_image_path(handle: windows_sys::Win32::Foundation::HANDLE) -> Option<String> {
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, GetLastError};

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn QueryFullProcessImageNameW(
            hProcess: windows_sys::Win32::Foundation::HANDLE,
            dwFlags: u32,
            lpExeName: *mut u16,
            lpdwSize: *mut u32,
        ) -> i32;
    }

    let mut cap = 512usize;
    while cap <= 32_768 {
        let mut buf = vec![0u16; cap];
        let mut size = buf.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size) };
        if ok != 0 {
            let used = (size as usize).min(buf.len());
            return Some(String::from_utf16_lossy(&buf[..used]));
        }
        if unsafe { GetLastError() } == ERROR_INSUFFICIENT_BUFFER {
            cap *= 2;
            continue;
        }
        return None;
    }
    None
}

fn verify_handle_is_flowx_process(handle: windows_sys::Win32::Foundation::HANDLE) -> bool {
    let Some(img_path) = query_process_image_path(handle) else {
        return false;
    };
    let cur_exe_name = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()));
    is_flowx_process_image_path(&img_path, cur_exe_name.as_deref())
}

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

        // 优先同时申请 PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION，在同一句柄上校验镜像名为 FlowX
        // （杜绝 SSH 端口转发或 PID 复用误等 svchost.exe 等无关进程），再由内核精准唤醒等待进程彻底退出。
        let sync_handle = unsafe {
            OpenProcess(
                PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                pid,
            )
        };
        if !sync_handle.is_null() {
            let _guard = HandleGuard(sync_handle);
            if !verify_handle_is_flowx_process(sync_handle) {
                return PidWaitOutcome::FallbackToPortPoll;
            }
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
        // 降级尝试 PROCESS_QUERY_LIMITED_INFORMATION，先核验进程镜像名再轮询 GetExitCodeProcess
        let os_err = std::io::Error::last_os_error().raw_os_error();
        if os_err == Some(ERROR_ACCESS_DENIED) {
            let query_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
            if !query_handle.is_null() {
                let _guard = HandleGuard(query_handle);
                if !verify_handle_is_flowx_process(query_handle) {
                    return PidWaitOutcome::FallbackToPortPoll;
                }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PortProbeResult {
    Closed,
    StillOpen,
    Inconclusive,
}

fn is_port_closed_io_error(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::AddrNotAvailable
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
    )
}

/// 解析目标地址的所有套接字（例如 `localhost:40080` 同时解析出 `[::1]:40080` 与 `127.0.0.1:40080`）并**并发**探测：
/// - 只要任意地址仍能建立连接立即判 `StillOpen` 并取消其余探测；
/// - 仅当全部解析出的地址均明确返回端口关闭错误时判 `Closed`；
/// - 避免 `TcpStream::connect("localhost:port")` 在 Windows 双栈上串行消耗 2s+2s=4s 撞爆 3s 单次超时。
async fn probe_api_port_closed_concurrent(
    api_addr: &str,
    attempt_timeout: Duration,
) -> PortProbeResult {
    let deadline = tokio::time::Instant::now() + attempt_timeout;
    let resolved: Vec<std::net::SocketAddr> =
        match tokio::time::timeout(attempt_timeout, tokio::net::lookup_host(api_addr)).await {
            Ok(Ok(iter)) => {
                let mut addrs = Vec::new();
                for addr in iter {
                    if !addrs.contains(&addr) {
                        addrs.push(addr);
                    }
                }
                addrs
            }
            Ok(Err(_)) | Err(_) => return PortProbeResult::Inconclusive,
        };
    if resolved.is_empty() {
        return PortProbeResult::Inconclusive;
    }

    let mut set = tokio::task::JoinSet::new();
    for addr in resolved.iter().copied() {
        set.spawn(async move { tokio::net::TcpStream::connect(addr).await });
    }

    let mut closed_count = 0usize;
    let total = resolved.len();
    while closed_count < total {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            set.abort_all();
            return PortProbeResult::Inconclusive;
        }
        match tokio::time::timeout(remaining, set.join_next()).await {
            Ok(Some(Ok(Ok(stream)))) => {
                drop(stream);
                set.abort_all();
                return PortProbeResult::StillOpen;
            }
            Ok(Some(Ok(Err(e)))) if is_port_closed_io_error(&e) => {
                closed_count += 1;
            }
            Ok(Some(Ok(Err(_)))) | Ok(Some(Err(_))) | Ok(None) | Err(_) => {
                set.abort_all();
                return PortProbeResult::Inconclusive;
            }
        }
    }
    PortProbeResult::Closed
}

async fn wait_for_api_port_closed(api_addr: &str, deadline: tokio::time::Instant) -> Result<()> {
    let is_loopback = is_loopback_api_addr(api_addr);
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            bail!(
                "FlowX shutdown was requested at http://{}, but the daemon did not stop in time",
                api_addr
            );
        }
        let remaining = deadline.saturating_duration_since(now);
        // 本机回环连接已关闭端口时 Windows 默认约 2s 返回 WSAECONNREFUSED，为最后一次探测保底 2.5s；
        // 远端地址严格不超过剩余 deadline，避免黑洞主机拖长超时。
        let attempt_timeout = if is_loopback {
            Duration::from_secs(3).min(remaining.max(Duration::from_millis(2500)))
        } else {
            Duration::from_secs(3).min(remaining)
        };
        if probe_api_port_closed_concurrent(api_addr, attempt_timeout).await
            == PortProbeResult::Closed
        {
            return Ok(());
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
    if is_loopback_api_addr(api_addr)
        && let Some(pid) = daemon_pid
    {
        match wait_for_daemon_pid_exit(pid, timeout).await {
            PidWaitOutcome::ConfirmedExited => {}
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
    // 无论 PID 等待确认退出还是回退，最终一律通过 API 端口关闭做权威确认（防止 SSH 隧道或 PID 巧合提前返回）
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_loopback_api_addr_and_process_image_matching() {
        for addr in [
            "127.0.0.1:40080",
            "127.0.0.2:40080",
            "[::1]:40080",
            "localhost:40080",
            "LOCALHOST:40080",
        ] {
            assert!(is_loopback_api_addr(addr), "expected loopback for '{addr}'");
        }
        for addr in [
            "0.0.0.0:40080",
            "10.0.0.5:40080",
            "192.168.1.10:40080",
            "[fe80::1]:40080",
            "proxy.internal:40080",
            "not-an-addr",
        ] {
            assert!(
                !is_loopback_api_addr(addr),
                "expected non-loopback for '{addr}'"
            );
        }

        assert!(is_flowx_process_image_path(
            r"C:\Program Files\FlowX\flowx.exe",
            None
        ));
        assert!(is_flowx_process_image_path(r"D:\bin\FLOWX.EXE", None));
        assert!(is_flowx_process_image_path(
            r"D:\custom\my-flowx.exe",
            Some("my-flowx.exe")
        ));
        assert!(!is_flowx_process_image_path(
            r"C:\Windows\System32\svchost.exe",
            Some("flowx.exe")
        ));
        assert!(!is_flowx_process_image_path(
            r"C:\Windows\System32\cmd.exe",
            Some("flowx.exe")
        ));
        assert!(!is_flowx_process_image_path("", Some("flowx.exe")));

        // QueryFullProcessImageNameW 对当前进程应返回非空镜像路径
        let self_path = query_process_image_path(unsafe {
            windows_sys::Win32::System::Threading::GetCurrentProcess()
        })
        .expect("QueryFullProcessImageNameW must succeed for current process");
        assert!(
            self_path.to_ascii_lowercase().ends_with(".exe"),
            "unexpected current process image path: {self_path}"
        );
    }

    #[tokio::test]
    async fn test_stop_wait_rejects_foreign_pid_image_and_requires_port_close() {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        struct ChildKillGuard(std::process::Child);
        impl Drop for ChildKillGuard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        // 1. 拉起一个非 FlowX 的本机无关进程（cmd.exe），验证 wait_for_daemon_pid_exit
        //    会因镜像名不匹配立刻回退到 FallbackToPortPoll，绝不会苦等 5 秒
        let cmd_exe = crate::transparent::resolve_system32_executable("cmd.exe")
            .expect("cmd.exe in System32");
        let child = Command::new(cmd_exe)
            .args(["/C", "ping -n 6 127.0.0.1 >nul"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .expect("spawn dummy cmd.exe");
        let foreign_pid = child.id();
        let _child_guard = ChildKillGuard(child);

        let started = std::time::Instant::now();
        let outcome = wait_for_daemon_pid_exit(foreign_pid, Duration::from_secs(5)).await;
        assert!(
            matches!(outcome, PidWaitOutcome::FallbackToPortPoll),
            "non-FlowX process PID must immediately fall back to port polling"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "foreign PID image mismatch must return immediately, elapsed={:?}",
            started.elapsed()
        );

        // 2. 即使传入已退出或无关 PID，只要 API 端口仍处于监听状态，wait_for_daemon_shutdown 也绝不得误判完成
        let open_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open_addr = open_listener.local_addr().unwrap().to_string();
        let err =
            wait_for_daemon_shutdown(&open_addr, Some(foreign_pid), Duration::from_millis(250))
                .await
                .unwrap_err();
        assert!(
            err.to_string().contains("did not stop in time"),
            "still-open port must fail wait_for_daemon_shutdown: {err}"
        );
        drop(open_listener);
    }

    #[tokio::test]
    async fn test_stop_wait_handles_localhost_dual_stack_without_timeout() {
        // 仅绑定 IPv4 127.0.0.1，通过 `localhost:<port>`（Windows 上同时解析 ::1 与 127.0.0.1）验证：
        // 1) 端口仍监听时，即使 ::1 未监听也必须立刻判 StillOpen（绝不误判关闭或卡满 2s）
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let localhost_addr = format!("localhost:{port}");

        let open_started = std::time::Instant::now();
        let open_probe =
            probe_api_port_closed_concurrent(&localhost_addr, Duration::from_secs(3)).await;
        assert_eq!(
            open_probe,
            PortProbeResult::StillOpen,
            "IPv4-bound listener must report StillOpen under dual-stack localhost probe"
        );
        assert!(
            open_started.elapsed() < Duration::from_secs(1),
            "StillOpen probe must cancel closed sibling addresses immediately, elapsed={:?}",
            open_started.elapsed()
        );

        // 2) 关闭监听器后，双栈地址并发探测必须在单次 3s 尝试预算内确认关闭，绝不因 2s+2s 串行超时
        drop(listener);
        let closed_started = std::time::Instant::now();
        wait_for_daemon_shutdown(&localhost_addr, None, Duration::from_secs(6))
            .await
            .expect("localhost:<port> stop wait must succeed cleanly once port closes");
        assert!(
            closed_started.elapsed() < Duration::from_secs(5),
            "concurrent dual-stack localhost close detection should complete in one attempt, elapsed={:?}",
            closed_started.elapsed()
        );
    }
}
