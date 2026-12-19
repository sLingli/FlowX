use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use crate::cli::args::{ArgSpec, GlobalCliOpts, parse_flags_with_spec};
use crate::cli::bridge::control_err_to_cli;
use crate::cli::display::{sanitize_terminal_or_dash, sanitize_terminal_text};
use crate::cli::http_client::{api_request_or_offline, api_request_strict, ensure_api_ok};
use crate::control::AutostartUpdateRequest;
use crate::control::autostart::{
    apply_autostart_update, get_autostart_status, parse_mode_preference,
};

fn print_autostart_status(st: &Value, scope_label: &str) {
    let enabled = st["enabled"].as_bool().unwrap_or(false);
    let mode = sanitize_terminal_or_dash(st["mode"].as_str().unwrap_or("none"));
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
    if let Some(task) = st["task_name"]
        .as_str()
        .map(sanitize_terminal_text)
        .filter(|s| !s.is_empty())
    {
        println!("Task Name:      {}", task);
    }
    if let Some(exe) = st["executable_path"]
        .as_str()
        .map(sanitize_terminal_text)
        .filter(|s| !s.is_empty())
    {
        println!("Executable:     {}", exe);
    }
    if let Some(cfg) = st["config_path"]
        .as_str()
        .map(sanitize_terminal_text)
        .filter(|s| !s.is_empty())
    {
        println!("Config Path:    {}", cfg);
    }
    if let Some(cmd) = st["command_line"]
        .as_str()
        .map(sanitize_terminal_text)
        .filter(|s| !s.is_empty())
    {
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
    if let Some(warn) = st["warning"]
        .as_str()
        .map(sanitize_terminal_text)
        .filter(|s| !s.is_empty())
    {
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

fn is_loopback_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_loopback(),
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn is_valid_nonzero_port_str(port_str: &str) -> bool {
    !port_str.is_empty()
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && port_str.parse::<u16>().is_ok_and(|p| p > 0)
}

/// 判断规范化后的 `--api` 地址是否指向本机回环（`127.0.0.0/8`、`::1`、`::ffff:127.0.0.0/8` 或 `localhost`/`localhost.`），
/// 且端口必须是合法的非零十进制端口号（`1..=65535`）。
/// 仅对本机回环 API 允许用返回的 PID 辅助等待本机进程退出，避免远程/容器节点返回远端 PID 误撞本机无关进程。
pub(crate) fn is_loopback_api_addr(api_addr: &str) -> bool {
    let trimmed = api_addr.trim();
    if let Ok(sock) = trimmed.parse::<std::net::SocketAddr>() {
        return sock.port() > 0 && is_loopback_ip(sock.ip());
    }
    let (host, port_str) = if let Some(rest) = trimmed.strip_prefix('[') {
        match rest.split_once("]:") {
            Some((h, p)) => (h, p),
            None => return false,
        }
    } else {
        match trimmed.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => (h, p),
            _ => return false,
        }
    };
    if !is_valid_nonzero_port_str(port_str) {
        return false;
    }
    let host_no_trailing_dot = host.strip_suffix('.').unwrap_or(host);
    if host_no_trailing_dot.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<std::net::IpAddr>().is_ok_and(is_loopback_ip)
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

async fn resolve_unique_addrs(
    api_addr: &str,
    timeout: Duration,
) -> Option<Vec<std::net::SocketAddr>> {
    if let Ok(sock) = api_addr.trim().parse::<std::net::SocketAddr>() {
        return Some(vec![sock]);
    }
    if timeout.is_zero() {
        return None;
    }
    let iter = tokio::time::timeout(timeout, tokio::net::lookup_host(api_addr))
        .await
        .ok()?
        .ok()?;
    let mut addrs = Vec::new();
    for addr in iter {
        if !addrs.contains(&addr) {
            addrs.push(addr);
        }
    }
    if addrs.is_empty() { None } else { Some(addrs) }
}

/// 针对本机回环地址快速查询 Windows TCP 监听表（`GetExtendedTcpTable(TCP_TABLE_OWNER_PID_LISTENER)`）：
/// - 返回 `Some(true)`：确认本机已无任何匹配监听套接字（<1ms 完成，避免 2s SYN 重传与 deadline 溢出）；
/// - 返回 `Some(false)`：确认本机仍有精确匹配的监听套接字在运行；
/// - 返回 `None`：表查询不可用或存在 `[::]` 双栈歧义，交由并发 `TcpStream::connect` 做最终权威探测。
async fn check_local_tcp_listeners_closed(addrs: &[std::net::SocketAddr]) -> Option<bool> {
    if addrs.is_empty() || !addrs.iter().all(|a| is_loopback_ip(a.ip())) {
        return None;
    }
    let owned = addrs.to_vec();
    tokio::task::spawn_blocking(move || check_local_tcp_listeners_closed_sync(&owned))
        .await
        .ok()?
}

#[derive(Debug)]
enum TcpTableQuery<Row> {
    Rows(Vec<Row>),
    /// 操作系统明确不支持该地址族（例如已禁用 IPv6 协议栈）
    Unsupported,
    /// 查询失败或缓冲区异常——调用方必须严格 fail-closed 返回 None
    Failed,
}

fn parse_tcp_listener_rows<Row: Copy>(
    buf: &[u32],
    cap_bytes: u32,
    table_offset: usize,
) -> Option<Vec<Row>> {
    let total_buf_bytes = buf.len().saturating_mul(std::mem::size_of::<u32>());
    let valid_bytes = (cap_bytes as usize).min(total_buf_bytes);
    if valid_bytes < table_offset || valid_bytes < std::mem::size_of::<u32>() {
        return None;
    }
    let count = buf[0] as usize;
    let row_size = std::mem::size_of::<Row>();
    let required_bytes = table_offset.checked_add(count.checked_mul(row_size)?)?;
    if required_bytes > valid_bytes {
        // 严格 fail-closed：绝不静默截断尾部行，避免漏掉落在后部的监听套接字
        return None;
    }
    let base = buf.as_ptr().cast::<u8>();
    let mut rows = Vec::with_capacity(count);
    for idx in 0..count {
        let ptr = unsafe { base.add(table_offset + idx * row_size).cast::<Row>() };
        rows.push(unsafe { std::ptr::read_unaligned(ptr) });
    }
    Some(rows)
}

fn query_tcp_listener_rows<Row: Copy>(af: u32, table_offset: usize) -> TcpTableQuery<Row> {
    use windows_sys::Win32::Foundation::{
        ERROR_INSUFFICIENT_BUFFER, ERROR_NO_DATA, ERROR_NOT_SUPPORTED, NO_ERROR,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, TCP_TABLE_OWNER_PID_LISTENER,
    };

    let mut size: u32 = 0;
    let first = unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            af,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    };
    if first == ERROR_NOT_SUPPORTED {
        return TcpTableQuery::Unsupported;
    }
    if first == ERROR_NO_DATA {
        return TcpTableQuery::Rows(Vec::new());
    }
    if first == NO_ERROR && size == 0 {
        return TcpTableQuery::Rows(Vec::new());
    }
    if (first != ERROR_INSUFFICIENT_BUFFER && first != NO_ERROR) || size == 0 {
        return TcpTableQuery::Failed;
    }
    let word_size = std::mem::size_of::<u32>();
    let init_bytes = (size as usize).saturating_add(4096);
    let mut buf = vec![0u32; init_bytes.div_ceil(word_size)];
    let Ok(mut cap) = u32::try_from(buf.len().saturating_mul(word_size)) else {
        return TcpTableQuery::Failed;
    };
    for _ in 0..3 {
        let rc = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut cap,
                0,
                af,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        if rc == NO_ERROR {
            return match parse_tcp_listener_rows::<Row>(&buf, cap, table_offset) {
                Some(rows) => TcpTableQuery::Rows(rows),
                None => TcpTableQuery::Failed,
            };
        }
        if rc == ERROR_NOT_SUPPORTED {
            return TcpTableQuery::Unsupported;
        }
        if rc == ERROR_NO_DATA {
            return TcpTableQuery::Rows(Vec::new());
        }
        if rc == ERROR_INSUFFICIENT_BUFFER {
            let needed_bytes = (cap as usize).saturating_add(4096);
            buf.resize(needed_bytes.div_ceil(word_size), 0);
            let Ok(next_cap) = u32::try_from(buf.len().saturating_mul(word_size)) else {
                return TcpTableQuery::Failed;
            };
            cap = next_cap;
            continue;
        }
        return TcpTableQuery::Failed;
    }
    TcpTableQuery::Failed
}

fn check_local_tcp_listeners_closed_with_tables(
    addrs: &[std::net::SocketAddr],
    v4_query: TcpTableQuery<windows_sys::Win32::NetworkManagement::IpHelper::MIB_TCPROW_OWNER_PID>,
    v6_query: TcpTableQuery<windows_sys::Win32::NetworkManagement::IpHelper::MIB_TCP6ROW_OWNER_PID>,
) -> Option<bool> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    let v4_rows = match v4_query {
        TcpTableQuery::Rows(rows) => rows,
        TcpTableQuery::Unsupported | TcpTableQuery::Failed => return None,
    };
    let need_v6 = addrs
        .iter()
        .any(|a| matches!(a.ip(), IpAddr::V6(v6) if v6.to_ipv4_mapped().is_none()));
    // 严格 fail-closed：一旦 IPv6 监听表查询失败（Failed），即便目标仅为 IPv4 或 [::ffff:127.0.0.1]
    // 也绝不可吞错判关，防止漏掉正在监听中的双栈 [::]:port 或 [::ffff:127.0.0.1]:port。
    // 仅当系统明确回报不支持 IPv6 协议栈（Unsupported）且目标不含纯 IPv6 地址时才视为空表。
    let v6_rows = match v6_query {
        TcpTableQuery::Rows(rows) => rows,
        TcpTableQuery::Unsupported if !need_v6 => Vec::new(),
        TcpTableQuery::Unsupported | TcpTableQuery::Failed => return None,
    };

    let mut has_ambiguous_v6_wildcard = false;
    for addr in addrs {
        let port = addr.port();
        match addr.ip() {
            IpAddr::V4(v4) => {
                if v4_rows.iter().any(|row| {
                    let lp = u16::from_be((row.dwLocalPort & 0xffff) as u16);
                    if lp != port {
                        return false;
                    }
                    let lip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
                    lip.is_unspecified() || lip == v4
                }) {
                    return Some(false);
                }
                if v6_rows.iter().any(|row| {
                    let lp = u16::from_be((row.dwLocalPort & 0xffff) as u16);
                    if lp != port {
                        return false;
                    }
                    let lip = Ipv6Addr::from(row.ucLocalAddr);
                    lip.is_unspecified() || lip.to_ipv4_mapped() == Some(v4)
                }) {
                    has_ambiguous_v6_wildcard = true;
                }
            }
            IpAddr::V6(v6) => {
                if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                    if v4_rows.iter().any(|row| {
                        let lp = u16::from_be((row.dwLocalPort & 0xffff) as u16);
                        if lp != port {
                            return false;
                        }
                        let lip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
                        lip.is_unspecified() || lip == mapped_v4
                    }) {
                        return Some(false);
                    }
                    if v6_rows.iter().any(|row| {
                        let lp = u16::from_be((row.dwLocalPort & 0xffff) as u16);
                        lp == port && Ipv6Addr::from(row.ucLocalAddr) == v6
                    }) {
                        return Some(false);
                    }
                    // 若仅存在 [::]:port（可能是 IPV6_V6ONLY 的无关 IPv6 服务），
                    // 标记通配歧义回退至并发连接复核，避免对 [::ffff:127.0.0.1] 误判仍监听。
                    if v6_rows.iter().any(|row| {
                        let lp = u16::from_be((row.dwLocalPort & 0xffff) as u16);
                        lp == port && Ipv6Addr::from(row.ucLocalAddr).is_unspecified()
                    }) {
                        has_ambiguous_v6_wildcard = true;
                    }
                } else if v6_rows.iter().any(|row| {
                    let lp = u16::from_be((row.dwLocalPort & 0xffff) as u16);
                    if lp != port {
                        return false;
                    }
                    let lip = Ipv6Addr::from(row.ucLocalAddr);
                    lip.is_unspecified() || lip == v6
                }) {
                    return Some(false);
                }
            }
        }
    }

    if has_ambiguous_v6_wildcard {
        None
    } else {
        Some(true)
    }
}

fn check_local_tcp_listeners_closed_sync(addrs: &[std::net::SocketAddr]) -> Option<bool> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_TCPTABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    let v4_query = query_tcp_listener_rows::<MIB_TCPROW_OWNER_PID>(
        AF_INET as u32,
        std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table),
    );
    let v6_query = query_tcp_listener_rows::<MIB_TCP6ROW_OWNER_PID>(
        AF_INET6 as u32,
        std::mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table),
    );
    check_local_tcp_listeners_closed_with_tables(addrs, v4_query, v6_query)
}

async fn probe_socket_addrs_closed_with<F, Fut>(
    resolved: &[std::net::SocketAddr],
    deadline: tokio::time::Instant,
    mut connect_fn: F,
) -> PortProbeResult
where
    F: FnMut(std::net::SocketAddr) -> Fut,
    Fut: std::future::Future<Output = std::io::Result<()>> + Send + 'static,
{
    if resolved.is_empty() {
        return PortProbeResult::Inconclusive;
    }

    let mut set = tokio::task::JoinSet::new();
    for addr in resolved.iter().copied() {
        set.spawn(connect_fn(addr));
    }

    let mut closed_count = 0usize;
    let mut finished_count = 0usize;
    let mut saw_inconclusive = false;
    let total = resolved.len();
    while finished_count < total {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            set.abort_all();
            return PortProbeResult::Inconclusive;
        }
        match tokio::time::timeout(remaining, set.join_next()).await {
            Ok(Some(Ok(Ok(())))) => {
                set.abort_all();
                return PortProbeResult::StillOpen;
            }
            Ok(Some(Ok(Err(e)))) if is_port_closed_io_error(&e) => {
                closed_count += 1;
                finished_count += 1;
            }
            Ok(Some(Ok(Err(_)))) | Ok(Some(Err(_))) => {
                // 单个地址出现非关闭错时绝不提前中止其余地址探测，以免打断原本立刻可报出 StillOpen 的同级地址
                saw_inconclusive = true;
                finished_count += 1;
            }
            Ok(None) => break,
            Err(_) => {
                set.abort_all();
                return PortProbeResult::Inconclusive;
            }
        }
    }
    if !saw_inconclusive && closed_count == total {
        PortProbeResult::Closed
    } else {
        PortProbeResult::Inconclusive
    }
}

async fn probe_socket_addrs_closed_concurrent(
    resolved: &[std::net::SocketAddr],
    deadline: tokio::time::Instant,
) -> PortProbeResult {
    probe_socket_addrs_closed_with(resolved, deadline, |addr| async move {
        tokio::net::TcpStream::connect(addr).await.map(drop)
    })
    .await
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
    let Some(resolved) = resolve_unique_addrs(api_addr, attempt_timeout).await else {
        return PortProbeResult::Inconclusive;
    };
    probe_socket_addrs_closed_concurrent(&resolved, deadline).await
}

const FINAL_LOOPBACK_FALLBACK_PROBE_TIMEOUT: Duration = Duration::from_millis(2500);
const FINAL_REMOTE_FALLBACK_PROBE_TIMEOUT: Duration = Duration::from_millis(500);

fn compute_fallback_probe_timeout(
    first_probe: bool,
    is_loopback: bool,
    remaining: Duration,
) -> Duration {
    if first_probe {
        let min_final_budget = if is_loopback {
            FINAL_LOOPBACK_FALLBACK_PROBE_TIMEOUT
        } else {
            FINAL_REMOTE_FALLBACK_PROBE_TIMEOUT
        };
        remaining.max(min_final_budget).min(Duration::from_secs(3))
    } else {
        Duration::from_secs(3).min(remaining)
    }
}

async fn wait_for_api_port_closed(api_addr: &str, deadline: tokio::time::Instant) -> Result<()> {
    wait_for_api_port_closed_inner(api_addr, deadline, true).await
}

async fn wait_for_api_port_closed_inner(
    api_addr: &str,
    deadline: tokio::time::Instant,
    allow_tcp_table: bool,
) -> Result<()> {
    let is_loopback = is_loopback_api_addr(api_addr);
    let mut probed_once = false;
    loop {
        let now = tokio::time::Instant::now();
        if probed_once && now >= deadline {
            bail!(
                "FlowX shutdown was requested at http://{}, but the daemon did not stop in time",
                api_addr
            );
        }
        let remaining = deadline.saturating_duration_since(now);

        // 本机回环先走 <1ms TCP 监听表确认：即使 PID 恰好在临近/跨过 deadline 时退出（!probed_once）也能
        // 无溢出完成终验；后续轮次严格以 remaining 为上限（不再强加 50ms 下限），并将已解析地址复用到退路并发探测。
        let mut resolved_addrs_for_fallback: Option<Vec<std::net::SocketAddr>> = None;
        if allow_tcp_table && is_loopback {
            let resolve_budget = if !probed_once {
                remaining.clamp(Duration::from_millis(50), Duration::from_secs(1))
            } else {
                remaining.min(Duration::from_secs(1))
            };
            if let Some(addrs) = resolve_unique_addrs(api_addr, resolve_budget).await {
                match check_local_tcp_listeners_closed(&addrs).await {
                    Some(true) => return Ok(()),
                    Some(false) => {
                        probed_once = true;
                        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                        if left.is_zero() {
                            continue;
                        }
                        tokio::time::sleep(STOP_POLL_INTERVAL.min(left)).await;
                        continue;
                    }
                    None => {
                        resolved_addrs_for_fallback = Some(addrs);
                    }
                }
            }
        }

        let first_probe = !probed_once;
        probed_once = true;
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if !first_probe && remaining.is_zero() {
            continue;
        }
        // 首轮尚未完成任何有效探测（例如远端 --api、回环 TCP 表返回 None/双栈通配歧义、或首次解析耗尽预算）时，
        // 即使剩余 deadline 已归零也必须保留一次有界并发连接终验，避免零探测直接报停机超时。
        let attempt_timeout = compute_fallback_probe_timeout(first_probe, is_loopback, remaining);
        let probe_res = if let Some(addrs) = resolved_addrs_for_fallback {
            probe_socket_addrs_closed_concurrent(
                &addrs,
                tokio::time::Instant::now() + attempt_timeout,
            )
            .await
        } else {
            probe_api_port_closed_concurrent(api_addr, attempt_timeout).await
        };
        if probe_res == PortProbeResult::Closed {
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
        println!(
            "FlowX core shutdown requested (http://{}).",
            sanitize_terminal_text(&opts.api_addr)
        );
    } else {
        println!(
            "FlowX core stopped (http://{}).",
            sanitize_terminal_text(&opts.api_addr)
        );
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
            "[::ffff:127.0.0.1]:40080",
            "[::ffff:127.1.2.3]:40080",
            "localhost:40080",
            "LOCALHOST:40080",
            "localhost.:40080",
            "LOCALHOST.:40080",
        ] {
            assert!(is_loopback_api_addr(addr), "expected loopback for '{addr}'");
        }
        for addr in [
            "0.0.0.0:40080",
            "10.0.0.5:40080",
            "192.168.1.10:40080",
            "[fe80::1]:40080",
            "[::ffff:10.0.0.1]:40080",
            "localhost..:40080",
            "localhost:",
            "localhost:0",
            "localhost:abc",
            "localhost:+80",
            "localhost:99999",
            "127.0.0.1:0",
            "[::1]:0",
            "[::1]:",
            "[::1]:abc",
            "[::1]:99999",
            "[::ffff:127.0.0.1]:0",
            "[::ffff:127.0.0.1]:abc",
            "::1:40080",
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

        // 3) 即使进入 wait_for_api_port_closed 时 deadline 已到期（例如 PID 恰好在 9.999s 退出后跨过 10s），
        //    也必须补做一次终验并立即成功返回，绝不零探测误报超时；且端口仍开启时绝不额外溢出 2.5s
        let expired_deadline = tokio::time::Instant::now();
        let expired_started = std::time::Instant::now();
        wait_for_api_port_closed(&localhost_addr, expired_deadline)
            .await
            .expect("already-closed loopback port must pass final probe even at deadline boundary");
        assert!(
            expired_started.elapsed() < Duration::from_millis(500),
            "final probe at deadline boundary must finish quickly without 2.5s overshoot, elapsed={:?}",
            expired_started.elapsed()
        );

        let still_open = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let still_open_addr = still_open.local_addr().unwrap().to_string();
        let bounded_started = std::time::Instant::now();
        let bounded_err = wait_for_api_port_closed(
            &still_open_addr,
            tokio::time::Instant::now() + Duration::from_millis(150),
        )
        .await
        .unwrap_err();
        assert!(bounded_err.to_string().contains("did not stop in time"));
        assert!(
            bounded_started.elapsed() < Duration::from_millis(600),
            "open-port timeout must respect deadline without +2.5s overshoot, elapsed={:?}",
            bounded_started.elapsed()
        );
        drop(still_open);
    }

    #[tokio::test]
    async fn test_wait_for_api_port_closed_runs_final_fallback_probe_at_expired_deadline() {
        // 1) 回退路径（跳过 TCP 表快查）在 deadline 已到期时，对已关闭端口仍须执行一次真实的
        //    probe_api_port_closed_concurrent 并返回 Ok(())，绝不零探测直接报错
        let ephemeral = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = ephemeral.local_addr().unwrap().to_string();
        drop(ephemeral);

        wait_for_api_port_closed_inner(&closed_addr, tokio::time::Instant::now(), false)
            .await
            .expect("expired deadline on fallback path must execute one real probe and succeed for closed port");

        // 2) 回退路径在 deadline 已到期但端口仍开启时，首轮探测立刻识出 StillOpen 并迅速报超时
        let open_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open_addr = open_listener.local_addr().unwrap().to_string();
        let started = std::time::Instant::now();
        let err = wait_for_api_port_closed_inner(&open_addr, tokio::time::Instant::now(), false)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("did not stop in time"));
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "StillOpen on expired fallback probe must fail promptly without hanging, elapsed={:?}",
            started.elapsed()
        );
        drop(open_listener);

        // 3) 真实触发 has_ambiguous_v6_wildcard：绑定 Windows 默认 IPV6_V6ONLY 的 [::]:port，
        //    此时 127.0.0.1:port 未监听但 GetExtendedTcpTable 会因 [::]:port 返回 None 回退到并发连接探测，
        //    在 deadline 已到期时依然能真实探测并确认 127.0.0.1:port 已关闭。
        if let Ok(v6_wildcard) = tokio::net::TcpListener::bind("[::]:0").await {
            let port = v6_wildcard.local_addr().unwrap().port();
            let v4_addr = format!("127.0.0.1:{port}");
            let v4_sock: std::net::SocketAddr = v4_addr.parse().unwrap();
            assert_eq!(
                check_local_tcp_listeners_closed(&[v4_sock]).await,
                None,
                "IPv6 wildcard [::]:{port} must mark IPv4 table check ambiguous (None)"
            );
            wait_for_api_port_closed(&v4_addr, tokio::time::Instant::now())
                .await
                .expect("ambiguous [::]:port fallback at expired deadline must still probe and confirm 127.0.0.1 closed");
            drop(v6_wildcard);
        }

        // 4) 远端地址（非回环）在 deadline 已到期时的 FINAL_REMOTE_FALLBACK_PROBE_TIMEOUT (500ms)
        //    以及 resolve_unique_addrs 超时路径覆盖
        assert_eq!(
            compute_fallback_probe_timeout(true, false, Duration::ZERO),
            FINAL_REMOTE_FALLBACK_PROBE_TIMEOUT
        );
        assert_eq!(
            compute_fallback_probe_timeout(true, true, Duration::ZERO),
            FINAL_LOOPBACK_FALLBACK_PROBE_TIMEOUT
        );
        assert_eq!(
            compute_fallback_probe_timeout(false, false, Duration::from_millis(120)),
            Duration::from_millis(120)
        );
        assert!(
            resolve_unique_addrs("nonexistent.invalid:40080", Duration::ZERO)
                .await
                .is_none(),
            "zero-budget hostname resolution must return None promptly"
        );
        let remote_started = std::time::Instant::now();
        let remote_err = wait_for_api_port_closed("192.0.2.1:40080", tokio::time::Instant::now())
            .await
            .unwrap_err();
        assert!(remote_err.to_string().contains("did not stop in time"));
        assert!(
            remote_started.elapsed() < Duration::from_millis(1500),
            "remote expired-deadline final probe must stay bounded by ~500ms, elapsed={:?}",
            remote_started.elapsed()
        );
    }

    #[tokio::test]
    async fn test_p2_1_tcp_table_fail_closed_cap_bounds_probe_sibling_and_localhost_dot() {
        use std::net::SocketAddr;

        // 1) IPv6 监听表查询失败（Failed）时，即便目标仅是 127.0.0.1 或 [::ffff:127.0.0.1]，
        //    也必须严格 fail-closed 返回 None，绝不误判为 Some(true)（已关闭）
        let v4_addr: SocketAddr = "127.0.0.1:40080".parse().unwrap();
        let mapped_addr: SocketAddr = "[::ffff:127.0.0.1]:40080".parse().unwrap();
        let v6_addr: SocketAddr = "[::1]:40080".parse().unwrap();

        assert_eq!(
            check_local_tcp_listeners_closed_with_tables(
                &[v4_addr],
                TcpTableQuery::Rows(Vec::new()),
                TcpTableQuery::Failed,
            ),
            None,
            "v6 table query failure must fail closed even for IPv4 127.0.0.1"
        );
        assert_eq!(
            check_local_tcp_listeners_closed_with_tables(
                &[mapped_addr],
                TcpTableQuery::Rows(Vec::new()),
                TcpTableQuery::Failed,
            ),
            None,
            "v6 table query failure must fail closed for IPv4-mapped [::ffff:127.0.0.1]"
        );
        // 仅当系统明确回报 Unsupported 且不含纯 IPv6 目标时，IPv4 才允许判 Some(true)
        assert_eq!(
            check_local_tcp_listeners_closed_with_tables(
                &[v4_addr],
                TcpTableQuery::Rows(Vec::new()),
                TcpTableQuery::Unsupported,
            ),
            Some(true)
        );
        assert_eq!(
            check_local_tcp_listeners_closed_with_tables(
                &[v6_addr],
                TcpTableQuery::Rows(Vec::new()),
                TcpTableQuery::Unsupported,
            ),
            None
        );
        // [::ffff:127.0.0.1] 遇到 [::]:port 通配监听（可能是 IPV6_V6ONLY 无关服务）时，
        // 必须标记通配歧义返回 None 回退连接复核，而精确命中 [::ffff:127.0.0.1] 仍返回 Some(false)
        {
            use windows_sys::Win32::NetworkManagement::IpHelper::MIB_TCP6ROW_OWNER_PID;
            let port_be = u32::from(40080u16.to_be());
            let mut v6_wildcard_row: MIB_TCP6ROW_OWNER_PID = unsafe { std::mem::zeroed() };
            v6_wildcard_row.ucLocalAddr = [0u8; 16];
            v6_wildcard_row.dwLocalPort = port_be;
            assert_eq!(
                check_local_tcp_listeners_closed_with_tables(
                    &[mapped_addr],
                    TcpTableQuery::Rows(Vec::new()),
                    TcpTableQuery::Rows(vec![v6_wildcard_row]),
                ),
                None,
                "[::]:port wildcard must be treated as ambiguous (None) for [::ffff:127.0.0.1]"
            );
            assert_eq!(
                check_local_tcp_listeners_closed_with_tables(
                    &[v6_addr],
                    TcpTableQuery::Rows(Vec::new()),
                    TcpTableQuery::Rows(vec![v6_wildcard_row]),
                ),
                Some(false),
                "[::]:port wildcard must still report Some(false) for pure IPv6 [::1]"
            );
            let mut v6_exact_mapped_row: MIB_TCP6ROW_OWNER_PID = unsafe { std::mem::zeroed() };
            v6_exact_mapped_row.ucLocalAddr =
                std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets();
            v6_exact_mapped_row.dwLocalPort = port_be;
            assert_eq!(
                check_local_tcp_listeners_closed_with_tables(
                    &[mapped_addr],
                    TcpTableQuery::Rows(Vec::new()),
                    TcpTableQuery::Rows(vec![v6_exact_mapped_row]),
                ),
                Some(false),
                "exact [::ffff:127.0.0.1]:port listener must report Some(false)"
            );
        }

        // 2) parse_tcp_listener_rows 必须按 cap_bytes 严格校验边界（对齐 Vec<u32>）
        let buf = vec![2u32, 0x1111_2222, 0x3333_4444]; // 12 bytes: count=2 + two u32 rows
        assert_eq!(
            parse_tcp_listener_rows::<u32>(&buf, 12, 4),
            Some(vec![0x1111_2222, 0x3333_4444])
        );
        assert_eq!(
            parse_tcp_listener_rows::<u32>(&buf, 8, 4),
            None,
            "cap_bytes smaller than declared row count must fail closed"
        );
        assert_eq!(parse_tcp_listener_rows::<u32>(&buf, 2, 4), None);

        // 3) 确定性验证 saw_inconclusive 非关闭错误分支（绝不依赖 Winsock 对 0.0.0.0:0 返回 AddrNotAvailable）：
        //    - 先断言单地址 [bad_sibling] 返回 Inconclusive；
        //    - 再令 bad_sibling 在 0ms 率先返回非关闭错误（NetworkUnreachable），而真实监听的 open_sock 延迟 30ms 完成，
        //      断言 [bad_sibling, open_sock] 绝不提前 abort 同级任务且准确报出 StillOpen；
        //    - 再断言 [bad_sibling, closed_sock] 严格返回 Inconclusive（绝不误判 Closed）。
        let non_closed_err = || {
            std::io::Error::new(
                std::io::ErrorKind::NetworkUnreachable,
                "simulated non-closed network error",
            )
        };
        assert!(
            !is_port_closed_io_error(&non_closed_err()),
            "NetworkUnreachable must NOT be classified as a port-closed error"
        );
        let open_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open_sock = open_listener.local_addr().unwrap();
        let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_sock = closed_listener.local_addr().unwrap();
        drop(closed_listener);
        let bad_sibling: SocketAddr = "198.51.100.1:40080".parse().unwrap();

        let connect_deterministic = move |addr: SocketAddr| async move {
            if addr == bad_sibling {
                Err(std::io::Error::new(
                    std::io::ErrorKind::NetworkUnreachable,
                    "simulated non-closed network error",
                ))
            } else if addr == open_sock {
                tokio::time::sleep(Duration::from_millis(30)).await;
                tokio::net::TcpStream::connect(addr).await.map(drop)
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "simulated closed port",
                ))
            }
        };

        assert_eq!(
            probe_socket_addrs_closed_with(
                &[bad_sibling],
                tokio::time::Instant::now() + Duration::from_secs(2),
                connect_deterministic,
            )
            .await,
            PortProbeResult::Inconclusive,
            "single non-closed error address must return Inconclusive"
        );
        assert_eq!(
            probe_socket_addrs_closed_with(
                &[bad_sibling, open_sock],
                tokio::time::Instant::now() + Duration::from_secs(2),
                connect_deterministic,
            )
            .await,
            PortProbeResult::StillOpen,
            "immediate non-closed error on bad_sibling must not abort delayed real StillOpen sibling"
        );
        assert_eq!(
            probe_socket_addrs_closed_with(
                &[bad_sibling, closed_sock],
                tokio::time::Instant::now() + Duration::from_secs(2),
                connect_deterministic,
            )
            .await,
            PortProbeResult::Inconclusive,
            "[non-closed error, closed port] must return Inconclusive and never falsely claim Closed"
        );
        assert_eq!(
            probe_socket_addrs_closed_with(
                &[closed_sock],
                tokio::time::Instant::now() + Duration::from_secs(2),
                connect_deterministic,
            )
            .await,
            PortProbeResult::Closed
        );
        // 同步验证真实 TcpStream::connect 并发路径中超时地址不阻断同级 StillOpen
        let blackhole_addr: SocketAddr = "192.0.2.1:40080".parse().unwrap();
        assert_eq!(
            probe_socket_addrs_closed_concurrent(
                &[blackhole_addr, open_sock],
                tokio::time::Instant::now() + Duration::from_millis(500),
            )
            .await,
            PortProbeResult::StillOpen,
            "real concurrent connect must return StillOpen immediately alongside blackhole sibling"
        );
        drop(open_listener);

        // 4) 实测带尾点域名 `localhost.:<port>` 的真实 DNS 解析与端口关闭检测
        let dot_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dot_port = dot_listener.local_addr().unwrap().port();
        let dot_addr = format!("localhost.:{dot_port}");
        let resolved = resolve_unique_addrs(&dot_addr, Duration::from_secs(2))
            .await
            .expect("Windows DNS resolver must resolve trailing-dot localhost.:<port>");
        assert!(
            resolved
                .iter()
                .all(|a| is_loopback_ip(a.ip()) && a.port() == dot_port),
            "unexpected resolved addrs for {dot_addr}: {resolved:?}"
        );
        assert_eq!(
            probe_api_port_closed_concurrent(&dot_addr, Duration::from_secs(2)).await,
            PortProbeResult::StillOpen
        );
        drop(dot_listener);
        wait_for_api_port_closed(
            &dot_addr,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect("localhost.:<port> must confirm closed after listener drop");
    }
}
