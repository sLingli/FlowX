use std::io;

use super::windivert_ffi;

/// 检测当前进程是否拥有 Windows 管理员提升令牌
pub fn is_process_elevated() -> bool {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token.is_null() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast::<c_void>(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

pub(crate) const SECURITY_MANDATORY_MEDIUM_RID: u32 = 0x2000;

#[inline]
pub(crate) fn is_low_integrity_rid(rid: u32) -> bool {
    rid < SECURITY_MANDATORY_MEDIUM_RID
}

/// 查询当前进程令牌的 Windows 强制完整性级别 RID（如 Low=0x1000, Medium=0x2000, High=0x3000）
pub(crate) fn process_integrity_rid() -> Option<u32> {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, GetLastError, HANDLE,
    };
    use windows_sys::Win32::Security::{
        GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, IsValidSid,
        TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenIntegrityLevel,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token.is_null() {
            return None;
        }
        let mut ret_len = 0u32;
        GetTokenInformation(
            token,
            TokenIntegrityLevel,
            std::ptr::null_mut(),
            0,
            &mut ret_len,
        );
        if GetLastError() != ERROR_INSUFFICIENT_BUFFER || ret_len == 0 {
            CloseHandle(token);
            return None;
        }
        let buf_words = (ret_len as usize).div_ceil(std::mem::size_of::<u64>());
        let mut buf = vec![0u64; buf_words];
        let buf_bytes = buf.len().saturating_mul(std::mem::size_of::<u64>());
        let Ok(buf_bytes_u32) = u32::try_from(buf_bytes) else {
            CloseHandle(token);
            return None;
        };
        let ok = GetTokenInformation(
            token,
            TokenIntegrityLevel,
            buf.as_mut_ptr().cast::<c_void>(),
            buf_bytes_u32,
            &mut ret_len,
        );
        CloseHandle(token);
        if ok == 0
            || (ret_len as usize) < std::mem::size_of::<TOKEN_MANDATORY_LABEL>()
            || (ret_len as usize) > buf_bytes
        {
            return None;
        }
        let label = std::ptr::read_unaligned(buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>());
        let sid = label.Label.Sid;
        if sid.is_null() || IsValidSid(sid) == 0 {
            return None;
        }
        let count_ptr = GetSidSubAuthorityCount(sid);
        if count_ptr.is_null() {
            return None;
        }
        let count = std::ptr::read_unaligned(count_ptr);
        if count == 0 {
            return None;
        }
        let last_idx = u32::from(count - 1);
        let rid_ptr = GetSidSubAuthority(sid, last_idx);
        if rid_ptr.is_null() {
            return None;
        }
        Some(std::ptr::read_unaligned(rid_ptr))
    }
}

/// 判断当前进程是否处于 Windows 低完整性级别（`< Medium (0x2000)`，如沙盒/受限目录继承 `Low Mandatory Level`）
pub fn is_low_integrity_process() -> bool {
    process_integrity_rid().is_some_and(is_low_integrity_rid)
}

/// 仅从 Windows `System32` 目录加载系统 DLL（避免高权限下被 CWD / 应用目录 / `PATH` 劫持）
pub(crate) unsafe fn load_system32_library(
    dll_name: &str,
) -> io::Result<windows_sys::Win32::Foundation::HMODULE> {
    use windows_sys::Win32::System::LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW};

    let wide: Vec<u16> = dll_name.encode_utf16().chain(std::iter::once(0)).collect();
    let module = unsafe {
        LoadLibraryExW(
            wide.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if module.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(module)
}

/// 解析通过 Windows API `GetSystemDirectoryW` 确认的本地可信 `System32\<exe_name>` 路径，拒绝可变环境变量、CWD 与 UNC 回退
fn get_trusted_system32_dir() -> io::Result<std::path::PathBuf> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemDirectoryW(lpBuffer: *mut u16, uSize: u32) -> u32;
    }

    let mut buf = vec![0u16; 260];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    if (len as usize) > buf.len() {
        buf.resize(len as usize, 0);
        let len2 = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
        if len2 == 0 || (len2 as usize) >= buf.len() {
            return Err(io::Error::last_os_error());
        }
        return Ok(std::path::PathBuf::from(String::from_utf16_lossy(
            &buf[..len2 as usize],
        )));
    }
    Ok(std::path::PathBuf::from(String::from_utf16_lossy(
        &buf[..len as usize],
    )))
}

pub(crate) fn resolve_system32_executable(exe_name: &str) -> io::Result<std::path::PathBuf> {
    let sys_dir = get_trusted_system32_dir()?;
    if !windivert_ffi::is_trusted_local_absolute_path(&sys_dir) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "GetSystemDirectoryW returned untrusted path: {}",
                sys_dir.display()
            ),
        ));
    }
    let exe_path = sys_dir.join(exe_name);
    if !exe_path.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("System32 executable not found: {}", exe_path.display()),
        ));
    }
    Ok(exe_path)
}

/// 查询当前进程令牌所属 Windows 用户的 SID 字符串（如 `S-1-5-21-...`），供计划任务精确绑定当前用户
pub(crate) fn current_user_sid_string() -> io::Result<String> {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, FreeLibrary, GetLastError, HANDLE, LocalFree,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, IsValidSid, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::System::LibraryLoader::GetProcAddress;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    type ConvertSidToStringSidWFn =
        unsafe extern "system" fn(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut ret_len = 0u32;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut ret_len);
        if GetLastError() != ERROR_INSUFFICIENT_BUFFER || ret_len == 0 {
            let err = io::Error::last_os_error();
            CloseHandle(token);
            return Err(err);
        }
        let buf_words = (ret_len as usize).div_ceil(std::mem::size_of::<u64>());
        let mut buf = vec![0u64; buf_words];
        let buf_bytes = buf.len().saturating_mul(std::mem::size_of::<u64>());
        let Ok(buf_bytes_u32) = u32::try_from(buf_bytes) else {
            CloseHandle(token);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TokenUser buffer length overflow",
            ));
        };
        let ok = GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast::<c_void>(),
            buf_bytes_u32,
            &mut ret_len,
        );
        CloseHandle(token);
        if ok == 0
            || (ret_len as usize) < std::mem::size_of::<TOKEN_USER>()
            || (ret_len as usize) > buf_bytes
        {
            return Err(io::Error::last_os_error());
        }
        let user = std::ptr::read_unaligned(buf.as_ptr().cast::<TOKEN_USER>());
        let sid = user.User.Sid;
        if sid.is_null() || IsValidSid(sid) == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Process token returned invalid user SID",
            ));
        }

        let advapi = load_system32_library("advapi32.dll")?;
        let proc_ptr = GetProcAddress(advapi, c"ConvertSidToStringSidW".as_ptr().cast::<u8>());
        let Some(proc_fn) = proc_ptr else {
            let err = io::Error::last_os_error();
            FreeLibrary(advapi);
            return Err(err);
        };
        let convert_sid: ConvertSidToStringSidWFn = std::mem::transmute(proc_fn);
        let mut wide_ptr: *mut u16 = std::ptr::null_mut();
        let conv_ok = convert_sid(sid, &mut wide_ptr);
        FreeLibrary(advapi);
        if conv_ok == 0 || wide_ptr.is_null() {
            return Err(io::Error::last_os_error());
        }

        let mut len = 0usize;
        while len < 256 && *wide_ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(wide_ptr, len);
        let sid_str = String::from_utf16_lossy(slice);
        LocalFree(wide_ptr.cast::<c_void>());
        if sid_str.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Converted SID string was empty",
            ));
        }
        Ok(sid_str)
    }
}

/// 刷新 Windows 系统 DNS 缓存，确保切入/退出透明模式时清理陈旧解析记录及 Fake-IP 残留
pub fn flush_dns_cache() -> io::Result<()> {
    use std::ffi::CString;
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::GetProcAddress;

    type FnDnsFlushResolverCache = unsafe extern "system" fn() -> i32;
    if let Ok(module) = unsafe { load_system32_library("dnsapi.dll") } {
        let sym = CString::new("DnsFlushResolverCache").unwrap();
        let proc = unsafe { GetProcAddress(module, sym.as_ptr() as *const u8) };
        let flushed = if let Some(ptr) = proc {
            let func: FnDnsFlushResolverCache = unsafe { std::mem::transmute_copy(&ptr) };
            unsafe { func() != 0 }
        } else {
            false
        };
        unsafe {
            FreeLibrary(module);
        }
        if flushed {
            return Ok(());
        }
    }

    // 后备方案：仅从 %SystemRoot%\System32\ipconfig.exe 静默执行（禁止裸名走 PATH / CWD）
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let ipconfig_path = resolve_system32_executable("ipconfig.exe")?;
    let status = std::process::Command::new(ipconfig_path)
        .arg("/flushdns")
        .creation_flags(CREATE_NO_WINDOW)
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other("Failed to flush Windows DNS cache"))
    }
}

/// 按 Windows `CommandLineToArgvW` 规范转义命令行参数
pub fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty()
        && !arg
            .chars()
            .any(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '"'))
    {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => {
                backslashes += 1;
            }
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// 基于现有命令行参数重建提权重启参数及窗口可见性：
/// 剔除旧的 `--replace-pid`/`--no-transparent`/`--background-worker`，完整保留 `--config <VAL>` 等键值参数，
/// 若原实例为后台静默模式则返回 `(params, true)` 以便 `ShellExecuteW` 使用 `SW_HIDE` 静默提权而不闪黑窗。
pub(crate) fn build_elevated_relaunch_plan(
    raw_args: &[String],
    current_pid: u32,
    extra_args: &[String],
) -> (String, bool) {
    let mut preserved: Vec<String> = Vec::new();
    let mut trailing_after_dd: Vec<String> = Vec::new();
    let mut was_background = false;
    let mut idx = 0usize;
    // 跳过 argv[0] 若它看上去像可执行路径
    if !raw_args.is_empty() {
        idx = 1;
    }

    while idx < raw_args.len() {
        let arg = &raw_args[idx];
        if arg == "--" {
            // `--` 之后均为位置参数：自动注入的选项必须插在 `--` 之前，若尾部为空则直接剥离冗余 `--`
            trailing_after_dd.extend(raw_args[idx + 1..].iter().cloned());
            break;
        }
        if arg == "--config" || arg == "--data-dir" {
            preserved.push(arg.clone());
            if let Some(val) = raw_args.get(idx + 1) {
                preserved.push(val.clone());
            }
            idx += 2;
            continue;
        }
        if arg == "--replace-pid" {
            idx += 2;
            continue;
        }
        if arg.starts_with("--replace-pid=") || arg == "--transparent" || arg == "--no-transparent"
        {
            idx += 1;
            continue;
        }
        if arg == "--background" || arg == "--background-worker" {
            was_background = true;
            idx += 1;
            continue;
        }
        if arg == "--no-background" {
            was_background = false;
            idx += 1;
            continue;
        }
        preserved.push(arg.clone());
        idx += 1;
    }

    if was_background {
        preserved.push("--background".to_string());
    }
    preserved.push("--transparent".to_string());
    preserved.push("--replace-pid".to_string());
    preserved.push(current_pid.to_string());
    for extra in extra_args {
        if !extra.is_empty() {
            preserved.push(extra.clone());
        }
    }
    if !trailing_after_dd.is_empty() {
        preserved.push("--".to_string());
        preserved.extend(trailing_after_dd);
    }

    let params = preserved
        .into_iter()
        .map(|a| quote_windows_arg(&a))
        .collect::<Vec<_>>()
        .join(" ");
    (params, was_background)
}

/// 基于现有命令行参数重建提权重启参数：剔除旧的 `--replace-pid`/`--no-transparent`/`--background-worker`，
/// 若原实例为后台静默模式则保留 `--background`，并注入 `--transparent --replace-pid <pid>`
pub fn build_elevated_relaunch_args(
    raw_args: &[String],
    current_pid: u32,
    extra_args: &[String],
) -> String {
    build_elevated_relaunch_plan(raw_args, current_pid, extra_args).0
}

pub(super) struct StaComGuard {
    ole32_mod: windows_sys::Win32::Foundation::HMODULE,
    should_uninit: bool,
}

impl StaComGuard {
    /// 按 ShellExecuteW 官方要求初始化线程 STA COM（COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE），并在退出作用域时配对释放
    pub(super) fn init() -> Option<Self> {
        use std::ffi::c_void;
        use windows_sys::Win32::Foundation::FreeLibrary;
        use windows_sys::Win32::System::LibraryLoader::GetProcAddress;

        const COINIT_APARTMENTTHREADED_DISABLE_OLE1DDE: u32 = 0x2 | 0x4;
        type CoInitializeExFn = unsafe extern "system" fn(*const c_void, u32) -> i32;

        let ole32_mod = unsafe { load_system32_library("ole32.dll") }.ok()?;
        let co_init_ptr =
            unsafe { GetProcAddress(ole32_mod, c"CoInitializeEx".as_ptr().cast::<u8>()) };
        let Some(co_init_fn_ptr) = co_init_ptr else {
            unsafe {
                FreeLibrary(ole32_mod);
            }
            return None;
        };
        let co_initialize_ex: CoInitializeExFn = unsafe { std::mem::transmute(co_init_fn_ptr) };
        let hr =
            unsafe { co_initialize_ex(std::ptr::null(), COINIT_APARTMENTTHREADED_DISABLE_OLE1DDE) };
        // S_OK (0) 或 S_FALSE (1) 需要配对 CoUninitialize；RPC_E_CHANGED_MODE 等则不调用
        let should_uninit = hr == 0 || hr == 1;
        Some(Self {
            ole32_mod,
            should_uninit,
        })
    }
}

impl Drop for StaComGuard {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::FreeLibrary;
        use windows_sys::Win32::System::LibraryLoader::GetProcAddress;

        type CoUninitializeFn = unsafe extern "system" fn();

        if self.should_uninit {
            let co_uninit_ptr =
                unsafe { GetProcAddress(self.ole32_mod, c"CoUninitialize".as_ptr().cast::<u8>()) };
            if let Some(ptr) = co_uninit_ptr {
                let co_uninitialize: CoUninitializeFn = unsafe { std::mem::transmute(ptr) };
                unsafe {
                    co_uninitialize();
                }
            }
        }
        unsafe {
            FreeLibrary(self.ole32_mod);
        }
    }
}

/// 触发 Windows UAC 提权以 `--transparent --replace-pid <当前PID>` 重启 FlowX，由新实例平滑接管配置与端口
pub fn relaunch_elevated_with_replace_pid(extra_args: &[String]) -> io::Result<()> {
    use windows_sys::Win32::Foundation::{FreeLibrary, HINSTANCE, HWND};
    use windows_sys::Win32::System::LibraryLoader::GetProcAddress;
    use windows_sys::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};

    if is_process_elevated() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "ERR_TRANSPARENT_ALREADY_ELEVATED: Process is already running with Administrator privileges",
        ));
    }

    if is_low_integrity_process() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "ERR_TRANSPARENT_LOW_INTEGRITY: Current process is running at Windows Low Mandatory Integrity Level (for example when launched from a restricted or sandboxed directory); Windows blocks in-process UAC elevation and USER32/SHELL32 initialization. Move or install FlowX into a standard directory, or start FlowX from an Administrator terminal.",
        ));
    }

    // 初始化 STA COM（ShellExecuteW 在 Tokio blocking 工作线程上默认无 COM 套间），保持到 ShellExecuteW 与 FreeLibrary 完成
    let _com_guard = StaComGuard::init();

    type ShellExecuteWFn = unsafe extern "system" fn(
        hwnd: HWND,
        lp_operation: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show_cmd: i32,
    ) -> HINSTANCE;

    // 按需仅从 System32 延迟加载 shell32.dll，避免无头环境启动失败或 CWD/PATH DLL 劫持
    let shell32_mod = unsafe { load_system32_library("shell32.dll") }.map_err(|os_err| {
        io::Error::new(
            os_err.kind(),
            format!("Failed to load shell32.dll from System32 for UAC elevation: {os_err}"),
        )
    })?;

    let proc_ptr = unsafe { GetProcAddress(shell32_mod, c"ShellExecuteW".as_ptr().cast()) };
    let Some(proc_fn) = proc_ptr else {
        let os_err = io::Error::last_os_error();
        unsafe {
            FreeLibrary(shell32_mod);
        }
        return Err(io::Error::new(
            os_err.kind(),
            format!("Failed to resolve ShellExecuteW from shell32.dll: {os_err}"),
        ));
    };
    let shell_execute_w: ShellExecuteWFn = unsafe { std::mem::transmute(proc_fn) };

    let exe_path = std::env::current_exe().inspect_err(|_| unsafe {
        FreeLibrary(shell32_mod);
    })?;
    let cwd = std::env::current_dir().ok();
    let raw_args: Vec<String> = std::env::args().collect();
    let (params, hide_window) =
        build_elevated_relaunch_plan(&raw_args, std::process::id(), extra_args);

    let verb_w: Vec<u16> = "runas\0".encode_utf16().collect();
    let exe_w: Vec<u16> = exe_path
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let params_w: Vec<u16> = params.encode_utf16().chain(std::iter::once(0)).collect();
    let cwd_w: Option<Vec<u16>> = cwd.map(|p| {
        p.to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect()
    });

    let show_cmd = if hide_window { SW_HIDE } else { SW_SHOWNORMAL };
    let ret = unsafe {
        shell_execute_w(
            std::ptr::null_mut(),
            verb_w.as_ptr(),
            exe_w.as_ptr(),
            params_w.as_ptr(),
            cwd_w.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
            show_cmd,
        )
    };
    unsafe {
        FreeLibrary(shell32_mod);
    }
    let code = ret as isize;
    if code <= 32 {
        let msg = match code {
            5 | 1223 => {
                "ERR_TRANSPARENT_UAC_CANCELLED: Administrator elevation prompt was cancelled or denied."
            }
            2 | 3 => "Failed to locate executable path while requesting elevation.",
            _ => "ShellExecuteW(runas) failed to launch elevated FlowX instance.",
        };
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{msg} (ShellExecute code {code})"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_integrity_level_helpers_and_com_guard() {
        assert!(is_low_integrity_rid(0x0000));
        assert!(is_low_integrity_rid(0x1000));
        assert!(is_low_integrity_rid(SECURITY_MANDATORY_MEDIUM_RID - 1));
        assert!(!is_low_integrity_rid(SECURITY_MANDATORY_MEDIUM_RID));
        assert!(!is_low_integrity_rid(0x3000));

        // Aligned GetTokenInformation query succeeds on live Windows process token
        let rid =
            process_integrity_rid().expect("current Windows process must expose integrity RID");
        let low_il = is_low_integrity_process();
        assert_eq!(low_il, is_low_integrity_rid(rid));

        // Guarded branches of relaunch_elevated_with_replace_pid that never open UAC
        if is_process_elevated() {
            let err = relaunch_elevated_with_replace_pid(&[]).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
            assert!(
                err.to_string()
                    .starts_with("ERR_TRANSPARENT_ALREADY_ELEVATED:"),
                "unexpected already-elevated error: {err}"
            );
        } else if low_il {
            let err = relaunch_elevated_with_replace_pid(&[]).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            assert!(
                err.to_string()
                    .starts_with("ERR_TRANSPARENT_LOW_INTEGRITY:"),
                "unexpected low-integrity error: {err}"
            );
        }

        // StaComGuard initializes and uninitializes cleanly on a dedicated worker thread
        // (Low-IL sandboxes may block ole32.dll/USER32 initialization, which must degrade to None cleanly)
        let initialized = std::thread::spawn(|| {
            let guard = StaComGuard::init();
            let ok = guard.is_some();
            drop(guard);
            ok
        })
        .join()
        .unwrap();
        if !low_il {
            assert!(
                initialized,
                "StaComGuard::init should load ole32.dll and initialize COM at Medium/High IL (rid=0x{rid:x})"
            );
        }
    }

    #[test]
    fn test_build_elevated_relaunch_args_replaces_flags_and_quotes() {
        let raw = vec![
            r"C:\FlowX\flowx.exe".to_string(),
            "--config".to_string(),
            r"C:\My Config\flowx.xml".to_string(),
            "--no-transparent".to_string(),
            "--replace-pid".to_string(),
            "999".to_string(),
            "--replace-pid=888".to_string(),
        ];
        let joined = build_elevated_relaunch_args(&raw, 4242, &[]);
        assert!(joined.contains("--config"));
        assert!(joined.contains(r#""C:\My Config\flowx.xml""#));
        assert!(joined.contains("--transparent --replace-pid 4242"));
        assert!(!joined.contains("--no-transparent"));
        assert!(!joined.contains("999"));
        assert!(!joined.contains("888"));

        // 后台 worker 提权重启应归一化为 `--background` 并启用 SW_HIDE（不闪黑窗），且不透传内部 `--background-worker`
        let bg_raw = vec![
            r"C:\FlowX\flowx.exe".to_string(),
            "serve".to_string(),
            "--background-worker".to_string(),
        ];
        let (bg_joined, hide_bg) = build_elevated_relaunch_plan(&bg_raw, 5555, &[]);
        assert!(hide_bg, "background worker relaunch must use SW_HIDE");
        assert!(bg_joined.contains("--background"));
        assert!(!bg_joined.contains("--background-worker"));
        assert!(bg_joined.contains("--transparent --replace-pid 5555"));

        // `--config --background` 的文件名值不得误触发后台模式或被吞掉
        let tricky_raw = vec![
            r"C:\FlowX\flowx.exe".to_string(),
            "serve".to_string(),
            "--config".to_string(),
            "--background".to_string(),
        ];
        let (tricky_joined, hide_tricky) = build_elevated_relaunch_plan(&tricky_raw, 6666, &[]);
        assert!(
            !hide_tricky,
            "--config value literally named --background must not activate hidden window"
        );
        assert!(tricky_joined.contains("--config --background --transparent --replace-pid 6666"));

        // `--` 选项终止符：自动注入的 `--background`/`--transparent`/`--replace-pid` 必须位于 `--` 之前，
        // 裸尾部 `--` 应被剥离，确保提权子进程能通过 CLI 解析器校验
        let dd_empty = vec![
            r"C:\FlowX\flowx.exe".to_string(),
            "--background".to_string(),
            "--".to_string(),
        ];
        let (dd_empty_joined, dd_empty_hide) = build_elevated_relaunch_plan(&dd_empty, 7777, &[]);
        assert!(dd_empty_hide);
        assert_eq!(
            dd_empty_joined,
            "--background --transparent --replace-pid 7777"
        );
        let mut dd_empty_argv = vec!["flowx".to_string()];
        dd_empty_argv.extend(crate::autostart::parse_windows_command_line(
            &dd_empty_joined,
        ));
        assert_eq!(
            crate::cli::resolve_launch_mode_with_env(&dd_empty_argv, &crate::cli::CliEnv::clean())
                .unwrap(),
            crate::cli::LaunchMode::Serve {
                config_path: "flowx.xml".into(),
                data_dir: None,
                transparent_override: Some(true),
                replace_pid: Some(7777),
                background: true,
                background_worker: false,
            }
        );

        let dd_serve = vec![
            r"C:\FlowX\flowx.exe".to_string(),
            "--background".to_string(),
            "--".to_string(),
            "serve".to_string(),
        ];
        let (dd_serve_joined, dd_serve_hide) = build_elevated_relaunch_plan(&dd_serve, 8888, &[]);
        assert!(dd_serve_hide);
        assert_eq!(
            dd_serve_joined,
            "--background --transparent --replace-pid 8888 -- serve"
        );
        let mut dd_serve_argv = vec!["flowx".to_string()];
        dd_serve_argv.extend(crate::autostart::parse_windows_command_line(
            &dd_serve_joined,
        ));
        assert_eq!(
            crate::cli::resolve_launch_mode_with_env(&dd_serve_argv, &crate::cli::CliEnv::clean())
                .unwrap(),
            crate::cli::LaunchMode::Serve {
                config_path: "flowx.xml".into(),
                data_dir: None,
                transparent_override: Some(true),
                replace_pid: Some(8888),
                background: true,
                background_worker: false,
            }
        );

        // `--data-dir --background` 的值不得被误当作 --background 标志，且显式 --data-dir 会完整透传
        let dd_data_raw = vec![
            r"C:\FlowX\flowx.exe".to_string(),
            "serve".to_string(),
            "--data-dir".to_string(),
            "--background".to_string(),
        ];
        let (dd_data_joined, dd_data_hide) = build_elevated_relaunch_plan(&dd_data_raw, 9999, &[]);
        assert!(!dd_data_hide);
        assert!(
            dd_data_joined.contains("--data-dir --background --transparent --replace-pid 9999")
        );

        // 当前进程 SID 解析应返回标准 Windows S-1-... 格式
        let sid = current_user_sid_string().expect("current_user_sid_string should succeed");
        assert!(sid.starts_with("S-1-"), "unexpected user SID: {sid}");
    }
}
