use std::ffi::c_void;
use std::io::{self, Read};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    FreeLibrary, HINSTANCE, HMODULE, HWND, LPARAM, LRESULT, WPARAM,
};
use windows_sys::Win32::System::LibraryLoader::GetProcAddress;

use super::{
    AUTOSTART_RUN_VALUE_NAME, AUTOSTART_TASK_NAME, AutostartBackend, AutostartConfigTarget,
    AutostartError, RawAutostartState, build_scheduled_task_xml,
};
use crate::transparent::{
    current_user_sid_string, is_low_integrity_process, is_process_elevated, load_system32_library,
    resolve_system32_executable,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const SCHTASKS_TIMEOUT: Duration = Duration::from_secs(10);

const HKEY_CURRENT_USER: *mut c_void = (-2147483647i32 as isize) as *mut c_void;
const KEY_READ: u32 = 0x0002_0019;
const KEY_SET_VALUE: u32 = 0x0002;
const REG_OPTION_NON_VOLATILE: u32 = 0;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_BINARY: u32 = 3;
const ERROR_SUCCESS: u32 = 0;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_ACCESS_DENIED: u32 = 5;
const MAX_REG_VALUE_BYTES: usize = 64 * 1024;

const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const STARTUP_APPROVED_SUBKEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";

type Hkey = *mut c_void;
type RegOpenKeyExWFn = unsafe extern "system" fn(
    hkey: Hkey,
    sub_key: *const u16,
    options: u32,
    sam_desired: u32,
    result: *mut Hkey,
) -> u32;
type RegCreateKeyExWFn = unsafe extern "system" fn(
    hkey: Hkey,
    sub_key: *const u16,
    reserved: u32,
    class: *const u16,
    options: u32,
    sam_desired: u32,
    security_attrs: *const c_void,
    result: *mut Hkey,
    disposition: *mut u32,
) -> u32;
type RegQueryValueExWFn = unsafe extern "system" fn(
    hkey: Hkey,
    value_name: *const u16,
    reserved: *const u32,
    val_type: *mut u32,
    data: *mut u8,
    data_len: *mut u32,
) -> u32;
type RegSetValueExWFn = unsafe extern "system" fn(
    hkey: Hkey,
    value_name: *const u16,
    reserved: u32,
    val_type: u32,
    data: *const u8,
    data_len: u32,
) -> u32;
type RegDeleteValueWFn = unsafe extern "system" fn(hkey: Hkey, value_name: *const u16) -> u32;
type RegCloseKeyFn = unsafe extern "system" fn(hkey: Hkey) -> u32;

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

struct AdvapiReg {
    module: HMODULE,
    open_key: RegOpenKeyExWFn,
    create_key: RegCreateKeyExWFn,
    query_value: RegQueryValueExWFn,
    set_value: RegSetValueExWFn,
    delete_value: RegDeleteValueWFn,
    close_key: RegCloseKeyFn,
}

impl AdvapiReg {
    fn load() -> Result<Self, AutostartError> {
        unsafe {
            let module = load_system32_library("advapi32.dll").map_err(|e| {
                AutostartError::BackendFailed(format!(
                    "Failed to load advapi32.dll from System32: {e}"
                ))
            })?;
            let load_sym = |name: &std::ffi::CStr| -> Result<*const c_void, AutostartError> {
                GetProcAddress(module, name.as_ptr().cast::<u8>())
                    .map(|p| p as *const c_void)
                    .ok_or_else(|| {
                        AutostartError::BackendFailed(format!(
                            "advapi32.dll missing symbol {:?}",
                            name
                        ))
                    })
            };
            let res = (|| -> Result<Self, AutostartError> {
                Ok(Self {
                    module,
                    open_key: std::mem::transmute::<*const c_void, RegOpenKeyExWFn>(load_sym(
                        c"RegOpenKeyExW",
                    )?),
                    create_key: std::mem::transmute::<*const c_void, RegCreateKeyExWFn>(load_sym(
                        c"RegCreateKeyExW",
                    )?),
                    query_value: std::mem::transmute::<*const c_void, RegQueryValueExWFn>(
                        load_sym(c"RegQueryValueExW")?,
                    ),
                    set_value: std::mem::transmute::<*const c_void, RegSetValueExWFn>(load_sym(
                        c"RegSetValueExW",
                    )?),
                    delete_value: std::mem::transmute::<*const c_void, RegDeleteValueWFn>(
                        load_sym(c"RegDeleteValueW")?,
                    ),
                    close_key: std::mem::transmute::<*const c_void, RegCloseKeyFn>(load_sym(
                        c"RegCloseKey",
                    )?),
                })
            })();
            if res.is_err() {
                FreeLibrary(module);
            }
            res
        }
    }

    fn query_string_value(
        &self,
        subkey: &str,
        value_name: &str,
    ) -> Result<Option<String>, AutostartError> {
        let sub_w = to_wide_null(subkey);
        let val_w = to_wide_null(value_name);
        let mut hkey: Hkey = std::ptr::null_mut();
        let rc =
            unsafe { (self.open_key)(HKEY_CURRENT_USER, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if rc != ERROR_SUCCESS || hkey.is_null() {
            return Err(AutostartError::BackendFailed(format!(
                "RegOpenKeyExW('{subkey}') failed with Win32 error {rc}"
            )));
        }
        struct KeyGuard<'a>(&'a AdvapiReg, Hkey);
        impl Drop for KeyGuard<'_> {
            fn drop(&mut self) {
                unsafe {
                    (self.0.close_key)(self.1);
                }
            }
        }
        let _guard = KeyGuard(self, hkey);

        let mut val_type = 0u32;
        let mut byte_len = 0u32;
        let rc1 = unsafe {
            (self.query_value)(
                hkey,
                val_w.as_ptr(),
                std::ptr::null(),
                &mut val_type,
                std::ptr::null_mut(),
                &mut byte_len,
            )
        };
        if rc1 == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if rc1 != ERROR_SUCCESS {
            return Err(AutostartError::BackendFailed(format!(
                "RegQueryValueExW('{value_name}') size query failed with Win32 error {rc1}"
            )));
        }
        if val_type != REG_SZ && val_type != REG_EXPAND_SZ {
            return Ok(None);
        }
        let len_usize = byte_len as usize;
        if len_usize == 0 || len_usize > MAX_REG_VALUE_BYTES {
            return Ok(None);
        }
        let mut wide_buf = vec![0u16; len_usize.div_ceil(2)];
        let mut actual_bytes = (wide_buf.len() * 2) as u32;
        let rc2 = unsafe {
            (self.query_value)(
                hkey,
                val_w.as_ptr(),
                std::ptr::null(),
                &mut val_type,
                wide_buf.as_mut_ptr().cast::<u8>(),
                &mut actual_bytes,
            )
        };
        if rc2 == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if rc2 != ERROR_SUCCESS {
            return Err(AutostartError::BackendFailed(format!(
                "RegQueryValueExW('{value_name}') read failed with Win32 error {rc2}"
            )));
        }
        let used_u16 = (actual_bytes as usize / 2).min(wide_buf.len());
        let nul_pos = wide_buf[..used_u16]
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(used_u16);
        let s = String::from_utf16_lossy(&wide_buf[..nul_pos]);
        Ok(Some(s))
    }

    fn query_binary_value(
        &self,
        subkey: &str,
        value_name: &str,
    ) -> Result<Option<Vec<u8>>, AutostartError> {
        let sub_w = to_wide_null(subkey);
        let val_w = to_wide_null(value_name);
        let mut hkey: Hkey = std::ptr::null_mut();
        let rc =
            unsafe { (self.open_key)(HKEY_CURRENT_USER, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if rc != ERROR_SUCCESS || hkey.is_null() {
            return Ok(None);
        }
        struct KeyGuard<'a>(&'a AdvapiReg, Hkey);
        impl Drop for KeyGuard<'_> {
            fn drop(&mut self) {
                unsafe {
                    (self.0.close_key)(self.1);
                }
            }
        }
        let _guard = KeyGuard(self, hkey);

        let mut val_type = 0u32;
        let mut byte_len = 0u32;
        let rc1 = unsafe {
            (self.query_value)(
                hkey,
                val_w.as_ptr(),
                std::ptr::null(),
                &mut val_type,
                std::ptr::null_mut(),
                &mut byte_len,
            )
        };
        if rc1 != ERROR_SUCCESS || val_type != REG_BINARY {
            return Ok(None);
        }
        let len_usize = byte_len as usize;
        if len_usize == 0 || len_usize > 1024 {
            return Ok(None);
        }
        let mut buf = vec![0u8; len_usize];
        let mut actual = byte_len;
        let rc2 = unsafe {
            (self.query_value)(
                hkey,
                val_w.as_ptr(),
                std::ptr::null(),
                &mut val_type,
                buf.as_mut_ptr(),
                &mut actual,
            )
        };
        if rc2 != ERROR_SUCCESS {
            return Ok(None);
        }
        buf.truncate(actual as usize);
        Ok(Some(buf))
    }

    fn set_string_value(
        &self,
        subkey: &str,
        value_name: &str,
        data: &str,
    ) -> Result<(), AutostartError> {
        let sub_w = to_wide_null(subkey);
        let val_w = to_wide_null(value_name);
        let data_w = to_wide_null(data);
        let data_bytes = u32::try_from(data_w.len() * 2).map_err(|_| {
            AutostartError::InvalidPath("Registry startup command line too long".to_string())
        })?;
        let mut hkey: Hkey = std::ptr::null_mut();
        let mut disp = 0u32;
        let rc = unsafe {
            (self.create_key)(
                HKEY_CURRENT_USER,
                sub_w.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                std::ptr::null(),
                &mut hkey,
                &mut disp,
            )
        };
        if rc == ERROR_ACCESS_DENIED {
            return Err(AutostartError::BackendFailed(format!(
                "Access denied opening HKCU\\{subkey} (Win32 error 5)"
            )));
        }
        if rc != ERROR_SUCCESS || hkey.is_null() {
            return Err(AutostartError::BackendFailed(format!(
                "RegCreateKeyExW('{subkey}') failed with Win32 error {rc}"
            )));
        }
        let rc_set = unsafe {
            (self.set_value)(
                hkey,
                val_w.as_ptr(),
                0,
                REG_SZ,
                data_w.as_ptr().cast::<u8>(),
                data_bytes,
            )
        };
        unsafe {
            (self.close_key)(hkey);
        }
        if rc_set != ERROR_SUCCESS {
            return Err(AutostartError::BackendFailed(format!(
                "RegSetValueExW('{value_name}') failed with Win32 error {rc_set}"
            )));
        }
        Ok(())
    }

    fn delete_value(&self, subkey: &str, value_name: &str) -> Result<(), AutostartError> {
        let sub_w = to_wide_null(subkey);
        let val_w = to_wide_null(value_name);
        let mut hkey: Hkey = std::ptr::null_mut();
        let rc = unsafe {
            (self.open_key)(
                HKEY_CURRENT_USER,
                sub_w.as_ptr(),
                0,
                KEY_SET_VALUE,
                &mut hkey,
            )
        };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(());
        }
        if rc != ERROR_SUCCESS || hkey.is_null() {
            return Err(AutostartError::BackendFailed(format!(
                "RegOpenKeyExW('{subkey}') for delete failed with Win32 error {rc}"
            )));
        }
        let rc_del = unsafe { (self.delete_value)(hkey, val_w.as_ptr()) };
        unsafe {
            (self.close_key)(hkey);
        }
        if rc_del != ERROR_SUCCESS && rc_del != ERROR_FILE_NOT_FOUND {
            return Err(AutostartError::BackendFailed(format!(
                "RegDeleteValueW('{value_name}') failed with Win32 error {rc_del}"
            )));
        }
        Ok(())
    }
}

impl Drop for AdvapiReg {
    fn drop(&mut self) {
        if !self.module.is_null() {
            unsafe {
                FreeLibrary(self.module);
            }
        }
    }
}

struct SchtasksOutput {
    success: bool,
    exit_code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

fn run_schtasks_bounded(args: &[&str]) -> Result<SchtasksOutput, AutostartError> {
    let exe = resolve_system32_executable("schtasks.exe").map_err(|e| {
        AutostartError::BackendFailed(format!("Failed to locate System32\\schtasks.exe: {e}"))
    })?;
    let mut child = Command::new(exe)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| AutostartError::BackendFailed(format!("Failed to spawn schtasks.exe: {e}")))?;

    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    let out_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = out_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = err_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if start.elapsed() >= SCHTASKS_TIMEOUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_reader.join();
                    let _ = err_reader.join();
                    return Err(AutostartError::BackendFailed(format!(
                        "schtasks.exe timed out after {}s",
                        SCHTASKS_TIMEOUT.as_secs()
                    )));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_reader.join();
                let _ = err_reader.join();
                return Err(AutostartError::BackendFailed(format!(
                    "Failed waiting on schtasks.exe: {e}"
                )));
            }
        }
    };

    let stdout = out_reader.join().unwrap_or_default();
    let stderr = err_reader.join().unwrap_or_default();
    Ok(SchtasksOutput {
        success: status.success(),
        exit_code: status.code(),
        stdout,
        stderr,
    })
}

fn decode_windows_xml_bytes(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let words: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        return String::from_utf16_lossy(&words);
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let words: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        return String::from_utf16_lossy(&words);
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(&bytes[3..]).into_owned();
    }
    // 无 BOM 的 UTF-16LE（每隔一个字节为 NUL）
    if bytes.len() >= 4 && bytes.len().is_multiple_of(2) && bytes[1] == 0 && bytes[3] == 0 {
        let words: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        return String::from_utf16_lossy(&words);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

fn looks_like_access_denied(stderr: &[u8]) -> bool {
    let text = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    if text.contains("access is denied") || text.contains("0x80070005") || text.contains("拒绝访问")
    {
        return true;
    }
    // GBK 编码的「拒绝访问」字节序列: BE DC BE F8 B7 C3 CE CA
    stderr
        .windows(8)
        .any(|w| w == [0xBE, 0xDC, 0xBE, 0xF8, 0xB7, 0xC3, 0xCE, 0xCA])
}

fn encode_utf16le_with_bom(text: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(2 + text.len() * 2);
    bytes.extend_from_slice(&[0xFF, 0xFE]);
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

fn user_flowx_data_dir() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let trimmed = local.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("FlowX");
        }
    }
    std::env::temp_dir().join("FlowX")
}

pub struct WindowsAutostartBackend;

impl AutostartBackend for WindowsAutostartBackend {
    fn query_state(&self) -> Result<RawAutostartState, AutostartError> {
        let is_elevated = is_process_elevated();
        let is_low_integrity = is_low_integrity_process();

        let reg = AdvapiReg::load()?;
        let run_command = reg.query_string_value(RUN_SUBKEY, AUTOSTART_RUN_VALUE_NAME)?;
        let run_startup_approved =
            reg.query_binary_value(STARTUP_APPROVED_SUBKEY, AUTOSTART_RUN_VALUE_NAME)?;

        let (task_xml, task_query_warning) = match run_schtasks_bounded(&[
            "/Query",
            "/TN",
            AUTOSTART_TASK_NAME,
            "/XML",
        ]) {
            Ok(out) if out.success => {
                let decoded = decode_windows_xml_bytes(&out.stdout);
                if decoded.contains("<Task") {
                    (Some(decoded), None)
                } else {
                    (None, None)
                }
            }
            Ok(out) => {
                if looks_like_access_denied(&out.stderr) {
                    (
                        None,
                        Some(
                            "Unable to inspect scheduled task \\FlowX\\AutoStart without Administrator privileges."
                                .to_string(),
                        ),
                    )
                } else {
                    (None, None)
                }
            }
            Err(e) => (
                None,
                Some(format!(
                    "Scheduled task inspection degraded ({e}); reporting registry state only."
                )),
            ),
        };

        Ok(RawAutostartState {
            run_command,
            run_startup_approved,
            task_xml,
            task_query_warning,
            is_elevated,
            is_low_integrity,
        })
    }

    fn set_run_entry(&self, command_line: &str) -> Result<(), AutostartError> {
        let reg = AdvapiReg::load()?;
        reg.set_string_value(RUN_SUBKEY, AUTOSTART_RUN_VALUE_NAME, command_line)
    }

    fn remove_run_entry(&self) -> Result<(), AutostartError> {
        let reg = AdvapiReg::load()?;
        reg.delete_value(RUN_SUBKEY, AUTOSTART_RUN_VALUE_NAME)
    }

    fn clear_startup_approved(&self) -> Result<(), AutostartError> {
        let reg = AdvapiReg::load()?;
        reg.delete_value(STARTUP_APPROVED_SUBKEY, AUTOSTART_RUN_VALUE_NAME)
    }

    fn install_elevated_task(&self, target: &AutostartConfigTarget) -> Result<(), AutostartError> {
        let user_sid = current_user_sid_string().map_err(|e| {
            AutostartError::BackendFailed(format!("Failed to resolve current user SID: {e}"))
        })?;
        let xml = build_scheduled_task_xml(target, &user_sid);
        let xml_bytes = encode_utf16le_with_bom(&xml);

        let dir = user_flowx_data_dir();
        let _ = std::fs::create_dir_all(&dir);
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_xml = dir.join(format!(
            ".autostart-task-{}-{}.xml",
            std::process::id(),
            nonce
        ));
        struct TempFileGuard(PathBuf);
        impl Drop for TempFileGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _guard = TempFileGuard(tmp_xml.clone());

        std::fs::write(&tmp_xml, &xml_bytes).map_err(|e| {
            AutostartError::BackendFailed(format!(
                "Failed to write temporary scheduled task XML '{}': {e}",
                tmp_xml.display()
            ))
        })?;

        let tmp_str = tmp_xml.to_string_lossy().to_string();
        let out = run_schtasks_bounded(&[
            "/Create",
            "/TN",
            AUTOSTART_TASK_NAME,
            "/XML",
            &tmp_str,
            "/F",
        ])?;
        if out.success {
            Ok(())
        } else if looks_like_access_denied(&out.stderr) {
            Err(AutostartError::RequiresAdmin(
                "Administrator privileges are required to register the elevated Windows scheduled task (\\FlowX\\AutoStart)."
                    .to_string(),
            ))
        } else {
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            Err(AutostartError::BackendFailed(format!(
                "schtasks /Create failed (exit={:?}): {}",
                out.exit_code, msg
            )))
        }
    }

    fn remove_elevated_task(&self) -> Result<(), AutostartError> {
        let out = run_schtasks_bounded(&["/Delete", "/TN", AUTOSTART_TASK_NAME, "/F"])?;
        if out.success {
            Ok(())
        } else if looks_like_access_denied(&out.stderr) {
            Err(AutostartError::RequiresAdmin(
                "Administrator privileges are required to remove the elevated Windows scheduled task (\\FlowX\\AutoStart)."
                    .to_string(),
            ))
        } else {
            // 若任务已不存在则幂等成功，其他错误向上返回
            let check = run_schtasks_bounded(&["/Query", "/TN", AUTOSTART_TASK_NAME])?;
            if !check.success && !looks_like_access_denied(&check.stderr) {
                return Ok(());
            }
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            Err(AutostartError::BackendFailed(format!(
                "schtasks /Delete failed (exit={:?}): {}",
                out.exit_code, msg
            )))
        }
    }
}

/// 引导进程调用：以 `CREATE_NO_WINDOW` 派生内部 `--background-worker` 守护进程，在 Win10 与 Win11（含 Windows Terminal）下均不残留黑框
pub fn spawn_background_worker(raw_args: &[String]) -> io::Result<()> {
    let exe_path = std::env::current_exe()?;
    let mut child_args: Vec<String> = Vec::with_capacity(raw_args.len() + 1);
    let mut saw_background = false;
    for arg in raw_args.iter().skip(1) {
        if arg == "--background" {
            if !saw_background {
                child_args.push("--background-worker".to_string());
                saw_background = true;
            }
            continue;
        }
        if arg == "--background-worker" {
            continue;
        }
        child_args.push(arg.clone());
    }
    if !saw_background {
        child_args.push("--background-worker".to_string());
    }

    let mut cmd = Command::new(&exe_path);
    cmd.args(&child_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    if let Some(parent) = exe_path.parent() {
        cmd.current_dir(parent);
    }
    let _child = cmd.spawn()?;
    Ok(())
}

/// 为后台静默模式打开轮转日志文件（`%LOCALAPPDATA%\FlowX\logs\flowx.log`，保留一份 `flowx.log.prev`）
pub fn open_background_log_file() -> io::Result<(std::fs::File, PathBuf)> {
    let log_dir = user_flowx_data_dir().join("logs");
    std::fs::create_dir_all(&log_dir)?;
    let log_path = log_dir.join("flowx.log");
    let prev_path = log_dir.join("flowx.log.prev");
    if log_path.exists() {
        let _ = std::fs::remove_file(&prev_path);
        let _ = std::fs::rename(&log_path, &prev_path);
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&log_path)?;
    Ok((file, log_path))
}

// =============================================================================
// Windows 注销/关机顶层不可见消息窗口监听器（确保 CREATE_NO_WINDOW 后台模式也能停 WinDivert 与清 DNS）
// =============================================================================

const WM_DESTROY: u32 = 0x0002;
const WM_CLOSE: u32 = 0x0010;
const WM_QUERYENDSESSION: u32 = 0x0011;
const WM_ENDSESSION: u32 = 0x0016;
const WM_NCCREATE: u32 = 0x0081;
const GWLP_USERDATA: i32 = -21;

#[repr(C)]
struct WndClassExW {
    cb_size: u32,
    style: u32,
    lpfn_wnd_proc: Option<unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT>,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: HINSTANCE,
    h_icon: *mut c_void,
    h_cursor: *mut c_void,
    hbr_background: *mut c_void,
    lpsz_menu_name: *const u16,
    lpsz_class_name: *const u16,
    h_icon_sm: *mut c_void,
}

#[repr(C)]
struct CreateStructW {
    lp_create_params: *mut c_void,
    h_instance: HINSTANCE,
    h_menu: *mut c_void,
    hwnd_parent: HWND,
    cy: i32,
    cx: i32,
    y: i32,
    x: i32,
    style: i32,
    lpsz_name: *const u16,
    lpsz_class: *const u16,
    dw_ex_style: u32,
}

#[repr(C)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
struct Msg {
    hwnd: HWND,
    message: u32,
    w_param: WPARAM,
    l_param: LPARAM,
    time: u32,
    pt: Point,
}

type RegisterClassExWFn = unsafe extern "system" fn(*const WndClassExW) -> u16;
type UnregisterClassWFn = unsafe extern "system" fn(*const u16, HINSTANCE) -> i32;
type CreateWindowExWFn = unsafe extern "system" fn(
    u32,
    *const u16,
    *const u16,
    u32,
    i32,
    i32,
    i32,
    i32,
    HWND,
    *mut c_void,
    HINSTANCE,
    *mut c_void,
) -> HWND;
type DestroyWindowFn = unsafe extern "system" fn(HWND) -> i32;
type DefWindowProcWFn = unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT;
type GetMessageWFn = unsafe extern "system" fn(*mut Msg, HWND, u32, u32) -> i32;
type TranslateMessageFn = unsafe extern "system" fn(*const Msg) -> i32;
type DispatchMessageWFn = unsafe extern "system" fn(*const Msg) -> LRESULT;
type PostMessageWFn = unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> i32;
type PostQuitMessageFn = unsafe extern "system" fn(i32);
type SetWindowLongPtrWFn = unsafe extern "system" fn(HWND, i32, isize) -> isize;
type GetWindowLongPtrWFn = unsafe extern "system" fn(HWND, i32) -> isize;

struct EndSessionWindowState {
    notify_tx: Option<tokio::sync::oneshot::Sender<()>>,
    cleanup_done_rx: Option<mpsc::Receiver<()>>,
    def_wnd_proc: DefWindowProcWFn,
    destroy_window: DestroyWindowFn,
    post_quit: PostQuitMessageFn,
    set_long_ptr: SetWindowLongPtrWFn,
}

unsafe extern "system" fn end_session_wnd_proc(
    hwnd: HWND,
    msg: u32,
    w_param: WPARAM,
    l_param: LPARAM,
) -> LRESULT {
    unsafe {
        if msg == WM_NCCREATE {
            let cs = l_param as *const CreateStructW;
            if !cs.is_null() {
                let state_ptr = (*cs).lp_create_params as *mut EndSessionWindowState;
                if !state_ptr.is_null() {
                    ((*state_ptr).set_long_ptr)(hwnd, GWLP_USERDATA, state_ptr as isize);
                    return ((*state_ptr).def_wnd_proc)(hwnd, msg, w_param, l_param);
                }
            }
            return 1;
        }

        // 在无法读取 USERDATA 前兜底：只有成功存入 state_ptr 的窗口才会收到后续消息
        // 这里从 user32 已缓存在 state 内的函数指针安全读取
        let state_ptr = get_wnd_userdata_fallback(hwnd);
        if state_ptr.is_null() {
            return 0;
        }
        let state = &mut *state_ptr;

        match msg {
            WM_QUERYENDSESSION => {
                if let Some(tx) = state.notify_tx.take() {
                    let _ = tx.send(());
                }
                1
            }
            WM_ENDSESSION => {
                if w_param != 0 {
                    if let Some(tx) = state.notify_tx.take() {
                        let _ = tx.send(());
                    }
                    // 在 Windows 注销/关机窗口内最多等待 2.5s，确保 WinDivert 停止与 DNS 刷新完成
                    if let Some(rx) = state.cleanup_done_rx.take() {
                        let _ = rx.recv_timeout(Duration::from_millis(2500));
                    }
                }
                0
            }
            WM_CLOSE => {
                (state.destroy_window)(hwnd);
                0
            }
            WM_DESTROY => {
                (state.post_quit)(0);
                0
            }
            _ => (state.def_wnd_proc)(hwnd, msg, w_param, l_param),
        }
    }
}

static END_SESSION_GET_LONG_PTR: std::sync::atomic::AtomicPtr<c_void> =
    std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());

unsafe fn get_wnd_userdata_fallback(hwnd: HWND) -> *mut EndSessionWindowState {
    let fn_ptr = END_SESSION_GET_LONG_PTR.load(Ordering::Acquire);
    if fn_ptr.is_null() {
        return std::ptr::null_mut();
    }
    let get_long_ptr: GetWindowLongPtrWFn = unsafe { std::mem::transmute(fn_ptr) };
    unsafe { get_long_ptr(hwnd, GWLP_USERDATA) as *mut EndSessionWindowState }
}

/// 后台不可见顶层窗口监听器：捕获 Windows 注销/关机广播（`WM_QUERYENDSESSION` / `WM_ENDSESSION`）
pub struct WindowsEndSessionMonitor {
    hwnd: usize,
    post_message: Option<PostMessageWFn>,
    notify_rx: Option<tokio::sync::oneshot::Receiver<()>>,
    cleanup_done_tx: Option<mpsc::Sender<()>>,
    cleaned_up: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl WindowsEndSessionMonitor {
    /// 启动后台 `WM_ENDSESSION` 监听线程；在低完整性沙盒或无头环境无法初始化 `user32.dll` 时静默降级为永不触发
    pub fn start() -> Self {
        let (notify_tx, notify_rx) = tokio::sync::oneshot::channel::<()>();
        let (cleanup_done_tx, cleanup_done_rx) = mpsc::channel::<()>();
        let cleaned_up = Arc::new(AtomicBool::new(false));

        if is_low_integrity_process() {
            return Self {
                hwnd: 0,
                post_message: None,
                notify_rx: None,
                cleanup_done_tx: Some(cleanup_done_tx),
                cleaned_up,
                thread: None,
            };
        }

        let (ready_tx, ready_rx) = mpsc::channel::<Option<(usize, PostMessageWFn)>>();
        let thread = std::thread::Builder::new()
            .name("flowx-endsession".to_string())
            .spawn(move || unsafe {
                let Ok(user32) = load_system32_library("user32.dll") else {
                    let _ = ready_tx.send(None);
                    return;
                };
                macro_rules! sym {
                    ($cstr:expr, $ty:ty) => {{
                        match GetProcAddress(user32, $cstr.as_ptr().cast::<u8>()) {
                            Some(p) => {
                                std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(p)
                            }
                            None => {
                                FreeLibrary(user32);
                                let _ = ready_tx.send(None);
                                return;
                            }
                        }
                    }};
                }

                let register_class = sym!(c"RegisterClassExW", RegisterClassExWFn);
                let unregister_class = sym!(c"UnregisterClassW", UnregisterClassWFn);
                let create_window = sym!(c"CreateWindowExW", CreateWindowExWFn);
                let destroy_window = sym!(c"DestroyWindow", DestroyWindowFn);
                let def_wnd_proc = sym!(c"DefWindowProcW", DefWindowProcWFn);
                let get_message = sym!(c"GetMessageW", GetMessageWFn);
                let translate_message = sym!(c"TranslateMessage", TranslateMessageFn);
                let dispatch_message = sym!(c"DispatchMessageW", DispatchMessageWFn);
                let post_message = sym!(c"PostMessageW", PostMessageWFn);
                let post_quit = sym!(c"PostQuitMessage", PostQuitMessageFn);
                let set_long_ptr = sym!(c"SetWindowLongPtrW", SetWindowLongPtrWFn);
                let get_long_ptr = sym!(c"GetWindowLongPtrW", GetWindowLongPtrWFn);

                END_SESSION_GET_LONG_PTR.store(get_long_ptr as *mut c_void, Ordering::Release);

                let class_name = format!(
                    "FlowXEndSessionWnd_{}_{}",
                    std::process::id(),
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_nanos())
                        .unwrap_or(0)
                );
                let class_w = to_wide_null(&class_name);
                let title_w = to_wide_null("FlowX");
                let wc = WndClassExW {
                    cb_size: std::mem::size_of::<WndClassExW>() as u32,
                    style: 0,
                    lpfn_wnd_proc: Some(end_session_wnd_proc),
                    cb_cls_extra: 0,
                    cb_wnd_extra: 0,
                    h_instance: std::ptr::null_mut(),
                    h_icon: std::ptr::null_mut(),
                    h_cursor: std::ptr::null_mut(),
                    hbr_background: std::ptr::null_mut(),
                    lpsz_menu_name: std::ptr::null(),
                    lpsz_class_name: class_w.as_ptr(),
                    h_icon_sm: std::ptr::null_mut(),
                };
                if register_class(&wc) == 0 {
                    FreeLibrary(user32);
                    let _ = ready_tx.send(None);
                    return;
                }

                let mut state = Box::new(EndSessionWindowState {
                    notify_tx: Some(notify_tx),
                    cleanup_done_rx: Some(cleanup_done_rx),
                    def_wnd_proc,
                    destroy_window,
                    post_quit,
                    set_long_ptr,
                });

                let hwnd = create_window(
                    0,
                    class_w.as_ptr(),
                    title_w.as_ptr(),
                    0, // 无 WS_VISIBLE，但仍为顶层窗口以接收 WM_QUERYENDSESSION / WM_ENDSESSION 广播
                    0,
                    0,
                    0,
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    (&mut *state as *mut EndSessionWindowState).cast::<c_void>(),
                );
                if hwnd.is_null() {
                    unregister_class(class_w.as_ptr(), std::ptr::null_mut());
                    FreeLibrary(user32);
                    let _ = ready_tx.send(None);
                    return;
                }

                let _ = ready_tx.send(Some((hwnd as usize, post_message)));

                let mut msg = Msg {
                    hwnd: std::ptr::null_mut(),
                    message: 0,
                    w_param: 0,
                    l_param: 0,
                    time: 0,
                    pt: Point { x: 0, y: 0 },
                };
                while get_message(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                    translate_message(&msg);
                    dispatch_message(&msg);
                }

                set_long_ptr(hwnd, GWLP_USERDATA, 0);
                drop(state);
                unregister_class(class_w.as_ptr(), std::ptr::null_mut());
                FreeLibrary(user32);
            });

        match thread {
            Ok(handle) => match ready_rx.recv_timeout(Duration::from_secs(2)) {
                Ok(Some((hwnd, post_message))) => Self {
                    hwnd,
                    post_message: Some(post_message),
                    notify_rx: Some(notify_rx),
                    cleanup_done_tx: Some(cleanup_done_tx),
                    cleaned_up,
                    thread: Some(handle),
                },
                _ => {
                    let _ = handle.join();
                    Self {
                        hwnd: 0,
                        post_message: None,
                        notify_rx: None,
                        cleanup_done_tx: Some(cleanup_done_tx),
                        cleaned_up,
                        thread: None,
                    }
                }
            },
            Err(_) => Self {
                hwnd: 0,
                post_message: None,
                notify_rx: None,
                cleanup_done_tx: Some(cleanup_done_tx),
                cleaned_up,
                thread: None,
            },
        }
    }

    /// 仅当真实收到 Windows 注销/关机广播时返回；未初始化或通道关闭时永不误触发
    pub async fn wait_end_session(&mut self) {
        if let Some(rx) = self.notify_rx.as_mut()
            && rx.await.is_ok()
        {
            self.notify_rx = None;
            return;
        }
        self.notify_rx = None;
        std::future::pending::<()>().await
    }

    /// 通知监听线程 WinDivert 与 DNS 清理已完成，放行 `WM_ENDSESSION` 返回
    pub fn notify_cleanup_done(&mut self) {
        if !self.cleaned_up.swap(true, Ordering::AcqRel)
            && let Some(tx) = self.cleanup_done_tx.take()
        {
            let _ = tx.send(());
        }
    }
}

impl Drop for WindowsEndSessionMonitor {
    fn drop(&mut self) {
        self.notify_cleanup_done();
        if self.hwnd != 0
            && let Some(post_message) = self.post_message
        {
            unsafe {
                post_message(self.hwnd as HWND, WM_CLOSE, 0, 0);
            }
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_windows_xml_utf16le_and_utf8_and_access_denied() {
        let sample = r#"<?xml version="1.0" encoding="UTF-16"?><Task><Actions><Exec><Command>C:\FlowX\flowx.exe</Command></Exec></Actions></Task>"#;
        let utf16_bom = encode_utf16le_with_bom(sample);
        assert_eq!(decode_windows_xml_bytes(&utf16_bom), sample);
        assert_eq!(decode_windows_xml_bytes(&utf16_bom[2..]), sample);
        assert_eq!(decode_windows_xml_bytes(sample.as_bytes()), sample);

        assert!(looks_like_access_denied(b"ERROR: Access is denied."));
        assert!(looks_like_access_denied("错误: 拒绝访问。".as_bytes()));
        assert!(looks_like_access_denied(&[
            0xBE, 0xDC, 0xBE, 0xF8, 0xB7, 0xC3, 0xCE, 0xCA
        ]));
        assert!(!looks_like_access_denied(
            b"ERROR: The system cannot find the file specified."
        ));
    }

    #[test]
    fn test_readonly_windows_registry_query_and_end_session_monitor_lifecycle() {
        // 只读探测当前注册表（绝不写入或删除任何系统项）
        let reg = AdvapiReg::load().expect("advapi32.dll must load from System32");
        let missing = reg
            .query_string_value(RUN_SUBKEY, "__FlowX_NonExistent_Probe_Value__")
            .unwrap();
        assert_eq!(missing, None);

        // WindowsEndSessionMonitor 可正常启停并零泄漏退出（低完整性沙盒也会平滑降级）
        let mut monitor = WindowsEndSessionMonitor::start();
        monitor.notify_cleanup_done();
        drop(monitor);
    }
}
