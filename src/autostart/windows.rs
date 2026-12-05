use std::ffi::c_void;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, FreeLibrary, HANDLE, HINSTANCE, HMODULE, HWND, LPARAM, LRESULT, WAIT_OBJECT_0,
    WPARAM,
};
use windows_sys::Win32::System::LibraryLoader::GetProcAddress;
use windows_sys::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessW, GetExitCodeProcess, PROCESS_INFORMATION,
    STARTUPINFOW, WaitForSingleObject,
};

use super::{
    AUTOSTART_RUN_VALUE_NAME, AUTOSTART_TASK_NAME, AutostartBackend, AutostartConfigTarget,
    AutostartError, RawAutostartState, build_scheduled_task_xml,
};
use crate::transparent::windivert_ffi::is_trusted_local_absolute_path;
use crate::transparent::{
    current_user_sid_string, is_low_integrity_process, is_process_elevated, load_system32_library,
    quote_windows_arg, resolve_system32_executable,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const SCHTASKS_TIMEOUT: Duration = Duration::from_secs(10);

const HKEY_CURRENT_USER: *mut c_void = (-2147483647i32 as isize) as *mut c_void;
const HKEY_LOCAL_MACHINE: *mut c_void = (-2147483646i32 as isize) as *mut c_void;
const KEY_READ: u32 = 0x0002_0019;
const KEY_SET_VALUE: u32 = 0x0002;
const REG_OPTION_NON_VOLATILE: u32 = 0;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_BINARY: u32 = 3;
const ERROR_SUCCESS: u32 = 0;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_PATH_NOT_FOUND: u32 = 3;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_MR_MID_NOT_FOUND: u32 = 317;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x0080;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
const FILE_LIST_DIRECTORY: u32 = 0x0001;
const FILE_READ_ATTRIBUTES: u32 = 0x0080;
const FILE_WRITE_DATA: u32 = 0x0002;
const FILE_APPEND_DATA: u32 = 0x0004;
const FILE_TRAVERSE: u32 = 0x0020;
const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
const SYNCHRONIZE_ACCESS: u32 = 0x0010_0000;
const DELETE_ACCESS: u32 = 0x0001_0000;
const FILE_SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;
const FILE_OPEN: u32 = 1;
const FILE_CREATE: u32 = 2;
const FILE_OPEN_IF: u32 = 3;
const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0020;
const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
const NT_FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const STATUS_NO_MORE_FILES: i32 = 0x8000_0006u32 as i32;
const STATUS_NO_SUCH_FILE: i32 = 0xC000_000Fu32 as i32;
const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034u32 as i32;
const STATUS_FILE_IS_A_DIRECTORY: i32 = 0xC000_00BAu32 as i32;
const STATUS_NOT_A_DIRECTORY: i32 = 0xC000_0103u32 as i32;
const NT_FILE_RENAME_INFORMATION_CLASS: u32 = 10;
const NT_FILE_NAMES_INFORMATION_CLASS: u32 = 12;
const NT_FILE_DISPOSITION_INFORMATION_CLASS: u32 = 13;
const VOLUME_NAME_DOS: u32 = 0;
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

    fn query_string_value_with_presence(
        &self,
        subkey: &str,
        value_name: &str,
    ) -> Result<(Option<String>, bool), AutostartError> {
        self.query_string_value_in_root(HKEY_CURRENT_USER, subkey, value_name)
    }

    fn query_string_value_in_root(
        &self,
        root_hkey: Hkey,
        subkey: &str,
        value_name: &str,
    ) -> Result<(Option<String>, bool), AutostartError> {
        let sub_w = to_wide_null(subkey);
        let val_w = to_wide_null(value_name);
        let mut hkey: Hkey = std::ptr::null_mut();
        let rc = unsafe { (self.open_key)(root_hkey, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) };
        if rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND {
            return Ok((None, false));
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
        if rc1 == ERROR_FILE_NOT_FOUND || rc1 == ERROR_PATH_NOT_FOUND {
            return Ok((None, false));
        }
        if rc1 != ERROR_SUCCESS {
            return Err(AutostartError::BackendFailed(format!(
                "RegQueryValueExW('{value_name}') size query failed with Win32 error {rc1}"
            )));
        }
        if val_type != REG_SZ && val_type != REG_EXPAND_SZ {
            // 值存在于注册表但并非字符串类型：标记 exists=true 以便查询告警且禁用/切换时彻底清理
            return Ok((None, true));
        }
        let len_usize = byte_len as usize;
        if len_usize == 0 || len_usize > MAX_REG_VALUE_BYTES {
            return Ok((None, true));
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
        if rc2 == ERROR_FILE_NOT_FOUND || rc2 == ERROR_PATH_NOT_FOUND {
            return Ok((None, false));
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
        if s.trim().is_empty() {
            Ok((None, true))
        } else {
            Ok((Some(s), true))
        }
    }

    #[cfg(test)]
    fn query_string_value(
        &self,
        subkey: &str,
        value_name: &str,
    ) -> Result<Option<String>, AutostartError> {
        self.query_string_value_with_presence(subkey, value_name)
            .map(|(v, _)| v)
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
        if rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SchtasksErrorKind {
    AccessDenied,
    NotFound,
    Unknown,
}

fn classify_schtasks_error(stderr: &[u8]) -> SchtasksErrorKind {
    let text = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    if text.contains("0x80070005")
        || text.contains("access is denied")
        || text.contains("拒绝访问")
        // GBK 编码的「拒绝访问」字节序列: BE DC BE F8 B7 C3 CE CA
        || stderr
            .windows(8)
            .any(|w| w == [0xBE, 0xDC, 0xBE, 0xF8, 0xB7, 0xC3, 0xCE, 0xCA])
    {
        return SchtasksErrorKind::AccessDenied;
    }
    if text.contains("0x80070002")
        || text.contains("0x80070003")
        || text.contains("cannot find the file specified")
        || text.contains("cannot find the path specified")
        || text.contains("does not exist")
        || text.contains("系统找不到指定的文件")
        || text.contains("系统找不到指定的路径")
        // GBK 编码的「系统找不到指定的文件」
        || stderr.windows(20).any(|w| {
            w == [
                0xCF, 0xB5, 0xCD, 0xB3, 0xD5, 0xD2, 0xB2, 0xBB, 0xB5, 0xBD, 0xD6, 0xB8, 0xB6, 0xA8,
                0xB5, 0xC4, 0xCE, 0xC4, 0xBC, 0xFE,
            ]
        })
        // GBK 编码的「系统找不到指定的路径」
        || stderr.windows(20).any(|w| {
            w == [
                0xCF, 0xB5, 0xCD, 0xB3, 0xD5, 0xD2, 0xB2, 0xBB, 0xB5, 0xBD, 0xD6, 0xB8, 0xB6, 0xA8,
                0xB5, 0xC4, 0xC2, 0xB7, 0xBE, 0xB6,
            ]
        })
    {
        return SchtasksErrorKind::NotFound;
    }
    SchtasksErrorKind::Unknown
}

fn looks_like_access_denied(stderr: &[u8]) -> bool {
    classify_schtasks_error(stderr) == SchtasksErrorKind::AccessDenied
}

// =============================================================================
// Win32 Task Scheduler 2.0 COM 只读探测（语言无关结构化 HRESULT，避免 schtasks 文本误判）
// =============================================================================

#[repr(C)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

const CLSID_TASK_SCHEDULER: Guid = Guid {
    data1: 0x0f87_369f,
    data2: 0xa4e5,
    data3: 0x4cfc,
    data4: [0xbd, 0x3e, 0x73, 0xe6, 0x15, 0x45, 0x72, 0xdd],
};

const IID_ITASK_SERVICE: Guid = Guid {
    data1: 0x2fab_a4c7,
    data2: 0x4da9,
    data3: 0x4013,
    data4: [0x96, 0x97, 0x20, 0xcc, 0x3f, 0xd4, 0x0f, 0x85],
};

const CLSCTX_INPROC_SERVER: u32 = 1;
const COINIT_MULTITHREADED: u32 = 0;
const RPC_E_CHANGED_MODE: i32 = 0x8001_0106u32 as i32;
const HRESULT_FILE_NOT_FOUND: i32 = 0x8007_0002u32 as i32;
const HRESULT_PATH_NOT_FOUND: i32 = 0x8007_0003u32 as i32;
const HRESULT_ACCESS_DENIED: i32 = 0x8007_0005u32 as i32;
const HRESULT_ALREADY_EXISTS: i32 = 0x8007_00B7u32 as i32;
const VT_EMPTY: u16 = 0;
const VT_BSTR: u16 = 8;
const TASK_CREATE_OR_UPDATE: i32 = 6;
const TASK_LOGON_NONE: i32 = 0;
const TASK_LOGON_INTERACTIVE_TOKEN: i32 = 3;

#[repr(C)]
#[derive(Clone, Copy)]
struct ComVariant {
    vt: u16,
    r1: u16,
    r2: u16,
    r3: u16,
    #[cfg(target_pointer_width = "64")]
    data: [u64; 2],
    #[cfg(target_pointer_width = "32")]
    data: [u64; 1],
}

impl ComVariant {
    const fn empty() -> Self {
        Self {
            vt: VT_EMPTY,
            r1: 0,
            r2: 0,
            r3: 0,
            #[cfg(target_pointer_width = "64")]
            data: [0; 2],
            #[cfg(target_pointer_width = "32")]
            data: [0; 1],
        }
    }

    fn from_bstr(bstr: Bstr) -> Self {
        Self {
            vt: VT_BSTR,
            r1: 0,
            r2: 0,
            r3: 0,
            #[cfg(target_pointer_width = "64")]
            data: [bstr as usize as u64, 0],
            #[cfg(target_pointer_width = "32")]
            data: [bstr as usize as u64],
        }
    }
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<ComVariant>() == 24);
#[cfg(target_pointer_width = "32")]
const _: () = assert!(std::mem::size_of::<ComVariant>() == 16);

type Bstr = *mut u16;
type CoInitializeExFn = unsafe extern "system" fn(*mut c_void, u32) -> i32;
type CoUninitializeFn = unsafe extern "system" fn();
type CoCreateInstanceFn =
    unsafe extern "system" fn(*const Guid, *mut c_void, u32, *const Guid, *mut *mut c_void) -> i32;
type SysAllocStringFn = unsafe extern "system" fn(*const u16) -> Bstr;
type SysFreeStringFn = unsafe extern "system" fn(Bstr);
type SysStringLenFn = unsafe extern "system" fn(Bstr) -> u32;

type UnknownReleaseFn = unsafe extern "system" fn(*mut c_void) -> u32;
type TaskServiceGetFolderFn = unsafe extern "system" fn(*mut c_void, Bstr, *mut *mut c_void) -> i32;
type TaskServiceConnectFn =
    unsafe extern "system" fn(*mut c_void, ComVariant, ComVariant, ComVariant, ComVariant) -> i32;
type TaskFolderCreateFolderFn =
    unsafe extern "system" fn(*mut c_void, Bstr, ComVariant, *mut *mut c_void) -> i32;
type TaskFolderGetTaskFn = unsafe extern "system" fn(*mut c_void, Bstr, *mut *mut c_void) -> i32;
type TaskFolderRegisterTaskFn = unsafe extern "system" fn(
    *mut c_void,
    Bstr,
    Bstr,
    i32,
    ComVariant,
    ComVariant,
    i32,
    ComVariant,
    *mut *mut c_void,
) -> i32;
type RegisteredTaskGetXmlFn = unsafe extern "system" fn(*mut c_void, *mut Bstr) -> i32;

struct OleComApi {
    _ole32: usize,
    _oleaut32: usize,
    co_init: CoInitializeExFn,
    co_uninit: CoUninitializeFn,
    co_create: CoCreateInstanceFn,
    sys_alloc: SysAllocStringFn,
    sys_free: SysFreeStringFn,
    sys_len: SysStringLenFn,
}

static OLE_COM_API: OnceLock<Option<OleComApi>> = OnceLock::new();

fn load_ole_com_api() -> Option<&'static OleComApi> {
    OLE_COM_API
        .get_or_init(|| unsafe {
            let Ok(ole32) = load_system32_library("ole32.dll") else {
                return None;
            };
            let Ok(oleaut32) = load_system32_library("oleaut32.dll") else {
                FreeLibrary(ole32);
                return None;
            };
            macro_rules! load_fn {
                ($module:expr, $cstr:expr, $ty:ty) => {{
                    match GetProcAddress($module, $cstr.as_ptr().cast::<u8>()) {
                        Some(p) => {
                            std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(p)
                        }
                        None => {
                            FreeLibrary(oleaut32);
                            FreeLibrary(ole32);
                            return None;
                        }
                    }
                }};
            }
            Some(OleComApi {
                _ole32: ole32 as usize,
                _oleaut32: oleaut32 as usize,
                co_init: load_fn!(ole32, c"CoInitializeEx", CoInitializeExFn),
                co_uninit: load_fn!(ole32, c"CoUninitialize", CoUninitializeFn),
                co_create: load_fn!(ole32, c"CoCreateInstance", CoCreateInstanceFn),
                sys_alloc: load_fn!(oleaut32, c"SysAllocString", SysAllocStringFn),
                sys_free: load_fn!(oleaut32, c"SysFreeString", SysFreeStringFn),
                sys_len: load_fn!(oleaut32, c"SysStringLen", SysStringLenFn),
            })
        })
        .as_ref()
}

struct ComObj(*mut c_void);

impl ComObj {
    unsafe fn vtable_entry(&self, index: usize) -> *const c_void {
        unsafe {
            let vtable = *(self.0.cast::<*const *const c_void>());
            *vtable.add(index)
        }
    }
}

impl Drop for ComObj {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let release =
                    std::mem::transmute::<*const c_void, UnknownReleaseFn>(self.vtable_entry(2));
                release(self.0);
            }
        }
    }
}

struct BstrGuard {
    api: &'static OleComApi,
    ptr: Bstr,
}

impl BstrGuard {
    fn from_str(api: &'static OleComApi, text: &str) -> Option<Self> {
        let wide = to_wide_null(text);
        let ptr = unsafe { (api.sys_alloc)(wide.as_ptr()) };
        if ptr.is_null() {
            None
        } else {
            Some(Self { api, ptr })
        }
    }

    fn adopt(api: &'static OleComApi, ptr: Bstr) -> Self {
        Self { api, ptr }
    }

    fn to_string_lossy(&self) -> String {
        if self.ptr.is_null() {
            return String::new();
        }
        unsafe {
            let len = (self.api.sys_len)(self.ptr) as usize;
            let slice = std::slice::from_raw_parts(self.ptr, len);
            String::from_utf16_lossy(slice)
        }
    }
}

impl Drop for BstrGuard {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                (self.api.sys_free)(self.ptr);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ComTaskQuery {
    Found(String),
    NotFound,
    AccessDenied,
    Error(String),
}

fn split_task_folder_and_name(full_path: &str) -> (&str, &str) {
    let trimmed = full_path.trim();
    if let Some(pos) = trimmed.rfind('\\') {
        let folder = if pos == 0 { r"\" } else { &trimmed[..pos] };
        let name = &trimmed[pos + 1..];
        (folder, name)
    } else {
        (r"\", trimmed)
    }
}

fn query_task_via_com(full_task_path: &str) -> ComTaskQuery {
    let Some(api) = load_ole_com_api() else {
        return ComTaskQuery::Error("ole32.dll/oleaut32.dll unavailable".to_string());
    };
    let (folder_str, name_str) = split_task_folder_and_name(full_task_path);
    if name_str.is_empty() {
        return ComTaskQuery::Error("empty scheduled task name".to_string());
    }

    unsafe {
        let hr_init = (api.co_init)(std::ptr::null_mut(), COINIT_MULTITHREADED);
        let should_uninit = hr_init >= 0;
        if hr_init < 0 && hr_init != RPC_E_CHANGED_MODE {
            return ComTaskQuery::Error(format!(
                "CoInitializeEx failed (HRESULT 0x{:08X})",
                hr_init as u32
            ));
        }
        struct ComUninitGuard(&'static OleComApi, bool);
        impl Drop for ComUninitGuard {
            fn drop(&mut self) {
                if self.1 {
                    unsafe {
                        (self.0.co_uninit)();
                    }
                }
            }
        }
        let _com_guard = ComUninitGuard(api, should_uninit);

        let mut svc_raw: *mut c_void = std::ptr::null_mut();
        let hr_create = (api.co_create)(
            &CLSID_TASK_SCHEDULER,
            std::ptr::null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_ITASK_SERVICE,
            &mut svc_raw,
        );
        if hr_create < 0 || svc_raw.is_null() {
            return ComTaskQuery::Error(format!(
                "CoCreateInstance(TaskScheduler) failed (HRESULT 0x{:08X})",
                hr_create as u32
            ));
        }
        let svc = ComObj(svc_raw);

        // ITaskService::Connect (vtable slot 10)
        let connect =
            std::mem::transmute::<*const c_void, TaskServiceConnectFn>(svc.vtable_entry(10));
        let empty = ComVariant::empty();
        let hr_conn = connect(svc.0, empty, empty, empty, empty);
        if hr_conn == HRESULT_ACCESS_DENIED {
            return ComTaskQuery::AccessDenied;
        }
        if hr_conn < 0 {
            return ComTaskQuery::Error(format!(
                "ITaskService::Connect failed (HRESULT 0x{:08X})",
                hr_conn as u32
            ));
        }

        let Some(folder_bstr) = BstrGuard::from_str(api, folder_str) else {
            return ComTaskQuery::Error("SysAllocString failed for task folder".to_string());
        };
        let Some(name_bstr) = BstrGuard::from_str(api, name_str) else {
            return ComTaskQuery::Error("SysAllocString failed for task name".to_string());
        };

        // ITaskService::GetFolder (vtable slot 7)
        let get_folder =
            std::mem::transmute::<*const c_void, TaskServiceGetFolderFn>(svc.vtable_entry(7));
        let mut folder_raw: *mut c_void = std::ptr::null_mut();
        let hr_folder = get_folder(svc.0, folder_bstr.ptr, &mut folder_raw);
        if hr_folder == HRESULT_FILE_NOT_FOUND || hr_folder == HRESULT_PATH_NOT_FOUND {
            return ComTaskQuery::NotFound;
        }
        if hr_folder == HRESULT_ACCESS_DENIED {
            return ComTaskQuery::AccessDenied;
        }
        if hr_folder < 0 || folder_raw.is_null() {
            return ComTaskQuery::Error(format!(
                "ITaskService::GetFolder('{}') failed (HRESULT 0x{:08X})",
                folder_str, hr_folder as u32
            ));
        }
        let folder = ComObj(folder_raw);

        // ITaskFolder::GetTask (vtable slot 13)
        let get_task =
            std::mem::transmute::<*const c_void, TaskFolderGetTaskFn>(folder.vtable_entry(13));
        let mut task_raw: *mut c_void = std::ptr::null_mut();
        let hr_task = get_task(folder.0, name_bstr.ptr, &mut task_raw);
        if hr_task == HRESULT_FILE_NOT_FOUND || hr_task == HRESULT_PATH_NOT_FOUND {
            return ComTaskQuery::NotFound;
        }
        if hr_task == HRESULT_ACCESS_DENIED {
            return ComTaskQuery::AccessDenied;
        }
        if hr_task < 0 || task_raw.is_null() {
            return ComTaskQuery::Error(format!(
                "ITaskFolder::GetTask('{}') failed (HRESULT 0x{:08X})",
                name_str, hr_task as u32
            ));
        }
        let task = ComObj(task_raw);

        // IRegisteredTask::get_Xml (vtable slot 20)
        let get_xml =
            std::mem::transmute::<*const c_void, RegisteredTaskGetXmlFn>(task.vtable_entry(20));
        let mut xml_bstr: Bstr = std::ptr::null_mut();
        let hr_xml = get_xml(task.0, &mut xml_bstr);
        if hr_xml == HRESULT_ACCESS_DENIED {
            return ComTaskQuery::AccessDenied;
        }
        if hr_xml < 0 || xml_bstr.is_null() {
            return ComTaskQuery::Error(format!(
                "IRegisteredTask::get_Xml failed (HRESULT 0x{:08X})",
                hr_xml as u32
            ));
        }
        let xml_guard = BstrGuard::adopt(api, xml_bstr);
        ComTaskQuery::Found(xml_guard.to_string_lossy())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ComTaskRegister {
    Registered,
    AccessDenied,
    ComUnavailable(String),
    Failed(String),
}

/// 构造 `ITaskFolder::RegisterTask` 的主体参数 `(vUserId, logonType)`：
/// - `Some(sid_bstr)`（新建/覆写任务）：显式传入当前用户 SID 与 `TASK_LOGON_INTERACTIVE_TOKEN (3)`；
/// - `None`（原样 XML 回滚）：传入 `VT_EMPTY` 与 `TASK_LOGON_NONE (0)`，让 Task Scheduler 完全遵循 XML 内 `<Principals>`。
fn resolve_com_register_principal(sid_bstr: Option<Bstr>) -> (ComVariant, i32) {
    match sid_bstr {
        Some(ptr) => (ComVariant::from_bstr(ptr), TASK_LOGON_INTERACTIVE_TOKEN),
        None => (ComVariant::empty(), TASK_LOGON_NONE),
    }
}

/// 通过 Win32 Task Scheduler 2.0 COM `ITaskFolder::RegisterTask` 直接在内存中传入 XML 注册计划任务，
/// 彻底消除临时 XML 文件落盘窗口与 `schtasks /Create /XML` 文件路径 TOCTOU。
/// 当 `user_sid_override` 为 `None` 时，不覆盖 XML 内原有的 `<Principals>`（用于原样回滚历史任务）。
fn register_task_via_com(
    full_task_path: &str,
    xml: &str,
    user_sid_override: Option<&str>,
) -> ComTaskRegister {
    let Some(api) = load_ole_com_api() else {
        return ComTaskRegister::ComUnavailable("ole32.dll/oleaut32.dll unavailable".to_string());
    };
    let (folder_str, name_str) = split_task_folder_and_name(full_task_path);
    if name_str.is_empty() {
        return ComTaskRegister::Failed("empty scheduled task name".to_string());
    }

    unsafe {
        let hr_init = (api.co_init)(std::ptr::null_mut(), COINIT_MULTITHREADED);
        let should_uninit = hr_init >= 0;
        if hr_init < 0 && hr_init != RPC_E_CHANGED_MODE {
            return ComTaskRegister::ComUnavailable(format!(
                "CoInitializeEx failed (HRESULT 0x{:08X})",
                hr_init as u32
            ));
        }
        struct ComUninitGuard(&'static OleComApi, bool);
        impl Drop for ComUninitGuard {
            fn drop(&mut self) {
                if self.1 {
                    unsafe {
                        (self.0.co_uninit)();
                    }
                }
            }
        }
        let _com_guard = ComUninitGuard(api, should_uninit);

        let mut svc_raw: *mut c_void = std::ptr::null_mut();
        let hr_create = (api.co_create)(
            &CLSID_TASK_SCHEDULER,
            std::ptr::null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_ITASK_SERVICE,
            &mut svc_raw,
        );
        if hr_create < 0 || svc_raw.is_null() {
            return ComTaskRegister::ComUnavailable(format!(
                "CoCreateInstance(TaskScheduler) failed (HRESULT 0x{:08X})",
                hr_create as u32
            ));
        }
        let svc = ComObj(svc_raw);

        // ITaskService::Connect (vtable slot 10)
        let connect =
            std::mem::transmute::<*const c_void, TaskServiceConnectFn>(svc.vtable_entry(10));
        let empty = ComVariant::empty();
        let hr_conn = connect(svc.0, empty, empty, empty, empty);
        if hr_conn == HRESULT_ACCESS_DENIED {
            return ComTaskRegister::AccessDenied;
        }
        if hr_conn < 0 {
            return ComTaskRegister::ComUnavailable(format!(
                "ITaskService::Connect failed (HRESULT 0x{:08X})",
                hr_conn as u32
            ));
        }

        let Some(folder_bstr) = BstrGuard::from_str(api, folder_str) else {
            return ComTaskRegister::Failed("SysAllocString failed for task folder".to_string());
        };
        let Some(name_bstr) = BstrGuard::from_str(api, name_str) else {
            return ComTaskRegister::Failed("SysAllocString failed for task name".to_string());
        };
        let Some(xml_bstr) = BstrGuard::from_str(api, xml) else {
            return ComTaskRegister::Failed("SysAllocString failed for task XML".to_string());
        };
        let sid_bstr = match user_sid_override {
            Some(user_sid) => {
                let Some(bstr) = BstrGuard::from_str(api, user_sid) else {
                    return ComTaskRegister::Failed(
                        "SysAllocString failed for user SID".to_string(),
                    );
                };
                Some(bstr)
            }
            None => None,
        };

        // ITaskService::GetFolder (vtable slot 7)
        let get_folder =
            std::mem::transmute::<*const c_void, TaskServiceGetFolderFn>(svc.vtable_entry(7));
        let mut folder_raw: *mut c_void = std::ptr::null_mut();
        let hr_folder = get_folder(svc.0, folder_bstr.ptr, &mut folder_raw);
        let folder = if hr_folder >= 0 && !folder_raw.is_null() {
            ComObj(folder_raw)
        } else if hr_folder == HRESULT_ACCESS_DENIED {
            return ComTaskRegister::AccessDenied;
        } else if (hr_folder == HRESULT_FILE_NOT_FOUND || hr_folder == HRESULT_PATH_NOT_FOUND)
            && folder_str != r"\"
        {
            let Some(root_bstr) = BstrGuard::from_str(api, r"\") else {
                return ComTaskRegister::Failed(
                    "SysAllocString failed for root folder".to_string(),
                );
            };
            let mut root_raw: *mut c_void = std::ptr::null_mut();
            let hr_root = get_folder(svc.0, root_bstr.ptr, &mut root_raw);
            if hr_root == HRESULT_ACCESS_DENIED {
                return ComTaskRegister::AccessDenied;
            }
            if hr_root < 0 || root_raw.is_null() {
                return ComTaskRegister::Failed(format!(
                    "ITaskService::GetFolder('\\') failed (HRESULT 0x{:08X})",
                    hr_root as u32
                ));
            }
            let root = ComObj(root_raw);
            let sub_rel = folder_str.trim_start_matches('\\');
            let Some(sub_bstr) = BstrGuard::from_str(api, sub_rel) else {
                return ComTaskRegister::Failed(
                    "SysAllocString failed for task subfolder".to_string(),
                );
            };
            // ITaskFolder::CreateFolder (vtable slot 11)
            let create_folder = std::mem::transmute::<*const c_void, TaskFolderCreateFolderFn>(
                root.vtable_entry(11),
            );
            let mut created_raw: *mut c_void = std::ptr::null_mut();
            let hr_create_folder =
                create_folder(root.0, sub_bstr.ptr, ComVariant::empty(), &mut created_raw);
            if hr_create_folder >= 0 && !created_raw.is_null() {
                ComObj(created_raw)
            } else if hr_create_folder == HRESULT_ALREADY_EXISTS {
                let mut retry_raw: *mut c_void = std::ptr::null_mut();
                let hr_retry = get_folder(svc.0, folder_bstr.ptr, &mut retry_raw);
                if hr_retry == HRESULT_ACCESS_DENIED {
                    return ComTaskRegister::AccessDenied;
                }
                if hr_retry < 0 || retry_raw.is_null() {
                    return ComTaskRegister::Failed(format!(
                        "ITaskService::GetFolder('{}') after ALREADY_EXISTS failed (HRESULT 0x{:08X})",
                        folder_str, hr_retry as u32
                    ));
                }
                ComObj(retry_raw)
            } else if hr_create_folder == HRESULT_ACCESS_DENIED {
                return ComTaskRegister::AccessDenied;
            } else {
                return ComTaskRegister::Failed(format!(
                    "ITaskFolder::CreateFolder('{}') failed (HRESULT 0x{:08X})",
                    sub_rel, hr_create_folder as u32
                ));
            }
        } else {
            return ComTaskRegister::Failed(format!(
                "ITaskService::GetFolder('{}') failed (HRESULT 0x{:08X})",
                folder_str, hr_folder as u32
            ));
        };

        // ITaskFolder::RegisterTask (vtable slot 16)
        let register_task =
            std::mem::transmute::<*const c_void, TaskFolderRegisterTaskFn>(folder.vtable_entry(16));
        let (user_id_var, logon_type) =
            resolve_com_register_principal(sid_bstr.as_ref().map(|b| b.ptr));
        let mut reg_task_raw: *mut c_void = std::ptr::null_mut();
        let hr_reg = register_task(
            folder.0,
            name_bstr.ptr,
            xml_bstr.ptr,
            TASK_CREATE_OR_UPDATE,
            user_id_var,
            ComVariant::empty(),
            logon_type,
            ComVariant::empty(),
            &mut reg_task_raw,
        );
        if hr_reg == HRESULT_ACCESS_DENIED {
            return ComTaskRegister::AccessDenied;
        }
        if hr_reg < 0 {
            return ComTaskRegister::Failed(format!(
                "ITaskFolder::RegisterTask('{}') failed (HRESULT 0x{:08X})",
                full_task_path, hr_reg as u32
            ));
        }
        if !reg_task_raw.is_null() {
            drop(ComObj(reg_task_raw));
        }
        ComTaskRegister::Registered
    }
}

fn encode_utf16le_with_bom(text: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(2 + text.len() * 2);
    bytes.extend_from_slice(&[0xFF, 0xFE]);
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

const FOLDERID_LOCAL_APP_DATA: Guid = Guid {
    data1: 0xf1b3_2785,
    data2: 0x6fba,
    data3: 0x4fcf,
    data4: [0x9d, 0x55, 0x7b, 0x8e, 0x7f, 0x15, 0x70, 0x91],
};

#[repr(C)]
struct ByHandleFileInformation {
    file_attributes: u32,
    creation_time: [u32; 2],
    last_access_time: [u32; 2],
    last_write_time: [u32; 2],
    volume_serial_number: u32,
    file_size_high: u32,
    file_size_low: u32,
    number_of_links: u32,
    file_index_high: u32,
    file_index_low: u32,
}

const _: () = assert!(std::mem::size_of::<ByHandleFileInformation>() == 52);

#[repr(C)]
struct FileRenameInfoPrefix {
    replace_if_exists: u8,
    root_directory: HANDLE,
    file_name_length: u32,
    first_char: u16,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::offset_of!(FileRenameInfoPrefix, first_char) == 20);
#[cfg(target_pointer_width = "32")]
const _: () = assert!(std::mem::offset_of!(FileRenameInfoPrefix, first_char) == 12);

#[repr(C)]
struct FileDispositionInfo {
    delete_file: u8,
}

const _: () = assert!(std::mem::size_of::<FileDispositionInfo>() == 1);

#[repr(C)]
struct FileNamesInfoHeader {
    next_entry_offset: u32,
    file_index: u32,
    file_name_length: u32,
}

const _: () = assert!(std::mem::size_of::<FileNamesInfoHeader>() == 12);

type GetFileInformationByHandleFn =
    unsafe extern "system" fn(HANDLE, *mut ByHandleFileInformation) -> i32;
type GetFinalPathNameByHandleWFn = unsafe extern "system" fn(HANDLE, *mut u16, u32, u32) -> u32;
type ShGetKnownFolderPathFn =
    unsafe extern "system" fn(*const Guid, u32, HANDLE, *mut *mut u16) -> i32;
type CoTaskMemFreeFn = unsafe extern "system" fn(*mut c_void);

struct Kernel32FileApi {
    _module: usize,
    get_file_info: GetFileInformationByHandleFn,
    get_final_path: GetFinalPathNameByHandleWFn,
}

static KERNEL32_FILE_API: OnceLock<Option<Kernel32FileApi>> = OnceLock::new();

fn load_kernel32_file_api() -> Option<&'static Kernel32FileApi> {
    KERNEL32_FILE_API
        .get_or_init(|| unsafe {
            let Ok(k32) = load_system32_library("kernel32.dll") else {
                return None;
            };
            let Some(p_info) =
                GetProcAddress(k32, c"GetFileInformationByHandle".as_ptr().cast::<u8>())
            else {
                FreeLibrary(k32);
                return None;
            };
            let Some(p_final) =
                GetProcAddress(k32, c"GetFinalPathNameByHandleW".as_ptr().cast::<u8>())
            else {
                FreeLibrary(k32);
                return None;
            };
            Some(Kernel32FileApi {
                _module: k32 as usize,
                get_file_info: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    GetFileInformationByHandleFn,
                >(p_info),
                get_final_path: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    GetFinalPathNameByHandleWFn,
                >(p_final),
            })
        })
        .as_ref()
}

fn query_handle_file_info(handle: HANDLE) -> io::Result<ByHandleFileInformation> {
    let api = load_kernel32_file_api()
        .ok_or_else(|| io::Error::other("kernel32.dll GetFileInformationByHandle unavailable"))?;
    let mut info: ByHandleFileInformation = unsafe { std::mem::zeroed() };
    let ok = unsafe { (api.get_file_info)(handle, &mut info) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info)
}

fn query_handle_final_path(handle: HANDLE) -> io::Result<String> {
    let api = load_kernel32_file_api()
        .ok_or_else(|| io::Error::other("kernel32.dll GetFinalPathNameByHandleW unavailable"))?;
    let mut buf = vec![0u16; 512];
    let len = unsafe {
        (api.get_final_path)(handle, buf.as_mut_ptr(), buf.len() as u32, VOLUME_NAME_DOS)
    };
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    let final_len = if (len as usize) >= buf.len() {
        buf.resize(len as usize + 1, 0);
        let len2 = unsafe {
            (api.get_final_path)(handle, buf.as_mut_ptr(), buf.len() as u32, VOLUME_NAME_DOS)
        };
        if len2 == 0 || (len2 as usize) >= buf.len() {
            return Err(io::Error::last_os_error());
        }
        len2 as usize
    } else {
        len as usize
    };
    Ok(String::from_utf16_lossy(&buf[..final_len]))
}

const USER_SHELL_FOLDERS_SUBKEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";
const HKLM_PROFILE_LIST_SUBKEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";

/// 严格校验字符串本身已是含至少一级目录名的可信本地磁盘绝对路径（绝不调用 `std::path::absolute()` 拼接进程 CWD，
/// 且拒绝裸驱动器根如 `C:\`），同时拒绝任何残留 `%` 变量、`.`/`..` 遍历段（含 `\\?\` 逐字面形式）、UNC 与设备命名空间路径。
fn validate_strict_local_absolute_path(raw: &str) -> Option<PathBuf> {
    if raw.is_empty() || raw.contains('%') {
        return None;
    }
    let path = Path::new(raw);
    reject_dot_path_segments(path).ok()?;
    let cleaned = strip_verbatim_drive_prefix(path);
    if !is_trusted_local_absolute_path(&cleaned) {
        return None;
    }
    if !cleaned
        .components()
        .any(|c| matches!(c, std::path::Component::Normal(_)))
    {
        return None;
    }
    Some(cleaned)
}

/// 仅当 `input` 以 `token_lower`（不区分 ASCII 大小写）开头、紧跟单个路径分隔符且后续包含非分隔符有效子路径时返回尾部。
fn strip_leading_token_with_sep<'a>(input: &'a str, token_lower: &str) -> Option<&'a str> {
    let prefix = input.get(..token_lower.len())?;
    if !prefix.eq_ignore_ascii_case(token_lower) {
        return None;
    }
    let rest = input.get(token_lower.len()..)?;
    if !(rest.starts_with('\\') || rest.starts_with('/')) {
        return None;
    }
    let tail = &rest[1..];
    if tail.is_empty() || tail.starts_with(['\\', '/']) || tail.trim_matches(['\\', '/']).is_empty()
    {
        return None;
    }
    Some(rest)
}

/// 仅用 Win32 `GetSystemDirectoryW` 解析的系统盘符（如 `C:`）展开 `HKLM\...\ProfileList\<SID>\ProfileImagePath`
/// 开头的 `%SystemDrive%\...`（绝不读取可变进程环境变量、绝不拼接 CWD），并拒绝其余 `%...%`、相对路径、遍历段与非本地路径。
fn expand_system_drive_token(raw: &str, system_drive: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let drive_clean = system_drive.trim().trim_end_matches(['\\', '/']);
    let d_bytes = drive_clean.as_bytes();
    if d_bytes.len() != 2 || !d_bytes[0].is_ascii_alphabetic() || d_bytes[1] != b':' {
        return None;
    }

    let expanded = if let Some(rest) = strip_leading_token_with_sep(trimmed, "%systemdrive%") {
        format!("{drive_clean}{rest}")
    } else {
        trimmed.to_string()
    };

    validate_strict_local_absolute_path(&expanded)
}

fn trusted_system_drive_prefix() -> io::Result<String> {
    let cmd_exe = resolve_system32_executable("cmd.exe")?;
    let s = cmd_exe.to_string_lossy();
    let b = s.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        Ok(s[..2].to_string())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Unable to extract system drive from '{}'",
                cmd_exe.display()
            ),
        ))
    }
}

/// 仅用系统级 `HKLM\...\ProfileList\<SID>\ProfileImagePath` 展开现代 `User Shell Folders` 开头的 `%USERPROFILE%\...`，
/// 绝不读取可变进程环境变量或拼接进程 CWD，且拒绝相对路径、残留其他 `%...%` 变量或目录遍历段。
fn expand_user_profile_token(raw: &str, hklm_profile_dir: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let profile_clean = hklm_profile_dir.trim().trim_end_matches(['\\', '/']);
    let profile_path = validate_strict_local_absolute_path(profile_clean)?;

    let expanded = if let Some(rest) = strip_leading_token_with_sep(trimmed, "%userprofile%") {
        format!("{}{}", profile_path.to_string_lossy(), rest)
    } else {
        trimmed.to_string()
    };

    validate_strict_local_absolute_path(&expanded)
}

/// 通过 Win32 `SHGetKnownFolderPath(FOLDERID_LocalAppData)` 获取系统权威的 LocalAppData 路径（并做可信本地路径校验）；
/// 若在无头/低完整性会话中 `shell32.dll` 无法初始化（如 `ERROR_DLL_INIT_FAILED`），
/// 则回退到系统所有权 `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\<SID>\ProfileImagePath`
/// 与现代 `HKCU\...\Explorer\User Shell Folders\Local AppData`（绝不使用已弃用的 `Shell Folders` 或进程环境变量）。
fn query_known_local_app_data() -> io::Result<PathBuf> {
    let sh_res: io::Result<PathBuf> = unsafe {
        let shell32 = load_system32_library("shell32.dll");
        match shell32 {
            Ok(shell32) => {
                let ole32 = match load_system32_library("ole32.dll") {
                    Ok(m) => m,
                    Err(e) => {
                        FreeLibrary(shell32);
                        return query_local_app_data_from_hklm_profile().map_err(|_| e);
                    }
                };
                struct ModGuard(HMODULE);
                impl Drop for ModGuard {
                    fn drop(&mut self) {
                        unsafe {
                            FreeLibrary(self.0);
                        }
                    }
                }
                let _g_shell = ModGuard(shell32);
                let _g_ole = ModGuard(ole32);

                let p_known =
                    GetProcAddress(shell32, c"SHGetKnownFolderPath".as_ptr().cast::<u8>())
                        .ok_or_else(|| {
                            io::Error::other("shell32.dll missing SHGetKnownFolderPath")
                        });
                let p_free = GetProcAddress(ole32, c"CoTaskMemFree".as_ptr().cast::<u8>())
                    .ok_or_else(|| io::Error::other("ole32.dll missing CoTaskMemFree"));
                match (p_known, p_free) {
                    (Ok(pk), Ok(pf)) => {
                        let sh_known: ShGetKnownFolderPathFn = std::mem::transmute(pk);
                        let co_free: CoTaskMemFreeFn = std::mem::transmute(pf);

                        let mut wide_ptr: *mut u16 = std::ptr::null_mut();
                        let hr = sh_known(
                            &FOLDERID_LOCAL_APP_DATA,
                            0,
                            std::ptr::null_mut(),
                            &mut wide_ptr,
                        );
                        if hr < 0 || wide_ptr.is_null() {
                            Err(io::Error::other(format!(
                                "SHGetKnownFolderPath(FOLDERID_LocalAppData) failed (HRESULT 0x{:08X})",
                                hr as u32
                            )))
                        } else {
                            let mut len = 0usize;
                            while len < 32768 && *wide_ptr.add(len) != 0 {
                                len += 1;
                            }
                            let path_str =
                                String::from_utf16_lossy(std::slice::from_raw_parts(wide_ptr, len));
                            co_free(wide_ptr.cast::<c_void>());
                            let trimmed = path_str.trim();
                            if trimmed.is_empty() {
                                Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "SHGetKnownFolderPath(FOLDERID_LocalAppData) returned empty path",
                                ))
                            } else {
                                let p = strip_verbatim_drive_prefix(Path::new(trimmed));
                                if !is_trusted_local_absolute_path(&p) {
                                    Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        format!(
                                            "SHGetKnownFolderPath(FOLDERID_LocalAppData) returned untrusted path '{}'",
                                            p.display()
                                        ),
                                    ))
                                } else {
                                    Ok(p)
                                }
                            }
                        }
                    }
                    (Err(e), _) | (_, Err(e)) => Err(e),
                }
            }
            Err(e) => Err(e),
        }
    };

    match sh_res {
        Ok(p) => Ok(p),
        Err(sh_err) => query_local_app_data_from_hklm_profile().map_err(|_| sh_err),
    }
}

fn query_local_app_data_from_hklm_profile() -> io::Result<PathBuf> {
    let user_sid = current_user_sid_string()?;
    let reg = AdvapiReg::load().map_err(|e| io::Error::other(e.to_string()))?;
    let profile_subkey = format!(r"{HKLM_PROFILE_LIST_SUBKEY}\{user_sid}");
    let (profile_val, _) = reg
        .query_string_value_in_root(HKEY_LOCAL_MACHINE, &profile_subkey, "ProfileImagePath")
        .map_err(|e| io::Error::other(e.to_string()))?;
    let profile_raw = profile_val
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("HKLM ProfileList\\{user_sid}\\ProfileImagePath is missing or empty"),
            )
        })?;
    let system_drive = trusted_system_drive_prefix()?;
    let profile_path = expand_system_drive_token(&profile_raw, &system_drive).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Untrusted or unexpandable HKLM ProfileImagePath '{profile_raw}'"),
        )
    })?;

    if let Ok((Some(usf_raw), _)) =
        reg.query_string_value_with_presence(USER_SHELL_FOLDERS_SUBKEY, "Local AppData")
        && let Some(expanded) = expand_user_profile_token(&usf_raw, &profile_path.to_string_lossy())
    {
        return Ok(expanded);
    }

    let fallback = profile_path.join("AppData").join("Local");
    if !is_trusted_local_absolute_path(&fallback) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Untrusted derived LocalAppData path '{}'",
                fallback.display()
            ),
        ));
    }
    Ok(fallback)
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: HANDLE,
    object_name: *const UnicodeString,
    attributes: u32,
    security_descriptor: *mut c_void,
    security_quality_of_service: *mut c_void,
}

#[repr(C)]
struct IoStatusBlock {
    status_or_pointer: usize,
    information: usize,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(std::mem::size_of::<UnicodeString>() == 16);
    assert!(std::mem::size_of::<ObjectAttributes>() == 48);
    assert!(std::mem::size_of::<IoStatusBlock>() == 16);
};
#[cfg(target_pointer_width = "32")]
const _: () = {
    assert!(std::mem::size_of::<UnicodeString>() == 8);
    assert!(std::mem::size_of::<ObjectAttributes>() == 24);
    assert!(std::mem::size_of::<IoStatusBlock>() == 8);
};

type NtCreateFileFn = unsafe extern "system" fn(
    file_handle: *mut HANDLE,
    desired_access: u32,
    object_attributes: *const ObjectAttributes,
    io_status_block: *mut IoStatusBlock,
    allocation_size: *const i64,
    file_attributes: u32,
    share_access: u32,
    create_disposition: u32,
    create_options: u32,
    ea_buffer: *mut c_void,
    ea_length: u32,
) -> i32;
type NtSetInformationFileFn = unsafe extern "system" fn(
    file_handle: HANDLE,
    io_status_block: *mut IoStatusBlock,
    file_information: *const c_void,
    length: u32,
    file_information_class: u32,
) -> i32;
type NtQueryDirectoryFileFn = unsafe extern "system" fn(
    file_handle: HANDLE,
    event: HANDLE,
    apc_routine: *mut c_void,
    apc_context: *mut c_void,
    io_status_block: *mut IoStatusBlock,
    file_information: *mut c_void,
    length: u32,
    file_information_class: u32,
    return_single_entry: u8,
    file_name: *const UnicodeString,
    restart_scan: u8,
) -> i32;
type RtlNtStatusToDosErrorFn = unsafe extern "system" fn(status: i32) -> u32;

struct NtdllFileApi {
    _module: usize,
    nt_create_file: NtCreateFileFn,
    nt_set_information_file: NtSetInformationFileFn,
    nt_query_directory_file: NtQueryDirectoryFileFn,
    rtl_ntstatus_to_dos_error: RtlNtStatusToDosErrorFn,
}

static NTDLL_FILE_API: OnceLock<Option<NtdllFileApi>> = OnceLock::new();

fn load_ntdll_file_api() -> Option<&'static NtdllFileApi> {
    NTDLL_FILE_API
        .get_or_init(|| unsafe {
            let Ok(ntdll) = load_system32_library("ntdll.dll") else {
                return None;
            };
            let Some(p_create) = GetProcAddress(ntdll, c"NtCreateFile".as_ptr().cast::<u8>())
            else {
                FreeLibrary(ntdll);
                return None;
            };
            let Some(p_set) = GetProcAddress(ntdll, c"NtSetInformationFile".as_ptr().cast::<u8>())
            else {
                FreeLibrary(ntdll);
                return None;
            };
            let Some(p_qdir) = GetProcAddress(ntdll, c"NtQueryDirectoryFile".as_ptr().cast::<u8>())
            else {
                FreeLibrary(ntdll);
                return None;
            };
            let Some(p_err) = GetProcAddress(ntdll, c"RtlNtStatusToDosError".as_ptr().cast::<u8>())
            else {
                FreeLibrary(ntdll);
                return None;
            };
            Some(NtdllFileApi {
                _module: ntdll as usize,
                nt_create_file: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    NtCreateFileFn,
                >(p_create),
                nt_set_information_file: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    NtSetInformationFileFn,
                >(p_set),
                nt_query_directory_file: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    NtQueryDirectoryFileFn,
                >(p_qdir),
                rtl_ntstatus_to_dos_error: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    RtlNtStatusToDosErrorFn,
                >(p_err),
            })
        })
        .as_ref()
}

fn ntstatus_to_io_error(api: &NtdllFileApi, status: i32) -> io::Error {
    if status == STATUS_FILE_IS_A_DIRECTORY {
        return io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Target resolved to a directory where a regular file was required",
        );
    }
    if status == STATUS_NOT_A_DIRECTORY {
        return io::Error::new(
            io::ErrorKind::InvalidInput,
            "Target resolved to a non-directory file where a directory was required",
        );
    }
    let dos = unsafe { (api.rtl_ntstatus_to_dos_error)(status) };
    if dos != 0 && dos != ERROR_MR_MID_NOT_FOUND {
        io::Error::from_raw_os_error(dos as i32)
    } else {
        io::Error::other(format!(
            "NT file operation failed with NTSTATUS 0x{:08X}",
            status as u32
        ))
    }
}

/// 严格检查单级路径名（禁止 `.`/`..`/分隔符/冒号/控制字符），用于句柄相对 `NtCreateFile` 调用。
fn validate_single_child_segment(seg: &str) -> io::Result<()> {
    if seg.is_empty()
        || seg == "."
        || seg == ".."
        || seg.contains('\\')
        || seg.contains('/')
        || seg.contains(':')
        || seg.chars().any(char::is_control)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Invalid single path segment '{seg}'"),
        ));
    }
    Ok(())
}

/// 验证内核 `GetFinalPathNameByHandleW` 返回的 `actual_final` 严格作为单级直接子项落在已验 `parent_final` 之下：
/// - 既允许 Windows 8.3 短名（如 `RUNNER~1` -> `runneradmin`、`PROGRA~1` -> `Program Files`）在内核解析为规范长名；
/// - 又严格禁止跨卷、跨目录或多级逃逸（且结合 `FILE_OPEN_REPARSE_POINT` 与非重解析点属性核验闭合逃逸窗口）。
fn is_direct_child_final_path(parent_final: &str, actual_final: &str) -> bool {
    let parent_trimmed = parent_final.trim_end_matches('\\');
    if parent_trimmed.is_empty() {
        return false;
    }
    let prefix_len = parent_trimmed.len();
    let Some(head) = actual_final.get(..prefix_len) else {
        return false;
    };
    if !head.eq_ignore_ascii_case(parent_trimmed) {
        return false;
    }
    let Some(rest) = actual_final
        .get(prefix_len..)
        .and_then(|s| s.strip_prefix('\\'))
    else {
        return false;
    };
    !rest.is_empty() && !rest.contains('\\') && !rest.contains('/')
}

/// 基于已校验的父目录句柄执行内核级相对 `NtCreateFile` 打开或创建单级子目录（零路径重走 TOCTOU），
/// 并强制验证打开后的子目录句柄既非重解析点且确为目录。
fn open_or_create_dir_relative(
    parent_dir: &std::fs::File,
    parent_final: &str,
    child_name: &str,
) -> io::Result<(std::fs::File, String)> {
    open_or_create_dir_relative_with_access(parent_dir, parent_final, child_name, 0)
}

fn open_or_create_dir_relative_with_access(
    parent_dir: &std::fs::File,
    parent_final: &str,
    child_name: &str,
    extra_access: u32,
) -> io::Result<(std::fs::File, String)> {
    validate_single_child_segment(child_name)?;
    let api = load_ntdll_file_api()
        .ok_or_else(|| io::Error::other("ntdll.dll NtCreateFile unavailable"))?;

    let mut name_wide: Vec<u16> = child_name.encode_utf16().collect();
    let byte_len = u16::try_from(name_wide.len().saturating_mul(2))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "directory segment too long"))?;
    let ustr = UnicodeString {
        length: byte_len,
        maximum_length: byte_len,
        buffer: name_wide.as_mut_ptr(),
    };
    let oa = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: parent_dir.as_raw_handle() as HANDLE,
        object_name: &ustr,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: std::ptr::null_mut(),
        security_quality_of_service: std::ptr::null_mut(),
    };
    let desired_access = FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE_ACCESS | extra_access;
    let create_opts =
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | NT_FILE_OPEN_REPARSE_POINT;

    let mut handle: HANDLE = std::ptr::null_mut();
    let mut iosb = IoStatusBlock {
        status_or_pointer: 0,
        information: 0,
    };
    // 先以只打开（FILE_OPEN）尝试，避免在只读祖先目录（如 C:\Users）上触发写权限校验；
    // 仅当不存在时再以 FILE_OPEN_IF 原子创建子目录。
    let mut status = unsafe {
        (api.nt_create_file)(
            &mut handle,
            desired_access,
            &oa,
            &mut iosb,
            std::ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_ALL,
            FILE_OPEN,
            create_opts,
            std::ptr::null_mut(),
            0,
        )
    };
    if status == STATUS_OBJECT_NAME_NOT_FOUND {
        handle = std::ptr::null_mut();
        status = unsafe {
            (api.nt_create_file)(
                &mut handle,
                desired_access,
                &oa,
                &mut iosb,
                std::ptr::null(),
                FILE_ATTRIBUTE_NORMAL,
                FILE_SHARE_ALL,
                FILE_OPEN_IF,
                create_opts,
                std::ptr::null_mut(),
                0,
            )
        };
    }
    if status < 0 || handle.is_null() {
        return Err(ntstatus_to_io_error(api, status));
    }
    let dir_file = unsafe { std::fs::File::from_raw_handle(handle as _) };
    let info = query_handle_file_info(handle)?;
    if info.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "Refusing to traverse Windows reparse point / symlink '{}\\{}'",
                parent_final.trim_end_matches('\\'),
                child_name
            ),
        ));
    }
    if info.file_attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Expected directory at '{}\\{}'",
                parent_final.trim_end_matches('\\'),
                child_name
            ),
        ));
    }
    let actual_final = query_handle_final_path(handle)?;
    if !is_direct_child_final_path(parent_final, &actual_final) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "Resolved directory '{}' escaped expected parent '{}'",
                actual_final, parent_final
            ),
        ));
    }
    Ok((dir_file, actual_final))
}

/// 基于已校验的父目录句柄执行内核级相对 `NtCreateFile` 打开/创建普通文件（彻底消除父目录替换 TOCTOU）。
fn open_safe_file_relative(
    parent_dir: &std::fs::File,
    parent_final: &str,
    file_name: &str,
    mode: OpenSafeFileMode,
) -> io::Result<std::fs::File> {
    validate_single_child_segment(file_name)?;
    let api = load_ntdll_file_api()
        .ok_or_else(|| io::Error::other("ntdll.dll NtCreateFile unavailable"))?;

    let mut name_wide: Vec<u16> = file_name.encode_utf16().collect();
    let byte_len = u16::try_from(name_wide.len().saturating_mul(2))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "file name too long"))?;
    let ustr = UnicodeString {
        length: byte_len,
        maximum_length: byte_len,
        buffer: name_wide.as_mut_ptr(),
    };
    let oa = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: parent_dir.as_raw_handle() as HANDLE,
        object_name: &ustr,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: std::ptr::null_mut(),
        security_quality_of_service: std::ptr::null_mut(),
    };
    let (desired_access, create_disposition) = match mode {
        OpenSafeFileMode::CreateNew => (
            FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES | FILE_READ_ATTRIBUTES | SYNCHRONIZE_ACCESS,
            FILE_CREATE,
        ),
        OpenSafeFileMode::FreshTruncate => (
            FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES | FILE_READ_ATTRIBUTES | SYNCHRONIZE_ACCESS,
            FILE_OPEN_IF,
        ),
        OpenSafeFileMode::Append => (
            FILE_APPEND_DATA | FILE_WRITE_ATTRIBUTES | FILE_READ_ATTRIBUTES | SYNCHRONIZE_ACCESS,
            FILE_OPEN_IF,
        ),
    };
    let create_opts =
        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | NT_FILE_OPEN_REPARSE_POINT;

    let mut handle: HANDLE = std::ptr::null_mut();
    let mut iosb = IoStatusBlock {
        status_or_pointer: 0,
        information: 0,
    };
    let status = unsafe {
        (api.nt_create_file)(
            &mut handle,
            desired_access,
            &oa,
            &mut iosb,
            std::ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_ALL,
            create_disposition,
            create_opts,
            std::ptr::null_mut(),
            0,
        )
    };
    if status < 0 || handle.is_null() {
        return Err(ntstatus_to_io_error(api, status));
    }
    let file = unsafe { std::fs::File::from_raw_handle(handle as _) };
    let info = query_handle_file_info(handle)?;
    if info.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "Opened file handle '{}\\{}' is a Windows reparse point",
                parent_final.trim_end_matches('\\'),
                file_name
            ),
        ));
    }
    if info.file_attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "Opened file handle '{}\\{}' resolved to a directory",
                parent_final.trim_end_matches('\\'),
                file_name
            ),
        ));
    }
    let actual_final = query_handle_final_path(handle)?;
    if !is_direct_child_final_path(parent_final, &actual_final) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "Opened file final path '{}' escaped expected parent '{}'",
                actual_final, parent_final
            ),
        ));
    }
    if matches!(mode, OpenSafeFileMode::FreshTruncate) {
        file.set_len(0)?;
    }
    Ok(file)
}

fn reject_dot_path_segments(path: &Path) -> io::Result<()> {
    use std::path::Component;

    // 显式同时检查原始分隔段与 Path::components()：
    // Windows 下 Rust 对 `\\?\C:\a\..\b` 逐字面路径会把 `..` 当作 Component::Normal("..") 而非 ParentDir。
    let raw = path.to_string_lossy();
    let tail = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix(r"\\.\"))
        .unwrap_or(&raw);
    for seg in tail.split(['\\', '/']) {
        if seg == "." || seg == ".." {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Refusing path containing relative traversal segment ('.' or '..'): '{}'",
                    path.display()
                ),
            ));
        }
    }
    for comp in path.components() {
        match comp {
            Component::CurDir | Component::ParentDir => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Refusing path containing relative traversal segment ('.' or '..'): '{}'",
                        path.display()
                    ),
                ));
            }
            Component::Normal(s) if s == "." || s == ".." => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Refusing verbatim path containing literal '.' or '..' segment: '{}'",
                        path.display()
                    ),
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

/// 校验路径不包含 `.` / `..` 目录遍历段（含 `\\?\C:\a\..\b` 逐字面形式；
/// `std::path::absolute` 在 Windows 上不会消解 `..`，若跳过将允许 `missing\..\evil_junction` 绕过前置祖先重解析点检查），
/// 并统一拒绝 UNC（`\\server\share\...`、`\\?\UNC\...`）与设备命名空间（`\\.\...`）等非本地磁盘路径。
fn validate_clean_local_path(path: &Path) -> io::Result<PathBuf> {
    reject_dot_path_segments(path)?;
    let abs = std::path::absolute(path)?;
    reject_dot_path_segments(&abs)?;
    let cleaned = strip_verbatim_drive_prefix(&abs);
    if !is_trusted_local_absolute_path(&cleaned) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Refusing non-local or untrusted Windows path '{}' (UNC/device paths are not allowed)",
                path.display()
            ),
        ));
    }
    Ok(cleaned)
}

/// 逐级校验 `path` 从卷根之下的每一个既有祖先目录与末级路径均不是 Windows 重解析点（目录联接/符号链接）
fn ensure_no_reparse_ancestors(path: &Path) -> io::Result<()> {
    use std::path::Component;

    let abs = validate_clean_local_path(path)?;
    let mut cur = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => {
                cur.push(comp.as_os_str());
            }
            Component::Normal(seg) => {
                cur.push(seg);
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!(
                                    "Refusing to traverse Windows reparse point / symlink ancestor '{}'",
                                    cur.display()
                                ),
                            ));
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                    Err(e) => return Err(e),
                }
            }
            Component::CurDir | Component::ParentDir => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Refusing path containing '.' or '..' segment: '{}'",
                        abs.display()
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// 以 `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT` 打开目录句柄，
/// 原子验证其属性非重解析点且确为目录，并返回句柄与内核解析后的规范最终路径（兼容 8.3 短路径与 SUBST）。
fn open_verified_dir_handle(dir: &Path) -> io::Result<(std::fs::File, String)> {
    open_verified_dir_handle_with_access(dir, 0)
}

fn open_verified_dir_handle_with_access(
    dir: &Path,
    extra_access: u32,
) -> io::Result<(std::fs::File, String)> {
    let dir_file = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE_ACCESS | extra_access)
        .share_mode(FILE_SHARE_ALL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dir)?;
    let handle = dir_file.as_raw_handle() as HANDLE;
    let info = query_handle_file_info(handle)?;
    if info.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "Directory handle '{}' resolved to a Windows reparse point",
                dir.display()
            ),
        ));
    }
    if info.file_attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Expected directory at '{}'", dir.display()),
        ));
    }
    let final_path = query_handle_final_path(handle)?;
    Ok((dir_file, final_path))
}

/// 从卷根开始全程基于已校验目录句柄执行内核级相对 `NtCreateFile` 逐级打开/创建目录，
/// 彻底消除 `create_dir` 与后续路径校验之间的窄窗 TOCTOU，并返回末级目录句柄及内核规范路径。
fn ensure_safe_dir_handle(dir: &Path) -> io::Result<(std::fs::File, String)> {
    ensure_safe_dir_handle_with_access(dir, 0)
}

fn ensure_safe_dir_handle_with_access(
    dir: &Path,
    leaf_extra_access: u32,
) -> io::Result<(std::fs::File, String)> {
    use std::path::Component;

    let abs = validate_clean_local_path(dir)?;
    ensure_no_reparse_ancestors(&abs)?;

    let mut root_path = PathBuf::new();
    let mut normal_segments: Vec<String> = Vec::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => {
                root_path.push(comp.as_os_str());
            }
            Component::Normal(seg) => {
                let seg_str = seg.to_str().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("Non-UTF-8 directory segment in '{}'", abs.display()),
                    )
                })?;
                validate_single_child_segment(seg_str)?;
                normal_segments.push(seg_str.to_string());
            }
            Component::CurDir | Component::ParentDir => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Refusing directory path containing '.' or '..' segment: '{}'",
                        abs.display()
                    ),
                ));
            }
        }
    }
    if root_path.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Path '{}' has no Windows volume root", abs.display()),
        ));
    }

    if normal_segments.is_empty() {
        return open_verified_dir_handle_with_access(&root_path, leaf_extra_access);
    }

    let (mut cur_handle, mut cur_final) = open_verified_dir_handle_with_access(&root_path, 0)?;
    let last_idx = normal_segments.len() - 1;
    for (idx, seg) in normal_segments.iter().enumerate() {
        let extra = if idx == last_idx {
            leaf_extra_access
        } else {
            0
        };
        (cur_handle, cur_final) =
            open_or_create_dir_relative_with_access(&cur_handle, &cur_final, seg, extra)?;
    }
    Ok((cur_handle, cur_final))
}

fn ensure_safe_dir(dir: &Path) -> io::Result<String> {
    ensure_safe_dir_handle(dir).map(|(_, final_path)| final_path)
}

#[derive(Clone, Copy)]
enum OpenSafeFileMode {
    CreateNew,
    FreshTruncate,
    Append,
}

/// 抗 TOCTOU 安全打开文件：
/// 1) 逐级以内核句柄打开/创建并校验父目录（保持父目录句柄打开）；
/// 2) 基于该已验父目录句柄调用相对 `NtCreateFile(..., FILE_OPEN_REPARSE_POINT)` 打开/创建目标文件（零路径重走 TOCTOU）；
/// 3) 通过 `GetFileInformationByHandle` + `GetFinalPathNameByHandleW` 原子核验目标句柄既非重解析点/目录，
///    且实际内核最终路径严格落在已验父目录之下；
/// 4) 仅在全部句柄校验通过后才按需执行 `set_len(0)` 截断。
fn open_safe_file(path: &Path, mode: OpenSafeFileMode) -> io::Result<std::fs::File> {
    let abs = validate_clean_local_path(path)?;
    let parent = abs.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("File path '{}' has no parent directory", abs.display()),
        )
    })?;
    let file_name = abs
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Invalid UTF-8 file name in '{}'", abs.display()),
            )
        })?;

    let (parent_handle, parent_final) = ensure_safe_dir_handle(parent)?;
    open_safe_file_relative(&parent_handle, &parent_final, file_name, mode)
}

fn strip_verbatim_drive_prefix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    raw.strip_prefix(r"\\?\")
        .filter(|rest| {
            let b = rest.as_bytes();
            b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
        })
        .map(PathBuf::from)
        .unwrap_or_else(|| path.to_path_buf())
}

fn canonicalize_strip_verbatim(path: &Path) -> io::Result<PathBuf> {
    let canon = std::fs::canonicalize(path)?;
    let cleaned = strip_verbatim_drive_prefix(&canon);
    if !is_trusted_local_absolute_path(&cleaned) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Refusing untrusted canonical local path '{}'",
                cleaned.display()
            ),
        ));
    }
    Ok(cleaned)
}

/// 在可信基础目录（如 OS 解析的 `FOLDERID_LocalAppData` 或已验 `--data-dir`）之下安全逐级建目录：
/// - 若 `trusted_base` 尚未创建（例如新用户配置或 HKLM 回退路径下 `%LOCALAPPDATA%` 尚不存在），
///   向上定位最深既有祖先目录并规范化到真实本地卷路径（兼容企业环境重定向 `C:\Users` 联接），
/// - 随后从既有祖先句柄出发全程通过相对 `NtCreateFile` 原子创建缺失尾段与 `rel_components`（如 `FlowX`、`logs`），
///   严格禁止其下任意一级出现目录联接/符号链接或路径逃逸。
fn ensure_safe_dir_under(trusted_base: &Path, rel_components: &[&str]) -> io::Result<PathBuf> {
    let abs_base = validate_clean_local_path(trusted_base)?;
    let mut existing_ancestor = abs_base.clone();
    let mut missing_tail_rev: Vec<String> = Vec::new();
    loop {
        match std::fs::symlink_metadata(&existing_ancestor) {
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let Some(name) = existing_ancestor.file_name().and_then(|n| n.to_str()) else {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!(
                            "No existing local ancestor found for trusted base directory '{}'",
                            abs_base.display()
                        ),
                    ));
                };
                validate_single_child_segment(name)?;
                missing_tail_rev.push(name.to_string());
                let Some(parent) = existing_ancestor.parent() else {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!(
                            "Trusted base directory '{}' has no existing parent",
                            abs_base.display()
                        ),
                    ));
                };
                existing_ancestor = parent.to_path_buf();
            }
            Err(e) => return Err(e),
        }
    }
    missing_tail_rev.reverse();

    let base_canon = canonicalize_strip_verbatim(&existing_ancestor)?;
    let (mut cur_handle, mut cur_final) = open_verified_dir_handle(&base_canon)?;
    let mut cur_path = base_canon;

    for seg in missing_tail_rev
        .iter()
        .map(String::as_str)
        .chain(rel_components.iter().copied())
    {
        (cur_handle, cur_final) = open_or_create_dir_relative(&cur_handle, &cur_final, seg)?;
        cur_path.push(seg);
    }
    Ok(cur_path)
}

/// 高权限路径（计划任务 XML 等数据目录）：始终从 OS KnownFolder 解析并规范化可信根，
/// 仅严格禁止 `FlowX` 及其子级存在目录联接/符号链接，同时兼容企业重定向的 `C:\Users`。
fn trusted_flowx_data_dir() -> io::Result<PathBuf> {
    let local_root = query_known_local_app_data()?;
    ensure_safe_dir_under(&local_root, &["FlowX"])
}

/// 后台日志目录解析：
/// - 显式传入 `--data-dir <DIR>` 时（Debug 与 Release 均生效，绝不读取环境隐式开关）：
///   校验路径为无 `.`/`..` 的本地可信路径、拒绝重解析点，并全程沿已验目录句柄定位到 `<DIR>\FlowX\logs`；
/// - 未指定 `--data-dir` 时：通过 OS `FOLDERID_LocalAppData` 解析并规范化可信根，再严格校验 `FlowX\logs`。
fn resolve_flowx_log_dir(data_dir_override: Option<&Path>) -> io::Result<PathBuf> {
    if let Some(custom) = data_dir_override {
        let abs = validate_clean_local_path(custom)?;
        let cleaned = strip_verbatim_drive_prefix(&abs);
        if !is_trusted_local_absolute_path(&cleaned) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Refusing untrusted --data-dir path '{}' (must be a local Windows disk path without UNC, traversal, or control characters)",
                    cleaned.display()
                ),
            ));
        }
        let (mut cur_handle, mut cur_final) = ensure_safe_dir_handle(&cleaned)?;
        let mut cur_path = cleaned;
        for seg in ["FlowX", "logs"] {
            (cur_handle, cur_final) = open_or_create_dir_relative(&cur_handle, &cur_final, seg)?;
            cur_path.push(seg);
        }
        return Ok(cur_path);
    }

    let local_root = query_known_local_app_data()?;
    ensure_safe_dir_under(&local_root, &["FlowX", "logs"])
}

fn register_elevated_task_xml(
    xml: &str,
    user_sid_override: Option<&str>,
) -> Result<(), AutostartError> {
    // 优先走 Task Scheduler 2.0 COM ITaskFolder::RegisterTask 直接在内存中传入 XML，
    // 零临时文件落盘；仅当 COM 组件自身不可用时才回退到 schtasks /Create /XML。
    // 原样回滚路径（user_sid_override = None）传入 VT_EMPTY + TASK_LOGON_NONE，完全遵循 XML 内 <Principals>。
    match register_task_via_com(AUTOSTART_TASK_NAME, xml, user_sid_override) {
        ComTaskRegister::Registered => return Ok(()),
        ComTaskRegister::AccessDenied => {
            return Err(AutostartError::RequiresAdmin(
                "Administrator privileges are required to register the elevated Windows scheduled task (\\FlowX\\AutoStart)."
                    .to_string(),
            ));
        }
        ComTaskRegister::Failed(msg) => {
            if !is_process_elevated() {
                return Err(AutostartError::RequiresAdmin(
                    "Administrator privileges are required to register the elevated Windows scheduled task (\\FlowX\\AutoStart)."
                        .to_string(),
                ));
            }
            return Err(AutostartError::BackendFailed(msg));
        }
        ComTaskRegister::ComUnavailable(_) => {}
    }

    let xml_bytes = encode_utf16le_with_bom(xml);

    let dir = trusted_flowx_data_dir().map_err(|e| {
        AutostartError::BackendFailed(format!("Failed to resolve FlowX data directory: {e}"))
    })?;
    let (parent_dir, parent_final) = ensure_safe_dir_handle(&dir).map_err(|e| {
        AutostartError::BackendFailed(format!(
            "Unsafe FlowX data directory '{}': {e}",
            dir.display()
        ))
    })?;

    let mut created: Option<(String, PathBuf, std::fs::File)> = None;
    let mut last_err: Option<io::Error> = None;
    for _ in 0..8 {
        let seq = BG_TOKEN_SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let file_name = format!(
            ".autostart-task-{}-{}-{}.xml",
            std::process::id(),
            nonce,
            seq
        );
        let candidate = dir.join(&file_name);
        match open_safe_file_relative(
            &parent_dir,
            &parent_final,
            &file_name,
            OpenSafeFileMode::CreateNew,
        ) {
            Ok(f) => {
                created = Some((file_name, candidate, f));
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
                continue;
            }
            Err(e) => {
                last_err = Some(e);
                break;
            }
        }
    }
    let (tmp_name, tmp_xml, mut tmp_file) = created.ok_or_else(|| {
        AutostartError::BackendFailed(format!(
            "Failed to create exclusive temporary scheduled task XML in '{}': {}",
            dir.display(),
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "file collision".to_string())
        ))
    })?;
    struct TempFileGuard {
        parent_dir: std::fs::File,
        parent_final: String,
        file_name: String,
    }
    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            let _ = delete_verified_file_by_handle_relative(
                &self.parent_dir,
                &self.parent_final,
                &self.file_name,
            );
        }
    }
    let _guard = TempFileGuard {
        parent_dir,
        parent_final,
        file_name: tmp_name,
    };

    tmp_file
        .write_all(&xml_bytes)
        .and_then(|()| tmp_file.flush())
        .map_err(|e| {
            AutostartError::BackendFailed(format!(
                "Failed to write temporary scheduled task XML '{}': {e}",
                tmp_xml.display()
            ))
        })?;
    drop(tmp_file);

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
    } else if !is_process_elevated() || looks_like_access_denied(&out.stderr) {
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

pub struct WindowsAutostartBackend;

impl AutostartBackend for WindowsAutostartBackend {
    fn query_state(&self) -> Result<RawAutostartState, AutostartError> {
        let is_elevated = is_process_elevated();
        let is_low_integrity = is_low_integrity_process();

        let reg = AdvapiReg::load()?;
        let (run_command, run_value_exists) =
            reg.query_string_value_with_presence(RUN_SUBKEY, AUTOSTART_RUN_VALUE_NAME)?;
        let run_startup_approved =
            reg.query_binary_value(STARTUP_APPROVED_SUBKEY, AUTOSTART_RUN_VALUE_NAME)?;

        // 优先经由 Win32 Task Scheduler 2.0 COM 获取结构化 HRESULT（语言无关且无需派生子进程）；
        // 仅在 COM 初始化失败时回退至 schtasks.exe，且未知错误严格 fail-closed 保留 task_query_warning。
        let (task_xml, task_query_warning) = match query_task_via_com(AUTOSTART_TASK_NAME) {
            ComTaskQuery::Found(xml) => {
                if xml.contains("<Task") {
                    (Some(xml), None)
                } else {
                    (
                        None,
                        Some(
                            "Scheduled task \\FlowX\\AutoStart returned unexpected XML payload."
                                .to_string(),
                        ),
                    )
                }
            }
            ComTaskQuery::NotFound => (None, None),
            ComTaskQuery::AccessDenied => (
                None,
                Some(
                    "Unable to inspect scheduled task \\FlowX\\AutoStart without Administrator privileges (HRESULT 0x80070005)."
                        .to_string(),
                ),
            ),
            ComTaskQuery::Error(com_err) => {
                match run_schtasks_bounded(&["/Query", "/TN", AUTOSTART_TASK_NAME, "/XML"]) {
                    Ok(out) if out.success => {
                        let decoded = decode_windows_xml_bytes(&out.stdout);
                        if decoded.contains("<Task") {
                            (Some(decoded), None)
                        } else {
                            (
                                None,
                                Some(format!(
                                    "Scheduled task inspection returned unexpected XML after COM fallback ({com_err})."
                                )),
                            )
                        }
                    }
                    Ok(out) => match classify_schtasks_error(&out.stderr) {
                        SchtasksErrorKind::NotFound => (None, None),
                        SchtasksErrorKind::AccessDenied => (
                            None,
                            Some(
                                "Unable to inspect scheduled task \\FlowX\\AutoStart without Administrator privileges."
                                    .to_string(),
                            ),
                        ),
                        SchtasksErrorKind::Unknown => (
                            None,
                            Some(format!(
                                "Unable to verify scheduled task \\FlowX\\AutoStart (COM: {com_err}; schtasks exit={:?}).",
                                out.exit_code
                            )),
                        ),
                    },
                    Err(e) => (
                        None,
                        Some(format!(
                            "Scheduled task inspection failed (COM: {com_err}; schtasks: {e})."
                        )),
                    ),
                }
            }
        };

        Ok(RawAutostartState {
            run_command,
            run_value_exists,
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
        register_elevated_task_xml(&xml, Some(&user_sid))
    }

    fn restore_elevated_task_xml(&self, raw_xml: &str) -> Result<(), AutostartError> {
        // 原样回滚不强制覆盖当前用户 SID 与交互登录类型，完全按原 XML 内 <Principals> 恢复
        register_elevated_task_xml(raw_xml, None)
    }

    fn remove_elevated_task(&self) -> Result<(), AutostartError> {
        let out = run_schtasks_bounded(&["/Delete", "/TN", AUTOSTART_TASK_NAME, "/F"])?;
        if out.success {
            return Ok(());
        }
        let err_kind = classify_schtasks_error(&out.stderr);
        if err_kind == SchtasksErrorKind::AccessDenied {
            return Err(AutostartError::RequiresAdmin(
                "Administrator privileges are required to remove the elevated Windows scheduled task (\\FlowX\\AutoStart)."
                    .to_string(),
            ));
        }

        // 严禁把未知失败或非中英文拒绝访问误判为“任务不存在”：
        // 必须经由 COM 结构化 HRESULT（0x80070002/0x80070003）或明确 NotFound 才幂等返回 Ok(())。
        match query_task_via_com(AUTOSTART_TASK_NAME) {
            ComTaskQuery::NotFound => Ok(()),
            ComTaskQuery::AccessDenied => Err(AutostartError::RequiresAdmin(
                "Administrator privileges are required to remove the elevated Windows scheduled task (\\FlowX\\AutoStart) (HRESULT 0x80070005)."
                    .to_string(),
            )),
            ComTaskQuery::Found(_) => {
                if !is_process_elevated() {
                    return Err(AutostartError::RequiresAdmin(
                        "Administrator privileges are required to remove the elevated Windows scheduled task (\\FlowX\\AutoStart)."
                            .to_string(),
                    ));
                }
                let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
                Err(AutostartError::BackendFailed(format!(
                    "schtasks /Delete failed while task still exists (exit={:?}): {}",
                    out.exit_code, msg
                )))
            }
            ComTaskQuery::Error(com_err) => {
                if err_kind == SchtasksErrorKind::NotFound {
                    return Ok(());
                }
                let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
                Err(AutostartError::BackendFailed(format!(
                    "schtasks /Delete failed (exit={:?}: {}; COM verify: {})",
                    out.exit_code, msg, com_err
                )))
            }
        }
    }
}

// =============================================================================
// 后台静默启动就绪握手与有界大小轮转日志
// =============================================================================

const BG_READY_ADDR_ENV: &str = "FLOWX_BG_READY_ADDR";
const BG_READY_TOKEN_ENV: &str = "FLOWX_BG_READY_TOKEN";
const BG_READY_TIMEOUT: Duration = Duration::from_secs(15);
const BG_READY_REPLACE_PID_TIMEOUT: Duration = Duration::from_secs(30);
const BG_HANDSHAKE_MAX_BYTES: usize = 4096;

/// 后台静默日志文件单文件上限（16 MiB；加上 `.prev` 历史文件总占用不超过 ~32 MiB）
pub const MAX_BACKGROUND_LOG_BYTES: u64 = 16 * 1024 * 1024;

static BG_TOKEN_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_background_ready_token() -> String {
    let seq = BG_TOKEN_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}-{}-{}", std::process::id(), nanos, seq)
}

/// 后台子进程向父启动器回传就绪或失败原因的一次性握手通知器
pub struct BackgroundReadyNotifier {
    target: Option<(String, String)>,
    sent: bool,
}

impl BackgroundReadyNotifier {
    pub fn from_env() -> Self {
        let addr = std::env::var(BG_READY_ADDR_ENV)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let token = std::env::var(BG_READY_TOKEN_ENV)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Self {
            target: addr.zip(token),
            sent: false,
        }
    }

    pub fn mark_ready(&mut self) {
        if self.sent {
            return;
        }
        self.sent = true;
        if let Some((ref addr, ref token)) = self.target {
            send_background_handshake_line(addr, &format!("OK {token}\n"));
        }
    }

    pub fn mark_failed(&mut self, err_msg: &str) {
        if self.sent {
            return;
        }
        self.sent = true;
        if let Some((ref addr, ref token)) = self.target {
            let clean: String = err_msg
                .chars()
                .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
                .take(2048)
                .collect();
            send_background_handshake_line(addr, &format!("ERR {token} {clean}\n"));
        }
    }
}

impl Drop for BackgroundReadyNotifier {
    fn drop(&mut self) {
        if !self.sent {
            self.mark_failed("FlowX background worker exited before becoming ready");
        }
    }
}

fn send_background_handshake_line(addr: &str, line: &str) {
    let Ok(sock_addr) = addr.parse() else {
        return;
    };
    if let Ok(mut stream) = TcpStream::connect_timeout(&sock_addr, Duration::from_secs(2)) {
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
        let _ = stream.write_all(line.as_bytes());
        let _ = stream.flush();
    }
}

enum HandshakePoll {
    Pending,
    Ready,
    Failed(String),
}

fn poll_handshake_listener(listener: &TcpListener, token: &str) -> HandshakePoll {
    let ok_prefix = format!("OK {token}");
    let err_prefix = format!("ERR {token} ");
    loop {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                let mut buf = [0u8; BG_HANDSHAKE_MAX_BYTES];
                let mut total = 0usize;
                while total < buf.len() {
                    match stream.read(&mut buf[total..]) {
                        Ok(0) => break,
                        Ok(n) => {
                            total += n;
                            if buf[..total].contains(&b'\n') {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let raw = String::from_utf8_lossy(&buf[..total]);
                let line = raw.lines().next().unwrap_or("").trim();
                if line == ok_prefix {
                    return HandshakePoll::Ready;
                }
                if let Some(msg) = line.strip_prefix(&err_prefix) {
                    let trimmed = msg.trim();
                    return HandshakePoll::Failed(if trimmed.is_empty() {
                        "FlowX background worker failed to start".to_string()
                    } else {
                        trimmed.to_string()
                    });
                }
                // 忽略 token 不匹配的杂散连接，继续检查下一个排队连接
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return HandshakePoll::Pending,
            Err(_) => return HandshakePoll::Pending,
        }
    }
}

fn build_child_unicode_env_block(extra: &[(&str, &str)]) -> Vec<u16> {
    let mut entries: Vec<(Vec<u16>, Vec<u16>)> = Vec::new();
    for (k, v) in std::env::vars_os() {
        let k_lossy = k.to_string_lossy();
        if extra.iter().any(|(ek, _)| k_lossy.eq_ignore_ascii_case(ek)) {
            continue;
        }
        entries.push((k.encode_wide().collect(), v.encode_wide().collect()));
    }
    for (ek, ev) in extra {
        entries.push((ek.encode_utf16().collect(), ev.encode_utf16().collect()));
    }
    entries.sort_by(|(a, _), (b, _)| {
        let au: Vec<u16> = a
            .iter()
            .map(|&c| {
                if (b'a' as u16..=b'z' as u16).contains(&c) {
                    c - 32
                } else {
                    c
                }
            })
            .collect();
        let bu: Vec<u16> = b
            .iter()
            .map(|&c| {
                if (b'a' as u16..=b'z' as u16).contains(&c) {
                    c - 32
                } else {
                    c
                }
            })
            .collect();
        au.cmp(&bu)
    });

    let mut block: Vec<u16> = Vec::new();
    for (k, v) in entries {
        if k.is_empty() || k.contains(&0) || v.contains(&0) {
            continue;
        }
        block.extend_from_slice(&k);
        block.push(b'=' as u16);
        block.extend_from_slice(&v);
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

fn wait_for_background_handshake(
    listener: &TcpListener,
    child_process: HANDLE,
    token: &str,
    timeout: Duration,
) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        match poll_handshake_listener(listener, token) {
            HandshakePoll::Ready => return Ok(()),
            HandshakePoll::Failed(msg) => return Err(io::Error::other(msg)),
            HandshakePoll::Pending => {}
        }

        if unsafe { WaitForSingleObject(child_process, 0) } == WAIT_OBJECT_0 {
            let mut exit_code: u32 = 1;
            unsafe {
                let _ = GetExitCodeProcess(child_process, &mut exit_code);
            }
            // 进程刚退出前可能已经写入了握手结果，退出后再排空一次监听队列避免竞态丢报错
            match poll_handshake_listener(listener, token) {
                HandshakePoll::Ready => return Ok(()),
                HandshakePoll::Failed(msg) => return Err(io::Error::other(msg)),
                HandshakePoll::Pending => {
                    return Err(io::Error::other(format!(
                        "FlowX background worker exited before becoming ready (exit code: {exit_code})"
                    )));
                }
            }
        }

        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "Timed out after {}s waiting for FlowX background worker to become ready",
                    timeout.as_secs()
                ),
            ));
        }

        std::thread::sleep(Duration::from_millis(25));
    }
}

pub(crate) fn build_background_worker_args(raw_args: &[String]) -> (Vec<String>, bool) {
    let mut child_args: Vec<String> = Vec::with_capacity(raw_args.len() + 1);
    let mut trailing_after_dd: Vec<String> = Vec::new();
    let mut saw_background = false;
    let mut has_replace_pid = false;
    let mut idx = if raw_args.is_empty() { 0 } else { 1 };

    while idx < raw_args.len() {
        let arg = &raw_args[idx];
        if arg == "--" {
            trailing_after_dd.extend(raw_args[idx + 1..].iter().cloned());
            break;
        }
        if arg == "--config" || arg == "--data-dir" {
            child_args.push(arg.clone());
            if let Some(val) = raw_args.get(idx + 1) {
                child_args.push(val.clone());
            }
            idx += 2;
            continue;
        }
        if arg == "--replace-pid" {
            has_replace_pid = true;
            child_args.push(arg.clone());
            if let Some(val) = raw_args.get(idx + 1) {
                child_args.push(val.clone());
            }
            idx += 2;
            continue;
        }
        if arg.starts_with("--replace-pid=") {
            has_replace_pid = true;
            child_args.push(arg.clone());
            idx += 1;
            continue;
        }
        if arg == "--background" {
            if !saw_background {
                child_args.push("--background-worker".to_string());
                saw_background = true;
            }
            idx += 1;
            continue;
        }
        if arg == "--background-worker" || arg == "--no-background" {
            idx += 1;
            continue;
        }
        child_args.push(arg.clone());
        idx += 1;
    }
    if !saw_background {
        child_args.push("--background-worker".to_string());
    }
    if !trailing_after_dd.is_empty() {
        child_args.push("--".to_string());
        child_args.extend(trailing_after_dd);
    }
    (child_args, has_replace_pid)
}

/// 引导进程调用：以 `CreateProcessW(bInheritHandles = FALSE, CREATE_NO_WINDOW)` 派生内部 `--background-worker`
/// 守护进程，彻底避免子进程继承调用方 stdout/stderr 管道句柄导致脚本/CI 捕获输出永久卡死，
/// 并等待子进程完成端口绑定与服务就绪（或快速传回启动失败原因与非零退出码）。
pub fn spawn_background_worker(raw_args: &[String]) -> io::Result<()> {
    let exe_path = std::env::current_exe()?;
    let (child_args, has_replace_pid) = build_background_worker_args(raw_args);

    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let ready_addr = listener.local_addr()?.to_string();
    let token = next_background_ready_token();

    let exe_str = exe_path.to_string_lossy();
    let mut cmd_line = quote_windows_arg(&exe_str);
    for a in &child_args {
        cmd_line.push(' ');
        cmd_line.push_str(&quote_windows_arg(a));
    }
    let exe_w = to_wide_null(&exe_str);
    let mut cmd_line_w = to_wide_null(&cmd_line);
    let env_block = build_child_unicode_env_block(&[
        (BG_READY_ADDR_ENV, &ready_addr),
        (BG_READY_TOKEN_ENV, &token),
    ]);

    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    let ok = unsafe {
        CreateProcessW(
            exe_w.as_ptr(),
            cmd_line_w.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0, // bInheritHandles = FALSE：绝不继承父进程的任何管道/套接字句柄
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            env_block.as_ptr().cast::<c_void>(),
            std::ptr::null(),
            &si,
            &mut pi,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }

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
    let _thread_guard = HandleGuard(pi.hThread);
    let _proc_guard = HandleGuard(pi.hProcess);

    let timeout = if has_replace_pid {
        BG_READY_REPLACE_PID_TIMEOUT
    } else {
        BG_READY_TIMEOUT
    };
    wait_for_background_handshake(&listener, pi.hProcess, &token, timeout)
}

fn is_security_policy_err(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::PermissionDenied && err.raw_os_error().is_none()
}

/// 基于已打开且持有 `FILE_LIST_DIRECTORY` 的已验父目录句柄直接枚举子项名称（`ntdll!NtQueryDirectoryFile`），
/// 全程不经路径重开父目录，彻底闭合 `read_dir` 的父级替换 TOCTOU 窗口。
fn list_dir_names_by_handle(parent_dir: &std::fs::File) -> io::Result<Vec<String>> {
    let api = load_ntdll_file_api()
        .ok_or_else(|| io::Error::other("ntdll.dll NtQueryDirectoryFile unavailable"))?;
    let mut buf = vec![0u64; 1024];
    let buf_bytes = buf.len() * std::mem::size_of::<u64>();
    let mut names = Vec::new();
    let mut restart_scan: u8 = 1;
    let hdr_size = std::mem::size_of::<FileNamesInfoHeader>();

    loop {
        let mut iosb = IoStatusBlock {
            status_or_pointer: 0,
            information: 0,
        };
        let status = unsafe {
            (api.nt_query_directory_file)(
                parent_dir.as_raw_handle() as HANDLE,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut iosb,
                buf.as_mut_ptr().cast::<c_void>(),
                buf_bytes as u32,
                NT_FILE_NAMES_INFORMATION_CLASS,
                0,
                std::ptr::null(),
                restart_scan,
            )
        };
        restart_scan = 0;
        if status == STATUS_NO_MORE_FILES || status == STATUS_NO_SUCH_FILE {
            break;
        }
        if status < 0 {
            return Err(ntstatus_to_io_error(api, status));
        }
        let valid_bytes = iosb.information.min(buf_bytes);
        if valid_bytes < hdr_size {
            break;
        }
        let base = buf.as_ptr().cast::<u8>();
        let mut offset = 0usize;
        while offset
            .checked_add(hdr_size)
            .is_some_and(|end| end <= valid_bytes)
        {
            let hdr =
                unsafe { std::ptr::read_unaligned(base.add(offset).cast::<FileNamesInfoHeader>()) };
            let name_bytes = hdr.file_name_length as usize;
            if name_bytes.is_multiple_of(2)
                && offset
                    .checked_add(hdr_size)
                    .and_then(|start| start.checked_add(name_bytes))
                    .is_some_and(|end| end <= valid_bytes)
            {
                let units = name_bytes / 2;
                let mut wide = Vec::with_capacity(units);
                let name_ptr = unsafe { base.add(offset + hdr_size).cast::<u16>() };
                for i in 0..units {
                    wide.push(unsafe { std::ptr::read_unaligned(name_ptr.add(i)) });
                }
                if let Ok(s) = String::from_utf16(&wide)
                    && !s.is_empty()
                    && s != "."
                    && s != ".."
                {
                    names.push(s);
                }
            }
            if hdr.next_entry_offset == 0 {
                break;
            }
            let Some(next) = offset.checked_add(hdr.next_entry_offset as usize) else {
                break;
            };
            if next <= offset || next >= valid_bytes {
                break;
            }
            offset = next;
        }
    }
    Ok(names)
}

/// 基于已验父目录句柄核验潜在目标子项（若已存在）绝非重解析点或目录。
fn ensure_child_not_reparse_relative(
    parent_dir: &std::fs::File,
    parent_final: &str,
    child_name: &str,
) -> io::Result<()> {
    validate_single_child_segment(child_name)?;
    let api = load_ntdll_file_api()
        .ok_or_else(|| io::Error::other("ntdll.dll NtCreateFile unavailable"))?;
    let mut name_wide: Vec<u16> = child_name.encode_utf16().collect();
    let byte_len = u16::try_from(name_wide.len().saturating_mul(2))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "child name too long"))?;
    let ustr = UnicodeString {
        length: byte_len,
        maximum_length: byte_len,
        buffer: name_wide.as_mut_ptr(),
    };
    let oa = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: parent_dir.as_raw_handle() as HANDLE,
        object_name: &ustr,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: std::ptr::null_mut(),
        security_quality_of_service: std::ptr::null_mut(),
    };
    let mut handle: HANDLE = std::ptr::null_mut();
    let mut iosb = IoStatusBlock {
        status_or_pointer: 0,
        information: 0,
    };
    let status = unsafe {
        (api.nt_create_file)(
            &mut handle,
            FILE_READ_ATTRIBUTES | SYNCHRONIZE_ACCESS,
            &oa,
            &mut iosb,
            std::ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_ALL,
            FILE_OPEN,
            FILE_SYNCHRONOUS_IO_NONALERT | NT_FILE_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
            0,
        )
    };
    if status == STATUS_OBJECT_NAME_NOT_FOUND {
        return Ok(());
    }
    if status < 0 || handle.is_null() {
        return Err(ntstatus_to_io_error(api, status));
    }
    let _guard = unsafe { std::fs::File::from_raw_handle(handle as _) };
    let info = query_handle_file_info(handle)?;
    if info.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "Refusing to access Windows reparse point '{}\\{}'",
                parent_final.trim_end_matches('\\'),
                child_name
            ),
        ));
    }
    if info.file_attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "Refusing file target occupied by directory '{}\\{}'",
                parent_final.trim_end_matches('\\'),
                child_name
            ),
        ));
    }
    Ok(())
}

/// 基于已校验的父目录句柄执行相对 `NtCreateFile(NT_FILE_OPEN_REPARSE_POINT)` + `DELETE | FILE_READ_ATTRIBUTES` 打开子文件，
/// 原子校验其非重解析点、非目录、且内核最终路径严格位于 `parent_final` 之下；
/// 不传 `FILE_NON_DIRECTORY_FILE` 以便对目录或目录联接占位稳定返回安全策略 `PermissionDenied` 而非 OS 拒绝码。
fn open_verified_delete_handle_relative(
    parent_dir: &std::fs::File,
    parent_final: &str,
    child_name: &str,
) -> io::Result<std::fs::File> {
    validate_single_child_segment(child_name)?;
    let api = load_ntdll_file_api()
        .ok_or_else(|| io::Error::other("ntdll.dll NtCreateFile unavailable"))?;

    let mut name_wide: Vec<u16> = child_name.encode_utf16().collect();
    let byte_len = u16::try_from(name_wide.len().saturating_mul(2))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "file name too long"))?;
    let ustr = UnicodeString {
        length: byte_len,
        maximum_length: byte_len,
        buffer: name_wide.as_mut_ptr(),
    };
    let oa = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: parent_dir.as_raw_handle() as HANDLE,
        object_name: &ustr,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: std::ptr::null_mut(),
        security_quality_of_service: std::ptr::null_mut(),
    };
    let mut handle: HANDLE = std::ptr::null_mut();
    let mut iosb = IoStatusBlock {
        status_or_pointer: 0,
        information: 0,
    };
    let status = unsafe {
        (api.nt_create_file)(
            &mut handle,
            DELETE_ACCESS | FILE_READ_ATTRIBUTES | SYNCHRONIZE_ACCESS,
            &oa,
            &mut iosb,
            std::ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_ALL,
            FILE_OPEN,
            FILE_SYNCHRONOUS_IO_NONALERT | NT_FILE_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
            0,
        )
    };
    if status < 0 || handle.is_null() {
        return Err(ntstatus_to_io_error(api, status));
    }
    let file = unsafe { std::fs::File::from_raw_handle(handle as _) };
    let info = query_handle_file_info(handle)?;
    if info.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "Refusing handle operation on Windows reparse point '{}\\{}'",
                parent_final.trim_end_matches('\\'),
                child_name
            ),
        ));
    }
    if info.file_attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "Refusing file handle operation on directory '{}\\{}'",
                parent_final.trim_end_matches('\\'),
                child_name
            ),
        ));
    }
    let actual_final = query_handle_final_path(handle)?;
    if !is_direct_child_final_path(parent_final, &actual_final) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "File handle final path '{}' escaped expected parent '{}'",
                actual_final, parent_final
            ),
        ));
    }
    Ok(file)
}

/// 基于已校验的父目录句柄执行内核级相对重命名（`ntdll!NtSetInformationFile(FileRenameInformation)`，
/// `RootDirectory = parent_dir` + 裸目标文件名、`ReplaceIfExists = 0`），彻底消除源与目标的父级路径重走 TOCTOU。
fn rename_verified_file_by_handle_relative(
    parent_dir: &std::fs::File,
    parent_final: &str,
    src_name: &str,
    new_file_name: &str,
) -> io::Result<()> {
    validate_single_child_segment(src_name)?;
    validate_single_child_segment(new_file_name)?;
    let file = open_verified_delete_handle_relative(parent_dir, parent_final, src_name)?;
    let api = load_ntdll_file_api()
        .ok_or_else(|| io::Error::other("ntdll.dll NtSetInformationFile unavailable"))?;

    let name_wide: Vec<u16> = new_file_name.encode_utf16().collect();
    let name_byte_len = u32::try_from(name_wide.len().saturating_mul(2))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "target file name too long"))?;
    let name_offset = std::mem::offset_of!(FileRenameInfoPrefix, first_char);
    let total_bytes = name_offset
        .checked_add(name_wide.len().checked_mul(2).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "target file name too long")
        })?)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "rename buffer overflow"))?
        .max(std::mem::size_of::<FileRenameInfoPrefix>());
    let total_bytes_u32 = u32::try_from(total_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "rename buffer too large"))?;
    let mut words = vec![0u64; total_bytes.div_ceil(std::mem::size_of::<u64>())];
    let buf_bytes = words.as_mut_ptr().cast::<u8>();
    let mut iosb = IoStatusBlock {
        status_or_pointer: 0,
        information: 0,
    };
    unsafe {
        let prefix = buf_bytes.cast::<FileRenameInfoPrefix>();
        (*prefix).replace_if_exists = 0;
        (*prefix).root_directory = parent_dir.as_raw_handle() as HANDLE;
        (*prefix).file_name_length = name_byte_len;
        let dst_u16 = buf_bytes.add(name_offset).cast::<u16>();
        std::ptr::copy_nonoverlapping(name_wide.as_ptr(), dst_u16, name_wide.len());
        let status = (api.nt_set_information_file)(
            file.as_raw_handle() as HANDLE,
            &mut iosb,
            buf_bytes.cast::<c_void>(),
            total_bytes_u32,
            NT_FILE_RENAME_INFORMATION_CLASS,
        );
        if status < 0 {
            return Err(ntstatus_to_io_error(api, status));
        }
    }
    Ok(())
}

/// 基于已校验的父目录句柄相对打开并标记删除（`ntdll!NtSetInformationFile(FileDispositionInformation)`），
/// 消除路径重走 TOCTOU 且永不跟随重解析点或删除目录。
fn delete_verified_file_by_handle_relative(
    parent_dir: &std::fs::File,
    parent_final: &str,
    child_name: &str,
) -> io::Result<()> {
    let file = open_verified_delete_handle_relative(parent_dir, parent_final, child_name)?;
    let api = load_ntdll_file_api()
        .ok_or_else(|| io::Error::other("ntdll.dll NtSetInformationFile unavailable"))?;
    let disp = FileDispositionInfo { delete_file: 1 };
    let mut iosb = IoStatusBlock {
        status_or_pointer: 0,
        information: 0,
    };
    let status = unsafe {
        (api.nt_set_information_file)(
            file.as_raw_handle() as HANDLE,
            &mut iosb,
            (&disp as *const FileDispositionInfo).cast::<c_void>(),
            std::mem::size_of::<FileDispositionInfo>() as u32,
            NT_FILE_DISPOSITION_INFORMATION_CLASS,
        )
    };
    if status < 0 {
        return Err(ntstatus_to_io_error(api, status));
    }
    Ok(())
}

/// 两阶段安全轮转日志：全程持有已校验的父目录句柄，通过 `NtQueryDirectoryFile` 枚举残留、
/// 父句柄相对 `NtCreateFile` 打开并经 `NtSetInformationFile(FileRenameInformation, RootDirectory = parent_dir)` 重命名/删除，
/// 先将 `flowx.log` 移至唯一临时名，再安全替换 `flowx.log.prev`；
/// 若外部日志查看器无 `FILE_SHARE_DELETE` 锁住 `flowx.log` 或 `flowx.log.prev`，绝不提前破坏已有 `.prev` 历史日志。
fn safe_rotate_log_files(log_path: &Path, prev_path: &Path) -> io::Result<bool> {
    let abs_log = validate_clean_local_path(log_path)?;
    let abs_prev = validate_clean_local_path(prev_path)?;
    let parent = abs_log.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Log path '{}' has no parent directory", log_path.display()),
        )
    })?;
    if abs_prev.parent() != Some(parent) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Log path '{}' and prev path '{}' must share the same parent directory",
                log_path.display(),
                prev_path.display()
            ),
        ));
    }
    let log_name = abs_log
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Invalid log file name"))?;
    let prev_name = abs_prev
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Invalid prev log file name"))?;
    validate_single_child_segment(log_name)?;
    validate_single_child_segment(prev_name)?;

    // 从卷根沿句柄校验全部祖先并全程持有已验证的父目录句柄（带 FILE_LIST_DIRECTORY）
    let (parent_dir, parent_final) =
        ensure_safe_dir_handle_with_access(parent, FILE_LIST_DIRECTORY)?;

    // 基于已验 parent_dir 句柄原子核验 log_name 与 prev_name 绝非重解析点或目录（即使 flowx.log 尚不存在）
    ensure_child_not_reparse_relative(&parent_dir, &parent_final, log_name)?;
    ensure_child_not_reparse_relative(&parent_dir, &parent_final, prev_name)?;

    // 尽力清理历史残留的 rotating / prev.bak 临时文件（直接基于已验 parent_dir 句柄枚举与相对删除，不静默吞掉目录枚举失败）；
    // 若遇目录/重解析点占位必须立刻上抛安全策略错误，若旧 .bak 处于 STATUS_DELETE_PENDING（外部带 FILE_SHARE_DELETE 查看器未关闭）
    // 则跳过该旧名并继续使用本次唯一临时名，避免单次删除挂起锁死后续全部轮转。
    let entry_names = list_dir_names_by_handle(&parent_dir)?;
    for name_str in entry_names {
        if name_str == "flowx.log.rotating"
            || name_str.starts_with("flowx.log.rotating.")
            || name_str == "flowx.log.prev.bak"
            || name_str.starts_with("flowx.log.prev.bak.")
        {
            match delete_verified_file_by_handle_relative(&parent_dir, &parent_final, &name_str) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) if is_security_policy_err(&e) => return Err(e),
                Err(_) => {}
            }
        }
    }

    let seq = BG_TOKEN_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let staged_name = format!("flowx.log.rotating.{pid}.{seq}");
    let bak_name = format!("flowx.log.prev.bak.{pid}.{seq}");
    ensure_child_not_reparse_relative(&parent_dir, &parent_final, &staged_name)?;
    ensure_child_not_reparse_relative(&parent_dir, &parent_final, &bak_name)?;

    // 阶段 1：通过已验证父句柄相对重命名独占移走当前 flowx.log；若因查看器占用失败则直接返回，完全不碰 .prev
    match rename_verified_file_by_handle_relative(
        &parent_dir,
        &parent_final,
        log_name,
        &staged_name,
    ) {
        Ok(()) => {}
        Err(e) if is_security_policy_err(&e) => return Err(e),
        Err(_) => return Ok(false),
    }

    // 阶段 2：将已有 .prev 移到唯一 .prev.bak.<pid>.<seq>，再把 staged 升级为 .prev；任何一步失败均无损回滚
    let moved_prev = match rename_verified_file_by_handle_relative(
        &parent_dir,
        &parent_final,
        prev_name,
        &bak_name,
    ) {
        Ok(()) => true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) if is_security_policy_err(&e) => {
            let _ = rename_verified_file_by_handle_relative(
                &parent_dir,
                &parent_final,
                &staged_name,
                log_name,
            );
            return Err(e);
        }
        Err(_) => {
            let _ = rename_verified_file_by_handle_relative(
                &parent_dir,
                &parent_final,
                &staged_name,
                log_name,
            );
            return Ok(false);
        }
    };

    if let Err(e) =
        rename_verified_file_by_handle_relative(&parent_dir, &parent_final, &staged_name, prev_name)
    {
        if moved_prev {
            let _ = rename_verified_file_by_handle_relative(
                &parent_dir,
                &parent_final,
                &bak_name,
                prev_name,
            );
        }
        let _ = rename_verified_file_by_handle_relative(
            &parent_dir,
            &parent_final,
            &staged_name,
            log_name,
        );
        if is_security_policy_err(&e) {
            return Err(e);
        }
        return Ok(false);
    }

    if moved_prev {
        let _ = delete_verified_file_by_handle_relative(&parent_dir, &parent_final, &bak_name);
    }
    Ok(true)
}

const ROTATE_RETRY_BACKOFF: Duration = Duration::from_secs(5);
const UNROTATED_CAP_MULTIPLIER: u64 = 4;

/// 运行期有界大小轮转日志文件写入器：单文件超过 `max_bytes` 时关闭句柄、安全滚动 `flowx.log.prev` 并重建 `flowx.log`，
/// 防止后台常驻进程长期运行撑爆系统盘；外部查看器占锁导致无法归档时绝不截断未备份的当前日志，而是降级追加并退避重试轮转，
/// 同时对只读独占锁执行重开退避、对长期无法轮转的文件施加 `4 * max_bytes` 硬上限。
pub struct RotatingLogFile {
    log_path: PathBuf,
    prev_path: PathBuf,
    file: Option<std::fs::File>,
    current_bytes: u64,
    max_bytes: u64,
    max_unrotated_bytes: u64,
    rotate_retry_backoff: Duration,
    next_rotate_retry_at: Option<Instant>,
    next_reopen_retry_at: Option<Instant>,
}

impl RotatingLogFile {
    pub fn open_in_dir(log_dir: &Path, max_bytes: u64) -> io::Result<(Self, PathBuf)> {
        Self::open_in_dir_with_backoff(log_dir, max_bytes, ROTATE_RETRY_BACKOFF)
    }

    fn open_in_dir_with_backoff(
        log_dir: &Path,
        max_bytes: u64,
        rotate_retry_backoff: Duration,
    ) -> io::Result<(Self, PathBuf)> {
        ensure_safe_dir(log_dir)?;
        let log_path = log_dir.join("flowx.log");
        let prev_path = log_dir.join("flowx.log.prev");
        let rotated = safe_rotate_log_files(&log_path, &prev_path)?;
        let (file, current_bytes, next_rotate_retry_at) = if rotated || !log_path.exists() {
            let (f, bytes) = Self::open_fresh_file(&log_path)?;
            (f, bytes, None)
        } else {
            // 既有 flowx.log 因外部查看器占锁未能归档到 .prev：严禁截断丢失未归档内容，降级追加并退避重试轮转
            let (f, bytes) = Self::open_append_file(&log_path)?;
            (f, bytes, Some(Instant::now() + rotate_retry_backoff))
        };
        let bounded_max = max_bytes.max(1);
        Ok((
            Self {
                log_path: log_path.clone(),
                prev_path,
                file: Some(file),
                current_bytes,
                max_bytes: bounded_max,
                max_unrotated_bytes: bounded_max.saturating_mul(UNROTATED_CAP_MULTIPLIER),
                rotate_retry_backoff,
                next_rotate_retry_at,
                next_reopen_retry_at: None,
            },
            log_path,
        ))
    }

    fn open_fresh_file(log_path: &Path) -> io::Result<(std::fs::File, u64)> {
        let f = open_safe_file(log_path, OpenSafeFileMode::FreshTruncate)?;
        Ok((f, 0))
    }

    fn open_append_file(log_path: &Path) -> io::Result<(std::fs::File, u64)> {
        let f = open_safe_file(log_path, OpenSafeFileMode::Append)?;
        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
        Ok((f, len))
    }

    fn rotate_now(&mut self) -> io::Result<()> {
        if let Some(mut f) = self.file.take() {
            let _ = f.flush();
            drop(f);
        }
        let rotated = safe_rotate_log_files(&self.log_path, &self.prev_path)?;
        if rotated || !self.log_path.exists() {
            let (fresh, bytes) = Self::open_fresh_file(&self.log_path)?;
            self.file = Some(fresh);
            self.current_bytes = bytes;
            self.next_rotate_retry_at = None;
            self.next_reopen_retry_at = None;
        } else {
            // 未成功归档到 .prev：绝不 truncate(true) 清空当前 16MiB 活跃日志，改为追加重开并设置退避冷却期
            let retry_at = Instant::now() + self.rotate_retry_backoff;
            self.next_rotate_retry_at = Some(retry_at);
            match Self::open_append_file(&self.log_path) {
                Ok((appended, bytes)) => {
                    self.file = Some(appended);
                    self.current_bytes = bytes;
                    self.next_reopen_retry_at = None;
                }
                Err(err) => {
                    self.next_reopen_retry_at = Some(retry_at);
                    return Err(err);
                }
            }
        }
        Ok(())
    }
}

impl Write for RotatingLogFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let now = Instant::now();
        let backoff_elapsed = self
            .next_rotate_retry_at
            .is_none_or(|retry_at| now >= retry_at);
        if self.current_bytes > 0
            && self.current_bytes.saturating_add(buf.len() as u64) > self.max_bytes
            && backoff_elapsed
            && let Err(err) = self.rotate_now()
        {
            if is_security_policy_err(&err) || err.kind() == io::ErrorKind::InvalidInput {
                return Err(err);
            }
            let retry_at = Instant::now() + self.rotate_retry_backoff;
            self.next_rotate_retry_at = Some(retry_at);
            if self.file.is_none() {
                self.next_reopen_retry_at = Some(retry_at);
                return Err(err);
            }
        }
        if self.file.is_none() {
            if let Some(reopen_at) = self.next_reopen_retry_at
                && Instant::now() < reopen_at
            {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "background log file temporarily locked; waiting for reopen backoff",
                ));
            }
            match Self::open_append_file(&self.log_path) {
                Ok((reopened, bytes)) => {
                    self.current_bytes = bytes;
                    self.file = Some(reopened);
                    self.next_reopen_retry_at = None;
                }
                Err(err) => {
                    self.next_reopen_retry_at = Some(Instant::now() + self.rotate_retry_backoff);
                    return Err(err);
                }
            }
        }
        if self.next_rotate_retry_at.is_some()
            && self.current_bytes.saturating_add(buf.len() as u64) > self.max_unrotated_bytes
        {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "background log file reached unrotated size cap while locked by external viewer",
            ));
        }
        let f = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("background log file unavailable"))?;
        let n = f.write(buf)?;
        self.current_bytes = self.current_bytes.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(f) = self.file.as_mut() {
            f.flush()?;
        }
        Ok(())
    }
}

/// 异步非阻塞日志通道容量（条数）：热路径仅做无锁 `try_send`，满载时丢弃并计数而不阻塞 Tokio/WinDivert
pub const ASYNC_LOG_CHANNEL_CAPACITY: usize = 2048;
const MAX_SINGLE_LOG_EVENT_BYTES: usize = 256 * 1024;

enum AsyncLogMessage {
    Chunk(Vec<u8>),
    Flush(mpsc::SyncSender<()>),
    Shutdown,
}

/// 轻量级异步日志刷盘句柄：用于优雅停机前等待后台写线程排空缓冲
#[derive(Clone)]
pub struct AsyncLogFlusher {
    tx: mpsc::SyncSender<AsyncLogMessage>,
    shutdown: Arc<AtomicBool>,
}

impl AsyncLogFlusher {
    pub fn flush(&self, timeout: Duration) -> bool {
        if self.shutdown.load(Ordering::Acquire) {
            return false;
        }
        let (ack_tx, ack_rx) = mpsc::sync_channel::<()>(1);
        let deadline = Instant::now() + timeout;
        let mut msg = AsyncLogMessage::Flush(ack_tx);
        loop {
            if self.shutdown.load(Ordering::Acquire) {
                return false;
            }
            match self.tx.try_send(msg) {
                Ok(()) => break,
                Err(mpsc::TrySendError::Full(returned)) => {
                    msg = returned;
                    if Instant::now() >= deadline {
                        return false;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(mpsc::TrySendError::Disconnected(_)) => return false,
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        ack_rx.recv_timeout(remaining).is_ok()
    }
}

/// 单条日志事件写入缓冲器：整条日志格式化完毕 Drop 时原子投递给后台日志线程，杜绝多线程交错乱码与热路径磁盘阻塞
pub struct AsyncLogEventWriter {
    tx: Option<mpsc::SyncSender<AsyncLogMessage>>,
    shutdown: Arc<AtomicBool>,
    dropped: Arc<AtomicU64>,
    buf: Vec<u8>,
}

impl Write for AsyncLogEventWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let remaining = MAX_SINGLE_LOG_EVENT_BYTES.saturating_sub(self.buf.len());
        if remaining > 0 {
            let take = data.len().min(remaining);
            self.buf.extend_from_slice(&data[..take]);
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for AsyncLogEventWriter {
    fn drop(&mut self) {
        if self.buf.is_empty() || self.shutdown.load(Ordering::Acquire) {
            return;
        }
        let Some(ref tx) = self.tx else {
            return;
        };
        let chunk = std::mem::take(&mut self.buf);
        if tx.try_send(AsyncLogMessage::Chunk(chunk)).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// 有界异步非阻塞轮转日志写入器（实现 `tracing_subscriber::fmt::MakeWriter`）
pub struct AsyncRotatingLogWriter {
    tx: Option<mpsc::SyncSender<AsyncLogMessage>>,
    shutdown: Arc<AtomicBool>,
    dropped: Arc<AtomicU64>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl AsyncRotatingLogWriter {
    pub fn from_rotating_file(
        mut rotating: RotatingLogFile,
        capacity: usize,
    ) -> io::Result<(Self, AsyncLogFlusher)> {
        let (tx, rx) = mpsc::sync_channel::<AsyncLogMessage>(capacity.max(1));
        let shutdown = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicU64::new(0));
        let dropped_bg = Arc::clone(&dropped);
        let flusher = AsyncLogFlusher {
            tx: tx.clone(),
            shutdown: Arc::clone(&shutdown),
        };
        let handle = std::thread::Builder::new()
            .name("flowx-bg-logger".to_string())
            .spawn(move || {
                while let Ok(msg) = rx.recv() {
                    match msg {
                        AsyncLogMessage::Chunk(bytes) => {
                            if rotating.write_all(&bytes).is_err() {
                                dropped_bg.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        AsyncLogMessage::Flush(ack) => {
                            let _ = rotating.flush();
                            let _ = ack.send(());
                        }
                        AsyncLogMessage::Shutdown => {
                            // 排空关停指令到达前已在队列中的有界日志块，再刷新落盘退出
                            let mut drained = 0usize;
                            while drained < ASYNC_LOG_CHANNEL_CAPACITY {
                                match rx.try_recv() {
                                    Ok(AsyncLogMessage::Chunk(bytes)) => {
                                        if rotating.write_all(&bytes).is_err() {
                                            dropped_bg.fetch_add(1, Ordering::Relaxed);
                                        }
                                    }
                                    Ok(AsyncLogMessage::Flush(ack)) => {
                                        let _ = rotating.flush();
                                        let _ = ack.send(());
                                    }
                                    Ok(AsyncLogMessage::Shutdown) => {}
                                    Err(_) => break,
                                }
                                drained += 1;
                            }
                            break;
                        }
                    }
                }
                let _ = rotating.flush();
            })?;
        Ok((
            Self {
                tx: Some(tx),
                shutdown,
                dropped,
                thread: Mutex::new(Some(handle)),
            },
            flusher,
        ))
    }

    pub fn open_in_dir(
        log_dir: &Path,
        max_bytes: u64,
    ) -> io::Result<(Self, AsyncLogFlusher, PathBuf)> {
        let (rotating, log_path) = RotatingLogFile::open_in_dir(log_dir, max_bytes)?;
        let (writer, flusher) = Self::from_rotating_file(rotating, ASYNC_LOG_CHANNEL_CAPACITY)?;
        Ok((writer, flusher, log_path))
    }

    pub fn dropped_events(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for AsyncRotatingLogWriter {
    type Writer = AsyncLogEventWriter;

    fn make_writer(&'a self) -> Self::Writer {
        AsyncLogEventWriter {
            tx: self.tx.clone(),
            shutdown: Arc::clone(&self.shutdown),
            dropped: Arc::clone(&self.dropped),
            buf: Vec::with_capacity(256),
        }
    }
}

impl Drop for AsyncRotatingLogWriter {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(tx) = self.tx.take() {
            // 显式通知后台线程排空退出，即使调用方仍持有 AsyncLogFlusher 克隆也绝不死锁
            let _ = tx.send(AsyncLogMessage::Shutdown);
        }
        if let Some(handle) = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = handle.join();
        }
    }
}

/// 为后台静默模式打开同步有界轮转日志文件（`%LOCALAPPDATA%\FlowX\logs\flowx.log`，单文件上限 16 MiB 并保留一份 `flowx.log.prev`）
pub fn open_background_log_file() -> io::Result<(RotatingLogFile, PathBuf)> {
    open_background_log_file_in(None)
}

/// 在指定数据根目录（或默认 `LocalAppData`）下打开后台同步有界轮转日志文件
pub fn open_background_log_file_in(
    data_dir_override: Option<&Path>,
) -> io::Result<(RotatingLogFile, PathBuf)> {
    let log_dir = resolve_flowx_log_dir(data_dir_override)?;
    RotatingLogFile::open_in_dir(&log_dir, MAX_BACKGROUND_LOG_BYTES)
}

/// 为后台静默模式打开异步非阻塞有界轮转日志写入器（独立写线程 + 有界通道，不阻塞 Tokio / WinDivert）
pub fn open_background_log_writer() -> io::Result<(AsyncRotatingLogWriter, AsyncLogFlusher, PathBuf)>
{
    open_background_log_writer_in(None)
}

/// 在指定数据根目录（或默认 `LocalAppData`）下打开异步非阻塞有界轮转日志写入器
pub fn open_background_log_writer_in(
    data_dir_override: Option<&Path>,
) -> io::Result<(AsyncRotatingLogWriter, AsyncLogFlusher, PathBuf)> {
    let log_dir = resolve_flowx_log_dir(data_dir_override)?;
    AsyncRotatingLogWriter::open_in_dir(&log_dir, MAX_BACKGROUND_LOG_BYTES)
}

// =============================================================================
// Windows 注销/关机顶层不可见消息窗口监听器（确保 CREATE_NO_WINDOW 后台模式也能停 WinDivert 与清 DNS）
// =============================================================================

const WM_DESTROY: u32 = 0x0002;
const WM_CLOSE: u32 = 0x0010;
const WM_QUERYENDSESSION: u32 = 0x0011;
const WM_ENDSESSION: u32 = 0x0016;
const WM_NCCREATE: u32 = 0x0081;
const WM_NCDESTROY: u32 = 0x0082;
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
#[cfg(test)]
type SendMessageWFn = unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT;
type PostQuitMessageFn = unsafe extern "system" fn(i32);
type SetWindowLongPtrWFn = unsafe extern "system" fn(HWND, i32, isize) -> isize;
type GetWindowLongPtrWFn = unsafe extern "system" fn(HWND, i32) -> isize;
type IsWindowFn = unsafe extern "system" fn(HWND) -> i32;

/// 进程级 `System32\user32.dll` 符号缓存：永不提前 `FreeLibrary`，彻底消除跨线程 `Drop` 悬空函数指针风险
struct User32Api {
    _module: usize,
    register_class: RegisterClassExWFn,
    unregister_class: UnregisterClassWFn,
    create_window: CreateWindowExWFn,
    destroy_window: DestroyWindowFn,
    def_wnd_proc: DefWindowProcWFn,
    get_message: GetMessageWFn,
    translate_message: TranslateMessageFn,
    dispatch_message: DispatchMessageWFn,
    post_message: PostMessageWFn,
    #[cfg(test)]
    send_message: SendMessageWFn,
    post_quit: PostQuitMessageFn,
    set_long_ptr: SetWindowLongPtrWFn,
    get_long_ptr: GetWindowLongPtrWFn,
    is_window: IsWindowFn,
}

static USER32_API: OnceLock<Option<User32Api>> = OnceLock::new();

fn load_user32_api() -> Option<&'static User32Api> {
    USER32_API
        .get_or_init(|| unsafe {
            let Ok(user32) = load_system32_library("user32.dll") else {
                return None;
            };
            macro_rules! sym {
                ($cstr:expr, $ty:ty) => {{
                    match GetProcAddress(user32, $cstr.as_ptr().cast::<u8>()) {
                        Some(p) => {
                            std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(p)
                        }
                        None => {
                            FreeLibrary(user32);
                            return None;
                        }
                    }
                }};
            }

            Some(User32Api {
                _module: user32 as usize,
                register_class: sym!(c"RegisterClassExW", RegisterClassExWFn),
                unregister_class: sym!(c"UnregisterClassW", UnregisterClassWFn),
                create_window: sym!(c"CreateWindowExW", CreateWindowExWFn),
                destroy_window: sym!(c"DestroyWindow", DestroyWindowFn),
                def_wnd_proc: sym!(c"DefWindowProcW", DefWindowProcWFn),
                get_message: sym!(c"GetMessageW", GetMessageWFn),
                translate_message: sym!(c"TranslateMessage", TranslateMessageFn),
                dispatch_message: sym!(c"DispatchMessageW", DispatchMessageWFn),
                post_message: sym!(c"PostMessageW", PostMessageWFn),
                #[cfg(test)]
                send_message: sym!(c"SendMessageW", SendMessageWFn),
                post_quit: sym!(c"PostQuitMessage", PostQuitMessageFn),
                #[cfg(target_pointer_width = "64")]
                set_long_ptr: sym!(c"SetWindowLongPtrW", SetWindowLongPtrWFn),
                #[cfg(target_pointer_width = "32")]
                set_long_ptr: sym!(c"SetWindowLongW", SetWindowLongPtrWFn),
                #[cfg(target_pointer_width = "64")]
                get_long_ptr: sym!(c"GetWindowLongPtrW", GetWindowLongPtrWFn),
                #[cfg(target_pointer_width = "32")]
                get_long_ptr: sym!(c"GetWindowLongW", GetWindowLongPtrWFn),
                is_window: sym!(c"IsWindow", IsWindowFn),
            })
        })
        .as_ref()
}

/// 窗口所有权通过 `Box::into_raw` 交给 `GWLP_USERDATA`，仅在 `WM_NCDESTROY` 回收；
/// 所有可变通道均经由 `Mutex` 做内部可变访问，杜绝 Win32 同步重入回调时的 `&mut` 别名 UB。
struct EndSessionWindowState {
    notify_tx: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    cleanup_done_rx: Mutex<Option<mpsc::Receiver<()>>>,
    reclaimed: Arc<AtomicBool>,
    window_alive: Arc<AtomicBool>,
}

unsafe extern "system" fn end_session_wnd_proc(
    hwnd: HWND,
    msg: u32,
    w_param: WPARAM,
    l_param: LPARAM,
) -> LRESULT {
    let Some(api) = load_user32_api() else {
        return 0;
    };
    unsafe {
        match msg {
            WM_NCCREATE => {
                let cs = l_param as *const CreateStructW;
                if !cs.is_null() {
                    let state_ptr = (*cs).lp_create_params as *mut EndSessionWindowState;
                    if !state_ptr.is_null() {
                        (api.set_long_ptr)(hwnd, GWLP_USERDATA, state_ptr as isize);
                    }
                }
                (api.def_wnd_proc)(hwnd, msg, w_param, l_param)
            }
            WM_QUERYENDSESSION => {
                // Win32 两阶段关机协议：询问阶段仅同意（返回 1），绝不提前停机，
                // 以防用户在其他应用弹窗中点击“取消关机”导致 FlowX 被误杀断网。
                1
            }
            WM_ENDSESSION => {
                if w_param != 0 {
                    let state_ptr =
                        (api.get_long_ptr)(hwnd, GWLP_USERDATA) as *const EndSessionWindowState;
                    let (notify_tx, cleanup_rx) = if !state_ptr.is_null() {
                        let state = &*state_ptr;
                        let tx = state
                            .notify_tx
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .take();
                        let rx = state
                            .cleanup_done_rx
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .take();
                        (tx, rx)
                    } else {
                        (None, None)
                    };
                    if let Some(tx) = notify_tx {
                        let _ = tx.send(());
                    }
                    // 在 Windows 5s 强制关机阈值内最多等待 4.5s，确保生命周期锁释放、WinDivert 停止与 DNS 刷新完成
                    if let Some(rx) = cleanup_rx {
                        let _ = rx.recv_timeout(Duration::from_millis(4500));
                    }
                }
                0
            }
            WM_CLOSE => {
                // 调用 DestroyWindow 同步重入 WM_DESTROY / WM_NCDESTROY 前不持有任何 state 引用
                (api.destroy_window)(hwnd);
                0
            }
            WM_DESTROY => {
                (api.post_quit)(0);
                0
            }
            WM_NCDESTROY => {
                let state_ptr =
                    (api.get_long_ptr)(hwnd, GWLP_USERDATA) as *mut EndSessionWindowState;
                if !state_ptr.is_null() {
                    (api.set_long_ptr)(hwnd, GWLP_USERDATA, 0);
                    let boxed = Box::from_raw(state_ptr);
                    boxed.window_alive.store(false, Ordering::Release);
                    boxed.reclaimed.store(true, Ordering::Release);
                    drop(boxed);
                }
                (api.def_wnd_proc)(hwnd, msg, w_param, l_param)
            }
            _ => (api.def_wnd_proc)(hwnd, msg, w_param, l_param),
        }
    }
}

/// 后台不可见顶层窗口监听器：捕获 Windows 注销/关机广播（`WM_QUERYENDSESSION` / `WM_ENDSESSION`）
pub struct WindowsEndSessionMonitor {
    hwnd: usize,
    window_alive: Arc<AtomicBool>,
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
        let window_alive = Arc::new(AtomicBool::new(false));

        if is_low_integrity_process() {
            return Self {
                hwnd: 0,
                window_alive,
                notify_rx: None,
                cleanup_done_tx: Some(cleanup_done_tx),
                cleaned_up,
                thread: None,
            };
        }

        let Some(api) = load_user32_api() else {
            return Self {
                hwnd: 0,
                window_alive,
                notify_rx: None,
                cleanup_done_tx: Some(cleanup_done_tx),
                cleaned_up,
                thread: None,
            };
        };

        let aborted = Arc::new(AtomicBool::new(false));
        let aborted_bg = Arc::clone(&aborted);
        let window_alive_bg = Arc::clone(&window_alive);
        let (ready_tx, ready_rx) = mpsc::channel::<Option<usize>>();

        let thread = std::thread::Builder::new()
            .name("flowx-endsession".to_string())
            .spawn(move || unsafe {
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
                if (api.register_class)(&wc) == 0 {
                    let _ = ready_tx.send(None);
                    return;
                }

                let reclaimed = Arc::new(AtomicBool::new(false));
                let raw_state = Box::into_raw(Box::new(EndSessionWindowState {
                    notify_tx: Mutex::new(Some(notify_tx)),
                    cleanup_done_rx: Mutex::new(Some(cleanup_done_rx)),
                    reclaimed: Arc::clone(&reclaimed),
                    window_alive: Arc::clone(&window_alive_bg),
                }));

                let hwnd = (api.create_window)(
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
                    raw_state.cast::<c_void>(),
                );
                if hwnd.is_null() {
                    if !reclaimed.load(Ordering::Acquire) {
                        drop(Box::from_raw(raw_state));
                    }
                    (api.unregister_class)(class_w.as_ptr(), std::ptr::null_mut());
                    let _ = ready_tx.send(None);
                    return;
                }

                window_alive_bg.store(true, Ordering::Release);

                // 若主线程已在等待超时分支放弃，则立刻销毁窗口并退出，杜绝进入 GetMessageW 死锁
                if aborted_bg.load(Ordering::Acquire) || ready_tx.send(Some(hwnd as usize)).is_err()
                {
                    if (api.is_window)(hwnd) != 0 {
                        (api.destroy_window)(hwnd);
                    }
                    window_alive_bg.store(false, Ordering::Release);
                    (api.unregister_class)(class_w.as_ptr(), std::ptr::null_mut());
                    return;
                }

                let mut msg = Msg {
                    hwnd: std::ptr::null_mut(),
                    message: 0,
                    w_param: 0,
                    l_param: 0,
                    time: 0,
                    pt: Point { x: 0, y: 0 },
                };
                while (api.get_message)(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                    (api.translate_message)(&msg);
                    (api.dispatch_message)(&msg);
                }

                // 若因外部 WM_QUIT 或 GetMessageW 返回 -1 退出循环，显式销毁未释放的 HWND，
                // 触发 WM_NCDESTROY 回收堆内存并保证 UnregisterClassW 成功。
                if (api.is_window)(hwnd) != 0 {
                    (api.destroy_window)(hwnd);
                }
                window_alive_bg.store(false, Ordering::Release);
                (api.unregister_class)(class_w.as_ptr(), std::ptr::null_mut());
            });

        match thread {
            Ok(handle) => match ready_rx.recv_timeout(Duration::from_secs(2)) {
                Ok(Some(hwnd)) => Self {
                    hwnd,
                    window_alive,
                    notify_rx: Some(notify_rx),
                    cleanup_done_tx: Some(cleanup_done_tx),
                    cleaned_up,
                    thread: Some(handle),
                },
                Ok(None) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                    let _ = handle.join();
                    Self {
                        hwnd: 0,
                        window_alive,
                        notify_rx: None,
                        cleanup_done_tx: Some(cleanup_done_tx),
                        cleaned_up,
                        thread: None,
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    aborted.store(true, Ordering::Release);
                    match ready_rx.try_recv() {
                        Ok(Some(hwnd)) => {
                            if window_alive.load(Ordering::Acquire) {
                                unsafe {
                                    (api.post_message)(hwnd as HWND, WM_CLOSE, 0, 0);
                                }
                            }
                            let _ = handle.join();
                        }
                        Ok(None) => {
                            let _ = handle.join();
                        }
                        Err(_) => {
                            // 丢弃 ready_rx 后，若子线程刚创建完窗口，其 ready_tx.send 会立刻失败并自行清理退出；
                            // 不在此阻塞 join，避免极端桌面挂起场景引发启动死锁。
                            drop(ready_rx);
                        }
                    }
                    Self {
                        hwnd: 0,
                        window_alive,
                        notify_rx: None,
                        cleanup_done_tx: Some(cleanup_done_tx),
                        cleaned_up,
                        thread: None,
                    }
                }
            },
            Err(_) => Self {
                hwnd: 0,
                window_alive,
                notify_rx: None,
                cleanup_done_tx: Some(cleanup_done_tx),
                cleaned_up,
                thread: None,
            },
        }
    }

    /// 仅当真实收到 Windows 注销/关机广播（`WM_ENDSESSION` 且 `wParam != 0`）时返回；
    /// 未初始化、取消关机或通道关闭时永不误触发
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

    #[cfg(test)]
    fn test_send_message(&self, msg: u32, w_param: WPARAM, l_param: LPARAM) -> Option<LRESULT> {
        if self.hwnd == 0 || !self.window_alive.load(Ordering::Acquire) {
            return None;
        }
        let api = load_user32_api()?;
        Some(unsafe { (api.send_message)(self.hwnd as HWND, msg, w_param, l_param) })
    }

    #[cfg(test)]
    fn test_post_message(&self, msg: u32, w_param: WPARAM, l_param: LPARAM) -> bool {
        if self.hwnd == 0 || !self.window_alive.load(Ordering::Acquire) {
            return false;
        }
        let Some(api) = load_user32_api() else {
            return false;
        };
        unsafe { (api.post_message)(self.hwnd as HWND, msg, w_param, l_param) != 0 }
    }
}

impl Drop for WindowsEndSessionMonitor {
    fn drop(&mut self) {
        self.notify_cleanup_done();
        if self.hwnd != 0
            && self.window_alive.load(Ordering::Acquire)
            && let Some(api) = load_user32_api()
        {
            unsafe {
                (api.post_message)(self.hwnd as HWND, WM_CLOSE, 0, 0);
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

    /// 在规范化后的可写 `target` 目录下生成无重解析点祖先的临时测试目录：
    /// 先解析 `CARGO_TARGET_DIR` / `current_dir()/target` 并规范化（消解如 `proxiferx -> FlowX` 联接），
    /// 既兼容低完整性沙盒写权限，又避免外层工作区联接抢先触发祖先重解析点拦截。
    fn canonical_test_temp_dir(prefix: &str) -> PathBuf {
        let raw_base = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::current_dir().unwrap().join("target"));
        let _ = std::fs::create_dir_all(&raw_base);
        let base = canonicalize_strip_verbatim(&raw_base)
            .or_else(|_| canonicalize_strip_verbatim(&std::env::temp_dir()))
            .expect("canonicalize writable test base dir");
        base.join(format!(
            "{prefix}_{}_{}",
            std::process::id(),
            next_background_ready_token()
        ))
    }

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
        assert_eq!(
            classify_schtasks_error(b"ERROR: The system cannot find the file specified."),
            SchtasksErrorKind::NotFound
        );
        assert_eq!(
            classify_schtasks_error(b"ERROR: 0x80070002"),
            SchtasksErrorKind::NotFound
        );
        assert_eq!(
            classify_schtasks_error("错误: 系统找不到指定的文件。".as_bytes()),
            SchtasksErrorKind::NotFound
        );
        // 非英/简中拒绝访问或 RPC 故障绝不得被误判为 NotFound（必须严格 fail-closed 为 Unknown）
        for unknown_stderr in [
            "エラー: アクセスが拒否されました。".as_bytes(),
            "錯誤: 存取被拒。".as_bytes(),
            b"ERROR: The RPC server is unavailable.".as_slice(),
            b"".as_slice(),
        ] {
            assert_eq!(
                classify_schtasks_error(unknown_stderr),
                SchtasksErrorKind::Unknown,
                "must not misclassify unknown/foreign error as NotFound"
            );
        }
    }

    #[test]
    fn test_readonly_windows_registry_and_com_task_scheduler_query() {
        // 只读探测当前注册表（绝不写入或删除任何系统项）
        let reg = AdvapiReg::load().expect("advapi32.dll must load from System32");
        let missing = reg
            .query_string_value(RUN_SUBKEY, "__FlowX_NonExistent_Probe_Value__")
            .unwrap();
        assert_eq!(missing, None);

        // 只读探测 Win32 Task Scheduler 2.0 COM（验证 x64/x86 VARIANT/BSTR 与 vtable 槽位及语言无关 HRESULT）
        if !is_low_integrity_process() {
            assert_eq!(
                query_task_via_com(r"\__FlowX_NonExistent_Folder_Probe__\__NoTask__"),
                ComTaskQuery::NotFound
            );
            assert_eq!(
                query_task_via_com(r"\__FlowX_NonExistent_Root_Task_Probe__"),
                ComTaskQuery::NotFound
            );
        }
    }

    #[tokio::test]
    async fn test_end_session_query_and_cancel_do_not_trigger_real_endsession_triggers() {
        let mut monitor = WindowsEndSessionMonitor::start();
        if monitor.hwnd == 0 {
            // 低完整性沙盒下允许静默降级，仍验证 Drop 清理不挂死
            monitor.notify_cleanup_done();
            drop(monitor);
            return;
        }

        // 1. WM_QUERYENDSESSION 仅返回 1（同意关机），绝不得提前触发停机
        let query_res = monitor.test_send_message(WM_QUERYENDSESSION, 0, 0);
        assert_eq!(query_res, Some(1));
        assert!(
            tokio::time::timeout(Duration::from_millis(80), monitor.wait_end_session())
                .await
                .is_err(),
            "WM_QUERYENDSESSION must NOT trigger shutdown"
        );

        // 2. 用户取消关机时 Windows 发送 WM_ENDSESSION(wParam = 0)，绝不得触发停机
        let cancel_res = monitor.test_send_message(WM_ENDSESSION, 0, 0);
        assert_eq!(cancel_res, Some(0));
        assert!(
            tokio::time::timeout(Duration::from_millis(80), monitor.wait_end_session())
                .await
                .is_err(),
            "WM_ENDSESSION(FALSE) must NOT trigger shutdown"
        );

        // 3. 真正确认关机时 WM_ENDSESSION(wParam = 1) 必须触发 wait_end_session，并在 notify_cleanup_done 后优雅退出
        assert!(monitor.test_post_message(WM_ENDSESSION, 1, 0));
        tokio::time::timeout(Duration::from_secs(2), monitor.wait_end_session())
            .await
            .expect("WM_ENDSESSION(TRUE) must wake wait_end_session");
        monitor.notify_cleanup_done();
        drop(monitor);
    }

    #[test]
    fn test_rotating_log_file_bounded_rotation_and_background_handshake() {
        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        let dir = canonical_test_temp_dir("flowx_rotlog_test");
        let _dir_guard = TempDirGuard(dir.clone());

        // 1. 有界轮转日志：单文件上限 128 字节，多次写入后 flowx.log 始终有界且滚存 flowx.log.prev
        let (mut writer, log_path) = RotatingLogFile::open_in_dir(&dir, 128).unwrap();
        let prev_path = dir.join("flowx.log.prev");
        for i in 0..8 {
            let line = format!("log-entry-{i:02}-0123456789abcdef0123456789abcdef\n");
            writer.write_all(line.as_bytes()).unwrap();
        }
        writer.flush().unwrap();
        drop(writer);

        let cur_len = std::fs::metadata(&log_path).unwrap().len();
        let prev_len = std::fs::metadata(&prev_path).unwrap().len();
        assert!(
            cur_len > 0 && cur_len <= 128,
            "current log file must stay bounded within 128 bytes, got {cur_len}"
        );
        assert!(
            prev_len > 0 && prev_len <= 128,
            "previous rotated log file must exist and stay bounded, got {prev_len}"
        );

        // 2. 后台就绪握手：忽略错误 token 连接，正确接收 OK 与 ERR
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let token = next_background_ready_token();

        send_background_handshake_line(&addr, "OK wrong-token\n");
        assert!(matches!(
            poll_handshake_listener(&listener, &token),
            HandshakePoll::Pending
        ));

        send_background_handshake_line(&addr, &format!("OK {token}\n"));
        assert!(matches!(
            poll_handshake_listener(&listener, &token),
            HandshakePoll::Ready
        ));

        let token2 = next_background_ready_token();
        send_background_handshake_line(&addr, &format!("ERR {token2} port 40080 already in use\n"));
        match poll_handshake_listener(&listener, &token2) {
            HandshakePoll::Failed(msg) => assert!(msg.contains("port 40080 already in use")),
            _ => panic!("expected HandshakePoll::Failed"),
        }
    }

    #[test]
    fn test_p2_p3_async_logger_locked_rotation_and_bg_args() {
        use std::os::windows::fs::OpenOptionsExt;
        use tracing_subscriber::fmt::MakeWriter;

        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        // 1. build_background_worker_args 不得把 `--config --background` 的路径值误改写为 `--background-worker`
        let raw = vec![
            r"C:\FlowX\flowx.exe".to_string(),
            "serve".to_string(),
            "--config".to_string(),
            "--background".to_string(),
            "--background".to_string(),
            "--replace-pid".to_string(),
            "1234".to_string(),
        ];
        let (child_args, has_replace) = build_background_worker_args(&raw);
        assert!(has_replace);
        assert_eq!(
            child_args,
            vec![
                "serve",
                "--config",
                "--background",
                "--background-worker",
                "--replace-pid",
                "1234"
            ]
        );
        // 含 `--` 选项终止符时，--background-worker 必须位于 `--` 之前且空尾部 `--` 应剥离
        let (dd_args, _) = build_background_worker_args(&[
            r"C:\FlowX\flowx.exe".to_string(),
            "--".to_string(),
            "serve".to_string(),
        ]);
        assert_eq!(dd_args, vec!["--background-worker", "--", "serve"]);
        let (dd_bare, _) = build_background_worker_args(&[
            r"C:\FlowX\flowx.exe".to_string(),
            "--background".to_string(),
            "--".to_string(),
        ]);
        assert_eq!(dd_bare, vec!["--background-worker"]);

        // `--data-dir --background` 的路径值不得被误改写为 `--background-worker`
        let (dd_data_args, _) = build_background_worker_args(&[
            r"C:\FlowX\flowx.exe".to_string(),
            "serve".to_string(),
            "--data-dir".to_string(),
            "--background".to_string(),
            "--background".to_string(),
        ]);
        assert_eq!(
            dd_data_args,
            vec!["serve", "--data-dir", "--background", "--background-worker"]
        );

        // 2. 外部查看器不带 FILE_SHARE_DELETE 锁住 flowx.log 时，轮转必须跳过且完整保留 flowx.log.prev
        let lock_dir = canonical_test_temp_dir("flowx_rotlock_test");
        let _lock_guard = TempDirGuard(lock_dir.clone());
        ensure_safe_dir(&lock_dir).unwrap();
        let log_path = lock_dir.join("flowx.log");
        let prev_path = lock_dir.join("flowx.log.prev");
        std::fs::write(&prev_path, b"PREVIOUS_HISTORY_MUST_SURVIVE\n").unwrap();
        std::fs::write(&log_path, b"CURRENT_LOG_LINE_0123456789\n").unwrap();

        // FILE_SHARE_READ (1) | FILE_SHARE_WRITE (2)，显式不含 FILE_SHARE_DELETE (4)
        let viewer_handle = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0x1 | 0x2)
            .open(&log_path)
            .unwrap();
        let rotated = safe_rotate_log_files(&log_path, &prev_path).unwrap();
        assert!(
            !rotated,
            "rotation must gracefully skip when viewer holds flowx.log without FILE_SHARE_DELETE"
        );
        assert_eq!(
            std::fs::read_to_string(&prev_path).unwrap(),
            "PREVIOUS_HISTORY_MUST_SURVIVE\n",
            "existing flowx.log.prev must NOT be deleted when flowx.log cannot be renamed"
        );
        drop(viewer_handle);

        // 释放查看器句柄后再轮转应正常成功并滚存
        assert!(safe_rotate_log_files(&log_path, &prev_path).unwrap());
        assert_eq!(
            std::fs::read_to_string(&prev_path).unwrap(),
            "CURRENT_LOG_LINE_0123456789\n"
        );

        // 3. 异步非阻塞日志写入器：多线程并发写、有界轮转、显式刷盘与 Drop 排空
        let async_dir = canonical_test_temp_dir("flowx_asynclog_test");
        let _async_guard = TempDirGuard(async_dir.clone());
        let (writer, flusher, async_log_path) =
            AsyncRotatingLogWriter::open_in_dir(&async_dir, 160).unwrap();
        for i in 0..10 {
            let mut evt = writer.make_writer();
            writeln!(evt, "async-event-{i:02}-0123456789abcdef0123456789abcdef").unwrap();
        }
        assert!(flusher.flush(Duration::from_secs(2)));
        assert_eq!(writer.dropped_events(), 0);
        drop(flusher);
        drop(writer);

        let cur_len = std::fs::metadata(&async_log_path).unwrap().len();
        let prev_len = std::fs::metadata(async_dir.join("flowx.log.prev"))
            .unwrap()
            .len();
        assert!(cur_len > 0 && cur_len <= 160, "cur_len={cur_len}");
        assert!(prev_len > 0 && prev_len <= 160, "prev_len={prev_len}");

        // 4. 逆序 Drop：当 AsyncLogFlusher 晚于 AsyncRotatingLogWriter 释放时，Drop 必须立刻排空并退出而绝不死锁
        let rev_dir = canonical_test_temp_dir("flowx_asynclog_revdrop");
        let _rev_guard = TempDirGuard(rev_dir.clone());
        let (rev_writer, rev_flusher, rev_log_path) =
            AsyncRotatingLogWriter::open_in_dir(&rev_dir, 4096).unwrap();
        {
            let mut evt = rev_writer.make_writer();
            writeln!(evt, "reverse-drop-sentinel-line").unwrap();
        }
        let drop_start = Instant::now();
        drop(rev_writer); // 刻意先于 rev_flusher 销毁
        assert!(
            drop_start.elapsed() < Duration::from_secs(2),
            "dropping AsyncRotatingLogWriter before AsyncLogFlusher must not deadlock"
        );
        assert!(
            !rev_flusher.flush(Duration::from_millis(200)),
            "flusher after writer shutdown must return false promptly"
        );
        drop(rev_flusher);
        let rev_content = std::fs::read_to_string(&rev_log_path).unwrap();
        assert!(
            rev_content.contains("reverse-drop-sentinel-line"),
            "queued chunks must be drained before thread exit: {rev_content}"
        );

        // 5. 运行期轮转遇外部查看器占锁（允许读/写共享但不允许删除共享）：
        //    严禁 truncate(true) 清零未归档的当前 flowx.log，应降级追加并在解锁且冷却期满后正常归档至 .prev
        let nt_dir = canonical_test_temp_dir("flowx_rot_notrunc");
        let _nt_guard = TempDirGuard(nt_dir.clone());
        let (mut rot_file, nt_log_path) =
            RotatingLogFile::open_in_dir_with_backoff(&nt_dir, 64, Duration::from_millis(20))
                .unwrap();
        let nt_prev_path = nt_dir.join("flowx.log.prev");
        std::fs::write(&nt_prev_path, b"OLD_PREV_KEEP\n").unwrap();

        rot_file
            .write_all(b"FIRST_UNROTATED_PAYLOAD_0123456789ABCDEF\n")
            .unwrap();
        rot_file.flush().unwrap();

        // 查看器占用 flowx.log（无 FILE_SHARE_DELETE）
        let lock_holder = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0x1 | 0x2)
            .open(&nt_log_path)
            .unwrap();

        // 超过 max_bytes=64 触发轮转：必须保留 FIRST_UNROTATED_PAYLOAD 与 OLD_PREV_KEEP，并追加第二条
        rot_file
            .write_all(b"SECOND_APPENDED_WHILE_LOCKED_0123456789\n")
            .unwrap();
        rot_file.flush().unwrap();

        let during_lock_log = std::fs::read_to_string(&nt_log_path).unwrap();
        assert!(
            during_lock_log.contains("FIRST_UNROTATED_PAYLOAD_0123456789ABCDEF"),
            "locked rotate_now must NEVER truncate unarchived current log: {during_lock_log}"
        );
        assert!(
            during_lock_log.contains("SECOND_APPENDED_WHILE_LOCKED_0123456789"),
            "writes during viewer lock must append cleanly: {during_lock_log}"
        );
        assert_eq!(
            std::fs::read_to_string(&nt_prev_path).unwrap(),
            "OLD_PREV_KEEP\n"
        );

        // 释放查看器句柄并等待退避期过后再写入，应将完整的未归档日志滚动进 flowx.log.prev，并创建新的有界 flowx.log
        drop(lock_holder);
        std::thread::sleep(Duration::from_millis(35));
        rot_file.write_all(b"THIRD_AFTER_UNLOCK\n").unwrap();
        rot_file.flush().unwrap();
        drop(rot_file);

        let archived_prev = std::fs::read_to_string(&nt_prev_path).unwrap();
        assert!(archived_prev.contains("FIRST_UNROTATED_PAYLOAD_0123456789ABCDEF"));
        assert!(archived_prev.contains("SECOND_APPENDED_WHILE_LOCKED_0123456789"));
        assert_eq!(
            std::fs::read_to_string(&nt_log_path).unwrap(),
            "THIRD_AFTER_UNLOCK\n"
        );
    }

    #[test]
    fn test_p2_1_readonly_lock_backoff_dropped_accounting_and_unrotated_cap() {
        use std::os::windows::fs::OpenOptionsExt;
        use tracing_subscriber::fmt::MakeWriter;

        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        // 1. 只读独占查看器（仅 FILE_SHARE_READ，无 FILE_SHARE_WRITE/DELETE）：
        //    rotate_now 重开失败后必须进入重开退避（WouldBlock）且 AsyncRotatingLogWriter 计入 dropped_events，
        //    待查看器关闭并超过退避期后自动轮转并恢复写入。
        let ro_dir = canonical_test_temp_dir("flowx_rot_rolock");
        let _ro_guard = TempDirGuard(ro_dir.clone());
        let (rot_ro, ro_log_path) =
            RotatingLogFile::open_in_dir_with_backoff(&ro_dir, 48, Duration::from_millis(25))
                .unwrap();
        let (ro_writer, ro_flusher) =
            AsyncRotatingLogWriter::from_rotating_file(rot_ro, 64).unwrap();
        {
            let mut evt = ro_writer.make_writer();
            writeln!(evt, "RO_INITIAL_PAYLOAD_0123456789ABCDEF").unwrap();
        }
        assert!(ro_flusher.flush(Duration::from_secs(2)));
        assert_eq!(ro_writer.dropped_events(), 0);

        // 先触发一次只读共享占锁（注意：在写句柄尚未关闭前，仅允许 FILE_SHARE_READ 会与已有写句柄冲突；
        // 因此先持有 FILE_SHARE_READ | FILE_SHARE_WRITE，或者在同步 RotatingLogFile 上直接验证只读独占锁）
        let (mut sync_ro, sync_log_path) = RotatingLogFile::open_in_dir_with_backoff(
            &ro_dir.join("sync_sub"),
            48,
            Duration::from_millis(40),
        )
        .unwrap();
        sync_ro
            .write_all(b"SYNC_INITIAL_LINE_0123456789ABCDEF\n")
            .unwrap();
        sync_ro.flush().unwrap();
        // 关闭内部写句柄以模拟 rotate_now() 关闭后瞬间被只读独占查看器（仅 FILE_SHARE_READ）抢占
        sync_ro.file.take();
        let ro_exclusive = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0x1) // FILE_SHARE_READ only
            .open(&sync_log_path)
            .unwrap();
        let first_err = sync_ro
            .write_all(b"BLOCKED_BY_RO_VIEWER_0123456789\n")
            .unwrap_err();
        assert_ne!(
            first_err.kind(),
            io::ErrorKind::WouldBlock,
            "first failed rotate_now reopen must return the real OS error, not masked WouldBlock: {first_err}"
        );
        assert!(
            first_err.raw_os_error().is_some(),
            "expected real Win32 sharing violation OS error, got: {first_err}"
        );
        assert!(
            sync_ro.next_reopen_retry_at.is_some(),
            "failed reopen must arm reopen backoff timer"
        );
        // 退避窗口内的后续写入必须直接快速返回 WouldBlock 而不反复做 Win32 重开
        let fast_err = sync_ro.write_all(b"FAST_BACKOFF_DROP\n").unwrap_err();
        assert_eq!(fast_err.kind(), io::ErrorKind::WouldBlock);
        drop(ro_exclusive);
        std::thread::sleep(Duration::from_millis(55));
        sync_ro.write_all(b"RECOVERED_AFTER_RO_UNLOCK\n").unwrap();
        sync_ro.flush().unwrap();
        drop(sync_ro);
        assert_eq!(
            std::fs::read_to_string(&sync_log_path).unwrap(),
            "RECOVERED_AFTER_RO_UNLOCK\n"
        );
        assert!(
            std::fs::read_to_string(ro_dir.join("sync_sub").join("flowx.log.prev"))
                .unwrap()
                .contains("SYNC_INITIAL_LINE_0123456789ABCDEF")
        );

        // 2. 长期占锁（FILE_SHARE_READ | FILE_SHARE_WRITE，无 FILE_SHARE_DELETE）：
        //    单文件硬上限为 4 * max_bytes（4 * 48 = 192 字节），超限时拒绝继续膨胀并由 AsyncRotatingLogWriter
        //    真实累加 dropped_events()；解锁并度过退避期后自动轮转归档并恢复正常写入。
        let rw_lock = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0x1 | 0x2)
            .open(&ro_log_path)
            .unwrap();
        for i in 0..12 {
            let mut evt = ro_writer.make_writer();
            writeln!(evt, "LOCKED_LINE_{i:02}_0123456789ABCDEF0123456789").unwrap();
        }
        assert!(ro_flusher.flush(Duration::from_secs(2)));
        let capped_len = std::fs::metadata(&ro_log_path).unwrap().len();
        assert!(
            capped_len <= 48 * UNROTATED_CAP_MULTIPLIER,
            "locked unrotated log must stay capped at <= {}, got {capped_len}",
            48 * UNROTATED_CAP_MULTIPLIER
        );
        assert!(
            ro_writer.dropped_events() > 0,
            "capped writes under permanent lock must increment dropped_events()"
        );

        // 释放锁并等待退避期后，再次写入应自动将封顶日志滚存到 .prev 并恢复记录新事件
        drop(rw_lock);
        std::thread::sleep(Duration::from_millis(45));
        {
            let mut evt = ro_writer.make_writer();
            writeln!(evt, "AFTER_CAP_UNLOCK_RECOVERY").unwrap();
        }
        assert!(ro_flusher.flush(Duration::from_secs(2)));
        drop(ro_flusher);
        drop(ro_writer);

        assert_eq!(
            std::fs::read_to_string(&ro_log_path).unwrap(),
            "AFTER_CAP_UNLOCK_RECOVERY\n"
        );
        let prev_after_cap = std::fs::read_to_string(ro_dir.join("flowx.log.prev")).unwrap();
        assert!(prev_after_cap.contains("RO_INITIAL_PAYLOAD_0123456789ABCDEF"));

        // 3. 外部查看器带 FILE_SHARE_DELETE 持有 flowx.log.prev：
        //    首次轮转将旧 .prev 重命名为唯一 .prev.bak.<pid>.<seq> 并标记删除（进入 STATUS_DELETE_PENDING）；
        //    后续再次轮转绝不得因固定名冲突而锁死，必须连续成功滚动。
        let dp_dir = canonical_test_temp_dir("flowx_rot_delpending");
        let _dp_guard = TempDirGuard(dp_dir.clone());
        let dp_log = dp_dir.join("flowx.log");
        let dp_prev = dp_dir.join("flowx.log.prev");
        ensure_safe_dir(&dp_dir).unwrap();
        std::fs::write(&dp_prev, b"GEN_0_PREV\n").unwrap();
        std::fs::write(&dp_log, b"GEN_1_LOG\n").unwrap();
        let share_del_viewer = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_ALL) // 含 FILE_SHARE_DELETE
            .open(&dp_prev)
            .unwrap();
        assert!(
            safe_rotate_log_files(&dp_log, &dp_prev).unwrap(),
            "first rotation with FILE_SHARE_DELETE viewer must succeed"
        );
        assert_eq!(std::fs::read_to_string(&dp_prev).unwrap(), "GEN_1_LOG\n");
        // 查看器仍未关闭（旧 .bak 处于 STATUS_DELETE_PENDING），第二次与第三次轮转必须依旧畅通无阻
        std::fs::write(&dp_log, b"GEN_2_LOG\n").unwrap();
        assert!(
            safe_rotate_log_files(&dp_log, &dp_prev).unwrap(),
            "second rotation must not stall on prior STATUS_DELETE_PENDING .bak handle"
        );
        assert_eq!(std::fs::read_to_string(&dp_prev).unwrap(), "GEN_2_LOG\n");
        std::fs::write(&dp_log, b"GEN_3_LOG\n").unwrap();
        assert!(safe_rotate_log_files(&dp_log, &dp_prev).unwrap());
        assert_eq!(std::fs::read_to_string(&dp_prev).unwrap(), "GEN_3_LOG\n");
        drop(share_del_viewer);

        // 4. 目录占位（如攻击者在 flowx.log.rotating 建目录）必须以安全策略 PermissionDenied 上抛，
        //    绝不得被误判为 OS 共享锁返回 Ok(false) 或在 write() 中掩盖为 WouldBlock
        let dir_trap = canonical_test_temp_dir("flowx_rot_dirtrap");
        let _dir_trap_guard = TempDirGuard(dir_trap.clone());
        let (mut trap_rot, trap_log) =
            RotatingLogFile::open_in_dir_with_backoff(&dir_trap, 32, Duration::from_millis(20))
                .unwrap();
        trap_rot.write_all(b"INITIAL_LINE_0123456789\n").unwrap();
        trap_rot.flush().unwrap();
        std::fs::create_dir(dir_trap.join("flowx.log.rotating")).unwrap();
        let trap_err = trap_rot
            .write_all(b"TRIGGER_ROTATE_OVER_32_BYTES_PAYLOAD\n")
            .unwrap_err();
        assert!(
            is_security_policy_err(&trap_err),
            "directory planted at flowx.log.rotating must surface security policy PermissionDenied, got: {trap_err:?}"
        );
        drop(trap_rot);
        let direct_trap_err =
            safe_rotate_log_files(&trap_log, &dir_trap.join("flowx.log.prev")).unwrap_err();
        assert!(
            is_security_policy_err(&direct_trap_err),
            "safe_rotate_log_files must propagate policy error for directory obstacle, got: {direct_trap_err:?}"
        );
    }

    #[test]
    fn test_p2_3_known_folder_and_reparse_point_junction_rejection() {
        // 1. SHGetKnownFolderPath(FOLDERID_LocalAppData) 应返回可信本地路径，不依赖环境变量
        let known_local =
            query_known_local_app_data().expect("SHGetKnownFolderPath(LocalAppData) must succeed");
        assert!(
            known_local.is_absolute(),
            "known LocalAppData must be absolute: {}",
            known_local.display()
        );

        // 2. 真实 Windows 目录联接（mklink /J，无需管理员权限）：
        //    无论是直接目标目录还是祖先目录存在重解析点，均必须拒绝并返回 PermissionDenied 且绝不写入真实目标
        struct JunctionTestGuard {
            junctions: Vec<PathBuf>,
            root: PathBuf,
        }
        impl Drop for JunctionTestGuard {
            fn drop(&mut self) {
                for j in self.junctions.iter().rev() {
                    let _ = std::fs::remove_dir(j);
                }
                let _ = std::fs::remove_dir_all(&self.root);
            }
        }

        let root = canonical_test_temp_dir("flowx_reparse_test");
        let real_target = root.join("real_target");
        let junction = root.join("evil_junction");
        std::fs::create_dir_all(&real_target).unwrap();
        let mut guard = JunctionTestGuard {
            junctions: vec![junction.clone()],
            root: root.clone(),
        };

        // 先断言测试根目录本身无外层联接干扰，确保下文 PermissionDenied 确实命中 evil_junction
        ensure_safe_dir(&root).expect("canonical temp root must have no reparse ancestors");

        let cmd_exe = resolve_system32_executable("cmd.exe").expect("cmd.exe in System32");
        let mklink_j = |link: &Path, target: &Path| {
            let status = Command::new(&cmd_exe)
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &link.to_string_lossy(),
                    &target.to_string_lossy(),
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .status()
                .expect("spawn cmd mklink /J");
            assert!(status.success(), "mklink /J should succeed on NTFS");
        };
        mklink_j(&junction, &real_target);

        // 直接打开联接目录必须拒绝，且报错必须命中 evil_junction 本身
        let direct_err = ensure_safe_dir(&junction).unwrap_err();
        assert_eq!(direct_err.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            direct_err.to_string().contains("evil_junction"),
            "direct rejection must cite evil_junction, got: {direct_err}"
        );

        // 祖先链含联接目录（evil_junction\nested\logs）必须逐级拦截且不得在 real_target 下建出任何文件
        let nested_logs = junction.join("nested").join("logs");
        let ancestor_err = RotatingLogFile::open_in_dir(&nested_logs, 1024)
            .err()
            .expect("opening rotating log through junction ancestor must fail");
        assert_eq!(ancestor_err.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            ancestor_err.to_string().contains("evil_junction"),
            "ancestor rejection must cite evil_junction, got: {ancestor_err}"
        );
        assert!(
            !real_target.join("nested").exists(),
            "reparse-point rejection must occur before creating subdirectories inside target"
        );

        // 含 `..` 遍历（missing\..\evil_junction\logs）即使目标目录已存在，也必须直接以 InvalidInput 拒绝，绝不绕过重解析点检查
        let victim_logs = real_target.join("logs");
        std::fs::create_dir_all(&victim_logs).unwrap();
        let traversal_bypass = root
            .join("missing_segment")
            .join("..")
            .join("evil_junction")
            .join("logs");
        let trav_anc_err = ensure_no_reparse_ancestors(&traversal_bypass).unwrap_err();
        assert_eq!(trav_anc_err.kind(), io::ErrorKind::InvalidInput);
        let trav_dir_err = ensure_safe_dir(&traversal_bypass).unwrap_err();
        assert_eq!(trav_dir_err.kind(), io::ErrorKind::InvalidInput);
        let trav_log_err = RotatingLogFile::open_in_dir(&traversal_bypass, 1024)
            .err()
            .expect("traversal through '..' into junction must be rejected");
        assert_eq!(trav_log_err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            !victim_logs.join("flowx.log").exists(),
            "traversal bypass must never create flowx.log inside victim target"
        );

        // 3. ensure_safe_dir_under：若 OS 可信根（模拟企业重定向 C:\Users\...\LocalAppData）位于联接之下，
        //    应规范化到真实本地卷并允许正常建立 FlowX\logs，但仍严格禁止 FlowX 子目录本身为联接
        let scoped_logs = ensure_safe_dir_under(&junction, &["FlowX", "logs"])
            .expect("trusted redirected base must resolve canonically and create FlowX\\logs");
        assert_eq!(scoped_logs, real_target.join("FlowX").join("logs"));

        let evil_inner_target = root.join("evil_inner_target");
        std::fs::create_dir_all(&evil_inner_target).unwrap();
        let redirected_base2 = root.join("redirected_base2");
        let real_base2 = root.join("real_base2");
        std::fs::create_dir_all(&real_base2).unwrap();
        mklink_j(&redirected_base2, &real_base2);
        guard.junctions.push(redirected_base2.clone());
        let inner_flowx_junction = real_base2.join("FlowX");
        mklink_j(&inner_flowx_junction, &evil_inner_target);
        guard.junctions.push(inner_flowx_junction);

        let inner_err = ensure_safe_dir_under(&redirected_base2, &["FlowX", "logs"]).unwrap_err();
        assert_eq!(inner_err.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            !evil_inner_target.join("logs").exists(),
            "inner FlowX junction must be rejected even under a canonicalized base"
        );

        // 4. --data-dir 显式目录解析（Debug/Release 一致）：合法本地目录通过，UNC/遍历/联接均拒绝
        let custom_data = root.join("custom_data");
        let custom_logs = resolve_flowx_log_dir(Some(&custom_data)).unwrap();
        assert_eq!(custom_logs, custom_data.join("FlowX").join("logs"));
        assert_eq!(
            resolve_flowx_log_dir(Some(Path::new(r"\\attacker\share")))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            resolve_flowx_log_dir(Some(&junction)).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            resolve_flowx_log_dir(Some(&traversal_bypass))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );

        // 5. 逐字面 `\\?\` 路径含 `.` / `..`（Rust Path::components() 会视作 Component::Normal("..")）
        //    必须由 validate_clean_local_path / ensure_no_reparse_ancestors / ensure_safe_dir 直接拒绝
        let verbatim_parent =
            PathBuf::from(format!(r"\\?\{}\missing\..\evil_junction", root.display()));
        let verbatim_cur = PathBuf::from(format!(r"\\?\{}\.\evil_junction", root.display()));
        for bad_verbatim in [&verbatim_parent, &verbatim_cur] {
            assert_eq!(
                validate_clean_local_path(bad_verbatim).unwrap_err().kind(),
                io::ErrorKind::InvalidInput,
                "verbatim dot path must be rejected: {}",
                bad_verbatim.display()
            );
            assert_eq!(
                ensure_no_reparse_ancestors(bad_verbatim)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
            assert_eq!(
                ensure_safe_dir(bad_verbatim).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }

        // 6. ensure_safe_dir_under 在 trusted_base（如新建用户尚无 AppData\Local）不存在时，
        //    必须向上回溯到最深既有祖先规范化，并沿句柄安全建出缺失尾段与 FlowX\logs
        let missing_local_under_junction =
            junction.join("FreshProfile").join("AppData").join("Local");
        let created_logs = ensure_safe_dir_under(&missing_local_under_junction, &["FlowX", "logs"])
            .expect("missing trusted_base under canonicalizable ancestor must succeed");
        assert_eq!(
            created_logs,
            real_target
                .join("FreshProfile")
                .join("AppData")
                .join("Local")
                .join("FlowX")
                .join("logs")
        );
        assert!(created_logs.is_dir());

        // 7. 句柄相对 open_safe_file（CreateNew / FreshTruncate / Append）端到端验证及目录目标拒绝
        let atomic_file = created_logs.join("atomic.txt");
        {
            let mut f = open_safe_file(&atomic_file, OpenSafeFileMode::CreateNew).unwrap();
            f.write_all(b"FIRST\n").unwrap();
        }
        assert_eq!(
            open_safe_file(&atomic_file, OpenSafeFileMode::CreateNew)
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        {
            let mut f = open_safe_file(&atomic_file, OpenSafeFileMode::Append).unwrap();
            f.write_all(b"SECOND\n").unwrap();
        }
        assert_eq!(
            std::fs::read_to_string(&atomic_file).unwrap(),
            "FIRST\nSECOND\n"
        );
        {
            let mut f = open_safe_file(&atomic_file, OpenSafeFileMode::FreshTruncate).unwrap();
            f.write_all(b"FRESH\n").unwrap();
        }
        assert_eq!(std::fs::read_to_string(&atomic_file).unwrap(), "FRESH\n");
        let dir_as_file = created_logs.join("is_a_dir");
        std::fs::create_dir(&dir_as_file).unwrap();
        assert_eq!(
            open_safe_file(&dir_as_file, OpenSafeFileMode::Append)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );

        // 8. 8.3 短名祖先兼容与 UNC/设备路径统一拦截
        assert!(is_direct_child_final_path(
            r"\\?\C:\Users",
            r"\\?\C:\Users\runneradmin"
        ));
        assert!(is_direct_child_final_path(
            r"\\?\C:\",
            r"\\?\C:\Program Files"
        ));
        assert!(!is_direct_child_final_path(
            r"\\?\C:\Users",
            r"\\?\C:\UsersEvil\runneradmin"
        ));
        assert!(!is_direct_child_final_path(
            r"\\?\C:\Users",
            r"\\?\D:\Users\runneradmin"
        ));
        assert!(!is_direct_child_final_path(
            r"\\?\C:\Users",
            r"\\?\C:\Users\sub\deep"
        ));
        assert!(!is_direct_child_final_path(
            r"\\?\C:\Users",
            r"\\?\C:\Users"
        ));
        assert!(!is_direct_child_final_path(
            r"\\?\C:\Users",
            r"\\?\C:\Users\"
        ));

        // 真实 Windows 8.3 短路径验证（优先检查 C:\PROGRA~1 以及临时目录的 GetShortPathNameW）
        if std::fs::symlink_metadata(Path::new(r"C:\PROGRA~1")).is_ok() {
            let (_h, final_pf) = ensure_safe_dir_handle(Path::new(r"C:\PROGRA~1"))
                .expect("8.3 short ancestor C:\\PROGRA~1 must pass ensure_safe_dir_handle");
            assert!(
                final_pf.to_ascii_lowercase().ends_with("program files"),
                "expected canonical Program Files final path, got: {final_pf}"
            );
        }
        let long_dir = root.join("long_ancestor_directory_name_for_83_compat");
        std::fs::create_dir_all(&long_dir).unwrap();
        if let Ok(k32) = unsafe { load_system32_library("kernel32.dll") } {
            type GetShortPathNameWFn = unsafe extern "system" fn(*const u16, *mut u16, u32) -> u32;
            if let Some(p_short) =
                unsafe { GetProcAddress(k32, c"GetShortPathNameW".as_ptr().cast::<u8>()) }
            {
                let get_short: GetShortPathNameWFn = unsafe { std::mem::transmute(p_short) };
                let wide_in = to_wide_null(&long_dir.to_string_lossy());
                let mut buf = vec![0u16; 1024];
                let len =
                    unsafe { get_short(wide_in.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
                if len > 0 && (len as usize) < buf.len() {
                    let short_dir = PathBuf::from(String::from_utf16_lossy(&buf[..len as usize]));
                    let short_nested = short_dir.join("sub_under_83");
                    ensure_safe_dir(&short_nested)
                        .expect("ensure_safe_dir must succeed under 8.3 short ancestor");
                    let short_file = short_nested.join("short_ok.txt");
                    let mut sf = open_safe_file(&short_file, OpenSafeFileMode::CreateNew)
                        .expect("open_safe_file must succeed under 8.3 short ancestor");
                    sf.write_all(b"SHORT83_OK\n").unwrap();
                    drop(sf);
                    assert_eq!(
                        std::fs::read_to_string(&short_file).unwrap(),
                        "SHORT83_OK\n"
                    );
                    let short_logs = resolve_flowx_log_dir(Some(&short_dir))
                        .expect("resolve_flowx_log_dir must succeed under 8.3 short --data-dir");
                    assert!(short_logs.is_dir());
                }
            }
            unsafe {
                FreeLibrary(k32);
            }
        }

        // UNC 与设备命名空间路径必须在全部入口统一以 InvalidInput 拦截
        for unc_str in [
            r"\\server\share\logs",
            r"\\?\UNC\server\share\logs",
            r"\\.\pipe\flowx",
        ] {
            let unc = Path::new(unc_str);
            assert_eq!(
                ensure_no_reparse_ancestors(unc).unwrap_err().kind(),
                io::ErrorKind::InvalidInput,
                "ensure_no_reparse_ancestors must reject UNC/device path: {unc_str}"
            );
            assert_eq!(
                ensure_safe_dir(unc).unwrap_err().kind(),
                io::ErrorKind::InvalidInput,
                "ensure_safe_dir must reject UNC/device path: {unc_str}"
            );
            assert_eq!(
                open_safe_file(&unc.join("flowx.log"), OpenSafeFileMode::CreateNew)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput,
                "open_safe_file must reject UNC/device path: {unc_str}"
            );
            assert_eq!(
                RotatingLogFile::open_in_dir(unc, 1024)
                    .err()
                    .expect("RotatingLogFile::open_in_dir must reject UNC/device path")
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        drop(guard);
    }

    #[test]
    fn test_p2_2_hklm_profile_fallback_and_handle_rename_delete() {
        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        // 1. expand_system_drive_token & expand_user_profile_token：
        //    支持 HKLM ProfileImagePath 中的 %SystemDrive%（仅用 GetSystemDirectoryW 系统盘符展开），
        //    拒绝其余环境变量/UNC/遍历
        assert_eq!(
            expand_system_drive_token(r"%SystemDrive%\Users\Alice", "C:"),
            Some(PathBuf::from(r"C:\Users\Alice"))
        );
        assert_eq!(
            expand_system_drive_token(r"%systemdrive%\Users\Bob", "D:"),
            Some(PathBuf::from(r"D:\Users\Bob"))
        );
        assert_eq!(
            expand_system_drive_token(r"C:\Users\Carol", "C:"),
            Some(PathBuf::from(r"C:\Users\Carol"))
        );
        assert_eq!(expand_system_drive_token(r"%TEMP%\Users\Evil", "C:"), None);
        assert_eq!(
            expand_system_drive_token(r"%SystemDrive%\Users\..\Windows", "C:"),
            None
        );
        assert_eq!(
            expand_system_drive_token(r"\\attacker\share\Users\Evil", "C:"),
            None
        );
        // 严禁拼接进程 CWD：相对路径、缺少分隔符或非开头的 %SystemDrive% 必须一律拒绝
        for bad in [
            r"Users\Alice",
            r"\Users\Alice",
            r"C:Users\Alice",
            r"C:\",
            r"%SystemDrive%",
            r"%SystemDrive%\",
            r"%SystemDrive%\\",
            r"%SystemDrive%\\\\",
            r"%SystemDrive%\\Users\Alice",
            r"%SystemDrive%evil",
            r"C:\foo\%SystemDrive%\bar",
            r"\\?\C:\Users\..\Windows",
        ] {
            assert_eq!(
                expand_system_drive_token(bad, "C:"),
                None,
                "expand_system_drive_token must reject '{bad}'"
            );
        }

        assert_eq!(
            expand_user_profile_token(r"%USERPROFILE%\AppData\Local", r"C:\Users\Alice"),
            Some(PathBuf::from(r"C:\Users\Alice\AppData\Local"))
        );
        assert_eq!(
            expand_user_profile_token(r"%userprofile%\AppData\Local", r"D:\Profiles\Bob\"),
            Some(PathBuf::from(r"D:\Profiles\Bob\AppData\Local"))
        );
        assert_eq!(
            expand_user_profile_token(r"D:\Custom\Local", r"C:\Users\Alice"),
            Some(PathBuf::from(r"D:\Custom\Local"))
        );
        assert_eq!(
            expand_user_profile_token(r"%LOCALAPPDATA%\Evil", r"C:\Users\Alice"),
            None
        );
        assert_eq!(
            expand_user_profile_token(r"%USERPROFILE%\..\Escape", r"C:\Users\Alice"),
            None
        );
        assert_eq!(
            expand_user_profile_token(r"\\attacker\share\Local", r"C:\Users\Alice"),
            None
        );
        for bad in [
            r"AppData\Local",
            r"\AppData\Local",
            r"C:AppData\Local",
            r"C:\",
            r"%USERPROFILE%",
            r"%USERPROFILE%\",
            r"%USERPROFILE%\\",
            r"%USERPROFILE%\\AppData\Local",
            r"%USERPROFILE%evil",
            r"C:\foo\%USERPROFILE%\bar",
            r"\\?\C:\Users\Alice\..\Local",
        ] {
            assert_eq!(
                expand_user_profile_token(bad, r"C:\Users\Alice"),
                None,
                "expand_user_profile_token must reject '{bad}'"
            );
        }
        assert_eq!(
            expand_user_profile_token(r"%USERPROFILE%\AppData\Local", r"C:\"),
            None,
            "bare drive root hklm_profile_dir must be rejected"
        );
        assert_eq!(
            expand_user_profile_token(r"%USERPROFILE%\AppData\Local", r"Users\Alice"),
            None,
            "relative hklm_profile_dir must be rejected"
        );

        // 2. 真实读取系统级 HKLM ProfileList\<SID>\ProfileImagePath + User Shell Folders 回退链（绝不写注册表）
        let hklm_local = query_local_app_data_from_hklm_profile()
            .expect("HKLM ProfileList fallback must resolve LocalAppData");
        assert!(
            is_trusted_local_absolute_path(&hklm_local),
            "HKLM-derived LocalAppData must be a trusted local absolute path: {}",
            hklm_local.display()
        );
        assert!(
            hklm_local.exists(),
            "HKLM-derived LocalAppData should exist on current Windows user profile: {}",
            hklm_local.display()
        );

        // 3. 基于已验父目录句柄的相对枚举、NtSetInformationFile(FileRenameInformation, RootDirectory=parent_dir)
        //    与相对删除：确保同目录无替换重命名精准落在目标目录（绝不漂移到 CWD），遇重名拒绝覆盖，且安全删除不碰目录
        let dir = canonical_test_temp_dir("flowx_handle_ops");
        let _guard = TempDirGuard(dir.clone());
        let (parent_dir, parent_final) =
            ensure_safe_dir_handle_with_access(&dir, FILE_LIST_DIRECTORY).unwrap();
        let src = dir.join("orig.log");
        let dst = dir.join("renamed.log");
        let existing = dir.join("already.log");
        std::fs::write(&src, b"HANDLE_RENAME_PAYLOAD\n").unwrap();
        std::fs::write(&existing, b"DO_NOT_OVERWRITE\n").unwrap();

        let listed = list_dir_names_by_handle(&parent_dir).unwrap();
        assert!(listed.iter().any(|n| n == "orig.log"));
        assert!(listed.iter().any(|n| n == "already.log"));

        // ReplaceIfExists=0：目标已存在时必须拒绝覆盖
        assert!(
            rename_verified_file_by_handle_relative(
                &parent_dir,
                &parent_final,
                "orig.log",
                "already.log"
            )
            .is_err()
        );
        assert_eq!(
            std::fs::read_to_string(&existing).unwrap(),
            "DO_NOT_OVERWRITE\n"
        );

        // 重命名到新文件名（使用 RootDirectory=parent_dir 裸文件名，精准留在非 CWD 目标目录内）
        let cwd_leak_check = std::env::current_dir().unwrap().join("renamed.log");
        rename_verified_file_by_handle_relative(
            &parent_dir,
            &parent_final,
            "orig.log",
            "renamed.log",
        )
        .unwrap();
        assert!(!src.exists());
        assert!(!cwd_leak_check.exists());
        assert_eq!(
            std::fs::read_to_string(&dst).unwrap(),
            "HANDLE_RENAME_PAYLOAD\n"
        );

        // 句柄相对删除普通文件成功，且对子目录返回安全策略 PermissionDenied（raw_os_error 为 None）
        delete_verified_file_by_handle_relative(&parent_dir, &parent_final, "renamed.log").unwrap();
        assert!(!dst.exists());
        let sub_dir = dir.join("sub_folder");
        std::fs::create_dir(&sub_dir).unwrap();
        let dir_del_err =
            delete_verified_file_by_handle_relative(&parent_dir, &parent_final, "sub_folder")
                .unwrap_err();
        assert_eq!(dir_del_err.kind(), io::ErrorKind::PermissionDenied);
        assert!(is_security_policy_err(&dir_del_err));
        assert!(sub_dir.exists());

        // 4. ComVariant::from_bstr ABI 布局校验、principal 参数模式与 register_task_via_com 零副作用调用验证
        let fake_bstr = 0x1234_5678usize as Bstr;
        let (override_var, override_logon) = resolve_com_register_principal(Some(fake_bstr));
        assert_eq!(override_var.vt, VT_BSTR);
        assert_eq!(override_var.data[0], fake_bstr as usize as u64);
        assert_eq!(override_logon, TASK_LOGON_INTERACTIVE_TOKEN);

        let (preserve_var, preserve_logon) = resolve_com_register_principal(None);
        assert_eq!(preserve_var.vt, VT_EMPTY);
        assert_eq!(preserve_var.data[0], 0);
        assert_eq!(preserve_logon, TASK_LOGON_NONE);

        assert_eq!(
            split_task_folder_and_name(r"\FlowX\AutoStart"),
            (r"\FlowX", "AutoStart")
        );
        assert_eq!(split_task_folder_and_name(r"\RootTask"), (r"\", "RootTask"));
        assert_eq!(split_task_folder_and_name(r"\FlowX\"), (r"\FlowX", ""));
        assert!(matches!(
            register_task_via_com(r"\FlowX\", "<Task/>", Some("S-1-5-18")),
            ComTaskRegister::Failed(_) | ComTaskRegister::ComUnavailable(_)
        ));
        assert!(matches!(
            register_task_via_com(r"\FlowX\", "<Task/>", None),
            ComTaskRegister::Failed(_) | ComTaskRegister::ComUnavailable(_)
        ));
        // 在根任务目录 `\`（不创建任何文件夹）传入非法 XML，验证 COM RegisterTask (slot 16)
        // 在覆盖模式（Some(sid)）与原样回滚模式（None）下均走通真实调用且绝不留下任何项
        if !is_low_integrity_process() {
            let sid = current_user_sid_string().unwrap();
            for principal_mode in [Some(sid.as_str()), None] {
                let reg_res = register_task_via_com(
                    r"\__FlowX_InvalidXml_ComSlot16_Probe__",
                    "<InvalidTaskXml/>",
                    principal_mode,
                );
                assert!(
                    matches!(
                        reg_res,
                        ComTaskRegister::Failed(_) | ComTaskRegister::AccessDenied
                    ),
                    "malformed XML COM RegisterTask probe (mode={principal_mode:?}) must fail cleanly without registering: {reg_res:?}"
                );
            }
        }
    }
}
