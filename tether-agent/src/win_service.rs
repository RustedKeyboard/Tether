#![cfg(windows)]

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_CANCELLED, ERROR_INVALID_HANDLE,
    ERROR_SERVICE_SPECIFIC_ERROR, HANDLE, WAIT_OBJECT_0,
};
#[cfg(feature = "desktop")]
use windows_sys::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject,
    GetDC, GetDIBits, ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, CAPTUREBLT,
    DIB_RGB_COLORS, HBITMAP, HDC, HGDIOBJ, SRCCOPY,
};
use windows_sys::Win32::Security::{
    DuplicateTokenEx, GetTokenInformation, IsWellKnownSid, SecurityIdentification,
    SetTokenInformation, TokenElevation, TokenPrimary, TokenSessionId, TokenUser,
    WinLocalSystemSid, TOKEN_ALL_ACCESS, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId;
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceConfigW,
    RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
    QUERY_SERVICE_CONFIGW, SC_MANAGER_CONNECT, SERVICE_ACCEPT_SESSIONCHANGE,
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_SESSIONCHANGE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
    SERVICE_DISABLED, SERVICE_QUERY_CONFIG, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, GetThreadDesktop, GetUserObjectInformationW, OpenInputDesktop, SetThreadDesktop,
    UOI_NAME,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, GetCurrentProcess, GetCurrentThreadId, GetExitCodeProcess,
    OpenProcessToken, TerminateProcess, WaitForSingleObject, CREATE_NO_WINDOW,
    CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTUPINFOW,
};
use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};

/// Exit code returned by `--service-worker` when it has swapped the binary on disk
/// and wants Windows SCM to restart the service with the newly installed executable.
pub const SERVICE_WORKER_UPDATED_EXIT_CODE: u32 = 42;

/// Exit code returned by `--service-worker` when the server revoked the client key.
pub const SERVICE_WORKER_REVOKED_EXIT_CODE: u32 = 2;

const INVALID_SESSION_ID: u32 = 0xFFFF_FFFF;
const STILL_ACTIVE_CODE: u32 = 259;
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;

static SERVICE_STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
static SESSION_CHANGE_SIGNALED: AtomicBool = AtomicBool::new(false);
static STATUS_HANDLE_RAW: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_SERVICE_NAME: Mutex<Option<String>> = Mutex::new(None);
static ACTIVE_SERVICE_KEY_ID: Mutex<Option<String>> = Mutex::new(None);

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

pub fn sanitize_service_id(raw: &str) -> String {
    let trimmed = raw.strip_prefix("key_").unwrap_or(raw);
    let clean: String = trimmed
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(32)
        .collect();
    if clean.is_empty() {
        "default".to_string()
    } else {
        clean
    }
}

pub fn service_name(client_key_id: &str) -> String {
    format!("TetherAgent-{}", sanitize_service_id(client_key_id))
}

pub fn system_data_base_dir() -> PathBuf {
    let base = std::env::var("ProgramData")
        .or_else(|_| std::env::var("ALLUSERSPROFILE"))
        .unwrap_or_else(|_| r"C:\ProgramData".to_string());
    PathBuf::from(base).join("Tether")
}

pub fn system_install_target_path(client_key_id: &str) -> PathBuf {
    system_data_base_dir()
        .join("agents")
        .join(sanitize_service_id(client_key_id))
        .join("tether-agent.exe")
}

/// Returns true if the current process has an elevated Administrator or SYSTEM token.
pub fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut TOKEN_ELEVATION as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

/// Returns true if the current process is running under `NT AUTHORITY\SYSTEM`.
pub fn is_running_as_system() -> bool {
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut needed: u32 = 0;
        GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed);
        if needed == 0 {
            CloseHandle(token);
            return false;
        }
        let mut buf = vec![0u8; needed as usize];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr() as *mut _,
            needed,
            &mut needed,
        );
        let is_sys = if ok != 0 {
            let user = &*(buf.as_ptr() as *const TOKEN_USER);
            !user.User.Sid.is_null() && IsWellKnownSid(user.User.Sid, WinLocalSystemSid) != 0
        } else {
            false
        };
        CloseHandle(token);
        is_sys
    }
}

/// Returns true if the current executable lives inside `ProgramData\Tether`.
pub fn is_running_from_program_data() -> bool {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(_) => return false,
    };
    let sys_dir = system_data_base_dir()
        .to_string_lossy()
        .to_ascii_lowercase();
    exe.to_string_lossy()
        .to_ascii_lowercase()
        .starts_with(&sys_dir)
}

/// Returns true if the named Windows Service exists and is NOT disabled or marked for deletion.
/// Uses native Win32 SCM APIs (zero subprocess overhead).
pub fn is_service_installed_by_name(svc_name: &str) -> bool {
    let svc_w = to_wide_null(svc_name);
    unsafe {
        let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return false;
        }
        let svc = OpenServiceW(scm, svc_w.as_ptr(), SERVICE_QUERY_CONFIG);
        if svc.is_null() {
            CloseServiceHandle(scm);
            return false;
        }
        let mut needed: u32 = 0;
        QueryServiceConfigW(svc, null_mut(), 0, &mut needed);
        let active = if needed > 0 && needed <= 65536 {
            let mut buf = vec![0u8; needed as usize];
            if QueryServiceConfigW(
                svc,
                buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW,
                needed,
                &mut needed,
            ) != 0
            {
                let cfg = &*(buf.as_ptr() as *const QUERY_SERVICE_CONFIGW);
                cfg.dwStartType != SERVICE_DISABLED
            } else {
                false
            }
        } else {
            false
        };
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        active
    }
}

pub fn is_service_installed(client_key_id: &str) -> bool {
    is_service_installed_by_name(&service_name(client_key_id))
}

/// Triggers a Windows UAC elevation prompt to run `<current_exe> --install` as Administrator.
/// Returns `Ok(true)` if the elevated installer succeeded (service installed & started),
/// or `Ok(false)` if the user declined UAC or the elevated install failed.
pub fn prompt_uac_install_service() -> Result<bool, String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("Failed to locate current executable: {}", e))?;
    let verb_w = to_wide_null("runas");
    let file_w = to_wide_null(&exe.to_string_lossy());
    let params_w = to_wide_null("--install");

    unsafe {
        let mut sei: SHELLEXECUTEINFOW = std::mem::zeroed();
        sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.lpVerb = verb_w.as_ptr();
        sei.lpFile = file_w.as_ptr();
        sei.lpParameters = params_w.as_ptr();
        sei.nShow = 0; // SW_HIDE

        if ShellExecuteExW(&mut sei) == 0 {
            let err = GetLastError();
            if err == ERROR_CANCELLED {
                return Ok(false);
            }
            return Err(format!("UAC elevation request failed (Win32 error {})", err));
        }

        if sei.hProcess.is_null() {
            return Ok(false);
        }

        let wait = WaitForSingleObject(sei.hProcess, 60_000);
        let mut exit_code: u32 = 1;
        let got_exit = GetExitCodeProcess(sei.hProcess, &mut exit_code) != 0;
        CloseHandle(sei.hProcess);

        Ok(wait == WAIT_OBJECT_0 && got_exit && exit_code == 0)
    }
}

/// Migrates any existing per-user `machine_id` or fleet enrolled identity into `C:\ProgramData\Tether`
/// when upgrading a user-run installer to a machine-wide Windows Service.
fn migrate_user_state_to_program_data(client_key_id: &str) {
    let user_base = match std::env::var("LOCALAPPDATA")
        .or_else(|_| std::env::var("APPDATA"))
        .ok()
    {
        Some(b) => PathBuf::from(b).join("Tether"),
        None => return,
    };
    let sys_base = system_data_base_dir();
    let _ = std::fs::create_dir_all(&sys_base);

    let user_mid = user_base.join("machine_id");
    let sys_mid = sys_base.join("machine_id");
    if user_mid.exists() && !sys_mid.exists() {
        let _ = std::fs::copy(&user_mid, &sys_mid);
    }

    let short = sanitize_service_id(client_key_id);
    let user_ident = user_base.join("identities").join(format!("{}.json", short));
    let sys_ident_dir = sys_base.join("identities");
    let sys_ident = sys_ident_dir.join(format!("{}.json", short));
    if user_ident.exists() && !sys_ident.exists() {
        let _ = std::fs::create_dir_all(&sys_ident_dir);
        let _ = std::fs::copy(&user_ident, &sys_ident);
    }
}

/// Stops an existing service and waits up to `timeout` for it to enter STOPPED state.
fn stop_service_and_wait(svc_name: &str, timeout: Duration) {
    let _ = Command::new("sc.exe")
        .args(["stop", svc_name])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let out = Command::new("sc.exe")
            .args(["query", svc_name])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        match out {
            Ok(o) if !o.status.success() => return,
            Ok(o) => {
                let text = String::from_utf8_lossy(&o.stdout);
                if text.contains("STOPPED") {
                    return;
                }
            }
            Err(_) => return,
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn copy_self_to_system_path(target: &Path) -> Result<(), String> {
    let current = std::env::current_exe()
        .map_err(|e| format!("Failed to determine current executable path: {}", e))?;
    let same_file = match (std::fs::canonicalize(&current), std::fs::canonicalize(target)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    if same_file {
        return Ok(());
    }
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create '{}': {}", parent.display(), e))?;
    }
    let tmp = target.with_extension("install.tmp");
    std::fs::copy(&current, &tmp)
        .map_err(|e| format!("Failed to copy agent to '{}': {}", tmp.display(), e))?;
    if let Err(e) = std::fs::rename(&tmp, target) {
        // Target may be briefly locked if the old service just stopped; move it aside and retry.
        let old = target.with_extension("exe.old");
        let _ = std::fs::remove_file(&old);
        let _ = std::fs::rename(target, &old);
        if let Err(e2) = std::fs::rename(&tmp, target) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!(
                "Failed to finalize installed service binary '{}' ({} / {})",
                target.display(),
                e,
                e2
            ));
        }
    }
    Ok(())
}

/// Installs (or updates) and starts a native Windows Service running as `LocalSystem`
/// with auto-start at boot and crash recovery. Must be called from an elevated process.
pub fn install_windows_service(client_key_id: &str, device_name: &str) -> Result<String, String> {
    let svc_name = service_name(client_key_id);
    let target = system_install_target_path(client_key_id);

    migrate_user_state_to_program_data(client_key_id);

    // Stop any previous instance of this service so we can replace the binary cleanly.
    let exists = Command::new("sc.exe")
        .args(["query", &svc_name])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if exists {
        stop_service_and_wait(&svc_name, Duration::from_secs(6));
    }

    copy_self_to_system_path(&target)?;

    let clean_device: String = device_name
        .chars()
        .filter(|c| !matches!(c, '"' | '\r' | '\n'))
        .take(64)
        .collect();
    let display_name = if clean_device.is_empty() {
        format!("Tether Remote Agent ({})", sanitize_service_id(client_key_id))
    } else {
        format!("Tether Remote Agent ({})", clean_device)
    };
    let bin_path = format!("\"{}\" --service {}", target.display(), svc_name);

    let sc_out = if exists {
        Command::new("sc.exe")
            .args([
                "config",
                &svc_name,
                "binPath=",
                &bin_path,
                "start=",
                "auto",
                "DisplayName=",
                &display_name,
                "obj=",
                "LocalSystem",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Failed to execute sc.exe config: {}", e))?
    } else {
        Command::new("sc.exe")
            .args([
                "create",
                &svc_name,
                "binPath=",
                &bin_path,
                "start=",
                "auto",
                "DisplayName=",
                &display_name,
                "obj=",
                "LocalSystem",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Failed to execute sc.exe create: {}", e))?
    };

    if !sc_out.status.success() {
        let stderr = String::from_utf8_lossy(&sc_out.stderr);
        let stdout = String::from_utf8_lossy(&sc_out.stdout);
        return Err(format!(
            "sc.exe {} failed: {} {}",
            if exists { "config" } else { "create" },
            stderr.trim(),
            stdout.trim()
        ));
    }

    let desc = format!(
        "Tether zero-trust remote management agent ({} / {}). Provides unattended remote access across boot, logon screen, and all users.",
        clean_device, client_key_id
    );
    let _ = Command::new("sc.exe")
        .args(["description", &svc_name, &desc])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    // Auto-restart on crash or self-update exit (failureflag=1 enables recovery on non-zero clean stops too).
    let _ = Command::new("sc.exe")
        .args([
            "failure",
            &svc_name,
            "reset=",
            "86400",
            "actions=",
            "restart/3000/restart/5000/restart/10000",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let _ = Command::new("sc.exe")
        .args(["failureflag", &svc_name, "1"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    // Start the service immediately so the device comes online right away.
    let start_out = Command::new("sc.exe")
        .args(["start", &svc_name])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Failed to execute sc.exe start: {}", e))?;

    if !start_out.status.success() {
        let stdout = String::from_utf8_lossy(&start_out.stdout);
        let stderr = String::from_utf8_lossy(&start_out.stderr);
        // 1056 = already running; tolerate that.
        if !stdout.contains("1056") && !stderr.contains("1056") {
            return Err(format!(
                "Service '{}' was created but failed to start: {} {}",
                svc_name,
                stderr.trim(),
                stdout.trim()
            ));
        }
    }

    Ok(format!(
        "Installed and started Windows Service '{}' ({})",
        svc_name,
        target.display()
    ))
}

/// Removes the Windows Service registration.
/// If `stop_now` is true (e.g. `--uninstall` or key revocation), stops the service immediately.
/// If `stop_now` is false (live dashboard "Disable Persistence" from an active service worker),
/// disables and marks the service for deletion so the current session stays alive until exit.
pub fn uninstall_windows_service(svc_name: &str, client_key_id: &str, stop_now: bool) {
    let _ = Command::new("sc.exe")
        .args(["config", svc_name, "start=", "disabled"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    if stop_now {
        stop_service_and_wait(svc_name, Duration::from_secs(5));
    }
    let _ = Command::new("sc.exe")
        .args(["delete", svc_name])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    if stop_now {
        let target = system_install_target_path(client_key_id);
        let current = std::env::current_exe().ok();
        let is_self = match (
            current.and_then(|c| std::fs::canonicalize(c).ok()),
            std::fs::canonicalize(&target).ok(),
        ) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        };
        if !is_self {
            let _ = std::fs::remove_file(&target);
        }
    }
}

/// Detailed result from attempting to attach the calling thread to the active Windows input desktop.
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
#[derive(Debug, Clone, Default)]
pub struct DesktopSyncStatus {
    pub switched: bool,
    pub access_denied: bool,
    pub set_desktop_error: Option<u32>,
    pub desktop_name: Option<String>,
}

/// Attaches the calling thread to the currently active Windows input desktop
/// (`WinSta0\Default`, `WinSta0\Winlogon` for the logon/lock screen & UAC prompts, or screensaver)
/// whenever the active desktop differs from the thread's current desktop.
/// Returns `true` if the thread switched to a different desktop.
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
pub fn sync_thread_to_input_desktop() -> bool {
    sync_thread_to_input_desktop_detailed().switched
}

#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
pub fn sync_thread_to_input_desktop_detailed() -> DesktopSyncStatus {
    use std::cell::Cell;
    const DESKTOP_READ_AND_SWITCH: u32 = 0x0001 | 0x0040 | 0x0100; // READOBJECTS | ENUMERATE | SWITCHDESKTOP

    thread_local! {
        static OWNED_DESKTOP: Cell<*mut core::ffi::c_void> = const { Cell::new(null_mut()) };
    }

    let mut status = DesktopSyncStatus::default();
    unsafe {
        let mut input_desk = OpenInputDesktop(0, 0, MAXIMUM_ALLOWED);
        if input_desk.is_null() {
            let err1 = GetLastError();
            input_desk = OpenInputDesktop(0, 0, DESKTOP_READ_AND_SWITCH);
            if input_desk.is_null() {
                let err2 = GetLastError();
                if err1 == ERROR_ACCESS_DENIED || err2 == ERROR_ACCESS_DENIED {
                    status.access_denied = true;
                }
                return status;
            }
        }
        let current_desk = GetThreadDesktop(GetCurrentThreadId());
        let cur_name = desktop_name(current_desk);
        let inp_name = desktop_name(input_desk);
        let same_name = match (&cur_name, &inp_name) {
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            _ => false,
        };
        if same_name {
            status.desktop_name = cur_name;
            CloseDesktop(input_desk);
            return status;
        }
        let switched = SetThreadDesktop(input_desk) != 0;
        if switched {
            // Only close a desktop handle that we previously opened via OpenInputDesktop;
            // never close the system-owned handle returned by GetThreadDesktop.
            OWNED_DESKTOP.with(|slot| {
                let prev = slot.replace(input_desk);
                if !prev.is_null() {
                    CloseDesktop(prev);
                }
            });
            status.switched = true;
            status.desktop_name = inp_name;
        } else {
            status.set_desktop_error = Some(GetLastError());
            status.desktop_name = cur_name;
            CloseDesktop(input_desk);
        }
    }
    status
}

/// Persistent Win32 GDI capturer backed by a reusable top-down 32-bit `CreateDIBSection`.
/// Eliminates per-frame `CreateCompatibleBitmap`/`GetDIBits` allocations, zero-fills,
/// and BGRA->RGBA pixel swaps while acquiring a fresh screen DC per frame so display
/// sleep, resolution changes, or desktop switches never leave a stale screen DC handle.
/// Uses `SRCCOPY` first to avoid DWM's slow `CAPTUREBLT` stall, automatically falling
/// back to `SRCCOPY | CAPTUREBLT` only if `SRCCOPY` fails.
#[cfg(feature = "desktop")]
pub struct Win32GdiCapturer {
    hdc_mem: HDC,
    hbitmap: HBITMAP,
    prev_obj: HGDIOBJ,
    bits_ptr: *const u8,
    width: u32,
    height: u32,
}

#[cfg(feature = "desktop")]
impl Win32GdiCapturer {
    pub fn new(width: u32, height: u32) -> Result<Self, (u32, String)> {
        if width == 0 || height == 0 || width > 16384 || height > 16384 {
            return Err((0, format!("Invalid capture dimensions {}x{}", width, height)));
        }
        unsafe {
            let hdc_screen = GetDC(null_mut());
            if hdc_screen.is_null() {
                let err = GetLastError();
                return Err((
                    if err == 0 { ERROR_INVALID_HANDLE } else { err },
                    format!("GetDC(NULL) failed (Win32 error {})", err),
                ));
            }
            let hdc_mem = CreateCompatibleDC(hdc_screen);
            if hdc_mem.is_null() {
                let err = GetLastError();
                ReleaseDC(null_mut(), hdc_screen);
                return Err((err, format!("CreateCompatibleDC failed (Win32 error {})", err)));
            }

            let mut bmi: BITMAPINFO = std::mem::zeroed();
            bmi.bmiHeader = BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: width as i32,
                biHeight: -(height as i32), // top-down DIB
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                biSizeImage: 0,
                biXPelsPerMeter: 0,
                biYPelsPerMeter: 0,
                biClrUsed: 0,
                biClrImportant: 0,
            };

            let mut bits_raw: *mut core::ffi::c_void = null_mut();
            let hbitmap = CreateDIBSection(
                hdc_screen,
                &bmi,
                DIB_RGB_COLORS,
                &mut bits_raw,
                null_mut(),
                0,
            );
            ReleaseDC(null_mut(), hdc_screen);
            if hbitmap.is_null() || bits_raw.is_null() {
                let err = GetLastError();
                if !hbitmap.is_null() {
                    DeleteObject(hbitmap as HGDIOBJ);
                }
                DeleteDC(hdc_mem);
                return Err((
                    if err == 0 { ERROR_INVALID_HANDLE } else { err },
                    format!("CreateDIBSection({}x{}) failed (Win32 error {})", width, height, err),
                ));
            }

            let prev_obj = SelectObject(hdc_mem, hbitmap as HGDIOBJ);
            if prev_obj.is_null() {
                let err = GetLastError();
                DeleteObject(hbitmap as HGDIOBJ);
                DeleteDC(hdc_mem);
                return Err((err, format!("SelectObject failed (Win32 error {})", err)));
            }

            Ok(Self {
                hdc_mem,
                hbitmap,
                prev_obj,
                bits_ptr: bits_raw as *const u8,
                width,
                height,
            })
        }
    }

    #[inline]
    pub fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    /// Blits the screen rectangle `(x, y, width, height)` directly into the DIBSection memory.
    /// Read the captured pixels afterward with [`Self::as_bgra_slice`].
    pub fn capture_into_dib(&mut self, x: i32, y: i32) -> Result<(), (u32, String)> {
        unsafe {
            let hdc_screen = GetDC(null_mut());
            if hdc_screen.is_null() {
                let err = GetLastError();
                return Err((
                    if err == 0 { ERROR_INVALID_HANDLE } else { err },
                    format!("GetDC(NULL) failed (Win32 error {})", err),
                ));
            }
            let w = self.width as i32;
            let h = self.height as i32;
            let mut blt_ok = BitBlt(self.hdc_mem, 0, 0, w, h, hdc_screen, x, y, SRCCOPY);
            if blt_ok == 0 {
                blt_ok = BitBlt(
                    self.hdc_mem,
                    0,
                    0,
                    w,
                    h,
                    hdc_screen,
                    x,
                    y,
                    SRCCOPY | CAPTUREBLT,
                );
            }
            let err = if blt_ok == 0 { GetLastError() } else { 0 };
            ReleaseDC(null_mut(), hdc_screen);
            if blt_ok == 0 {
                return Err((
                    if err == 0 { ERROR_INVALID_HANDLE } else { err },
                    format!("BitBlt failed (Win32 error {})", err),
                ));
            }
            Ok(())
        }
    }

    /// Returns a zero-copy view of the DIBSection's top-down 32-bit BGRA pixel buffer.
    #[inline]
    pub fn as_bgra_slice(&self) -> &[u8] {
        let len = (self.width as usize) * (self.height as usize) * 4;
        unsafe { std::slice::from_raw_parts(self.bits_ptr, len) }
    }
}

#[cfg(feature = "desktop")]
impl Drop for Win32GdiCapturer {
    fn drop(&mut self) {
        unsafe {
            if !self.hdc_mem.is_null() && !self.prev_obj.is_null() {
                SelectObject(self.hdc_mem, self.prev_obj);
            }
            if !self.hbitmap.is_null() {
                DeleteObject(self.hbitmap as HGDIOBJ);
            }
            if !self.hdc_mem.is_null() {
                DeleteDC(self.hdc_mem);
            }
        }
    }
}

/// Captures a screen rectangle directly via Win32 GDI (`GetDC(NULL)` + `BitBlt`),
/// returning tightly packed BGRA pixels (`width * height * 4`) with no channel-swap overhead.
#[cfg(feature = "desktop")]
pub fn capture_rect_win32_bgra(
    x: i32,
    y: i32,
    width: u32,
    height: u32,
) -> Result<Vec<u8>, (u32, String)> {
    if width == 0 || height == 0 || width > 16384 || height > 16384 {
        return Err((0, format!("Invalid capture dimensions {}x{}", width, height)));
    }
    let w = width as i32;
    let h = height as i32;

    struct ScreenDcGuard(HDC);
    impl Drop for ScreenDcGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    ReleaseDC(null_mut(), self.0);
                }
            }
        }
    }
    struct MemDcGuard(HDC);
    impl Drop for MemDcGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    DeleteDC(self.0);
                }
            }
        }
    }
    struct BitmapGuard(HBITMAP);
    impl Drop for BitmapGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    DeleteObject(self.0 as HGDIOBJ);
                }
            }
        }
    }

    unsafe {
        let hdc_screen = GetDC(null_mut());
        if hdc_screen.is_null() {
            let err = GetLastError();
            return Err((
                if err == 0 { ERROR_INVALID_HANDLE } else { err },
                format!("GetDC(NULL) failed (Win32 error {})", err),
            ));
        }
        let _screen_guard = ScreenDcGuard(hdc_screen);

        let hdc_mem = CreateCompatibleDC(hdc_screen);
        if hdc_mem.is_null() {
            let err = GetLastError();
            return Err((err, format!("CreateCompatibleDC failed (Win32 error {})", err)));
        }
        let _mem_guard = MemDcGuard(hdc_mem);

        let hbitmap = CreateCompatibleBitmap(hdc_screen, w, h);
        if hbitmap.is_null() {
            let err = GetLastError();
            return Err((
                err,
                format!("CreateCompatibleBitmap({}x{}) failed (Win32 error {})", w, h, err),
            ));
        }
        let _bmp_guard = BitmapGuard(hbitmap);

        let prev_obj = SelectObject(hdc_mem, hbitmap as HGDIOBJ);
        if prev_obj.is_null() {
            let err = GetLastError();
            return Err((err, format!("SelectObject failed (Win32 error {})", err)));
        }

        let mut blt_ok = BitBlt(hdc_mem, 0, 0, w, h, hdc_screen, x, y, SRCCOPY);
        if blt_ok == 0 {
            blt_ok = BitBlt(hdc_mem, 0, 0, w, h, hdc_screen, x, y, SRCCOPY | CAPTUREBLT);
        }
        if blt_ok == 0 {
            let err = GetLastError();
            SelectObject(hdc_mem, prev_obj);
            return Err((
                if err == 0 { ERROR_INVALID_HANDLE } else { err },
                format!("BitBlt failed (Win32 error {})", err),
            ));
        }

        let mut bmi: BITMAPINFO = std::mem::zeroed();
        bmi.bmiHeader = BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: w,
            biHeight: -h, // top-down DIB
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            biSizeImage: 0,
            biXPelsPerMeter: 0,
            biYPelsPerMeter: 0,
            biClrUsed: 0,
            biClrImportant: 0,
        };

        let mut buf = vec![0u8; (width as usize) * (height as usize) * 4];
        let lines = GetDIBits(
            hdc_mem,
            hbitmap,
            0,
            height,
            buf.as_mut_ptr() as *mut _,
            &mut bmi,
            DIB_RGB_COLORS,
        );
        SelectObject(hdc_mem, prev_obj);

        if lines == 0 {
            let err = GetLastError();
            return Err((err, format!("GetDIBits failed (Win32 error {})", err)));
        }

        Ok(buf)
    }
}

/// Captures a screen rectangle on a brand-new OS thread with no prior USER/GDI desktop
/// affinity, ensuring `SetThreadDesktop` cannot fail with `ERROR_BUSY` when switching
/// between `WinSta0\Default` and `WinSta0\Winlogon`. Returns BGRA pixels.
#[cfg(feature = "desktop")]
pub fn capture_rect_on_fresh_desktop_thread_bgra(
    x: i32,
    y: i32,
    width: u32,
    height: u32,
) -> Result<Vec<u8>, (u32, String)> {
    let handle = std::thread::Builder::new()
        .name("tether-gdi-capture".to_string())
        .spawn(move || {
            let sync = sync_thread_to_input_desktop_detailed();
            if sync.access_denied {
                return Err((
                    ERROR_ACCESS_DENIED,
                    "OpenInputDesktop denied (secure desktop active)".to_string(),
                ));
            }
            capture_rect_win32_bgra(x, y, width, height)
        })
        .map_err(|e| (0, format!("Failed to spawn capture thread: {}", e)))?;

    handle
        .join()
        .unwrap_or_else(|_| Err((0, "Capture helper thread panicked".to_string())))
}

#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
unsafe fn desktop_name(hdesk: *mut core::ffi::c_void) -> Option<String> {
    if hdesk.is_null() {
        return None;
    }
    let mut needed: u32 = 0;
    GetUserObjectInformationW(hdesk, UOI_NAME as i32, null_mut(), 0, &mut needed);
    if needed == 0 || needed > 4096 {
        return None;
    }
    let mut buf = vec![0u16; (needed as usize + 1) / 2];
    if GetUserObjectInformationW(
        hdesk,
        UOI_NAME as i32,
        buf.as_mut_ptr() as *mut _,
        needed,
        &mut needed,
    ) == 0
    {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..end]))
}

// ============================================================================
// Native Windows Service Control Manager (SCM) Supervisor (`--service`)
// ============================================================================

fn set_scm_status(state: u32, controls: u32, win32_exit: u32, svc_exit: u32, wait_hint: u32) {
    let raw = STATUS_HANDLE_RAW.load(Ordering::SeqCst);
    if raw == 0 {
        return;
    }
    let handle = raw as SERVICE_STATUS_HANDLE;
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: controls,
        dwWin32ExitCode: win32_exit,
        dwServiceSpecificExitCode: svc_exit,
        dwCheckPoint: 0,
        dwWaitHint: wait_hint,
    };
    unsafe {
        SetServiceStatus(handle, &status);
    }
}

unsafe extern "system" fn service_control_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut core::ffi::c_void,
    _context: *mut core::ffi::c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            SERVICE_STOP_REQUESTED.store(true, Ordering::SeqCst);
            set_scm_status(SERVICE_STOP_PENDING, 0, 0, 0, 5000);
            0
        }
        SERVICE_CONTROL_SESSIONCHANGE => {
            SESSION_CHANGE_SIGNALED.store(true, Ordering::SeqCst);
            0
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        _ => 0,
    }
}

struct SpawnedWorker {
    process_handle: HANDLE,
    session_id: u32,
}

impl SpawnedWorker {
    fn poll_exit_code(&self) -> Option<u32> {
        unsafe {
            let mut code: u32 = 0;
            if GetExitCodeProcess(self.process_handle, &mut code) != 0 && code != STILL_ACTIVE_CODE
            {
                Some(code)
            } else {
                None
            }
        }
    }

    fn terminate_and_close(self) {
        unsafe {
            TerminateProcess(self.process_handle, 0);
            WaitForSingleObject(self.process_handle, 3000);
            CloseHandle(self.process_handle);
        }
    }

    fn close(self) {
        unsafe {
            CloseHandle(self.process_handle);
        }
    }
}

/// Spawns `"<exe>" --service-worker <svc_name>` as `NT AUTHORITY\SYSTEM` inside `target_session_id`
/// using `CreateProcessAsUserW` on `WinSta0\Default`, allowing full desktop capture and input
/// across the Windows logon screen, UAC prompts, and any logged-in user session.
fn spawn_worker_in_session(
    exe_path: &Path,
    svc_name: &str,
    target_session_id: u32,
) -> Result<SpawnedWorker, String> {
    let cmd_line = format!("\"{}\" --service-worker {}", exe_path.display(), svc_name);
    let mut cmd_w = to_wide_null(&cmd_line);
    let mut desktop_w = to_wide_null(r"winsta0\default");

    unsafe {
        let mut self_token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut self_token) == 0 {
            return Err(format!("OpenProcessToken failed: {}", GetLastError()));
        }

        let mut dup_token: HANDLE = null_mut();
        let dup_ok = DuplicateTokenEx(
            self_token,
            MAXIMUM_ALLOWED,
            null(),
            SecurityIdentification,
            TokenPrimary,
            &mut dup_token,
        );
        CloseHandle(self_token);
        if dup_ok == 0 {
            return Err(format!("DuplicateTokenEx failed: {}", GetLastError()));
        }

        let sid = target_session_id;
        let set_ok = SetTokenInformation(
            dup_token,
            TokenSessionId,
            &sid as *const u32 as *const _,
            std::mem::size_of::<u32>() as u32,
        );
        if set_ok == 0 {
            let err = GetLastError();
            CloseHandle(dup_token);
            return Err(format!(
                "SetTokenInformation(TokenSessionId={}) failed: {}",
                sid, err
            ));
        }

        let mut si: STARTUPINFOW = std::mem::zeroed();
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        si.lpDesktop = desktop_w.as_mut_ptr();

        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        let create_ok = CreateProcessAsUserW(
            dup_token,
            null(),
            cmd_w.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            null(),
            null(),
            &si,
            &mut pi,
        );
        let err = GetLastError();
        CloseHandle(dup_token);

        if create_ok == 0 {
            return Err(format!(
                "CreateProcessAsUserW(session={}) failed: {}",
                sid, err
            ));
        }
        CloseHandle(pi.hThread);
        Ok(SpawnedWorker {
            process_handle: pi.hProcess,
            session_id: sid,
        })
    }
}

/// Fallback when no interactive console session exists yet (early boot or headless Server Core):
/// runs the worker in Session 0 so Terminal, Files, Scripts, and Telemetry come online immediately.
fn spawn_worker_session0(exe_path: &Path, svc_name: &str) -> Result<SpawnedWorker, String> {
    use std::os::windows::io::IntoRawHandle;
    let child = Command::new(exe_path)
        .args(["--service-worker", svc_name])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("Failed to spawn Session 0 worker: {}", e))?;
    Ok(SpawnedWorker {
        process_handle: child.into_raw_handle() as HANDLE,
        session_id: INVALID_SESSION_ID,
    })
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let svc_name = ACTIVE_SERVICE_NAME
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .unwrap_or_else(|| "TetherAgent".to_string());
    let key_id = ACTIVE_SERVICE_KEY_ID
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .unwrap_or_default();

    let svc_w = to_wide_null(&svc_name);
    let handle = RegisterServiceCtrlHandlerExW(
        svc_w.as_ptr(),
        Some(service_control_handler),
        null_mut(),
    );
    if handle.is_null() {
        return;
    }
    STATUS_HANDLE_RAW.store(handle as usize, Ordering::SeqCst);
    set_scm_status(SERVICE_START_PENDING, 0, 0, 0, 5000);

    // Clean up any leftover `.exe.old` binary from a prior self-update.
    if let Ok(exe) = std::env::current_exe() {
        let old = exe.with_extension("exe.old");
        let _ = std::fs::remove_file(old);
    }

    let accepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_SESSIONCHANGE;
    set_scm_status(SERVICE_RUNNING, accepted, 0, 0, 0);

    let exe_path = match std::env::current_exe() {
        Ok(p) => p,
        Err(_) => {
            set_scm_status(SERVICE_STOPPED, 0, 1, 0, 0);
            return;
        }
    };

    let mut worker: Option<SpawnedWorker> = None;
    let mut exit_win32: u32 = 0;
    let mut exit_specific: u32 = 0;

    while !SERVICE_STOP_REQUESTED.load(Ordering::SeqCst) {
        let active_sid = WTSGetActiveConsoleSessionId();

        // Check if existing worker exited or needs to move to a newly active console session.
        if let Some(ref w) = worker {
            if let Some(code) = w.poll_exit_code() {
                let finished = worker.take().unwrap();
                finished.close();

                if code == SERVICE_WORKER_REVOKED_EXIT_CODE {
                    // Key revoked by server: delete the service and stop permanently.
                    uninstall_windows_service(&svc_name, &key_id, false);
                    break;
                }
                if code == SERVICE_WORKER_UPDATED_EXIT_CODE {
                    // Binary was replaced on disk: exit with service-specific code so SCM
                    // recovery restarts the service from the newly installed executable.
                    exit_win32 = ERROR_SERVICE_SPECIFIC_ERROR;
                    exit_specific = SERVICE_WORKER_UPDATED_EXIT_CODE;
                    break;
                }
                // Transient crash / session logoff: brief backoff before respawn.
                for _ in 0..4 {
                    if SERVICE_STOP_REQUESTED.load(Ordering::SeqCst) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(500));
                }
            } else if active_sid != INVALID_SESSION_ID && w.session_id != active_sid {
                // Active console session changed (boot -> logon session, or Fast User Switch):
                // transition worker cleanly into the new active session.
                let old = worker.take().unwrap();
                old.terminate_and_close();
            }
        }

        if SERVICE_STOP_REQUESTED.load(Ordering::SeqCst) {
            break;
        }

        if worker.is_none() {
            let spawned = if active_sid != INVALID_SESSION_ID {
                spawn_worker_in_session(&exe_path, &svc_name, active_sid)
                    .or_else(|_| spawn_worker_session0(&exe_path, &svc_name))
            } else {
                spawn_worker_session0(&exe_path, &svc_name)
            };
            if let Ok(w) = spawned {
                worker = Some(w);
            }
        }

        SESSION_CHANGE_SIGNALED.store(false, Ordering::SeqCst);
        for _ in 0..4 {
            if SERVICE_STOP_REQUESTED.load(Ordering::SeqCst)
                || SESSION_CHANGE_SIGNALED.load(Ordering::SeqCst)
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    if let Some(w) = worker.take() {
        w.terminate_and_close();
    }

    set_scm_status(SERVICE_STOPPED, 0, exit_win32, exit_specific, 0);
}

/// Entry point for `--service [service_name]`. Hands control to the Windows Service Control Manager.
pub fn run_windows_service(client_key_id: &str, explicit_service_name: Option<String>) -> Result<(), String> {
    let svc_name = explicit_service_name.unwrap_or_else(|| service_name(client_key_id));
    if let Ok(mut g) = ACTIVE_SERVICE_NAME.lock() {
        *g = Some(svc_name.clone());
    }
    if let Ok(mut g) = ACTIVE_SERVICE_KEY_ID.lock() {
        *g = Some(client_key_id.to_string());
    }

    let mut svc_w = to_wide_null(&svc_name);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: svc_w.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: null_mut(),
            lpServiceProc: None,
        },
    ];

    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "StartServiceCtrlDispatcherW failed (Win32 error {}). '--service' must be launched by the Windows Service Control Manager.",
            err
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_name_and_system_path_are_sanitized() {
        assert_eq!(service_name("key_fca457b91a9c"), "TetherAgent-fca457b91a9c");
        assert_eq!(service_name("../bad!id"), "TetherAgent-badid");
        let p = system_install_target_path("key_fca457b91a9c");
        let s = p.to_string_lossy().to_ascii_lowercase();
        assert!(s.contains(r"tether\agents\fca457b91a9c\tether-agent.exe"));
    }
}
