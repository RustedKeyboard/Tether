use std::fs;
use std::path::{Path, PathBuf};
#[cfg(any(windows, unix))]
use std::process::Command;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn sanitize_id(raw: &str) -> String {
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

pub fn task_or_unit_name(client_key_id: &str) -> String {
    let short = sanitize_id(client_key_id);
    if cfg!(windows) {
        format!("Tether-Agent-{}", short)
    } else if cfg!(target_os = "macos") {
        format!("com.tether.agent.{}", short)
    } else if cfg!(target_os = "freebsd") {
        format!("tether_agent_{}", short.replace('-', "_"))
    } else {
        format!("tether-agent-{}.service", short)
    }
}

#[cfg(windows)]
fn user_install_target_path(client_key_id: &str) -> Result<PathBuf, String> {
    let short = sanitize_id(client_key_id);
    let base = std::env::var("LOCALAPPDATA")
        .or_else(|_| std::env::var("APPDATA"))
        .map(PathBuf::from)
        .map_err(|_| "Could not locate LOCALAPPDATA directory".to_string())?;
    Ok(base
        .join("Tether")
        .join("agents")
        .join(&short)
        .join("tether-agent.exe"))
}

#[cfg(windows)]
fn current_windows_user_id() -> Option<String> {
    use std::os::windows::process::CommandExt;
    if let Ok(out) = Command::new("whoami.exe")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !text.is_empty() {
                return Some(text);
            }
        }
    }
    let user = std::env::var("USERNAME").ok()?;
    if user.trim().is_empty() {
        return None;
    }
    if let Ok(domain) = std::env::var("USERDOMAIN") {
        if !domain.trim().is_empty() {
            return Some(format!("{}\\{}", domain.trim(), user.trim()));
        }
    }
    Some(user.trim().to_string())
}

#[cfg(windows)]
const HKCU_RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";

#[cfg(windows)]
fn install_hkcu_run(value_name: &str, exe_path: &Path) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    let cmd_val = format!("\"{}\" --background", exe_path.display());
    let out = Command::new("reg.exe")
        .args([
            "add",
            HKCU_RUN_KEY,
            "/v",
            value_name,
            "/t",
            "REG_SZ",
            "/d",
            &cmd_val,
            "/f",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Failed to invoke reg.exe: {}", e))?;
    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        Err(format!(
            "reg add HKCU\\...\\Run failed: {} {}",
            stderr.trim(),
            stdout.trim()
        ))
    }
}

#[cfg(windows)]
fn uninstall_hkcu_run(value_name: &str) {
    use std::os::windows::process::CommandExt;
    let _ = Command::new("reg.exe")
        .args(["delete", HKCU_RUN_KEY, "/v", value_name, "/f"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
}

#[cfg(windows)]
fn is_hkcu_run_installed(value_name: &str) -> bool {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null_mut};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
    };
    let subkey_w: Vec<u16> = OsStr::new(r"Software\Microsoft\Windows\CurrentVersion\Run")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let val_w: Vec<u16> = OsStr::new(value_name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let mut hkey: HKEY = null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return false;
        }
        let mut data_len: u32 = 0;
        let rc = RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut data_len,
        );
        RegCloseKey(hkey);
        rc == 0 && data_len > 0
    }
}

#[cfg(all(not(windows), not(target_os = "macos")))]
fn is_unix_root() -> bool {
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                if let Some(first) = rest.split_whitespace().next() {
                    return first == "0";
                }
            }
        }
    }
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false)
}

pub fn install_target_path(client_key_id: &str) -> Result<PathBuf, String> {
    #[cfg(not(windows))]
    let short = sanitize_id(client_key_id);
    #[cfg(windows)]
    {
        if crate::win_service::is_elevated()
            || crate::win_service::is_running_as_system()
            || crate::win_service::is_running_from_program_data()
        {
            return Ok(crate::win_service::system_install_target_path(client_key_id));
        }
        user_install_target_path(client_key_id)
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var("HOME")
            .map(PathBuf::from)
            .map_err(|_| "Could not locate HOME directory".to_string())?;
        Ok(home
            .join("Library")
            .join("Application Support")
            .join("Tether")
            .join("agents")
            .join(&short)
            .join("tether-agent"))
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        if is_unix_root() {
            Ok(PathBuf::from("/opt/tether/agents")
                .join(&short)
                .join("tether-agent"))
        } else {
            let home = std::env::var("HOME")
                .map(PathBuf::from)
                .map_err(|_| "Could not locate HOME directory".to_string())?;
            Ok(home
                .join(".local/share/tether/agents")
                .join(&short)
                .join("tether-agent"))
        }
    }
}

#[allow(dead_code)]
pub fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[allow(dead_code)]
pub fn build_windows_task_xml(
    exe_path: &Path,
    description: &str,
    user_id: Option<&str>,
) -> String {
    let exe_str = xml_escape(&exe_path.to_string_lossy());
    let desc_str = xml_escape(description);
    let user_xml = user_id
        .map(|u| u.trim())
        .filter(|u| !u.is_empty())
        .map(|u| format!("\n      <UserId>{}</UserId>", xml_escape(u)))
        .unwrap_or_default();
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>{desc}</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>{user_xml}
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">{user_xml}
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>true</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>999</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{exe}</Command>
      <Arguments>--background</Arguments>
    </Exec>
  </Actions>
</Task>
"#,
        desc = desc_str,
        exe = exe_str,
        user_xml = user_xml
    )
}

#[allow(dead_code)]
pub fn build_macos_launch_agent_plist(label: &str, exe_path: &Path) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe}</string>
    <string>--background</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ThrottleInterval</key>
  <integer>5</integer>
</dict>
</plist>
"#,
        label = xml_escape(label),
        exe = xml_escape(&exe_path.to_string_lossy())
    )
}

#[allow(dead_code)]
pub fn build_systemd_unit(exe_path: &Path, description: &str, is_root: bool) -> String {
    let wanted_by = if is_root {
        "multi-user.target"
    } else {
        "default.target"
    };
    let clean_desc = description.replace(['\r', '\n'], " ");
    format!(
        "[Unit]\n\
         Description={desc}\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart=\"{exe}\" --background\n\
         Restart=always\n\
         RestartSec=5\n\
         RestartPreventExitStatus=2\n\
         \n\
         [Install]\n\
         WantedBy={wanted}\n",
        desc = clean_desc,
        exe = exe_path.display(),
        wanted = wanted_by
    )
}

#[allow(dead_code)]
pub fn build_freebsd_rc_script(service_name: &str, exe_path: &Path, description: &str) -> String {
    format!(
        "#!/bin/sh\n\
         # PROVIDE: {name}\n\
         # REQUIRE: NETWORKING\n\
         # KEYWORD: shutdown\n\
         # {desc}\n\
         . /etc/rc.subr\n\
         name=\"{name}\"\n\
         rcvar={name}_enable\n\
         pidfile=\"/var/run/${{name}}.pid\"\n\
         command=\"/usr/sbin/daemon\"\n\
         command_args=\"-P ${{pidfile}} -r -f {exe} --background\"\n\
         load_rc_config $name\n\
         : ${{{name}_enable:=NO}}\n\
         run_rc_command \"$1\"\n",
        name = service_name,
        desc = description,
        exe = exe_path.display(),
    )
}

#[allow(dead_code)]
pub fn build_openrc_script(exe_path: &Path, description: &str) -> String {
    format!(
        "#!/sbin/openrc-run\n\
         description=\"{desc}\"\n\
         command=\"{exe}\"\n\
         command_args=\"--background\"\n\
         command_background=\"yes\"\n\
         pidfile=\"/run/${{RC_SVCNAME}}.pid\"\n\
         supervisor=\"supervise-daemon\"\n\
         depend() {{\n\
             need net\n\
         }}\n",
        desc = description,
        exe = exe_path.display(),
    )
}

#[cfg(windows)]
pub fn detach_console_if_windows() {
    #[link(name = "kernel32")]
    extern "system" {
        fn FreeConsole() -> i32;
    }
    unsafe {
        let _ = FreeConsole();
    }
}

#[cfg(not(windows))]
pub fn detach_console_if_windows() {}

fn copy_self_to_install_path(target: &Path) -> Result<(), String> {
    let current = std::env::current_exe()
        .map_err(|e| format!("Failed to determine current executable path: {}", e))?;
    let same_file = match (fs::canonicalize(&current), fs::canonicalize(target)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    if same_file {
        return Ok(());
    }
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create '{}': {}", parent.display(), e))?;
    }
    let tmp = target.with_extension("install.tmp");
    fs::copy(&current, &tmp)
        .map_err(|e| format!("Failed to copy agent to '{}': {}", tmp.display(), e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755));
    }
    if let Err(e) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "Failed to finalize installed agent '{}': {}",
            target.display(),
            e
        ));
    }
    Ok(())
}

pub fn install_self(client_key_id: &str, device_name: &str) -> Result<String, String> {
    #[cfg(windows)]
    {
        // When running elevated (Administrator / SYSTEM), install as a native Windows Service
        // under LocalSystem so the agent runs at boot, on the logon/lock screen, across UAC,
        // and for all Windows users.
        if crate::win_service::is_elevated() {
            let task_name = task_or_unit_name(client_key_id);
            use std::os::windows::process::CommandExt;
            let _ = Command::new("schtasks.exe")
                .args(["/Delete", "/TN", &task_name, "/F"])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            uninstall_hkcu_run(&task_name);
            return crate::win_service::install_windows_service(client_key_id, device_name);
        }

        // Standard (non-elevated) user fallback: install per-user under %LOCALAPPDATA% with a
        // current-user-scoped Scheduled Task, falling back to HKCU\...\Run if Task Scheduler
        // is blocked by Group Policy.
        let target = user_install_target_path(client_key_id)?;
        copy_self_to_install_path(&target)?;
        let desc = format!("Tether Agent ({} / {})", device_name, client_key_id);

        use std::os::windows::process::CommandExt;
        let task_name = task_or_unit_name(client_key_id);
        let user_id = current_windows_user_id();
        let xml = build_windows_task_xml(&target, &desc, user_id.as_deref());
        let xml_path = target.with_extension("task.xml");
        // Task Scheduler XML expects UTF-16LE with BOM when encoding="UTF-16".
        let mut utf16_bytes = vec![0xFFu8, 0xFEu8];
        for unit in xml.encode_utf16() {
            utf16_bytes.extend_from_slice(&unit.to_le_bytes());
        }
        fs::write(&xml_path, &utf16_bytes)
            .map_err(|e| format!("Failed to write task XML: {}", e))?;

        let output = Command::new("schtasks.exe")
            .args([
                "/Create",
                "/TN",
                &task_name,
                "/XML",
                &xml_path.to_string_lossy(),
                "/F",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let _ = fs::remove_file(&xml_path);

        if let Ok(out) = output {
            if out.status.success() {
                return Ok(format!(
                    "Installed per-user Windows logon task '{}' ({})",
                    task_name,
                    target.display()
                ));
            }
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if install_hkcu_run(&task_name, &target).is_ok() {
                return Ok(format!(
                    "Installed per-user Windows startup entry '{}' in HKCU\\...\\Run ({})",
                    task_name,
                    target.display()
                ));
            }
            return Err(format!(
                "schtasks /Create failed ({} {}) and HKCU Run fallback failed",
                stderr, stdout
            ));
        }

        install_hkcu_run(&task_name, &target)?;
        return Ok(format!(
            "Installed per-user Windows startup entry '{}' in HKCU\\...\\Run ({})",
            task_name,
            target.display()
        ));
    }

    #[cfg(not(windows))]
    let target = install_target_path(client_key_id)?;
    #[cfg(not(windows))]
    copy_self_to_install_path(&target)?;
    #[cfg(not(windows))]
    #[cfg_attr(target_os = "macos", allow(unused_variables))]
    let desc = format!(
        "Tether Agent ({} / {})",
        device_name, client_key_id
    );

    #[cfg(target_os = "macos")]
    {
        let label = task_or_unit_name(client_key_id);
        let home = std::env::var("HOME")
            .map(PathBuf::from)
            .map_err(|_| "HOME not set".to_string())?;
        let agents_dir = home.join("Library").join("LaunchAgents");
        fs::create_dir_all(&agents_dir)
            .map_err(|e| format!("Failed to create '{}': {}", agents_dir.display(), e))?;
        let plist_path = agents_dir.join(format!("{}.plist", label));
        let plist_body = build_macos_launch_agent_plist(&label, &target);
        fs::write(&plist_path, plist_body.as_bytes())
            .map_err(|e| format!("Failed to write '{}': {}", plist_path.display(), e))?;
        let _ = Command::new("launchctl")
            .args(["unload", &plist_path.to_string_lossy()])
            .output();
        let _ = Command::new("launchctl")
            .args(["load", "-w", &plist_path.to_string_lossy()])
            .output();
        Ok(format!(
            "Installed macOS LaunchAgent '{}' ({})",
            label,
            target.display()
        ))
    }

    #[cfg(target_os = "freebsd")]
    {
        use std::os::unix::fs::PermissionsExt;
        let root = is_unix_root();
        let svc_name = task_or_unit_name(client_key_id);
        if root {
            let rc_dir = PathBuf::from("/usr/local/etc/rc.d");
            fs::create_dir_all(&rc_dir)
                .map_err(|e| format!("Failed to create '{}': {}", rc_dir.display(), e))?;
            let rc_path = rc_dir.join(&svc_name);
            let script = build_freebsd_rc_script(&svc_name, &target, &desc);
            fs::write(&rc_path, script.as_bytes())
                .map_err(|e| format!("Failed to write '{}': {}", rc_path.display(), e))?;
            let _ = fs::set_permissions(&rc_path, fs::Permissions::from_mode(0o755));
            let _ = Command::new("sysrc")
                .arg(format!("{}_enable=YES", svc_name))
                .output();
            return Ok(format!(
                "Installed FreeBSD rc.d service '{}' ({})",
                svc_name,
                target.display()
            ));
        }
        install_crontab_reboot(client_key_id, &target)?;
        return Ok(format!(
            "Installed FreeBSD user @reboot cron entry '{}' ({})",
            svc_name,
            target.display()
        ));
    }

    #[cfg(all(not(windows), not(target_os = "macos"), not(target_os = "freebsd")))]
    {
        let root = is_unix_root();
        let short = sanitize_id(client_key_id);
        // Alpine / OpenRC detection when systemd is absent.
        if root && !Path::new("/run/systemd/system").exists() && Path::new("/sbin/openrc-run").exists()
        {
            use std::os::unix::fs::PermissionsExt;
            let svc_name = format!("tether-agent-{}", short);
            let init_path = PathBuf::from("/etc/init.d").join(&svc_name);
            let script = build_openrc_script(&target, &desc);
            fs::write(&init_path, script.as_bytes())
                .map_err(|e| format!("Failed to write '{}': {}", init_path.display(), e))?;
            let _ = fs::set_permissions(&init_path, fs::Permissions::from_mode(0o755));
            let _ = Command::new("rc-update")
                .args(["add", &svc_name, "default"])
                .output();
            return Ok(format!(
                "Installed Alpine OpenRC service '{}' ({})",
                svc_name,
                target.display()
            ));
        }
        if !Path::new("/run/systemd/system").exists()
            && Command::new("systemctl").arg("--version").output().is_err()
        {
            install_crontab_reboot(client_key_id, &target)?;
            return Ok(format!(
                "Installed Linux @reboot cron entry 'tether-agent-{}' ({})",
                short,
                target.display()
            ));
        }
        let unit_name = task_or_unit_name(client_key_id);
        let unit_dir = if root {
            PathBuf::from("/etc/systemd/system")
        } else {
            let home = std::env::var("HOME")
                .map(PathBuf::from)
                .map_err(|_| "HOME not set".to_string())?;
            home.join(".config/systemd/user")
        };
        fs::create_dir_all(&unit_dir)
            .map_err(|e| format!("Failed to create '{}': {}", unit_dir.display(), e))?;
        let unit_path = unit_dir.join(&unit_name);
        let unit_body = build_systemd_unit(&target, &desc, root);
        fs::write(&unit_path, unit_body.as_bytes())
            .map_err(|e| format!("Failed to write '{}': {}", unit_path.display(), e))?;

        let mut reload = Command::new("systemctl");
        if !root {
            reload.arg("--user");
        }
        let _ = reload.arg("daemon-reload").output();

        let mut enable = Command::new("systemctl");
        if !root {
            enable.arg("--user");
        }
        let _ = enable.args(["enable", &unit_name]).output();

        #[cfg(feature = "desktop")]
        if !root {
            if let Ok(home) = std::env::var("HOME") {
                let autostart_dir = PathBuf::from(home).join(".config/autostart");
                if fs::create_dir_all(&autostart_dir).is_ok() {
                    let short = sanitize_id(client_key_id);
                    let desktop_path = autostart_dir.join(format!("tether-agent-{}.desktop", short));
                    let desktop_entry = format!(
                        "[Desktop Entry]\n\
                         Type=Application\n\
                         Name=Tether Agent ({})\n\
                         Exec=\"{}\" --background\n\
                         Hidden=false\n\
                         NoDisplay=true\n\
                         X-GNOME-Autostart-enabled=true\n",
                        device_name,
                        target.display()
                    );
                    let _ = fs::write(&desktop_path, desktop_entry.as_bytes());
                }
            }
        }

        Ok(format!(
            "Installed Linux systemd unit '{}' ({})",
            unit_name,
            target.display()
        ))
    }
}

#[allow(dead_code)]
pub fn uninstall_self(client_key_id: &str) -> Result<String, String> {
    uninstall_self_with_options(client_key_id, None, true)
}

pub fn uninstall_self_with_options(
    client_key_id: &str,
    explicit_service_name: Option<&str>,
    stop_service_now: bool,
) -> Result<String, String> {
    #[cfg(not(windows))]
    let _ = (explicit_service_name, stop_service_now);
    #[cfg(not(windows))]
    let target = install_target_path(client_key_id).ok();

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let task_name = task_or_unit_name(client_key_id);
        let default_svc = crate::win_service::service_name(client_key_id);
        let mut removed_parts: Vec<String> = Vec::new();

        if crate::win_service::is_elevated() || crate::win_service::is_running_as_system() {
            if let Some(svc) = explicit_service_name {
                if !svc.is_empty() && svc != default_svc {
                    crate::win_service::uninstall_windows_service(
                        svc,
                        client_key_id,
                        stop_service_now,
                    );
                    removed_parts.push(format!("service '{}'", svc));
                }
            }
            if crate::win_service::is_service_installed_by_name(&default_svc) || stop_service_now {
                crate::win_service::uninstall_windows_service(
                    &default_svc,
                    client_key_id,
                    stop_service_now,
                );
                removed_parts.push(format!("service '{}'", default_svc));
            }
        }

        let _ = Command::new("schtasks.exe")
            .args(["/Delete", "/TN", &task_name, "/F"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        uninstall_hkcu_run(&task_name);

        if let Ok(p) = user_install_target_path(client_key_id) {
            let current = std::env::current_exe().ok();
            let is_self = match (
                current.and_then(|c| fs::canonicalize(c).ok()),
                fs::canonicalize(&p).ok(),
            ) {
                (Some(a), Some(b)) => a == b,
                _ => false,
            };
            if !is_self {
                let _ = fs::remove_file(&p);
            }
        }
        removed_parts.push(format!("task/startup '{}'", task_name));
        Ok(format!("Removed Windows persistence ({})", removed_parts.join(", ")))
    }

    #[cfg(target_os = "macos")]
    {
        let label = task_or_unit_name(client_key_id);
        if let Ok(home) = std::env::var("HOME") {
            let plist_path = PathBuf::from(home)
                .join("Library")
                .join("LaunchAgents")
                .join(format!("{}.plist", label));
            let _ = Command::new("launchctl")
                .args(["unload", &plist_path.to_string_lossy()])
                .output();
            let _ = fs::remove_file(&plist_path);
        }
        if let Some(ref p) = target {
            let _ = fs::remove_file(p);
        }
        Ok(format!("Removed macOS LaunchAgent '{}'", label))
    }

    #[cfg(target_os = "freebsd")]
    {
        let svc_name = task_or_unit_name(client_key_id);
        if is_unix_root() {
            let _ = Command::new("service").args([&svc_name, "stop"]).output();
            let _ = Command::new("sysrc")
                .args(["-x", &format!("{}_enable", svc_name)])
                .output();
            let _ = fs::remove_file(PathBuf::from("/usr/local/etc/rc.d").join(&svc_name));
        }
        let _ = remove_crontab_reboot(client_key_id);
        if let Some(ref p) = target {
            let _ = fs::remove_file(p);
        }
        return Ok(format!("Removed FreeBSD persistence '{}'", svc_name));
    }

    #[cfg(all(not(windows), not(target_os = "macos"), not(target_os = "freebsd")))]
    {
        let root = is_unix_root();
        let short = sanitize_id(client_key_id);
        if root {
            let openrc_name = format!("tether-agent-{}", short);
            let openrc_path = PathBuf::from("/etc/init.d").join(&openrc_name);
            if openrc_path.exists() {
                let _ = Command::new("rc-update")
                    .args(["del", &openrc_name, "default"])
                    .output();
                let _ = fs::remove_file(&openrc_path);
            }
        }
        let _ = remove_crontab_reboot(client_key_id);
        let unit_name = task_or_unit_name(client_key_id);
        let mut disable = Command::new("systemctl");
        if !root {
            disable.arg("--user");
        }
        let _ = disable.args(["disable", &unit_name]).output();

        let unit_path = if root {
            Some(PathBuf::from("/etc/systemd/system").join(&unit_name))
        } else {
            std::env::var("HOME")
                .ok()
                .map(|h| PathBuf::from(h).join(".config/systemd/user").join(&unit_name))
        };
        if let Some(p) = unit_path {
            let _ = fs::remove_file(p);
        }
        if !root {
            if let Ok(home) = std::env::var("HOME") {
                let short = sanitize_id(client_key_id);
                let _ = fs::remove_file(
                    PathBuf::from(home)
                        .join(".config/autostart")
                        .join(format!("tether-agent-{}.desktop", short)),
                );
            }
        }
        let mut reload = Command::new("systemctl");
        if !root {
            reload.arg("--user");
        }
        let _ = reload.arg("daemon-reload").output();

        if let Some(ref p) = target {
            let _ = fs::remove_file(p);
        }
        Ok(format!("Removed Linux persistence unit '{}'", unit_name))
    }
}

pub fn is_installed(client_key_id: &str) -> bool {
    is_installed_with_service(client_key_id, None)
}

pub fn is_installed_with_service(
    client_key_id: &str,
    explicit_service_name: Option<&str>,
) -> bool {
    #[cfg(not(windows))]
    let _ = explicit_service_name;
    #[cfg(windows)]
    {
        if let Some(svc) = explicit_service_name {
            if !svc.is_empty() && crate::win_service::is_service_installed_by_name(svc) {
                return true;
            }
        }
        if crate::win_service::is_service_installed(client_key_id) {
            return true;
        }
        use std::os::windows::process::CommandExt;
        let task_name = task_or_unit_name(client_key_id);
        let task_ok = Command::new("schtasks.exe")
            .args(["/Query", "/TN", &task_name])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        task_ok || is_hkcu_run_installed(&task_name)
    }

    #[cfg(target_os = "macos")]
    {
        let label = task_or_unit_name(client_key_id);
        std::env::var("HOME")
            .ok()
            .map(|h| {
                PathBuf::from(h)
                    .join("Library")
                    .join("LaunchAgents")
                    .join(format!("{}.plist", label))
                    .exists()
            })
            .unwrap_or(false)
    }

    #[cfg(target_os = "freebsd")]
    {
        let svc_name = task_or_unit_name(client_key_id);
        if PathBuf::from("/usr/local/etc/rc.d").join(&svc_name).exists() {
            return true;
        }
        has_crontab_reboot(client_key_id)
    }

    #[cfg(all(not(windows), not(target_os = "macos"), not(target_os = "freebsd")))]
    {
        let root = is_unix_root();
        let short = sanitize_id(client_key_id);
        if root && PathBuf::from("/etc/init.d").join(format!("tether-agent-{}", short)).exists() {
            return true;
        }
        let unit_name = task_or_unit_name(client_key_id);
        let unit_path = if root {
            Some(PathBuf::from("/etc/systemd/system").join(&unit_name))
        } else {
            std::env::var("HOME")
                .ok()
                .map(|h| PathBuf::from(h).join(".config/systemd/user").join(&unit_name))
        };
        unit_path.map(|p| p.exists()).unwrap_or(false) || has_crontab_reboot(client_key_id)
    }
}

#[cfg(all(not(windows), not(target_os = "macos")))]
fn crontab_marker(client_key_id: &str) -> String {
    format!("# Tether:{}", sanitize_id(client_key_id))
}

#[cfg(all(not(windows), not(target_os = "macos")))]
fn has_crontab_reboot(client_key_id: &str) -> bool {
    let marker = crontab_marker(client_key_id);
    Command::new("crontab")
        .arg("-l")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).contains(&marker))
        .unwrap_or(false)
}

#[cfg(all(not(windows), not(target_os = "macos")))]
fn install_crontab_reboot(client_key_id: &str, exe_path: &Path) -> Result<(), String> {
    use std::io::Write;
    use std::process::Stdio;
    let marker = crontab_marker(client_key_id);
    let existing = Command::new("crontab")
        .arg("-l")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let mut lines: Vec<String> = existing
        .lines()
        .filter(|l| !l.contains(&marker))
        .map(|l| l.to_string())
        .collect();
    lines.push(format!(
        "@reboot \"{}\" --background >/dev/null 2>&1 & {}",
        exe_path.display(),
        marker
    ));
    let next = format!("{}\n", lines.join("\n"));
    let mut child = Command::new("crontab")
        .arg("-")
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to invoke crontab: {}", e))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(next.as_bytes())
            .map_err(|e| format!("Failed to write crontab: {}", e))?;
    }
    let st = child
        .wait()
        .map_err(|e| format!("Failed waiting for crontab: {}", e))?;
    if st.success() {
        Ok(())
    } else {
        Err("crontab installation failed".to_string())
    }
}

#[cfg(all(not(windows), not(target_os = "macos")))]
fn remove_crontab_reboot(client_key_id: &str) -> Result<(), String> {
    use std::io::Write;
    use std::process::Stdio;
    let marker = crontab_marker(client_key_id);
    let existing = match Command::new("crontab").arg("-l").output() {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
        _ => return Ok(()),
    };
    if !existing.contains(&marker) {
        return Ok(());
    }
    let filtered: Vec<&str> = existing.lines().filter(|l| !l.contains(&marker)).collect();
    let next = if filtered.is_empty() {
        String::new()
    } else {
        format!("{}\n", filtered.join("\n"))
    };
    let mut child = Command::new("crontab")
        .arg("-")
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to invoke crontab: {}", e))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(next.as_bytes());
    }
    let _ = child.wait();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_task_xml_and_systemd_unit_format() {
        let xml = build_windows_task_xml(
            Path::new(r"C:\Users\A&B\AppData\Local\Tether\tether-agent.exe"),
            "Agent <Test>",
            Some(r"PC\User&1"),
        );
        assert!(xml.contains("A&amp;B"));
        assert!(xml.contains("Agent &lt;Test&gt;"));
        assert!(xml.contains("<UserId>PC\\User&amp;1</UserId>"));
        assert_eq!(xml.matches("<UserId>PC\\User&amp;1</UserId>").count(), 2);
        assert!(xml.contains("<Arguments>--background</Arguments>"));
        assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        assert!(xml.contains("<Hidden>true</Hidden>"));

        let xml_no_user = build_windows_task_xml(
            Path::new(r"C:\ProgramData\Tether\tether-agent.exe"),
            "Agent Global",
            None,
        );
        assert!(!xml_no_user.contains("<UserId>"));

        let unit = build_systemd_unit(Path::new("/opt/tether/tether-agent"), "Agent Linux", true);
        assert!(unit.contains("Restart=always"));
        assert!(unit.contains("RestartPreventExitStatus=2"));
        assert!(unit.contains("WantedBy=multi-user.target"));

        let plist = build_macos_launch_agent_plist(
            "com.tether.agent.test",
            Path::new("/Users/alice/Library/Application Support/Tether/tether-agent"),
        );
        assert!(plist.contains("com.tether.agent.test"));
        assert!(plist.contains("<string>--background</string>"));
        assert!(plist.contains("<key>RunAtLoad</key>"));

        let rc = build_freebsd_rc_script(
            "tether_agent_abc",
            Path::new("/opt/tether/agents/abc/tether-agent"),
            "FreeBSD Agent",
        );
        assert!(rc.contains("# PROVIDE: tether_agent_abc"));
        assert!(rc.contains("run_rc_command"));

        let openrc = build_openrc_script(
            Path::new("/opt/tether/agents/abc/tether-agent"),
            "Alpine Agent",
        );
        assert!(openrc.contains("#!/sbin/openrc-run"));
        assert!(openrc.contains("supervise-daemon"));
    }
}
