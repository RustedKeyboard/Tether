use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(any(windows, unix))]
use std::process::Command;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
#[allow(dead_code)]
const WIN_SERVER_TASK_NAME: &str = "Tether-Server";
#[allow(dead_code)]
const LINUX_SERVER_UNIT_NAME: &str = "tether-server.service";
#[allow(dead_code)]
const MACOS_SERVER_LABEL: &str = "com.tether.server";

#[derive(Clone, Debug)]
pub struct ServerRuntimeConfig {
    pub bind_addr: String,
    pub agent_bind_addr: String,
    pub http_redirect_port: Option<u16>,
    pub data_dir: PathBuf,
    pub no_tls: bool,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub client_templates_dir: Option<PathBuf>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ServerPersistenceStatus {
    pub installed: bool,
    pub mechanism: String,
    pub task_or_unit_name: String,
    pub executable_path: String,
    pub data_dir: String,
}

#[cfg(not(windows))]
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

fn abs_path(p: &Path) -> PathBuf {
    if p.is_absolute() {
        p.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(p)
    } else {
        p.to_path_buf()
    }
}

fn quote_arg(s: &str) -> String {
    if s.contains(' ') || s.contains('\t') {
        format!("\"{}\"", s.replace('"', "\\\""))
    } else {
        s.to_string()
    }
}

pub fn build_server_args(cfg: &ServerRuntimeConfig) -> String {
    let mut parts = vec![
        "--background".to_string(),
        "--bind-addr".to_string(),
        quote_arg(&cfg.bind_addr),
        "--agent-bind-addr".to_string(),
        quote_arg(&cfg.agent_bind_addr),
        "--data-dir".to_string(),
        quote_arg(&abs_path(&cfg.data_dir).to_string_lossy()),
    ];
    if cfg.no_tls {
        parts.push("--no-tls".to_string());
    }
    if let Some(port) = cfg.http_redirect_port {
        parts.push("--http-redirect-port".to_string());
        parts.push(port.to_string());
    }
    if let Some(ref cert) = cfg.tls_cert {
        parts.push("--tls-cert".to_string());
        parts.push(quote_arg(&abs_path(cert).to_string_lossy()));
    }
    if let Some(ref key) = cfg.tls_key {
        parts.push("--tls-key".to_string());
        parts.push(quote_arg(&abs_path(key).to_string_lossy()));
    }
    if let Some(ref dir) = cfg.client_templates_dir {
        parts.push("--client-templates-dir".to_string());
        parts.push(quote_arg(&abs_path(dir).to_string_lossy()));
    }
    parts.join(" ")
}

#[allow(dead_code)]
fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[allow(dead_code)]
pub fn build_windows_server_task_xml(exe_path: &Path, args_str: &str, work_dir: &Path) -> String {
    let exe_str = xml_escape(&exe_path.to_string_lossy());
    let args_esc = xml_escape(args_str);
    let wd_esc = xml_escape(&work_dir.to_string_lossy());
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Tether Server (Auto-Start Background Service)</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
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
      <Arguments>{args}</Arguments>
      <WorkingDirectory>{wd}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"#,
        exe = exe_str,
        args = args_esc,
        wd = wd_esc
    )
}

#[allow(dead_code)]
pub fn build_linux_systemd_unit(
    exe_path: &Path,
    args_str: &str,
    work_dir: &Path,
    is_root: bool,
) -> String {
    let wanted_by = if is_root {
        "multi-user.target"
    } else {
        "default.target"
    };
    format!(
        "[Unit]\n\
         Description=Tether Server\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         WorkingDirectory=\"{wd}\"\n\
         ExecStart=\"{exe}\" {args}\n\
         Restart=always\n\
         RestartSec=5\n\
         \n\
         [Install]\n\
         WantedBy={wanted}\n",
        wd = work_dir.display(),
        exe = exe_path.display(),
        args = args_str,
        wanted = wanted_by
    )
}

#[allow(dead_code)]
pub fn build_server_args_vec(cfg: &ServerRuntimeConfig) -> Vec<String> {
    let mut parts = vec![
        "--background".to_string(),
        "--bind-addr".to_string(),
        cfg.bind_addr.clone(),
        "--agent-bind-addr".to_string(),
        cfg.agent_bind_addr.clone(),
        "--data-dir".to_string(),
        abs_path(&cfg.data_dir).to_string_lossy().into_owned(),
    ];
    if cfg.no_tls {
        parts.push("--no-tls".to_string());
    }
    if let Some(port) = cfg.http_redirect_port {
        parts.push("--http-redirect-port".to_string());
        parts.push(port.to_string());
    }
    if let Some(ref cert) = cfg.tls_cert {
        parts.push("--tls-cert".to_string());
        parts.push(abs_path(cert).to_string_lossy().into_owned());
    }
    if let Some(ref key) = cfg.tls_key {
        parts.push("--tls-key".to_string());
        parts.push(abs_path(key).to_string_lossy().into_owned());
    }
    if let Some(ref dir) = cfg.client_templates_dir {
        parts.push("--client-templates-dir".to_string());
        parts.push(abs_path(dir).to_string_lossy().into_owned());
    }
    parts
}

#[allow(dead_code)]
pub fn build_macos_server_plist(exe_path: &Path, cfg: &ServerRuntimeConfig, work_dir: &Path) -> String {
    let mut prog_args = vec![format!("    <string>{}</string>", xml_escape(&exe_path.to_string_lossy()))];
    for a in build_server_args_vec(cfg) {
        prog_args.push(format!("    <string>{}</string>", xml_escape(&a)));
    }
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>WorkingDirectory</key>
  <string>{wd}</string>
  <key>ProgramArguments</key>
  <array>
{args}
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
</dict>
</plist>
"#,
        label = MACOS_SERVER_LABEL,
        wd = xml_escape(&work_dir.to_string_lossy()),
        args = prog_args.join("\n"),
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

fn is_installed() -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        Command::new("schtasks.exe")
            .args(["/Query", "/TN", WIN_SERVER_TASK_NAME])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
    #[cfg(target_os = "macos")]
    {
        let plist_path = if is_unix_root() {
            Some(
                PathBuf::from("/Library/LaunchDaemons")
                    .join(format!("{}.plist", MACOS_SERVER_LABEL)),
            )
        } else {
            std::env::var("HOME").ok().map(|h| {
                PathBuf::from(h)
                    .join("Library/LaunchAgents")
                    .join(format!("{}.plist", MACOS_SERVER_LABEL))
            })
        };
        plist_path.map(|p| p.exists()).unwrap_or(false)
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let unit_path = if is_unix_root() {
            Some(PathBuf::from("/etc/systemd/system").join(LINUX_SERVER_UNIT_NAME))
        } else {
            std::env::var("HOME")
                .ok()
                .map(|h| PathBuf::from(h).join(".config/systemd/user").join(LINUX_SERVER_UNIT_NAME))
        };
        unit_path.map(|p| p.exists()).unwrap_or(false)
    }
}

pub fn status(cfg: &ServerRuntimeConfig) -> ServerPersistenceStatus {
    let exe_str = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "tether-server".to_string());
    let data_str = abs_path(&cfg.data_dir).display().to_string();

    #[cfg(windows)]
    let (mechanism, name) = (
        "Windows Scheduled Task (Logon, Hidden)".to_string(),
        WIN_SERVER_TASK_NAME.to_string(),
    );
    #[cfg(target_os = "macos")]
    let (mechanism, name) = (
        if is_unix_root() {
            "macOS LaunchDaemon".to_string()
        } else {
            "macOS LaunchAgent".to_string()
        },
        MACOS_SERVER_LABEL.to_string(),
    );
    #[cfg(all(not(windows), not(target_os = "macos")))]
    let (mechanism, name) = (
        if is_unix_root() {
            "Linux systemd system service".to_string()
        } else {
            "Linux systemd user service".to_string()
        },
        LINUX_SERVER_UNIT_NAME.to_string(),
    );

    ServerPersistenceStatus {
        installed: is_installed(),
        mechanism,
        task_or_unit_name: name,
        executable_path: exe_str,
        data_dir: data_str,
    }
}

pub fn install(cfg: &ServerRuntimeConfig) -> Result<ServerPersistenceStatus, String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("Failed to determine tether-server path: {}", e))?;
    let work_dir = exe
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| abs_path(&cfg.data_dir));
    let args_str = build_server_args(cfg);

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let xml = build_windows_server_task_xml(&exe, &args_str, &work_dir);
        let xml_path = abs_path(&cfg.data_dir).join("server_task.xml.tmp");
        let _ = fs::create_dir_all(abs_path(&cfg.data_dir));
        let mut utf16 = vec![0xFFu8, 0xFEu8];
        for unit in xml.encode_utf16() {
            utf16.extend_from_slice(&unit.to_le_bytes());
        }
        fs::write(&xml_path, &utf16)
            .map_err(|e| format!("Failed to write server task XML: {}", e))?;

        let output = Command::new("schtasks.exe")
            .args([
                "/Create",
                "/TN",
                WIN_SERVER_TASK_NAME,
                "/XML",
                &xml_path.to_string_lossy(),
                "/F",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Failed to run schtasks.exe: {}", e))?;
        let _ = fs::remove_file(&xml_path);

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            return Err(format!(
                "schtasks /Create failed: {} {}",
                stderr.trim(),
                stdout.trim()
            ));
        }
        Ok(status(cfg))
    }

    #[cfg(target_os = "macos")]
    {
        let _ = args_str;
        let root = is_unix_root();
        let plist_dir = if root {
            PathBuf::from("/Library/LaunchDaemons")
        } else {
            let home = std::env::var("HOME")
                .map(PathBuf::from)
                .map_err(|_| "HOME not set".to_string())?;
            home.join("Library/LaunchAgents")
        };
        fs::create_dir_all(&plist_dir)
            .map_err(|e| format!("Failed to create '{}': {}", plist_dir.display(), e))?;
        let plist_path = plist_dir.join(format!("{}.plist", MACOS_SERVER_LABEL));
        let plist_body = build_macos_server_plist(&exe, cfg, &work_dir);
        fs::write(&plist_path, plist_body.as_bytes())
            .map_err(|e| format!("Failed to write '{}': {}", plist_path.display(), e))?;
        let _ = Command::new("launchctl")
            .args(["unload", &plist_path.to_string_lossy()])
            .output();
        let _ = Command::new("launchctl")
            .args(["load", "-w", &plist_path.to_string_lossy()])
            .output();
        Ok(status(cfg))
    }

    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let root = is_unix_root();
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
        let unit_path = unit_dir.join(LINUX_SERVER_UNIT_NAME);
        let unit_body = build_linux_systemd_unit(&exe, &args_str, &work_dir, root);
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
        let _ = enable.args(["enable", LINUX_SERVER_UNIT_NAME]).output();
        Ok(status(cfg))
    }
}

pub fn uninstall(cfg: &ServerRuntimeConfig) -> Result<ServerPersistenceStatus, String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let _ = Command::new("schtasks.exe")
            .args(["/Delete", "/TN", WIN_SERVER_TASK_NAME, "/F"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        Ok(status(cfg))
    }

    #[cfg(target_os = "macos")]
    {
        let plist_path = if is_unix_root() {
            Some(
                PathBuf::from("/Library/LaunchDaemons")
                    .join(format!("{}.plist", MACOS_SERVER_LABEL)),
            )
        } else {
            std::env::var("HOME").ok().map(|h| {
                PathBuf::from(h)
                    .join("Library/LaunchAgents")
                    .join(format!("{}.plist", MACOS_SERVER_LABEL))
            })
        };
        if let Some(p) = plist_path {
            let _ = Command::new("launchctl")
                .args(["unload", &p.to_string_lossy()])
                .output();
            let _ = fs::remove_file(p);
        }
        Ok(status(cfg))
    }

    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let root = is_unix_root();
        let mut disable = Command::new("systemctl");
        if !root {
            disable.arg("--user");
        }
        let _ = disable.args(["disable", LINUX_SERVER_UNIT_NAME]).output();

        let unit_path = if root {
            Some(PathBuf::from("/etc/systemd/system").join(LINUX_SERVER_UNIT_NAME))
        } else {
            std::env::var("HOME")
                .ok()
                .map(|h| PathBuf::from(h).join(".config/systemd/user").join(LINUX_SERVER_UNIT_NAME))
        };
        if let Some(p) = unit_path {
            let _ = fs::remove_file(p);
        }
        let mut reload = Command::new("systemctl");
        if !root {
            reload.arg("--user");
        }
        let _ = reload.arg("daemon-reload").output();
        Ok(status(cfg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_task_xml_and_systemd_unit_render_cleanly() {
        let cfg = ServerRuntimeConfig {
            bind_addr: "127.0.0.1:8443".to_string(),
            agent_bind_addr: "0.0.0.0:8444".to_string(),
            http_redirect_port: Some(80),
            data_dir: PathBuf::from("/var/lib/tether data"),
            no_tls: false,
            tls_cert: None,
            tls_key: None,
            client_templates_dir: None,
        };
        let args = build_server_args(&cfg);
        assert!(args.contains("--background"));
        assert!(args.contains("--agent-bind-addr 0.0.0.0:8444"));
        assert!(args.contains("--http-redirect-port 80"));
        assert!(args.contains("--data-dir"));

        let xml = build_windows_server_task_xml(
            Path::new(r"C:\Tether & Tools\tether-server.exe"),
            &args,
            Path::new(r"C:\Tether & Tools"),
        );
        assert!(xml.contains("Tether &amp; Tools"));
        assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        assert!(xml.contains("<Hidden>true</Hidden>"));

        let unit = build_linux_systemd_unit(
            Path::new("/usr/local/bin/tether-server"),
            &args,
            Path::new("/usr/local/bin"),
            true,
        );
        assert!(unit.contains("Restart=always"));
        assert!(unit.contains("WantedBy=multi-user.target"));

        let plist = build_macos_server_plist(
            Path::new("/usr/local/bin/tether-server"),
            &cfg,
            Path::new("/usr/local/bin"),
        );
        assert!(plist.contains("com.tether.server"));
        assert!(plist.contains("<string>--background</string>"));
        assert!(plist.contains("<key>KeepAlive</key>"));
    }
}
