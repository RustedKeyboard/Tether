use ring::digest;
use ring::signature::{self, Ed25519KeyPair};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use std::io::Cursor;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Magic footer appended to the very end of every server-generated client executable.
pub const TRAILER_MAGIC: &[u8; 8] = b"TTHCFG01";
pub const SIGNATURE_LEN: usize = 64;
pub const LEN_FIELD_BYTES: usize = 4;
pub const TRAILER_FIXED_LEN: usize = SIGNATURE_LEN + LEN_FIELD_BYTES + TRAILER_MAGIC.len();
pub const MAX_PAYLOAD_LEN: usize = 128 * 1024;
pub const STAMPED_CONFIG_VERSION: u32 = 1;

/// Maximum binary wire frame payload (4 MiB — supports high-res keyframes & chunked files).
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// File transfer chunk size (128 KiB).
pub const FILE_CHUNK_SIZE: usize = 128 * 1024;

/// Desktop video codec preference selectable in the Client Generator and live toolbar.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum DesktopCodec {
    #[default]
    Auto,
    JpegTiles,
    H264,
}

impl DesktopCodec {
    pub fn from_str_loose(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "jpeg" | "jpeg_tiles" | "jpeg-tiles" | "tiles" => Self::JpegTiles,
            "h264" | "h.264" | "avc" => Self::H264,
            _ => Self::Auto,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::JpegTiles => "jpeg_tiles",
            Self::H264 => "h264",
        }
    }
}

/// Target operating system & build variant for server-stamped client binaries.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum ClientTarget {
    #[serde(rename = "windows-x64")]
    WindowsX64,
    #[serde(rename = "windows-arm64")]
    WindowsArm64,
    #[serde(rename = "windows-x86")]
    WindowsX86,
    #[serde(rename = "macos-arm64")]
    MacosArm64,
    #[serde(rename = "macos-x64")]
    MacosX64,
    #[serde(rename = "linux-x64")]
    LinuxX64,
    #[serde(rename = "linux-arm64")]
    LinuxArm64,
    #[serde(rename = "linux-x64-headless")]
    LinuxX64Headless,
    #[serde(rename = "linux-arm64-headless")]
    LinuxArm64Headless,
    #[serde(rename = "linux-x64-musl")]
    LinuxX64Musl,
    #[serde(rename = "linux-arm64-musl")]
    LinuxArm64Musl,
    #[serde(rename = "linux-armv7-musl")]
    LinuxArmv7Musl,
    #[serde(rename = "freebsd-x64")]
    FreebsdX64,
}

impl ClientTarget {
    pub const ALL: &'static [ClientTarget] = &[
        ClientTarget::WindowsX64,
        ClientTarget::WindowsArm64,
        ClientTarget::WindowsX86,
        ClientTarget::MacosArm64,
        ClientTarget::MacosX64,
        ClientTarget::LinuxX64,
        ClientTarget::LinuxArm64,
        ClientTarget::LinuxX64Headless,
        ClientTarget::LinuxArm64Headless,
        ClientTarget::LinuxX64Musl,
        ClientTarget::LinuxArm64Musl,
        ClientTarget::LinuxArmv7Musl,
        ClientTarget::FreebsdX64,
    ];

    pub fn host_default() -> Self {
        if cfg!(all(windows, target_arch = "aarch64")) {
            Self::WindowsArm64
        } else if cfg!(all(windows, target_arch = "x86")) {
            Self::WindowsX86
        } else if cfg!(windows) {
            Self::WindowsX64
        } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
            Self::MacosX64
        } else if cfg!(target_os = "macos") {
            Self::MacosArm64
        } else if cfg!(target_os = "freebsd") {
            Self::FreebsdX64
        } else if cfg!(all(target_os = "linux", target_arch = "arm")) {
            Self::LinuxArmv7Musl
        } else if cfg!(all(target_os = "linux", target_arch = "aarch64", target_env = "musl")) {
            Self::LinuxArm64Musl
        } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
            Self::LinuxArm64
        } else if cfg!(all(target_os = "linux", target_env = "musl")) {
            Self::LinuxX64Musl
        } else {
            Self::LinuxX64
        }
    }

    pub fn from_id(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "windows" | "win" | "win64" | "windows-x64" | "windows_x64" => Some(Self::WindowsX64),
            "windows-arm64" | "windows_arm64" | "win-arm64" | "winarm64" => {
                Some(Self::WindowsArm64)
            }
            "windows-x86" | "windows_x86" | "win32" | "win-x86" => Some(Self::WindowsX86),
            "macos" | "mac" | "darwin" | "macos-arm64" | "macos_arm64" => Some(Self::MacosArm64),
            "macos-x64" | "macos_x64" | "macos-intel" | "darwin-x64" => Some(Self::MacosX64),
            "linux" | "linux-x64" | "linux_x64" | "linux-desktop" => Some(Self::LinuxX64),
            "linux-arm64" | "linux_arm64" | "linux-arm64-desktop" => Some(Self::LinuxArm64),
            "linux-headless" | "linux-x64-headless" | "linux_x64_headless" | "headless" => {
                Some(Self::LinuxX64Headless)
            }
            "linux-arm64-headless" | "linux_arm64_headless" | "arm64-headless" => {
                Some(Self::LinuxArm64Headless)
            }
            "linux-x64-musl" | "linux_x64_musl" | "alpine" | "musl" | "linux-musl" => {
                Some(Self::LinuxX64Musl)
            }
            "linux-arm64-musl" | "linux_arm64_musl" | "alpine-arm64" | "arm64-musl" => {
                Some(Self::LinuxArm64Musl)
            }
            "linux-armv7" | "linux-armv7-musl" | "linux_armv7_musl" | "armv7" | "rpi" => {
                Some(Self::LinuxArmv7Musl)
            }
            "freebsd" | "freebsd-x64" | "freebsd_x64" | "bsd" => Some(Self::FreebsdX64),
            _ => None,
        }
    }

    pub fn id(&self) -> &'static str {
        match self {
            Self::WindowsX64 => "windows-x64",
            Self::WindowsArm64 => "windows-arm64",
            Self::WindowsX86 => "windows-x86",
            Self::MacosArm64 => "macos-arm64",
            Self::MacosX64 => "macos-x64",
            Self::LinuxX64 => "linux-x64",
            Self::LinuxArm64 => "linux-arm64",
            Self::LinuxX64Headless => "linux-x64-headless",
            Self::LinuxArm64Headless => "linux-arm64-headless",
            Self::LinuxX64Musl => "linux-x64-musl",
            Self::LinuxArm64Musl => "linux-arm64-musl",
            Self::LinuxArmv7Musl => "linux-armv7-musl",
            Self::FreebsdX64 => "freebsd-x64",
        }
    }

    pub fn category(&self) -> &'static str {
        match self {
            Self::WindowsX64 | Self::WindowsArm64 | Self::WindowsX86 => "Windows",
            Self::MacosArm64 | Self::MacosX64 => "macOS",
            Self::LinuxX64 | Self::LinuxArm64 => "Linux Desktop",
            Self::LinuxX64Headless | Self::LinuxArm64Headless => "Linux Headless (glibc)",
            Self::LinuxX64Musl | Self::LinuxArm64Musl | Self::LinuxArmv7Musl => {
                "Linux Static (Zero-glibc musl / Alpine / Embedded)"
            }
            Self::FreebsdX64 => "BSD Servers",
        }
    }

    pub fn is_desktop_capable(&self) -> bool {
        matches!(
            self,
            Self::WindowsX64
                | Self::WindowsArm64
                | Self::WindowsX86
                | Self::MacosArm64
                | Self::MacosX64
                | Self::LinuxX64
                | Self::LinuxArm64
        )
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::WindowsX64 => "Windows x64 (.exe — Desktop + Files + ConPTY)",
            Self::WindowsArm64 => "Windows ARM64 (.exe — Surface / Snapdragon Desktop)",
            Self::WindowsX86 => "Windows x86 32-bit (.exe — Legacy Windows Desktop)",
            Self::MacosArm64 => "macOS Apple Silicon (M1–M4 Desktop + Files + PTY)",
            Self::MacosX64 => "macOS Intel x64 (Desktop + Files + PTY)",
            Self::LinuxX64 => "Linux x64 Desktop (X11/Wayland + Files + PTY)",
            Self::LinuxArm64 => "Linux ARM64 Desktop (RPi OS / Jetson + Files + PTY)",
            Self::LinuxX64Headless => "Linux x64 Headless (Files + PTY, No X11)",
            Self::LinuxArm64Headless => "Linux ARM64 Headless (RPi / Graviton, No X11)",
            Self::LinuxX64Musl => "Linux x64 Static musl (Alpine / Docker / Any Distro)",
            Self::LinuxArm64Musl => "Linux ARM64 Static musl (Alpine ARM64 / Routers)",
            Self::LinuxArmv7Musl => "Linux ARMv7 32-bit Static musl (RPi 2/3/Zero / NAS)",
            Self::FreebsdX64 => "FreeBSD x64 (TrueNAS / OPNsense / pfSense — Files + PTY)",
        }
    }

    pub fn os_name(&self) -> &'static str {
        match self {
            Self::WindowsX64 | Self::WindowsArm64 | Self::WindowsX86 => "windows",
            Self::MacosArm64 | Self::MacosX64 => "macos",
            Self::LinuxX64
            | Self::LinuxArm64
            | Self::LinuxX64Headless
            | Self::LinuxArm64Headless
            | Self::LinuxX64Musl
            | Self::LinuxArm64Musl
            | Self::LinuxArmv7Musl => "linux",
            Self::FreebsdX64 => "freebsd",
        }
    }

    pub fn template_filename(&self) -> &'static str {
        match self {
            Self::WindowsX64 => "tether-agent-windows-x64.exe",
            Self::WindowsArm64 => "tether-agent-windows-arm64.exe",
            Self::WindowsX86 => "tether-agent-windows-x86.exe",
            Self::MacosArm64 => "tether-agent-macos-arm64",
            Self::MacosX64 => "tether-agent-macos-x64",
            Self::LinuxX64 => "tether-agent-linux-x64",
            Self::LinuxArm64 => "tether-agent-linux-arm64",
            Self::LinuxX64Headless => "tether-agent-linux-x64-headless",
            Self::LinuxArm64Headless => "tether-agent-linux-arm64-headless",
            Self::LinuxX64Musl => "tether-agent-linux-x64-musl",
            Self::LinuxArm64Musl => "tether-agent-linux-arm64-musl",
            Self::LinuxArmv7Musl => "tether-agent-linux-armv7-musl",
            Self::FreebsdX64 => "tether-agent-freebsd-x64",
        }
    }

    pub fn download_filename(&self, safe_device: &str, short_key_id: &str) -> String {
        match self {
            Self::WindowsX64 => format!("tether-agent-{}-{}.exe", safe_device, short_key_id),
            Self::WindowsArm64 => format!("tether-agent-{}-{}-arm64.exe", safe_device, short_key_id),
            Self::WindowsX86 => format!("tether-agent-{}-{}-x86.exe", safe_device, short_key_id),
            Self::MacosArm64 => format!("tether-agent-{}-{}-macos-arm64", safe_device, short_key_id),
            Self::MacosX64 => format!("tether-agent-{}-{}-macos-x64", safe_device, short_key_id),
            Self::LinuxX64 => format!("tether-agent-{}-{}-linux-x64", safe_device, short_key_id),
            Self::LinuxArm64 => format!("tether-agent-{}-{}-linux-arm64", safe_device, short_key_id),
            Self::LinuxX64Headless => {
                format!("tether-agent-{}-{}-linux-x64-headless", safe_device, short_key_id)
            }
            Self::LinuxArm64Headless => format!(
                "tether-agent-{}-{}-linux-arm64-headless",
                safe_device, short_key_id
            ),
            Self::LinuxX64Musl => {
                format!("tether-agent-{}-{}-linux-x64-musl", safe_device, short_key_id)
            }
            Self::LinuxArm64Musl => {
                format!("tether-agent-{}-{}-linux-arm64-musl", safe_device, short_key_id)
            }
            Self::LinuxArmv7Musl => {
                format!("tether-agent-{}-{}-linux-armv7-musl", safe_device, short_key_id)
            }
            Self::FreebsdX64 => {
                format!("tether-agent-{}-{}-freebsd-x64", safe_device, short_key_id)
            }
        }
    }
}

/// Configuration stamped by `tether-server` into each generated client executable.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StampedClientConfig {
    pub version: u32,
    pub server_addr: String,
    #[serde(default)]
    pub fallback_server_addr: Option<String>,
    pub server_sni: String,
    pub group_id: String,
    pub group_name: String,
    pub client_key_id: String,
    pub device_name: String,
    pub label: String,
    #[serde(default)]
    pub desktop_codec: DesktopCodec,
    #[serde(default)]
    pub auto_persist: bool,
    #[serde(default)]
    pub use_hostname: bool,
    pub ca_cert_pem: String,
    pub client_cert_pem: String,
    pub client_key_pem: String,
}

/// Multiplexed binary wire frame types over the mTLS 1.3 connection AND browser WebSockets.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameType {
    ControlJson = 0x01,
    DesktopFrame = 0x02,
    TerminalData = 0x03,
    FileChunk = 0x04,
    Thumbnail = 0x05,
    UpdateChunk = 0x06,
}

impl FrameType {
    pub fn from_u8(v: u8) -> Result<Self, String> {
        match v {
            0x01 => Ok(Self::ControlJson),
            0x02 => Ok(Self::DesktopFrame),
            0x03 => Ok(Self::TerminalData),
            0x04 => Ok(Self::FileChunk),
            0x05 => Ok(Self::Thumbnail),
            0x06 => Ok(Self::UpdateChunk),
            other => Err(format!("Unknown wire frame type: 0x{:02x}", other)),
        }
    }
}

/// Binary desktop frame codec byte inside `FrameType::DesktopFrame` payload.
pub const DESKTOP_WIRE_CODEC_JPEG_TILES: u8 = 1;
pub const DESKTOP_WIRE_CODEC_H264: u8 = 2;

/// Flags inside `FrameType::FileChunk` payload.
pub const FILE_FLAG_DATA: u8 = 0;
pub const FILE_FLAG_EOF: u8 = 1;
pub const FILE_FLAG_CANCEL: u8 = 2;

#[derive(Clone, Debug)]
pub struct WireFrame {
    pub frame_type: FrameType,
    pub payload: Vec<u8>,
}

impl WireFrame {
    pub fn control<T: Serialize>(msg: &T) -> Result<Self, String> {
        let payload =
            serde_json::to_vec(msg).map_err(|e| format!("Serialize control JSON failed: {}", e))?;
        if payload.len() > MAX_FRAME_BYTES {
            return Err("Control JSON exceeds maximum frame size".to_string());
        }
        Ok(Self {
            frame_type: FrameType::ControlJson,
            payload,
        })
    }

    pub fn terminal_data(session_id: u32, data: &[u8]) -> Self {
        let mut payload = Vec::with_capacity(4 + data.len());
        payload.extend_from_slice(&session_id.to_be_bytes());
        payload.extend_from_slice(data);
        Self {
            frame_type: FrameType::TerminalData,
            payload,
        }
    }

    pub fn parse_terminal_data(payload: &[u8]) -> Result<(u32, &[u8]), String> {
        if payload.len() < 4 {
            return Err("Truncated terminal data frame".to_string());
        }
        let session_id = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
        Ok((session_id, &payload[4..]))
    }

    pub fn file_chunk(transfer_id: u32, seq: u32, flags: u8, data: &[u8]) -> Self {
        let mut payload = Vec::with_capacity(9 + data.len());
        payload.extend_from_slice(&transfer_id.to_be_bytes());
        payload.extend_from_slice(&seq.to_be_bytes());
        payload.push(flags);
        payload.extend_from_slice(data);
        Self {
            frame_type: FrameType::FileChunk,
            payload,
        }
    }

    pub fn parse_file_chunk(payload: &[u8]) -> Result<(u32, u32, u8, &[u8]), String> {
        if payload.len() < 9 {
            return Err("Truncated file chunk frame".to_string());
        }
        let transfer_id = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
        let seq = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
        let flags = payload[8];
        Ok((transfer_id, seq, flags, &payload[9..]))
    }

    pub fn update_chunk(update_id: u32, seq: u32, flags: u8, data: &[u8]) -> Self {
        let mut payload = Vec::with_capacity(9 + data.len());
        payload.extend_from_slice(&update_id.to_be_bytes());
        payload.extend_from_slice(&seq.to_be_bytes());
        payload.push(flags);
        payload.extend_from_slice(data);
        Self {
            frame_type: FrameType::UpdateChunk,
            payload,
        }
    }

    pub fn parse_update_chunk(payload: &[u8]) -> Result<(u32, u32, u8, &[u8]), String> {
        Self::parse_file_chunk(payload)
    }

    /// Encode into `[frame_type: u8][payload_len: u32 BE][payload]` for mTLS stream.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + self.payload.len());
        out.push(self.frame_type as u8);
        out.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    /// Encode into `[frame_type: u8][payload]` for WebSocket binary messages (WS is already framed).
    pub fn to_ws_binary(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.payload.len());
        out.push(self.frame_type as u8);
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn from_ws_binary(bytes: &[u8]) -> Result<Self, String> {
        if bytes.is_empty() {
            return Err("Empty WebSocket binary frame".to_string());
        }
        let frame_type = FrameType::from_u8(bytes[0])?;
        if bytes.len() - 1 > MAX_FRAME_BYTES {
            return Err("WebSocket binary frame exceeds maximum allowed size".to_string());
        }
        Ok(Self {
            frame_type,
            payload: bytes[1..].to_vec(),
        })
    }
}

pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &WireFrame,
) -> Result<(), String> {
    if frame.payload.len() > MAX_FRAME_BYTES {
        return Err(format!(
            "Outbound frame payload {} exceeds max {}",
            frame.payload.len(),
            MAX_FRAME_BYTES
        ));
    }
    let mut header = [0u8; 5];
    header[0] = frame.frame_type as u8;
    header[1..5].copy_from_slice(&(frame.payload.len() as u32).to_be_bytes());
    if frame.payload.is_empty() {
        writer
            .write_all(&header)
            .await
            .map_err(|e| format!("Write frame header failed: {}", e))?;
    } else if frame.payload.len() <= 4091 {
        // Coalesce small frames (control JSON, input events, acks) into one single write
        // so TLS/TCP never emits a separate 5-byte header record.
        let mut stack_buf = [0u8; 4096];
        let total = 5 + frame.payload.len();
        stack_buf[..5].copy_from_slice(&header);
        stack_buf[5..total].copy_from_slice(&frame.payload);
        writer
            .write_all(&stack_buf[..total])
            .await
            .map_err(|e| format!("Write frame failed: {}", e))?;
    } else {
        writer
            .write_all(&header)
            .await
            .map_err(|e| format!("Write frame header failed: {}", e))?;
        writer
            .write_all(&frame.payload)
            .await
            .map_err(|e| format!("Write frame payload failed: {}", e))?;
    }
    writer
        .flush()
        .await
        .map_err(|e| format!("Flush frame failed: {}", e))?;
    Ok(())
}

pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<WireFrame>, String> {
    let mut header = [0u8; 5];
    match reader.read_exact(&mut header).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(format!("Read frame header failed: {}", e)),
    }
    let frame_type = FrameType::from_u8(header[0])?;
    let payload_len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if payload_len > MAX_FRAME_BYTES {
        return Err(format!(
            "Incoming frame length {} exceeds limit {}",
            payload_len, MAX_FRAME_BYTES
        ));
    }
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        reader
            .read_exact(&mut payload)
            .await
            .map_err(|e| format!("Read frame payload failed: {}", e))?;
    }
    Ok(Some(WireFrame {
        frame_type,
        payload,
    }))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MonitorInfo {
    pub index: usize,
    pub name: String,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub is_primary: bool,
    pub scale_factor: f32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MouseButtonKind {
    Left,
    Right,
    Middle,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RemoteInput {
    MouseMove {
        /// Normalized [0.0, 1.0] X within the active monitor
        nx: f64,
        /// Normalized [0.0, 1.0] Y within the active monitor
        ny: f64,
    },
    MouseDown {
        nx: f64,
        ny: f64,
        button: MouseButtonKind,
    },
    MouseUp {
        nx: f64,
        ny: f64,
        button: MouseButtonKind,
    },
    MouseWheel {
        dx: i32,
        dy: i32,
    },
    KeyDown {
        code: String,
        #[serde(default)]
        key: String,
    },
    KeyUp {
        code: String,
        #[serde(default)]
        key: String,
    },
    Text {
        text: String,
    },
    Shortcut {
        /// e.g. "win", "alt_tab", "ctrl_shift_esc", "ctrl_c", "ctrl_v", "esc"
        name: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FsEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified_epoch: u64,
    pub readonly: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FsShortcut {
    pub label: String,
    pub path: String,
}

/// Live host telemetry reported alongside periodic client heartbeats.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct SystemTelemetry {
    pub cpu_percent: f32,
    pub mem_used_bytes: u64,
    pub mem_total_bytes: u64,
    pub disk_used_bytes: u64,
    pub disk_total_bytes: u64,
    pub system_uptime_secs: u64,
    #[serde(default)]
    pub local_ips: Vec<String>,
    #[serde(default)]
    pub os_version: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub cpu_percent: f32,
    pub mem_bytes: u64,
    pub status: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServiceInfo {
    pub name: String,
    pub display_name: String,
    pub state: String,
    #[serde(default)]
    pub start_type: String,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAction {
    Start,
    Stop,
    Restart,
}

impl ServiceAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PowerCommand {
    Reboot,
    Shutdown,
    Lock,
}

impl PowerCommand {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Reboot => "reboot",
            Self::Shutdown => "shutdown",
            Self::Lock => "lock",
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScriptShell {
    Powershell,
    Cmd,
    Bash,
    Sh,
}

impl ScriptShell {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Powershell => "powershell",
            Self::Cmd => "cmd",
            Self::Bash => "bash",
            Self::Sh => "sh",
        }
    }
}

/// Control messages sent from `tether-agent` to `tether-server` (or relayed to browser viewer).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMessage {
    Hello {
        hostname: String,
        os: String,
        arch: String,
        agent_version: String,
        #[serde(default)]
        desktop_codec: DesktopCodec,
        #[serde(default)]
        persistence_installed: bool,
        #[serde(default)]
        target_id: Option<String>,
        #[serde(default)]
        machine_id: Option<String>,
    },
    Heartbeat {
        uptime_secs: u64,
        #[serde(default)]
        telemetry: Option<SystemTelemetry>,
    },
    PersistenceStatus {
        installed: bool,
        detail: String,
    },
    ProcListResult {
        req_id: u32,
        processes: Vec<ProcessInfo>,
        #[serde(default)]
        error: Option<String>,
    },
    SvcListResult {
        req_id: u32,
        services: Vec<ServiceInfo>,
        #[serde(default)]
        error: Option<String>,
    },
    SystemOpResult {
        req_id: u32,
        ok: bool,
        detail: String,
    },
    ScriptResult {
        job_id: String,
        exit_code: Option<i32>,
        stdout: String,
        stderr: String,
        duration_ms: u64,
        timed_out: bool,
    },
    AgentUpdateStatus {
        update_id: u32,
        stage: String,
        ok: bool,
        detail: String,
    },
    ClipboardData {
        req_id: u32,
        text: String,
        #[serde(default)]
        error: Option<String>,
    },
    DesktopMonitors {
        session_id: u32,
        monitors: Vec<MonitorInfo>,
        active_monitor: usize,
        active_codec: DesktopCodec,
    },
    DesktopError {
        session_id: u32,
        error: String,
    },
    FsDrivesResult {
        req_id: u32,
        drives: Vec<String>,
        shortcuts: Vec<FsShortcut>,
    },
    FsDirResult {
        req_id: u32,
        path: String,
        entries: Vec<FsEntry>,
        error: Option<String>,
    },
    FsOpResult {
        req_id: u32,
        ok: bool,
        error: Option<String>,
    },
    FsDownloadMeta {
        transfer_id: u32,
        filename: String,
        total_size: u64,
    },
    FsTransferComplete {
        transfer_id: u32,
        bytes: u64,
        sha256: String,
    },
    FsTransferError {
        transfer_id: u32,
        error: String,
    },
    TermOpened {
        session_id: u32,
        shell: String,
    },
    TermClosed {
        session_id: u32,
        reason: String,
    },
    TermError {
        session_id: u32,
        error: String,
    },
}

/// Control messages sent from `tether-server` (or browser viewer via WebSocket) to `tether-agent`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage {
    Welcome {
        client_key_id: String,
        group_id: String,
        group_name: String,
        permissions: Vec<String>,
        heartbeat_interval_secs: u64,
        #[serde(default = "default_thumbnail_interval")]
        thumbnail_interval_secs: u64,
    },
    /// Issued when an agent connects using a reusable "Use Computer Name" fleet enrollment key.
    /// The agent saves this unique per-machine mTLS identity locally and reconnects immediately.
    EnrollIdentity {
        client_key_id: String,
        device_name: String,
        client_cert_pem: String,
        client_key_pem: String,
    },
    ThumbnailConfig {
        interval_secs: u64,
    },
    SetPersistence {
        enabled: bool,
    },
    HeartbeatAck {
        server_time: u64,
    },
    Revoked {
        reason: String,
    },
    Error {
        message: String,
    },
    DesktopStart {
        session_id: u32,
        #[serde(default)]
        monitor_index: usize,
        #[serde(default)]
        codec: DesktopCodec,
        #[serde(default = "default_quality")]
        quality: u8,
        #[serde(default = "default_fps")]
        fps: u8,
        #[serde(default)]
        max_width: Option<u16>,
    },
    DesktopUpdate {
        session_id: u32,
        #[serde(default)]
        monitor_index: Option<usize>,
        #[serde(default)]
        codec: Option<DesktopCodec>,
        #[serde(default)]
        quality: Option<u8>,
        #[serde(default)]
        fps: Option<u8>,
        #[serde(default)]
        max_width: Option<u16>,
    },
    DesktopRequestKeyframe {
        session_id: u32,
    },
    DesktopStop {
        session_id: u32,
    },
    DesktopListMonitors {
        session_id: u32,
    },
    ClipboardGet {
        req_id: u32,
    },
    ClipboardSet {
        req_id: u32,
        text: String,
    },
    InputEvent {
        session_id: u32,
        event: RemoteInput,
    },
    FsListDrives {
        req_id: u32,
    },
    FsListDir {
        req_id: u32,
        path: String,
    },
    FsMkdir {
        req_id: u32,
        path: String,
    },
    FsRename {
        req_id: u32,
        from: String,
        to: String,
    },
    FsDelete {
        req_id: u32,
        path: String,
        #[serde(default)]
        recursive: bool,
    },
    FsDownloadStart {
        transfer_id: u32,
        path: String,
    },
    FsUploadStart {
        transfer_id: u32,
        dir: String,
        filename: String,
        total_size: u64,
    },
    FsTransferCancel {
        transfer_id: u32,
    },
    TermOpen {
        session_id: u32,
        #[serde(default)]
        shell: Option<String>,
        #[serde(default = "default_cols")]
        cols: u16,
        #[serde(default = "default_rows")]
        rows: u16,
    },
    TermResize {
        session_id: u32,
        cols: u16,
        rows: u16,
    },
    TermClose {
        session_id: u32,
    },
    ProcList {
        req_id: u32,
    },
    ProcKill {
        req_id: u32,
        pid: u32,
    },
    SvcList {
        req_id: u32,
    },
    SvcAction {
        req_id: u32,
        name: String,
        action: ServiceAction,
    },
    PowerAction {
        req_id: u32,
        action: PowerCommand,
    },
    RunScript {
        job_id: String,
        shell: ScriptShell,
        script: String,
        #[serde(default = "default_script_timeout")]
        timeout_secs: u64,
    },
    AgentUpdateStart {
        update_id: u32,
        target_version: String,
        total_size: u64,
        sha256: String,
    },
}

fn default_script_timeout() -> u64 {
    60
}

fn default_quality() -> u8 {
    70
}
fn default_fps() -> u8 {
    15
}
fn default_cols() -> u16 {
    100
}
fn default_rows() -> u16 {
    30
}
fn default_thumbnail_interval() -> u64 {
    15
}

/// Compute lowercase hex SHA-256 digest.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let d = digest::digest(&digest::SHA256, bytes);
    hex::encode(d.as_ref())
}

/// Parse a single X.509 certificate from PEM text into DER bytes.
pub fn pem_to_single_cert_der(pem: &str) -> Result<CertificateDer<'static>, String> {
    let mut cursor = Cursor::new(pem.as_bytes());
    let mut certs = Vec::new();
    for item in rustls_pemfile::certs(&mut cursor) {
        let cert = item.map_err(|e| format!("Invalid certificate PEM: {}", e))?;
        certs.push(cert);
    }
    if certs.len() != 1 {
        return Err(format!(
            "Expected exactly 1 certificate in PEM, found {}",
            certs.len()
        ));
    }
    Ok(certs.remove(0))
}

/// Parse a private key from PEM text into `PrivateKeyDer`.
pub fn pem_to_private_key_der(pem: &str) -> Result<PrivateKeyDer<'static>, String> {
    let mut cursor = Cursor::new(pem.as_bytes());
    rustls_pemfile::private_key(&mut cursor)
        .map_err(|e| format!("Invalid private key PEM: {}", e))?
        .ok_or_else(|| "No private key found in PEM".to_string())
}

/// Extract the raw Ed25519 public key bytes from a DER-encoded X.509 certificate.
pub fn extract_ed25519_pubkey_from_cert_der(cert_der: &[u8]) -> Result<Vec<u8>, String> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|e| format!("Failed to parse X.509 certificate: {}", e))?;
    let pubkey = cert.public_key().subject_public_key.data.as_ref();
    if pubkey.len() != 32 {
        return Err(format!(
            "Expected 32-byte Ed25519 public key in certificate, got {} bytes",
            pubkey.len()
        ));
    }
    Ok(pubkey.to_vec())
}

/// Strip an existing `TTHCFG01` trailer if present (safe idempotent template handling).
pub fn strip_existing_trailer(exe_bytes: &[u8]) -> &[u8] {
    if exe_bytes.len() < TRAILER_FIXED_LEN {
        return exe_bytes;
    }
    let magic_start = exe_bytes.len() - TRAILER_MAGIC.len();
    if &exe_bytes[magic_start..] != TRAILER_MAGIC {
        return exe_bytes;
    }
    let len_start = magic_start - LEN_FIELD_BYTES;
    let payload_len = u32::from_be_bytes([
        exe_bytes[len_start],
        exe_bytes[len_start + 1],
        exe_bytes[len_start + 2],
        exe_bytes[len_start + 3],
    ]) as usize;
    if payload_len == 0 || payload_len > MAX_PAYLOAD_LEN {
        return exe_bytes;
    }
    let total_trailer = payload_len + TRAILER_FIXED_LEN;
    if total_trailer > exe_bytes.len() {
        return exe_bytes;
    }
    &exe_bytes[..exe_bytes.len() - total_trailer]
}

/// Stamp a `StampedClientConfig` onto the end of a `tether-agent` template binary,
/// signed with the Key Group CA's Ed25519 private key (PKCS#8 DER).
pub fn stamp_client_binary(
    template_bytes: &[u8],
    config: &StampedClientConfig,
    ca_key_pkcs8_der: &[u8],
) -> Result<Vec<u8>, String> {
    let base = strip_existing_trailer(template_bytes);
    let payload = serde_json::to_vec(config)
        .map_err(|e| format!("Failed to serialize stamped client config: {}", e))?;
    if payload.is_empty() || payload.len() > MAX_PAYLOAD_LEN {
        return Err(format!(
            "Stamped config payload size {} out of bounds (1..={})",
            payload.len(),
            MAX_PAYLOAD_LEN
        ));
    }

    let key_pair = Ed25519KeyPair::from_pkcs8_maybe_unchecked(ca_key_pkcs8_der)
        .map_err(|e| format!("Failed to load Ed25519 CA private key for stamping: {}", e))?;
    let sig = key_pair.sign(&payload);
    let sig_bytes = sig.as_ref();
    if sig_bytes.len() != SIGNATURE_LEN {
        return Err("Unexpected Ed25519 signature length".to_string());
    }

    let mut out = Vec::with_capacity(base.len() + payload.len() + TRAILER_FIXED_LEN);
    out.extend_from_slice(base);
    out.extend_from_slice(&payload);
    out.extend_from_slice(sig_bytes);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(TRAILER_MAGIC);

    // Self-verify the produced binary before returning it.
    let verified = extract_and_verify_config(&out)?;
    if verified != *config {
        return Err("Stamped config round-trip mismatch".to_string());
    }
    Ok(out)
}

/// Extract and cryptographically verify the stamped `StampedClientConfig` from a client binary.
pub fn extract_and_verify_config(exe_bytes: &[u8]) -> Result<StampedClientConfig, String> {
    if exe_bytes.len() < TRAILER_FIXED_LEN {
        return Err("Binary does not contain a valid server-stamped Tether configuration".to_string());
    }

    let magic_start = exe_bytes.len() - TRAILER_MAGIC.len();
    if &exe_bytes[magic_start..] != TRAILER_MAGIC {
        return Err(
            "Unconfigured client binary: this executable must be generated by an Tether server"
                .to_string(),
        );
    }

    let len_start = magic_start - LEN_FIELD_BYTES;
    let payload_len = u32::from_be_bytes([
        exe_bytes[len_start],
        exe_bytes[len_start + 1],
        exe_bytes[len_start + 2],
        exe_bytes[len_start + 3],
    ]) as usize;

    if payload_len == 0 || payload_len > MAX_PAYLOAD_LEN {
        return Err(format!(
            "Invalid stamped config payload length: {}",
            payload_len
        ));
    }

    let total_trailer = payload_len + TRAILER_FIXED_LEN;
    if total_trailer > exe_bytes.len() {
        return Err("Truncated stamped config trailer".to_string());
    }

    let payload_start = exe_bytes.len() - total_trailer;
    let payload_end = payload_start + payload_len;
    let sig_start = payload_end;
    let sig_end = sig_start + SIGNATURE_LEN;

    let payload = &exe_bytes[payload_start..payload_end];
    let sig_bytes = &exe_bytes[sig_start..sig_end];

    let config: StampedClientConfig = serde_json::from_slice(payload)
        .map_err(|e| format!("Corrupted stamped config JSON: {}", e))?;

    if config.version != STAMPED_CONFIG_VERSION {
        return Err(format!(
            "Unsupported stamped config version: {}",
            config.version
        ));
    }

    let ca_cert_der = pem_to_single_cert_der(&config.ca_cert_pem)?;
    let ca_pub_key = extract_ed25519_pubkey_from_cert_der(ca_cert_der.as_ref())?;
    let verifier = signature::UnparsedPublicKey::new(&signature::ED25519, &ca_pub_key);
    verifier
        .verify(payload, sig_bytes)
        .map_err(|_| {
            "Stamped configuration signature verification failed (binary tampered)".to_string()
        })?;

    let _ = pem_to_single_cert_der(&config.client_cert_pem)?;
    let _ = pem_to_private_key_der(&config.client_key_pem)?;

    Ok(config)
}

/// Prefix for compact gzip + base64url mobile pairing URIs (fits in a single QR code).
pub const PROFILE_URI_PREFIX: &str = "tethercfg1:";

/// Ed25519-signed portable client profile (`.tethercfg`) for mobile platforms (e.g. Android)
/// where raw binary trailer stamping (`TTHCFG01`) does not apply.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedClientProfile {
    pub format: String,
    pub version: u32,
    pub payload_json: String,
    pub signature_hex: String,
}

fn b64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
    }
    out
}

fn b64url_decode(input: &str) -> Result<Vec<u8>, String> {
    fn val(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'-' | b'+' => Some(62),
            b'_' | b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'=')
        .collect();
    if clean.len() % 4 == 1 {
        return Err("Invalid base64url length".to_string());
    }
    let mut out = Vec::with_capacity((clean.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= clean.len() {
        let a = val(clean[i]).ok_or_else(|| "Invalid base64url character".to_string())?;
        let b = val(clean[i + 1]).ok_or_else(|| "Invalid base64url character".to_string())?;
        let c = val(clean[i + 2]).ok_or_else(|| "Invalid base64url character".to_string())?;
        let d = val(clean[i + 3]).ok_or_else(|| "Invalid base64url character".to_string())?;
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xFF) as u8);
        out.push(((n >> 8) & 0xFF) as u8);
        out.push((n & 0xFF) as u8);
        i += 4;
    }
    let rem = clean.len() - i;
    if rem == 2 {
        let a = val(clean[i]).ok_or_else(|| "Invalid base64url character".to_string())?;
        let b = val(clean[i + 1]).ok_or_else(|| "Invalid base64url character".to_string())?;
        let n = (a << 18) | (b << 12);
        out.push(((n >> 16) & 0xFF) as u8);
    } else if rem == 3 {
        let a = val(clean[i]).ok_or_else(|| "Invalid base64url character".to_string())?;
        let b = val(clean[i + 1]).ok_or_else(|| "Invalid base64url character".to_string())?;
        let c = val(clean[i + 2]).ok_or_else(|| "Invalid base64url character".to_string())?;
        let n = (a << 18) | (b << 12) | (c << 6);
        out.push(((n >> 16) & 0xFF) as u8);
        out.push(((n >> 8) & 0xFF) as u8);
    }
    Ok(out)
}

/// Sign a `StampedClientConfig` into a portable `.tethercfg` profile using the Key Group CA key.
pub fn create_signed_profile(
    config: &StampedClientConfig,
    ca_key_pkcs8_der: &[u8],
) -> Result<SignedClientProfile, String> {
    let payload_json = serde_json::to_string(config)
        .map_err(|e| format!("Failed to serialize client profile: {}", e))?;
    if payload_json.is_empty() || payload_json.len() > MAX_PAYLOAD_LEN {
        return Err("Client profile payload size out of bounds".to_string());
    }
    let key_pair = Ed25519KeyPair::from_pkcs8_maybe_unchecked(ca_key_pkcs8_der)
        .map_err(|e| format!("Failed to load Ed25519 CA key for profile signing: {}", e))?;
    let sig = key_pair.sign(payload_json.as_bytes());
    let profile = SignedClientProfile {
        format: "tether-profile-v1".to_string(),
        version: STAMPED_CONFIG_VERSION,
        payload_json,
        signature_hex: hex::encode(sig.as_ref()),
    };
    let verified = verify_signed_profile(&profile)?;
    if verified != *config {
        return Err("Signed client profile self-verification mismatch".to_string());
    }
    Ok(profile)
}

/// Cryptographically verify a `SignedClientProfile` using its embedded Key Group CA certificate.
pub fn verify_signed_profile(profile: &SignedClientProfile) -> Result<StampedClientConfig, String> {
    if profile.format != "tether-profile-v1" {
        return Err(format!("Unsupported profile format '{}'", profile.format));
    }
    if profile.version != STAMPED_CONFIG_VERSION {
        return Err(format!("Unsupported profile version {}", profile.version));
    }
    if profile.payload_json.is_empty() || profile.payload_json.len() > MAX_PAYLOAD_LEN {
        return Err("Profile payload size out of bounds".to_string());
    }
    let sig_bytes = hex::decode(profile.signature_hex.trim())
        .map_err(|e| format!("Invalid profile signature hex: {}", e))?;
    if sig_bytes.len() != SIGNATURE_LEN {
        return Err("Invalid Ed25519 profile signature length".to_string());
    }
    let config: StampedClientConfig = serde_json::from_str(&profile.payload_json)
        .map_err(|e| format!("Corrupted profile JSON: {}", e))?;
    if config.version != STAMPED_CONFIG_VERSION {
        return Err(format!(
            "Unsupported stamped config version: {}",
            config.version
        ));
    }
    if parse_group_id_from_sni(&config.server_sni).is_none() {
        return Err(format!("Invalid profile SNI '{}'", config.server_sni));
    }
    let ca_cert_der = pem_to_single_cert_der(&config.ca_cert_pem)?;
    let ca_pub_key = extract_ed25519_pubkey_from_cert_der(ca_cert_der.as_ref())?;
    let verifier = signature::UnparsedPublicKey::new(&signature::ED25519, &ca_pub_key);
    verifier
        .verify(profile.payload_json.as_bytes(), &sig_bytes)
        .map_err(|_| {
            "Profile signature verification failed (tampered or forged .tethercfg)".to_string()
        })?;
    let _ = pem_to_single_cert_der(&config.client_cert_pem)?;
    let _ = pem_to_private_key_der(&config.client_key_pem)?;
    Ok(config)
}

/// Encode a `SignedClientProfile` into a compact `tethercfg1:<base64url(gzip(json))>` QR pairing URI.
pub fn encode_profile_uri(profile: &SignedClientProfile) -> Result<String, String> {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    let raw = serde_json::to_vec(profile)
        .map_err(|e| format!("Failed to serialize profile for URI: {}", e))?;
    let mut enc = GzEncoder::new(Vec::new(), Compression::best());
    enc.write_all(&raw)
        .map_err(|e| format!("Failed to gzip profile: {}", e))?;
    let gz = enc
        .finish()
        .map_err(|e| format!("Failed to finalize gzip profile: {}", e))?;
    Ok(format!("{}{}", PROFILE_URI_PREFIX, b64url_encode(&gz)))
}

/// Decode a `tethercfg1:...` pairing URI back into a `SignedClientProfile`.
pub fn decode_profile_uri(uri: &str) -> Result<SignedClientProfile, String> {
    use flate2::read::GzDecoder;
    use std::io::Read;

    let trimmed = uri.trim();
    let encoded = trimmed
        .strip_prefix(PROFILE_URI_PREFIX)
        .ok_or_else(|| "Pairing URI must start with 'tethercfg1:'".to_string())?;
    let gz = b64url_decode(encoded)?;
    let dec = GzDecoder::new(gz.as_slice());
    let mut raw = Vec::new();
    dec.take((MAX_PAYLOAD_LEN * 2) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| format!("Failed to decompress pairing URI: {}", e))?;
    serde_json::from_slice(&raw)
        .map_err(|e| format!("Failed to parse decompressed pairing URI JSON: {}", e))
}

/// Accept EITHER raw `.tethercfg` JSON OR a compact `tethercfg1:...` QR pairing URI,
/// returning the cryptographically verified `StampedClientConfig`.
pub fn verify_profile_input(input: &str) -> Result<StampedClientConfig, String> {
    let trimmed = input.trim();
    let profile = if trimmed.starts_with(PROFILE_URI_PREFIX) {
        decode_profile_uri(trimmed)?
    } else {
        serde_json::from_str::<SignedClientProfile>(trimmed)
            .map_err(|e| format!("Invalid .tethercfg JSON: {}", e))?
    };
    verify_signed_profile(&profile)
}

/// Derive the canonical SNI name for a Key Group ID.
pub fn group_sni(group_id: &str) -> String {
    format!("{}.tether.internal", group_id)
}

/// Extract the Key Group ID from a canonical SNI name (`<group_id>.tether.internal`).
pub fn parse_group_id_from_sni(sni: &str) -> Option<&str> {
    let id = sni.strip_suffix(".tether.internal")?;
    if id.is_empty() || id.len() > 64 {
        return None;
    }
    if id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        Some(id)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sni_round_trip_and_rejection() {
        assert_eq!(group_sni("grp_abc123"), "grp_abc123.tether.internal");
        assert_eq!(
            parse_group_id_from_sni("grp_abc123.tether.internal"),
            Some("grp_abc123")
        );
        assert_eq!(parse_group_id_from_sni("evil.example.com"), None);
        assert_eq!(parse_group_id_from_sni(".tether.internal"), None);
        assert_eq!(parse_group_id_from_sni("../bad.tether.internal"), None);
    }

    #[test]
    fn unstamped_binary_is_rejected() {
        let fake_exe = b"MZ\x90\x00\x03\x00\x00\x00not stamped at all";
        let err = extract_and_verify_config(fake_exe).unwrap_err();
        assert!(err.contains("Unconfigured client binary") || err.contains("valid server-stamped"));
    }

    #[test]
    fn binary_frame_round_trip_and_ws_encoding() {
        let term = WireFrame::terminal_data(42, b"hello\r\n");
        let ws = term.to_ws_binary();
        let parsed = WireFrame::from_ws_binary(&ws).unwrap();
        assert_eq!(parsed.frame_type, FrameType::TerminalData);
        let (sid, data) = WireFrame::parse_terminal_data(&parsed.payload).unwrap();
        assert_eq!(sid, 42);
        assert_eq!(data, b"hello\r\n");

        let chunk = WireFrame::file_chunk(7, 3, FILE_FLAG_EOF, b"abc");
        let (tid, seq, flags, bytes) = WireFrame::parse_file_chunk(&chunk.payload).unwrap();
        assert_eq!((tid, seq, flags, bytes), (7, 3, FILE_FLAG_EOF, &b"abc"[..]));
    }

    #[test]
    fn base64url_round_trip_and_invalid_profile_rejected() {
        for sample in [b"".as_slice(), b"a", b"ab", b"abc", b"Tether-Android!"] {
            let enc = b64url_encode(sample);
            let dec = b64url_decode(&enc).unwrap();
            assert_eq!(dec, sample);
        }
        assert!(verify_profile_input("tethercfg1:not_valid_gzip").is_err());
        assert!(verify_profile_input(r#"{"format":"wrong","version":1,"payload_json":"{}","signature_hex":"00"}"#).is_err());
    }
}
