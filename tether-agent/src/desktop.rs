#[cfg(feature = "desktop")]
use jpeg_encoder::{ColorType, Encoder as JpegEncoder};
#[cfg(feature = "desktop")]
use openh264::encoder::{Encoder as H264Encoder, EncoderConfig, FrameType as H264FrameType};
#[cfg(feature = "desktop")]
use openh264::formats::{RgbaSliceU8, YUVBuffer};
#[cfg(feature = "desktop")]
use openh264::OpenH264API;
#[cfg(feature = "desktop")]
use tether_common::{FrameType, DESKTOP_WIRE_CODEC_H264, DESKTOP_WIRE_CODEC_JPEG_TILES};
use tether_common::{ClientMessage, DesktopCodec, MonitorInfo, WireFrame};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
#[cfg(feature = "desktop")]
use std::thread;
#[cfg(feature = "desktop")]
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

#[cfg(feature = "desktop")]
const TILE_SIZE: u32 = 128;

#[cfg(all(feature = "desktop", target_os = "linux"))]
fn has_graphical_display() -> bool {
    std::env::var_os("DISPLAY")
        .map(|v| !v.is_empty())
        .unwrap_or(false)
        || std::env::var_os("WAYLAND_DISPLAY")
            .map(|v| !v.is_empty())
            .unwrap_or(false)
}

#[cfg(all(feature = "desktop", not(target_os = "linux")))]
fn has_graphical_display() -> bool {
    true
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct DesktopParams {
    pub monitor_index: usize,
    pub codec: DesktopCodec,
    pub quality: u8,
    pub fps: u8,
    pub force_keyframe: bool,
}

pub struct ActiveDesktop {
    pub session_id: u32,
    stop_flag: Arc<AtomicBool>,
    params: Arc<Mutex<DesktopParams>>,
}

impl ActiveDesktop {
    pub fn update(
        &self,
        monitor_index: Option<usize>,
        codec: Option<DesktopCodec>,
        quality: Option<u8>,
        fps: Option<u8>,
    ) {
        if let Ok(mut g) = self.params.lock() {
            if let Some(m) = monitor_index {
                if g.monitor_index != m {
                    g.monitor_index = m;
                    g.force_keyframe = true;
                }
            }
            if let Some(c) = codec {
                if g.codec != c {
                    g.codec = c;
                    g.force_keyframe = true;
                }
            }
            if let Some(q) = quality {
                g.quality = q.clamp(30, 95);
            }
            if let Some(f) = fps {
                g.fps = f.clamp(2, 30);
            }
        }
    }

    pub fn request_keyframe(&self) {
        if let Ok(mut g) = self.params.lock() {
            g.force_keyframe = true;
        }
    }

    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
    }
}

impl Drop for ActiveDesktop {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(not(feature = "desktop"))]
pub fn enumerate_monitors() -> Result<Vec<MonitorInfo>, String> {
    Err("Remote desktop capture is disabled in this headless client build".to_string())
}

#[cfg(feature = "desktop")]
pub fn enumerate_monitors() -> Result<Vec<MonitorInfo>, String> {
    #[cfg(windows)]
    crate::win_service::sync_thread_to_input_desktop();
    if !has_graphical_display() {
        return Err(
            "No graphical display session detected (DISPLAY/WAYLAND_DISPLAY unset)".to_string(),
        );
    }
    let monitors = xcap::Monitor::all().map_err(|e| format!("Failed to list monitors: {}", e))?;
    let mut out = Vec::with_capacity(monitors.len());
    for (idx, m) in monitors.into_iter().enumerate() {
        let name = m.name().unwrap_or_else(|_| format!("Monitor {}", idx + 1));
        let x = m.x().unwrap_or(0);
        let y = m.y().unwrap_or(0);
        let width = m.width().unwrap_or(0);
        let height = m.height().unwrap_or(0);
        let is_primary = m.is_primary().unwrap_or(idx == 0);
        let scale_factor = m.scale_factor().unwrap_or(1.0);
        if width > 0 && height > 0 {
            out.push(MonitorInfo {
                index: idx,
                name,
                x,
                y,
                width,
                height,
                is_primary,
                scale_factor,
            });
        }
    }
    Ok(out)
}

pub fn start_desktop_capture(
    session_id: u32,
    initial_params: DesktopParams,
    control_tx: mpsc::Sender<WireFrame>,
    video_tx: mpsc::Sender<WireFrame>,
    active_monitor_bounds: Arc<Mutex<Option<MonitorInfo>>>,
) -> ActiveDesktop {
    let stop_flag = Arc::new(AtomicBool::new(false));
    let params = Arc::new(Mutex::new(initial_params));

    #[cfg(feature = "desktop")]
    {
        let stop_clone = Arc::clone(&stop_flag);
        let params_clone = Arc::clone(&params);

        thread::spawn(move || {
            run_capture_loop(
                session_id,
                stop_clone,
                params_clone,
                control_tx,
                video_tx,
                active_monitor_bounds,
            );
        });
    }

    #[cfg(not(feature = "desktop"))]
    {
        let _ = (video_tx, active_monitor_bounds);
        send_desktop_error(
            &control_tx,
            session_id,
            "Remote desktop is not included in headless client builds (use File Transfer or Terminal)",
        );
    }

    ActiveDesktop {
        session_id,
        stop_flag,
        params,
    }
}

#[cfg(feature = "desktop")]
fn run_capture_loop(
    session_id: u32,
    stop_flag: Arc<AtomicBool>,
    params: Arc<Mutex<DesktopParams>>,
    control_tx: mpsc::Sender<WireFrame>,
    video_tx: mpsc::Sender<WireFrame>,
    active_monitor_bounds: Arc<Mutex<Option<MonitorInfo>>>,
) {
    let monitors = match enumerate_monitors() {
        Ok(m) if !m.is_empty() => m,
        Ok(_) => {
            send_desktop_error(&control_tx, session_id, "No displays detected on client");
            return;
        }
        Err(e) => {
            send_desktop_error(&control_tx, session_id, &e);
            return;
        }
    };

    let init_snap = params.lock().map(|g| g.clone()).unwrap_or(DesktopParams {
        monitor_index: 0,
        codec: DesktopCodec::JpegTiles,
        quality: 70,
        fps: 15,
        force_keyframe: true,
    });
    let initial_mon_idx = init_snap.monitor_index.min(monitors.len() - 1);
    if let Ok(mut b) = active_monitor_bounds.lock() {
        *b = Some(monitors[initial_mon_idx].clone());
    }

    let resolved_codec = match init_snap.codec {
        DesktopCodec::H264 => DesktopCodec::H264,
        DesktopCodec::Auto | DesktopCodec::JpegTiles => DesktopCodec::JpegTiles,
    };

    if let Ok(frame) = WireFrame::control(&ClientMessage::DesktopMonitors {
        session_id,
        monitors: monitors.clone(),
        active_monitor: initial_mon_idx,
        active_codec: resolved_codec,
    }) {
        let _ = control_tx.try_send(frame);
    }

    let mut prev_rgba: Vec<u8> = Vec::new();
    let mut prev_dims: (u32, u32) = (0, 0);
    let mut h264_encoder: Option<H264Encoder> = None;
    let mut h264_dims: (usize, usize) = (0, 0);
    let mut active_mon_idx = initial_mon_idx;
    let mut h264_frame_counter: u64 = 0;
    let mut last_error_msg: Option<String> = None;
    let mut last_error_sent: Option<Instant> = None;
    let mut force_recovery_keyframe = false;

    while !stop_flag.load(Ordering::SeqCst) {
        let tick_start = Instant::now();
        #[cfg(windows)]
        let desktop_sync = {
            let sync = crate::win_service::sync_thread_to_input_desktop_detailed();
            if sync.switched {
                prev_rgba.clear();
                prev_dims = (0, 0);
                force_recovery_keyframe = true;
            }
            sync
        };
        let mut snap = {
            let mut g = match params.lock() {
                Ok(g) => g,
                Err(_) => break,
            };
            let s = g.clone();
            g.force_keyframe = false;
            s
        };
        if force_recovery_keyframe {
            snap.force_keyframe = true;
            force_recovery_keyframe = false;
        }

        let all_xcap = match xcap::Monitor::all() {
            Ok(list) if !list.is_empty() => list,
            _ => {
                thread::sleep(Duration::from_millis(250));
                continue;
            }
        };

        let mon_idx = snap.monitor_index.min(all_xcap.len() - 1);
        if mon_idx != active_mon_idx {
            active_mon_idx = mon_idx;
            prev_rgba.clear();
            prev_dims = (0, 0);
            h264_encoder = None;
            if let Ok(fresh_infos) = enumerate_monitors() {
                if let Some(info) = fresh_infos.get(mon_idx) {
                    if let Ok(mut b) = active_monitor_bounds.lock() {
                        *b = Some(info.clone());
                    }
                }
            }
        }

        #[cfg(windows)]
        let captured = capture_monitor_rgba(&all_xcap[mon_idx], &desktop_sync);
        #[cfg(not(windows))]
        let captured = capture_monitor_rgba(&all_xcap[mon_idx]);

        let (width, height, rgba_buf) = match captured {
            Ok(frame) => {
                if last_error_msg.is_some() {
                    last_error_msg = None;
                    last_error_sent = None;
                    prev_rgba.clear();
                    prev_dims = (0, 0);
                    snap.force_keyframe = true;
                }
                frame
            }
            Err(err_msg) => {
                let should_send = match (&last_error_msg, last_error_sent) {
                    (Some(prev), Some(ts)) if prev == &err_msg && ts.elapsed() < Duration::from_secs(5) => false,
                    _ => true,
                };
                if should_send {
                    send_desktop_error(&control_tx, session_id, &err_msg);
                    last_error_msg = Some(err_msg);
                    last_error_sent = Some(Instant::now());
                }
                thread::sleep(Duration::from_millis(400));
                continue;
            }
        };
        let rgba = rgba_buf.as_slice();

        if width == 0 || height == 0 {
            thread::sleep(Duration::from_millis(100));
            continue;
        }

        let use_h264 = matches!(snap.codec, DesktopCodec::H264);

        if use_h264 {
            // H.264 YUV420 requires even width and even height.
            let ew = (width & !1) as usize;
            let eh = (height & !1) as usize;
            if ew < 16 || eh < 16 {
                thread::sleep(Duration::from_millis(100));
                continue;
            }

            if h264_encoder.is_none() || h264_dims != (ew, eh) {
                let bps = ((snap.quality as u32) * 35_000).clamp(600_000, 4_500_000);
                let cfg = EncoderConfig::new()
                    .bitrate(openh264::encoder::BitRate::from_bps(bps))
                    .max_frame_rate(openh264::encoder::FrameRate::from_hz(snap.fps as f32));
                match H264Encoder::with_api_config(OpenH264API::from_source(), cfg) {
                    Ok(enc) => {
                        h264_encoder = Some(enc);
                        h264_dims = (ew, eh);
                        h264_frame_counter = 0;
                    }
                    Err(e) => {
                        send_desktop_error(
                            &control_tx,
                            session_id,
                            &format!("H.264 encoder init failed: {}", e),
                        );
                        thread::sleep(Duration::from_millis(300));
                        continue;
                    }
                }
            }

            // Skip static frames (unless keyframe requested) to save bandwidth/CPU.
            let is_static = !snap.force_keyframe
                && h264_frame_counter > 0
                && prev_dims == (width, height)
                && prev_rgba.as_slice() == rgba;

            if !is_static {
                if let Some(enc) = h264_encoder.as_mut() {
                    if snap.force_keyframe || h264_frame_counter == 0 || h264_frame_counter % 90 == 0
                    {
                        enc.force_intra_frame();
                    }
                    let yuv = if ew == width as usize && eh == height as usize {
                        YUVBuffer::from_rgb_source(RgbaSliceU8::new(rgba, (ew, eh)))
                    } else {
                        let cropped = crop_rgba_even(rgba, width as usize, ew, eh);
                        YUVBuffer::from_rgb_source(RgbaSliceU8::new(&cropped, (ew, eh)))
                    };
                    match enc.encode(&yuv) {
                        Ok(bitstream) => {
                            let nal_bytes = bitstream.to_vec();
                            if !nal_bytes.is_empty() {
                                let is_key = matches!(
                                    bitstream.frame_type(),
                                    H264FrameType::IDR | H264FrameType::I
                                );
                                let frame = pack_h264_frame(
                                    session_id,
                                    ew as u16,
                                    eh as u16,
                                    is_key,
                                    &nal_bytes,
                                );
                                // Non-blocking try_send: drop stale video frames if link congested
                                // unless it's a keyframe (which we want delivered).
                                if is_key {
                                    let _ = video_tx.blocking_send(frame);
                                } else {
                                    let _ = video_tx.try_send(frame);
                                }
                                h264_frame_counter += 1;
                                prev_rgba.clear();
                                prev_rgba.extend_from_slice(rgba);
                                prev_dims = (width, height);
                            }
                        }
                        Err(e) => {
                            send_desktop_error(
                                &control_tx,
                                session_id,
                                &format!("H.264 encode error: {}", e),
                            );
                        }
                    }
                }
            }
        } else {
            // Dirty-Tile JPEG encoding (pure Rust, universal HTTP/HTTPS browser support)
            let force_full = snap.force_keyframe || prev_dims != (width, height) || prev_rgba.len() != rgba.len();
            if let Some(frame) = encode_dirty_jpeg_tiles(
                session_id,
                rgba,
                if force_full { None } else { Some(&prev_rgba) },
                width,
                height,
                snap.quality,
            ) {
                if force_full {
                    let _ = video_tx.blocking_send(frame);
                } else {
                    let _ = video_tx.try_send(frame);
                }
                prev_rgba.clear();
                prev_rgba.extend_from_slice(rgba);
                prev_dims = (width, height);
            }
        }

        let target = Duration::from_millis((1000 / (snap.fps.max(1) as u64)).max(33));
        let elapsed = tick_start.elapsed();
        if elapsed < target {
            thread::sleep(target - elapsed);
        }
    }
}

fn send_desktop_error(control_tx: &mpsc::Sender<WireFrame>, session_id: u32, err: &str) {
    if let Ok(f) = WireFrame::control(&ClientMessage::DesktopError {
        session_id,
        error: err.to_string(),
    }) {
        let _ = control_tx.try_send(f);
    }
}

#[cfg(feature = "desktop")]
fn crop_rgba_even(src: &[u8], src_w: usize, dst_w: usize, dst_h: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(dst_w * dst_h * 4);
    for row in 0..dst_h {
        let start = row * src_w * 4;
        out.extend_from_slice(&src[start..start + dst_w * 4]);
    }
    out
}

/// Binary layout for `FrameType::DesktopFrame` (H.264):
/// `[session_id u32][codec=2 u8][flags u8 (bit0=keyframe)][width u16][height u16][nal_bytes...]`
#[cfg(feature = "desktop")]
fn pack_h264_frame(
    session_id: u32,
    width: u16,
    height: u16,
    is_keyframe: bool,
    nal_bytes: &[u8],
) -> WireFrame {
    let mut payload = Vec::with_capacity(10 + nal_bytes.len());
    payload.extend_from_slice(&session_id.to_be_bytes());
    payload.push(DESKTOP_WIRE_CODEC_H264);
    payload.push(if is_keyframe { 1 } else { 0 });
    payload.extend_from_slice(&width.to_be_bytes());
    payload.extend_from_slice(&height.to_be_bytes());
    payload.extend_from_slice(nal_bytes);
    WireFrame {
        frame_type: FrameType::DesktopFrame,
        payload,
    }
}

/// Binary layout for `FrameType::DesktopFrame` (Dirty-Tile JPEG):
/// `[session_id u32][codec=1 u8][flags u8 (bit0=full)][width u16][height u16][tile_count u16]`
/// followed by `tile_count` entries of:
/// `[x u16][y u16][w u16][h u16][jpeg_len u32][jpeg_bytes...]`
#[cfg(feature = "desktop")]
fn encode_dirty_jpeg_tiles(
    session_id: u32,
    curr: &[u8],
    prev: Option<&[u8]>,
    width: u32,
    height: u32,
    quality: u8,
) -> Option<WireFrame> {
    let stride = (width as usize) * 4;
    let is_full = prev.is_none();

    let mut tiles_data: Vec<u8> = Vec::with_capacity(32 * 1024);
    let mut tile_count: u16 = 0;
    let mut tile_buf: Vec<u8> = Vec::with_capacity((TILE_SIZE * TILE_SIZE * 4) as usize);
    let mut jpeg_buf: Vec<u8> = Vec::with_capacity(16 * 1024);

    let mut ty = 0u32;
    while ty < height {
        let th = TILE_SIZE.min(height - ty);
        let mut tx = 0u32;
        while tx < width {
            let tw = TILE_SIZE.min(width - tx);
            let dirty = match prev {
                None => true,
                Some(p) => tile_changed(curr, p, stride, tx as usize, ty as usize, tw as usize, th as usize),
            };
            if dirty {
                tile_buf.clear();
                for row in ty..(ty + th) {
                    let row_start = (row as usize) * stride + (tx as usize) * 4;
                    tile_buf.extend_from_slice(&curr[row_start..row_start + (tw as usize) * 4]);
                }
                jpeg_buf.clear();
                let encoder = JpegEncoder::new(&mut jpeg_buf, quality);
                if encoder
                    .encode(&tile_buf, tw as u16, th as u16, ColorType::Rgba)
                    .is_ok()
                {
                    tiles_data.extend_from_slice(&(tx as u16).to_be_bytes());
                    tiles_data.extend_from_slice(&(ty as u16).to_be_bytes());
                    tiles_data.extend_from_slice(&(tw as u16).to_be_bytes());
                    tiles_data.extend_from_slice(&(th as u16).to_be_bytes());
                    tiles_data.extend_from_slice(&(jpeg_buf.len() as u32).to_be_bytes());
                    tiles_data.extend_from_slice(&jpeg_buf);
                    tile_count = tile_count.saturating_add(1);
                }
            }
            tx += TILE_SIZE;
        }
        ty += TILE_SIZE;
    }

    if tile_count == 0 {
        return None;
    }

    let mut payload = Vec::with_capacity(12 + tiles_data.len());
    payload.extend_from_slice(&session_id.to_be_bytes());
    payload.push(DESKTOP_WIRE_CODEC_JPEG_TILES);
    payload.push(if is_full { 1 } else { 0 });
    payload.extend_from_slice(&(width as u16).to_be_bytes());
    payload.extend_from_slice(&(height as u16).to_be_bytes());
    payload.extend_from_slice(&tile_count.to_be_bytes());
    payload.extend_from_slice(&tiles_data);

    Some(WireFrame {
        frame_type: FrameType::DesktopFrame,
        payload,
    })
}

#[cfg(feature = "desktop")]
fn tile_changed(
    curr: &[u8],
    prev: &[u8],
    stride: usize,
    tx: usize,
    ty: usize,
    tw: usize,
    th: usize,
) -> bool {
    let row_bytes = tw * 4;
    for r in 0..th {
        let off = (ty + r) * stride + tx * 4;
        if curr[off..off + row_bytes] != prev[off..off + row_bytes] {
            return true;
        }
    }
    false
}

/// Capture a compact scaled-down JPEG screenshot of the primary monitor for the Devices dashboard.
#[cfg(feature = "desktop")]
pub fn capture_primary_thumbnail_jpeg(max_width: u32, quality: u8) -> Result<Vec<u8>, String> {
    #[cfg(windows)]
    let sync = crate::win_service::sync_thread_to_input_desktop_detailed();
    if !has_graphical_display() {
        return Err("No graphical display session".to_string());
    }
    let monitors = xcap::Monitor::all().map_err(|e| format!("Monitor enumeration failed: {}", e))?;
    if monitors.is_empty() {
        return Err("No displays available".to_string());
    }
    let primary = monitors
        .iter()
        .find(|m| m.is_primary().unwrap_or(false))
        .unwrap_or(&monitors[0]);

    #[cfg(windows)]
    let (src_w, src_h, src_buf) = capture_monitor_rgba(primary, &sync)
        .map_err(|e| format!("Thumbnail {}", e))?;
    #[cfg(not(windows))]
    let (src_w, src_h, src_buf) = capture_monitor_rgba(primary)
        .map_err(|e| format!("Thumbnail {}", e))?;

    if src_w == 0 || src_h == 0 {
        return Err("Empty capture image".to_string());
    }

    let (dst_w, dst_h) = if src_w > max_width {
        let scale = max_width as f64 / src_w as f64;
        (max_width, ((src_h as f64 * scale).round() as u32).max(1))
    } else {
        (src_w, src_h)
    };

    let src = src_buf.as_slice();
    let mut scaled = vec![0u8; (dst_w as usize) * (dst_h as usize) * 4];
    for dy in 0..dst_h {
        let sy = ((dy as u64) * (src_h as u64) / (dst_h as u64)).min((src_h - 1) as u64) as usize;
        for dx in 0..dst_w {
            let sx =
                ((dx as u64) * (src_w as u64) / (dst_w as u64)).min((src_w - 1) as u64) as usize;
            let src_off = (sy * (src_w as usize) + sx) * 4;
            let dst_off = ((dy as usize) * (dst_w as usize) + (dx as usize)) * 4;
            scaled[dst_off..dst_off + 4].copy_from_slice(&src[src_off..src_off + 4]);
        }
    }

    let mut jpeg = Vec::with_capacity(24 * 1024);
    let enc = JpegEncoder::new(&mut jpeg, quality.clamp(30, 90));
    enc.encode(&scaled, dst_w as u16, dst_h as u16, ColorType::Rgba)
        .map_err(|e| format!("Thumbnail JPEG encode failed: {}", e))?;
    Ok(jpeg)
}

#[cfg(all(feature = "desktop", windows))]
fn capture_monitor_rgba(
    monitor: &xcap::Monitor,
    sync: &crate::win_service::DesktopSyncStatus,
) -> Result<(u32, u32, Vec<u8>), String> {
    let x = monitor.x().unwrap_or(0);
    let y = monitor.y().unwrap_or(0);
    let width = monitor.width().unwrap_or(0);
    let height = monitor.height().unwrap_or(0);
    if width == 0 || height == 0 {
        return Err("Display reported 0x0 resolution".to_string());
    }

    let mut last_err: Option<(u32, String)> = None;

    // 1. Primary Windows capture path: direct Win32 GetDC(NULL) + BitBlt(SRCCOPY | CAPTUREBLT).
    // Works reliably on WinSta0\Default and WinSta0\Winlogon (when running as SYSTEM service).
    if !sync.access_denied && sync.set_desktop_error.is_none() {
        match crate::win_service::capture_rect_win32_gdi(x, y, width, height) {
            Ok(rgba) => return Ok((width, height, rgba)),
            Err(e) => last_err = Some(e),
        }
    }

    // 2. If SetThreadDesktop failed on this long-lived thread (e.g. ERROR_BUSY) or BitBlt returned
    // an invalid desktop handle during a desktop transition, retry on a clean helper thread with
    // zero prior USER/GDI affinity so SetThreadDesktop attaches cleanly to OpenInputDesktop.
    if !sync.access_denied {
        match crate::win_service::capture_rect_on_fresh_desktop_thread(x, y, width, height) {
            Ok(rgba) => return Ok((width, height, rgba)),
            Err(e) => last_err = Some(e),
        }
    }

    // 3. Final fallback to xcap's capture_image (skip if we already know access was denied).
    if !sync.access_denied {
        if let Ok(img) = monitor.capture_image() {
            return Ok((img.width(), img.height(), img.into_raw()));
        }
    }

    let (code, detail) = last_err.unwrap_or_else(|| {
        if sync.access_denied {
            (5, "OpenInputDesktop denied (secure desktop active)".to_string())
        } else {
            (6, "The handle is invalid. (0x80070006)".to_string())
        }
    });
    Err(format_win32_capture_error(
        code,
        &detail,
        sync.access_denied,
        crate::win_service::is_running_as_system(),
    ))
}

#[cfg(all(feature = "desktop", not(windows)))]
fn capture_monitor_rgba(monitor: &xcap::Monitor) -> Result<(u32, u32, Vec<u8>), String> {
    let img = monitor
        .capture_image()
        .map_err(|e| format!("Capture failed: {}", e))?;
    Ok((img.width(), img.height(), img.into_raw()))
}

#[cfg(any(all(feature = "desktop", windows), test))]
fn format_win32_capture_error(
    win32_code: u32,
    detail: &str,
    access_denied: bool,
    is_system_service: bool,
) -> String {
    let is_invalid_handle = win32_code == 6
        || detail.contains("0x80070006")
        || detail.to_ascii_lowercase().contains("handle is invalid");
    let is_access_denied = access_denied || win32_code == 5;

    if is_access_denied || (is_invalid_handle && !is_system_service) {
        return "Screen is locked, on a UAC prompt, or on another desktop. Install Tether as a Windows Service (run installer as Administrator) to control lock/logon screens and UAC prompts. Retrying automatically...".to_string();
    }
    if is_invalid_handle {
        return "Display surface temporarily unavailable (screen asleep, switching desktops, or no active console display). Retrying automatically...".to_string();
    }
    format!("Capture failed: {}", detail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win32_capture_error_messages_are_actionable() {
        let user_locked = format_win32_capture_error(6, "BitBlt failed (Win32 error 6)", false, false);
        assert!(user_locked.contains("Windows Service"));
        assert!(user_locked.contains("locked"));

        let user_uac = format_win32_capture_error(5, "OpenInputDesktop denied", true, false);
        assert!(user_uac.contains("Windows Service"));

        let svc_asleep = format_win32_capture_error(6, "BitBlt failed (Win32 error 6)", false, true);
        assert!(svc_asleep.contains("Display surface temporarily unavailable"));
        assert!(!svc_asleep.contains("0x80070006"));
    }
}
