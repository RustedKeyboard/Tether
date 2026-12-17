#[cfg(feature = "desktop")]
use enigo::{Axis, Button, Coordinate, Direction, Enigo, Key, Keyboard, Mouse, Settings};
use tether_common::{MonitorInfo, RemoteInput};
#[cfg(feature = "desktop")]
use tether_common::MouseButtonKind;
use std::sync::{Arc, Mutex};
#[cfg(feature = "desktop")]
use std::sync::mpsc;
#[cfg(feature = "desktop")]
use std::thread;

#[cfg(feature = "desktop")]
pub struct InputInjector {
    tx: mpsc::SyncSender<RemoteInput>,
}

#[cfg(not(feature = "desktop"))]
pub struct InputInjector;

#[cfg(not(feature = "desktop"))]
impl InputInjector {
    pub fn spawn(_active_monitor_bounds: Arc<Mutex<Option<MonitorInfo>>>) -> Self {
        Self
    }

    pub fn inject(&self, _event: RemoteInput) {}
}

#[cfg(feature = "desktop")]
impl InputInjector {
    pub fn spawn(active_monitor_bounds: Arc<Mutex<Option<MonitorInfo>>>) -> Self {
        let (tx, rx) = mpsc::sync_channel::<RemoteInput>(256);
        thread::spawn(move || {
            #[cfg(target_os = "linux")]
            {
                let has_display = std::env::var_os("DISPLAY").map(|v| !v.is_empty()).unwrap_or(false)
                    || std::env::var_os("WAYLAND_DISPLAY")
                        .map(|v| !v.is_empty())
                        .unwrap_or(false);
                if !has_display {
                    eprintln!("Input injector skipped: no DISPLAY or WAYLAND_DISPLAY session");
                    return;
                }
            }
            let mut enigo = match Enigo::new(&Settings::default()) {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("Input injector init failed: {}", e);
                    return;
                }
            };
            while let Ok(event) = rx.recv() {
                #[cfg(windows)]
                crate::win_service::sync_thread_to_input_desktop();
                let bounds = active_monitor_bounds
                    .lock()
                    .ok()
                    .and_then(|g| g.clone());
                apply_input(&mut enigo, event, bounds.as_ref());
            }
        });
        Self { tx }
    }

    pub fn inject(&self, event: RemoteInput) {
        let _ = self.tx.try_send(event);
    }
}

#[cfg(feature = "desktop")]
fn map_coords(nx: f64, ny: f64, bounds: Option<&MonitorInfo>) -> (i32, i32) {
    let cx = nx.clamp(0.0, 1.0);
    let cy = ny.clamp(0.0, 1.0);
    if let Some(m) = bounds {
        let abs_x = m.x + ((cx * (m.width.saturating_sub(1)) as f64).round() as i32);
        let abs_y = m.y + ((cy * (m.height.saturating_sub(1)) as f64).round() as i32);
        (abs_x, abs_y)
    } else {
        ((cx * 1919.0).round() as i32, (cy * 1079.0).round() as i32)
    }
}

#[cfg(feature = "desktop")]
fn map_button(b: MouseButtonKind) -> Button {
    match b {
        MouseButtonKind::Left => Button::Left,
        MouseButtonKind::Right => Button::Right,
        MouseButtonKind::Middle => Button::Middle,
    }
}

#[cfg(feature = "desktop")]
fn apply_input(enigo: &mut Enigo, event: RemoteInput, bounds: Option<&MonitorInfo>) {
    match event {
        RemoteInput::MouseMove { nx, ny } => {
            let (x, y) = map_coords(nx, ny, bounds);
            let _ = enigo.move_mouse(x, y, Coordinate::Abs);
        }
        RemoteInput::MouseDown { nx, ny, button } => {
            let (x, y) = map_coords(nx, ny, bounds);
            let _ = enigo.move_mouse(x, y, Coordinate::Abs);
            let _ = enigo.button(map_button(button), Direction::Press);
        }
        RemoteInput::MouseUp { nx, ny, button } => {
            let (x, y) = map_coords(nx, ny, bounds);
            let _ = enigo.move_mouse(x, y, Coordinate::Abs);
            let _ = enigo.button(map_button(button), Direction::Release);
        }
        RemoteInput::MouseWheel { dx, dy } => {
            if dy != 0 {
                let _ = enigo.scroll(dy.clamp(-10, 10), Axis::Vertical);
            }
            if dx != 0 {
                let _ = enigo.scroll(dx.clamp(-10, 10), Axis::Horizontal);
            }
        }
        RemoteInput::KeyDown { code, key } => {
            if let Some(k) = map_dom_key(&code, &key) {
                let _ = enigo.key(k, Direction::Press);
            }
        }
        RemoteInput::KeyUp { code, key } => {
            if let Some(k) = map_dom_key(&code, &key) {
                let _ = enigo.key(k, Direction::Release);
            }
        }
        RemoteInput::Text { text } => {
            if !text.is_empty() && text.len() <= 256 {
                let _ = enigo.text(&text);
            }
        }
        RemoteInput::Shortcut { name } => match name.as_str() {
            "win" => {
                let _ = enigo.key(Key::Meta, Direction::Click);
            }
            "esc" => {
                let _ = enigo.key(Key::Escape, Direction::Click);
            }
            "alt_tab" => {
                let _ = enigo.key(Key::Alt, Direction::Press);
                let _ = enigo.key(Key::Tab, Direction::Click);
                let _ = enigo.key(Key::Alt, Direction::Release);
            }
            "ctrl_shift_esc" => {
                let _ = enigo.key(Key::Control, Direction::Press);
                let _ = enigo.key(Key::Shift, Direction::Press);
                let _ = enigo.key(Key::Escape, Direction::Click);
                let _ = enigo.key(Key::Shift, Direction::Release);
                let _ = enigo.key(Key::Control, Direction::Release);
            }
            "ctrl_c" => {
                let _ = enigo.key(Key::Control, Direction::Press);
                let _ = enigo.key(Key::Unicode('c'), Direction::Click);
                let _ = enigo.key(Key::Control, Direction::Release);
            }
            "ctrl_v" => {
                let _ = enigo.key(Key::Control, Direction::Press);
                let _ = enigo.key(Key::Unicode('v'), Direction::Click);
                let _ = enigo.key(Key::Control, Direction::Release);
            }
            "alt_f4" => {
                let _ = enigo.key(Key::Alt, Direction::Press);
                let _ = enigo.key(Key::F4, Direction::Click);
                let _ = enigo.key(Key::Alt, Direction::Release);
            }
            "print_screen" => {
                #[cfg(windows)]
                {
                    let _ = enigo.key(Key::PrintScr, Direction::Click);
                }
                #[cfg(target_os = "linux")]
                {
                    let _ = enigo.key(Key::Print, Direction::Click);
                }
                #[cfg(target_os = "macos")]
                {
                    let _ = enigo.key(Key::Meta, Direction::Press);
                    let _ = enigo.key(Key::Shift, Direction::Press);
                    let _ = enigo.key(Key::Unicode('3'), Direction::Click);
                    let _ = enigo.key(Key::Shift, Direction::Release);
                    let _ = enigo.key(Key::Meta, Direction::Release);
                }
            }
            "win_d" => {
                let _ = enigo.key(Key::Meta, Direction::Press);
                let _ = enigo.key(Key::Unicode('d'), Direction::Click);
                let _ = enigo.key(Key::Meta, Direction::Release);
            }
            "win_r" => {
                let _ = enigo.key(Key::Meta, Direction::Press);
                let _ = enigo.key(Key::Unicode('r'), Direction::Click);
                let _ = enigo.key(Key::Meta, Direction::Release);
            }
            _ => {}
        },
    }
}

#[cfg(feature = "desktop")]
fn map_dom_key(code: &str, key: &str) -> Option<Key> {
    let mapped = match code {
        "Enter" | "NumpadEnter" => Key::Return,
        "Tab" => Key::Tab,
        "Space" => Key::Space,
        "Backspace" => Key::Backspace,
        "Escape" => Key::Escape,
        "Delete" => Key::Delete,
        #[cfg(not(target_os = "macos"))]
        "Insert" => Key::Insert,
        "Home" => Key::Home,
        "End" => Key::End,
        "PageUp" => Key::PageUp,
        "PageDown" => Key::PageDown,
        "ArrowUp" => Key::UpArrow,
        "ArrowDown" => Key::DownArrow,
        "ArrowLeft" => Key::LeftArrow,
        "ArrowRight" => Key::RightArrow,
        "ShiftLeft" | "ShiftRight" => Key::Shift,
        "ControlLeft" | "ControlRight" => Key::Control,
        "AltLeft" | "AltRight" => Key::Alt,
        "MetaLeft" | "MetaRight" => Key::Meta,
        "CapsLock" => Key::CapsLock,
        "F1" => Key::F1,
        "F2" => Key::F2,
        "F3" => Key::F3,
        "F4" => Key::F4,
        "F5" => Key::F5,
        "F6" => Key::F6,
        "F7" => Key::F7,
        "F8" => Key::F8,
        "F9" => Key::F9,
        "F10" => Key::F10,
        "F11" => Key::F11,
        "F12" => Key::F12,
        _ => {
            let mut chars = key.chars();
            if let (Some(ch), None) = (chars.next(), chars.next()) {
                return Some(Key::Unicode(ch));
            }
            return None;
        }
    };
    Some(mapped)
}
