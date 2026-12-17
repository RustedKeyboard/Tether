use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn push_res_entry(out: &mut Vec<u8>, res_type: u16, res_id: u16, data: &[u8]) {
    let data_size = data.len() as u32;
    let header_size: u32 = 32;
    out.extend_from_slice(&data_size.to_le_bytes());
    out.extend_from_slice(&header_size.to_le_bytes());
    out.extend_from_slice(&0xFFFFu16.to_le_bytes());
    out.extend_from_slice(&res_type.to_le_bytes());
    out.extend_from_slice(&0xFFFFu16.to_le_bytes());
    out.extend_from_slice(&res_id.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // DataVersion
    out.extend_from_slice(&0x0030u16.to_le_bytes()); // MOVEABLE | PURE
    out.extend_from_slice(&0x0409u16.to_le_bytes()); // LanguageId (en-US)
    out.extend_from_slice(&0u32.to_le_bytes()); // Version
    out.extend_from_slice(&0u32.to_le_bytes()); // Characteristics
    out.extend_from_slice(data);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

fn compile_ico_to_win32_res(ico_path: &Path, res_path: &Path) {
    let ico = fs::read(ico_path)
        .unwrap_or_else(|e| panic!("Failed to read icon '{}': {}", ico_path.display(), e));
    assert!(ico.len() >= 6, "Invalid .ico file: too short");
    let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
    assert!(count > 0 && ico.len() >= 6 + count * 16, "Invalid .ico header");

    let mut res = Vec::with_capacity(ico.len() + 256);
    // Standard 32-byte empty header required at start of 32-bit .res files
    res.extend_from_slice(&0u32.to_le_bytes()); // DataSize
    res.extend_from_slice(&32u32.to_le_bytes()); // HeaderSize
    res.extend_from_slice(&0xFFFFu16.to_le_bytes());
    res.extend_from_slice(&0u16.to_le_bytes());
    res.extend_from_slice(&0xFFFFu16.to_le_bytes());
    res.extend_from_slice(&0u16.to_le_bytes());
    res.extend_from_slice(&0u32.to_le_bytes());
    res.extend_from_slice(&0u16.to_le_bytes());
    res.extend_from_slice(&0u16.to_le_bytes());
    res.extend_from_slice(&0u32.to_le_bytes());
    res.extend_from_slice(&0u32.to_le_bytes());

    let mut group_dir = Vec::with_capacity(6 + count * 14);
    group_dir.extend_from_slice(&ico[0..6]);

    for i in 0..count {
        let entry_off = 6 + i * 16;
        let bytes_in_res = u32::from_le_bytes([
            ico[entry_off + 8],
            ico[entry_off + 9],
            ico[entry_off + 10],
            ico[entry_off + 11],
        ]) as usize;
        let img_off = u32::from_le_bytes([
            ico[entry_off + 12],
            ico[entry_off + 13],
            ico[entry_off + 14],
            ico[entry_off + 15],
        ]) as usize;
        let icon_id = (i + 1) as u16;
        let img = &ico[img_off..img_off + bytes_in_res];
        // RT_ICON = 3
        push_res_entry(&mut res, 3, icon_id, img);
        group_dir.extend_from_slice(&ico[entry_off..entry_off + 12]);
        group_dir.extend_from_slice(&icon_id.to_le_bytes());
    }

    // RT_GROUP_ICON = 14, resource ID = 1 (primary executable icon)
    push_res_entry(&mut res, 14, 1, &group_dir);

    fs::write(res_path, res)
        .unwrap_or_else(|e| panic!("Failed to write '{}': {}", res_path.display(), e));
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let ico_path = manifest_dir.join("..").join("assets").join("tether.ico");
    println!("cargo:rerun-if-changed={}", ico_path.display());

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os == "windows" && target_env == "msvc" && ico_path.exists() {
        let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
        let res_path = out_dir.join("tether_agent_icon.res");
        compile_ico_to_win32_res(&ico_path, &res_path);
        println!("cargo:rustc-link-arg-bins={}", res_path.display());
    }
}
