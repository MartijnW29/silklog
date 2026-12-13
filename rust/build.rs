//! Embeds the installer scripts and Obsidian settings (empty when a file is missing, so a
//! build never fails on them) and, for Windows, the icon and version info as a .res file
//! written by hand (no rc.exe needed).
use std::{env, fs, path::Path};

fn main() {
    let out = env::var("OUT_DIR").unwrap();
    let out = Path::new(&out);
    for (src, name) in [("src/windows/installeer.ps1", "installeer.ps1"), ("src/windows/verwijder.ps1", "verwijder.ps1"), ("src/obsidian/graph.json", "graph.json")] {
        println!("cargo:rerun-if-changed={src}");
        fs::write(out.join(name), fs::read(src).unwrap_or_default()).unwrap();
    }
    println!("cargo:rerun-if-changed=../assets/silklog.ico");
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        let res = out.join("silklog.res");
        fs::write(&res, resources(fs::read("../assets/silklog.ico").ok())).unwrap();
        println!("cargo:rustc-link-arg-bins={}", res.display());
    }
}

fn u16s(s: &str) -> Vec<u8> {
    s.encode_utf16().chain([0]).flat_map(|c| c.to_le_bytes()).collect()
}
fn pad(b: &mut Vec<u8>) {
    while b.len() % 4 != 0 {
        b.push(0);
    }
}
fn entry(r: &mut Vec<u8>, typ: u16, id: u16, flags: u16, data: &[u8]) {
    r.extend((data.len() as u32).to_le_bytes());
    r.extend(32u32.to_le_bytes());
    for v in [0xffffu16, typ, 0xffff, id] {
        r.extend(v.to_le_bytes());
    }
    r.extend(0u32.to_le_bytes());
    r.extend(flags.to_le_bytes());
    r.extend((if typ == 0 { 0u16 } else { 0x0409 }).to_le_bytes());
    r.extend([0u8; 8]);
    r.extend(data);
    pad(r);
}
fn resources(ico: Option<Vec<u8>>) -> Vec<u8> {
    let mut r = Vec::new();
    entry(&mut r, 0, 0, 0, &[]);
    if let Some(ico) = ico.filter(|i| i.len() > 6 && i[2..4] == [1, 0]) {
        let n = u16::from_le_bytes([ico[4], ico[5]]) as usize;
        if ico.len() >= 6 + 16 * n {
            let mut grp = vec![0, 0, 1, 0];
            grp.extend((n as u16).to_le_bytes());
            for i in 0..n {
                let e = &ico[6 + 16 * i..22 + 16 * i];
                let size = u32::from_le_bytes(e[8..12].try_into().unwrap()) as usize;
                let off = u32::from_le_bytes(e[12..16].try_into().unwrap()) as usize;
                if let Some(img) = ico.get(off..off + size) {
                    entry(&mut r, 3, i as u16 + 1, 0x1010, img);
                }
                grp.extend(&e[..12]);
                grp.extend((i as u16 + 1).to_le_bytes());
            }
            entry(&mut r, 14, 1, 0x1030, &grp);
        }
    }
    entry(&mut r, 16, 1, 0x0030, &version());
    r
}
fn node(key: &str, text: bool, value: &[u8], vlen: u16, kids: &[Vec<u8>]) -> Vec<u8> {
    let mut b = vec![0, 0];
    b.extend(vlen.to_le_bytes());
    b.extend((text as u16).to_le_bytes());
    b.extend(u16s(key));
    pad(&mut b);
    b.extend(value);
    for k in kids {
        pad(&mut b);
        b.extend(k);
    }
    let n = b.len() as u16;
    b[..2].copy_from_slice(&n.to_le_bytes());
    b
}
fn version() -> Vec<u8> {
    let v = env::var("CARGO_PKG_VERSION").unwrap();
    let p: Vec<u32> = v.split('.').map(|x| x.parse().unwrap_or(0)).collect();
    let (ms, ls) = ((p[0] << 16) | p[1], p[2] << 16);
    let fixed: Vec<u8> = [0xFEEF_04BDu32, 0x1_0000, ms, ls, ms, ls, 0x3F, 0, 0x4_0004, 1, 0, 0, 0].iter().flat_map(|x| x.to_le_bytes()).collect();
    let strings: Vec<Vec<u8>> = [
        ("CompanyName", "Martijn Wening"),
        ("FileDescription", "SilkLog"),
        ("FileVersion", v.as_str()),
        ("InternalName", "silklog"),
        ("LegalCopyright", "© 2026 Martijn Wening. Alle rechten voorbehouden."),
        ("OriginalFilename", "silklog.exe"),
        ("ProductName", "SilkLog"),
        ("ProductVersion", v.as_str()),
    ]
    .iter()
    .map(|(k, val)| {
        let w = u16s(val);
        node(k, true, &w, (w.len() / 2) as u16, &[])
    })
    .collect();
    let sfi = node("StringFileInfo", true, &[], 0, &[node("040904b0", true, &[], 0, &strings)]);
    let vfi = node("VarFileInfo", true, &[], 0, &[node("Translation", false, &0x04b0_0409u32.to_le_bytes(), 4, &[])]);
    node("VS_VERSION_INFO", false, &fixed, 52, &[sfi, vfi])
}
