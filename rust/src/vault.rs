//! Obsidian vault (one note per source, network and port; links form the graph)
//! and a self-contained HTML dashboard.
use super::*;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

pub(crate) fn ip_str(x: u128) -> String {
    if is_v4(x) {
        std::net::Ipv4Addr::from(x as u32).to_string()
    } else {
        std::net::Ipv6Addr::from(x).to_string()
    }
}
pub(crate) fn key_str(a: &Alert) -> String {
    if a.tier == 1 {
        format!("{}/{}", ip_str(a.key), if is_v4(a.key) { 24 } else { 64 })
    } else {
        ip_str(a.key)
    }
}
/// File-safe note name (Windows forbids ':' and '/').
fn note(a: &Alert) -> String {
    let k = key_str(a).replace([':', '/'], "-");
    if a.tier == 1 { format!("net-{k}") } else { k }
}
fn prefix_note(src: u128) -> String {
    let (p, l) = if is_v4(src) { (src & !0xff, 24) } else { (src & !((1u128 << 64) - 1), 64) };
    format!("net-{}-{}", ip_str(p).replace(':', "-"), l)
}
/// Log time as date (times are shown as they appear in the log);
/// simulation time (< year 2000) as "dag N hh:mm".
pub(crate) fn when(ts: f64) -> String {
    let s = ts as i64;
    let (d, h, m) = (s.div_euclid(86400), s.rem_euclid(86400) / 3600, s.rem_euclid(3600) / 60);
    if ts < 946_684_800.0 {
        return format!("dag {d} {h:02}:{m:02}");
    }
    let (y, mon, day) = civil(d);
    format!("{y}-{mon:02}-{day:02} {h:02}:{m:02}")
}
pub(crate) fn dur(s: f64) -> String {
    if s < 60.0 { format!("{s:.0} s") } else if s < 7200.0 { format!("{:.0} min", s / 60.0) } else if s < 172_800.0 { format!("{:.1} uur", s / 3600.0) } else { format!("{:.1} dagen", s / 86400.0) }
}

/// Writes notes for alerts[from..] (earlier notes stay as they are, and so does the
/// user's own .obsidian folder), creates missing network and port notes, and rewrites
/// Overzicht.md. Returns the number of files written.
pub(crate) fn export_vault(fw: &Fw, dir: &str, from: usize) -> std::io::Result<usize> {
    let root = Path::new(dir);
    for sub in ["bronnen", "netwerken", "poorten"] {
        fs::create_dir_all(root.join(sub))?;
    }
    let mut files = 0usize;
    let mut write = |p: std::path::PathBuf, s: String, overwrite: bool| -> std::io::Result<()> {
        if overwrite || !p.exists() {
            files += 1;
            fs::write(p, s)?;
        }
        Ok(())
    };
    for a in &fw.alerts[from.min(fw.alerts.len())..] {
        let samp = &a.samp[..a.nsamp as usize];
        let links: String = samp.iter().map(|p| format!("[[poort-{p}]] ")).collect();
        let ernst = if a.high { "hoog" } else { "laag" };
        let mut s = String::new();
        if a.tier == 0 {
            let net = prefix_note(a.key);
            let _ = write!(s, "---\ntype: bron\nernst: {ernst}\npoorten: {:.1}\n---\n# {}\n\n- Eerst gezien: {}\n- Alarm: {} (na {})\n- Geschat aantal poorten: {:.1}\n- Voorbeeldpoorten: {links}\n- Netwerk: [[{net}]]\n",
                a.ports, key_str(a), when(a.first), when(a.ts), dur(a.ts - a.first), a.ports);
            write(root.join("bronnen").join(format!("{}.md", note(a))), s, true)?;
            write(root.join("netwerken").join(format!("{net}.md")),
                format!("---\ntype: netwerk\n---\n# {}\n\nNetwerk van bronnen met een alarm. Welke bronnen: zie Backlinks of de Graph view.\n", net.trim_start_matches("net-")), false)?;
        } else {
            let _ = write!(s, "---\ntype: netwerk\nernst: {ernst}\npoorten: {:.1}\n---\n# {}\n\nVerspreide scan: meerdere bronnen in dit netwerk samen.\n\n- Eerst gezien: {}\n- Alarm: {} (na {})\n- Geschat aantal poorten: {:.1}\n- Voorbeeldpoorten: {links}\n",
                a.ports, key_str(a), when(a.first), when(a.ts), dur(a.ts - a.first), a.ports);
            write(root.join("netwerken").join(format!("{}.md", note(a))), s, true)?;
        }
        for p in samp {
            write(root.join("poorten").join(format!("poort-{p}.md")), format!("---\ntype: poort\n---\n# Poort {p}\n"), false)?;
        }
    }
    let hi = fw.alerts.iter().filter(|a| a.high).count();
    let line = |a: &Alert| format!("- [[{}]] {} · {:.0} poorten · na {}\n", note(a), when(a.ts), a.ports, dur(a.ts - a.first));
    let list = |high: bool| -> String {
        let v: Vec<&Alert> = fw.alerts.iter().rev().filter(|a| a.high == high).take(500).collect();
        let mut s: String = v.iter().map(|a| line(a)).collect();
        if v.len() == 500 {
            s.push_str("- … (oudere alarmen: zie de mappen bronnen en netwerken)\n");
        }
        s
    };
    let s = format!(
        "# Scan-overzicht\n\n- Bronnen in geheugen: {} / {}\n- Netwerken in geheugen: {} / {}\n- Alarmen: {} (ernst hoog {}, laag {})\n\n## Ernst hoog (nieuwste eerst)\n{}\n## Ernst laag (nieuwste eerst)\n{}",
        fw.src.ents.len(), fw.src.cap, fw.pre.ents.len(), fw.pre.cap, fw.alerts.len(), hi, fw.alerts.len() - hi, list(true), list(false)
    );
    write(root.join("Overzicht.md"), s, true)?;
    Ok(files)
}

/// Number of notes and their total size (the .obsidian settings folder is skipped).
pub(crate) fn dir_stats(dir: &str) -> (usize, u64) {
    fn walk(p: &Path, n: &mut usize, b: &mut u64) {
        for e in fs::read_dir(p).into_iter().flatten().flatten() {
            let path = e.path();
            if path.is_dir() {
                if e.file_name() != ".obsidian" {
                    walk(&path, n, b);
                }
            } else if path.extension().is_some_and(|x| x == "md") {
                *n += 1;
                *b += e.metadata().map(|m| m.len()).unwrap_or(0);
            }
        }
    }
    let (mut n, mut b) = (0, 0);
    walk(Path::new(dir), &mut n, &mut b);
    (n, b)
}

fn js_str(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"").replace('<', "\\u003c"))
}

pub(crate) struct Stats {
    pub events: u64,
    pub secs: f64,
    pub snapshot: u64,
    pub vault_files: usize,
    pub vault_bytes: u64,
    pub ram: u64,
    pub live: bool,
    pub web: String,
    pub bron: String,
    pub sinds: f64,
}

/// Dashboard data as JSON: the most recent 300 alerts (all of them are in the vault and
/// alarmen.log) and the statistics.
pub(crate) fn data_json(fw: &Fw, st: &Stats) -> (String, String) {
    let shown = &fw.alerts[fw.alerts.len().saturating_sub(300)..];
    let mut j = String::from("[");
    for (i, a) in shown.iter().enumerate() {
        let samp: Vec<String> = a.samp[..a.nsamp as usize].iter().map(|p| p.to_string()).collect();
        let net = if a.tier == 0 { prefix_note(a.key) } else { note(a) };
        let _ = write!(j, "{}{{\"k\":{},\"t\":{},\"a\":{},\"f\":{},\"h\":{},\"p\":{:.1},\"s\":[{}],\"n\":{},\"wa\":{},\"wf\":{}}}",
            if i > 0 { "," } else { "" }, js_str(&key_str(a)), a.tier, a.ts, a.first, a.high, a.ports, samp.join(","),
            js_str(&net), js_str(&when(a.ts)), js_str(&when(a.first)));
    }
    j.push(']');
    let cold_used = fw.cold.fp.iter().filter(|&&x| x != 0).count();
    let hi = fw.alerts.iter().filter(|a| a.high).count();
    let stats = format!(
        "{{\"events\":{},\"secs\":{:.6},\"snapshot\":{},\"vaultFiles\":{},\"vaultBytes\":{},\"ram\":{},\"src\":{},\"srcCap\":{},\"pre\":{},\"preCap\":{},\"cold\":{},\"coldCap\":{},\"total\":{},\"hi\":{},\"lo\":{},\"live\":{},\"gen\":{:.0},\"vault_files\":{},\"vault_bytes\":{},\"bronnen\":{},\"netten\":{},\"web\":{},\"bron\":{},\"versie\":{},\"sinds\":{:.0}}}",
        st.events, st.secs, st.snapshot, st.vault_files, st.vault_bytes, st.ram, fw.src.ents.len(), fw.src.cap, fw.pre.ents.len(), fw.pre.cap,
        cold_used, fw.cold.fp.len(), fw.alerts.len(), hi, fw.alerts.len() - hi, st.live, now(), st.vault_files, st.vault_bytes, fw.src.ents.len(), fw.pre.ents.len(), js_str(&st.web), js_str(&st.bron), js_str(app::VERSION), st.sinds
    );
    (j, stats)
}
pub(crate) fn page(alerts: &str, stats: &str) -> String {
    include_str!("dashboard.html").replace("/*ALERTS*/[]", alerts).replace("/*STATS*/{}", stats)
}
/// Writes the dashboard file (atomically) and returns its data for the live view.
pub(crate) fn dashboard(fw: &Fw, path: &str, st: &Stats) -> std::io::Result<(String, String)> {
    let (a, s) = data_json(fw, st);
    let tmp = format!("{path}.tmp");
    fs::write(&tmp, page(&a, &s))?;
    fs::rename(&tmp, path)?;
    Ok((a, s))
}
