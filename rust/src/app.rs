//! The app around the engine: log parsing, the live `watch` mode with a local web
//! dashboard, the start menu, install/uninstall and the small commands.
use super::*;
use std::fs::{self, File, OpenOptions};
use std::io::{IsTerminal, Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::Command;
use std::sync::{mpsc, Mutex};

pub(crate) const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Live dashboard (7455 = SILK on a phone keypad), loopback only.
pub(crate) const WEB: &str = "127.0.0.1:7455";
const SAVE_EVERY: Duration = Duration::from_secs(15 * 60);
const SAVE_AFTER_ALERT: Duration = Duration::from_secs(30);
const INSTALL_PS1: &str = include_str!(concat!(env!("OUT_DIR"), "/installeer.ps1"));
const REMOVE_PS1: &str = include_str!(concat!(env!("OUT_DIR"), "/verwijder.ps1"));
const GRAPH_JSON: &str = include_str!(concat!(env!("OUT_DIR"), "/graph.json"));
const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

static STOP: AtomicBool = AtomicBool::new(false);
static DONE: AtomicBool = AtomicBool::new(false);
/// Latest dashboard data (alerts JSON, stats JSON) for the web server.
static LIVE: Mutex<Option<(String, String)>> = Mutex::new(None);

// ---------- log parsing ----------

fn ipk(s: &str) -> Option<u128> {
    Some(match s.parse::<std::net::IpAddr>().ok()? {
        std::net::IpAddr::V4(v) => 0xffff_0000_0000u128 | u32::from(v) as u128,
        std::net::IpAddr::V6(v) => u128::from(v),
    })
}
fn hms(s: &str) -> Option<f64> {
    let mut p = s.splitn(3, ':').map(|x| x.parse::<f64>().ok());
    let (h, m, sec) = (p.next()??, p.next()??, p.next()??);
    ((0.0..24.0).contains(&h) && (0.0..60.0).contains(&m) && (0.0..61.0).contains(&sec)).then_some(h * 3600.0 + m * 60.0 + sec)
}
fn ymdhms(date: &str, time: &str) -> Option<f64> {
    let mut d = date.splitn(3, '-').map(|x| x.parse::<i64>().ok());
    let (y, m, day) = (d.next()??, d.next()??, d.next()??);
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&day) {
        return None;
    }
    Some(days_from_civil(y, m as u32, day as u32) as f64 * DAY + hms(time)?)
}

/// Turns log lines into connection attempts: Windows pfirewall.log (via its #Fields
/// header, or the standard columns), netfilter/nftables LOG lines and tcpdump SYN lines.
/// Times are taken as written in the log (no time zones) and kept monotonic.
pub(crate) struct Parser {
    cols: Option<[usize; 9]>, // date time action protocol src dst dport path tcpflags
    last: f64,
    year: i64,
    horizon: f64,
}
/// pfirewall.log default: date time action protocol src-ip dst-ip src-port dst-port size tcpflags … path
const PF_STD: [usize; 9] = [0, 1, 2, 3, 4, 5, 7, 16, 9];

impl Parser {
    pub(crate) fn new() -> Self {
        let mut p = Parser { cols: None, last: 0.0, year: 1970, horizon: 0.0 };
        p.tick();
        p
    }
    /// Refresh the clock-based limits (call now and then in long runs).
    pub(crate) fn tick(&mut self) {
        let n = now();
        self.year = civil((n / DAY) as i64).0;
        self.horizon = n + 2.0 * DAY; // later than this is a broken timestamp
    }
    fn ok(&mut self, ts: Option<f64>, s: u128, d: u128, port: u16) -> Option<(f64, u128, u32, u16)> {
        if is_v4(s) && (s as u32) >> 24 == 127 || s == 1 {
            return None; // loopback
        }
        let ts = ts.filter(|t| t.is_finite() && *t >= 0.0 && *t < self.horizon).map_or(self.last, |t| t.max(self.last));
        self.last = ts;
        Some((ts, s, d as u32, port))
    }
    /// Leading timestamp: epoch, "YYYY-MM-DD HH:MM:SS", RFC3339 or syslog "Mmm dd HH:MM:SS".
    fn lead(&self, t: &[&str]) -> Option<f64> {
        let a = *t.first()?;
        if let Ok(x) = a.parse::<f64>() {
            return Some(x);
        }
        if a.len() >= 10 && a.as_bytes()[4] == b'-' {
            return match a.split_once('T') {
                Some((d, tm)) => ymdhms(d, tm.trim_end_matches('Z').split(['+', '-']).next()?),
                None => ymdhms(a, t.get(1)?),
            };
        }
        let m = MONTHS.iter().position(|x| *x == a)? as u32 + 1;
        let day: u32 = t.get(1)?.parse().ok()?;
        let at = |y: i64| Some(days_from_civil(y, m, day) as f64 * DAY + hms(t.get(2)?)?);
        let ts = at(self.year)?;
        if ts > self.horizon - DAY { at(self.year - 1) } else { Some(ts) } // December log read in January
    }
    pub(crate) fn line(&mut self, line: &str) -> Option<(f64, u128, u32, u16)> {
        let t: Vec<&str> = line.split_whitespace().collect();
        let first = *t.first()?;
        if first == "#Fields:" {
            let col = |n: &str| t[1..].iter().position(|x| *x == n);
            let c = |n: &str| col(n).unwrap_or(usize::MAX);
            if let (Some(d), Some(tm), Some(a), Some(p), Some(s), Some(ds), Some(dp)) =
                (col("date"), col("time"), col("action"), col("protocol"), col("src-ip"), col("dst-ip"), col("dst-port"))
            {
                self.cols = Some([d, tm, a, p, s, ds, dp, c("path"), c("tcpflags")]);
            }
            return None;
        }
        if first.starts_with('#') {
            return None;
        }
        let pf = self.cols.or_else(|| (t.len() >= 9 && matches!(t[2], "ALLOW" | "DROP") && first.len() == 10 && first.as_bytes()[4] == b'-').then_some(PF_STD));
        if let Some(c) = pf {
            let g = |i: usize| t.get(i).copied();
            if !matches!(g(c[2])?, "ALLOW" | "DROP") || g(c[3])? != "TCP" || g(c[7]).is_some_and(|x| x != "RECEIVE") {
                return None; // only inbound TCP connection attempts
            }
            if g(c[8]).is_some_and(|f| f != "-" && !(f.contains('S') && !f.contains('A'))) {
                return None;
            }
            let ts = ymdhms(g(c[0])?, g(c[1])?);
            return self.ok(ts, ipk(g(c[4])?)?, ipk(g(c[5])?)?, g(c[6])?.parse().ok()?);
        }
        let ts = self.lead(&t);
        if let Some(i) = t.iter().position(|x| *x == ">") {
            // tcpdump: "... IP a.b.c.d.sport > e.f.g.h.dport: Flags [S], ..."
            if i == 0 || !line.contains("Flags [S]") {
                return None;
            }
            let (sip, _) = t[i - 1].rsplit_once('.')?;
            let (dip, dport) = t.get(i + 1)?.trim_end_matches(':').rsplit_once('.')?;
            return self.ok(ts, ipk(sip)?, ipk(dip)?, dport.parse().ok()?);
        }
        // netfilter / nftables LOG: SRC= DST= … PROTO=TCP … DPT= … SYN
        let kv = |k: &str| t.iter().find_map(|w| w.strip_prefix(k));
        let (s, d, p) = (kv("SRC=")?, kv("DST=")?, kv("DPT=")?);
        match kv("PROTO=") {
            Some("TCP") if t.contains(&"SYN") && !t.contains(&"ACK") => {}
            None => {}
            _ => return None,
        }
        self.ok(ts, ipk(s)?, ipk(d)?, p.parse().ok()?)
    }
}

/// Feeds complete lines to `f`; returns the bytes consumed (up to the last newline).
/// Lines over 256 KB are dropped. A last line without newline is only used when
/// `tail` is set (a finished file), not while a writer may still be adding to it.
fn lines(r: &mut impl Read, tail: bool, mut f: impl FnMut(&str)) -> std::io::Result<u64> {
    let mut buf = vec![0u8; 1 << 18];
    let (mut have, mut used, mut skip) = (0usize, 0u64, false);
    while !STOP.load(Relaxed) {
        let n = match r.read(&mut buf[have..]) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if n == 0 {
            break;
        }
        have += n;
        let mut start = 0;
        while let Some(i) = buf[start..have].iter().position(|&b| b == b'\n') {
            if !skip {
                f(&String::from_utf8_lossy(&buf[start..start + i]));
            }
            skip = false;
            start += i + 1;
        }
        used += start as u64;
        buf.copy_within(start..have, 0);
        have -= start;
        if have == buf.len() {
            (used, have, skip) = (used + have as u64, 0, true);
        }
    }
    if tail && have > 0 && !skip {
        f(&String::from_utf8_lossy(&buf[..have]));
        used += have as u64;
    }
    Ok(used)
}

// ---------- output: alarmen.log, memory, vault, dashboard ----------

/// How far the log has been read, and how many alerts went to alarmen.log and the vault.
#[derive(Default)]
struct Pos {
    log: String,
    pos: u64,
    kopn: u64,
    kop: u64,
    alarmen: usize,
    vault: usize,
}
fn read_pos(path: &Path) -> Pos {
    let mut p = Pos::default();
    for l in fs::read_to_string(path).unwrap_or_default().lines() {
        let Some((k, v)) = l.split_once('=') else { continue };
        let v = v.trim();
        match k.trim() {
            "log" => p.log = v.to_string(),
            "pos" => p.pos = v.parse().unwrap_or(0),
            "kopn" => p.kopn = v.parse().unwrap_or(0),
            "kop" => p.kop = u64::from_str_radix(v, 16).unwrap_or(0),
            "alarmen" => p.alarmen = v.parse().unwrap_or(0),
            "vault" => p.vault = v.parse().unwrap_or(0),
            _ => {}
        }
    }
    p
}
fn atomic_write(path: &Path, b: &[u8]) -> std::io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    fs::write(&tmp, b)?;
    fs::rename(&tmp, path)
}
fn head(path: &Path, n: u64) -> Option<u64> {
    let mut b = Vec::new();
    File::open(path).ok()?.take(n).read_to_end(&mut b).ok()?;
    (b.len() as u64 == n).then(|| b.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &x| (h ^ x as u64).wrapping_mul(0x100_0000_01b3)))
}

pub(crate) fn alarm_line(a: &Alert) -> String {
    let samp: Vec<String> = a.samp[..a.nsamp as usize].iter().map(|p| p.to_string()).collect();
    format!(
        "{}  {}  {:<7}  {:<18}  ~{:.0} poorten in {} (eerst gezien {})  voorbeeld: {}",
        vault::when(a.ts), if a.high { "HOOG" } else { "laag" }, if a.tier == 1 { "netwerk" } else { "bron" },
        vault::key_str(a), a.ports, vault::dur(a.ts - a.first), vault::when(a.first), samp.join(",")
    )
}

struct Run {
    dir: PathBuf,
    log: String,
    web: String,
    sinds: f64,
    events: u64,
    secs: f64,
    ram: u64,
    snap: u64,
    vf: usize,
    vb: u64,
    live: bool,
}
impl Run {
    fn new(dir: &Path, log: &str) -> Self {
        Run { dir: dir.to_path_buf(), log: log.into(), web: String::new(), sinds: now(), events: 0, secs: 0.0, ram: 0, snap: 0, vf: 0, vb: 0, live: false }
    }
    fn stats(&self) -> vault::Stats {
        vault::Stats {
            events: self.events, secs: self.secs, snapshot: self.snap, vault_files: self.vf, vault_bytes: self.vb,
            ram: self.ram, live: self.live, web: self.web.clone(), bron: self.log.clone(), sinds: self.sinds,
        }
    }
}
fn publish(fw: &Fw, run: &Run) {
    *LIVE.lock().unwrap_or_else(|e| e.into_inner()) = Some(vault::data_json(fw, &run.stats()));
}

/// Order matters for a crash at any moment: alarmen.log, memory, vault, position,
/// dashboard. The worst case is a repeated line in alarmen.log, never a lost alarm.
fn save(fw: &Fw, run: &mut Run, p: &mut Pos) -> std::io::Result<()> {
    let d = run.dir.clone();
    if p.alarmen < fw.alerts.len() {
        let s: String = fw.alerts[p.alarmen..].iter().map(|a| alarm_line(a) + "\n").collect();
        OpenOptions::new().create(true).append(true).open(d.join("alarmen.log"))?.write_all(s.as_bytes())?;
        p.alarmen = fw.alerts.len();
    }
    run.snap = persist::save(fw, &d.join("state.fwr").to_string_lossy())?;
    let vdir = d.join("vault");
    vault::export_vault(fw, &vdir.to_string_lossy(), p.vault)?;
    p.vault = fw.alerts.len();
    let obs = vdir.join(".obsidian");
    if !GRAPH_JSON.is_empty() && !obs.exists() {
        // only for a new vault; an existing .obsidian belongs to the user
        fs::create_dir_all(&obs)?;
        fs::write(obs.join("graph.json"), GRAPH_JSON)?;
    }
    let pos = format!(
        "# SilkLog: tot waar de log verwerkt is (niet met de hand aanpassen)\nlog={}\npos={}\nkopn={}\nkop={:016x}\nalarmen={}\nvault={}\n",
        run.log, p.pos, p.kopn, p.kop, p.alarmen, p.vault
    );
    atomic_write(&d.join("positie.txt"), pos.as_bytes())?;
    (run.vf, run.vb) = vault::dir_stats(&vdir.to_string_lossy());
    let live = vault::dashboard(fw, &d.join("dashboard.html").to_string_lossy(), &run.stats())?;
    *LIVE.lock().unwrap_or_else(|e| e.into_inner()) = Some(live);
    Ok(())
}

fn load_state(d: &Path) -> (Fw, Pos) {
    let state = d.join("state.fwr");
    if state.exists() {
        match persist::load(&state.to_string_lossy()) {
            Ok(fw) => {
                let mut p = read_pos(&d.join("positie.txt"));
                (p.alarmen, p.vault) = (p.alarmen.min(fw.alerts.len()), p.vault.min(fw.alerts.len()));
                eprintln!("geheugen geladen: {} bronnen, {} alarmen", fw.src.ents.len(), fw.alerts.len());
                return (fw, p);
            }
            Err(e) => {
                let bad = d.join("state.fwr.kapot");
                let _ = fs::rename(&state, &bad);
                eprintln!("let op: {}: {e}; bewaard als {}, ik begin met een leeg geheugen", state.display(), bad.display());
            }
        }
    }
    (fw_default(), Pos::default())
}

/// Fresh output for the demo: old notes and alarms go, so nothing is mixed up.
pub(crate) fn demo_out(fw: &Fw, dir: &str, events: u64, secs: f64, ram: u64) -> Result<(), String> {
    let d = Path::new(dir);
    fs::create_dir_all(d).map_err(|e| format!("{dir}: {e}"))?;
    for x in ["vault/bronnen", "vault/netwerken", "vault/poorten"] {
        let _ = fs::remove_dir_all(d.join(x));
    }
    let _ = fs::remove_file(d.join("alarmen.log"));
    let mut run = Run::new(d, "demo: gesimuleerd verkeer (21 dagen)");
    (run.events, run.secs, run.ram) = (events, secs, ram);
    save(fw, &mut run, &mut Pos::default()).map_err(|e| e.to_string())?;
    eprintln!("dashboard: {}", d.join("dashboard.html").display());
    Ok(())
}

pub(crate) fn replay(log: &str, dir: &str) -> Result<(), String> {
    let d = Path::new(dir);
    fs::create_dir_all(d).map_err(|e| format!("{dir}: {e}"))?;
    let (mut fw, mut p) = load_state(d);
    let (mut parser, before, t, mut n) = (Parser::new(), fw.alerts.len(), Instant::now(), 0u64);
    let feed = |l: &str| {
        if let Some((ts, s, dd, port)) = parser.line(l) {
            fw.process(ts, s, dd, port);
            n += 1;
        }
    };
    let r = if log == "-" {
        lines(&mut std::io::stdin().lock(), true, feed)
    } else {
        lines(&mut File::open(log).map_err(|e| format!("{log}: {e}"))?, true, feed)
    };
    r.map_err(|e| format!("{log}: {e}"))?;
    let mut run = Run::new(d, log);
    (run.events, run.secs, run.ram) = (n, t.elapsed().as_secs_f64(), CUR.load(Relaxed) as u64);
    for a in &fw.alerts[before..] {
        println!("{}", alarm_line(a));
    }
    eprintln!("{n} verbindingspogingen verwerkt in {:.1} s, {} nieuwe alarmen", run.secs, fw.alerts.len() - before);
    save(&fw, &mut run, &mut p).map_err(|e| e.to_string())?;
    eprintln!("dashboard: {}", d.join("dashboard.html").display());
    Ok(())
}

// ---------- live mode ----------

/// New complete lines since the last call; finishes a rotated file (`.old` on Windows,
/// `.1` with logrotate) before going on in the new one.
fn poll(log: &Path, p: &mut Pos, f: &mut impl FnMut(&str)) -> std::io::Result<()> {
    let Ok(m) = fs::metadata(log) else { return Ok(()) }; // not there (yet)
    let len = m.len();
    if len < p.pos || (p.kopn > 0 && head(log, p.kopn) != Some(p.kop)) {
        for x in [".old", ".1"] {
            let mut old = log.as_os_str().to_owned();
            old.push(x);
            if p.kopn > 0 && head(Path::new(&old), p.kopn) == Some(p.kop) {
                let mut fh = File::open(&old)?;
                fh.seek(SeekFrom::Start(p.pos))?;
                lines(&mut fh, true, &mut *f)?;
                break;
            }
        }
        eprintln!("{} is geroteerd; ik lees verder in het nieuwe bestand", log.display());
        (p.pos, p.kopn, p.kop) = (0, 0, 0);
    }
    if len > p.pos {
        let mut fh = File::open(log)?;
        fh.seek(SeekFrom::Start(p.pos))?;
        p.pos += lines(&mut fh.take(len - p.pos), false, &mut *f)?;
    }
    if p.kopn < 4096 && len > p.kopn {
        // fingerprint of the first bytes, to notice rotation (grows to 4 KB)
        if let Some(h) = head(log, len.min(4096)) {
            (p.kopn, p.kop) = (len.min(4096), h);
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn nflog_open(g: u16) -> Result<mpsc::Receiver<Vec<(f64, u128, u128, u16)>>, String> {
    crate::nflog::open(g)
}
#[cfg(not(target_os = "linux"))]
fn nflog_open(_: u16) -> Result<mpsc::Receiver<Vec<(f64, u128, u128, u16)>>, String> {
    Err("nflog: werkt alleen op Linux".into())
}

fn stdin_lines() -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::sync_channel(10_000);
    std::thread::spawn(move || {
        let _ = lines(&mut std::io::stdin().lock(), true, |l| {
            let _ = tx.send(l.to_owned());
        });
    });
    rx
}

/// Follows a log (or stdin with "-") and keeps memory, alarms, vault and dashboard up to
/// date: saved right after start, then every 15 minutes and ~30 s after a new alarm.
pub(crate) fn watch(log: &str, dir: &str, once: bool, web: Option<&str>) -> Result<(), String> {
    let d = Path::new(dir);
    fs::create_dir_all(d).map_err(|e| format!("{dir}: {e}"))?;
    os::on_stop();
    let (mut fw, mut p) = load_state(d);
    if p.log != log {
        (p.pos, p.kopn, p.kop) = (0, 0, 0); // another log than last time: from the start
    }
    let mut run = Run::new(d, log);
    run.live = !once;
    if let Some(addr) = web {
        run.web = addr.into();
        publish(&fw, &run);
        match serve(addr) {
            Ok(()) => eprintln!("live dashboard: http://{addr}/"),
            Err(e) => {
                run.web.clear();
                eprintln!("let op: de webserver op {addr} start niet ({e}); alleen {} wordt bijgewerkt", d.join("dashboard.html").display());
            }
        }
    }
    eprintln!("SilkLog {VERSION} bewaakt {log} → {dir} (Ctrl+C stopt netjes)");
    let mut parser = Parser::new();
    let rx = (log == "-").then(stdin_lines);
    let nrx = match log.strip_prefix("nflog:") {
        Some(g) => Some(nflog_open(g.parse().map_err(|_| format!("nflog:<groep> verwacht een getal, niet '{g}'"))?)?),
        None => None,
    };
    let t0 = Instant::now();
    let (mut last_save, mut last_pub, mut pending, mut first, mut eof) = (Instant::now(), Instant::now(), None::<Instant>, true, false);
    loop {
        parser.tick();
        let before = fw.alerts.len();
        if let Some(n) = &nrx {
            let mut take = |v: Vec<(f64, u128, u128, u16)>| {
                for (t, s, d, port) in v {
                    if let Some((ts, s, dd, port)) = parser.ok(Some(t), s, d, port) {
                        fw.process(ts, s, dd, port);
                        run.events += 1;
                    }
                }
            };
            match n.recv_timeout(Duration::from_secs(1)) {
                Ok(v) => {
                    take(v);
                    let end = Instant::now() + Duration::from_secs(1);
                    while Instant::now() < end {
                        match n.try_recv() {
                            Ok(v) => take(v),
                            Err(_) => break,
                        }
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => eof = true,
            }
        } else {
        let mut feed = |l: &str| {
            if let Some((ts, s, dd, port)) = parser.line(l) {
                fw.process(ts, s, dd, port);
                run.events += 1;
            }
        };
        match &rx {
            Some(rx) => match rx.recv_timeout(Duration::from_secs(1)) {
                Ok(l) => {
                    feed(&l);
                    while let Ok(l) = rx.try_recv() {
                        feed(&l);
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => eof = true,
            },
            None => {
                if let Err(e) = poll(Path::new(log), &mut p, &mut feed) {
                    eprintln!("let op: {log}: {e}");
                }
            }
        }
        }
        for a in &fw.alerts[before..] {
            println!("{}", alarm_line(a));
        }
        if fw.alerts.len() > before && pending.is_none() {
            pending = Some(Instant::now());
        }
        let stop = STOP.load(Relaxed) || eof || (once && rx.is_none());
        (run.secs, run.ram) = (t0.elapsed().as_secs_f64(), CUR.load(Relaxed) as u64);
        if first || stop || last_save.elapsed() >= SAVE_EVERY || pending.is_some_and(|t| t.elapsed() >= SAVE_AFTER_ALERT) {
            if let Err(e) = save(&fw, &mut run, &mut p) {
                eprintln!("let op: opslaan in {dir} mislukt: {e}");
            }
            (last_save, pending, first) = (Instant::now(), None, false);
        } else if !run.web.is_empty() && last_pub.elapsed() >= Duration::from_secs(5) {
            publish(&fw, &run);
            last_pub = Instant::now();
        }
        if stop {
            break;
        }
        if rx.is_none() && nrx.is_none() {
            std::thread::sleep(Duration::from_secs(1));
        }
    }
    DONE.store(true, Relaxed);
    eprintln!("opgeslagen in {dir}");
    Ok(())
}

// ---------- local web server ----------

/// At most this many requests at once; more connections are closed right away.
const WEB_MAX: usize = 8;
static WEB_BUSY: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn serve(addr: &str) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    let a: SocketAddr = addr.parse().map_err(|_| Error::new(ErrorKind::InvalidInput, "ongeldig adres, gebruik bijvoorbeeld 127.0.0.1:7455"))?;
    if !a.ip().is_loopback() {
        // the dashboard has no password: never put it on the network
        return Err(Error::new(ErrorKind::InvalidInput, "alleen een loopback-adres (127.0.0.1 of [::1]) is toegestaan"));
    }
    let l = TcpListener::bind(a)?;
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            if WEB_BUSY.fetch_add(1, Relaxed) >= WEB_MAX {
                WEB_BUSY.fetch_sub(1, Relaxed);
                continue; // dropped: one slow client can't block the dashboard
            }
            std::thread::spawn(move || {
                answer(s);
                WEB_BUSY.fetch_sub(1, Relaxed);
            });
        }
    });
    Ok(())
}
fn answer(mut s: TcpStream) {
    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
    // the whole request head must arrive within 3 s (no slowloris) and fit in 8 KB
    let end = Instant::now() + Duration::from_secs(3);
    let (mut buf, mut n, mut complete) = ([0u8; 8192], 0, false);
    while n < buf.len() {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() || s.set_read_timeout(Some(left)).is_err() {
            break;
        }
        match s.read(&mut buf[n..]) {
            Ok(0) | Err(_) => break,
            Ok(k) => {
                n += k;
                if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                    complete = true;
                    break;
                }
            }
        }
    }
    if !complete {
        if n > 0 {
            let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
        return;
    }
    let req = String::from_utf8_lossy(&buf[..n]);
    let mut hdr = req.split("\r\n");
    let mut first = hdr.next().unwrap_or("").split(' ');
    let (method, path) = (first.next().unwrap_or(""), first.next().unwrap_or(""));
    let host = hdr.find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case("host")).map(|(_, v)| v.trim())).unwrap_or("");
    let name = match host.rsplit_once(':') {
        Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => host,
    };
    // the Host check stops DNS rebinding: other websites can't read this page
    let (code, ctype, body) = if !matches!(name, "127.0.0.1" | "localhost" | "[::1]") {
        ("403 Forbidden", "text/plain; charset=utf-8", format!("Open het dashboard via http://{WEB}/"))
    } else if method != "GET" && method != "HEAD" {
        ("405 Method Not Allowed", "text/plain; charset=utf-8", String::new())
    } else {
        let (a, st) = LIVE.lock().unwrap_or_else(|e| e.into_inner()).clone().unwrap_or_else(|| ("[]".into(), "{}".into()));
        match path.split('?').next().unwrap_or("") {
            "/" | "/index.html" => ("200 OK", "text/html; charset=utf-8", vault::page(&a, &st)),
            "/api/data" => ("200 OK", "application/json", format!("{{\"alerts\":{a},\"stats\":{st}}}")),
            _ => ("404 Not Found", "text/plain; charset=utf-8", "niet gevonden".into()),
        }
    };
    let head = format!(
        "HTTP/1.1 {code}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nCross-Origin-Resource-Policy: same-origin\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; font-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = s.write_all(head.as_bytes());
    if method != "HEAD" {
        let _ = s.write_all(body.as_bytes());
    }
}
fn web_up() -> bool {
    WEB.parse::<SocketAddr>().is_ok_and(|a| TcpStream::connect_timeout(&a, Duration::from_millis(300)).is_ok())
}

// ---------- platform bits ----------

#[cfg(windows)]
mod os {
    use super::*;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(n: u32) -> isize;
        fn GetConsoleMode(h: isize, m: *mut u32) -> i32;
        fn SetConsoleMode(h: isize, m: u32) -> i32;
        fn SetConsoleCtrlHandler(h: Option<unsafe extern "system" fn(u32) -> i32>, add: i32) -> i32;
    }
    /// ANSI colours, also in the classic console.
    pub(crate) fn colours() -> bool {
        unsafe {
            let h = GetStdHandle(-11i32 as u32);
            let mut m = 0;
            GetConsoleMode(h, &mut m) != 0 && SetConsoleMode(h, m | 4) != 0
        }
    }
    unsafe extern "system" fn on_ctrl(_: u32) -> i32 {
        STOP.store(true, Relaxed);
        // closing the window ends the process when this returns: wait for the save first
        for _ in 0..90 {
            if DONE.load(Relaxed) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        1
    }
    pub(crate) fn on_stop() {
        unsafe {
            SetConsoleCtrlHandler(Some(on_ctrl), 1);
        }
    }
}
#[cfg(not(windows))]
mod os {
    use super::*;
    extern "C" {
        fn signal(sig: i32, handler: usize) -> usize;
    }
    extern "C" fn on_sig(_: i32) {
        STOP.store(true, Relaxed);
    }
    pub(crate) fn colours() -> bool {
        std::io::stdout().is_terminal()
    }
    pub(crate) fn on_stop() {
        unsafe {
            signal(2, on_sig as usize); // SIGINT
            signal(15, on_sig as usize); // SIGTERM
        }
    }
}

fn env(k: &str, d: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| d.into())
}
fn data_dir() -> String {
    if cfg!(windows) { format!("{}\\SilkLog", env("ProgramData", "C:\\ProgramData")) } else { "/var/lib/silklog".into() }
}
fn program_exe() -> PathBuf {
    PathBuf::from(env("ProgramFiles", "C:\\Program Files")).join("SilkLog").join("silklog.exe")
}
/// A Windows system program by full path, not via the search path.
#[cfg_attr(not(windows), allow(dead_code))]
fn system32(rel: &str) -> PathBuf {
    PathBuf::from(env("SystemRoot", r"C:\Windows")).join("System32").join(rel)
}
fn open(target: &str) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let _ = Command::new(system32("cmd.exe")).args(["/C", "start", ""]).arg(target).creation_flags(0x0800_0000).spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = Command::new("xdg-open").arg(target).spawn();
    }
}

/// Runs an embedded installer script (Windows); it asks for admin rights itself.
fn script(name: &str, body: &str, wait: bool) -> Result<(), String> {
    if !cfg!(windows) {
        return Err("installeren met silklog.exe kan alleen op Windows; gebruik install.sh uit het Linux-pakket".into());
    }
    if body.is_empty() {
        return Err("deze versie van silklog.exe bevat het installatiescript niet".into());
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    // a fresh, unpredictable name, created new (never an existing file or link)
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let tmp = std::env::temp_dir().join(format!("silklog-{name}-{}-{nonce:x}.ps1", std::process::id()));
    OpenOptions::new().write(true).create_new(true).open(&tmp).and_then(|mut f| f.write_all(body.as_bytes())).map_err(|e| format!("{}: {e}", tmp.display()))?;
    // full path: a powershell.exe next to silklog.exe (e.g. in Downloads) must not run
    let mut c = Command::new(system32("WindowsPowerShell/v1.0/powershell.exe"));
    c.args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"]).arg(&tmp).arg("-Bron").arg(&exe);
    if wait {
        c.status().map(|_| ()).map_err(|e| format!("powershell: {e}"))
    } else {
        c.spawn().map(|_| ()).map_err(|e| format!("powershell: {e}"))
    }
}

/// Opens the live dashboard, or else the last snapshot; right after installing it waits
/// a little for the service to come up.
fn dashboard() {
    let installed = cfg!(windows) && program_exe().exists();
    let until = Instant::now() + Duration::from_secs(if installed { 15 } else { 0 });
    loop {
        if web_up() {
            println!("  Dashboard: http://{WEB}/");
            return open(&format!("http://{WEB}/"));
        }
        if Instant::now() >= until {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    for f in [Path::new(&data_dir()).join("dashboard.html"), std::env::temp_dir().join("silklog-demo").join("dashboard.html")] {
        if f.exists() {
            println!("  Dashboard (momentopname): {}", f.display());
            return open(&f.to_string_lossy());
        }
    }
    println!("  Er is nog geen dashboard. Kies 'Installeren' of 'Demo' in het menu (dubbelklik op silklog.exe).");
}

fn alarm_summary(d: &Path) -> Option<(usize, String)> {
    let s = fs::read_to_string(d.join("alarmen.log")).ok()?;
    Some((s.lines().count(), s.lines().last()?.to_string()))
}

fn status(dir: &str) {
    println!("SilkLog {VERSION}");
    if cfg!(windows) {
        println!("geïnstalleerd:  {}", if program_exe().exists() { "ja" } else { "nee" });
    }
    println!("live dashboard: {}", if web_up() { format!("http://{WEB}/") } else { "niet actief".into() });
    let d = Path::new(dir);
    let p = read_pos(&d.join("positie.txt"));
    if p.log.is_empty() {
        println!("{dir}: nog geen gegevens");
        return;
    }
    println!("log:            {} (gelezen tot byte {})", p.log, p.pos);
    if let Ok(m) = fs::metadata(d.join("state.fwr")) {
        println!("geheugen:       {:.1} MB in {}", m.len() as f64 / 1e6, d.join("state.fwr").display());
    }
    if let Some((n, _)) = alarm_summary(d) {
        println!("alarmen:        {n}, de laatste:");
        let s = fs::read_to_string(d.join("alarmen.log")).unwrap_or_default();
        let v: Vec<&str> = s.lines().collect();
        for l in &v[v.len().saturating_sub(5)..] {
            println!("  {l}");
        }
    }
}

fn help() {
    println!(
        "SilkLog {VERSION} - vangt trage poortscans en onthoudt ze 100 dagen, met een vast geheugen

Gebruik:
  silklog                       menu (ook bij dubbelklikken)
  silklog dashboard             open het dashboard in je browser
  silklog installeer            installeren of bijwerken (Windows, vraagt beheerrechten)
  silklog verwijder             verwijderen (Windows)
  silklog status [map]          korte stand van de bewaking
  silklog demo [map]            demo met 21 dagen gesimuleerd verkeer
  silklog watch <log|-> <map> [--web ADRES] [--eenmalig]
                                volg een firewall-log live ('-' = stdin)
  silklog dienst [--eenmalig]   zoals de geplande taak: firewall-log -> {}
  silklog replay <log> [map]    verwerk een bestaande log in één keer
  silklog bench [dagen] [ruis/s] [flood]
                                vergelijking met Zeek (5 min) en psd (3 s)
  silklog versie | help

Logformaten: Windows pfirewall.log, netfilter/nftables LOG (kern.log, journalctl -k)
en tcpdump-SYN-regels. Live dashboard: http://{WEB}/ (alleen vanaf deze computer).

(c) 2026 Martijn Wening. Alle rechten voorbehouden; gebruik alleen met toestemming (zie LICENSE).",
        data_dir()
    );
}

fn menu() {
    let c = os::colours();
    let paint = |code: &str, s: &str| if c { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_string() };
    loop {
        if c {
            print!("\x1b[2J\x1b[H");
        }
        let (up, installed) = (web_up(), cfg!(windows) && program_exe().exists());
        println!("\n  {}  {}", paint("1;36", "~ SilkLog"), paint("2", VERSION));
        println!("  {}\n", paint("2", "een fijne draad door je firewall-log: trage poortscans blijven 100 dagen hangen"));
        let st = if up {
            paint("32", &format!("● actief, live dashboard op http://{WEB}/"))
        } else if installed {
            paint("33", "● geïnstalleerd, maar de bewaking draait nu niet")
        } else {
            paint("2", "○ nog niet geïnstalleerd")
        };
        println!("  {st}");
        if let Some((n, last)) = alarm_summary(Path::new(&data_dir())) {
            println!("  {}", paint("2", &format!("{n} alarmen, laatste: {}", last.split("  voorbeeld").next().unwrap_or(""))));
        }
        println!();
        let install = if installed { "Bijwerken (opnieuw installeren)" } else { "Installeren en starten" };
        for (k, t) in [("1", "Dashboard openen"), ("2", install), ("3", "Demo bekijken (zonder installatie)"), ("4", "Verwijderen"), ("5", "Uitleg en commando's"), ("0", "Sluiten")] {
            println!("   {}  {t}", paint("1;36", k));
        }
        print!("\n  Keuze: ");
        let _ = std::io::stdout().flush();
        let mut s = String::new();
        if std::io::stdin().read_line(&mut s).unwrap_or(0) == 0 {
            return;
        }
        println!();
        let r = match s.trim() {
            "1" => {
                dashboard();
                Ok(())
            }
            "2" => script("installeer", INSTALL_PS1, true),
            "3" => {
                let dir = std::env::temp_dir().join("silklog-demo");
                println!("  De demo rekent 21 dagen verkeer door (± 20 seconden)...\n");
                demo(&dir.to_string_lossy()).map(|_| open(&dir.join("dashboard.html").to_string_lossy()))
            }
            "4" => match script("verwijder", REMOVE_PS1, false) {
                Ok(()) => return, // the script goes on in its own window; this exe must not stay open
                Err(e) => Err(e),
            },
            "5" => {
                help();
                Ok(())
            }
            "0" | "q" => return,
            _ => continue,
        };
        if let Err(e) = r {
            println!("  {}", paint("31", &format!("fout: {e}")));
        }
        print!("\n  Druk op Enter om terug te gaan naar het menu... ");
        let _ = std::io::stdout().flush();
        let _ = std::io::stdin().read_line(&mut String::new());
    }
}

pub(crate) fn run(a: &[String]) {
    let flag = |f: &str| a.iter().any(|x| x == f);
    let web = a.iter().position(|x| x == "--web").and_then(|i| a.get(i + 1)).map(String::as_str);
    let mut pos: Vec<&str> = Vec::new();
    let mut i = 1;
    while i < a.len() {
        match a[i].as_str() {
            "--web" => i += 1,
            x if x.starts_with("--") => {}
            x => pos.push(x),
        }
        i += 1;
    }
    let dd = data_dir();
    let arg = |i: usize| pos.get(i).copied();
    let r = match arg(0) {
        None if std::io::stdin().is_terminal() => {
            menu();
            Ok(())
        }
        None | Some("help" | "hulp" | "-h" | "/?") => {
            help();
            Ok(())
        }
        Some("versie" | "-V") => {
            println!("SilkLog {VERSION}");
            Ok(())
        }
        Some("dashboard") => {
            dashboard();
            Ok(())
        }
        Some("installeer") => script("installeer", INSTALL_PS1, true),
        Some("verwijder") => script("verwijder", REMOVE_PS1, false),
        Some("status") => {
            status(arg(1).unwrap_or(&dd));
            Ok(())
        }
        Some("demo") => demo(arg(1).unwrap_or("uitvoer")),
        Some("watch") => match (arg(1), arg(2)) {
            (Some(l), Some(d)) => watch(l, d, flag("--eenmalig"), web),
            _ => Err("gebruik: silklog watch <log|-|nflog:GROEP> <map> [--web 127.0.0.1:7455] [--eenmalig]".into()),
        },
        Some("dienst") => {
            let log = if cfg!(windows) {
                format!("{}\\System32\\LogFiles\\Firewall\\pfirewall.log", env("SystemRoot", "C:\\Windows"))
            } else {
                "/var/log/kern.log".into()
            };
            let once = flag("--eenmalig");
            watch(&log, &dd, once, if once { None } else { Some(web.unwrap_or(WEB)) })
        }
        Some("replay") => match arg(1) {
            Some(l) => replay(l, arg(2).unwrap_or("uitvoer")),
            None => Err("gebruik: silklog replay <log> [map]".into()),
        },
        Some("bench") => {
            bench(&a[1..]);
            Ok(())
        }
        Some(x) => Err(format!("onbekend commando '{x}'; zie 'silklog help'")),
    };
    if let Err(e) = r {
        eprintln!("fout: {e}");
        std::process::exit(1);
    }
}
