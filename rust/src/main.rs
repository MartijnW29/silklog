//! SilkLog: catches slow port scans with a fixed memory and a 100-day long-term memory.
//! Engine, Zeek-like and psd-like baselines, log parsers and the live `watch` mode.
//! No external crates. `silklog help` lists the commands.
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::hash::BuildHasher;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};

mod app;
#[cfg(target_os = "linux")]
mod nflog;
mod persist;
mod vault;

// ---------- allocation counter (peak heap per detector) ----------
struct Counting;
static CUR: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(l) };
        if !p.is_null() {
            let c = CUR.fetch_add(l.size(), Relaxed) + l.size();
            PEAK.fetch_max(c, Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) };
        CUR.fetch_sub(l.size(), Relaxed);
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        let q = unsafe { System.realloc(p, l, n) };
        if !q.is_null() {
            if n > l.size() {
                let c = CUR.fetch_add(n - l.size(), Relaxed) + n - l.size();
                PEAK.fetch_max(c, Relaxed);
            } else {
                CUR.fetch_sub(l.size() - n, Relaxed);
            }
        }
        q
    }
}
#[global_allocator]
static A: Counting = Counting;

const DAY: f64 = 86400.0;
const WEEK: f64 = 7.0 * DAY;
const LONG_DAYS: u32 = 100;
const SAMPLE_K: usize = 16;
/// probes the noise learner must see before it may call a port "common"
const WARMUP: f64 = 10_000.0;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn f(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}
fn mix(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51afd7ed558ccd);
    x ^= x >> 33;
    x = x.wrapping_mul(0xc4ceb9fe1a85ec53);
    x ^ (x >> 33)
}
fn lc_table(m: usize) -> Vec<f32> {
    (0..=m)
        .map(|k| {
            let m = m as f64;
            let k = k as f64;
            (if k < m { -m * ((m - k) / m).ln() } else { m * m.ln() }) as f32
        })
        .collect()
}
fn v4(a: u8, b: u8, c: u8, d: u8) -> u128 {
    0xffff_0000_0000u128 | (u32::from_be_bytes([a, b, c, d]) as u128)
}
fn is_v4(x: u128) -> bool {
    x >> 32 == 0xffff
}

// ---------- fwmem ----------
#[derive(Clone, Default)]
#[allow(dead_code)]
struct Entry {
    key: u128,
    h: u64,
    first: f64,
    hits_t: f64,
    cur: [u64; 8],  // 512-bit port bitmap, this week
    prev: [u64; 8], // last week
    dsts: [u64; 4], // 256-bit host bitmap
    srcs: u64,      // prefix tier: member sources
    cold: u64,      // long-term folded port map
    hits: f32,
    gen: u32,
    cold_n: u16,
    cold_day: u16,
    samp: [u16; 8],
    nsamp: u8,
    alerted: bool,
}
struct Lc {
    p: Vec<f32>,
    d: Vec<f32>,
    s: Vec<f32>,
}
fn np(e: &Entry) -> usize {
    let mut n = 0;
    for i in 0..8 {
        n += (e.cur[i] | e.prev[i]).count_ones();
    }
    n as usize
}
fn fold(e: &Entry) -> u64 {
    let mut f = 0;
    for i in 0..8 {
        f |= e.cur[i] | e.prev[i];
    }
    f
}
fn dports(lc: &Lc, e: &Entry) -> f32 {
    let n = np(e);
    let mut v = lc.p[n];
    if e.cold != 0 {
        let h = fold(e);
        v = v.max(lc.s[(e.cold | h).count_ones() as usize]);
        v = v.max(e.cold_n as f32 + n as f32 - (h & e.cold).count_ones() as f32);
    }
    v
}
fn rotate(e: &mut Entry, g: u32, day: u32, lc: &Lc, long: bool) {
    let adj = g == e.gen + 1;
    if long {
        if e.cold != 0 && day.saturating_sub(e.cold_day as u32) > LONG_DAYS {
            e.cold = 0;
            e.cold_n = 0;
        }
        let total = dports(lc, e);
        let (mut lost, mut kept) = (0u64, 0u32);
        for i in 0..8 {
            lost |= e.prev[i] | if adj { 0 } else { e.cur[i] };
            kept += if adj { e.cur[i].count_ones() } else { 0 };
        }
        if lost != 0 {
            e.cold |= lost;
            e.cold_n = (total - lc.p[kept as usize]).max(0.0).round().min(65535.0) as u16;
            e.cold_day = day as u16;
        }
    } else {
        e.cold = 0;
        e.cold_n = 0;
    }
    e.prev = if adj { e.cur } else { [0; 8] };
    e.cur = [0; 8];
    e.gen = g;
}

struct Cold {
    fp: Vec<u32>,
    bits: Vec<u64>,
    cnt: Vec<u8>,
    day: Vec<u16>,
}
impl Cold {
    fn new(n: usize) -> Self {
        Cold { fp: vec![0; n], bits: vec![0; n], cnt: vec![0; n], day: vec![0; n] }
    }
    fn slot(&self, h: u64) -> (usize, u32) {
        ((h as usize) % self.fp.len(), ((h >> 32) as u32) | 1)
    }
    fn has(&self, h: u64, day: u32) -> bool {
        let (s, fp) = self.slot(h);
        self.fp[s] == fp && day.saturating_sub(self.day[s] as u32) <= LONG_DAYS
    }
    fn take(&mut self, h: u64, day: u32) -> Option<(u64, u8)> {
        let (s, fp) = self.slot(h);
        if self.fp[s] == fp && day.saturating_sub(self.day[s] as u32) <= LONG_DAYS {
            self.fp[s] = 0;
            return Some((self.bits[s], self.cnt[s]));
        }
        None
    }
    fn put(&mut self, h: u64, bits: u64, cnt: u8, day: u32) {
        if cnt < 2 {
            return; // one-off (spoofed) sources never push real evidence out
        }
        let (s, fp) = self.slot(h);
        if self.fp[s] == 0 || self.fp[s] == fp || day.saturating_sub(self.day[s] as u32) > LONG_DAYS || self.cnt[s] <= cnt {
            self.fp[s] = fp;
            self.bits[s] = bits;
            self.cnt[s] = cnt;
            self.day[s] = day as u16;
        }
    }
}

/// Compact per-slot score, contiguous: eviction scans 16 neighbours in 3 cache lines.
#[derive(Clone, Copy, Default)]
struct Meta {
    stat: f32, // ports*4 + hosts*2 at last touch
    hits: f32,
    t: f32,
}
struct Table {
    map: HashMap<u128, u32, RandomState>,
    ents: Vec<Entry>,
    meta: Vec<Meta>,
    cap: usize,
}
impl Table {
    fn new(cap: usize) -> Self {
        Table { map: HashMap::with_capacity_and_hasher(cap, RandomState::new()), ents: Vec::with_capacity(cap), meta: Vec::with_capacity(cap), cap }
    }
    fn set_meta(&mut self, i: usize, lc: &Lc, ts: f64) {
        let e = &self.ents[i];
        let nd: u32 = e.dsts.iter().map(|w| w.count_ones()).sum();
        self.meta[i] = Meta { stat: dports(lc, e) * 4.0 + lc.d[nd as usize] * 2.0, hits: e.hits, t: ts as f32 };
    }
}
/// Doorkeeper: a key seen once (one port) lives in an 8-byte slot, not a 250-byte entry.
/// Only a second, different port (or a hit in the cold store) promotes it.
struct Prob {
    fp: Vec<u32>,
    port: Vec<u16>,
    aux: Vec<u16>,
}
impl Prob {
    fn new(n: usize) -> Self {
        Prob { fp: vec![0; n], port: vec![0; n], aux: vec![0; n] }
    }
}
type Admit = Option<(usize, Option<(u16, u16)>)>;
#[allow(clippy::too_many_arguments)]
fn touch(t: &mut Table, key: u128, ts: f64, port: u16, aux: u16, lc: &Lc, mut cold: Option<&mut Cold>, pb: &mut Prob, hk: &Hk, rng: &mut Rng, long: bool) -> Admit {
    let day = (ts / DAY) as u32;
    let g = (ts / WEEK) as u32;
    if let Some(&i) = t.map.get(&key) {
        let e = &mut t.ents[i as usize];
        if g > e.gen {
            // only forward: a clock that jumps back must not wipe this week's ports
            rotate(e, g, day, lc, long);
        }
        return Some((i as usize, None));
    }
    let h = hk.hash(key);
    let known = cold.as_deref().is_some_and(|c| c.has(h, day));
    let (s, fp) = ((h >> 20) as usize % pb.fp.len(), (h as u32) | 1);
    let mut first = None;
    if pb.fp[s] == fp {
        if pb.port[s] == port && !known {
            return None;
        }
        first = Some((pb.port[s], pb.aux[s]));
        pb.fp[s] = 0;
    } else if !known {
        pb.fp[s] = fp;
        pb.port[s] = port;
        pb.aux[s] = aux;
        return None;
    }
    let mut e = Entry { key, h, gen: g, first: ts, hits_t: ts, ..Default::default() };
    if let Some(c) = cold.as_deref_mut() {
        if let Some((b, n)) = c.take(h, day) {
            e.cold = b;
            e.cold_n = n as u16;
            e.cold_day = day as u16;
        }
    }
    let i = if t.ents.len() < t.cap {
        t.ents.push(e);
        t.meta.push(Meta::default());
        t.ents.len() - 1
    } else {
        // evict the least suspicious of 16 neighbours at a random spot (not the oldest)
        let n = t.ents.len();
        let st = rng.below((n - SAMPLE_K + 1) as u64) as usize;
        let tsf = ts as f32;
        let (mut best, mut bs) = (st, f32::MAX);
        for j in st..st + SAMPLE_K {
            let m = t.meta[j];
            let s = m.stat + m.hits / (1.0 + ((tsf - m.t) / DAY as f32).max(0.0));
            if s < bs {
                bs = s;
                best = j;
            }
        }
        let v = &t.ents[best];
        if let Some(c) = cold {
            c.put(v.h, v.cold | fold(v), dports(lc, v).round().min(255.0) as u8, day);
        }
        t.map.remove(&v.key);
        t.ents[best] = e;
        best
    };
    t.map.insert(key, i as u32);
    Some((i, first))
}

#[derive(Clone, Copy)]
struct Alert {
    tier: u8, // 0 src, 1 prefix
    key: u128,
    ts: f64,
    high: bool,
    ports: f32,
    first: f64,
    samp: [u16; 8],
    nsamp: u8,
}
impl Alert {
    fn new(tier: u8, key: u128, ts: f64, high: bool) -> Self {
        Alert { tier, key, ts, high, ports: 0.0, first: ts, samp: [0; 8], nsamp: 0 }
    }
    fn from(tier: u8, key: u128, ts: f64, high: bool, e: &Entry, ports: f32) -> Self {
        Alert { tier, key, ts, high, ports, first: e.first, samp: e.samp, nsamp: e.nsamp }
    }
}

/// Secret SipHash keys; saved in the snapshot so hashes stay valid after a restart.
#[derive(Clone, Copy)]
struct Hk(u64, u64);
impl Hk {
    #[allow(deprecated)]
    fn hash(&self, key: u128) -> u64 {
        use std::hash::Hasher;
        let mut h = std::hash::SipHasher::new_with_keys(self.0, self.1);
        h.write_u128(key);
        h.finish()
    }
}

struct Fw {
    seed: u64,
    hk: Hk,
    perm: Vec<u16>,
    dkey: u64,
    lc: Lc,
    src: Table,
    pre: Table,
    cold: Cold,
    pb_src: Prob,
    pb_pre: Prob,
    pw: Vec<f64>,
    ptot: f64,
    t0: f64,
    g: f64,
    g_ts: f64,
    rng: Rng,
    alerts: Vec<Alert>,
}
impl Fw {
    fn new(src_cap: usize, pre_cap: usize, cold_slots: usize) -> Self {
        let seed = RandomState::new().hash_one(0xf00du64) | 1; // OS randomness
        Self::with_seed(seed, src_cap, pre_cap, cold_slots)
    }
    fn with_seed(seed: u64, src_cap: usize, pre_cap: usize, cold_slots: usize) -> Self {
        let mut rng = Rng(seed);
        let mut perm: Vec<u16> = (0..=65535u16).collect();
        for i in (1..perm.len()).rev() {
            perm.swap(i, rng.below(i as u64 + 1) as usize); // secret port->bit mapping
        }
        Fw {
            dkey: rng.next(),
            hk: Hk(rng.next(), rng.next()),
            seed,
            perm,
            lc: Lc { p: lc_table(512), d: lc_table(256), s: lc_table(64) },
            src: Table::new(src_cap),
            pre: Table::new(pre_cap),
            cold: Cold::new(cold_slots),
            pb_src: Prob::new(1 << 20),
            pb_pre: Prob::new(1 << 18),
            pw: vec![0.0; 65536],
            ptot: 0.0,
            t0: 0.0,
            g: 1.0,
            g_ts: f64::MIN,
            rng,
            alerts: Vec::new(),
        }
    }
    fn common(&self, p: u16) -> bool {
        self.ptot > WARMUP * self.g && self.pw[p as usize] > 0.001 * self.ptot
    }
    fn process(&mut self, ts: f64, src: u128, dst: u32, port: u16) {
        // background-noise learner, half-life 2 days
        if ts - self.g_ts > 1.0 {
            self.g = ((ts - self.t0) / (2.0 * DAY)).exp2();
            self.g_ts = ts;
            if self.g > 1e12 {
                let inv = 1.0 / self.g;
                self.pw.iter_mut().for_each(|w| *w *= inv);
                self.ptot *= inv;
                self.t0 = ts;
                self.g = 1.0;
            }
        }
        self.pw[port as usize] += self.g;
        self.ptot += self.g;
        let common = self.common(port);

        // source tier (one-off sources stay in the doorkeeper)
        let db = (mix(dst as u64 ^ self.dkey) & 255) as u16;
        if let Some((i, first)) = touch(&mut self.src, src, ts, port, db, &self.lc, Some(&mut self.cold), &mut self.pb_src, &self.hk, &mut self.rng, true) {
            let e = &mut self.src.ents[i];
            let put = |e: &mut Entry, port: u16, db: u16| {
                let b = ((self.perm[port as usize] as u64 ^ e.h) & 511) as usize;
                e.cur[b >> 6] |= 1 << (b & 63);
                let d = ((db as u64 ^ e.h) & 255) as usize;
                e.dsts[d >> 6] |= 1 << (d & 63);
                if (e.nsamp as usize) < 8 && !e.samp[..e.nsamp as usize].contains(&port) {
                    e.samp[e.nsamp as usize] = port;
                    e.nsamp += 1;
                }
            };
            if let Some((p0, d0)) = first {
                put(e, p0, d0);
                e.hits += 1.0;
            }
            put(e, port, db);
            e.hits = e.hits * (-(ts - e.hits_t) / DAY).exp2() as f32 + 1.0;
            e.hits_t = ts;
            if !e.alerted {
                let est = dports(&self.lc, e);
                if est >= 8.0 {
                    let thr = 10 - ((e.h >> 40) % 3) as i32; // secret per-source threshold 8..10
                    if est >= thr as f32 {
                        e.alerted = true;
                        let (pw, ptot, g) = (&self.pw, self.ptot, self.g);
                        let noise = ptot > WARMUP * g && e.samp[..e.nsamp as usize].iter().all(|&p| pw[p as usize] > 0.001 * ptot);
                        let ports = dports(&self.lc, e);
                        self.alerts.push(Alert::from(0, src, ts, !noise, e, ports));
                    }
                }
            }
            self.src.set_meta(i, &self.lc, ts);
        }

        // prefix tier (/24, /64): rare ports only, needs >= 3 member sources
        if !common {
            let pk = if is_v4(src) { src & !0xff } else { src & !((1u128 << 64) - 1) };
            let mb = (mix(src as u64 ^ (src >> 64) as u64 ^ self.dkey) & 63) as u16;
            if let Some((j, first)) = touch(&mut self.pre, pk, ts, port, mb, &self.lc, None, &mut self.pb_pre, &self.hk, &mut self.rng, false) {
                let e = &mut self.pre.ents[j];
                for (p, m) in first.into_iter().chain([(port, mb)]) {
                    let b = ((self.perm[p as usize] as u64 ^ e.h) & 511) as usize;
                    e.cur[b >> 6] |= 1 << (b & 63);
                    e.srcs |= 1 << m;
                    if (e.nsamp as usize) < 8 && !e.samp[..e.nsamp as usize].contains(&p) {
                        e.samp[e.nsamp as usize] = p;
                        e.nsamp += 1;
                    }
                }
                e.hits = e.hits * (-(ts - e.hits_t) / DAY).exp2() as f32 + 1.0;
                e.hits_t = ts;
                if !e.alerted && dports(&self.lc, e) >= 25.0 && self.lc.s[e.srcs.count_ones() as usize] >= 3.0 {
                    e.alerted = true;
                    let ports = dports(&self.lc, e);
                    self.alerts.push(Alert::from(1, pk, ts, true, e, ports));
                }
                self.pre.set_meta(j, &self.lc, ts);
            }
        }
    }
}

// ---------- baselines ----------
/// Zeek scan.zeek style: distinct ports per source in a 5-minute epoch, threshold 15.
struct Zeek {
    map: HashMap<u128, Vec<u16>, RandomState>,
    epoch: u64,
    alerts: Vec<Alert>,
}
impl Zeek {
    fn process(&mut self, ts: f64, src: u128, port: u16) {
        let ep = (ts / 300.0) as u64;
        if ep != self.epoch {
            self.map.clear();
            self.epoch = ep;
        }
        let v = self.map.entry(src).or_default();
        if v.len() < 15 && !v.contains(&port) {
            v.push(port);
            if v.len() == 15 {
                self.alerts.push(Alert::new(0, src, ts, true));
            }
        }
    }
}
/// psd style: weight 3 per port < 1024, 1 otherwise, threshold 21, forget after a 3 s gap.
struct Psd {
    map: HashMap<u128, (f64, u16, bool, Vec<u16>), RandomState>,
    gc: f64,
    alerts: Vec<Alert>,
}
impl Psd {
    fn process(&mut self, ts: f64, src: u128, port: u16) {
        if ts - self.gc > 10.0 {
            self.map.retain(|_, e| ts - e.0 <= 3.0);
            self.gc = ts;
        }
        let e = self.map.entry(src).or_insert((ts, 0, false, Vec::new()));
        if ts - e.0 > 3.0 {
            e.1 = 0;
            e.2 = false;
            e.3.clear();
        }
        e.0 = ts;
        if !e.3.contains(&port) {
            e.3.push(port);
            e.1 += if port < 1024 { 3 } else { 1 };
            if e.1 >= 21 && !e.2 {
                e.2 = true;
                self.alerts.push(Alert::new(0, src, ts, true));
            }
        }
    }
}

// ---------- workload ----------
#[derive(Clone, Copy)]
struct Ev {
    ts: f64,
    src: u128,
    dst: u32,
    port: u16,
}
struct Scen {
    name: &'static str,
    srcs: Vec<u128>,
    prefix: Option<u128>,
    start: f64,
}
const COMMON: [u16; 20] = [23, 22, 80, 443, 445, 3389, 8080, 1433, 3306, 5900, 25, 53, 110, 135, 139, 8443, 2323, 5555, 6379, 9200];

fn workload(days: f64, rate: f64, flood: usize) -> (Vec<Ev>, Vec<Scen>) {
    let mut r = Rng(0x9e3779b97f4a7c15);
    let rand_v4 = |r: &mut Rng| {
        let mut ip = r.next() as u32;
        if ip >> 24 == 10 {
            ip ^= 1 << 24;
        }
        0xffff_0000_0000u128 | ip as u128
    };
    let pool: Vec<u128> = (0..100_000).map(|_| rand_v4(&mut r)).collect();
    let mut ev = Vec::with_capacity((days * DAY * rate) as usize + flood + 2000);
    // background: 80% a recurring source on its own 2 common ports, 20% one-off source on a random port
    let mut t = 0.0;
    while t < days * DAY {
        t += -(1.0 - r.f()).ln() / rate;
        let dst = r.below(256) as u32;
        if r.f() < 0.8 {
            let u = r.f();
            let i = ((u * u * u) * pool.len() as f64) as usize;
            let port = if r.f() < 0.5 { COMMON[(i * 7) % 20] } else { COMMON[(i * 13 + 3) % 20] };
            ev.push(Ev { ts: t, src: pool[i], dst, port });
        } else {
            ev.push(Ev { ts: t, src: rand_v4(&mut r), dst, port: 1 + r.below(65535) as u16 });
        }
    }
    // flood: spoofed one-off sources, day 2.6, 120 s
    for k in 0..flood {
        ev.push(Ev { ts: 2.6 * DAY + 120.0 * k as f64 / flood as f64, src: rand_v4(&mut r), dst: r.below(256) as u32, port: 1 + r.below(65535) as u16 });
    }
    let mut sc = Vec::new();
    let mut add = |name, srcs: Vec<u128>, prefix, start: f64, probes: Vec<(f64, u128, u16)>, ev: &mut Vec<Ev>| {
        for (t, s, p) in probes {
            ev.push(Ev { ts: t, src: s, dst: 7, port: p });
        }
        sc.push(Scen { name, srcs, prefix, start });
    };
    let s = v4(10, 1, 0, 1);
    add("S1 snel (1000 poorten, 10 ms)", vec![s], None, DAY, (0..1000).map(|i| (DAY + i as f64 * 0.01, s, 1 + i as u16)).collect(), &mut ev);
    let s = v4(10, 2, 0, 1);
    add("S2 nmap -T0 (100 poorten, 5 min) + flood", vec![s], None, 2.5 * DAY, (0..100).map(|i| (2.5 * DAY + i as f64 * 300.0, s, 2000 + i as u16)).collect(), &mut ev);
    let s = v4(10, 3, 0, 1);
    add("S3 1 probe per uur (30 poorten)", vec![s], None, 2.0 * DAY, (0..30).map(|i| (2.0 * DAY + i as f64 * 3600.0, s, 3000 + i as u16)).collect(), &mut ev);
    let s = v4(10, 4, 0, 1);
    add("S4 1 probe per 6 uur (20 poorten)", vec![s], None, DAY, (0..20).map(|i| (DAY + i as f64 * 21600.0, s, 4000 + i as u16)).collect(), &mut ev);
    let srcs: Vec<u128> = (1..=25).map(|x| v4(10, 6, 0, x)).collect();
    add("S6 verspreid /24 (25 IP's x 4 poorten)", srcs.clone(), Some(v4(10, 6, 0, 0)), 4.0 * DAY,
        (0..100).map(|i| (4.0 * DAY + i as f64 * 1800.0, srcs[i / 4], 6000 + i as u16)).collect(), &mut ev);
    let p6 = 0x2001_0db8_0001_0002u128 << 64;
    let probes: Vec<(f64, u128, u16)> = (0..50).map(|i| (5.0 * DAY + i as f64 * 120.0, p6 | r.next() as u128, 7000 + i as u16)).collect();
    add("S8 IPv6-rotatie in /64 (50 poorten)", probes.iter().map(|p| p.1).collect(), Some(p6), 5.0 * DAY, probes, &mut ev);
    let s = v4(10, 9, 0, 1);
    let mut pr: Vec<(f64, u128, u16)> = (0..6).map(|i| (DAY + i as f64 * 3600.0, s, 9000 + i as u16)).collect();
    pr.extend((0..6).map(|i| (19.0 * DAY + i as f64 * 3600.0, s, 9100 + i as u16)));
    add("S9 6 poorten, 18 dagen stil, 6 poorten", vec![s], None, DAY, pr, &mut ev);
    let s = v4(10, 10, 0, 1);
    add("S10 1 poort per dag (12 dagen)", vec![s], None, DAY, (0..12).map(|i| (DAY + 0.3 + i as f64 * DAY, s, 10000 + i as u16)).collect(), &mut ev);
    ev.retain(|e| e.ts < days * DAY);
    ev.sort_unstable_by(|a, b| a.ts.partial_cmp(&b.ts).unwrap());
    (ev, sc)
}

fn first_hit(alerts: &[Alert], s: &Scen) -> Option<f64> {
    alerts
        .iter()
        .filter(|a| (a.tier == 0 && s.srcs.contains(&a.key)) || (a.tier == 1 && Some(a.key) == s.prefix))
        .map(|a| a.ts)
        .fold(None, |m: Option<f64>, t| Some(m.map_or(t, |m| m.min(t))))
}
fn fmt_delay(d: Option<f64>, s: &Scen) -> String {
    match d {
        None => "gemist".into(),
        Some(t) => {
            let m = (t - s.start) / 60.0;
            if m < 1.0 { format!("{:.0} s", m * 60.0) } else if m < 120.0 { format!("{:.0} min", m) } else { format!("{:.1} uur", m / 60.0) }
        }
    }
}

fn bench(a: &[String]) {
    let days: f64 = a.get(1).and_then(|x| x.parse().ok()).unwrap_or(21.0);
    let rate: f64 = a.get(2).and_then(|x| x.parse().ok()).unwrap_or(4.0);
    let flood: usize = a.get(3).and_then(|x| x.parse().ok()).unwrap_or(2_000_000);
    let t = Instant::now();
    let (ev, sc) = workload(days, rate, flood);
    let n = ev.len();
    eprintln!("{} events over {} dagen ({} ruis/s, flood {}), gemaakt in {:.1}s", n, days, rate, flood, t.elapsed().as_secs_f64());

    let mut rows: Vec<(String, f64, f64, Vec<Alert>)> = Vec::new();
    for name in ["zeek-5min", "psd-3s", "silklog"] {
        let base = CUR.load(Relaxed);
        PEAK.store(base, Relaxed);
        let t = Instant::now();
        let alerts = match name {
            "zeek-5min" => {
                let mut d = Zeek { map: HashMap::with_hasher(RandomState::new()), epoch: 0, alerts: vec![] };
                for e in &ev {
                    d.process(e.ts, e.src, e.port);
                }
                d.alerts
            }
            "psd-3s" => {
                let mut d = Psd { map: HashMap::with_hasher(RandomState::new()), gc: 0.0, alerts: vec![] };
                for e in &ev {
                    d.process(e.ts, e.src, e.port);
                }
                d.alerts
            }
            _ => {
                let mut d = Fw::new(100_000, 20_000, 1 << 20);
                for e in &ev {
                    d.process(e.ts, e.src, e.dst, e.port);
                }
                d.alerts
            }
        };
        let secs = t.elapsed().as_secs_f64();
        let mb = (PEAK.load(Relaxed) - base) as f64 / 1e6;
        rows.push((name.into(), secs, mb, alerts));
    }
    println!("\n| | events/s | ns/event | piekgeheugen | alerts |");
    println!("|---|---|---|---|---|");
    for (name, secs, mb, al) in &rows {
        println!("| {} | {:.1} M | {:.0} | {:.1} MB | {} |", name, n as f64 / secs / 1e6, secs * 1e9 / n as f64, mb, al.len());
    }
    println!("\n| scenario | zeek-5min | psd-3s | silklog |");
    println!("|---|---|---|---|");
    for s in &sc {
        let c: Vec<String> = rows.iter().map(|r| fmt_delay(first_hit(&r.3, s), s)).collect();
        println!("| {} | {} | {} | {} |", s.name, c[0], c[1], c[2]);
    }
    let scen_keys: Vec<u128> = sc.iter().flat_map(|s| s.srcs.iter().copied().chain(s.prefix)).collect();
    for (name, _, _, al) in &rows {
        let other: Vec<&Alert> = al.iter().filter(|a| !scen_keys.contains(&a.key)).collect();
        println!("{}: {} alerts buiten de scenario's (waarvan ernst hoog: {})", name, other.len(), other.iter().filter(|a| a.high).count());
    }
}

fn fw_default() -> Fw {
    // SILKLOG_SEED (or the old FWMEM_SEED) only for reproducible tests; normally the secret comes from the OS
    match ["SILKLOG_SEED", "FWMEM_SEED"].iter().find_map(|k| std::env::var(k).ok()?.parse::<u64>().ok()) {
        Some(seed) => Fw::with_seed(seed | 1, 100_000, 20_000, 1 << 20),
        None => Fw::new(100_000, 20_000, 1 << 20),
    }
}
/// Days since 1970-01-01 -> (year, month, day).
pub(crate) fn civil(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + (m <= 2) as i64, m, d)
}
/// (year, month, day) -> days since 1970-01-01.
pub(crate) fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let (era, yoe) = (y.div_euclid(400), y.rem_euclid(400));
    let doy = (153 * ((m as i64 + 9) % 12) + 2) / 5 + d as i64 - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}
pub(crate) fn now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64())
}

/// Simulated workload, with a restart halfway: results must equal an uninterrupted run.
fn demo(out: &str) -> Result<(), String> {
    let (ev, sc) = workload(21.0, 4.0, 2_000_000);
    let n = ev.len();
    let base = CUR.load(Relaxed);
    PEAK.store(base, Relaxed);
    let t = Instant::now();
    let mut a = fw_default();
    for e in &ev {
        a.process(e.ts, e.src, e.dst, e.port);
    }
    let secs = t.elapsed().as_secs_f64();
    let ram = (PEAK.load(Relaxed) - base) as u64;
    let mut b = Fw::with_seed(a.seed, 100_000, 20_000, 1 << 20);
    let tmp = format!("{}/silklog-herstarttest.fwr", std::env::temp_dir().display());
    for e in &ev[..n / 2] {
        b.process(e.ts, e.src, e.dst, e.port);
    }
    persist::save(&b, &tmp).map_err(|e| e.to_string())?;
    drop(b);
    let t2 = Instant::now();
    let mut b = persist::load(&tmp)?;
    let load_s = t2.elapsed().as_secs_f64();
    for e in &ev[n / 2..] {
        b.process(e.ts, e.src, e.dst, e.port);
    }
    let same = a.alerts.len() == b.alerts.len() && a.alerts.iter().zip(&b.alerts).all(|(x, y)| x.key == y.key && x.ts == y.ts && x.high == y.high);
    let _ = std::fs::remove_file(&tmp);
    println!("herstarttest (geheugen halverwege opgeslagen en geladen in {load_s:.2}s): {}",
        if same { "IDENTIEK aan een run zonder herstart" } else { "VERSCHIL" });
    let caught = sc.iter().filter(|s| first_hit(&a.alerts, s).is_some()).count();
    println!("{} events, {:.1} M/s, {} van {} scans gevangen, {} alarmen", n, n as f64 / secs / 1e6, caught, sc.len(), a.alerts.len());
    app::demo_out(&a, out, n as u64, secs, ram)?;
    if same { Ok(()) } else { Err("herstarttest: verschil na herladen".into()) }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    app::run(&a);
}
