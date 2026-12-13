//! Snapshot: the whole detector state in one file, so memory survives a restart.
//! Format "FWR1": little-endian, fixed layout. Written to <path>.tmp, then renamed (atomic).
use super::*;
use std::io::{Read, Write};

const MAX_FILE: u64 = 1 << 30;
const MAX_CAP: usize = 1 << 22;

struct W(Vec<u8>);
impl W {
    fn b(&mut self, x: &[u8]) { self.0.extend_from_slice(x); }
    fn u8(&mut self, x: u8) { self.0.push(x) }
    fn u16(&mut self, x: u16) { self.b(&x.to_le_bytes()) }
    fn u32(&mut self, x: u32) { self.b(&x.to_le_bytes()) }
    fn u64(&mut self, x: u64) { self.b(&x.to_le_bytes()) }
    fn u128(&mut self, x: u128) { self.b(&x.to_le_bytes()) }
    fn f32(&mut self, x: f32) { self.b(&x.to_le_bytes()) }
    fn f64(&mut self, x: f64) { self.b(&x.to_le_bytes()) }
}
struct R<'a>(&'a [u8], usize);
impl R<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], String> {
        let s = self.0.get(self.1..self.1 + n).ok_or("snapshot is afgekapt")?;
        self.1 += n;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, String> { Ok(self.take(1)?[0]) }
    fn u16(&mut self) -> Result<u16, String> { Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap())) }
    fn u32(&mut self) -> Result<u32, String> { Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap())) }
    fn u64(&mut self) -> Result<u64, String> { Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap())) }
    fn u128(&mut self) -> Result<u128, String> { Ok(u128::from_le_bytes(self.take(16)?.try_into().unwrap())) }
    fn f32(&mut self) -> Result<f32, String> { Ok(f32::from_le_bytes(self.take(4)?.try_into().unwrap())) }
    fn f64(&mut self) -> Result<f64, String> { Ok(f64::from_le_bytes(self.take(8)?.try_into().unwrap())) }
}

fn put_entry(w: &mut W, e: &Entry) {
    w.u128(e.key); w.u64(e.h); w.f64(e.first); w.f64(e.hits_t);
    e.cur.iter().chain(&e.prev).chain(&e.dsts).for_each(|&x| w.u64(x));
    w.u64(e.srcs); w.u64(e.cold); w.f32(e.hits); w.u32(e.gen); w.u16(e.cold_n); w.u16(e.cold_day);
    e.samp.iter().for_each(|&x| w.u16(x));
    w.u8(e.nsamp); w.u8(e.alerted as u8);
}
fn get_entry(r: &mut R) -> Result<Entry, String> {
    let mut e = Entry { key: r.u128()?, h: r.u64()?, first: r.f64()?, hits_t: r.f64()?, ..Default::default() };
    for x in e.cur.iter_mut().chain(e.prev.iter_mut()).chain(e.dsts.iter_mut()) { *x = r.u64()?; }
    e.srcs = r.u64()?; e.cold = r.u64()?; e.hits = r.f32()?; e.gen = r.u32()?; e.cold_n = r.u16()?; e.cold_day = r.u16()?;
    for x in e.samp.iter_mut() { *x = r.u16()?; }
    e.nsamp = r.u8()?; e.alerted = r.u8()? != 0;
    if e.nsamp as usize > e.samp.len() { return Err("beschadigd geheugenbestand (voorbeeldpoorten)".into()); }
    Ok(e)
}
fn put_table(w: &mut W, t: &Table) {
    w.u64(t.cap as u64); w.u64(t.ents.len() as u64);
    for (e, m) in t.ents.iter().zip(&t.meta) { put_entry(w, e); w.f32(m.stat); w.f32(m.hits); w.f32(m.t); }
}
fn get_table(r: &mut R) -> Result<Table, String> {
    let cap = r.u64()? as usize;
    let n = r.u64()? as usize;
    // cap >= SAMPLE_K: eviction samples 16 neighbours; at most 4M entries (~1 GB)
    if !(SAMPLE_K..=MAX_CAP).contains(&cap) || n > cap || n > r.0.len() / 64 { return Err("beschadigd geheugenbestand (tabel)".into()); }
    let mut t = Table::new(n); // reserve what the file really holds, not what it claims
    t.cap = cap;
    for i in 0..n {
        let e = get_entry(r)?;
        if t.map.insert(e.key, i as u32).is_some() { return Err("beschadigd geheugenbestand (dubbele sleutel)".into()); }
        t.ents.push(e);
        t.meta.push(Meta { stat: r.f32()?, hits: r.f32()?, t: r.f32()? });
    }
    Ok(t)
}
fn put_prob(w: &mut W, p: &Prob) {
    w.u64(p.fp.len() as u64);
    for i in 0..p.fp.len() { w.u32(p.fp[i]); w.u16(p.port[i]); w.u16(p.aux[i]); }
}
fn get_prob(r: &mut R) -> Result<Prob, String> {
    let n = r.u64()? as usize;
    if n == 0 || n > r.0.len() / 8 { return Err("beschadigd geheugenbestand (prob)".into()); }
    let mut p = Prob::new(n);
    for i in 0..n { p.fp[i] = r.u32()?; p.port[i] = r.u16()?; p.aux[i] = r.u16()?; }
    Ok(p)
}

pub(crate) fn save(fw: &Fw, path: &str) -> std::io::Result<u64> {
    let mut w = W(Vec::with_capacity(64 << 20));
    w.b(b"FWR1");
    w.u64(fw.seed); w.u64(fw.rng.0);
    w.f64(fw.ptot); w.f64(fw.t0); w.f64(fw.g); w.f64(fw.g_ts);
    fw.pw.iter().for_each(|&x| w.f64(x));
    put_table(&mut w, &fw.src);
    put_table(&mut w, &fw.pre);
    w.u64(fw.cold.fp.len() as u64);
    for i in 0..fw.cold.fp.len() { w.u32(fw.cold.fp[i]); w.u64(fw.cold.bits[i]); w.u8(fw.cold.cnt[i]); w.u16(fw.cold.day[i]); }
    put_prob(&mut w, &fw.pb_src);
    put_prob(&mut w, &fw.pb_pre);
    w.u64(fw.alerts.len() as u64);
    for a in &fw.alerts {
        w.u8(a.tier); w.u128(a.key); w.f64(a.ts); w.u8(a.high as u8); w.f32(a.ports); w.f64(a.first);
        a.samp.iter().for_each(|&x| w.u16(x)); w.u8(a.nsamp);
    }
    let tmp = format!("{path}.tmp");
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(&w.0)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)?;
    Ok(w.0.len() as u64)
}

pub(crate) fn load(path: &str) -> Result<Fw, String> {
    let mut buf = Vec::new();
    // a normal snapshot is ~60 MB; refuse absurd files instead of reading them into RAM
    std::fs::File::open(path).and_then(|f| f.take(MAX_FILE + 1).read_to_end(&mut buf)).map_err(|e| e.to_string())?;
    if buf.len() as u64 > MAX_FILE { return Err("geheugenbestand is onwaarschijnlijk groot (> 1 GB)".into()); }
    let r = &mut R(&buf, 0);
    if r.take(4)? != b"FWR1" { return Err("geen SilkLog-geheugenbestand (FWR1)".into()); }
    let seed = r.u64()?;
    let mut fw = Fw::with_seed(seed, 1, 1, 1); // keys + permutation re-derived from the seed
    fw.rng = Rng(r.u64()?);
    fw.ptot = r.f64()?; fw.t0 = r.f64()?; fw.g = r.f64()?; fw.g_ts = r.f64()?;
    for x in fw.pw.iter_mut() { *x = r.f64()?; }
    fw.src = get_table(r)?;
    fw.pre = get_table(r)?;
    let n = r.u64()? as usize;
    if n == 0 || n > r.0.len() / 15 { return Err("beschadigd geheugenbestand (cold)".into()); }
    fw.cold = Cold::new(n);
    for i in 0..n { fw.cold.fp[i] = r.u32()?; fw.cold.bits[i] = r.u64()?; fw.cold.cnt[i] = r.u8()?; fw.cold.day[i] = r.u16()?; }
    fw.pb_src = get_prob(r)?;
    fw.pb_pre = get_prob(r)?;
    let n = r.u64()? as usize;
    if n > r.0.len() / 40 { return Err("beschadigd geheugenbestand (alarmen)".into()); }
    for _ in 0..n {
        let mut a = Alert::new(r.u8()?, r.u128()?, r.f64()?, r.u8()? != 0);
        a.ports = r.f32()?; a.first = r.f64()?;
        for x in a.samp.iter_mut() { *x = r.u16()?; }
        a.nsamp = r.u8()?;
        if a.nsamp as usize > a.samp.len() { return Err("beschadigd geheugenbestand (alarm)".into()); }
        fw.alerts.push(a);
    }
    if r.1 != buf.len() { return Err("onverwachte bytes aan het eind van de snapshot".into()); }
    Ok(fw)
}
