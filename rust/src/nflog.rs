//! Linux NFLOG input: the firewall hands new inbound SYNs straight to SilkLog over
//! netlink (nfnetlink_log), in batches, without the kernel log in between.
//! `silklog watch nflog:<group> <map>` with an nft rule `... log group <group>`.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::mpsc;
use std::time::{SystemTime, UNIX_EPOCH};

/// One connection attempt: (time, source, destination, destination port).
pub(crate) type Ev = (f64, u128, u128, u16);
/// Batches the kernel dropped because SilkLog read too slowly (ENOBUFS).
pub(crate) static LOST: AtomicU64 = AtomicU64::new(0);

const AF_NETLINK: i32 = 16;
const SOCK_RAW: i32 = 3;
const NETLINK_NETFILTER: i32 = 12;
const SOL_SOCKET: i32 = 1;
const SO_RCVBUF: i32 = 8;
const SO_RCVBUFFORCE: i32 = 33;
const ULOG: u16 = 4 << 8; // NFNL_SUBSYS_ULOG
const ENOBUFS: i32 = 105;

extern "C" {
    fn socket(d: i32, t: i32, p: i32) -> i32;
    fn bind(fd: i32, a: *const u8, l: u32) -> i32;
    fn send(fd: i32, b: *const u8, l: usize, f: i32) -> isize;
    fn recv(fd: i32, b: *mut u8, l: usize, f: i32) -> isize;
    fn setsockopt(fd: i32, lvl: i32, o: i32, v: *const u8, l: u32) -> i32;
    fn __errno_location() -> *mut i32;
}
fn errno() -> i32 {
    unsafe { *__errno_location() }
}

fn attr(m: &mut Vec<u8>, t: u16, v: &[u8]) {
    m.extend_from_slice(&((4 + v.len()) as u16).to_ne_bytes());
    m.extend_from_slice(&t.to_ne_bytes());
    m.extend_from_slice(v);
    while m.len() % 4 != 0 {
        m.push(0);
    }
}
/// One NFULNL_MSG_CONFIG request; the answer is not awaited (errors show up as no data).
fn config(fd: i32, family: u8, group: u16, attrs: &[(u16, Vec<u8>)]) {
    let mut m = vec![0u8; 16];
    m.extend_from_slice(&[family, 0]);
    m.extend_from_slice(&group.to_be_bytes());
    for (t, v) in attrs {
        attr(&mut m, *t, v);
    }
    let len = m.len() as u32;
    m[0..4].copy_from_slice(&len.to_ne_bytes());
    m[4..6].copy_from_slice(&(ULOG | 1).to_ne_bytes()); // NFULNL_MSG_CONFIG
    m[6..8].copy_from_slice(&1u16.to_ne_bytes()); // NLM_F_REQUEST
    unsafe { send(fd, m.as_ptr(), m.len(), 0) };
}

/// Opens the netlink socket for this NFLOG group and starts a reader thread.
pub(crate) fn open(group: u16) -> Result<mpsc::Receiver<Vec<Ev>>, String> {
    let fd = unsafe { socket(AF_NETLINK, SOCK_RAW | 0o2000000, NETLINK_NETFILTER) };
    if fd < 0 {
        return Err(format!("netlink-socket openen mislukt (errno {})", errno()));
    }
    let mut sa = [0u8; 12];
    sa[0..2].copy_from_slice(&(AF_NETLINK as u16).to_ne_bytes());
    if unsafe { bind(fd, sa.as_ptr(), 12) } < 0 {
        return Err(format!("netlink bind mislukt (errno {})", errno()));
    }
    let big = (64i32 << 20).to_ne_bytes(); // 64 MB receive buffer: rides out bursts
    unsafe {
        if setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, big.as_ptr(), 4) < 0 {
            setsockopt(fd, SOL_SOCKET, SO_RCVBUF, big.as_ptr(), 4);
        }
    }
    for fam in [2u8, 10] {
        config(fd, fam, 0, &[(1, vec![4])]); // PF_UNBIND (old kernels)
        config(fd, fam, 0, &[(1, vec![3])]); // PF_BIND
    }
    let mut mode = 80u32.to_be_bytes().to_vec(); // copy 80 bytes: IP + TCP header
    mode.extend_from_slice(&[2, 0]); // NFULNL_COPY_PACKET
    config(
        fd,
        0,
        group,
        &[
            (1, vec![1]),                            // BIND to the group
            (2, mode),                               // copy mode
            (3, 131_072u32.to_be_bytes().to_vec()),  // kernel batch buffer
            (5, 4096u32.to_be_bytes().to_vec()),     // up to 4096 packets per batch
            (4, 5u32.to_be_bytes().to_vec()),        // or flush after 50 ms
        ],
    );
    let (tx, rx) = mpsc::sync_channel::<Vec<Ev>>(4096);
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 1 << 20];
        let mut warned = std::time::Instant::now();
        loop {
            let n = unsafe { recv(fd, buf.as_mut_ptr(), buf.len(), 0) };
            if n < 0 {
                match errno() {
                    ENOBUFS => {
                        // the kernel dropped a batch: say so, at most once a minute
                        let n = LOST.fetch_add(1, Relaxed) + 1;
                        if warned.elapsed().as_secs() >= 60 || n == 1 {
                            eprintln!("let op: de kernel liet pakketten vallen ({n}x een volle buffer); SilkLog kon het tempo even niet bijhouden");
                            warned = std::time::Instant::now();
                        }
                        continue;
                    }
                    4 => continue, // EINTR
                    e => {
                        eprintln!("fout: nflog lezen mislukt (errno {e})");
                        return;
                    }
                }
            }
            let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64());
            let mut out = Vec::new();
            if let Err(e) = parse(&buf[..n as usize], now, &mut out) {
                eprintln!("fout: {e}");
                return;
            }
            if !out.is_empty() && tx.send(out).is_err() {
                return;
            }
        }
    });
    Ok(rx)
}

fn u16ne(b: &[u8], i: usize) -> u16 {
    u16::from_ne_bytes([b[i], b[i + 1]])
}

/// Parses one netlink datagram (many NFLOG packets) into connection attempts.
pub(crate) fn parse(mut b: &[u8], now: f64, out: &mut Vec<Ev>) -> Result<(), String> {
    while b.len() >= 16 {
        let len = u32::from_ne_bytes([b[0], b[1], b[2], b[3]]) as usize;
        if len < 16 || len > b.len() {
            break;
        }
        let ty = u16ne(b, 4);
        let m = &b[..len];
        if ty == 2 && len >= 20 {
            // NLMSG_ERROR
            let code = i32::from_ne_bytes([m[16], m[17], m[18], m[19]]);
            if code != 0 {
                return Err(format!(
                    "NFLOG weigert (code {code}); is SilkLog root of heeft het CAP_NET_ADMIN, en luistert er niet al een ander programma op deze groep?"
                ));
            }
        } else if ty == ULOG && len >= 20 {
            let mut a = &m[20..];
            while a.len() >= 4 {
                let al = u16ne(a, 0) as usize;
                if al < 4 || al > a.len() {
                    break;
                }
                if u16ne(a, 2) & 0x7fff == 9 {
                    // NFULA_PAYLOAD: the IP packet
                    if let Some(e) = packet(&a[4..al], now) {
                        out.push(e);
                    }
                }
                a = &a[((al + 3) & !3).min(a.len())..];
            }
        }
        b = &b[((len + 3) & !3).min(b.len())..];
    }
    Ok(())
}

/// Source, destination and port of a TCP SYN (no ACK) in an IPv4/IPv6 packet.
fn packet(p: &[u8], now: f64) -> Option<Ev> {
    let (s, d, tcp) = match p.first()? >> 4 {
        4 => {
            let ihl = ((p[0] & 15) as usize) * 4;
            if p.len() < ihl + 14 || p[9] != 6 || ihl < 20 {
                return None;
            }
            let v = |i: usize| 0xffff_0000_0000u128 | u32::from_be_bytes([p[i], p[i + 1], p[i + 2], p[i + 3]]) as u128;
            (v(12), v(16), &p[ihl..])
        }
        6 => {
            if p.len() < 54 || p[6] != 6 {
                return None;
            }
            let v = |i: usize| u128::from_be_bytes(p[i..i + 16].try_into().unwrap());
            (v(8), v(24), &p[40..])
        }
        _ => return None,
    };
    let flags = tcp[13];
    (flags & 0x12 == 0x02).then(|| (now, s, d, u16::from_be_bytes([tcp[2], tcp[3]])))
}
