use std::{
    fs::{ File,},
    io::{self,  Read, Write},
    path::{Path,},
};

use fs2::available_space;

use rand::{rngs::OsRng, RngCore};


use crate::error::{bail, Res};


pub(crate) const MAGIC: &[u8; 4] = b"EFv1";
pub(crate) const MAGIC_Z: &[u8; 4] = b"EFv2"; // 压缩后再加密的格式
pub(crate) const CHUNK: usize = 1 << 20; // 每个加密块 1 MiB
pub(crate) const TAG: u64 = 16;
pub(crate) const STANZA: usize = 92; // 临时公钥32 + nonce12 + 封装后的文件密钥48
pub(crate) const KEY_MISMATCH: &str = "密钥不符";



pub(crate) fn rand_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    OsRng.fill_bytes(&mut b);
    b
}

pub(crate) fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

pub(crate) fn from_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

pub(crate) fn human(n: u64) -> String {
    const U: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < 4 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{} B", n)
    } else {
        format!("{:.1} {}", v, U[i])
    }
}

/// Unix 秒 -> "YYYY-MM-DD HH:MM:SS UTC"（不依赖 chrono）
pub(crate) fn fmt_time(secs: u64) -> String {
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

pub(crate) fn confirm(msg: &str) -> bool {
    eprint!("{} (y/n) ", msg);
    let _ = io::stderr().flush();
    let mut s = String::new();
    if io::stdin().read_line(&mut s).is_err() {
        return false;
    }
    matches!(s.trim().to_lowercase().as_str(), "y" | "yes")
}

pub(crate) fn is_ef(p: &Path) -> bool {
    let mut b = [0u8; 4];
    File::open(p)
        .and_then(|mut f| f.read_exact(&mut b))
        .is_ok()
        && (&b == MAGIC || &b == MAGIC_Z)
}

pub(crate) fn check_space(dir: &Path, need: u64) -> Res<()> {
    let avail = available_space(dir)?;
    if avail < need {
        return bail(format!(
            "存储空间不足：需要约 {}，可用 {}",
            human(need),
            human(avail)
        ));
    }
    Ok(())
}

pub(crate) fn progress(done: u64, total: u64) {
    eprint!("\r  进度 {:>3}%", done * 100 / total.max(1));
    let _ = io::stderr().flush();
}

