use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufReader, BufWriter, Read, },
    path::{Path,},
    thread,
    time::{Duration,  UNIX_EPOCH},
};
use chacha20poly1305::{aead::{Aead, KeyInit, }, ChaCha20Poly1305, Key, Nonce};
use flate2::read::ZlibDecoder;

use crate::error::{bail,  AppError,  Res};
use crate::utils::{STANZA,MAGIC,MAGIC_Z,KEY_MISMATCH,human,TAG,progress,check_space,to_hex,rand_bytes};
use crate::crypto::{ subkey, unwrap_fk,open_chunk,n_threads};
use crate::keys::{load_local_sk};
use crate::fsutil::check_writable_dir;
pub(crate) struct Header {
    pub(crate) prefix: [u8; 4],
    pub(crate) stanzas: Vec<[u8; STANZA]>,
    pub(crate) meta_nonce: [u8; 12],
    pub(crate) meta_ct: Vec<u8>,
    pub(crate) data_off: u64,
    pub(crate) compressed: bool,
}

pub(crate) fn read_header<Rd: Read>(r: &mut Rd, file_len: u64) -> Res<Header> {
    let mut m = [0u8; 4];
    r.read_exact(&mut m).map_err(|_| "不是有效的 ef 文件")?;
    let compressed = if &m == MAGIC {
        false
    } else if &m == MAGIC_Z {
        true
    } else {
        return bail("不是有效的 ef 文件");
    };
    let mut prefix = [0u8; 4];
    r.read_exact(&mut prefix)?;
    let mut n = [0u8; 1];
    r.read_exact(&mut n)?;
    if n[0] == 0 {
        return bail("ef 文件头损坏");
    }
    let mut stanzas = Vec::new();
    for _ in 0..n[0] {
        let mut s = [0u8; STANZA];
        r.read_exact(&mut s).map_err(|_| "ef 文件头损坏")?;
        stanzas.push(s);
    }
    let mut l = [0u8; 4];
    r.read_exact(&mut l)?;
    let ml = u32::from_le_bytes(l) as u64;
    if ml < 28 || ml > file_len {
        return bail("ef 文件头损坏");
    }
    let mut meta_nonce = [0u8; 12];
    r.read_exact(&mut meta_nonce)?;
    let mut meta_ct = vec![0u8; (ml - 12) as usize];
    r.read_exact(&mut meta_ct).map_err(|_| "ef 文件头损坏")?;
    let data_off = 4 + 4 + 1 + n[0] as u64 * STANZA as u64 + 4 + ml;
    Ok(Header { prefix, stanzas, meta_nonce, meta_ct, data_off, compressed })
}

pub(crate) struct Opened {
    pub(crate) reader: BufReader<File>,
    pub(crate) hdr: Header,
    pub(crate) fk: [u8; 32],
    pub(crate) payload_len: u64,
    pub(crate) chunk: usize,
    pub(crate) orig_len: u64,
    pub(crate) tree: String,
    pub(crate) file_len: u64,
}

pub(crate) fn open_ef(path: &Path) -> Res<Opened> {
    let f = File::open(path).map_err(|e| AppError::from_io(e, format!("无法打开待解密文件 {}", path.display())))?;
    let file_len = f.metadata()?.len();
    let mut reader = BufReader::new(f);
    let hdr = read_header(&mut reader, file_len)?;
    let sk = load_local_sk()?;
    let fk = unwrap_fk(&sk, &hdr.stanzas).ok_or(KEY_MISMATCH)?;
    let mk = subkey(&fk, b"ef-v1-meta");
    let pt = ChaCha20Poly1305::new(Key::from_slice(&mk))
        .decrypt(Nonce::from_slice(&hdr.meta_nonce), &hdr.meta_ct[..])
        .map_err(|_| "文件已损坏或被篡改")?;
    if pt.len() < 12 {
        return bail("文件已损坏");
    }
    let payload_len = u64::from_le_bytes(pt[..8].try_into().unwrap());
    let chunk = u32::from_le_bytes(pt[8..12].try_into().unwrap()) as usize;
    if chunk == 0 || chunk > (1 << 26) || payload_len == 0 {
        return bail("文件已损坏");
    }
    let (orig_len, tree_off) = if hdr.compressed {
        if pt.len() < 20 {
            return bail("文件已损坏");
        }
        let ol = u64::from_le_bytes(pt[12..20].try_into().unwrap());
        (ol, 20)
    } else {
        (payload_len, 12)
    };
    let tree = String::from_utf8_lossy(&pt[tree_off..]).into_owned();
    Ok(Opened { reader, hdr, fk, payload_len, chunk, orig_len, tree, file_len })
}

pub(crate) fn cmd_info(path: &str) -> Res<()> {
    let o = open_ef(Path::new(path))?;
    print!("{}", o.tree);
    println!("加密后文件大小: {}", human(o.file_len));
    if o.hdr.compressed {
        let ratio = if o.orig_len > 0 {
            o.payload_len as f64 / o.orig_len as f64 * 100.0
        } else {
            0.0
        };
        println!("压缩: 是（原始数据 {}，压缩后 {}，{:.1}%）", human(o.orig_len), human(o.payload_len), ratio);
    } else {
        println!("压缩: 否");
    }
    Ok(())
}

/// 把密文按块并行解密，对外表现为一个顺序的 Read
pub(crate) struct DecReader {
    pub(crate) f: BufReader<File>,
    pub(crate) cipher: ChaCha20Poly1305,
    pub(crate) prefix: [u8; 4],
    pub(crate) payload_len: u64,
    pub(crate) chunk: usize,
    pub(crate) produced: u64,
    pub(crate) buf: Vec<u8>,
    pub(crate) pos: usize,
    pub(crate) threads: usize,
}

impl DecReader {
    fn refill(&mut self) -> io::Result<()> {
        let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidData, m.to_string());
        let first_idx = self.produced / self.chunk as u64;
        let mut planned = self.produced;
        let mut cts: Vec<(Vec<u8>, u64, bool)> = Vec::new();
        while cts.len() < self.threads && planned < self.payload_len {
            let pl = (self.chunk as u64).min(self.payload_len - planned);
            let mut ct = vec![0u8; (pl + TAG) as usize];
            self.f
                .read_exact(&mut ct)
                .map_err(|_| bad("文件已损坏（数据被截断）"))?;
            planned += pl;
            cts.push((ct, first_idx + cts.len() as u64, planned == self.payload_len));
        }
        let (cipher, prefix) = (&self.cipher, self.prefix);
        let res: Vec<Result<Vec<u8>, String>> = thread::scope(|s| {
            let hs: Vec<_> = cts
                .iter()
                .map(|(ct, i, last)| {
                    let (i, last) = (*i, *last);
                    s.spawn(move || open_chunk(cipher, &prefix, i, last, ct))
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let mut buf = Vec::new();
        for r in res {
            buf.extend(r.map_err(|e| bad(&e))?);
        }
        self.produced = planned;
        self.buf = buf;
        self.pos = 0;
        progress(self.produced, self.payload_len);
        Ok(())
    }
}

impl Read for DecReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.pos < self.buf.len() {
                let n = out.len().min(self.buf.len() - self.pos);
                out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
                self.pos += n;
                return Ok(n);
            }
            if self.produced >= self.payload_len {
                return Ok(0);
            }
            self.refill()?;
        }
    }
}

pub(crate) fn rd_u8<Rd: Read>(r: &mut Rd) -> io::Result<u8> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b)?;
    Ok(b[0])
}
pub(crate) fn rd_u32<Rd: Read>(r: &mut Rd) -> io::Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}
pub(crate) fn rd_u64<Rd: Read>(r: &mut Rd) -> io::Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

/// 防止路径穿越：每个分量必须是普通名字
pub(crate) fn safe_rel(rel: &str) -> bool {
    !rel.is_empty()
        && rel.split('/').all(|c| {
        !c.is_empty()
            && c != "."
            && c != ".."
            && !c.contains('\0')
            && !(cfg!(windows) && (c.contains('\\') || c.contains(':')))
    })
}

/// 解包到临时目录 tmp，返回顶层名称
pub(crate) fn unpack<Rd: Read>(r: &mut Rd, tmp: &Path, out: &Path) -> Res<String> {
    let mut top: Option<String> = None;
    loop {
        let kind = rd_u8(r)?;
        if kind == 255 {
            break;
        }
        if kind > 1 {
            return bail("归档格式错误");
        }
        let mtime = rd_u64(r)?;
        let plen = rd_u32(r)? as usize;
        if plen == 0 || plen > 65536 {
            return bail("归档格式错误");
        }
        let mut pb = vec![0u8; plen];
        r.read_exact(&mut pb)?;
        let rel = String::from_utf8(pb).map_err(|_| "归档路径无效")?;
        if !safe_rel(&rel) {
            return bail(format!("不安全的路径: {}", rel));
        }
        let first = rel.split('/').next().unwrap().to_string();
        if top.is_none() {
            if out.join(&first).exists() {
                return bail(format!("目标已存在: {}", out.join(&first).display()));
            }
            top = Some(first);
        } else if top.as_deref() != Some(first.as_str()) {
            return bail("归档格式错误");
        }
        let mut dest = tmp.to_path_buf();
        for c in rel.split('/') {
            dest.push(c);
        }
        if kind == 0 {
            fs::create_dir_all(&dest)?;
        } else {
            let size = rd_u64(r)?;
            if let Some(p) = dest.parent() {
                fs::create_dir_all(p)?;
            }
            let f = OpenOptions::new().write(true).create_new(true).open(&dest)?;
            let mut w = BufWriter::new(f);
            let n = io::copy(&mut r.by_ref().take(size), &mut w)?;
            if n != size {
                return bail("归档数据被截断");
            }
            let f = w.into_inner().map_err(|e| e.into_error())?;
            let _ = f.set_modified(UNIX_EPOCH + Duration::from_secs(mtime));
        }
    }
    match top {
        Some(t) => Ok(t),
        None => bail("归档为空"),
    }
}

pub(crate) fn run_extract(o: Opened, tmp: &Path, out_dir: &Path) -> Res<String> {
    let ck = subkey(&o.fk, b"ef-v1-content");
    let compressed = o.hdr.compressed;
    let mut dr = DecReader {
        f: o.reader,
        cipher: ChaCha20Poly1305::new(Key::from_slice(&ck)),
        prefix: o.hdr.prefix,
        payload_len: o.payload_len,
        chunk: o.chunk,
        produced: 0,
        buf: vec![],
        pos: 0,
        threads: n_threads(),
    };
    let top = if compressed {
        let mut zr = ZlibDecoder::new(dr);
        let top = unpack(&mut zr, tmp, out_dir)?;
        // 确认没有多余数据，同时强制校验剩余的块与 zlib 校验和
        let mut b = [0u8; 1];
        if zr.read(&mut b)? != 0 {
            return bail("归档格式错误（存在多余数据）");
        }
        top
    } else {
        let top = unpack(&mut dr, tmp, out_dir)?;
        // 确认没有多余数据，同时强制校验剩余的所有块
        let mut b = [0u8; 1];
        if dr.read(&mut b)? != 0 {
            return bail("归档格式错误（存在多余数据）");
        }
        top
    };
    eprintln!();
    Ok(top)
}

pub(crate) fn cmd_decrypt(src: &str, out_dir: &Path, delete: bool) -> Res<()> {
    let o = open_ef(Path::new(src))?;
    check_writable_dir(out_dir)?; // 无法解锁 -> "密钥不符"
    let chunks = (o.payload_len + o.chunk as u64 - 1) / o.chunk as u64;
    if o.hdr.data_off + o.payload_len + chunks * TAG != o.file_len {
        return bail("文件已损坏或不完整");
    }
    check_space(out_dir, o.orig_len + (1 << 20))?;

    let tmp = out_dir.join(format!(".ef-tmp-{}", to_hex(&rand_bytes::<6>())));
    fs::create_dir(&tmp)?;
    let result = run_extract(o, &tmp, out_dir).and_then(|top| {
        let dest = out_dir.join(&top);
        if dest.exists() {
            return bail(format!("目标已存在: {}", dest.display()));
        }
        fs::rename(tmp.join(&top), &dest)?;
        Ok(dest)
    });
    let _ = fs::remove_dir_all(&tmp); // 无论成功失败都不留临时文件
    let dest = result?;
    println!("完成: {}", dest.display());
    if delete {
        fs::remove_file(src)?;
    }
    Ok(())
}

