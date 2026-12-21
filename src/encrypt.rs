use std::{
    fs::{self, File},
    io::{self, BufWriter, Read, Write},
    path::Path,
    thread,
};
use chacha20poly1305::{aead::{Aead, KeyInit}, ChaCha20Poly1305, Key, Nonce};
use flate2::{read::ZlibEncoder, Compression};

use x25519_dalek::PublicKey;
use crate::error::{bail, AppError, Res};
use crate::archive::{Entry, PackReader, flatten, build, tree_text, header_len};
use crate::utils::{rand_bytes, MAGIC, MAGIC_Z, CHUNK, progress, is_ef, TAG, STANZA, check_space, confirm, to_hex};
use crate::crypto::{subkey, n_threads, wrap_for, seal_chunk};
use crate::fsutil::check_writable_dir;
use crate::keys::{load_local_sk, resolve_pubkey};
pub(crate) fn write_ef(
    tmp: &Path,
    rcpts: &[PublicKey],
    src: &mut impl Read,
    payload_len: u64,
    meta_pt: &[u8],
    magic: &[u8; 4],
) -> Res<()> {
    let fk: [u8; 32] = rand_bytes();
    let ck = subkey(&fk, b"ef-v1-content");
    let mk = subkey(&fk, b"ef-v1-meta");
    let prefix: [u8; 4] = rand_bytes();

    let mut w = BufWriter::new(File::create(tmp)?);
    w.write_all(magic)?;
    w.write_all(&prefix)?;
    w.write_all(&[rcpts.len() as u8])?;
    for r in rcpts {
        w.write_all(&wrap_for(&fk, r)?)?;
    }

    // 目录信息（元数据）：文件密钥已分别为本机/指定公钥封装，二者都能解开
    let mn: [u8; 12] = rand_bytes();
    let mct = ChaCha20Poly1305::new(Key::from_slice(&mk))
        .encrypt(Nonce::from_slice(&mn), meta_pt)
        .map_err(|_| "元数据加密失败")?;
    let ml = mct.len() as u64 + 12;
    if ml > u32::MAX as u64 {
        return bail("目录信息过大");
    }
    w.write_all(&(ml as u32).to_le_bytes())?;
    w.write_all(&mn)?;
    w.write_all(&mct)?;

    // 分块 + 多线程加密
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&ck));
    let threads = n_threads();
    let (mut done, mut idx) = (0u64, 0u64);
    while done < payload_len {
        let mut batch: Vec<(Vec<u8>, bool)> = Vec::new();
        while batch.len() < threads && done < payload_len {
            let want = (CHUNK as u64).min(payload_len - done) as usize;
            let mut buf = vec![0u8; want];
            src.read_exact(&mut buf)?;
            done += want as u64;
            batch.push((buf, done == payload_len));
        }
        let results: Vec<Result<Vec<u8>, String>> = thread::scope(|s| {
            let hs: Vec<_> = batch
                .iter()
                .enumerate()
                .map(|(i, (buf, last))| {
                    let (cipher, ci, last) = (&cipher, idx + i as u64, *last);
                    s.spawn(move || seal_chunk(cipher, &prefix, ci, last, buf))
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        for r in results {
            w.write_all(&r?)?;
        }
        idx += batch.len() as u64;
        progress(done, payload_len);
    }
    eprintln!();
    let f = w.into_inner().map_err(|e| e.into_error())?;
    f.sync_all()?;
    Ok(())
}

pub(crate) fn cmd_encrypt(
    src: &str,
    key_arg: Option<&str>,
    out_dir: &Path,
    delete: bool,
    want_dir: bool,
    zip: bool,
    level: u32,
) -> Res<()> {
    check_writable_dir(out_dir)?;
    let sp = Path::new(src);
    let md = fs::symlink_metadata(sp).map_err(|e| AppError::from_io(e, format!("无法读取输入路径 {}", src)))?;
    if md.file_type().is_symlink() {
        return bail("不支持软链接");
    }
    if want_dir && !md.is_dir() {
        return bail("-F 需要指定文件夹");
    }
    if !want_dir && !md.is_file() {
        return bail("-f 需要指定普通文件");
    }
    let abs = fs::canonicalize(sp)?;
    let name = abs
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("无法确定名称（根目录或非 UTF-8 名称）")?
        .to_string();

    let mut skipped = vec![];
    let root = build(&abs, name, &mut skipped)?.ok_or("无效的输入")?;
    for s in &skipped {
        eprintln!("跳过（非普通文件）: {}", s.display());
    }

    // 接收方：本机公钥 + 可选的指定公钥
    let local_pub = PublicKey::from(&load_local_sk()?);
    let mut rcpts = vec![local_pub];
    if let Some(k) = key_arg {
        let p = resolve_pubkey(k)?;
        if p != local_pub {
            rcpts.push(p);
        }
    }

    let mut entries = vec![];
    flatten(&root, "", &mut entries);

    // 二次加密检查
    let efs: Vec<&Entry> = entries.iter().filter(|e| !e.is_dir && is_ef(&e.path)).collect();
    if !efs.is_empty() {
        for e in efs.iter().take(5) {
            eprintln!("已是加密的 ef 文件: {}", e.rel);
        }
        if !confirm(&format!("检测到 {} 个文件已经是加密的 ef 文件，是否进行二次加密？", efs.len())) {
            eprintln!("已取消");
            return Ok(());
        }
    }

    // 归档明文长度（压缩前）
    let orig_len: u64 = entries.iter().map(header_len).sum::<u64>()
        + entries.iter().filter(|e| !e.is_dir).map(|e| e.size).sum::<u64>()
        + 1;

    let final_path = loop {
        let n: [u8; 8] = rand_bytes();
        let p = out_dir.join(format!("{}.ef", to_hex(&n)));
        if !p.exists() {
            break p;
        }
    };
    let fname = final_path.file_name().unwrap().to_string_lossy().into_owned();
    let tmp = out_dir.join(format!(".{}.part", fname));

    if zip {
        // 先把归档流式压缩到临时文件，得到压缩后长度，再分块加密
        let ztmp = out_dir.join(format!(".{}.z", fname));
        let comp_res: Res<u64> = (|| {
            let pack = PackReader::new(&entries);
            let mut comp = ZlibEncoder::new(pack, Compression::new(level));
            let mut zw = BufWriter::new(File::create(&ztmp)?);
            let n = io::copy(&mut comp, &mut zw).map_err(|e| AppError::from_io(e, "压缩失败"))?;
            let f = zw.into_inner().map_err(|e| e.into_error())?;
            f.sync_all()?;
            Ok(n)
        })();
        let comp_len = match comp_res {
            Ok(n) => n,
            Err(e) => {
                let _ = fs::remove_file(&ztmp);
                return Err(e);
            }
        };

        let mut meta_pt = Vec::new();
        meta_pt.extend(comp_len.to_le_bytes());
        meta_pt.extend((CHUNK as u32).to_le_bytes());
        meta_pt.extend(orig_len.to_le_bytes());
        meta_pt.extend(tree_text(&root).as_bytes());

        // 空间检查：临时压缩文件 + 最终 .ef 同时存在
        let chunks = (comp_len + CHUNK as u64 - 1) / CHUNK as u64;
        let need = comp_len * 2
            + chunks * TAG
            + meta_pt.len() as u64
            + (rcpts.len() * STANZA) as u64
            + (2 << 20);
        check_space(out_dir, need)?;

        println!("压缩+加密中 -> {}", final_path.display());
        let mut zf = File::open(&ztmp).map_err(|e| AppError::from_io(e, "无法读取压缩临时文件"))?;
        let result = write_ef(&tmp, &rcpts, &mut zf, comp_len, &meta_pt, MAGIC_Z);
        let _ = fs::remove_file(&ztmp);
        if let Err(e) = result {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
    } else {
        let mut meta_pt = Vec::new();
        meta_pt.extend(orig_len.to_le_bytes());
        meta_pt.extend((CHUNK as u32).to_le_bytes());
        meta_pt.extend(tree_text(&root).as_bytes());

        let chunks = (orig_len + CHUNK as u64 - 1) / CHUNK as u64;
        let need = orig_len
            + chunks * TAG
            + meta_pt.len() as u64
            + (rcpts.len() * STANZA) as u64
            + (2 << 20);
        check_space(out_dir, need)?;

        println!("加密中 -> {}", final_path.display());
        let mut pack = PackReader::new(&entries);
        if let Err(e) = write_ef(&tmp, &rcpts, &mut pack, orig_len, &meta_pt, MAGIC) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
    }
    fs::rename(&tmp, &final_path)?;
    println!("完成: {}", final_path.display());

    if delete {
        // 只删除已打包的内容；被跳过的软链接等会保留，所以目录非空时不强删
        for e in entries.iter().rev() {
            let r = if e.is_dir { fs::remove_dir(&e.path) } else { fs::remove_file(&e.path) };
            if let Err(err) = r {
                eprintln!("未能删除 {}: {}", e.path.display(), err);
            }
        }
    }
    Ok(())
}

