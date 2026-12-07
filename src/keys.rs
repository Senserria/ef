use std::{
    fs::{self, OpenOptions},
    io::{self,  Write},
    path::{Path, PathBuf},
};
use rand::{rngs::OsRng};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use crate::error::{bail,AppError, Res};
use crate::utils::{from_hex,to_hex,confirm};


pub(crate) fn ef_home() -> Result<PathBuf, String> {
    if let Some(path) = std::env::var_os("EF_HOME") {
        return Ok(PathBuf::from(path));
    }

    let base = dirs::data_local_dir()
        .ok_or_else(|| "无法获取系统应用程序数据目录".to_string())?;

    Ok(base.join("ef_keys"))
}

pub(crate) fn local_dir() -> Result<PathBuf, String> {
    let path = ef_home()?.join("local");

    fs::create_dir_all(&path)
        .map_err(|e| format!("创建本机密钥目录失败: {}", e))?;

    Ok(path)
}

pub(crate) fn remote_dir() -> Result<PathBuf, String> {
    let path = ef_home()?.join("remote");

    fs::create_dir_all(&path)
        .map_err(|e| format!("创建外部公钥目录失败: {}", e))?;

    Ok(path)
}

pub(crate) fn init_key_dirs() -> Result<(), String> {
    local_dir()?;
    remote_dir()?;

    Ok(())
}

pub(crate) fn write_secret(path: &Path, content: &str) -> io::Result<()> {
    let mut o = OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)?.write_all(content.as_bytes())
}

pub(crate) fn load_local_sk() -> Res<StaticSecret> {
    let p = ef_home()?.join("local.key");
    let t = fs::read_to_string(&p).map_err(|e| AppError::from_io(e, format!("无法读取本机私钥 {}（请先运行 ef -g）", p.display())))?;
    let b = from_hex(t.trim())
        .filter(|b| b.len() == 32)
        .ok_or("本机私钥文件格式错误")?;
    let mut a = [0u8; 32];
    a.copy_from_slice(&b);
    Ok(StaticSecret::from(a))
}

pub(crate) fn parse_pub(text: &str) -> Res<PublicKey> {
    let b = from_hex(text.trim())
        .filter(|b| b.len() == 32)
        .ok_or("公钥格式错误（应为 64 位十六进制）")?;
    let mut a = [0u8; 32];
    a.copy_from_slice(&b);
    Ok(PublicKey::from(a))
}

pub(crate) fn fingerprint(pk: &PublicKey) -> String {
    to_hex(&Sha256::digest(pk.as_bytes())[..8])
}

/// -k 的参数：公钥文件路径，或 -a 保存过的名字
pub(crate) fn resolve_pubkey(arg: &str) -> Res<PublicKey> {
    let p = Path::new(arg);
    if p.is_file() {
        return parse_pub(&fs::read_to_string(p).map_err(|e| AppError::from_io(e, format!("无法读取公钥文件 {}", p.display())))?);
    }
    let keys = ef_home()?.join("keys");
    for cand in [keys.join(format!("{}.pub", arg)), keys.join(arg)] {
        if cand.is_file() {
            return parse_pub(&fs::read_to_string(&cand).map_err(|e| AppError::from_io(e, format!("无法读取公钥文件 {}", cand.display())))?);
        }
    }
    bail(format!("找不到公钥: {}", arg))
}

pub(crate) fn cmd_genkey() -> Res<()> {
    let home = ef_home()?;
    fs::create_dir_all(home.join("keys"))?;
    let skp = home.join("local.key");
    if skp.exists()
        && !confirm("本机密钥已存在，覆盖后将无法解密之前发给本机的文件，是否覆盖？")
    {
        eprintln!("已取消");
        return Ok(());
    }
    let sk = StaticSecret::random_from_rng(OsRng);
    let pk = PublicKey::from(&sk);
    write_secret(&skp, &format!("{}\n", to_hex(&sk.to_bytes())))?;
    let pubp = home.join("local.pub");
    fs::write(&pubp, format!("{}\n", to_hex(pk.as_bytes())))?;
    println!("已生成本机密钥对");
    println!("  私钥: {}（请妥善保管，切勿外传）", skp.display());
    println!("  公钥: {}（把这个文件发给对方即可）", pubp.display());
    println!("  指纹: {}", fingerprint(&pk));
    Ok(())
}

pub(crate) fn cmd_add(p: &str) -> Res<()> {
    let pk = parse_pub(&fs::read_to_string(p).map_err(|e| AppError::from_io(e, format!("无法读取公钥文件 {}", p)))?)?;
    let dir = ef_home()?.join("keys");
    fs::create_dir_all(&dir)?;
    let stem = Path::new(p)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("key")
        .to_string();
    let hex = to_hex(pk.as_bytes());
    let mut name = stem.clone();
    let mut i = 1;
    loop {
        let f = dir.join(format!("{}.pub", name));
        match fs::read_to_string(&f) {
            Ok(t) => {
                if t.trim() == hex {
                    println!("该公钥已存在: {}", name);
                    return Ok(());
                }
                i += 1;
                name = format!("{}-{}", stem, i);
            }
            Err(_) => {
                fs::write(&f, format!("{}\n", hex))?;
                break;
            }
        }
    }
    println!("已保存公钥: {}（指纹 {}），加密时可用 -k {}", name, fingerprint(&pk), name);
    Ok(())
}

