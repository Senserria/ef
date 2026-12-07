use std::{
    fs::{self, OpenOptions},
    io::{ Write},
    path::{Path},

};
use crate::utils::{rand_bytes, to_hex};

use crate::error::{bail,AppError, Res};

/// 验证目录存在且当前进程确实可以创建、写入和删除文件。
pub(crate) fn check_writable_dir(dir: &Path) -> Res<()> {
    if !dir.is_dir() { return bail(format!("输出目录不存在或不是目录: {}", dir.display())); }
    let probe = dir.join(format!(".ef-write-test-{}", to_hex(&rand_bytes::<8>())));
    let mut f = OpenOptions::new().write(true).create_new(true).open(&probe)
        .map_err(|e| AppError::from_io(e, format!("无法在输出目录创建临时文件 {}", dir.display())))?;
    if let Err(e) = f.write_all(b"ef") {
        drop(f);
        let _ = fs::remove_file(&probe);
        return Err(AppError::from_io(e, format!("无法写入输出目录 {}", dir.display())));
    }
    drop(f);
    fs::remove_file(&probe)
        .map_err(|e| AppError::from_io(e, format!("无法删除输出目录测试文件 {}", probe.display())))?;
    Ok(())
}
