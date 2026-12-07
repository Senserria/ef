use std::{
    fs::{self, File, },
    io::{self, Read,},
    path::{Path, PathBuf},
    time::{ SystemTime, UNIX_EPOCH},
};

use crate::error::{ Res};
use crate::utils::{human,fmt_time};

pub(crate) struct Node {
    pub(crate) name: String,
    pub(crate) path: PathBuf,
    pub(crate) is_dir: bool,
    pub(crate) size: u64,
    pub(crate) created: u64,
    pub(crate) mtime: u64,
    pub(crate) children: Vec<Node>,
}

pub(crate) struct Entry {
    pub(crate) rel: String,
    pub(crate) path: PathBuf,
    pub(crate) is_dir: bool,
    pub(crate) size: u64,
    pub(crate) mtime: u64,
}

pub(crate) fn secs(t: io::Result<SystemTime>) -> Option<u64> {
    t.ok()?.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs())
}

/// 递归扫描；只保留普通文件和目录，其余（软链接、设备文件等）跳过
pub(crate) fn build(path: &Path, name: String, skipped: &mut Vec<PathBuf>) -> Res<Option<Node>> {
    let md = fs::symlink_metadata(path)?;
    let ft = md.file_type();
    if !(ft.is_file() || ft.is_dir()) {
        skipped.push(path.to_path_buf());
        return Ok(None);
    }
    let mtime = secs(md.modified()).unwrap_or(0);
    let created = secs(md.created()).unwrap_or(mtime);
    let mut node = Node {
        name,
        path: path.to_path_buf(),
        is_dir: ft.is_dir(),
        size: if ft.is_file() { md.len() } else { 0 },
        created,
        mtime,
        children: vec![],
    };
    if ft.is_dir() {
        let mut ents: Vec<_> = fs::read_dir(path)?.collect::<Result<Vec<_>, _>>()?;
        ents.sort_by_key(|e| e.file_name());
        for e in ents {
            let n = e
                .file_name()
                .into_string()
                .map_err(|_| format!("不支持非 UTF-8 文件名: {}", e.path().display()))?;
            if let Some(c) = build(&e.path(), n, skipped)? {
                node.size += c.size;
                node.children.push(c);
            }
        }
    }
    Ok(Some(node))
}

pub(crate) fn flatten(n: &Node, prefix: &str, out: &mut Vec<Entry>) {
    let rel = if prefix.is_empty() {
        n.name.clone()
    } else {
        format!("{}/{}", prefix, n.name)
    };
    out.push(Entry {
        rel: rel.clone(),
        path: n.path.clone(),
        is_dir: n.is_dir,
        size: n.size,
        mtime: n.mtime,
    });
    for c in &n.children {
        flatten(c, &rel, out);
    }
}

pub(crate) fn label(n: &Node) -> String {
    format!("{}  [{}, {}]", n.name, human(n.size), fmt_time(n.created))
}

pub(crate) fn render(n: &Node, prefix: &str, out: &mut String, dirs: &mut u64, files: &mut u64) {
    let cnt = n.children.len();
    for (i, c) in n.children.iter().enumerate() {
        let last = i + 1 == cnt;
        out.push_str(prefix);
        out.push_str(if last { "└── " } else { "├── " });
        out.push_str(&label(c));
        out.push('\n');
        if c.is_dir {
            *dirs += 1;
            let np = format!("{}{}", prefix, if last { "    " } else { "│   " });
            render(c, &np, out, dirs, files);
        } else {
            *files += 1;
        }
    }
}

/// 与 `tree` 命令相同的排版，外加 [大小, 创建时间]
pub(crate) fn tree_text(root: &Node) -> String {
    let mut s = format!("{}\n", label(root));
    let (mut d, mut f) = (0u64, 0u64);
    if root.is_dir {
        render(root, "", &mut s, &mut d, &mut f);
    } else {
        f = 1;
    }
    s.push_str(&format!("\n{} directories, {} files\n", d, f));
    s
}

// 归档流格式（明文，加密前）：
//   条目: type(u8: 0目录/1文件) | mtime(u64) | path_len(u32) | path | [size(u64) | 数据]
//   结束: 0xFF
pub(crate) fn header_len(e: &Entry) -> u64 {
    13 + e.rel.len() as u64 + if e.is_dir { 0 } else { 8 }
}

pub(crate) fn entry_header(e: &Entry) -> Vec<u8> {
    let mut h = Vec::new();
    h.push(if e.is_dir { 0 } else { 1 });
    h.extend(e.mtime.to_le_bytes());
    h.extend((e.rel.len() as u32).to_le_bytes());
    h.extend(e.rel.as_bytes());
    if !e.is_dir {
        h.extend(e.size.to_le_bytes());
    }
    h
}

/// 流式产生归档字节流，不落地临时文件
pub(crate) struct PackReader<'a> {
    pub(crate) entries: &'a [Entry],
    pub(crate) idx: usize,
    pub(crate) pending: Vec<u8>,
    pub(crate) ppos: usize,
    pub(crate) cur: Option<(File, u64)>,
    pub(crate) ended: bool,
}

impl<'a> PackReader<'a> {
    pub(crate) fn new(entries: &'a [Entry]) -> Self {
        Self {
            entries,
            idx: 0,
            pending: vec![],
            ppos: 0,
            cur: None,
            ended: false,
        }
    }
}

impl Read for PackReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.ppos < self.pending.len() {
                let n = buf.len().min(self.pending.len() - self.ppos);
                buf[..n].copy_from_slice(&self.pending[self.ppos..self.ppos + n]);
                self.ppos += n;
                return Ok(n);
            }
            if matches!(&self.cur, Some((_, 0))) {
                self.cur = None;
                continue;
            }
            if let Some((f, rem)) = self.cur.as_mut() {
                let want = (*rem).min(buf.len() as u64) as usize;
                let n = f.read(&mut buf[..want])?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "文件在加密过程中被修改（变小）",
                    ));
                }
                *rem -= n as u64;
                return Ok(n);
            }
            if self.idx < self.entries.len() {
                let e = &self.entries[self.idx];
                self.idx += 1;
                self.pending = entry_header(e);
                self.ppos = 0;
                if !e.is_dir {
                    self.cur = Some((File::open(&e.path)?, e.size));
                }
                continue;
            }
            if !self.ended {
                self.ended = true;
                self.pending = vec![255];
                self.ppos = 0;
                continue;
            }
            return Ok(0);
        }
    }
}

