use std::{
    env,
    path::{ PathBuf},
};
use crate::error::{bail, Res};
use crate::keys::{cmd_add,cmd_genkey,};
use crate::encrypt::cmd_encrypt;
use crate::decrypt::{cmd_decrypt,cmd_info};
pub(crate) const USAGE: &str = "\
ef - 文件/文件夹加密工具（输出单个 .ef 文件）

用法:
  ef -g                         生成本机密钥对
  ef -a <公钥文件>              把对方公钥保存到本机
  ef -e -f <文件>   [-k <公钥>] [-z] [-l <等级>] 加密文件
  ef -e -F <文件夹> [-k <公钥>] [-z] [-l <等级>] 加密文件夹
  ef -d -f <x.ef>               解密
  ef -i <x.ef>                  查看内部目录树（含大小、创建时间）

选项:
  -e  加密          -d  解密
  -D  操作成功后删除原文件/文件夹（解密时删除 .ef）
  -f  指定文件      -F  指定文件夹
  -i  提取文件信息  -g  生成密钥对
  -a  保存公钥      -k  同时为指定公钥加密（文件路径或 -a 保存过的名字）
  -z  压缩后再加密（流式 zlib，需 -e 配合）
  -l  压缩等级 0-9（默认 3，仅 -z 时生效）
  -o  输出目录（默认当前目录，附加选项）
  -h  显示帮助
";

#[derive(Default)]
pub(crate) struct Args {
    pub(crate) enc: bool,
    pub(crate) dec: bool,
    pub(crate) del: bool,
    pub(crate) gen_key: bool,
    pub(crate) help: bool,
    pub(crate) zip: bool,
    pub(crate) level: u32,
    pub(crate) file: Option<String>,
    pub(crate) dir: Option<String>,
    pub(crate) info: Option<String>,
    pub(crate) add: Option<String>,
    pub(crate) key: Option<String>,
    pub(crate) out: Option<String>,
}

pub(crate) fn need(it: &mut impl Iterator<Item = String>, flag: &str) -> Res<String> {
    match it.next() {
        Some(v) => Ok(v),
        None => bail(format!("{} 需要一个参数", flag)),
    }
}

pub(crate) fn parse_args() -> Res<Args> {
    let mut a = Args { level: 3, ..Default::default() };
    let mut it = env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-e" => a.enc = true,
            "-d" => a.dec = true,
            "-D" => a.del = true,
            "-g" => a.gen_key = true,
            "-z" => a.zip = true,
            "-h" | "--help" => a.help = true,
            "-f" => a.file = Some(need(&mut it, &arg)?),
            "-F" => a.dir = Some(need(&mut it, &arg)?),
            "-i" => a.info = Some(need(&mut it, &arg)?),
            "-a" => a.add = Some(need(&mut it, &arg)?),
            "-k" => a.key = Some(need(&mut it, &arg)?),
            "-o" => a.out = Some(need(&mut it, &arg)?),
            "-l" => {
                let v = need(&mut it, &arg)?;
                let lv: u32 = v.parse().map_err(|_| format!("-l 压缩等级必须是 0-9 的整数: {}", v))?;
                if lv > 9 {
                    return bail("-l 压缩等级必须在 0-9 之间");
                }
                a.level = lv;
            }
            _ => return bail(format!("未知参数: {}（使用 -h 查看帮助）", arg)),
        }
    }
    Ok(a)
}

pub(crate) fn run() -> Res<()> {
    let a = parse_args()?;
    if a.help || env::args().len() == 1 {
        print!("{}", USAGE);
        return Ok(());
    }
    let out_dir = PathBuf::from(a.out.clone().unwrap_or_else(|| ".".into()));
    if (a.enc || a.dec) && !out_dir.is_dir() {
        return bail(format!("输出目录不存在: {}", out_dir.display()));
    }
    if a.gen_key {
        return cmd_genkey();
    }
    if let Some(p) = &a.add {
        return cmd_add(p);
    }
    if let Some(p) = &a.info {
        return cmd_info(p);
    }
    if a.enc && a.dec {
        return bail("-e 与 -d 不能同时使用");
    }
    if a.enc {
        return match (&a.file, &a.dir) {
            (Some(f), None) => cmd_encrypt(f, a.key.as_deref(), &out_dir, a.del, false, a.zip, a.level),
            (None, Some(d)) => cmd_encrypt(d, a.key.as_deref(), &out_dir, a.del, true, a.zip, a.level),
            _ => bail("加密需要且只能指定 -f <文件> 或 -F <文件夹> 之一"),
        };
    }
    if a.dec {
        return match (&a.file, &a.dir) {
            (Some(f), None) => cmd_decrypt(f, &out_dir, a.del),
            _ => bail("解密需要使用 -f <x.ef> 指定文件"),
        };
    }
    bail("请指定操作：-e / -d / -i / -g / -a（使用 -h 查看帮助）")
}

