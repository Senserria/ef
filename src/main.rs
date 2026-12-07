mod error;

mod utils;
mod archive;
mod keys;
mod cli;
mod crypto;
mod decrypt;
mod fsutil;
mod encrypt;

fn main() {
    if let Err(e) = keys::init_key_dirs() {
        eprintln!("初始化密钥目录失败: {}", e);
        std::process::exit(1);
    }
    if let Err(e) = cli::run() {
        eprintln!("错误: {}", e);
        std::process::exit(1);
    }
}
