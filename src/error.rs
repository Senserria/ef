use std::{error::Error as StdError, fmt, io};

pub(crate) type Res<T> = Result<T, AppError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ErrorKind {
    PermissionDenied,
    DiskFull,
    NotFound,
    AlreadyExists,
    InvalidEf,
    CorruptData,
    KeyMismatch,
    Encryption,
    Decryption,
    InvalidArgument,
    Io,
    Operation,
}

#[derive(Debug)]
pub(crate) struct AppError {
    pub(crate) kind: ErrorKind,
    pub(crate) message: String,
}

impl AppError {
    pub(crate) fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self { kind, message: message.into() }
    }

    pub(crate) fn from_io(err: io::Error, context: impl AsRef<str>) -> Self {
        let kind = match err.kind() {
            io::ErrorKind::PermissionDenied => ErrorKind::PermissionDenied,
            io::ErrorKind::NotFound => ErrorKind::NotFound,
            io::ErrorKind::AlreadyExists => ErrorKind::AlreadyExists,
            io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => ErrorKind::CorruptData,
            _ if matches!(err.raw_os_error(), Some(28) | Some(112)) => ErrorKind::DiskFull,
            _ => ErrorKind::Io,
        };
        let prefix = context.as_ref();
        let message = if prefix.is_empty() { err.to_string() } else { format!("{}: {}", prefix, err) };
        Self::new(kind, message)
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self.kind {
            ErrorKind::PermissionDenied => "权限不足",
            ErrorKind::DiskFull => "磁盘空间不足",
            ErrorKind::NotFound => "文件或目录不存在",
            ErrorKind::AlreadyExists => "目标已存在",
            ErrorKind::InvalidEf => "不是有效的 EF 文件",
            ErrorKind::CorruptData => "文件损坏或格式错误",
            ErrorKind::KeyMismatch => "密钥不匹配",
            ErrorKind::Encryption => "加密失败",
            ErrorKind::Decryption => "解密失败",
            ErrorKind::InvalidArgument => "参数错误",
            ErrorKind::Io => "文件系统错误",
            ErrorKind::Operation => "操作失败",
        };
        write!(f, "{}：{}", label, self.message)
    }
}
impl StdError for AppError {}
impl From<io::Error> for AppError {
    fn from(value: io::Error) -> Self { Self::from_io(value, "") }
}
impl From<&str> for AppError {
    fn from(value: &str) -> Self { Self::new(classify_message(value), value) }
}
impl From<String> for AppError {
    fn from(value: String) -> Self { Self::new(classify_message(&value), value) }
}

pub(crate) fn classify_message(s: &str) -> ErrorKind {
    let v = s.to_lowercase();
    if v.contains("不是有效的 ef") { ErrorKind::InvalidEf }
    else if v.contains("密钥不符") || v.contains("密钥不匹配") { ErrorKind::KeyMismatch }
    else if v.contains("磁盘空间不足") || v.contains("存储空间不足") { ErrorKind::DiskFull }
    else if v.contains("加密") { ErrorKind::Encryption }
    else if v.contains("解密") || v.contains("校验失败") || v.contains("被篡改") { ErrorKind::Decryption }
    else if v.contains("格式错误") || v.contains("已损坏") || v.contains("截断") { ErrorKind::CorruptData }
    else if v.contains("需要") || v.contains("未知参数") || v.contains("请指定") { ErrorKind::InvalidArgument }
    else { ErrorKind::Operation }
}

pub(crate) fn bail<T>(m: impl Into<String>) -> Res<T> {
    let s = m.into();
    Err(AppError::new(classify_message(&s), s))
}

