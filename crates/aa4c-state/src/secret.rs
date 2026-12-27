//! 密钥与发现密钥的安全存储抽象与内存擦除（ADR 0015 / open-questions #7）。

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::PathBuf;

use zeroize::Zeroize;

use crate::error::StateError;

/// 256 位发现密钥（Discovery secret）：销毁时自动以 `zeroize` 擦除内存，绝不打印明文。
#[derive(Clone, PartialEq, Eq)]
pub struct DiscoverySecret([u8; 32]);

impl DiscoverySecret {
    pub fn generate() -> Result<Self, StateError> {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).map_err(|_| StateError::RngFailed)?;
        Ok(Self(bytes))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn expose_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for DiscoverySecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for DiscoverySecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DiscoverySecret(<redacted>)")
    }
}

/// 敏感密钥字节包装，离开作用域自动擦除。
#[derive(Clone, PartialEq, Eq)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes(<redacted, {} bytes>)", self.0.len())
    }
}

/// 平台密钥存储接口（系统钥匙串 / DPAPI / Keystore 或 0600 文件退回）。
pub trait SecretStore: fmt::Debug + Send + Sync {
    fn put_secret(&self, slot: &str, value: &[u8]) -> Result<(), StateError>;
    fn get_secret(&self, slot: &str) -> Result<Option<SecretBytes>, StateError>;
    fn delete_secret(&self, slot: &str) -> Result<bool, StateError>;
}

/// 无桌面环境 / Docker / 测试台使用的 0600 文件安全存储退回实现。
///
/// 删除密钥前先覆写零字节再删除文件。
#[derive(Debug, Clone)]
pub struct FileSecretStore {
    root: PathBuf,
}

impl FileSecretStore {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, StateError> {
        let root = root.into();
        fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    fn slot_path(&self, slot: &str) -> Result<PathBuf, StateError> {
        if slot.is_empty()
            || slot.len() > 128
            || !slot
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            || slot == "."
            || slot == ".."
        {
            return Err(StateError::InvalidData(
                "invalid secret slot name".to_string(),
            ));
        }
        Ok(self.root.join(format!("{slot}.key")))
    }
}

impl SecretStore for FileSecretStore {
    fn put_secret(&self, slot: &str, value: &[u8]) -> Result<(), StateError> {
        let path = self.slot_path(slot)?;
        let mut rand_bytes = [0u8; 8];
        getrandom::fill(&mut rand_bytes).map_err(|_| StateError::RngFailed)?;
        let tmp = self
            .root
            .join(format!(".{slot}.tmp-{}", hex_8(&rand_bytes)));

        let write_res = (|| -> Result<(), StateError> {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp)?;
            file.write_all(value)?;
            file.sync_all()?;
            Ok(())
        })();

        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
        if let Err(err) = fs::rename(&tmp, &path) {
            let _ = fs::remove_file(&tmp);
            return Err(err.into());
        }
        Ok(())
    }

    fn get_secret(&self, slot: &str) -> Result<Option<SecretBytes>, StateError> {
        let path = self.slot_path(slot)?;
        match fs::read(&path) {
            Ok(bytes) => Ok(Some(SecretBytes::new(bytes))),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    fn delete_secret(&self, slot: &str) -> Result<bool, StateError> {
        let path = self.slot_path(slot)?;
        let len = match fs::metadata(&path) {
            Ok(meta) => meta.len(),
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(err.into()),
        };
        // 删除前先用全零覆写文件，减少磁盘残留。
        if let Ok(mut file) = OpenOptions::new().write(true).open(&path) {
            let zeros = vec![0u8; usize::try_from(len).unwrap_or(64).min(4096)];
            let _ = file.write_all(&zeros);
            let _ = file.sync_all();
        }
        fs::remove_file(&path)?;
        Ok(true)
    }
}

fn hex_8(bytes: &[u8; 8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(16);
    for &b in bytes {
        if let (Some(&hi), Some(&lo)) =
            (HEX.get(usize::from(b >> 4)), HEX.get(usize::from(b & 0x0f)))
        {
            out.push(char::from(hi));
            out.push(char::from(lo));
        }
    }
    out
}
