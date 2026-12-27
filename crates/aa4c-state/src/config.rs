//! 人类可读配置文件 `config.toml`（book/src/architecture/storage.md）。
//!
//! 信任相关设置（接收模式、社交中转策略、联系人免确认、开放服务）绝不放在这里，
//! 只保存在 `state.redb` 并经 `trust` 级命令修改。

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::StateError;

const MAX_DEVICE_NAME_BYTES: usize = 128;
const MAX_BANDWIDTH_MBPS: u32 = 100_000;

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub me: MeConfig,
    pub receive: ReceiveConfig,
    pub network: NetworkConfig,
    pub agents: AgentsConfig,
    pub relay: RelayConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MeConfig {
    pub device_name: String,
}

impl Default for MeConfig {
    fn default() -> Self {
        Self {
            device_name: "AA4C Device".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReceiveConfig {
    pub save_to: String,
}

impl Default for ReceiveConfig {
    fn default() -> Self {
        Self {
            save_to: "Downloads/AA4C".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkConfig {
    pub remote: bool,
    pub port_mapping: bool,
    pub port: u16,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            remote: true,
            port_mapping: true,
            port: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentsConfig {
    pub accept_from_my_devices: bool,
}

impl Default for AgentsConfig {
    fn default() -> Self {
        Self {
            accept_from_my_devices: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RelayConfig {
    pub enabled: bool,
    pub max_bandwidth_mbps: u32,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_bandwidth_mbps: 20,
        }
    }
}

impl AppConfig {
    /// 启动与修改时的配置校验。
    pub fn validate(&self) -> Result<(), StateError> {
        if self.me.device_name.is_empty()
            || self.me.device_name.len() > MAX_DEVICE_NAME_BYTES
            || self.me.device_name.chars().any(char::is_control)
        {
            return Err(StateError::InvalidData(
                "me.device_name must be non-empty and free of control characters".to_string(),
            ));
        }
        if self.receive.save_to.is_empty() || self.receive.save_to.chars().any(char::is_control) {
            return Err(StateError::InvalidData(
                "receive.save_to must be non-empty and free of control characters".to_string(),
            ));
        }
        if self.relay.max_bandwidth_mbps == 0 || self.relay.max_bandwidth_mbps > MAX_BANDWIDTH_MBPS
        {
            return Err(StateError::InvalidData(format!(
                "relay.max_bandwidth_mbps must be in 1..={MAX_BANDWIDTH_MBPS}"
            )));
        }
        Ok(())
    }

    /// 读取并校验 `config.toml`；文件不存在时返回默认配置。
    pub fn load_or_default(path: &Path) -> Result<Self, StateError> {
        let text = match fs::read_to_string(path) {
            Ok(t) => t,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(err) => return Err(err.into()),
        };
        let cfg: Self = toml::from_str(&text)
            .map_err(|e| StateError::InvalidData(format!("config.toml: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// 校验后以「同目录临时文件 + `sync_all` + 原子重命名」保存 `config.toml`。
    pub fn save_atomic(&self, path: &Path) -> Result<(), StateError> {
        self.validate()?;
        let serialized = toml::to_string_pretty(self)
            .map_err(|e| StateError::InvalidData(format!("serialize config.toml: {e}")))?;
        let parent = path.parent().ok_or_else(|| {
            StateError::InvalidData("config path has no parent directory".to_string())
        })?;
        fs::create_dir_all(parent)?;

        let mut rand_bytes = [0u8; 8];
        getrandom::fill(&mut rand_bytes).map_err(|_| StateError::RngFailed)?;
        let tmp_path = parent.join(format!(".config.toml.tmp-{}", hex_8(&rand_bytes)));

        let write_result = (|| -> Result<(), StateError> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            file.write_all(serialized.as_bytes())?;
            file.sync_all()?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        if let Err(err) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }
        Ok(())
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
