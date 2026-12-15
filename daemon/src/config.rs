// SPDX-License-Identifier: Apache-2.0
//! The daemon's own settings, kept in `config.json` in the state folder.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zarpa_core::api::SecretStoreKind;
use zarpa_core::fsutil::write_atomic;

use crate::error::StartError;

const FORMAT_VERSION: u32 = 1;
const MAX_NAME_CHARS: usize = 64;

/// Settings recorded on first run and read on every start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    /// Format version of this file.
    pub version: u32,
    /// The name this device shows to paired devices.
    pub name: String,
    /// The secret store chosen on first run. Never changed automatically (ADR-0006).
    pub secret_store: SecretStoreKind,
    /// Local-network settings. Missing in files written before they existed.
    #[serde(default)]
    pub network: NetworkConfig,
    /// Where received files are saved; the default download folder when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_dir: Option<PathBuf>,
}

/// Local-network settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkConfig {
    /// Advertise this device and look for others over mDNS.
    pub discovery: bool,
    /// Leave addresses on virtual and VPN interfaces out instead of only putting them last.
    pub exclude_virtual_interfaces: bool,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            discovery: true,
            exclude_virtual_interfaces: false,
        }
    }
}

impl Config {
    /// A new config for a first run.
    pub fn new(name: &str, secret_store: SecretStoreKind) -> Self {
        Self {
            version: FORMAT_VERSION,
            name: clean_name(name),
            secret_store,
            network: NetworkConfig::default(),
            download_dir: None,
        }
    }

    /// Reads the config, or `None` if this is the first run.
    pub fn load(path: &Path) -> Result<Option<Self>, StartError> {
        let bytes = match fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(StartError::State(format!("cannot read config.json: {e}"))),
        };
        let config: Self = serde_json::from_slice(&bytes)
            .map_err(|e| StartError::State(format!("config.json is not valid: {e}")))?;
        if config.version != FORMAT_VERSION {
            return Err(StartError::State(format!(
                "config.json has version {}, this zarpad supports {FORMAT_VERSION}",
                config.version
            )));
        }
        Ok(Some(config))
    }

    /// Writes the config atomically, readable by the owner only.
    pub fn save(&self, path: &Path) -> Result<(), StartError> {
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| StartError::State(format!("cannot encode config: {e}")))?;
        write_atomic(path, &bytes, true)
            .map_err(|e| StartError::State(format!("cannot write config.json: {e}")))
    }
}

/// The machine's host name, as the default device name.
pub fn default_name() -> String {
    clean_name(&gethostname::gethostname().to_string_lossy())
}

fn clean_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME_CHARS)
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        "Zarpa device".to_string()
    } else {
        cleaned.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_file_is_first_run() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(Config::load(&dir.path().join("config.json")).unwrap(), None);
    }

    #[test]
    fn round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        let config = Config::new("Laptop", SecretStoreKind::File);
        config.save(&path).unwrap();
        assert_eq!(Config::load(&path).unwrap(), Some(config));
    }

    #[test]
    fn rejects_garbage_and_other_versions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        fs::write(&path, "nope").unwrap();
        assert!(Config::load(&path).is_err());
        fs::write(&path, r#"{"version":9,"name":"x","secret_store":"file"}"#).unwrap();
        assert!(Config::load(&path).is_err());
    }

    #[test]
    fn a_step_1_config_gets_default_network_settings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        fs::write(&path, r#"{"version":1,"name":"x","secret_store":"file"}"#).unwrap();
        let config = Config::load(&path).unwrap().unwrap();
        assert_eq!(config.network, NetworkConfig::default());
        assert!(config.network.discovery);
    }

    #[test]
    fn names_are_cleaned() {
        assert_eq!(Config::new(" a\nb ", SecretStoreKind::File).name, "ab");
        assert_eq!(
            Config::new("  ", SecretStoreKind::File).name,
            "Zarpa device"
        );
        assert!(!default_name().is_empty());
    }
}
