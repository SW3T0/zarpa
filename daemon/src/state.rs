// SPDX-License-Identifier: Apache-2.0
//! Everything the daemon loads at start: config, identity and trust list.

use std::fs;
use std::sync::{Mutex, MutexGuard};

use zarpa_core::api::SecretStoreKind;
use zarpa_core::paths::Paths;
use zarpa_core::{FileSecretStore, Identity, SecretStore, TrustStore};

use crate::config::{default_name, Config};
use crate::error::StartError;
use crate::secret::{open_identity, StoreChoice};

/// The running daemon's state. Shared by the API handlers.
pub struct Daemon {
    /// Where state and socket live.
    pub paths: Paths,
    /// The recorded settings.
    pub config: Config,
    /// This device's identity.
    pub identity: Identity,
    trust: Mutex<TrustStore>,
}

impl Daemon {
    /// Opens the state in `paths`, creating a new device on first run.
    ///
    /// `keyring` builds the OS keyring store, or says why it cannot.
    pub fn open(
        paths: Paths,
        choice: StoreChoice,
        keyring: impl FnOnce(&Paths) -> Result<Box<dyn SecretStore>, String>,
    ) -> Result<Self, StartError> {
        create_private_dir(&paths)?;
        let recorded = Config::load(&paths.config())?;
        let file = Box::new(FileSecretStore::new(paths.key_file()));
        let (identity, store) = open_identity(
            recorded.as_ref().map(|c| c.secret_store),
            choice,
            keyring(&paths),
            file,
        )?;
        let config = match recorded {
            Some(config) => config,
            None => {
                let config = Config::new(&default_name(), store);
                config.save(&paths.config())?;
                config
            }
        };
        let trust = TrustStore::open(paths.trust_list())
            .map_err(|e| StartError::State(format!("cannot open the trust list: {e}")))?;
        Ok(Self {
            paths,
            config,
            identity,
            trust: Mutex::new(trust),
        })
    }

    /// Where the device key is kept.
    pub fn secret_store(&self) -> SecretStoreKind {
        self.config.secret_store
    }

    /// The trust list. A poisoned lock is recovered: the store keeps memory and disk consistent.
    pub fn trust(&self) -> MutexGuard<'_, TrustStore> {
        self.trust.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The OS keyring store for this state folder, when the `os-keyring` feature is built.
///
/// The account name contains the state folder so that several daemons on one machine
/// (`ZARPA_HOME`) never share a key.
pub fn os_keyring(paths: &Paths) -> Result<Box<dyn SecretStore>, String> {
    #[cfg(all(
        feature = "os-keyring",
        any(windows, target_os = "macos", target_os = "linux")
    ))]
    {
        let account = format!("device-key {}", paths.state_dir.display());
        zarpa_core::OsKeyringStore::new("zarpa", &account)
            .map(|s| Box::new(s) as Box<dyn SecretStore>)
            .map_err(|e| e.to_string())
    }
    #[cfg(not(all(
        feature = "os-keyring",
        any(windows, target_os = "macos", target_os = "linux")
    )))]
    {
        let _ = paths;
        Err("this build has no OS keyring support".into())
    }
}

fn create_private_dir(paths: &Paths) -> Result<(), StartError> {
    let dir = &paths.state_dir;
    fs::create_dir_all(dir)
        .map_err(|e| StartError::State(format!("cannot create the state folder: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| StartError::State(format!("cannot protect the state folder: {e}")))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_keyring(_: &Paths) -> Result<Box<dyn SecretStore>, String> {
        Err("none in tests".into())
    }

    #[test]
    fn first_run_creates_a_device_and_restart_keeps_it() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::inside(dir.path().join("state"));
        let first = Daemon::open(paths.clone(), StoreChoice::Auto, no_keyring).unwrap();
        assert_eq!(first.secret_store(), SecretStoreKind::File);
        assert!(paths.config().exists());

        let second = Daemon::open(paths, StoreChoice::Auto, no_keyring).unwrap();
        assert_eq!(first.identity.id(), second.identity.id());
        assert_eq!(first.config, second.config);
    }

    #[cfg(unix)]
    #[test]
    fn the_state_folder_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::inside(dir.path().join("state"));
        Daemon::open(paths.clone(), StoreChoice::File, no_keyring).unwrap();
        let mode = fs::metadata(&paths.state_dir).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
    }
}
