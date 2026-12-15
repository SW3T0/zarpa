// SPDX-License-Identifier: Apache-2.0
//! Choosing the secret store and loading the device identity (ADR-0006 and its amendment).
//!
//! On first run the store is chosen (the OS keyring if it works, otherwise a key file) and the
//! choice is recorded in the config. Later runs use only the recorded store: if it is unavailable
//! the daemon stops. Switching silently would create a new identity and break every pairing.

use zarpa_core::api::SecretStoreKind;
use zarpa_core::{Identity, SecretStore};

use crate::error::StartError;

/// Which store the user asked for with `--secret-store`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum StoreChoice {
    /// The OS keyring if it works on first run, otherwise the key file.
    Auto,
    /// The OS keyring only.
    Keyring,
    /// The owner-only key file only.
    File,
}

impl StoreChoice {
    fn kind(self) -> Option<SecretStoreKind> {
        match self {
            Self::Auto => None,
            Self::Keyring => Some(SecretStoreKind::OsKeyring),
            Self::File => Some(SecretStoreKind::File),
        }
    }
}

/// A human name for a store kind.
pub fn describe(kind: SecretStoreKind) -> &'static str {
    match kind {
        SecretStoreKind::OsKeyring => "the OS keyring",
        SecretStoreKind::File => "the key file",
    }
}

/// Loads (or, on first run, creates) the device identity.
///
/// `recorded` is the store saved in the config (`None` on first run). `keyring` is the OS keyring
/// store, or why it cannot be opened; `file` is the key-file store. Returns the identity and the
/// store that holds it, which the caller records on first run.
pub fn open_identity(
    recorded: Option<SecretStoreKind>,
    choice: StoreChoice,
    keyring: Result<Box<dyn SecretStore>, String>,
    file: Box<dyn SecretStore>,
) -> Result<(Identity, SecretStoreKind), StartError> {
    match recorded {
        Some(kind) => existing(kind, choice, keyring, file),
        None => first_run(choice, keyring, file),
    }
}

fn existing(
    kind: SecretStoreKind,
    choice: StoreChoice,
    keyring: Result<Box<dyn SecretStore>, String>,
    file: Box<dyn SecretStore>,
) -> Result<(Identity, SecretStoreKind), StartError> {
    if choice.kind().is_some_and(|wanted| wanted != kind) {
        return Err(StartError::SecretStore(format!(
            "this device's key is kept in {}; zarpad does not move it to another store. \
             Start zarpad without --secret-store.",
            describe(kind)
        )));
    }
    let store = match kind {
        SecretStoreKind::OsKeyring => keyring.map_err(|e| {
            StartError::SecretStore(format!(
                "the OS keyring is unavailable ({e}). Unlock it or start the Secret Service, then \
                 start zarpad again. zarpad does not switch to the key file, because that would \
                 give this device a new identity and break every pairing."
            ))
        })?,
        SecretStoreKind::File => file,
    };
    match store.load() {
        Ok(Some(_)) => Identity::load_or_create(store.as_ref())
            .map(|identity| (identity, kind))
            .map_err(|e| StartError::SecretStore(format!("cannot load the device key: {e}"))),
        Ok(None) => Err(StartError::SecretStore(format!(
            "the device key is missing from {}. Restore it, or delete the state folder to start \
             over as a new device (every pairing will have to be redone).",
            describe(kind)
        ))),
        Err(e) => Err(StartError::SecretStore(format!(
            "cannot read the device key from {}: {e}",
            describe(kind)
        ))),
    }
}

fn first_run(
    choice: StoreChoice,
    keyring: Result<Box<dyn SecretStore>, String>,
    file: Box<dyn SecretStore>,
) -> Result<(Identity, SecretStoreKind), StartError> {
    let in_file = |file: Box<dyn SecretStore>| {
        Identity::load_or_create(file.as_ref())
            .map(|identity| (identity, SecretStoreKind::File))
            .map_err(|e| StartError::SecretStore(format!("cannot create the key file: {e}")))
    };
    match choice {
        StoreChoice::File => in_file(file),
        StoreChoice::Keyring => {
            let store = keyring.map_err(|e| {
                StartError::SecretStore(format!("the OS keyring is unavailable: {e}"))
            })?;
            Identity::load_or_create(store.as_ref())
                .map(|identity| (identity, SecretStoreKind::OsKeyring))
                .map_err(|e| StartError::SecretStore(format!("the OS keyring failed: {e}")))
        }
        StoreChoice::Auto => {
            if let Ok(store) = keyring {
                if let Ok(identity) = Identity::load_or_create(store.as_ref()) {
                    return Ok((identity, SecretStoreKind::OsKeyring));
                }
            }
            in_file(file)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zarpa_core::{MemorySecretStore, Result as CoreResult};

    /// A keyring that is present but refuses every operation, like a locked one.
    struct Locked;

    impl SecretStore for Locked {
        fn load(&self) -> CoreResult<Option<zeroize::Zeroizing<Vec<u8>>>> {
            Err(zarpa_core::Error::SecretStore("locked".into()))
        }
        fn save(&self, _: &[u8]) -> CoreResult<()> {
            Err(zarpa_core::Error::SecretStore("locked".into()))
        }
    }

    fn mem() -> Box<dyn SecretStore> {
        Box::new(MemorySecretStore::default())
    }

    fn mem_with_key() -> Box<dyn SecretStore> {
        let store = MemorySecretStore::default();
        store.save(&[3; 32]).unwrap();
        Box::new(store)
    }

    #[test]
    fn first_run_auto_prefers_a_working_keyring() {
        let (_, kind) = open_identity(None, StoreChoice::Auto, Ok(mem()), mem()).unwrap();
        assert_eq!(kind, SecretStoreKind::OsKeyring);
    }

    #[test]
    fn first_run_auto_falls_back_to_the_file() {
        let (_, kind) =
            open_identity(None, StoreChoice::Auto, Ok(Box::new(Locked)), mem()).unwrap();
        assert_eq!(kind, SecretStoreKind::File);
        let (_, kind) =
            open_identity(None, StoreChoice::Auto, Err("no dbus".into()), mem()).unwrap();
        assert_eq!(kind, SecretStoreKind::File);
    }

    #[test]
    fn first_run_keyring_only_fails_without_a_keyring() {
        let err = open_identity(None, StoreChoice::Keyring, Err("no dbus".into()), mem());
        assert!(matches!(err, Err(StartError::SecretStore(_))));
    }

    #[test]
    fn a_recorded_keyring_that_is_locked_stops_the_daemon() {
        let err = open_identity(
            Some(SecretStoreKind::OsKeyring),
            StoreChoice::Auto,
            Ok(Box::new(Locked)),
            mem_with_key(),
        );
        assert!(matches!(err, Err(StartError::SecretStore(_))));
    }

    #[test]
    fn a_recorded_store_without_its_key_is_not_refilled() {
        let file = std::sync::Arc::new(MemorySecretStore::default());
        let err = open_identity(
            Some(SecretStoreKind::File),
            StoreChoice::Auto,
            Ok(mem()),
            Box::new(Shared(std::sync::Arc::clone(&file))),
        );
        assert!(matches!(err, Err(StartError::SecretStore(_))));
        assert!(file.load().unwrap().is_none(), "a new key was written");
    }

    /// Lets a test keep looking at a store after handing it over.
    struct Shared(std::sync::Arc<MemorySecretStore>);

    impl SecretStore for Shared {
        fn load(&self) -> CoreResult<Option<zeroize::Zeroizing<Vec<u8>>>> {
            self.0.load()
        }
        fn save(&self, secret: &[u8]) -> CoreResult<()> {
            self.0.save(secret)
        }
    }

    #[test]
    fn a_recorded_store_is_used_and_cannot_be_overridden() {
        let (identity, kind) = open_identity(
            Some(SecretStoreKind::File),
            StoreChoice::Auto,
            Ok(mem()),
            mem_with_key(),
        )
        .unwrap();
        assert_eq!(kind, SecretStoreKind::File);
        assert_eq!(identity.id(), Identity::from_secret([3; 32]).id());

        let err = open_identity(
            Some(SecretStoreKind::File),
            StoreChoice::Keyring,
            Ok(mem()),
            mem_with_key(),
        );
        assert!(matches!(err, Err(StartError::SecretStore(_))));
    }
}
