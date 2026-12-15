// SPDX-License-Identifier: Apache-2.0
//! Where the daemon keeps its state and where clients find its socket.
//!
//! The daemon and every client resolve these the same way, from the environment:
//!
//! | Variable | Effect |
//! |---|---|
//! | `ZARPA_HOME` | state folder; the socket lives inside it. Lets several daemons run on one machine. |
//! | `XDG_STATE_HOME` | state folder is `$XDG_STATE_HOME/zarpa` (Linux and other Unix) |
//! | `XDG_RUNTIME_DIR` | socket is `$XDG_RUNTIME_DIR/zarpa/zarpad.sock` (Linux and other Unix) |
//!
//! Without them: `~/.local/state/zarpa` on Linux, `~/Library/Application Support/Zarpa` on macOS
//! and `%LOCALAPPDATA%\Zarpa` on Windows, with the socket in the state folder. Relative or empty
//! values are ignored, as the XDG specification requires.
//!
//! Received files go to `~/Downloads/Zarpa` (`%USERPROFILE%\Downloads\Zarpa` on Windows), or to
//! `downloads` inside `ZARPA_HOME` when it is set, unless the config names another folder.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};

/// File name of the daemon's socket.
pub const SOCKET_NAME: &str = "zarpad.sock";

/// Resolved locations for one daemon instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    /// Folder with the config, the trust list and (with the file store) the secret key.
    pub state_dir: PathBuf,
    /// The local API socket.
    pub socket: PathBuf,
    /// Default folder for received files.
    pub downloads: PathBuf,
}

impl Paths {
    /// Resolves the paths from this process's environment.
    pub fn from_env() -> Result<Self> {
        Self::resolve(|name| std::env::var_os(name))
    }

    /// Resolves the paths from `var`, a lookup of environment variables (for tests).
    pub fn resolve(var: impl Fn(&str) -> Option<OsString>) -> Result<Self> {
        let abs = |name: &str| var(name).map(PathBuf::from).filter(|p| p.is_absolute());

        if let Some(home) = abs("ZARPA_HOME") {
            return Ok(Self::inside(home));
        }
        let state_dir = default_state_dir(&abs)?;
        let socket = if cfg!(all(unix, not(target_os = "macos"))) {
            abs("XDG_RUNTIME_DIR").map(|run| run.join("zarpa").join(SOCKET_NAME))
        } else {
            None
        }
        .unwrap_or_else(|| state_dir.join(SOCKET_NAME));
        let home = if cfg!(windows) {
            abs("USERPROFILE")
        } else {
            abs("HOME")
        };
        let downloads = home
            .map(|h| join_all(&h, &["Downloads", "Zarpa"]))
            .unwrap_or_else(|| state_dir.join("downloads"));
        Ok(Self {
            state_dir,
            socket,
            downloads,
        })
    }

    /// State folder `dir` with the socket and the download folder inside it.
    pub fn inside(dir: impl Into<PathBuf>) -> Self {
        let state_dir = dir.into();
        let socket = state_dir.join(SOCKET_NAME);
        let downloads = state_dir.join("downloads");
        Self {
            state_dir,
            socket,
            downloads,
        }
    }

    /// The daemon's config file.
    pub fn config(&self) -> PathBuf {
        self.state_dir.join("config.json")
    }

    /// The trust list.
    pub fn trust_list(&self) -> PathBuf {
        self.state_dir.join("trusted.json")
    }

    /// The secret key file, used when the file secret store is selected.
    pub fn key_file(&self) -> PathBuf {
        self.state_dir.join("device.key")
    }
}

fn default_state_dir(abs: &dyn Fn(&str) -> Option<PathBuf>) -> Result<PathBuf> {
    let missing =
        |what: &str| Error::Path(format!("cannot find the state folder: {what} is not set"));
    if cfg!(windows) {
        return abs("LOCALAPPDATA")
            .map(|d| d.join("Zarpa"))
            .ok_or_else(|| missing("LOCALAPPDATA"));
    }
    if cfg!(target_os = "macos") {
        return abs("HOME")
            .map(|h| join_all(&h, &["Library", "Application Support", "Zarpa"]))
            .ok_or_else(|| missing("HOME"));
    }
    if let Some(state) = abs("XDG_STATE_HOME") {
        return Ok(state.join("zarpa"));
    }
    abs("HOME")
        .map(|h| join_all(&h, &[".local", "state", "zarpa"]))
        .ok_or_else(|| missing("HOME"))
}

fn join_all(base: &Path, parts: &[&str]) -> PathBuf {
    parts
        .iter()
        .fold(base.to_path_buf(), |p, part| p.join(part))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let map: HashMap<String, OsString> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), OsString::from(v)))
            .collect();
        move |k| map.get(k).cloned()
    }

    #[test]
    fn zarpa_home_wins_and_holds_the_socket() {
        let root = std::env::temp_dir().join("zh");
        let root_s = root.to_string_lossy().into_owned();
        let p = Paths::resolve(env(&[
            ("ZARPA_HOME", &root_s),
            ("XDG_RUNTIME_DIR", "/run/x"),
        ]))
        .unwrap();
        assert_eq!(p.state_dir, root);
        assert_eq!(p.socket, root.join(SOCKET_NAME));
        assert_eq!(p.config(), root.join("config.json"));
        assert_eq!(p.downloads, root.join("downloads"));
    }

    #[test]
    fn relative_values_are_ignored() {
        let root = std::env::temp_dir().join("abs");
        let root_s = root.to_string_lossy().into_owned();
        let p = Paths::resolve(env(&[
            ("ZARPA_HOME", "rel/dir"),
            ("HOME", &root_s),
            ("LOCALAPPDATA", &root_s),
        ]))
        .unwrap();
        assert!(p.state_dir.starts_with(&root), "{p:?}");
    }

    #[test]
    fn no_home_at_all_is_an_error() {
        assert!(matches!(Paths::resolve(env(&[])), Err(Error::Path(_))));
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn xdg_locations_on_linux() {
        let p = Paths::resolve(env(&[
            ("HOME", "/home/u"),
            ("XDG_STATE_HOME", "/st"),
            ("XDG_RUNTIME_DIR", "/run/user/1000"),
        ]))
        .unwrap();
        assert_eq!(p.state_dir, PathBuf::from("/st/zarpa"));
        assert_eq!(p.socket, PathBuf::from("/run/user/1000/zarpa/zarpad.sock"));
        assert_eq!(p.downloads, PathBuf::from("/home/u/Downloads/Zarpa"));
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn linux_defaults_without_xdg() {
        let p = Paths::resolve(env(&[("HOME", "/home/u")])).unwrap();
        assert_eq!(p.state_dir, PathBuf::from("/home/u/.local/state/zarpa"));
        assert_eq!(
            p.socket,
            PathBuf::from("/home/u/.local/state/zarpa/zarpad.sock")
        );
    }
}
