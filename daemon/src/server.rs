// SPDX-License-Identifier: Apache-2.0
//! Serving the local API on a socket that only this user can reach.

use std::future::Future;
use std::sync::Arc;

use crate::error::StartError;
use crate::state::Daemon;

/// A bound, owner-only API socket, ready to serve.
pub struct Bound {
    daemon: Arc<Daemon>,
    #[cfg(unix)]
    listener: tokio::net::UnixListener,
}

/// Binds the daemon's socket.
///
/// Fails with [`StartError::AlreadyRunning`] if another daemon answers on the socket. A stale
/// socket left by a crash is replaced.
#[cfg(unix)]
pub async fn bind(daemon: Arc<Daemon>) -> Result<Bound, StartError> {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::{UnixListener, UnixStream};

    let socket = &daemon.paths.socket;
    if let Some(dir) = socket.parent() {
        fs::create_dir_all(dir).map_err(sock_err)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(sock_err)?;
    }
    if socket.exists() {
        if UnixStream::connect(socket).await.is_ok() {
            return Err(StartError::AlreadyRunning);
        }
        fs::remove_file(socket).map_err(sock_err)?;
    }
    let listener = UnixListener::bind(socket).map_err(sock_err)?;
    fs::set_permissions(socket, fs::Permissions::from_mode(0o600)).map_err(sock_err)?;
    Ok(Bound { daemon, listener })
}

/// The local API needs a named pipe on this platform, which is not implemented yet (M5).
#[cfg(not(unix))]
pub async fn bind(daemon: Arc<Daemon>) -> Result<Bound, StartError> {
    let _ = Bound { daemon };
    Err(StartError::Unsupported)
}

impl Bound {
    /// Serves the API until `shutdown` completes, then removes the socket.
    #[cfg(unix)]
    pub async fn run(
        self,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), StartError> {
        let socket = self.daemon.paths.socket.clone();
        let result = axum::serve(self.listener, crate::api::router(self.daemon))
            .with_graceful_shutdown(shutdown)
            .await
            .map_err(sock_err);
        let _ = std::fs::remove_file(&socket);
        result
    }

    /// Serves the API until `shutdown` completes.
    #[cfg(not(unix))]
    pub async fn run(
        self,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), StartError> {
        let _ = (self.daemon, shutdown);
        Err(StartError::Unsupported)
    }
}

/// [`bind`] then [`Bound::run`].
pub async fn serve(
    daemon: Arc<Daemon>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), StartError> {
    bind(daemon).await?.run(shutdown).await
}

#[cfg(unix)]
fn sock_err(e: std::io::Error) -> StartError {
    StartError::Socket(e.to_string())
}
