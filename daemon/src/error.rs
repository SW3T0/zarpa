// SPDX-License-Identifier: Apache-2.0
//! Why the daemon could not start.

use zarpa_core::api::ErrorCode;

/// A failure while starting the daemon. Messages say what happened and what to do next.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// The state folder, config or trust list cannot be used.
    #[error("{0}")]
    State(String),
    /// The recorded secret store cannot be used.
    #[error("{0}")]
    SecretStore(String),
    /// Another daemon already serves this state folder.
    #[error("another zarpad is already running for this state folder (socket in use)")]
    AlreadyRunning,
    /// The local API socket could not be set up.
    #[error("cannot open the local API socket: {0}")]
    Socket(String),
    /// The network endpoint or discovery could not start.
    #[error("cannot start networking: {0}")]
    Network(String),
    /// The local API is not available on this platform yet.
    #[error("the local API is not available on this platform yet (planned for milestone M5)")]
    Unsupported,
}

impl StartError {
    /// The stable error code for this failure.
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::State(_) | Self::Socket(_) | Self::Network(_) => ErrorCode::Internal,
            Self::SecretStore(_) => ErrorCode::SecretStoreUnavailable,
            Self::AlreadyRunning => ErrorCode::DaemonAlreadyRunning,
            Self::Unsupported => ErrorCode::Unsupported,
        }
    }
}
