// SPDX-License-Identifier: Apache-2.0
//! Types of the daemon's local API (HTTP + JSON over a user-only socket).
//!
//! They live in the core so that the daemon and every client (CLI, GUI, MCP server) share one
//! definition. Field names are part of the public API: rename only with a new API version.

use serde::{Deserialize, Serialize};

use crate::identity::DeviceId;

/// Version prefix of every API path.
pub const API_PREFIX: &str = "/v1";

/// Where this device keeps its secret key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretStoreKind {
    /// The operating system's secure store (Secret Service, Keychain, Credential Manager).
    OsKeyring,
    /// An owner-only file in the daemon's state folder.
    File,
}

/// `GET /v1/self`: this device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfInfo {
    /// The device ID (public key).
    pub id: DeviceId,
    /// The display name other devices see after pairing.
    pub name: String,
    /// Where the secret key is kept.
    pub secret_store: SecretStoreKind,
    /// Version of the daemon.
    pub version: String,
    /// Number of paired devices.
    pub paired_devices: usize,
}

/// One paired device, as returned by `GET /v1/devices`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInfo {
    /// The device ID (public key).
    pub id: DeviceId,
    /// The name shown for this device (chosen at pairing or by the user).
    pub name: String,
    /// When the device was paired, in seconds since the Unix epoch.
    pub paired_at: u64,
}

/// `GET /v1/devices`: the paired devices, sorted by ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceList {
    /// The paired devices.
    pub devices: Vec<DeviceInfo>,
}

/// Stable error codes shared by the API, the CLI and the MCP server (design spec §10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    /// The daemon is not running or its socket cannot be reached.
    DaemonNotRunning,
    /// Another daemon already serves this state folder.
    DaemonAlreadyRunning,
    /// The recorded secret store cannot be used (for example a locked keyring).
    SecretStoreUnavailable,
    /// The request does not match any API endpoint.
    NotFound,
    /// The daemon failed in a way the client cannot fix.
    Internal,
    /// This platform does not support the requested feature yet.
    Unsupported,
}

/// An error returned by the API, inside [`ErrorBody`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    /// Stable machine-readable code.
    pub code: ErrorCode,
    /// What happened and what to do next, for people.
    pub message: String,
}

/// The JSON body of every error response: `{"error": {"code": …, "message": …}}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    /// The error.
    pub error: ApiError,
}

impl ApiError {
    /// An error with `code` and a human `message`.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_body_uses_stable_codes() {
        let body = ErrorBody {
            error: ApiError::new(ErrorCode::DaemonNotRunning, "start it"),
        };
        assert_eq!(
            serde_json::to_string(&body).unwrap(),
            r#"{"error":{"code":"DAEMON_NOT_RUNNING","message":"start it"}}"#
        );
    }

    #[test]
    fn self_info_round_trips_with_snake_case_store() {
        let info = SelfInfo {
            id: DeviceId::from_bytes([1; 32]),
            name: "Laptop".into(),
            secret_store: SecretStoreKind::OsKeyring,
            version: "0.1.0".into(),
            paired_devices: 2,
        };
        let json = serde_json::to_string(&info).unwrap();
        assert!(json.contains(r#""secret_store":"os_keyring""#), "{json}");
        assert_eq!(serde_json::from_str::<SelfInfo>(&json).unwrap(), info);
    }
}
