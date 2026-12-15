// SPDX-License-Identifier: Apache-2.0
//! Types of the daemon's local API (HTTP + JSON over a user-only socket).
//!
//! They live in the core so that the daemon and every client (CLI, GUI, MCP server) share one
//! definition. Field names are part of the public API: rename only with a new API version.

use std::net::SocketAddr;
use std::path::PathBuf;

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
    /// Sockets the transport listens on; empty when the network is not started.
    #[serde(default)]
    pub listening: Vec<SocketAddr>,
    /// Whether this device advertises itself and looks for others on the LAN.
    #[serde(default)]
    pub discovery: bool,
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
    /// Whether the device is heard on the local network right now.
    #[serde(default)]
    pub online: bool,
    /// The addresses it advertises, best first for this machine; empty when offline.
    #[serde(default)]
    pub addrs: Vec<SocketAddr>,
    /// When it was last heard, in seconds since the Unix epoch.
    #[serde(default)]
    pub last_seen: Option<u64>,
}

/// `POST /v1/debug/trust`: trust a device by its full ID, without pairing.
///
/// A manual method kept for testing and for setups where pairing cannot run: typing the full
/// 64-character ID on both devices is safe, only clumsy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustRequest {
    /// The full device ID.
    pub id: DeviceId,
    /// The name to show for it.
    pub name: String,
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
    /// The request body is missing or malformed.
    InvalidRequest,
    /// The device is paired but cannot be reached on the network.
    DeviceUnreachable,
    /// The device is not paired, or the other side does not trust this one.
    DeviceNotPaired,
    /// No pairing window is open on the other device, or it already served a connection.
    PairingWindowClosed,
    /// The pairing code or proof did not match, or a user did not confirm it.
    PairingCodeMismatch,
    /// The receiver declined the transfer.
    TransferRejected,
    /// The transfer stopped before every file was verified and saved.
    TransferIncomplete,
    /// A received block did not match its hash.
    BlockHashMismatch,
    /// A received file did not match its hash.
    FileHashMismatch,
    /// A path is not allowed (outside the download folder, or malformed).
    PathNotAllowed,
    /// The receiver's disk is full.
    DiskFull,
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

/// Body of `POST /v1/transfers`: send one file to a paired device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendRequest {
    /// The receiving device.
    pub device: DeviceId,
    /// Absolute path of the file to send, on this machine.
    pub path: PathBuf,
}

/// Which way a transfer goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// From this device.
    Send,
    /// To this device.
    Receive,
}

/// Where a transfer is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferState {
    /// Reaching the other device and agreeing on the offer.
    Connecting,
    /// Blocks are moving.
    Running,
    /// Every file was verified and saved by the receiver.
    Committed,
    /// It stopped; see `error`.
    Failed,
}

impl TransferState {
    /// Whether the transfer has ended, well or not.
    pub fn is_final(self) -> bool {
        matches!(self, Self::Committed | Self::Failed)
    }
}

/// A transfer, as `GET /v1/transfers/{id}` and the event stream report it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferInfo {
    /// The daemon's ID for this transfer.
    pub id: String,
    /// Send or receive.
    pub direction: Direction,
    /// The other device.
    pub device: DeviceId,
    /// File name as offered.
    pub name: String,
    /// Bytes in the transfer.
    pub size: u64,
    /// Bytes moved so far.
    pub bytes: u64,
    /// Where it is.
    pub state: TransferState,
    /// Where a received file was saved, once committed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_to: Option<PathBuf>,
    /// Why it failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiError>,
}

/// Body of `GET /v1/transfers`, newest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferList {
    /// Transfers since the daemon started.
    pub transfers: Vec<TransferInfo>,
}

/// Body of `POST /v1/pairing`: open a pairing window for 2 minutes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingRequest {
    /// Also show a QR pairing link (protocol §4.1).
    #[serde(default)]
    pub qr: bool,
}

/// Where pairing is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairingState {
    /// No window is open.
    Closed,
    /// A window is open, waiting for a device to connect or to be chosen.
    Open,
    /// Exchanging keys with a device.
    Connecting,
    /// Both screens show `code`; waiting for both users to confirm.
    Comparing,
    /// Done: `peer` is now a paired device. The window is closed.
    Paired,
    /// It failed; see `error`. The window is closed.
    Failed,
}

/// A device in a pairing: the other side, or one advertising an open window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingPeer {
    /// Its device ID (proven only once connected).
    pub id: DeviceId,
    /// Its name, as it advertises it.
    pub name: String,
    /// Where it was heard, best first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addrs: Vec<SocketAddr>,
}

/// Body of `GET /v1/pairing` and of `pairing` events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingInfo {
    /// Where pairing is.
    pub state: PairingState,
    /// When the window closes, seconds since the Unix epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// The QR pairing link, when the window was opened with `qr`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qr_uri: Option<String>,
    /// The device being paired with, once connected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<PairingPeer>,
    /// The 6-digit code to compare, as `123 456`, while comparing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Why it failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiError>,
    /// Devices on the LAN with a pairing window open right now (only in `GET`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nearby: Vec<PairingPeer>,
}

/// Body of `POST /v1/pairing/connect`: pair with a nearby device, or through a QR link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairConnectRequest {
    /// A device from `nearby` (code comparison).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<DeviceId>,
    /// A `zarpa://pair?…` link from the other device's QR code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
}

/// Body of `POST /v1/pairing/confirm`: whether this device shows the same code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairConfirmRequest {
    /// The codes match.
    pub accepted: bool,
}

/// Body of `PATCH /v1/devices/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenameRequest {
    /// The new name to show for the device on this one.
    pub name: String,
}

/// One message on the `GET /v1/events` Server-Sent Events stream. The SSE `event` field is the
/// `type`; `data` is this value as JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    /// A transfer started, progressed or ended.
    Transfer {
        /// Its current state.
        transfer: TransferInfo,
    },
    /// Pairing changed state.
    Pairing {
        /// Its current state (without `nearby`).
        pairing: PairingInfo,
    },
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
            listening: vec!["192.168.0.50:4000".parse().unwrap()],
            discovery: true,
        };
        let json = serde_json::to_string(&info).unwrap();
        assert!(json.contains(r#""secret_store":"os_keyring""#), "{json}");
        assert!(
            json.contains(r#""listening":["192.168.0.50:4000"]"#),
            "{json}"
        );
        assert_eq!(serde_json::from_str::<SelfInfo>(&json).unwrap(), info);
    }

    #[test]
    fn device_info_from_step_1_still_parses_as_offline() {
        let old = r#"{"id":"0101010101010101010101010101010101010101010101010101010101010101","name":"Phone","paired_at":5}"#;
        let info: DeviceInfo = serde_json::from_str(old).unwrap();
        assert!(!info.online && info.addrs.is_empty() && info.last_seen.is_none());
    }
}
