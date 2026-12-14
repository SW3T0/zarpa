// SPDX-License-Identifier: Apache-2.0
//! Running and finished transfers, and the events clients follow them with.

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use tokio::sync::broadcast;
use zarpa_core::api::{
    ApiError, Direction, ErrorCode, Event, SendRequest, TransferInfo, TransferState,
};
use zarpa_core::transfer::{new_transfer_id, receive, send_file, TransferError};
use zarpa_core::transport::{Connection, IrohConn, PeerAddr, Transport};

use crate::state::Daemon;

/// Finished transfers kept for `GET /v1/transfers` (history arrives in M2).
const KEEP_FINISHED: usize = 200;
/// Events buffered for slow subscribers before they miss some.
const EVENT_BUFFER: usize = 1024;

/// The daemon's transfers since it started.
#[derive(Debug)]
pub struct Transfers {
    list: Mutex<Vec<TransferInfo>>,
    events: broadcast::Sender<Event>,
}

impl Default for Transfers {
    fn default() -> Self {
        Self {
            list: Mutex::new(Vec::new()),
            events: broadcast::channel(EVENT_BUFFER).0,
        }
    }
}

impl Transfers {
    /// Follows every change from now on.
    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.events.subscribe()
    }

    /// One transfer.
    pub fn get(&self, id: &str) -> Option<TransferInfo> {
        self.lock().iter().find(|t| t.id == id).cloned()
    }

    /// Every transfer, newest first.
    pub fn list(&self) -> Vec<TransferInfo> {
        self.lock().iter().rev().cloned().collect()
    }

    fn insert(&self, info: TransferInfo) {
        {
            let mut list = self.lock();
            list.push(info.clone());
            let finished = list.iter().filter(|t| t.state.is_final()).count();
            if finished > KEEP_FINISHED {
                if let Some(oldest) = list.iter().position(|t| t.state.is_final()) {
                    list.remove(oldest);
                }
            }
        }
        self.publish(info);
    }

    fn update(&self, id: &str, change: impl FnOnce(&mut TransferInfo)) {
        let updated = {
            let mut list = self.lock();
            let Some(t) = list.iter_mut().find(|t| t.id == id) else {
                return;
            };
            if t.state.is_final() {
                return;
            }
            change(t);
            t.clone()
        };
        self.publish(updated);
    }

    fn publish(&self, transfer: TransferInfo) {
        // No subscribers is fine.
        let _ = self.events.send(Event::Transfer { transfer });
    }

    fn lock(&self) -> MutexGuard<'_, Vec<TransferInfo>> {
        self.list.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn progress(&self, id: &str, bytes: u64) {
        self.update(id, |t| {
            t.state = TransferState::Running;
            t.bytes = bytes;
        });
    }

    fn fail(&self, id: &str, error: ApiError) {
        self.update(id, |t| {
            t.state = TransferState::Failed;
            t.error = Some(error);
        });
    }
}

/// Starts sending `req.path` to `req.device`. Checks what can be checked at once (paired,
/// online, a readable regular file) and returns the new transfer; the rest runs in the
/// background and is reported through events.
pub fn start_send(daemon: &Arc<Daemon>, req: SendRequest) -> Result<TransferInfo, ApiError> {
    if !daemon.trust().is_trusted(&req.device) {
        return Err(ApiError::new(
            ErrorCode::DeviceNotPaired,
            "that device is not paired with this one",
        ));
    }
    let network = daemon
        .network()
        .ok_or_else(|| ApiError::new(ErrorCode::Internal, "the network is not started"))?;
    if !req.path.is_absolute() {
        return Err(ApiError::new(
            ErrorCode::InvalidRequest,
            "the file path must be absolute",
        ));
    }
    let meta = std::fs::metadata(&req.path).map_err(|e| {
        ApiError::new(
            ErrorCode::InvalidRequest,
            format!("cannot read the file: {e}"),
        )
    })?;
    if !meta.is_file() {
        return Err(ApiError::new(
            ErrorCode::InvalidRequest,
            "only regular files can be sent (folders arrive in a later version)",
        ));
    }
    let name = file_name(&req.path)?;
    let direct = network.addrs_for(&req.device);
    if direct.is_empty() {
        return Err(ApiError::new(
            ErrorCode::DeviceUnreachable,
            "that device is not on the local network right now; check that its daemon runs",
        ));
    }

    let info = TransferInfo {
        id: new_transfer_id(),
        direction: Direction::Send,
        device: req.device,
        name: name.clone(),
        size: meta.len(),
        bytes: 0,
        state: TransferState::Connecting,
        saved_to: None,
        error: None,
    };
    daemon.transfers.insert(info.clone());

    let transport = network.transport().clone();
    let daemon_weak = Arc::downgrade(daemon);
    let id = info.id.clone();
    tokio::spawn(async move {
        let to = PeerAddr {
            id: req.device,
            direct,
        };
        let outcome = match transport.connect(&to).await {
            Ok(conn) => {
                let progress = {
                    let daemon = daemon_weak.clone();
                    let id = id.clone();
                    move |bytes| with(&daemon, |d| d.transfers.progress(&id, bytes))
                };
                let result = send_file(&conn, &req.path, &name, progress).await;
                result.map_err(|e| send_error(&conn, e))
            }
            Err(e) => Err(ApiError::new(
                ErrorCode::DeviceUnreachable,
                format!("cannot reach the device: {e}"),
            )),
        };
        with(&daemon_weak, |d| match outcome {
            Ok(_) => d.transfers.update(&id, |t| {
                t.state = TransferState::Committed;
                t.bytes = t.size;
            }),
            Err(error) => d.transfers.fail(&id, error),
        });
    });
    Ok(info)
}

/// Receives one transfer from a trusted device into the download folder. Offers from paired
/// devices are accepted automatically (protocol §5.2).
pub async fn handle_incoming(daemon: Weak<Daemon>, conn: IrohConn) {
    let Some(dir) = daemon.upgrade().map(|d| d.download_dir()) else {
        return;
    };
    let id = new_transfer_id();
    let device = conn.remote_id();
    let decide = {
        let daemon = daemon.clone();
        let id = id.clone();
        move |offer: &zarpa_core::transfer::Incoming| {
            let name = match offer.files.as_slice() {
                [(name, _)] => name.clone(),
                files => format!("{} files", files.len()),
            };
            with(&daemon, |d| {
                d.transfers.insert(TransferInfo {
                    id,
                    direction: Direction::Receive,
                    device,
                    name,
                    size: offer.total(),
                    bytes: 0,
                    state: TransferState::Running,
                    saved_to: None,
                    error: None,
                })
            });
            true
        }
    };
    let progress = {
        let daemon = daemon.clone();
        let id = id.clone();
        move |bytes| with(&daemon, |d| d.transfers.progress(&id, bytes))
    };
    let outcome = receive(&conn, &dir, decide, progress).await;
    with(&daemon, |d| match outcome {
        Ok(files) => d.transfers.update(&id, |t| {
            t.state = TransferState::Committed;
            t.bytes = t.size;
            t.saved_to = files.first().map(|f| f.path.clone());
        }),
        Err(e) => d
            .transfers
            .fail(&id, ApiError::new(e.code(), e.to_string())),
    });
}

fn with(daemon: &Weak<Daemon>, f: impl FnOnce(&Daemon)) {
    if let Some(d) = daemon.upgrade() {
        f(&d);
    }
}

fn send_error(conn: &IrohConn, e: TransferError) -> ApiError {
    if conn.refused_as_untrusted() {
        return ApiError::new(
            ErrorCode::DeviceNotPaired,
            "the other device does not trust this one; pair them again",
        );
    }
    ApiError::new(e.code(), e.to_string())
}

fn file_name(path: &Path) -> Result<String, ApiError> {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(str::to_owned)
        .ok_or_else(|| {
            ApiError::new(
                ErrorCode::InvalidRequest,
                "the file name must be valid Unicode",
            )
        })
}
