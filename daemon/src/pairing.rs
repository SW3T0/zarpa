// SPDX-License-Identifier: Apache-2.0
//! The pairing window and the one session it allows (protocol §4, ADR-0007).
//!
//! A window is opened by a person through the API, lasts at most 2 minutes and serves one
//! session: either a device that dials this one, or a device this one dials. It closes on
//! success, on cancel, on expiry and on any failure. Only while it is open does mDNS carry this
//! device's name and the `pairing=1` flag.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::{broadcast, oneshot};
use tokio::task::JoinHandle;
use zarpa_core::api::{
    ApiError, ErrorCode, Event, PairConnectRequest, PairingInfo, PairingPeer, PairingState,
};
use zarpa_core::discovery::{local_nets, reachable_addrs};
use zarpa_core::pairing::{
    advertisement, format_code, initiate_code, initiate_qr, respond, Comparison, Paired,
    PairingError, QrInvite, ADVERTISEMENT_CLOSED, WINDOW,
};
use zarpa_core::transport::{Connection, IrohConn, PeerAddr};
use zarpa_core::DeviceId;

use crate::state::Daemon;

/// The pairing state shared by the API, the transport's gate and the session task.
#[derive(Debug)]
pub struct Pairing {
    inner: Mutex<Inner>,
    events: broadcast::Sender<Event>,
}

#[derive(Debug)]
struct Inner {
    info: PairingInfo,
    /// Bumped on every new window, so late results of an old one are ignored.
    generation: u64,
    deadline: Option<Instant>,
    qr_secret: Option<[u8; 16]>,
    confirm: Option<oneshot::Sender<bool>>,
    session: Option<JoinHandle<()>>,
    timer: Option<JoinHandle<()>>,
}

fn closed_info() -> PairingInfo {
    PairingInfo {
        state: PairingState::Closed,
        expires_at: None,
        qr_uri: None,
        peer: None,
        code: None,
        error: None,
        nearby: Vec::new(),
    }
}

impl Pairing {
    /// No window open; changes are reported on `events`.
    pub fn new(events: broadcast::Sender<Event>) -> Self {
        Self {
            inner: Mutex::new(Inner {
                info: closed_info(),
                generation: 0,
                deadline: None,
                qr_secret: None,
                confirm: None,
                session: None,
                timer: None,
            }),
            events,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn publish(&self, info: &PairingInfo) {
        let _ = self.events.send(Event::Pairing {
            pairing: info.clone(),
        });
    }

    /// The current state, without `nearby`.
    pub fn info(&self) -> PairingInfo {
        self.lock().info.clone()
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn api(code: ErrorCode, message: &str) -> ApiError {
    ApiError::new(code, message)
}

/// The state plus the devices nearby that advertise an open window.
pub fn info(daemon: &Daemon) -> PairingInfo {
    let mut info = daemon.pairing.info();
    if let Some(network) = daemon.network() {
        let mut nearby: Vec<PairingPeer> = network
            .heard()
            .into_iter()
            .filter_map(|(id, p)| {
                p.pairing.map(|name| PairingPeer {
                    id,
                    name,
                    addrs: p.addrs,
                })
            })
            .collect();
        nearby.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
        info.nearby = nearby;
    }
    info
}

/// Opens a fresh window (closing any earlier one), advertises it, and returns its state.
pub fn open(daemon: &Arc<Daemon>, qr: bool) -> Result<PairingInfo, ApiError> {
    open_for(daemon, qr, WINDOW)
}

/// [`open`] with another window length, for tests of expiry.
pub fn open_for(
    daemon: &Arc<Daemon>,
    qr: bool,
    length: std::time::Duration,
) -> Result<PairingInfo, ApiError> {
    let network = daemon
        .network()
        .ok_or_else(|| api(ErrorCode::Internal, "the network is not started"))?;
    let invite = qr.then(|| {
        let addrs = reachable_addrs(
            &network.listening(),
            &local_nets(),
            daemon.config.network.exclude_virtual_interfaces,
        );
        QrInvite::new(daemon.identity.id(), addrs)
    });
    let info = {
        let mut inner = daemon.pairing.lock();
        stop_tasks(&mut inner);
        inner.generation += 1;
        let generation = inner.generation;
        inner.deadline = Some(Instant::now() + length);
        inner.qr_secret = invite.as_ref().map(|i| i.secret);
        inner.info = PairingInfo {
            state: PairingState::Open,
            expires_at: Some(unix_now() + length.as_secs()),
            qr_uri: invite.as_ref().map(QrInvite::to_uri),
            ..closed_info()
        };
        let weak = Arc::downgrade(daemon);
        inner.timer = Some(tokio::spawn(async move {
            tokio::time::sleep(length).await;
            if let Some(d) = weak.upgrade() {
                let err = api(ErrorCode::PairingWindowClosed, "the pairing window expired");
                end(&d, generation, Err(err), None);
            }
        }));
        inner.info.clone()
    };
    network
        .transport()
        .advertise(&advertisement(&daemon.config.name));
    daemon.pairing.publish(&info);
    Ok(info)
}

/// Closes the window and stops any session in it.
pub fn close(daemon: &Daemon) -> PairingInfo {
    let info = {
        let mut inner = daemon.pairing.lock();
        stop_tasks(&mut inner);
        inner.generation += 1;
        inner.deadline = None;
        inner.qr_secret = None;
        inner.info = closed_info();
        inner.info.clone()
    };
    unadvertise(daemon);
    daemon.pairing.publish(&info);
    info
}

fn stop_tasks(inner: &mut Inner) {
    inner.confirm = None;
    if let Some(task) = inner.session.take() {
        task.abort();
    }
    if let Some(timer) = inner.timer.take() {
        timer.abort();
    }
}

fn unadvertise(daemon: &Daemon) {
    if let Some(network) = daemon.network() {
        network.transport().advertise(ADVERTISEMENT_CLOSED);
    }
}

/// Claims the open window for a session with `peer`. Fails if no window is open or it is
/// already serving a session.
fn claim(daemon: &Daemon, peer: PairingPeer) -> Option<u64> {
    let mut inner = daemon.pairing.lock();
    let open = inner.info.state == PairingState::Open
        && inner.deadline.is_some_and(|d| Instant::now() < d);
    if !open {
        return None;
    }
    inner.info.state = PairingState::Connecting;
    inner.info.peer = Some(peer);
    let info = inner.info.clone();
    let generation = inner.generation;
    drop(inner);
    daemon.pairing.publish(&info);
    Some(generation)
}

/// The transport's gate: takes a pairing connection if the window is open and free.
pub fn offer(daemon: &Weak<Daemon>, conn: IrohConn) -> Result<(), IrohConn> {
    let Some(d) = daemon.upgrade() else {
        return Err(conn);
    };
    let peer = PairingPeer {
        id: conn.remote_id(),
        name: String::new(),
        addrs: Vec::new(),
    };
    let Some(generation) = claim(&d, peer) else {
        return Err(conn);
    };
    let weak = daemon.clone();
    let (local, name, secret) = (
        d.identity.id(),
        d.config.name.clone(),
        d.pairing.lock().qr_secret,
    );
    let task = tokio::spawn(async move {
        let ask = asker(weak.clone(), generation);
        let result = respond(&conn, local, &name, secret, ask).await;
        if let Some(d) = weak.upgrade() {
            end(&d, generation, result.map_err(to_api), None);
        }
    });
    d.pairing.lock().session = Some(task);
    Ok(())
}

/// Starts pairing with a nearby device (code comparison) or through a QR link.
pub fn connect(daemon: &Arc<Daemon>, req: PairConnectRequest) -> Result<PairingInfo, ApiError> {
    let network = daemon
        .network()
        .ok_or_else(|| api(ErrorCode::Internal, "the network is not started"))?;
    let (to, invite, name) = match (req.device, req.uri) {
        (Some(_), Some(_)) | (None, None) => {
            return Err(api(
                ErrorCode::InvalidRequest,
                "give either \"device\" or \"uri\"",
            ))
        }
        (None, Some(uri)) => {
            let invite = QrInvite::parse(&uri)
                .map_err(|e| api(ErrorCode::InvalidRequest, &e.to_string()))?;
            let to = PeerAddr {
                id: invite.id,
                direct: invite.addrs.clone(),
            };
            (to, Some(invite), String::new())
        }
        (Some(id), None) => {
            // Heard advertising a window, or (without mDNS) an address known another way; the
            // name then arrives in the exchange.
            let heard = network.heard().get(&id).cloned();
            let (name, addrs) = match heard {
                Some(p) if p.pairing.is_some() => (p.pairing.unwrap_or_default(), p.addrs),
                _ => (String::new(), network.addrs_for(&id)),
            };
            if addrs.is_empty() {
                return Err(api(
                    ErrorCode::DeviceUnreachable,
                    "that device has no pairing window open on this network; run `zarpa pair` on it",
                ));
            }
            (PeerAddr { id, direct: addrs }, None, name)
        }
    };
    if to.id == daemon.identity.id() {
        return Err(api(ErrorCode::InvalidRequest, "that is this device"));
    }
    let peer = PairingPeer {
        id: to.id,
        name,
        addrs: to.direct.clone(),
    };
    let generation = claim(daemon, peer).ok_or_else(|| {
        api(
            ErrorCode::PairingWindowClosed,
            "no pairing window is open here, or it is busy; open one with `zarpa pair`",
        )
    })?;
    let transport = network.transport().clone();
    let weak = Arc::downgrade(daemon);
    let (local, my_name) = (daemon.identity.id(), daemon.config.name.clone());
    let task = tokio::spawn(async move {
        let result = async {
            let conn = transport.connect_pair(&to).await?;
            let outcome = match &invite {
                Some(invite) => initiate_qr(&conn, local, &my_name, invite).await,
                None => {
                    initiate_code(&conn, local, &my_name, asker(weak.clone(), generation)).await
                }
            };
            match outcome {
                Err(_) if conn.refused_no_window() => Err(PairingError::WindowClosed),
                other => other,
            }
        }
        .await;
        if let Some(d) = weak.upgrade() {
            end(&d, generation, result.map_err(to_api), Some(to.direct));
        }
    });
    let info = {
        let mut inner = daemon.pairing.lock();
        inner.session = Some(task);
        inner.info.clone()
    };
    Ok(info)
}

/// Answers the code comparison for this device.
pub fn confirm(daemon: &Daemon, accepted: bool) -> Result<PairingInfo, ApiError> {
    let mut inner = daemon.pairing.lock();
    let Some(tx) = inner.confirm.take() else {
        return Err(api(
            ErrorCode::InvalidRequest,
            "there is no pairing code waiting for confirmation",
        ));
    };
    let _ = tx.send(accepted);
    Ok(inner.info.clone())
}

/// What the core calls to show the code: records it and waits for [`confirm`].
fn asker(
    daemon: Weak<Daemon>,
    generation: u64,
) -> impl FnOnce(Comparison) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>> {
    move |cmp: Comparison| {
        let (tx, rx) = oneshot::channel();
        if let Some(d) = daemon.upgrade() {
            let mut inner = d.pairing.lock();
            if inner.generation == generation {
                inner.confirm = Some(tx);
                inner.info.state = PairingState::Comparing;
                inner.info.code = Some(format_code(cmp.code));
                let addrs = inner.info.peer.take().map(|p| p.addrs).unwrap_or_default();
                inner.info.peer = Some(PairingPeer {
                    id: cmp.peer.id,
                    name: cmp.peer.name,
                    addrs,
                });
                let info = inner.info.clone();
                drop(inner);
                d.pairing.publish(&info);
            }
        }
        Box::pin(async move { rx.await.unwrap_or(false) })
    }
}

fn to_api(e: PairingError) -> ApiError {
    ApiError::new(e.code(), e.to_string())
}

/// Ends the session of window `generation`: on success the peer becomes trusted. The window
/// closes either way.
fn end(
    daemon: &Daemon,
    generation: u64,
    result: Result<Paired, ApiError>,
    addrs: Option<Vec<SocketAddr>>,
) {
    let mut inner = daemon.pairing.lock();
    // A late result from a window that was closed or replaced must not pair anything.
    if inner.generation != generation || !is_running(inner.info.state) {
        return;
    }
    let result = result.and_then(|peer| {
        daemon
            .trust()
            .trust(peer.id, &peer.name, unix_now())
            .map_err(|e| {
                api(
                    ErrorCode::Internal,
                    &format!("cannot save the trust list: {e}"),
                )
            })?;
        if let (Some(network), Some(addrs)) = (daemon.network(), addrs) {
            network.remember_addrs(peer.id, addrs);
        }
        Ok(peer)
    });
    let info = {
        inner.confirm = None;
        // Stop the session unless it is the one ending here (expiry ends it from the timer).
        if let Some(session) = inner.session.take() {
            if tokio::task::try_id() != Some(session.id()) {
                session.abort();
            }
        }
        if let Some(timer) = inner.timer.take() {
            timer.abort();
        }
        inner.deadline = None;
        inner.qr_secret = None;
        inner.info.code = None;
        inner.info.qr_uri = None;
        inner.info.expires_at = None;
        match result {
            Ok(peer) => {
                inner.info.state = PairingState::Paired;
                let name = daemon
                    .trust()
                    .get(&peer.id)
                    .map(|t| t.name.clone())
                    .unwrap_or(peer.name);
                inner.info.peer = Some(PairingPeer {
                    id: peer.id,
                    name,
                    addrs: Vec::new(),
                });
            }
            Err(error) => {
                inner.info.state = PairingState::Failed;
                inner.info.error = Some(error);
            }
        }
        inner.info.clone()
    };
    drop(inner);
    unadvertise(daemon);
    daemon.pairing.publish(&info);
}

fn is_running(state: PairingState) -> bool {
    matches!(
        state,
        PairingState::Open | PairingState::Connecting | PairingState::Comparing
    )
}

/// The device ID in a `{id}` path segment.
pub fn parse_id(s: &str) -> Result<DeviceId, ApiError> {
    s.parse().map_err(|_| {
        api(
            ErrorCode::InvalidRequest,
            "the device ID must be 64 lowercase hex characters",
        )
    })
}
