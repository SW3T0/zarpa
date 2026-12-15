// SPDX-License-Identifier: Apache-2.0
//! The CLI client against a real daemon serving on a temporary socket.
#![cfg(unix)]
// Test helpers outside `#[test]` functions may unwrap too.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::oneshot;
use zarpa::{Client, ClientError};
use zarpa_core::api::{
    Direction, ErrorCode, Event, PairConnectRequest, PairingInfo, PairingState, SendRequest,
    TransferInfo, TransferList, TransferState, TrustRequest,
};
use zarpa_core::paths::Paths;
use zarpa_core::transport::BindScope;
use zarpa_core::{DeviceId, SecretStore};
use zarpad::{Daemon, StartError, StoreChoice};

fn no_keyring(_: &Paths) -> Result<Box<dyn SecretStore>, String> {
    Err("none in tests".into())
}

struct Running {
    daemon: Arc<Daemon>,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<Result<(), StartError>>,
    _dir: tempfile::TempDir,
}

async fn start() -> Running {
    let dir = tempfile::tempdir().unwrap();
    let daemon =
        Arc::new(Daemon::open(Paths::inside(dir.path()), StoreChoice::File, no_keyring).unwrap());
    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(zarpad::server::serve(Arc::clone(&daemon), async move {
        let _ = stopped.await;
    }));
    for _ in 0..200 {
        if daemon.paths.socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Running {
        daemon,
        stop,
        task,
        _dir: dir,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn status_and_devices_come_from_the_daemon() {
    let r = start().await;
    let client = Client::new(&r.daemon.paths.socket);

    let me = client.self_info().await.unwrap();
    assert_eq!(me.id, r.daemon.identity.id());
    assert_eq!(me.paired_devices, 0);
    assert!(client.devices().await.unwrap().devices.is_empty());

    let peer = DeviceId::from_bytes([7; 32]);
    r.daemon.trust().trust(peer, "Phone", 42).unwrap();
    let list = client.devices().await.unwrap();
    assert_eq!(list.devices.len(), 1);
    assert_eq!(list.devices[0].id, peer);
    assert_eq!(list.devices[0].name, "Phone");
    assert_eq!(client.self_info().await.unwrap().paired_devices, 1);

    r.stop.send(()).unwrap();
    r.task.await.unwrap().unwrap();
    assert!(!r.daemon.paths.socket.exists(), "socket left behind");
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_paths_are_json_not_found() {
    let r = start().await;
    let err = Client::new(&r.daemon.paths.socket)
        .get::<serde_json::Value>("/nope")
        .await
        .unwrap_err();
    assert!(
        matches!(err, ClientError::Api(ref e) if e.code == ErrorCode::NotFound),
        "{err:?}"
    );
    let _ = r.stop.send(());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_daemon_on_the_same_socket_is_refused() {
    let r = start().await;
    let second = zarpad::server::serve(Arc::clone(&r.daemon), async {}).await;
    assert!(matches!(second, Err(StartError::AlreadyRunning)));
    // The first one still answers.
    Client::new(&r.daemon.paths.socket)
        .self_info()
        .await
        .unwrap();
    let _ = r.stop.send(());
}

#[tokio::test(flavor = "multi_thread")]
async fn no_daemon_means_daemon_not_running() {
    let dir = tempfile::tempdir().unwrap();
    let err = Client::new(dir.path().join("zarpad.sock"))
        .self_info()
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::NotRunning(_)));
    assert_eq!(err.to_api().code, ErrorCode::DaemonNotRunning);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_socket_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let r = start().await;
    let mode = std::fs::metadata(&r.daemon.paths.socket)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    let _ = r.stop.send(());
}

#[tokio::test(flavor = "multi_thread")]
async fn debug_trust_adds_a_device_and_rejects_bad_input() {
    let r = start().await;
    let client = Client::new(&r.daemon.paths.socket);
    let peer = DeviceId::from_bytes([9; 32]);

    let added = client
        .debug_trust(&TrustRequest {
            id: peer,
            name: "Laptop".into(),
        })
        .await
        .unwrap();
    assert_eq!((added.id, added.name.as_str()), (peer, "Laptop"));
    assert!(r.daemon.trust().is_trusted(&peer));
    // No network in this test: listed, but offline.
    let listed = client.devices().await.unwrap().devices;
    assert_eq!(listed.len(), 1);
    assert!(!listed[0].online && listed[0].addrs.is_empty());

    let own = TrustRequest {
        id: r.daemon.identity.id(),
        name: "me".into(),
    };
    let err = client.debug_trust(&own).await.unwrap_err();
    assert!(
        matches!(err, ClientError::Api(ref e) if e.code == ErrorCode::InvalidRequest),
        "{err:?}"
    );

    let err = client
        .post::<serde_json::Value>("/debug/trust", &serde_json::json!({"id": "nope"}))
        .await
        .unwrap_err();
    assert!(
        matches!(err, ClientError::Api(ref e) if e.code == ErrorCode::InvalidRequest),
        "{err:?}"
    );
    let _ = r.stop.send(());
}

#[tokio::test(flavor = "multi_thread")]
async fn status_reports_the_network_once_started() {
    let r = start().await;
    let client = Client::new(&r.daemon.paths.socket);
    let before = client.self_info().await.unwrap();
    assert!(before.listening.is_empty() && !before.discovery);

    zarpad::network::start(&r.daemon, BindScope::Loopback)
        .await
        .unwrap();
    let after = client.self_info().await.unwrap();
    assert!(!after.listening.is_empty());
    assert!(after.listening.iter().all(|a| a.ip().is_loopback()));
    let _ = r.stop.send(());
}

/// The step 2 "try it": two daemons trust each other and see each other online. Untrusted
/// devices heard on the LAN are never listed.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs mDNS multicast on a network interface"]
async fn two_trusted_daemons_see_each_other_online() {
    let (a, b) = (start().await, start().await);
    let stranger = start().await;
    for r in [&a, &b, &stranger] {
        zarpad::network::start(&r.daemon, BindScope::Lan)
            .await
            .unwrap();
    }
    let (ca, cb) = (
        Client::new(&a.daemon.paths.socket),
        Client::new(&b.daemon.paths.socket),
    );
    let b_id = b.daemon.identity.id();
    ca.debug_trust(&TrustRequest {
        id: b_id,
        name: "B".into(),
    })
    .await
    .unwrap();
    cb.debug_trust(&TrustRequest {
        id: a.daemon.identity.id(),
        name: "A".into(),
    })
    .await
    .unwrap();

    let online = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let list = ca.devices().await.unwrap().devices;
            if list.iter().any(|d| d.id == b_id && d.online) {
                return list;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .expect("B not online within 15 s");
    assert_eq!(online.len(), 1, "only the trusted device is listed");
    assert!(!online[0].addrs.is_empty());
    for r in [a, b, stranger] {
        let _ = r.stop.send(());
    }
}

/// Two daemons on loopback that trust each other; A knows B's addresses without discovery.
async fn trusted_pair() -> (Running, Running) {
    let (a, b) = (start().await, start().await);
    for r in [&a, &b] {
        zarpad::network::start(&r.daemon, BindScope::Loopback)
            .await
            .unwrap();
    }
    trust(&a, &b, "B").await;
    trust(&b, &a, "A").await;
    let b_addrs = b.daemon.network().unwrap().listening();
    a.daemon
        .network()
        .unwrap()
        .remember_addrs(b.daemon.identity.id(), b_addrs);
    (a, b)
}

async fn trust(on: &Running, other: &Running, name: &str) {
    Client::new(&on.daemon.paths.socket)
        .debug_trust(&TrustRequest {
            id: other.daemon.identity.id(),
            name: name.into(),
        })
        .await
        .unwrap();
}

/// Follows `id` on the event stream until it ends.
async fn wait_final(events: &mut zarpa::client::EventStream, id: &str) -> TransferInfo {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if let Some(Event::Transfer { transfer }) = events.next().await.unwrap() {
                if transfer.id == id && transfer.state.is_final() {
                    return transfer;
                }
            }
        }
    })
    .await
    .expect("transfer did not end within 30 s")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_sent_to_a_paired_daemon_arrives_verified() {
    let (a, b) = trusted_pair().await;
    let (ca, cb) = (
        Client::new(&a.daemon.paths.socket),
        Client::new(&b.daemon.paths.socket),
    );
    let src = tempfile::tempdir().unwrap();
    let file = src.path().join("holiday.mp4");
    let data: Vec<u8> = (0..9 * 1024 * 1024 + 7).map(|i| (i % 253) as u8).collect();
    std::fs::write(&file, &data).unwrap();

    let mut events = ca.events().await.unwrap();
    let mut b_events = cb.events().await.unwrap();
    let started = ca
        .send(&SendRequest {
            device: b.daemon.identity.id(),
            path: file,
        })
        .await
        .unwrap();
    assert_eq!(started.direction, Direction::Send);
    assert_eq!(started.size, data.len() as u64);

    let sent = wait_final(&mut events, &started.id).await;
    assert_eq!(sent.state, TransferState::Committed, "{sent:?}");
    assert_eq!(sent.bytes, sent.size);

    let received = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(Event::Transfer { transfer }) = b_events.next().await.unwrap() {
                if transfer.state.is_final() {
                    return transfer;
                }
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(received.direction, Direction::Receive);
    assert_eq!(received.state, TransferState::Committed, "{received:?}");
    assert_eq!(received.device, a.daemon.identity.id());
    let saved = received.saved_to.clone().unwrap();
    assert_eq!(saved, b.daemon.download_dir().join("holiday.mp4"));
    assert_eq!(std::fs::read(&saved).unwrap(), data);

    let listed: TransferList = cb.get("/transfers").await.unwrap();
    assert_eq!(listed.transfers, vec![received.clone()]);
    let one: TransferInfo = ca.get(&format!("/transfers/{}", sent.id)).await.unwrap();
    assert_eq!(one, sent);
    for r in [a, b] {
        let _ = r.stop.send(());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sends_that_cannot_start_fail_at_once_with_a_code() {
    let (a, b) = trusted_pair().await;
    let ca = Client::new(&a.daemon.paths.socket);
    let src = tempfile::tempdir().unwrap();
    let file = src.path().join("f.txt");
    std::fs::write(&file, "x").unwrap();
    let code = |r: Result<TransferInfo, ClientError>| match r {
        Err(ClientError::Api(e)) => e.code,
        other => panic!("expected an API error, got {other:?}"),
    };

    let stranger = DeviceId::from_bytes([7; 32]);
    let req = |device, path| SendRequest { device, path };
    assert_eq!(
        code(ca.send(&req(stranger, file.clone())).await),
        ErrorCode::DeviceNotPaired
    );
    let b_id = b.daemon.identity.id();
    assert_eq!(
        code(ca.send(&req(b_id, src.path().join("missing"))).await),
        ErrorCode::InvalidRequest
    );
    assert_eq!(
        code(ca.send(&req(b_id, "f.txt".into())).await),
        ErrorCode::InvalidRequest
    );
    assert_eq!(
        code(ca.send(&req(b_id, src.path().to_path_buf())).await),
        ErrorCode::InvalidRequest
    );

    // Paired, but nothing says where it is.
    trust(&a, &start().await, "Gone").await;
    let gone = a
        .daemon
        .trust()
        .list()
        .find(|t| t.name == "Gone")
        .unwrap()
        .id;
    assert_eq!(
        code(ca.send(&req(gone, file)).await),
        ErrorCode::DeviceUnreachable
    );
    let missing = ca.get::<TransferInfo>("/transfers/nope").await;
    assert!(matches!(missing, Err(ClientError::Api(e)) if e.code == ErrorCode::NotFound));
    for r in [a, b] {
        let _ = r.stop.send(());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_does_not_trust_us_is_reported_as_not_paired() {
    let (a, b) = (start().await, start().await);
    for r in [&a, &b] {
        zarpad::network::start(&r.daemon, BindScope::Loopback)
            .await
            .unwrap();
    }
    // Only A trusts B.
    trust(&a, &b, "B").await;
    let b_addrs = b.daemon.network().unwrap().listening();
    a.daemon
        .network()
        .unwrap()
        .remember_addrs(b.daemon.identity.id(), b_addrs);
    let ca = Client::new(&a.daemon.paths.socket);
    let src = tempfile::tempdir().unwrap();
    let file = src.path().join("f.txt");
    std::fs::write(&file, "x").unwrap();

    let mut events = ca.events().await.unwrap();
    let started = ca
        .send(&SendRequest {
            device: b.daemon.identity.id(),
            path: file,
        })
        .await
        .unwrap();
    let ended = wait_final(&mut events, &started.id).await;
    assert_eq!(ended.state, TransferState::Failed);
    assert_eq!(ended.error.unwrap().code, ErrorCode::DeviceNotPaired);
    assert_eq!(
        std::fs::read_dir(b.daemon.download_dir())
            .map(|d| d.count())
            .unwrap_or(0),
        0
    );
    for r in [a, b] {
        let _ = r.stop.send(());
    }
}

/// A daemon with its network on loopback.
async fn start_networked() -> Running {
    let r = start().await;
    zarpad::network::start(&r.daemon, BindScope::Loopback)
        .await
        .unwrap();
    r
}

/// Lets `on` reach `other` without mDNS.
fn learn(on: &Running, other: &Running) {
    let addrs = other.daemon.network().unwrap().listening();
    on.daemon
        .network()
        .unwrap()
        .remember_addrs(other.daemon.identity.id(), addrs);
}

/// Waits on the event stream for a pairing state accepted by `done`.
async fn pairing_until(
    events: &mut zarpa::client::EventStream,
    done: impl Fn(&PairingInfo) -> bool,
) -> PairingInfo {
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let Some(Event::Pairing { pairing }) = events.next().await.unwrap() {
                if done(&pairing) {
                    return pairing;
                }
            }
        }
    })
    .await
    .expect("pairing did not reach the expected state within 15 s")
}

fn ended(p: &PairingInfo) -> bool {
    matches!(p.state, PairingState::Paired | PairingState::Failed)
}

fn comparing(p: &PairingInfo) -> bool {
    p.state == PairingState::Comparing
}

/// The step 4 "try it": pair by comparing codes, send, unpair, send again and read the error.
#[tokio::test(flavor = "multi_thread")]
async fn pairing_by_code_then_send_then_unpair() {
    let (a, b) = (start_networked().await, start_networked().await);
    learn(&a, &b);
    let (ca, cb) = (
        Client::new(&a.daemon.paths.socket),
        Client::new(&b.daemon.paths.socket),
    );
    let (mut ea, mut eb) = (ca.events().await.unwrap(), cb.events().await.unwrap());
    let b_id = b.daemon.identity.id();
    ca.pairing_open(false).await.unwrap();
    cb.pairing_open(false).await.unwrap();
    ca.pairing_connect(&PairConnectRequest {
        device: Some(b_id),
        uri: None,
    })
    .await
    .unwrap();

    let (pa, pb) = (
        pairing_until(&mut ea, comparing).await,
        pairing_until(&mut eb, comparing).await,
    );
    let code = pa.code.clone().unwrap();
    assert_eq!(code.len(), 7, "{code}");
    assert_eq!(
        pb.code.as_deref(),
        Some(code.as_str()),
        "both see the same code"
    );
    assert_eq!(pb.peer.as_ref().unwrap().id, a.daemon.identity.id());
    assert!(
        a.daemon.trust().list().next().is_none(),
        "trusted before confirming"
    );

    ca.pairing_confirm(true).await.unwrap();
    cb.pairing_confirm(true).await.unwrap();
    let (pa, pb) = (
        pairing_until(&mut ea, ended).await,
        pairing_until(&mut eb, ended).await,
    );
    assert_eq!(pa.state, PairingState::Paired, "{pa:?}");
    assert_eq!(pb.state, PairingState::Paired, "{pb:?}");
    assert!(a.daemon.trust().is_trusted(&b_id));
    assert!(b.daemon.trust().is_trusted(&a.daemon.identity.id()));
    // The window is closed now: nothing more can connect.
    assert_eq!(cb.pairing().await.unwrap().state, PairingState::Paired);

    // The end-to-end check CI runs: pair, send several blocks, compare what arrived.
    let src = tempfile::tempdir().unwrap();
    let file = src.path().join("photos.tar");
    let data: Vec<u8> = (0..5 * 1024 * 1024 + 13)
        .map(|i| (i * 7 % 251) as u8)
        .collect();
    std::fs::write(&file, &data).unwrap();
    let started = ca
        .send(&SendRequest {
            device: b_id,
            path: file.clone(),
        })
        .await
        .unwrap();
    let sent = wait_final(&mut ea, &started.id).await;
    assert_eq!(sent.state, TransferState::Committed, "{sent:?}");
    let received = std::fs::read(b.daemon.paths.downloads.join("photos.tar")).unwrap();
    assert!(
        received == data,
        "the received file differs from the original"
    );

    let renamed = ca.rename(&b_id, "Desk PC").await.unwrap();
    assert_eq!(renamed.name, "Desk PC");
    ca.unpair(&b_id).await.unwrap();
    let again = ca
        .send(&SendRequest {
            device: b_id,
            path: file,
        })
        .await;
    assert!(matches!(again, Err(ClientError::Api(e)) if e.code == ErrorCode::DeviceNotPaired));
    let twice = ca.unpair(&b_id).await;
    assert!(matches!(twice, Err(ClientError::Api(e)) if e.code == ErrorCode::DeviceNotPaired));
    for r in [a, b] {
        let _ = r.stop.send(());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_code_rejected_on_one_side_pairs_nobody() {
    let (a, b) = (start_networked().await, start_networked().await);
    learn(&a, &b);
    let (ca, cb) = (
        Client::new(&a.daemon.paths.socket),
        Client::new(&b.daemon.paths.socket),
    );
    let (mut ea, mut eb) = (ca.events().await.unwrap(), cb.events().await.unwrap());
    ca.pairing_open(false).await.unwrap();
    cb.pairing_open(false).await.unwrap();
    ca.pairing_connect(&PairConnectRequest {
        device: Some(b.daemon.identity.id()),
        uri: None,
    })
    .await
    .unwrap();
    pairing_until(&mut eb, comparing).await;
    // B says the codes differ; A never answers, and still learns at once.
    cb.pairing_confirm(false).await.unwrap();
    let (pa, pb) = (
        pairing_until(&mut ea, ended).await,
        pairing_until(&mut eb, ended).await,
    );
    for p in [&pa, &pb] {
        assert_eq!(p.state, PairingState::Failed, "{p:?}");
        assert_eq!(
            p.error.as_ref().unwrap().code,
            ErrorCode::PairingCodeMismatch
        );
    }
    assert!(a.daemon.trust().list().next().is_none());
    assert!(b.daemon.trust().list().next().is_none());
    for r in [a, b] {
        let _ = r.stop.send(());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn pairing_by_qr_link_needs_the_current_secret() {
    let (a, b) = (start_networked().await, start_networked().await);
    let (ca, cb) = (
        Client::new(&a.daemon.paths.socket),
        Client::new(&b.daemon.paths.socket),
    );
    let (mut ea, mut eb) = (ca.events().await.unwrap(), cb.events().await.unwrap());

    // A stale link (from an earlier window) is refused, and closes B's window.
    let stale = cb.pairing_open(true).await.unwrap().qr_uri.unwrap();
    let uri = cb.pairing_open(true).await.unwrap().qr_uri.unwrap();
    assert_ne!(stale, uri);
    ca.pairing_open(false).await.unwrap();
    ca.pairing_connect(&PairConnectRequest {
        device: None,
        uri: Some(stale),
    })
    .await
    .unwrap();
    let (pa, pb) = (
        pairing_until(&mut ea, ended).await,
        pairing_until(&mut eb, ended).await,
    );
    assert_eq!(pa.error.unwrap().code, ErrorCode::PairingCodeMismatch);
    assert_eq!(pb.error.unwrap().code, ErrorCode::PairingCodeMismatch);

    // The current link pairs without comparing codes.
    let uri = cb.pairing_open(true).await.unwrap().qr_uri.unwrap();
    ca.pairing_open(false).await.unwrap();
    ca.pairing_connect(&PairConnectRequest {
        device: None,
        uri: Some(uri),
    })
    .await
    .unwrap();
    let (pa, pb) = (
        pairing_until(&mut ea, ended).await,
        pairing_until(&mut eb, ended).await,
    );
    assert_eq!(pa.state, PairingState::Paired, "{pa:?}");
    assert_eq!(pb.state, PairingState::Paired, "{pb:?}");
    assert!(a.daemon.trust().is_trusted(&b.daemon.identity.id()));
    for r in [a, b] {
        let _ = r.stop.send(());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn windows_serve_one_session_and_expire() {
    let (a, b, c) = (
        start_networked().await,
        start_networked().await,
        start_networked().await,
    );
    learn(&a, &b);
    learn(&c, &b);
    let (ca, cb, cc) = (
        Client::new(&a.daemon.paths.socket),
        Client::new(&b.daemon.paths.socket),
        Client::new(&c.daemon.paths.socket),
    );
    let (mut eb, mut ec) = (cb.events().await.unwrap(), cc.events().await.unwrap());
    let b_id = b.daemon.identity.id();
    let to_b = PairConnectRequest {
        device: Some(b_id),
        uri: None,
    };

    // No window on B: A is told so.
    let mut ea = ca.events().await.unwrap();
    ca.pairing_open(false).await.unwrap();
    ca.pairing_connect(&to_b).await.unwrap();
    let pa = pairing_until(&mut ea, ended).await;
    assert_eq!(pa.error.unwrap().code, ErrorCode::PairingWindowClosed);

    // B's window takes A; C, arriving second, is refused.
    cb.pairing_open(false).await.unwrap();
    ca.pairing_open(false).await.unwrap();
    ca.pairing_connect(&to_b).await.unwrap();
    pairing_until(&mut eb, comparing).await;
    cc.pairing_open(false).await.unwrap();
    cc.pairing_connect(&to_b).await.unwrap();
    let pc = pairing_until(&mut ec, ended).await;
    assert_eq!(pc.error.unwrap().code, ErrorCode::PairingWindowClosed);

    // Connecting needs a window here too.
    cb.pairing_close().await.unwrap();
    let closed = cc.pairing_connect(&to_b).await;
    assert!(matches!(closed, Err(ClientError::Api(e)) if e.code == ErrorCode::PairingWindowClosed));

    // A window expires on its own, and its session ends with it.
    zarpad::pairing::open_for(&b.daemon, false, Duration::from_millis(300)).unwrap();
    let pb = pairing_until(&mut eb, ended).await;
    assert_eq!(pb.error.unwrap().code, ErrorCode::PairingWindowClosed);
    assert!(b.daemon.trust().list().next().is_none());
    for r in [a, b, c] {
        let _ = r.stop.send(());
    }
}
