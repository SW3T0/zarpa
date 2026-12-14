// SPDX-License-Identifier: Apache-2.0
//! The CLI client against a real daemon serving on a temporary socket.
#![cfg(unix)]
// Test helpers outside `#[test]` functions may unwrap too.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::oneshot;
use zarpa::{Client, ClientError};
use zarpa_core::api::{ErrorCode, TrustRequest};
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
