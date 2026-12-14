// SPDX-License-Identifier: Apache-2.0
//! The CLI client against a real daemon serving on a temporary socket.
#![cfg(unix)]
// Test helpers outside `#[test]` functions may unwrap too.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::oneshot;
use zarpa::{Client, ClientError};
use zarpa_core::api::ErrorCode;
use zarpa_core::paths::Paths;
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
