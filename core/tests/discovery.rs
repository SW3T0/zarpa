// SPDX-License-Identifier: Apache-2.0
//! Two endpoints on this machine find each other over mDNS and connect with what they heard.
//!
//! Needs multicast on a real interface, which CI runners may not have: run with
//! `cargo test -p zarpa-core --test discovery -- --ignored`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use zarpa_core::discovery::{Discovery, DiscoveryOptions};
use zarpa_core::transport::{
    BindScope, Connection, IrohTransport, PeerAddr, Transport, TrustPolicy,
};
use zarpa_core::{DeviceId, Identity};

fn trusting(id: DeviceId) -> Arc<dyn TrustPolicy> {
    Arc::new(move |other: &DeviceId| *other == id)
}

async fn wait_for(d: &Discovery, id: DeviceId) -> Vec<std::net::SocketAddr> {
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let Some(p) = d.devices().get(&id) {
                return p.addrs.clone();
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("not discovered within 15 s")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs mDNS multicast on a network interface"]
async fn two_endpoints_discover_each_other_and_connect() {
    let (a_id, b_id) = (Identity::generate(), Identity::generate());
    let a = IrohTransport::bind(a_id.secret(), trusting(b_id.id()), BindScope::Lan)
        .await
        .unwrap();
    let b = IrohTransport::bind(b_id.secret(), trusting(a_id.id()), BindScope::Lan)
        .await
        .unwrap();
    let da = Discovery::start(&a, DiscoveryOptions::default())
        .await
        .unwrap();
    let db = Discovery::start(&b, DiscoveryOptions::default())
        .await
        .unwrap();

    let b_addrs = wait_for(&da, b_id.id()).await;
    let a_addrs = wait_for(&db, a_id.id()).await;
    assert!(!b_addrs.is_empty() && !a_addrs.is_empty());
    assert!(
        !da.devices().contains_key(&a_id.id()),
        "a device must not list itself"
    );

    let to_b = PeerAddr {
        id: b_id.id(),
        direct: b_addrs,
    };
    let (ca, cb) = tokio::join!(a.connect(&to_b), b.accept());
    assert_eq!(ca.unwrap().remote_id(), b_id.id());
    assert_eq!(cb.unwrap().remote_id(), a_id.id());
}
