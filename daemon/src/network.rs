// SPDX-License-Identifier: Apache-2.0
//! The daemon's network side: the QUIC endpoint and LAN discovery.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use tokio::task::JoinHandle;
use zarpa_core::discovery::{Discovery, DiscoveryOptions, Presence};
use zarpa_core::transport::{BindScope, IrohTransport, Transport};
use zarpa_core::DeviceId;

use crate::error::StartError;
use crate::state::Daemon;
use crate::transfers::handle_incoming;

/// The endpoint, discovery and the task that accepts connections.
#[derive(Debug)]
pub struct Network {
    transport: IrohTransport,
    discovery: Option<Discovery>,
    known: Mutex<HashMap<DeviceId, Vec<SocketAddr>>>,
    accept_task: JoinHandle<()>,
}

impl Drop for Network {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

impl Network {
    /// Binds the endpoint on the LAN, starts discovery if the config enables it, and receives
    /// transfers from trusted devices.
    pub async fn start(daemon: &Arc<Daemon>, scope: BindScope) -> Result<Self, StartError> {
        let net = |e: &dyn std::fmt::Display| StartError::Network(e.to_string());
        let transport = IrohTransport::bind(daemon.identity.secret(), daemon.trust_policy(), scope)
            .await
            .map_err(|e| net(&e))?;
        let settings = daemon.config.network;
        let discovery = if settings.discovery {
            let options = DiscoveryOptions {
                exclude_virtual: settings.exclude_virtual_interfaces,
            };
            Some(
                Discovery::start(&transport, options)
                    .await
                    .map_err(|e| net(&e))?,
            )
        } else {
            None
        };
        transport.set_pairing_gate({
            let daemon = Arc::downgrade(daemon);
            Arc::new(move |conn| crate::pairing::offer(&daemon, conn))
        });
        // Nothing to hide yet, but a stale advertisement from a crash must not linger.
        transport.advertise(zarpa_core::pairing::ADVERTISEMENT_CLOSED);
        let accept_task = tokio::spawn({
            let transport = transport.clone();
            // Weak: the daemon owns this task through `Network`.
            let daemon = Arc::downgrade(daemon);
            async move {
                while let Ok(conn) = transport.accept().await {
                    tokio::spawn(handle_incoming(daemon.clone(), conn));
                }
            }
        });
        Ok(Self {
            transport,
            discovery,
            known: Mutex::new(HashMap::new()),
            accept_task,
        })
    }

    /// The endpoint, for outgoing connections.
    pub fn transport(&self) -> &IrohTransport {
        &self.transport
    }

    /// The sockets the endpoint listens on.
    pub fn listening(&self) -> Vec<SocketAddr> {
        self.transport.local_addrs()
    }

    /// Whether discovery runs.
    pub fn discovery_enabled(&self) -> bool {
        self.discovery.is_some()
    }

    /// Devices heard on the LAN, trusted or not. Callers filter by the trust list.
    pub fn heard(&self) -> HashMap<DeviceId, Presence> {
        self.discovery
            .as_ref()
            .map(Discovery::devices)
            .unwrap_or_default()
    }

    /// Records addresses for a device learned other than by discovery (by tests now, by
    /// pairing in M1 step 4). Discovery wins when it has heard the device.
    pub fn remember_addrs(&self, id: DeviceId, addrs: Vec<SocketAddr>) {
        self.known
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, addrs);
    }

    /// Where to reach `id`: what discovery heard, else what was remembered.
    pub fn addrs_for(&self, id: &DeviceId) -> Vec<SocketAddr> {
        if let Some(p) = self.heard().get(id) {
            return p.addrs.clone();
        }
        self.known
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .cloned()
            .unwrap_or_default()
    }

    /// Closes the endpoint.
    pub async fn shutdown(&self) {
        self.transport.shutdown().await;
    }
}

/// Starts the network and attaches it to `daemon`.
pub async fn start(daemon: &Arc<Daemon>, scope: BindScope) -> Result<(), StartError> {
    let network = Network::start(daemon, scope).await?;
    daemon.attach_network(network);
    Ok(())
}
