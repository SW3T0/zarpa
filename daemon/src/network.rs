// SPDX-License-Identifier: Apache-2.0
//! The daemon's network side: the QUIC endpoint and LAN discovery.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::task::JoinHandle;
use zarpa_core::discovery::{Discovery, DiscoveryOptions, Presence};
use zarpa_core::transport::{BindScope, IrohTransport, Transport};
use zarpa_core::DeviceId;

use crate::error::StartError;
use crate::state::Daemon;

/// The endpoint, discovery and the task that accepts connections.
#[derive(Debug)]
pub struct Network {
    transport: IrohTransport,
    discovery: Option<Discovery>,
    accept_task: JoinHandle<()>,
}

impl Drop for Network {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

impl Network {
    /// Binds the endpoint on the LAN and, if enabled in the config, starts discovery.
    pub async fn start(daemon: &Daemon, scope: BindScope) -> Result<Self, StartError> {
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
        // Nothing runs over a connection yet (transfers arrive in M1 step 3): accept and drop,
        // so that trusted devices can already check they reach each other.
        let accept_task = tokio::spawn({
            let transport = transport.clone();
            async move { while transport.accept().await.is_ok() {} }
        });
        Ok(Self {
            transport,
            discovery,
            accept_task,
        })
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
