// SPDX-License-Identifier: Apache-2.0
//! `zarpad`, the Zarpa daemon. It owns all logic and serves the local API to thin clients
//! (CLI, GUI, shell extensions, MCP server); see ADR-0002 and design spec §4.

pub mod api;
pub mod config;
pub mod error;
pub mod network;
pub mod pairing;
pub mod secret;
pub mod server;
pub mod state;
pub mod transfers;

pub use error::StartError;
pub use secret::StoreChoice;
pub use state::Daemon;
