// SPDX-License-Identifier: Apache-2.0
//! Client side of the daemon's local API, used by the `zarpa` command.
//!
//! The CLI holds no transfer, crypto or pairing logic (ADR-0002): it only calls the daemon.

pub mod client;
pub mod output;

pub use client::{Client, ClientError};
