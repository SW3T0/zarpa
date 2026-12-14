// SPDX-License-Identifier: Apache-2.0
//! The `zarpad` binary.

use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use zarpa_core::paths::Paths;
use zarpa_core::transport::BindScope;
use zarpad::secret::describe;
use zarpad::state::os_keyring;
use zarpad::{Daemon, StoreChoice};

/// The Zarpa daemon. Run one per user; clients talk to it through its local socket.
///
/// Set ZARPA_HOME to keep the state (and the socket) in another folder, for example to run two
/// daemons on one machine.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// Where to keep the device key. Only used on first run; later runs use the recorded store.
    #[arg(long, value_enum, default_value_t = StoreChoice::Auto)]
    secret_store: StoreChoice,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    match run(args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("zarpad: error [{}]: {e}", code_name(&e));
            ExitCode::FAILURE
        }
    }
}

async fn run(args: Args) -> Result<(), zarpad::StartError> {
    let paths = Paths::from_env().map_err(|e| zarpad::StartError::State(e.to_string()))?;
    let daemon = Arc::new(Daemon::open(paths, args.secret_store, os_keyring)?);
    let bound = zarpad::server::bind(Arc::clone(&daemon)).await?;
    zarpad::network::start(&daemon, BindScope::Lan).await?;
    let trusted = daemon.trust().ids().len();
    eprintln!(
        "zarpad {}: device \"{}\" ({}), key in {}, {trusted} paired",
        env!("CARGO_PKG_VERSION"),
        daemon.config.name,
        daemon.identity.id().short(),
        describe(daemon.secret_store()),
    );
    eprintln!("zarpad: local API on {}", daemon.paths.socket.display());
    if let Some(net) = daemon.network() {
        let discovery = if net.discovery_enabled() { "on" } else { "off" };
        eprintln!(
            "zarpad: network on {:?}, discovery {discovery}",
            net.listening()
        );
    }
    bound.run(shutdown_signal()).await?;
    if let Some(net) = daemon.network() {
        net.shutdown().await;
    }
    eprintln!("zarpad: stopped");
    Ok(())
}

fn code_name(e: &zarpad::StartError) -> String {
    serde_json::to_value(e.code())
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| "INTERNAL".into())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
