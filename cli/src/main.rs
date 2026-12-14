// SPDX-License-Identifier: Apache-2.0
//! The `zarpa` command.

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use serde::Serialize;
use zarpa::{output, Client, ClientError};
use zarpa_core::api::{ApiError, ErrorBody, ErrorCode, TrustRequest};
use zarpa_core::paths::Paths;

/// Send files between your own devices. Talks to the zarpad daemon.
///
/// Set ZARPA_HOME to talk to a daemon started with the same ZARPA_HOME.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// Print JSON instead of text (errors too, as {"error": {"code", "message"}}).
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Show this device and whether the daemon is running.
    Status,
    /// List your paired devices and which of them are online.
    Devices,
    /// Tools for testing; not part of the stable interface.
    #[command(hide = true, subcommand)]
    Debug(Debug),
}

#[derive(Subcommand)]
enum Debug {
    /// Trust a device by its full 64-character ID, without pairing. Run it on both devices.
    Trust {
        /// The other device's full ID (see `zarpa status` on it).
        id: String,
        /// The name to show for it.
        name: String,
    },
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args = Args::parse();
    let result = run(&args).await;
    match result {
        Ok(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            if args.json {
                println!("{}", to_json(&ErrorBody { error: err }));
            } else {
                eprintln!("zarpa: {}", err.message);
            }
            ExitCode::FAILURE
        }
    }
}

async fn run(args: &Args) -> Result<String, ApiError> {
    let paths = Paths::from_env().map_err(|e| ApiError::new(ErrorCode::Internal, e.to_string()))?;
    let client = Client::new(paths.socket);
    let api = |e: ClientError| e.to_api();
    Ok(match &args.command {
        Command::Status => {
            let info = client.self_info().await.map_err(api)?;
            if args.json {
                to_json(&info) + "\n"
            } else {
                output::status(&info)
            }
        }
        Command::Devices => {
            let list = client.devices().await.map_err(api)?;
            if args.json {
                to_json(&list) + "\n"
            } else {
                output::devices(&list)
            }
        }
        Command::Debug(Debug::Trust { id, name }) => {
            let id = id.parse().map_err(|_| {
                ApiError::new(
                    ErrorCode::InvalidRequest,
                    "the device ID must be 64 lowercase hex characters",
                )
            })?;
            let req = TrustRequest {
                id,
                name: name.clone(),
            };
            let device = client.debug_trust(&req).await.map_err(api)?;
            if args.json {
                to_json(&device) + "\n"
            } else {
                format!("Trusted {} ({}).\n", device.name, device.id.short())
            }
        }
    })
}

fn to_json(value: &impl Serialize) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|e| {
        format!(r#"{{"error":{{"code":"INTERNAL","message":"cannot encode output: {e}"}}}}"#)
    })
}
