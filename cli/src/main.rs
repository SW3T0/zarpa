// SPDX-License-Identifier: Apache-2.0
//! The `zarpa` command.

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use serde::Serialize;
use zarpa::{output, Client, ClientError};
use zarpa_core::api::{ApiError, ErrorBody, ErrorCode};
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
    /// List your paired devices.
    Devices,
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
    Ok(match args.command {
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
    })
}

fn to_json(value: &impl Serialize) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|e| {
        format!(r#"{{"error":{{"code":"INTERNAL","message":"cannot encode output: {e}"}}}}"#)
    })
}
