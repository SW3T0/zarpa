// SPDX-License-Identifier: Apache-2.0
//! The `zarpa` command.

use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

mod home;
mod pair;

use clap::{CommandFactory, Parser, Subcommand};
use serde::Serialize;
use zarpa::{output, Client, ClientError};
use zarpa_core::api::{
    ApiError, ErrorBody, ErrorCode, Event, SendRequest, TransferInfo, TransferState, TrustRequest,
};
use zarpa_core::paths::Paths;

/// Send files between your own devices. Talks to the zarpad daemon.
///
/// Run `zarpa` alone on a terminal for the home screen. Set ZARPA_HOME to talk to a daemon
/// started with the same ZARPA_HOME.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// Print JSON instead of text (errors too, as {"error": {"code", "message"}}).
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Show this device and whether the daemon is running.
    Status,
    /// List your paired devices and which of them are online.
    Devices,
    /// Send a file to a paired device. Exits 0 only once the other device verified and saved it.
    Send {
        /// The file to send.
        file: PathBuf,
        /// The device: its name, or the start of its ID (see `zarpa devices`).
        device: String,
    },
    /// Pair with another of your devices. Run it on both, then compare the 6-digit code.
    Pair {
        /// Pair with this nearby device (name or start of its ID) instead of choosing from a list.
        #[arg(conflicts_with_all = ["qr", "uri"])]
        device: Option<String>,
        /// Show a pairing link for the other device to open (QR in the phone apps).
        #[arg(long, conflicts_with = "uri")]
        qr: bool,
        /// Pair using a link shown by the other device's `zarpa pair --qr`.
        #[arg(long, value_name = "LINK")]
        uri: Option<String>,
    },
    /// Forget a paired device. It can no longer send to or receive from this one.
    Unpair {
        /// The device: its name, or the start of its ID.
        device: String,
    },
    /// Change the name this device shows for a paired device.
    Rename {
        /// The device: its name, or the start of its ID.
        device: String,
        /// The new name.
        name: String,
    },
    /// Print a shell completion script, e.g. `zarpa completions bash > ~/.local/share/bash-completion/completions/zarpa`.
    Completions {
        /// The shell.
        shell: clap_complete::Shell,
    },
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
    let Some(command) = &args.command else {
        return home_screen(&args).await;
    };
    let result = run(&args, command).await;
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

/// `zarpa` with no subcommand: the home screen on a terminal, otherwise the usage error as
/// before, so scripts and agents never meet a screen.
async fn home_screen(args: &Args) -> ExitCode {
    let terminal = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    if args.json || !terminal {
        Args::command()
            .error(
                clap::error::ErrorKind::MissingSubcommand,
                "a subcommand is required (run `zarpa` alone on a terminal for the home screen)",
            )
            .exit();
    }
    let result = match Paths::from_env() {
        Ok(paths) => home::run(Client::new(paths.socket)).await,
        Err(e) => Err(ApiError::new(ErrorCode::Internal, e.to_string())),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("zarpa: {}", e.message);
            ExitCode::FAILURE
        }
    }
}

async fn run(args: &Args, command: &Command) -> Result<String, ApiError> {
    let paths = Paths::from_env().map_err(|e| ApiError::new(ErrorCode::Internal, e.to_string()))?;
    let client = Client::new(paths.socket);
    let api = |e: ClientError| e.to_api();
    Ok(match command {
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
        Command::Send { file, device } => send(&client, file, device, args.json).await?,
        Command::Pair { device, qr, uri } => {
            let target = match (device, qr, uri) {
                (Some(d), _, _) => pair::Target::Device(d.clone()),
                (_, true, _) => pair::Target::ShowQr,
                (_, _, Some(u)) => pair::Target::Uri(u.clone()),
                _ => pair::Target::Interactive,
            };
            let info = pair::run(&client, target).await?;
            if args.json {
                to_json(&info) + "\n"
            } else {
                let peer = info.peer.map(|p| p.name).unwrap_or_default();
                format!("Paired with {peer}. Send it files with: zarpa send <file> \"{peer}\"\n")
            }
        }
        Command::Unpair { device } => {
            let devices = client.devices().await.map_err(api)?;
            let d = output::find_device(&devices, device)
                .map_err(|m| ApiError::new(ErrorCode::NotFound, m))?;
            client.unpair(&d.id).await.map_err(api)?;
            if args.json {
                "{}\n".to_string()
            } else {
                format!(
                    "Unpaired {}. To use it again, pair again with: zarpa pair\n",
                    d.name
                )
            }
        }
        Command::Rename { device, name } => {
            let devices = client.devices().await.map_err(api)?;
            let d = output::find_device(&devices, device)
                .map_err(|m| ApiError::new(ErrorCode::NotFound, m))?;
            let renamed = client.rename(&d.id, name).await.map_err(api)?;
            if args.json {
                to_json(&renamed) + "\n"
            } else {
                format!("Renamed {} to {}.\n", d.name, renamed.name)
            }
        }
        Command::Completions { shell } => {
            let mut script = Vec::new();
            clap_complete::generate(*shell, &mut Args::command(), "zarpa", &mut script);
            String::from_utf8_lossy(&script).into_owned()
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

async fn send(
    client: &Client,
    file: &PathBuf,
    device: &str,
    json: bool,
) -> Result<String, ApiError> {
    let api = |e: ClientError| e.to_api();
    let path = std::fs::canonicalize(file).map_err(|e| {
        ApiError::new(
            ErrorCode::InvalidRequest,
            format!("cannot open {}: {e}", file.display()),
        )
    })?;
    let devices = client.devices().await.map_err(api)?;
    let target =
        output::find_device(&devices, device).map_err(|m| ApiError::new(ErrorCode::NotFound, m))?;
    let (target_id, target_name) = (target.id, target.name.clone());

    // Subscribe first, so no event of this transfer is missed.
    let mut events = client.events().await.map_err(api)?;
    let started = Instant::now();
    let mut info = client
        .send(&SendRequest {
            device: target_id,
            path,
        })
        .await
        .map_err(api)?;
    let show = !json && std::io::stderr().is_terminal();
    while !info.state.is_final() {
        match events.next().await.map_err(api)? {
            Some(Event::Transfer { transfer }) if transfer.id == info.id => {
                info = transfer;
                if show {
                    draw(&info, started);
                }
            }
            Some(_) => {}
            None => {
                return Err(ApiError::new(
                    ErrorCode::Internal,
                    "zarpad stopped during the transfer",
                ))
            }
        }
    }
    if show {
        eprintln!();
    }
    finish(info, &target_name, started, json)
}

fn draw(info: &TransferInfo, started: Instant) {
    let secs = started.elapsed().as_secs_f64().max(0.001);
    let line = output::progress_line(&info.name, info.bytes, info.size, info.bytes as f64 / secs);
    let mut err = std::io::stderr();
    // \r and clear-to-end-of-line: redraw in place.
    let _ = write!(err, "\r{line}\x1b[K");
    let _ = err.flush();
}

fn finish(info: TransferInfo, to: &str, started: Instant, json: bool) -> Result<String, ApiError> {
    if info.state != TransferState::Committed {
        return Err(info.error.unwrap_or_else(|| {
            ApiError::new(ErrorCode::TransferIncomplete, "the transfer did not finish")
        }));
    }
    if json {
        return Ok(to_json(&info) + "\n");
    }
    let secs = started.elapsed().as_secs_f64();
    Ok(format!(
        "Sent {} to {to}: {} in {secs:.1} s, verified by the receiver.\n",
        info.name,
        output::size(info.size)
    ))
}

fn to_json(value: &impl Serialize) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|e| {
        format!(r#"{{"error":{{"code":"INTERNAL","message":"cannot encode output: {e}"}}}}"#)
    })
}
