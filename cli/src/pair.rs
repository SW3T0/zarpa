// SPDX-License-Identifier: Apache-2.0
//! `zarpa pair`: open a pairing window, pick or wait for the other device, compare the code.
//!
//! Prompts and progress go to stderr; stdout gets only the result (text, or JSON with --json).

use std::io::Write;
use std::time::Duration;

use tokio::sync::mpsc;
use zarpa::{Client, ClientError};
use zarpa_core::api::{
    ApiError, ErrorCode, Event, PairConnectRequest, PairingInfo, PairingPeer, PairingState,
};

/// How `zarpa pair` was asked to find the other device.
pub enum Target {
    /// Choose from the list, or wait to be chosen.
    Interactive,
    /// A nearby device by name or ID prefix.
    Device(String),
    /// Show a QR link and wait.
    ShowQr,
    /// A QR link from the other device.
    Uri(String),
}

/// How long `zarpa pair <device>` looks for the device before giving up.
const FIND_FOR: Duration = Duration::from_secs(10);

pub async fn run(client: &Client, target: Target) -> Result<PairingInfo, ApiError> {
    let api = |e: ClientError| e.to_api();
    let mut events = client.events().await.map_err(api)?;
    let opened = client
        .pairing_open(matches!(target, Target::ShowQr))
        .await
        .map_err(api)?;
    let lines = stdin_lines();
    let outcome = tokio::select! {
        r = drive(client, &mut events, target, opened, lines) => r,
        _ = tokio::signal::ctrl_c() => Err(cancelled()),
    };
    if outcome.is_err() {
        // Never leave a window open behind us.
        let _ = client.pairing_close().await;
    }
    outcome
}

async fn drive(
    client: &Client,
    events: &mut zarpa::client::EventStream,
    target: Target,
    opened: PairingInfo,
    mut lines: mpsc::UnboundedReceiver<String>,
) -> Result<PairingInfo, ApiError> {
    let api = |e: ClientError| e.to_api();
    let interactive = matches!(target, Target::Interactive);
    match target {
        Target::Interactive => say(
            "Pairing window open for 2 minutes. Run `zarpa pair` on the other device too,\n\
             then choose it below, or wait for it to choose this one.",
        ),
        Target::ShowQr => {
            say("Pairing window open for 2 minutes. Open this link on the other device:");
            println!("{}", opened.qr_uri.unwrap_or_default());
        }
        Target::Uri(uri) => {
            client
                .pairing_connect(&PairConnectRequest {
                    device: None,
                    uri: Some(uri),
                })
                .await
                .map_err(api)?;
        }
        Target::Device(query) => {
            let peer = find_nearby(client, &query).await?;
            say(&format!("Connecting to {}…", peer.name));
            client
                .pairing_connect(&PairConnectRequest {
                    device: Some(peer.id),
                    uri: None,
                })
                .await
                .map_err(api)?;
        }
    }

    let mut shown: Vec<PairingPeer> = Vec::new();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut asked = false;
    let mut stdin_open = true;
    loop {
        tokio::select! {
            event = events.next() => {
                let event = event.map_err(api)?;
                if let Some(done) = on_event(client, event, &mut asked, &mut lines).await? {
                    return Ok(done);
                }
            }
            _ = tick.tick(), if interactive && !asked => list_nearby(client, &mut shown).await?,
            line = lines.recv(), if interactive && !asked && stdin_open => match line {
                Some(line) => choose(client, &line, &shown).await?,
                // No more input: keep waiting to be chosen by the other device.
                None => stdin_open = false,
            },
        }
    }
}

/// Handles one event; `Some` once pairing succeeded.
async fn on_event(
    client: &Client,
    event: Option<Event>,
    asked: &mut bool,
    lines: &mut mpsc::UnboundedReceiver<String>,
) -> Result<Option<PairingInfo>, ApiError> {
    let pairing = match event {
        Some(Event::Pairing { pairing }) => pairing,
        Some(_) => return Ok(None),
        None => {
            return Err(ApiError::new(
                ErrorCode::Internal,
                "zarpad stopped during pairing",
            ))
        }
    };
    match pairing.state {
        PairingState::Comparing if !*asked => {
            *asked = true;
            let peer = pairing
                .peer
                .as_ref()
                .map(|p| p.name.as_str())
                .unwrap_or("the other device");
            let code = pairing.code.as_deref().unwrap_or("?");
            say(&format!(
                "\nCode: {code}\nDoes {peer} show the same code? [y/N] "
            ));
            let answer = lines.recv().await.unwrap_or_default();
            let accepted = matches!(
                answer.trim().to_lowercase().as_str(),
                "y" | "yes" | "s" | "si" | "sí"
            );
            if accepted {
                say("Waiting for the other device to confirm…");
            }
            client
                .pairing_confirm(accepted)
                .await
                .map_err(|e| e.to_api())?;
            Ok(None)
        }
        PairingState::Paired => Ok(Some(pairing)),
        PairingState::Failed => Err(pairing
            .error
            .unwrap_or_else(|| ApiError::new(ErrorCode::Internal, "pairing failed"))),
        PairingState::Closed => Err(ApiError::new(
            ErrorCode::PairingWindowClosed,
            "the pairing window was closed",
        )),
        _ => Ok(None),
    }
}

/// Prints devices that newly appeared with an open window, numbered.
async fn list_nearby(client: &Client, shown: &mut Vec<PairingPeer>) -> Result<(), ApiError> {
    let info = client.pairing().await.map_err(|e| e.to_api())?;
    if info.state != PairingState::Open {
        return Ok(());
    }
    for peer in info.nearby {
        if !shown.iter().any(|p| p.id == peer.id) {
            say(&format!(
                "  [{}] {} ({})",
                shown.len() + 1,
                peer.name,
                peer.id.short()
            ));
            shown.push(peer);
        }
    }
    Ok(())
}

/// Connects to the device whose number the user typed.
async fn choose(client: &Client, line: &str, shown: &[PairingPeer]) -> Result<(), ApiError> {
    let chosen = line
        .trim()
        .parse::<usize>()
        .ok()
        .and_then(|n| n.checked_sub(1))
        .and_then(|i| shown.get(i));
    let Some(peer) = chosen else {
        say("Type the number of a device from the list.");
        return Ok(());
    };
    say(&format!("Connecting to {}…", peer.name));
    client
        .pairing_connect(&PairConnectRequest {
            device: Some(peer.id),
            uri: None,
        })
        .await
        .map_err(|e| e.to_api())?;
    Ok(())
}

/// Looks for a nearby device with an open window by name or ID prefix, for a few seconds.
async fn find_nearby(client: &Client, query: &str) -> Result<PairingPeer, ApiError> {
    let deadline = tokio::time::Instant::now() + FIND_FOR;
    let q = query.to_lowercase();
    loop {
        let info = client.pairing().await.map_err(|e| e.to_api())?;
        let found: Vec<PairingPeer> = info
            .nearby
            .into_iter()
            .filter(|p| {
                p.name.to_lowercase() == q || (q.len() >= 4 && p.id.to_string().starts_with(&q))
            })
            .collect();
        match found.len() {
            1 => {
                return found
                    .into_iter()
                    .next()
                    .ok_or_else(|| ApiError::new(ErrorCode::Internal, "lost the device"))
            }
            0 if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            0 => {
                return Err(ApiError::new(
                    ErrorCode::DeviceUnreachable,
                    format!(
                        "no device called \"{query}\" has a pairing window open nearby; \
                         run `zarpa pair` on it"
                    ),
                ))
            }
            n => {
                return Err(ApiError::new(
                    ErrorCode::InvalidRequest,
                    format!("\"{query}\" matches {n} nearby devices; use more of the ID"),
                ))
            }
        }
    }
}

fn cancelled() -> ApiError {
    ApiError::new(
        ErrorCode::PairingWindowClosed,
        "cancelled; the pairing window is closed",
    )
}

fn say(text: &str) {
    let mut err = std::io::stderr();
    let _ = if text.ends_with(' ') {
        write!(err, "{text}")
    } else {
        writeln!(err, "{text}")
    };
    let _ = err.flush();
}

/// Lines from stdin, read on a plain thread (stdin reads block).
fn stdin_lines() -> mpsc::UnboundedReceiver<String> {
    let (tx, rx) = mpsc::unbounded_channel();
    std::thread::spawn(move || {
        for line in std::io::stdin().lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    rx
}
