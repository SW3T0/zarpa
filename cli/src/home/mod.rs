// SPDX-License-Identifier: Apache-2.0
//! The home screen: `zarpa` alone on a terminal. A thin client of the local API like the rest of
//! the CLI; it only opens on a terminal with no subcommand and no `--json`.

mod app;
mod art;

use std::time::Duration;

use ratatui::crossterm::event::{self, Event as TermEvent, KeyEventKind};
use tokio::sync::mpsc;
use zarpa::{Client, ClientError};
use zarpa_core::api::{ApiError, ErrorCode, Event, SendRequest};

use app::{Answer, App, Daemon, Effect};
use art::Look;

/// How often the daemon state is polled.
const REFRESH: Duration = Duration::from_secs(2);
/// About 12 frames a second when animating.
const FRAME: Duration = Duration::from_millis(83);

enum Msg {
    Key(ratatui::crossterm::event::KeyEvent),
    Redraw,
    Live(Event),
}

/// Runs the home screen until the user quits.
pub async fn run(client: Client) -> Result<(), ApiError> {
    let look = Look::detect(|k| std::env::var(k).ok());
    let mut terminal = ratatui::try_init()
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("cannot use the terminal: {e}")))?;
    let result = run_on(&mut terminal, client, look).await;
    ratatui::restore();
    result
}

async fn run_on(
    terminal: &mut ratatui::DefaultTerminal,
    client: Client,
    look: Look,
) -> Result<(), ApiError> {
    let (tx, mut rx) = mpsc::unbounded_channel();
    read_keys(tx.clone());
    let live = tokio::spawn(follow_events(client.clone(), tx));

    let mut app = App::new(look);
    let mut refresh = tokio::time::interval(REFRESH);
    let mut tick = tokio::time::interval(if look.animate {
        FRAME
    } else {
        Duration::from_millis(500)
    });
    let draw_err = |e: std::io::Error| ApiError::new(ErrorCode::Internal, e.to_string());
    while !app.quit {
        terminal.draw(|f| app.render(f)).map_err(draw_err)?;
        tokio::select! {
            _ = refresh.tick() => refresh_state(&client, &mut app).await,
            _ = tick.tick() => {
                if look.animate {
                    app.frame += 1;
                }
            }
            msg = rx.recv() => match msg {
                Some(Msg::Key(key)) => {
                    if let Some(effect) = app.on_key(key) {
                        let result = perform(&client, &effect).await;
                        app.on_result(&effect, result);
                    }
                }
                Some(Msg::Live(event)) => {
                    let paired = matches!(&event, Event::Pairing { pairing }
                        if pairing.state == zarpa_core::api::PairingState::Paired);
                    app.on_event(event);
                    if paired {
                        refresh_state(&client, &mut app).await;
                    }
                }
                Some(Msg::Redraw) => {}
                None => break,
            },
        }
    }
    live.abort();
    Ok(())
}

/// Reads the terminal on a plain thread (reads block) and forwards key presses.
fn read_keys(tx: mpsc::UnboundedSender<Msg>) {
    std::thread::spawn(move || loop {
        let msg = match event::read() {
            // Windows also reports key releases.
            Ok(TermEvent::Key(key)) if key.kind != KeyEventKind::Release => Msg::Key(key),
            Ok(TermEvent::Resize(..)) => Msg::Redraw,
            Ok(_) => continue,
            Err(_) => return,
        };
        if tx.send(msg).is_err() {
            return;
        }
    });
}

/// Forwards live events, reconnecting when the daemon comes back.
async fn follow_events(client: Client, tx: mpsc::UnboundedSender<Msg>) {
    loop {
        if let Ok(mut stream) = client.events().await {
            while let Ok(Some(event)) = stream.next().await {
                if tx.send(Msg::Live(event)).is_err() {
                    return;
                }
            }
        }
        tokio::time::sleep(REFRESH).await;
    }
}

async fn refresh_state(client: &Client, app: &mut App) {
    match client.self_info().await {
        Ok(me) => {
            let devices = client
                .devices()
                .await
                .map(|l| l.devices)
                .unwrap_or_default();
            app.on_refresh(Daemon::Up(Box::new(me)), devices);
        }
        Err(e) => app.on_refresh(Daemon::Down(e.to_api().message), Vec::new()),
    }
    if app.pairing_open() {
        if let Ok(info) = client.pairing().await {
            app.on_pairing(info);
        }
    }
}

async fn perform(client: &Client, effect: &Effect) -> Result<Answer, ApiError> {
    let api = |e: ClientError| e.to_api();
    Ok(match effect {
        Effect::Send { path, device } => Answer::Transfer(
            client
                .send(&SendRequest {
                    device: *device,
                    path: path.clone(),
                })
                .await
                .map_err(api)?,
        ),
        Effect::PairOpen => Answer::Pairing(client.pairing_open(false).await.map_err(api)?),
        Effect::PairConnect(id) => Answer::Pairing(
            client
                .pairing_connect(&zarpa_core::api::PairConnectRequest {
                    device: Some(*id),
                    uri: None,
                })
                .await
                .map_err(api)?,
        ),
        Effect::PairConfirm(accepted) => {
            Answer::Pairing(client.pairing_confirm(*accepted).await.map_err(api)?)
        }
        Effect::PairClose => {
            client.pairing_close().await.map_err(api)?;
            Answer::Done
        }
        Effect::LoadHistory => Answer::Transfers(
            client
                .get::<zarpa_core::api::TransferList>("/transfers")
                .await
                .map_err(api)?
                .transfers,
        ),
    })
}
