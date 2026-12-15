// SPDX-License-Identifier: Apache-2.0
//! The home screen's state: what it shows, and what each key does. Talking to the daemon is left
//! to the caller through [`Effect`]s, so this part runs without a daemon or a terminal.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{LineGauge, Paragraph};
use ratatui::Frame;
use zarpa::output;
use zarpa_core::api::{
    ApiError, DeviceInfo, Direction, Event, PairingInfo, PairingState, SelfInfo, TransferInfo,
    TransferState,
};
use zarpa_core::DeviceId;

use super::art::{self, Look};

/// The daemon as last seen.
#[derive(Debug, Clone)]
pub enum Daemon {
    /// Not asked yet.
    Unknown,
    /// Not reachable on its socket; the message says why.
    Down(String),
    /// Running.
    Up(Box<SelfInfo>),
}

/// What the right-hand side shows.
#[derive(Debug, Clone)]
pub enum Screen {
    Home,
    Help,
    History,
    /// Typing the path of the file to send.
    SendPath {
        input: String,
        error: Option<String>,
    },
    /// Choosing the device to send it to.
    SendDevice {
        path: PathBuf,
        selected: usize,
    },
    /// A send in progress or finished.
    Sending {
        transfer: Box<TransferInfo>,
    },
    /// A pairing window and what happens in it.
    Pair {
        info: Box<PairingInfo>,
        selected: usize,
    },
}

/// Work for the caller: a call to the daemon whose answer comes back through `App` methods.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    Send { path: PathBuf, device: DeviceId },
    PairOpen,
    PairConnect(DeviceId),
    PairConfirm(bool),
    PairClose,
    LoadHistory,
}

/// The home screen.
pub struct App {
    pub look: Look,
    pub daemon: Daemon,
    pub devices: Vec<DeviceInfo>,
    pub transfers: Vec<TransferInfo>,
    pub screen: Screen,
    /// A one-line message under the content, cleared by the next key.
    pub notice: Option<String>,
    pub frame: u64,
    pub quit: bool,
}

impl App {
    pub fn new(look: Look) -> Self {
        Self {
            look,
            daemon: Daemon::Unknown,
            devices: Vec::new(),
            transfers: Vec::new(),
            screen: Screen::Home,
            notice: None,
            frame: 0,
            quit: false,
        }
    }

    /// Whether a pairing window this screen opened may still be open.
    pub fn pairing_open(&self) -> bool {
        matches!(&self.screen, Screen::Pair { info, .. }
            if matches!(info.state, PairingState::Open | PairingState::Connecting | PairingState::Comparing))
    }

    /// Handles a key; may ask for a daemon call.
    pub fn on_key(&mut self, key: KeyEvent) -> Option<Effect> {
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            self.quit = true;
            return self.pairing_open().then_some(Effect::PairClose);
        }
        self.notice = None;
        let code = key.code;
        match &mut self.screen {
            Screen::Home => self.home_key(code),
            Screen::Help | Screen::History => {
                if matches!(code, KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q')) {
                    self.screen = Screen::Home;
                }
                None
            }
            Screen::SendPath { input, error } => match code {
                KeyCode::Esc => {
                    self.screen = Screen::Home;
                    None
                }
                KeyCode::Backspace => {
                    input.pop();
                    None
                }
                KeyCode::Char(c) => {
                    input.push(c);
                    *error = None;
                    None
                }
                KeyCode::Enter => {
                    match check_file(input) {
                        Ok(path) => self.screen = Screen::SendDevice { path, selected: 0 },
                        Err(e) => *error = Some(e),
                    }
                    None
                }
                _ => None,
            },
            Screen::SendDevice { path, selected } => match code {
                KeyCode::Esc => {
                    self.screen = Screen::Home;
                    None
                }
                KeyCode::Up => {
                    *selected = selected.saturating_sub(1);
                    None
                }
                KeyCode::Down => {
                    *selected = (*selected + 1).min(self.devices.len().saturating_sub(1));
                    None
                }
                KeyCode::Enter => self.devices.get(*selected).map(|d| Effect::Send {
                    path: path.clone(),
                    device: d.id,
                }),
                _ => None,
            },
            Screen::Sending { transfer } => {
                let done = matches!(
                    transfer.state,
                    TransferState::Committed | TransferState::Failed
                );
                if matches!(code, KeyCode::Esc | KeyCode::Enter) {
                    if !done {
                        self.notice = Some("The send goes on; press h to follow it.".into());
                    }
                    self.screen = Screen::Home;
                }
                None
            }
            Screen::Pair { info, selected } => match (info.state, code) {
                (PairingState::Open, KeyCode::Up) => {
                    *selected = selected.saturating_sub(1);
                    None
                }
                (PairingState::Open, KeyCode::Down) => {
                    *selected = (*selected + 1).min(info.nearby.len().saturating_sub(1));
                    None
                }
                (PairingState::Open, KeyCode::Enter) => info
                    .nearby
                    .get(*selected)
                    .map(|p| Effect::PairConnect(p.id)),
                (PairingState::Comparing, KeyCode::Char('y' | 'Y' | 's' | 'S')) => {
                    Some(Effect::PairConfirm(true))
                }
                (PairingState::Comparing, KeyCode::Char('n' | 'N')) => {
                    Some(Effect::PairConfirm(false))
                }
                (
                    PairingState::Open | PairingState::Connecting | PairingState::Comparing,
                    KeyCode::Esc,
                ) => {
                    self.screen = Screen::Home;
                    Some(Effect::PairClose)
                }
                (
                    PairingState::Paired | PairingState::Failed | PairingState::Closed,
                    KeyCode::Esc | KeyCode::Enter,
                ) => {
                    self.screen = Screen::Home;
                    None
                }
                _ => None,
            },
        }
    }

    fn home_key(&mut self, code: KeyCode) -> Option<Effect> {
        let running = matches!(self.daemon, Daemon::Up(_));
        match code {
            KeyCode::Char('q') | KeyCode::Esc => self.quit = true,
            KeyCode::Char('?') => self.screen = Screen::Help,
            KeyCode::Char('s' | 'p' | 'h') if !running => {
                self.notice = Some("zarpad is not running; start it with: zarpad".into());
            }
            KeyCode::Char('s') if self.devices.is_empty() => {
                self.notice = Some("No paired devices yet: press p to pair one.".into());
            }
            KeyCode::Char('s') => {
                self.screen = Screen::SendPath {
                    input: String::new(),
                    error: None,
                };
            }
            KeyCode::Char('p') => return Some(Effect::PairOpen),
            KeyCode::Char('h') => {
                self.screen = Screen::History;
                return Some(Effect::LoadHistory);
            }
            _ => {}
        }
        None
    }

    /// A live event from the daemon.
    pub fn on_event(&mut self, event: Event) {
        match event {
            Event::Transfer { transfer } => {
                if let Screen::Sending { transfer: shown } = &mut self.screen {
                    if shown.id == transfer.id {
                        **shown = transfer.clone();
                    }
                }
                match self.transfers.iter_mut().find(|t| t.id == transfer.id) {
                    Some(t) => *t = transfer,
                    None => self.transfers.push(transfer),
                }
            }
            Event::Pairing { pairing } => {
                if let Screen::Pair { info, .. } = &mut self.screen {
                    // `nearby` is not part of events; keep the last list.
                    let nearby = std::mem::take(&mut info.nearby);
                    **info = pairing;
                    if info.nearby.is_empty() {
                        info.nearby = nearby;
                    }
                }
            }
        }
    }

    /// The answer to a daemon call made for an [`Effect`].
    pub fn on_result(&mut self, effect: &Effect, result: Result<Answer, ApiError>) {
        match (effect, result) {
            (Effect::Send { .. }, Ok(Answer::Transfer(t))) => {
                self.screen = Screen::Sending {
                    transfer: Box::new(t),
                };
            }
            (Effect::PairOpen, Ok(Answer::Pairing(info))) => {
                self.screen = Screen::Pair {
                    info: Box::new(info),
                    selected: 0,
                };
            }
            (Effect::PairConnect(_) | Effect::PairConfirm(_), Ok(Answer::Pairing(info))) => {
                self.on_event(Event::Pairing { pairing: info });
            }
            (Effect::LoadHistory, Ok(Answer::Transfers(list))) => self.transfers = list,
            (_, Ok(_)) => {}
            (Effect::PairClose, Err(_)) => {}
            (_, Err(e)) => self.notice = Some(e.message),
        }
    }

    /// Fresh state from the daemon, polled.
    pub fn on_refresh(&mut self, daemon: Daemon, devices: Vec<DeviceInfo>) {
        self.daemon = daemon;
        self.devices = devices;
    }

    /// Fresh pairing state, polled while the pairing screen is up (for `nearby`).
    pub fn on_pairing(&mut self, fresh: PairingInfo) {
        if let Screen::Pair { info, .. } = &mut self.screen {
            if fresh.state == info.state || info.state == PairingState::Open {
                info.nearby = fresh.nearby;
            }
        }
    }

    /// Draws the whole screen.
    pub fn render(&self, frame: &mut Frame) {
        let area = frame.area();
        let (art_w, art_h) = art::scene_size();
        let show_ship = self.look.braille && area.width >= art_w + 4 + 44 && area.height >= art_h;
        let right = if show_ship {
            let [left, right] =
                Layout::horizontal([Constraint::Length(art_w + 4), Constraint::Min(0)]).areas(area);
            let top = left.y + left.height.saturating_sub(art_h) / 2;
            let ship_area = Rect::new(left.x + 2, top, art_w, art_h.min(left.height));
            frame.render_widget(
                Paragraph::new(art::scene(self.frame, &self.look)),
                ship_area,
            );
            right
        } else {
            area
        };
        let [banner, body, notice, keys] = Layout::vertical([
            Constraint::Length(7),
            Constraint::Min(0),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .areas(right.inner(ratatui::layout::Margin::new(1, 1)));
        let mut head = art::banner(&self.look);
        head.push(Line::raw(""));
        head.push(Line::styled(
            "Send files between your own devices.",
            Style::new().add_modifier(Modifier::DIM),
        ));
        frame.render_widget(Paragraph::new(head), banner);
        self.render_body(frame, body);
        if let Some(text) = &self.notice {
            frame.render_widget(
                Paragraph::new(text.as_str()).style(self.look.accent()),
                notice,
            );
        }
        frame.render_widget(
            Paragraph::new(self.keys()).style(Style::new().add_modifier(Modifier::DIM)),
            keys,
        );
    }

    fn keys(&self) -> &'static str {
        match &self.screen {
            Screen::Home => "s send   p pair   h history   ? help   q quit",
            Screen::Help | Screen::History => "Esc back",
            Screen::SendPath { .. } => "Enter next   Esc cancel",
            Screen::SendDevice { .. } => "↑↓ choose   Enter send   Esc cancel",
            Screen::Sending { .. } => "Enter back",
            Screen::Pair { info, .. } => match info.state {
                PairingState::Open => "↑↓ choose   Enter pair   Esc cancel",
                PairingState::Comparing => "y same code   n different   Esc cancel",
                PairingState::Connecting => "Esc cancel",
                _ => "Enter back",
            },
        }
    }

    fn render_body(&self, frame: &mut Frame, area: Rect) {
        let lines = match &self.screen {
            Screen::Home => self.home_lines(),
            Screen::Help => help_lines(),
            Screen::History => self.history_lines(),
            Screen::SendPath { input, error } => {
                let mut l = vec![
                    Line::raw("File to send (full path, ~ for your home folder):"),
                    Line::from(vec![
                        Span::styled("> ", self.look.accent()),
                        Span::raw(input.clone()),
                        Span::styled("█", Style::new().add_modifier(Modifier::SLOW_BLINK)),
                    ]),
                ];
                if let Some(e) = error {
                    l.push(Line::raw(""));
                    l.push(Line::raw(e.clone()));
                }
                l
            }
            Screen::SendDevice { path, selected } => {
                let name = path.file_name().map(|n| n.to_string_lossy().into_owned());
                let mut l = vec![
                    Line::raw(format!("Send {} to:", name.unwrap_or_default())),
                    Line::raw(""),
                ];
                for (i, d) in self.devices.iter().enumerate() {
                    l.push(self.device_line(d, i == *selected));
                }
                l
            }
            Screen::Sending { transfer } => return self.render_sending(frame, area, transfer),
            Screen::Pair { info, selected } => self.pair_lines(info, *selected),
        };
        frame.render_widget(Paragraph::new(lines), area);
    }

    fn home_lines(&self) -> Vec<Line<'static>> {
        let dim = Style::new().add_modifier(Modifier::DIM);
        let mut l = Vec::new();
        match &self.daemon {
            Daemon::Unknown => l.push(Line::styled("Looking for zarpad…", dim)),
            Daemon::Down(why) => {
                l.push(Line::raw("zarpad is not running."));
                l.push(Line::styled(why.clone(), dim));
                l.push(Line::raw(
                    "Start it with: zarpad   (or: systemctl --user start zarpad)",
                ));
            }
            Daemon::Up(me) => {
                l.push(Line::from(vec![
                    Span::styled("This device  ", dim),
                    Span::raw(format!("{} ({})", me.name, me.id.short())),
                ]));
                let net = if me.listening.is_empty() {
                    "network off".to_string()
                } else {
                    let disc = if me.discovery {
                        "discovery on"
                    } else {
                        "discovery off"
                    };
                    format!("on the LAN, {disc}")
                };
                l.push(Line::from(vec![
                    Span::styled("Daemon       ", dim),
                    Span::raw(format!("zarpad {}, {net}", me.version)),
                ]));
                l.push(Line::raw(""));
                l.push(Line::styled(
                    "Paired devices",
                    Style::new().add_modifier(Modifier::BOLD),
                ));
                if self.devices.is_empty() {
                    l.push(Line::styled("None yet. Press p to pair one.", dim));
                }
                for d in &self.devices {
                    l.push(self.device_line(d, false));
                }
            }
        }
        l
    }

    fn device_line(&self, d: &DeviceInfo, selected: bool) -> Line<'static> {
        let (dot, state) = if d.online {
            (
                Span::styled("●", self.look.fg((0x4a, 0xde, 0x80))),
                "online",
            )
        } else {
            (
                Span::styled("○", Style::new().add_modifier(Modifier::DIM)),
                "offline",
            )
        };
        let marker = if selected { "› " } else { "  " };
        let style = if selected {
            self.look.accent()
        } else {
            Style::new()
        };
        Line::from(vec![
            Span::styled(marker, style),
            dot,
            Span::styled(format!(" {:<20}", d.name), style),
            Span::styled(
                format!(" {state}"),
                Style::new().add_modifier(Modifier::DIM),
            ),
        ])
    }

    fn device_name(&self, id: &DeviceId) -> String {
        self.devices
            .iter()
            .find(|d| d.id == *id)
            .map(|d| d.name.clone())
            .unwrap_or_else(|| id.short())
    }

    fn history_lines(&self) -> Vec<Line<'static>> {
        let mut l = vec![
            Line::styled(
                "Transfers since zarpad started",
                Style::new().add_modifier(Modifier::BOLD),
            ),
            Line::raw(""),
        ];
        if self.transfers.is_empty() {
            l.push(Line::styled(
                "Nothing yet.",
                Style::new().add_modifier(Modifier::DIM),
            ));
        }
        for t in self.transfers.iter().rev() {
            let (arrow, word) = match t.direction {
                Direction::Send => ("↑", "to"),
                Direction::Receive => ("↓", "from"),
            };
            l.push(Line::raw(format!(
                "{arrow} {}  {word} {}  {}  {}",
                t.name,
                self.device_name(&t.device),
                output::size(t.size),
                state_word(t),
            )));
        }
        l
    }

    fn render_sending(&self, frame: &mut Frame, area: Rect, t: &TransferInfo) {
        let [title, gauge, detail] = Layout::vertical([
            Constraint::Length(2),
            Constraint::Length(2),
            Constraint::Min(0),
        ])
        .areas(area);
        frame.render_widget(
            Paragraph::new(format!(
                "Sending {} to {}",
                t.name,
                self.device_name(&t.device)
            )),
            title,
        );
        let ratio = if t.size == 0 {
            1.0
        } else {
            (t.bytes as f64 / t.size as f64).clamp(0.0, 1.0)
        };
        frame.render_widget(
            LineGauge::default()
                .ratio(ratio)
                .filled_style(self.look.accent())
                .label(format!(
                    "{} of {}",
                    output::size(t.bytes),
                    output::size(t.size)
                )),
            gauge,
        );
        let text = match t.state {
            TransferState::Committed => "Sent, verified by the receiver.".to_string(),
            TransferState::Failed => t
                .error
                .as_ref()
                .map(|e| e.message.clone())
                .unwrap_or_else(|| "The send failed.".into()),
            _ => state_word(t),
        };
        frame.render_widget(Paragraph::new(text), detail);
    }

    fn pair_lines(&self, info: &PairingInfo, selected: usize) -> Vec<Line<'static>> {
        let dim = Style::new().add_modifier(Modifier::DIM);
        let peer = info
            .peer
            .as_ref()
            .map(|p| p.name.clone())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| "the other device".into());
        let mut l = Vec::new();
        match info.state {
            PairingState::Open => {
                let left = info.expires_at.map(seconds_left).unwrap_or(0);
                l.push(Line::raw(format!(
                    "Pairing window open, {}:{:02} left.",
                    left / 60,
                    left % 60
                )));
                l.push(Line::styled(
                    "Open one on the other device too (press p there, or run: zarpa pair).",
                    dim,
                ));
                l.push(Line::raw(""));
                if info.nearby.is_empty() {
                    l.push(Line::styled("Looking for devices nearby…", dim));
                } else {
                    l.push(Line::raw(
                        "Choose it here, or wait for it to choose this one:",
                    ));
                }
                for (i, p) in info.nearby.iter().enumerate() {
                    let style = if i == selected {
                        self.look.accent()
                    } else {
                        Style::new()
                    };
                    let marker = if i == selected { "› " } else { "  " };
                    l.push(Line::styled(
                        format!("{marker}{} ({})", p.name, p.id.short()),
                        style,
                    ));
                }
            }
            PairingState::Connecting => l.push(Line::raw(format!("Connecting to {peer}…"))),
            PairingState::Comparing => {
                l.push(Line::raw(format!(
                    "Pairing with {peer}. Check the code on both screens:"
                )));
                l.push(Line::raw(""));
                l.push(Line::styled(
                    format!("    {}", info.code.clone().unwrap_or_default()),
                    self.look.accent(),
                ));
                l.push(Line::raw(""));
                l.push(Line::raw(format!(
                    "Does {peer} show the same code?  y yes   n no"
                )));
            }
            PairingState::Paired => {
                l.push(Line::styled(
                    format!("Paired with {peer}."),
                    self.look.accent(),
                ));
                l.push(Line::raw("Press Enter, then s to send it a file."));
            }
            PairingState::Failed | PairingState::Closed => {
                l.push(Line::raw("Not paired."));
                if let Some(e) = &info.error {
                    l.push(Line::raw(e.message.clone()));
                }
            }
        }
        l
    }
}

/// The answer to an [`Effect`].
#[derive(Debug)]
pub enum Answer {
    Transfer(TransferInfo),
    Pairing(PairingInfo),
    Transfers(Vec<TransferInfo>),
    Done,
}

fn help_lines() -> Vec<Line<'static>> {
    [
        "Keys",
        "  s  send a file to a paired device",
        "  p  pair with another of your devices",
        "  h  transfers since zarpad started",
        "  q  quit (zarpad keeps running)",
        "",
        "The same from a shell, for scripts (add --json):",
        "  zarpa send <file> <device>",
        "  zarpa pair            zarpa devices",
        "  zarpa unpair <device> zarpa rename <device> <name>",
        "",
        "Pairing: open a window on both devices, choose one from the other,",
        "and check that both screens show the same 6-digit code.",
    ]
    .into_iter()
    .map(Line::raw)
    .collect()
}

fn state_word(t: &TransferInfo) -> String {
    match t.state {
        TransferState::Committed => "done".into(),
        TransferState::Failed => "failed".into(),
        TransferState::Running => format!("{}%", t.bytes.saturating_mul(100) / t.size.max(1)),
        _ => "starting".into(),
    }
}

fn seconds_left(expires_at: u64) -> u64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    expires_at.saturating_sub(now)
}

/// Turns what was typed into an existing file's path (`~` is the home folder).
fn check_file(input: &str) -> Result<PathBuf, String> {
    let input = input.trim();
    if input.is_empty() {
        return Err("Type the path of a file.".into());
    }
    let path = match input.strip_prefix("~/") {
        Some(rest) => home_dir()
            .map(|h| h.join(rest))
            .ok_or("Cannot tell your home folder; type the full path.")?,
        None => PathBuf::from(input),
    };
    let path = if path.is_relative() {
        std::env::current_dir()
            .map_err(|e| e.to_string())?
            .join(path)
    } else {
        path
    };
    if path.is_file() {
        Ok(path)
    } else if path.is_dir() {
        Err("That is a folder; sending folders comes later. Choose a file.".into())
    } else {
        Err(format!("No file at {}.", shown(&path)))
    }
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn shown(path: &Path) -> String {
    path.display().to_string()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use ratatui::crossterm::event::KeyEventKind;
    use ratatui::Terminal;
    use zarpa_core::api::{PairingPeer, SecretStoreKind};

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent {
            code,
            modifiers: KeyModifiers::NONE,
            kind: KeyEventKind::Press,
            state: ratatui::crossterm::event::KeyEventState::NONE,
        }
    }

    fn look() -> Look {
        Look::detect(|k| (k == "COLORTERM").then(|| "truecolor".to_string()))
    }

    fn me() -> SelfInfo {
        SelfInfo {
            id: DeviceId::from_bytes([1; 32]),
            name: "desk".into(),
            secret_store: SecretStoreKind::File,
            version: "0.1.0".into(),
            paired_devices: 1,
            listening: vec!["192.168.0.5:4000".parse().unwrap()],
            discovery: true,
        }
    }

    fn laptop() -> DeviceInfo {
        DeviceInfo {
            id: DeviceId::from_bytes([2; 32]),
            name: "laptop".into(),
            paired_at: 0,
            online: true,
            addrs: vec![],
            last_seen: None,
        }
    }

    fn pairing(state: PairingState) -> PairingInfo {
        PairingInfo {
            state,
            expires_at: None,
            qr_uri: None,
            peer: None,
            code: None,
            error: None,
            nearby: vec![],
        }
    }

    fn text(app: &App, w: u16, h: u16) -> String {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        t.draw(|f| app.render(f)).unwrap();
        let buf = t.backend().buffer().clone();
        let mut out = String::new();
        for y in 0..h {
            for x in 0..w {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    fn up() -> App {
        let mut app = App::new(look());
        app.on_refresh(Daemon::Up(Box::new(me())), vec![laptop()]);
        app
    }

    #[test]
    fn home_shows_the_ship_banner_device_and_peers() {
        let app = up();
        let wide = text(&app, 110, 26);
        assert!(wide.contains("███████"), "{wide}");
        assert!(wide.contains("desk (01010101)"), "{wide}");
        assert!(wide.contains("● laptop"), "{wide}");
        assert!(wide.contains('⣿'), "the ship is drawn:\n{wide}");
        let narrow = text(&app, 60, 26);
        assert!(!narrow.contains('⣿'), "too narrow for the ship:\n{narrow}");
        assert!(narrow.contains("laptop"));
    }

    #[test]
    fn a_daemon_that_is_down_is_explained_and_blocks_actions() {
        let mut app = App::new(look());
        app.on_refresh(Daemon::Down("no socket".into()), vec![]);
        assert!(text(&app, 110, 26).contains("zarpad is not running"));
        assert_eq!(app.on_key(key(KeyCode::Char('s'))), None);
        assert!(app.notice.as_deref().unwrap().contains("start it"));
        app.on_key(key(KeyCode::Char('q')));
        assert!(app.quit);
    }

    #[test]
    fn send_asks_for_a_file_then_a_device() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.txt");
        std::fs::write(&file, "x").unwrap();
        let mut app = up();
        app.on_key(key(KeyCode::Char('s')));
        assert!(matches!(app.screen, Screen::SendPath { .. }));
        for c in dir.path().join("missing").to_string_lossy().chars() {
            app.on_key(key(KeyCode::Char(c)));
        }
        app.on_key(key(KeyCode::Enter));
        assert!(matches!(
            &app.screen,
            Screen::SendPath { error: Some(_), .. }
        ));
        app.screen = Screen::SendPath {
            input: file.to_string_lossy().into_owned(),
            error: None,
        };
        app.on_key(key(KeyCode::Enter));
        let effect = app.on_key(key(KeyCode::Enter));
        assert_eq!(
            effect,
            Some(Effect::Send {
                path: file,
                device: laptop().id
            })
        );
    }

    #[test]
    fn pairing_follows_the_window_and_confirms_with_y() {
        let mut app = up();
        assert_eq!(app.on_key(key(KeyCode::Char('p'))), Some(Effect::PairOpen));
        app.on_result(
            &Effect::PairOpen,
            Ok(Answer::Pairing(pairing(PairingState::Open))),
        );
        let mut fresh = pairing(PairingState::Open);
        fresh.nearby = vec![PairingPeer {
            id: DeviceId::from_bytes([3; 32]),
            name: "phone".into(),
            addrs: vec![],
        }];
        app.on_pairing(fresh);
        assert!(text(&app, 110, 26).contains("phone (03030303)"));
        assert_eq!(
            app.on_key(key(KeyCode::Enter)),
            Some(Effect::PairConnect(DeviceId::from_bytes([3; 32])))
        );
        let mut comparing = pairing(PairingState::Comparing);
        comparing.code = Some("482 913".into());
        app.on_event(Event::Pairing { pairing: comparing });
        assert!(text(&app, 110, 26).contains("482 913"));
        assert_eq!(
            app.on_key(key(KeyCode::Char('y'))),
            Some(Effect::PairConfirm(true))
        );
        assert!(app.pairing_open());
        app.on_event(Event::Pairing {
            pairing: pairing(PairingState::Paired),
        });
        assert!(!app.pairing_open());
        app.on_key(key(KeyCode::Enter));
        assert!(matches!(app.screen, Screen::Home));
    }

    #[test]
    fn quitting_mid_pairing_closes_the_window() {
        let mut app = up();
        app.on_result(
            &Effect::PairOpen,
            Ok(Answer::Pairing(pairing(PairingState::Open))),
        );
        let ctrl_c = KeyEvent {
            modifiers: KeyModifiers::CONTROL,
            ..key(KeyCode::Char('c'))
        };
        assert_eq!(app.on_key(ctrl_c), Some(Effect::PairClose));
        assert!(app.quit);
    }
}
