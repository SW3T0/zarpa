// SPDX-License-Identifier: Apache-2.0
//! The home screen artwork: the ship in braille, smoke from its funnel, a braille sea and the
//! `ZARPA` banner. Everything is a pure function of the frame number, so it can be tested.

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};

/// The ship, drawn from `docs/brand/zarpa-ship-outline.svg`.
const SHIP: &str = include_str!("../../../docs/brand/zarpa-ship.braille.txt");

/// Rows of smoke above the ship, and of sea below it.
const SMOKE_ROWS: usize = 4;
const SEA_ROWS: usize = 2;

/// The funnel's mouth, in braille dots of the first ship row (columns 28 to 33 of the art).
const FUNNEL_DOTS: (i32, i32) = (57, 66);

/// The banner, in block letters.
pub const BANNER: [&str; 5] = [
    "███████  █████  ██████  ██████   █████ ",
    "   ███  ██   ██ ██   ██ ██   ██ ██   ██",
    "  ███   ███████ ██████  ██████  ███████",
    " ███    ██   ██ ██   ██ ██      ██   ██",
    "███████ ██   ██ ██   ██ ██      ██   ██",
];

/// How many colours the terminal shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Palette {
    /// 24-bit colour.
    True,
    /// The xterm 256-colour palette.
    Indexed,
    /// The 16 basic colours: everything plain blue.
    Basic,
    /// `NO_COLOR`: no colour at all.
    None,
}

/// What the terminal can show, decided once at start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Look {
    /// Colours to use.
    pub palette: Palette,
    /// Animate smoke and sea (only with 256 colours or more).
    pub animate: bool,
    /// The font has braille (not the Linux console): otherwise no ship.
    pub braille: bool,
}

impl Look {
    /// Decides from environment variables, read through `var`.
    pub fn detect(var: impl Fn(&str) -> Option<String>) -> Self {
        let term = var("TERM").unwrap_or_default();
        let braille = !matches!(term.as_str(), "linux" | "dumb" | "vt100" | "vt220");
        let colorterm = var("COLORTERM").unwrap_or_default().to_lowercase();
        let palette = if var("NO_COLOR").is_some_and(|v| !v.is_empty()) {
            Palette::None
        } else if colorterm == "truecolor" || colorterm == "24bit" || var("WT_SESSION").is_some() {
            Palette::True
        } else if term.contains("256color") {
            Palette::Indexed
        } else {
            Palette::Basic
        };
        Self {
            palette,
            animate: matches!(palette, Palette::True | Palette::Indexed),
            braille,
        }
    }

    /// A foreground colour, as close as the palette allows.
    pub fn fg(&self, (r, g, b): (u8, u8, u8)) -> Style {
        match self.palette {
            Palette::True => Style::new().fg(Color::Rgb(r, g, b)),
            Palette::Indexed => Style::new().fg(Color::Indexed(xterm_index(r, g, b))),
            Palette::Basic => Style::new().fg(Color::Blue),
            Palette::None => Style::new(),
        }
    }

    /// The accent for highlights (selected rows, the pairing code).
    pub fn accent(&self) -> Style {
        self.fg(LIGHT).add_modifier(Modifier::BOLD)
    }
}

const LIGHT: (u8, u8, u8) = (0xbf, 0xe3, 0xff);
const DEEP: (u8, u8, u8) = (0x1e, 0x3a, 0x8a);
const SMOKE_LOW: (u8, u8, u8) = (0xa3, 0xa9, 0xb4);
const SMOKE_HIGH: (u8, u8, u8) = (0x4b, 0x55, 0x63);
const CREST: (u8, u8, u8) = (0x60, 0xa5, 0xfa);
const SEA: (u8, u8, u8) = (0x1d, 0x4e, 0xd8);

/// The nearest colour of the xterm 6x6x6 cube.
fn xterm_index(r: u8, g: u8, b: u8) -> u8 {
    let level = |c: u8| ((u16::from(c) * 5 + 127) / 255) as u8;
    16 + 36 * level(r) + 6 * level(g) + level(b)
}

fn mix(a: (u8, u8, u8), b: (u8, u8, u8), t: f32) -> (u8, u8, u8) {
    let t = t.clamp(0.0, 1.0);
    let m = |x: u8, y: u8| (f32::from(x) + (f32::from(y) - f32::from(x)) * t).round() as u8;
    (m(a.0, b.0), m(a.1, b.1), m(a.2, b.2))
}

/// The banner lines, light to deep blue from top to bottom.
pub fn banner(look: &Look) -> Vec<Line<'static>> {
    let last = (BANNER.len() - 1) as f32;
    BANNER
        .iter()
        .enumerate()
        .map(|(i, row)| Line::styled(*row, look.fg(mix(LIGHT, DEEP, i as f32 / last))))
        .collect()
}

/// Width and height of the scene in terminal cells.
pub fn scene_size() -> (u16, u16) {
    let width = ship().iter().map(Vec::len).max().unwrap_or(0);
    (width as u16, (SMOKE_ROWS + ship().len() + SEA_ROWS) as u16)
}

fn ship() -> Vec<Vec<char>> {
    SHIP.lines().map(|l| l.chars().collect()).collect()
}

/// A grid of braille cells, drawn dot by dot.
struct Dots {
    width: usize,
    cells: Vec<Vec<u8>>,
}

impl Dots {
    fn new(width: usize, rows: usize) -> Self {
        Self {
            width,
            cells: vec![vec![0; width]; rows],
        }
    }

    /// Sets the dot at (x, y), in dots; anything outside is ignored.
    fn set(&mut self, x: i32, y: i32) {
        if x < 0 || y < 0 {
            return;
        }
        let (x, y) = (x as usize, y as usize);
        let (col, row) = (x / 2, y / 4);
        if col >= self.width || row >= self.cells.len() {
            return;
        }
        const BITS: [[u8; 4]; 2] = [[0x01, 0x02, 0x04, 0x40], [0x08, 0x10, 0x20, 0x80]];
        self.cells[row][col] |= BITS[x % 2][y % 4];
    }

    fn char_at(&self, row: usize, col: usize) -> char {
        match self.cells[row][col] {
            0 => ' ',
            bits => char::from_u32(0x2800 + u32::from(bits)).unwrap_or(' '),
        }
    }
}

/// Cheap integer hash, for per-puff variation that stays the same every frame.
fn hash(k: u64) -> u64 {
    let x = k.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x ^ (x >> 29)
}

/// The smoke dots at `frame`: puffs leave the funnel, rise and drift with the wind.
fn smoke(frame: u64) -> Vec<(i32, i32)> {
    const EVERY: u64 = 4;
    const RISE: f32 = 0.35;
    let top = (SMOKE_ROWS * 4) as f32;
    let lifetime = (top / RISE) as u64 + 1;
    let mut dots = Vec::new();
    let first = frame.saturating_sub(lifetime) / EVERY;
    for k in first..=frame / EVERY {
        let age = frame.saturating_sub(k * EVERY);
        if k * EVERY > frame || age > lifetime {
            continue;
        }
        let age = age as f32;
        let span = (FUNNEL_DOTS.1 - FUNNEL_DOTS.0 - 2) as u64;
        let x0 = FUNNEL_DOTS.0 + 1 + (hash(k) % span) as i32;
        let wobble = 1.2 * (age * 0.25 + k as f32).sin();
        let x = (x0 as f32 + age * 0.22 + wobble).round() as i32;
        let y = (top - 1.0 - age * RISE).round() as i32;
        let size = if age < 8.0 { 1 } else { 2 };
        // Puffs thin out as they rise.
        let keep = |i: i32| y > 5 || !hash(k + i as u64).is_multiple_of(3);
        for (i, (dx, dy)) in [(0, 0), (1, 0), (0, 1), (1, 1)].into_iter().enumerate() {
            if (dx < size && dy < size) && keep(i as i32) {
                dots.push((x + dx, y - dy));
            }
        }
    }
    dots.retain(|&(x, y)| x >= 0 && y >= 0 && y < top as i32);
    dots
}

/// The sea dots at `frame`: a crest line and a sparser swell below it. `true` marks crests.
fn sea(frame: u64, width_dots: i32) -> Vec<(i32, i32, bool)> {
    let f = frame as f32;
    let mut dots = Vec::new();
    for x in 0..width_dots {
        let xf = x as f32;
        let crest = 1.5 + 1.5 * (xf * 0.35 - f * 0.3).sin();
        dots.push((x, crest.round() as i32, true));
        if !(x as u64 + frame / 2).is_multiple_of(3) {
            let swell = 5.5 + 1.2 * (xf * 0.22 + f * 0.2 + 1.0).sin();
            dots.push((x, swell.round() as i32, false));
        }
    }
    dots
}

/// The whole scene at `frame`: smoke, ship and sea, one line per terminal row.
pub fn scene(frame: u64, look: &Look) -> Vec<Line<'static>> {
    let (width, _) = scene_size();
    let width = usize::from(width);
    let ship = ship();
    let mut lines = Vec::new();

    let mut sky = Dots::new(width, SMOKE_ROWS);
    for (x, y) in smoke(frame) {
        sky.set(x, y);
    }
    for row in 0..SMOKE_ROWS {
        let t = 1.0 - row as f32 / SMOKE_ROWS as f32;
        let style = look.fg(mix(SMOKE_LOW, SMOKE_HIGH, t));
        let text: String = (0..width).map(|c| sky.char_at(row, c)).collect();
        lines.push(Line::styled(text, style));
    }

    let last = ship.len().saturating_sub(1).max(1) as f32;
    for (i, row) in ship.iter().enumerate() {
        let style = look.fg(mix(LIGHT, DEEP, i as f32 / last));
        lines.push(Line::styled(row.iter().collect::<String>(), style));
    }

    let mut water = Dots::new(width, SEA_ROWS);
    let mut crests = Dots::new(width, SEA_ROWS);
    for (x, y, crest) in sea(frame, (width * 2) as i32) {
        water.set(x, y);
        if crest {
            crests.set(x, y);
        }
    }
    for (row, crest_row) in crests.cells.iter().enumerate() {
        let mut spans: Vec<Span<'static>> = Vec::new();
        for (col, crest) in crest_row.iter().enumerate() {
            let color = if *crest != 0 { CREST } else { SEA };
            push_char(&mut spans, water.char_at(row, col), look.fg(color));
        }
        lines.push(Line::from(spans));
    }
    lines
}

/// Appends a character, merging it into the last span when the style matches.
fn push_char(spans: &mut Vec<Span<'static>>, ch: char, style: Style) {
    if let Some(last) = spans.last_mut() {
        if last.style == style {
            last.content.to_mut().push(ch);
            return;
        }
    }
    spans.push(Span::styled(ch.to_string(), style));
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |k| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| v.to_string())
        }
    }

    #[test]
    fn the_look_follows_the_terminal() {
        let look = Look::detect(env(&[
            ("TERM", "xterm-256color"),
            ("COLORTERM", "truecolor"),
        ]));
        assert_eq!(look.palette, Palette::True);
        assert!(look.animate && look.braille);
        let look = Look::detect(env(&[("TERM", "xterm-256color")]));
        assert_eq!(look.palette, Palette::Indexed);
        let look = Look::detect(env(&[("TERM", "xterm")]));
        assert_eq!(look.palette, Palette::Basic);
        assert!(!look.animate, "16 colours: no animation");
        let look = Look::detect(env(&[("TERM", "xterm-256color"), ("NO_COLOR", "1")]));
        assert_eq!(look.palette, Palette::None);
        assert!(!look.animate);
        assert!(!Look::detect(env(&[("TERM", "linux")])).braille);
    }

    #[test]
    fn the_scene_has_its_size_on_every_frame() {
        let look = Look::detect(env(&[("COLORTERM", "truecolor")]));
        let (w, h) = scene_size();
        assert_eq!((w, h), (46, 21));
        for frame in [0, 1, 7, 100, 12_345] {
            let lines = scene(frame, &look);
            assert_eq!(lines.len(), usize::from(h));
            for line in &lines {
                assert!(line.width() <= usize::from(w), "{line:?}");
            }
        }
    }

    #[test]
    fn smoke_stays_in_the_sky_and_keeps_coming() {
        for frame in 0..400 {
            for (x, y) in smoke(frame) {
                assert!(
                    (0..92).contains(&x) && (0..16).contains(&y),
                    "{frame}: {x},{y}"
                );
            }
        }
        assert!(!smoke(200).is_empty());
        assert_ne!(smoke(200), smoke(201), "it moves");
    }

    #[test]
    fn the_sea_moves_and_stays_in_its_rows() {
        let a = sea(10, 92);
        assert!(a.iter().all(|&(_, y, _)| (0..8).contains(&y)));
        assert_ne!(a, sea(11, 92));
    }

    #[test]
    fn colours_degrade_to_the_palette() {
        assert_eq!(xterm_index(0, 0, 0), 16);
        assert_eq!(xterm_index(255, 255, 255), 231);
        let plain = Look::detect(env(&[("NO_COLOR", "1")]));
        assert_eq!(plain.fg(LIGHT), Style::new());
        let basic = Look::detect(env(&[("TERM", "xterm")]));
        assert_eq!(basic.fg(LIGHT), Style::new().fg(Color::Blue));
    }
}
