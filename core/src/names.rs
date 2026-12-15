// SPDX-License-Identifier: Apache-2.0
//! Turning names received from a peer into safe paths inside the download folder (protocol §5.5).
//!
//! A received path is hostile input. It must be relative, made of plain components, and every
//! component is rewritten so that it is a valid, harmless name on Windows, macOS and Linux.
//! Files are created only inside the download folder, without following symbolic links, and an
//! existing file is never overwritten.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

/// Longest component kept, in bytes (most file systems allow 255).
const MAX_COMPONENT_BYTES: usize = 200;
/// Most clash suffixes tried: `name (1).ext` … `name (999).ext`.
const MAX_CLASH: u32 = 999;

/// Why a received path cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("path not allowed: {0}")]
pub struct PathNotAllowed(pub String);

const WINDOWS_RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Checks a received path against the protocol rules and returns its sanitized components.
///
/// Rejected outright: empty paths, absolute paths, backslashes, drive letters, empty, `.` or
/// `..` components, NUL and control characters. Characters that are only invalid on some file
/// systems are replaced instead.
pub fn sanitize_relative(path: &str) -> Result<Vec<String>, PathNotAllowed> {
    let deny = |why: &str| Err(PathNotAllowed(why.to_string()));
    if path.is_empty() {
        return deny("empty path");
    }
    if path.starts_with('/') {
        return deny("absolute path");
    }
    if path.contains('\\') {
        return deny("backslash in path");
    }
    if path.chars().any(char::is_control) {
        return deny("control character in path");
    }
    let mut out = Vec::new();
    for (i, part) in path.split('/').enumerate() {
        match part {
            "" => return deny("empty component"),
            "." | ".." => return deny("dot component"),
            _ => {}
        }
        if i == 0 && part.len() >= 2 && part.as_bytes()[1] == b':' {
            return deny("drive letter");
        }
        out.push(sanitize_component(part));
    }
    Ok(out)
}

/// Rewrites one component so it is a valid, ordinary name on every supported OS.
pub fn sanitize_component(name: &str) -> String {
    let mut s: String = name
        .chars()
        .filter(|c| !is_invisible(*c))
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '|' | '?' | '*' => '_',
            c => c,
        })
        .collect();
    // Windows drops trailing dots and spaces, which would change the name silently.
    while s.ends_with('.') || s.ends_with(' ') {
        s.pop();
    }
    let s = s.trim_start().to_string();
    let mut s = if s.is_empty() { "_".to_string() } else { s };
    let stem = s.split('.').next().unwrap_or("").to_ascii_uppercase();
    if WINDOWS_RESERVED.contains(&stem.as_str()) {
        s.insert(0, '_');
    }
    // Hidden or special on Unix: keep the name, but never as a dot file.
    if s.starts_with('.') {
        s.insert(0, '_');
    }
    truncate_bytes(&s, MAX_COMPONENT_BYTES)
}

fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
}

/// Cuts `s` to at most `max` bytes, keeping the extension and whole characters.
fn truncate_bytes(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let (stem, ext) = split_ext(s);
    let ext = if ext.len() < max / 2 { ext } else { "" };
    let mut cut = max - ext.len();
    while !stem.is_char_boundary(cut.min(stem.len())) {
        cut -= 1;
    }
    format!("{}{ext}", &stem[..cut.min(stem.len())])
}

/// `("photo", ".jpg")`; a leading dot is not an extension.
fn split_ext(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    }
}

/// `name.ext`, `name (1).ext`, `name (2).ext`, …
fn clash_name(name: &str, n: u32) -> String {
    if n == 0 {
        return name.to_string();
    }
    let (stem, ext) = split_ext(name);
    format!("{stem} ({n}){ext}")
}

/// Creates the parent folders of `components` inside `root`, refusing symbolic links.
fn safe_parent(root: &Path, components: &[String]) -> io::Result<PathBuf> {
    let mut dir = root.to_path_buf();
    for part in &components[..components.len().saturating_sub(1)] {
        dir.push(part);
        match fs::symlink_metadata(&dir) {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "a file or link is in the way of a folder",
                ))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => fs::create_dir(&dir)?,
            Err(e) => return Err(e),
        }
    }
    Ok(dir)
}

/// Reserves a final path for a received file inside `root` and returns it with the empty file
/// that holds the name.
///
/// The name is claimed with `create_new`, so an existing file is never overwritten and a
/// symbolic link planted at that name is never followed; on a clash `name (1).ext` is tried, and
/// so on. The caller later replaces the empty file with the verified data by renaming.
pub fn reserve(root: &Path, components: &[String]) -> io::Result<(PathBuf, File)> {
    let Some(name) = components.last() else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty path"));
    };
    let dir = safe_parent(root, components)?;
    for n in 0..=MAX_CLASH {
        let path = dir.join(clash_name(name, n));
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "too many files with this name",
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn ok(p: &str) -> Vec<String> {
        sanitize_relative(p).unwrap()
    }

    #[test]
    fn traversal_and_absolute_paths_are_rejected() {
        for bad in [
            "",
            "/etc/passwd",
            "../x",
            "a/../b",
            "a/./b",
            "a//b",
            "a/",
            "C:/x",
            "c:x",
            "a\\b",
            "..\\x",
            "a\0b",
            "a\nb",
            ".",
        ] {
            assert!(sanitize_relative(bad).is_err(), "{bad:?} was accepted");
        }
    }

    #[test]
    fn plain_paths_pass_through() {
        assert_eq!(ok("holiday.mp4"), ["holiday.mp4"]);
        assert_eq!(
            ok("videos/2026/holiday.mp4"),
            ["videos", "2026", "holiday.mp4"]
        );
        assert_eq!(ok("Ñandú (copia).txt"), ["Ñandú (copia).txt"]);
    }

    #[test]
    fn unsafe_names_are_rewritten() {
        assert_eq!(sanitize_component("a<b>:c\"d|e?f*g"), "a_b__c_d_e_f_g");
        assert_eq!(sanitize_component("CON"), "_CON");
        assert_eq!(sanitize_component("con.txt"), "_con.txt");
        assert_eq!(sanitize_component("Lpt9.log"), "_Lpt9.log");
        assert_eq!(sanitize_component("CONSOLE.txt"), "CONSOLE.txt");
        assert_eq!(sanitize_component("name. . "), "name");
        assert_eq!(sanitize_component(".bashrc"), "_.bashrc");
        assert_eq!(sanitize_component("..."), "_");
        assert_eq!(sanitize_component("evil\u{202E}gnp.exe"), "evilgnp.exe");
    }

    #[test]
    fn long_names_keep_their_extension_and_whole_characters() {
        let long = format!("{}.jpg", "ñ".repeat(300));
        let s = sanitize_component(&long);
        assert!(s.len() <= MAX_COMPONENT_BYTES);
        assert!(s.ends_with(".jpg"));
    }

    #[test]
    fn clashes_get_a_number_before_the_extension() {
        assert_eq!(clash_name("a.tar.gz", 0), "a.tar.gz");
        assert_eq!(clash_name("a.tar.gz", 1), "a.tar (1).gz");
        assert_eq!(clash_name("notes", 2), "notes (2)");
        assert_eq!(clash_name("_.bashrc", 1), "_ (1).bashrc");
    }

    #[test]
    fn reserve_never_overwrites_and_creates_folders() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("a.txt"), "old").unwrap();
        let (p1, _) = reserve(dir.path(), &ok("a.txt")).unwrap();
        let (p2, _) = reserve(dir.path(), &ok("a.txt")).unwrap();
        assert_eq!(p1, dir.path().join("a (1).txt"));
        assert_eq!(p2, dir.path().join("a (2).txt"));
        assert_eq!(fs::read_to_string(dir.path().join("a.txt")).unwrap(), "old");
        let (p3, _) = reserve(dir.path(), &ok("x/y/z.bin")).unwrap();
        assert_eq!(p3, dir.path().join("x/y/z.bin"));
    }

    #[cfg(unix)]
    #[test]
    fn reserve_does_not_follow_symbolic_links() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("sub")).unwrap();
        assert!(reserve(dir.path(), &ok("sub/f.txt")).is_err());
        // A link planted at the file name counts as taken, and is left alone.
        std::os::unix::fs::symlink(outside.path().join("t"), dir.path().join("f.txt")).unwrap();
        let (p, _) = reserve(dir.path(), &ok("f.txt")).unwrap();
        assert_eq!(p, dir.path().join("f (1).txt"));
        assert!(!outside.path().join("t").exists());
        assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0);
    }
}
