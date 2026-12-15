// SPDX-License-Identifier: Apache-2.0
//! Sending and receiving files over an authenticated connection (protocol §5, ADR-0008).
//!
//! One connection carries one transfer: a control stream opened by the sender and, when there is
//! at least one non-empty file, one data stream with every block in order. The sender hashes each
//! block as it reads it. The receiver checks every block before writing it into a temporary file,
//! checks the whole-file hash, and only then moves the file to its final name. The sender reports
//! success only after the receiver answered `committed` for every file.

use std::io::{self, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use rand_core::{OsRng, RngCore};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

use crate::api::ErrorCode;
use crate::names::{reserve, sanitize_relative};
use crate::transport::{Connection, TransportError};
use crate::wire::{
    block_count, block_len, file_hash, read_block_header, read_message, write_block, write_message,
    BlockHeader, Entry, EntryKind, EntryStatus, Hash, Message, WireError, BLOCK_SIZE,
    MAX_BLOCK_SIZE, MAX_ENTRIES, MIN_BLOCK_SIZE,
};

/// How long a receiver waits for the offer after the connection opens.
const OFFER_TIMEOUT: Duration = Duration::from_secs(30);

/// Why a transfer failed. [`TransferError::code`] gives the stable API code.
#[derive(Debug, thiserror::Error)]
pub enum TransferError {
    /// The receiver declined the offer.
    #[error("the other device declined the transfer: {0}")]
    Rejected(String),
    /// A block arrived with a hash that does not match its data.
    #[error("a block did not match its hash; the file was not saved")]
    BlockHashMismatch,
    /// The file assembled by the receiver does not match the sender's file hash.
    #[error("the received file did not match the sent one; it was not saved")]
    FileHashMismatch,
    /// Blocks are missing at the end of the transfer.
    #[error("the transfer ended before the file was complete")]
    Incomplete,
    /// A received path breaks the protocol rules.
    #[error("{0}")]
    PathNotAllowed(String),
    /// No space left for the received file.
    #[error("the receiving disk is full")]
    DiskFull,
    /// The local file could not be read or written.
    #[error("file error: {0}")]
    Io(String),
    /// The peer sent something the protocol does not allow.
    #[error("the other device broke the protocol: {0}")]
    Protocol(String),
    /// The connection failed.
    #[error("connection lost: {0}")]
    Connection(String),
}

impl TransferError {
    /// The stable error code (spec §10).
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Rejected(_) => ErrorCode::TransferRejected,
            Self::BlockHashMismatch => ErrorCode::BlockHashMismatch,
            Self::FileHashMismatch => ErrorCode::FileHashMismatch,
            Self::Incomplete | Self::Connection(_) => ErrorCode::TransferIncomplete,
            Self::PathNotAllowed(_) => ErrorCode::PathNotAllowed,
            Self::DiskFull => ErrorCode::DiskFull,
            Self::Io(_) | Self::Protocol(_) => ErrorCode::Internal,
        }
    }

    fn io(e: io::Error) -> Self {
        if e.kind() == io::ErrorKind::StorageFull {
            Self::DiskFull
        } else {
            Self::Io(e.to_string())
        }
    }
}

impl From<WireError> for TransferError {
    fn from(e: WireError) -> Self {
        match e {
            WireError::Io(e) => Self::Connection(e.to_string()),
            WireError::Invalid(m) => Self::Protocol(m),
        }
    }
}

impl From<TransportError> for TransferError {
    fn from(e: TransportError) -> Self {
        Self::Connection(e.to_string())
    }
}

/// A file that was sent and committed by the receiver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sent {
    /// The transfer ID from the offer.
    pub transfer_id: String,
    /// Bytes sent.
    pub size: u64,
    /// The whole-file hash both sides agreed on.
    pub file_hash: Hash,
}

/// Sends the file at `path` under the name `name`, calling `progress` with the bytes sent so
/// far. Returns once the receiver committed the file.
pub async fn send_file<C: Connection>(
    conn: &C,
    path: &Path,
    name: &str,
    mut progress: impl FnMut(u64) + Send,
) -> Result<Sent, TransferError> {
    let mut file = tokio::fs::File::open(path)
        .await
        .map_err(TransferError::io)?;
    let meta = file.metadata().await.map_err(TransferError::io)?;
    if !meta.is_file() {
        return Err(TransferError::Io("only regular files can be sent".into()));
    }
    let size = meta.len();
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs());
    let transfer_id = new_transfer_id();

    let (mut ctl_tx, mut ctl_rx) = conn.open_stream().await?;
    let offer = Message::Offer {
        transfer_id: transfer_id.clone(),
        block_size: BLOCK_SIZE,
        entries: vec![Entry {
            entry: 0,
            kind: EntryKind::File,
            path: name.to_string(),
            size: Some(size),
            mtime,
        }],
    };
    write_message(&mut ctl_tx, &offer).await?;
    match read_message(&mut ctl_rx).await? {
        Some(Message::Accept {}) => {}
        Some(Message::Reject { code, message }) => {
            // Lets the receiver close (see `linger`).
            let _ = ctl_tx.shutdown().await;
            return Err(match code.as_str() {
                "PATH_NOT_ALLOWED" => TransferError::PathNotAllowed(message),
                _ => TransferError::Rejected(if message.is_empty() { code } else { message }),
            });
        }
        other => {
            return Err(TransferError::Protocol(format!(
                "expected Accept, got {other:?}"
            )))
        }
    }

    let blocks = block_count(size, BLOCK_SIZE);
    let mut hashes = Vec::with_capacity(usize::try_from(blocks).unwrap_or(0));
    if blocks > 0 {
        let (mut data, _unused) = conn.open_stream().await?;
        let mut buf = vec![0u8; BLOCK_SIZE as usize];
        let mut sent = 0u64;
        for index in 0..blocks {
            let len = block_len(size, BLOCK_SIZE, index)
                .ok_or_else(|| TransferError::Io("block outside the file".into()))?;
            let chunk = &mut buf[..len as usize];
            file.read_exact(chunk).await.map_err(|e| {
                if e.kind() == io::ErrorKind::UnexpectedEof {
                    TransferError::Io("the file got shorter while it was being sent".into())
                } else {
                    TransferError::io(e)
                }
            })?;
            let hash = *blake3::hash(chunk).as_bytes();
            write_block(
                &mut data,
                &BlockHeader {
                    entry: 0,
                    index,
                    hash,
                    length: len,
                },
                chunk,
            )
            .await?;
            hashes.push(hash);
            sent += u64::from(len);
            progress(sent);
        }
        data.shutdown()
            .await
            .map_err(|e| TransferError::Connection(e.to_string()))?;
    } else {
        progress(0);
    }

    let file_hash = file_hash(size, &hashes);
    write_message(
        &mut ctl_tx,
        &Message::EntryDone {
            entry: 0,
            file_hash,
        },
    )
    .await?;
    let result = read_message(&mut ctl_rx).await?;
    // Tell the receiver we have its answer, so it can close (see `receive`).
    let _ = ctl_tx.shutdown().await;
    match result {
        Some(Message::EntryResult {
            entry: 0,
            status: EntryStatus::Committed,
            ..
        }) => Ok(Sent {
            transfer_id,
            size,
            file_hash,
        }),
        Some(Message::EntryResult { entry: 0, code, .. }) => Err(match code.as_deref() {
            Some("FILE_HASH_MISMATCH") => TransferError::FileHashMismatch,
            Some("BLOCK_HASH_MISMATCH") => TransferError::BlockHashMismatch,
            Some("DISK_FULL") => TransferError::DiskFull,
            _ => TransferError::Incomplete,
        }),
        other => Err(TransferError::Protocol(format!(
            "expected EntryResult, got {other:?}"
        ))),
    }
}

/// What a receiver learns from an offer, before it answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Incoming {
    /// The transfer ID from the offer.
    pub transfer_id: String,
    /// The offered files: sanitized relative path and size.
    pub files: Vec<(String, u64)>,
}

impl Incoming {
    /// Total bytes offered.
    pub fn total(&self) -> u64 {
        self.files.iter().map(|(_, size)| size).sum()
    }
}

/// A file that was received, verified and saved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Received {
    /// Where it was saved.
    pub path: PathBuf,
    /// Its size.
    pub size: u64,
}

/// One offered file on the receiving side.
struct Slot {
    size: u64,
    final_path: PathBuf,
    part_path: PathBuf,
    part: tokio::fs::File,
    hashes: Vec<Option<Hash>>,
    corrupt: bool,
}

impl Slot {
    fn discard(&self) {
        let _ = std::fs::remove_file(&self.part_path);
        let _ = std::fs::remove_file(&self.final_path);
    }
}

/// Receives one transfer into `download_dir`.
///
/// `decide` sees the offer and returns whether to accept it; `progress` gets the bytes received
/// so far. Files appear under their final names only once verified; anything else is removed.
pub async fn receive<C: Connection>(
    conn: &C,
    download_dir: &Path,
    decide: impl FnOnce(&Incoming) -> bool + Send,
    mut progress: impl FnMut(u64) + Send,
) -> Result<Vec<Received>, TransferError> {
    let (mut ctl_tx, mut ctl_rx) = tokio::time::timeout(OFFER_TIMEOUT, conn.accept_stream())
        .await
        .map_err(|_| TransferError::Protocol("no offer received".into()))??;
    let (transfer_id, block_size, entries) =
        match tokio::time::timeout(OFFER_TIMEOUT, read_message(&mut ctl_rx))
            .await
            .map_err(|_| TransferError::Protocol("no offer received".into()))??
        {
            Some(Message::Offer {
                transfer_id,
                block_size,
                entries,
            }) => (transfer_id, block_size, entries),
            other => {
                return Err(TransferError::Protocol(format!(
                    "expected Offer, got {other:?}"
                )))
            }
        };

    let incoming = match check_offer(&transfer_id, block_size, &entries) {
        Ok(incoming) => incoming,
        Err(err) => {
            let reject = Message::Reject {
                code: code_str(err.code()),
                message: err.to_string(),
            };
            let _ = write_message(&mut ctl_tx, &reject).await;
            let _ = ctl_tx.shutdown().await;
            linger(&mut ctl_rx).await;
            return Err(err);
        }
    };
    if !decide(&incoming) {
        let message = "declined by the receiver".to_string();
        let _ = write_message(
            &mut ctl_tx,
            &Message::Reject {
                code: "TRANSFER_REJECTED".into(),
                message: message.clone(),
            },
        )
        .await;
        let _ = ctl_tx.shutdown().await;
        linger(&mut ctl_rx).await;
        return Err(TransferError::Rejected(message));
    }

    let mut slots = Vec::with_capacity(entries.len());
    for (entry, (rel, size)) in entries.iter().zip(&incoming.files) {
        match open_slot(
            download_dir,
            rel,
            *size,
            block_size,
            &transfer_id,
            entry.entry,
        )
        .await
        {
            Ok(slot) => slots.push(slot),
            Err(err) => {
                slots.iter().for_each(Slot::discard);
                let reject = Message::Reject {
                    code: code_str(err.code()),
                    message: err.to_string(),
                };
                let _ = write_message(&mut ctl_tx, &reject).await;
                let _ = ctl_tx.shutdown().await;
                linger(&mut ctl_rx).await;
                return Err(err);
            }
        }
    }
    write_message(&mut ctl_tx, &Message::Accept {}).await?;

    let outcome = receive_blocks(conn, &mut slots, block_size, &mut progress).await;
    if let Err(err) = outcome {
        slots.iter().for_each(Slot::discard);
        return Err(err);
    }

    // One EntryDone per file, then the verdicts.
    let mut received = Vec::new();
    let mut first_error = None;
    for _ in 0..slots.len() {
        let (entry, sent_hash) = match read_message(&mut ctl_rx).await {
            Ok(Some(Message::EntryDone { entry, file_hash })) => (entry, file_hash),
            Ok(other) => {
                slots.iter().for_each(Slot::discard);
                return Err(TransferError::Protocol(format!(
                    "expected EntryDone, got {other:?}"
                )));
            }
            Err(e) => {
                slots.iter().for_each(Slot::discard);
                return Err(e.into());
            }
        };
        let Some(slot) = slots.get_mut(entry as usize) else {
            slots.iter().for_each(Slot::discard);
            return Err(TransferError::Protocol(
                "EntryDone for an unknown entry".into(),
            ));
        };
        let verdict = finish_slot(slot, &sent_hash).await;
        let result = match &verdict {
            Ok(()) => {
                received.push(Received {
                    path: slot.final_path.clone(),
                    size: slot.size,
                });
                Message::EntryResult {
                    entry,
                    status: EntryStatus::Committed,
                    missing: vec![],
                    code: None,
                }
            }
            Err((missing, err)) => {
                slot.discard();
                let code = Some(code_str(err.code()));
                Message::EntryResult {
                    entry,
                    status: EntryStatus::Incomplete,
                    missing: missing.clone(),
                    code,
                }
            }
        };
        if let Err((_, err)) = verdict {
            first_error.get_or_insert(err);
        }
        write_message(&mut ctl_tx, &result).await?;
    }
    let _ = ctl_tx.shutdown().await;
    linger(&mut ctl_rx).await;

    match first_error {
        Some(err) => Err(err),
        None => Ok(received),
    }
}

/// Keeps the connection open until the sender has read our last message: it finishes its
/// control stream, or closes the connection, only after that. Closing first would lose the
/// message in flight.
async fn linger<R: tokio::io::AsyncRead + Unpin>(ctl_rx: &mut R) {
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), ctl_rx.read_to_end(&mut rest)).await;
}

fn check_offer(
    transfer_id: &str,
    block_size: u32,
    entries: &[Entry],
) -> Result<Incoming, TransferError> {
    let bad = |m: &str| Err(TransferError::Protocol(m.to_string()));
    if !(MIN_BLOCK_SIZE..=MAX_BLOCK_SIZE).contains(&block_size) {
        return bad("block size out of range");
    }
    if entries.is_empty() || entries.len() > MAX_ENTRIES {
        return bad("wrong number of entries");
    }
    let mut files = Vec::with_capacity(entries.len());
    for (i, e) in entries.iter().enumerate() {
        if e.entry as usize != i {
            return bad("entries are not numbered in order");
        }
        if e.kind != EntryKind::File {
            return Err(TransferError::Rejected(
                "folders are not supported yet".into(),
            ));
        }
        let Some(size) = e.size else {
            return bad("file without a size");
        };
        let parts =
            sanitize_relative(&e.path).map_err(|p| TransferError::PathNotAllowed(p.to_string()))?;
        files.push((parts.join("/"), size));
    }
    Ok(Incoming {
        transfer_id: transfer_id.to_string(),
        files,
    })
}

async fn open_slot(
    dir: &Path,
    rel: &str,
    size: u64,
    block_size: u32,
    transfer_id: &str,
    entry: u32,
) -> Result<Slot, TransferError> {
    let parts: Vec<String> = rel.split('/').map(str::to_owned).collect();
    let dir = dir.to_path_buf();
    let final_path = tokio::task::spawn_blocking(move || -> io::Result<PathBuf> {
        std::fs::create_dir_all(&dir)?;
        let (final_path, _placeholder) = reserve(&dir, &parts)?;
        Ok(final_path)
    })
    .await
    .map_err(|e| TransferError::Io(e.to_string()))?
    .map_err(TransferError::io)?;
    let file_name = final_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let short_id: String = transfer_id
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(8)
        .collect();
    let part_path =
        final_path.with_file_name(format!(".{file_name}.{short_id}-{entry}.zarpa-part"));
    let part = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&part_path)
        .await
        .map_err(|e| {
            let _ = std::fs::remove_file(&final_path);
            TransferError::io(e)
        })?;
    let blocks = usize::try_from(block_count(size, block_size))
        .map_err(|_| TransferError::Protocol("file too large".into()))?;
    if let Err(e) = part.set_len(size).await {
        let _ = std::fs::remove_file(&part_path);
        let _ = std::fs::remove_file(&final_path);
        return Err(TransferError::io(e));
    }
    Ok(Slot {
        size,
        final_path,
        part_path,
        part,
        hashes: vec![None; blocks],
        corrupt: false,
    })
}

async fn receive_blocks<C: Connection>(
    conn: &C,
    slots: &mut [Slot],
    block_size: u32,
    progress: &mut (impl FnMut(u64) + Send),
) -> Result<(), TransferError> {
    if slots.iter().all(|s| s.hashes.is_empty()) {
        progress(0);
        return Ok(());
    }
    let (_unused, mut data) = conn.accept_stream().await?;
    let mut buf = vec![0u8; block_size as usize];
    let mut received = 0u64;
    while let Some(header) = read_block_header(&mut data).await? {
        let slot = slots
            .get_mut(header.entry as usize)
            .ok_or_else(|| TransferError::Protocol("block for an unknown entry".into()))?;
        let expected = block_len(slot.size, block_size, header.index)
            .ok_or_else(|| TransferError::Protocol("block index outside the file".into()))?;
        if header.length != expected {
            return Err(TransferError::Protocol("block of the wrong length".into()));
        }
        let chunk = &mut buf[..expected as usize];
        data.read_exact(chunk)
            .await
            .map_err(|e| TransferError::Connection(e.to_string()))?;
        if blake3::hash(chunk).as_bytes() != &header.hash {
            // Never written; the entry ends incomplete with BLOCK_HASH_MISMATCH.
            slot.corrupt = true;
            continue;
        }
        let offset = header.index * u64::from(block_size);
        slot.part
            .seek(SeekFrom::Start(offset))
            .await
            .map_err(TransferError::io)?;
        slot.part
            .write_all(chunk)
            .await
            .map_err(TransferError::io)?;
        let index =
            usize::try_from(header.index).map_err(|_| TransferError::Protocol("index".into()))?;
        if slot.hashes[index].replace(header.hash).is_none() {
            received += u64::from(expected);
            progress(received);
        }
    }
    Ok(())
}

/// Checks a file against the sender's hash and commits it; on failure returns the missing
/// indices and the error.
async fn finish_slot(slot: &mut Slot, sent: &Hash) -> Result<(), (Vec<u64>, TransferError)> {
    let missing: Vec<u64> = slot
        .hashes
        .iter()
        .enumerate()
        .filter(|(_, h)| h.is_none())
        .map(|(i, _)| i as u64)
        .collect();
    if slot.corrupt {
        return Err((missing, TransferError::BlockHashMismatch));
    }
    if !missing.is_empty() {
        return Err((missing, TransferError::Incomplete));
    }
    let ours = file_hash(slot.size, slot.hashes.iter().flatten());
    if &ours != sent {
        return Err((vec![], TransferError::FileHashMismatch));
    }
    let io_err = |e| (vec![], TransferError::io(e));
    slot.part.sync_all().await.map_err(io_err)?;
    // Replaces the empty placeholder that holds the final name (see `names::reserve`).
    tokio::fs::rename(&slot.part_path, &slot.final_path)
        .await
        .map_err(io_err)?;
    Ok(())
}

/// The wire form of an error code, such as `TRANSFER_REJECTED`.
fn code_str(code: ErrorCode) -> String {
    serde_json::to_value(code)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| "INTERNAL".into())
}

/// A random transfer ID in UUID v4 text form.
pub fn new_transfer_id() -> String {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::identity::{DeviceId, Identity};
    use crate::transport::{BindScope, IrohTransport, PeerAddr, Transport, TrustPolicy};
    use std::sync::Arc;

    async fn pair() -> (IrohTransport, IrohTransport) {
        let scope = BindScope::Loopback;
        let (a, b) = (
            Identity::from_secret([1; 32]),
            Identity::from_secret([2; 32]),
        );
        let (ia, ib) = (a.id(), b.id());
        let ta: Arc<dyn TrustPolicy> = Arc::new(move |id: &DeviceId| *id == ib);
        let tb: Arc<dyn TrustPolicy> = Arc::new(move |id: &DeviceId| *id == ia);
        (
            IrohTransport::bind(a.secret(), ta, scope).await.unwrap(),
            IrohTransport::bind(b.secret(), tb, scope).await.unwrap(),
        )
    }

    /// Sends `data` named `name` from a fresh pair and returns both outcomes.
    async fn run(
        data: &[u8],
        name: &str,
        dest: &Path,
        accept: bool,
    ) -> (
        Result<Sent, TransferError>,
        Result<Vec<Received>, TransferError>,
    ) {
        let (a, b) = pair().await;
        let src = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(src.path(), data).unwrap();
        let to = PeerAddr {
            id: b.local_id(),
            direct: b.local_addrs(),
        };
        let dest = dest.to_path_buf();
        let recv = tokio::spawn(async move {
            let conn = b.accept().await.unwrap();
            receive(&conn, &dest, |_| accept, |_| {}).await
        });
        let conn = a.connect(&to).await.unwrap();
        let sent = send_file(&conn, src.path(), name, |_| {}).await;
        (sent, recv.await.unwrap())
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 7 % 251) as u8).collect()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_multi_block_file_arrives_identical_and_verified() {
        let dir = tempfile::tempdir().unwrap();
        let data = pattern(BLOCK_SIZE as usize * 2 + 12_345);
        let (sent, got) = run(&data, "video.mp4", dir.path(), true).await;
        let sent = sent.unwrap();
        let got = got.unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].path, dir.path().join("video.mp4"));
        assert_eq!(std::fs::read(&got[0].path).unwrap(), data);
        assert_eq!(sent.size, data.len() as u64);
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1, "temporary files left behind: {names:?}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn empty_files_and_name_clashes() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("empty.txt"), "keep me").unwrap();
        let (sent, got) = run(b"", "empty.txt", dir.path(), true).await;
        sent.unwrap();
        let got = got.unwrap();
        assert_eq!(got[0].path, dir.path().join("empty (1).txt"));
        assert_eq!(std::fs::read(&got[0].path).unwrap(), b"");
        assert_eq!(
            std::fs::read_to_string(dir.path().join("empty.txt")).unwrap(),
            "keep me"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_declined_offer_is_rejected_and_leaves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (sent, got) = run(b"hi", "a.txt", dir.path(), false).await;
        assert!(matches!(sent, Err(TransferError::Rejected(_))), "{sent:?}");
        assert!(matches!(got, Err(TransferError::Rejected(_))));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn hostile_names_are_refused_before_anything_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let inner = dir.path().join("downloads");
        for name in ["../escape.txt", "/etc/passwd", "a/../../b"] {
            let (sent, got) = run(b"x", name, &inner, true).await;
            assert!(
                matches!(sent, Err(TransferError::PathNotAllowed(_))),
                "{name}: {sent:?}"
            );
            assert!(
                matches!(got, Err(TransferError::PathNotAllowed(_))),
                "{name}: {got:?}"
            );
        }
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            0,
            "something was written"
        );
    }

    /// A sender that lies about one block's hash: nothing is saved and both sides say why.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_corrupt_block_is_never_saved() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = pair().await;
        let to = PeerAddr {
            id: b.local_id(),
            direct: b.local_addrs(),
        };
        let dest = dir.path().to_path_buf();
        let recv = tokio::spawn(async move {
            let conn = b.accept().await.unwrap();
            receive(&conn, &dest, |_| true, |_| {}).await
        });
        let conn = a.connect(&to).await.unwrap();
        let data = pattern(1000);
        let (mut ctl_tx, mut ctl_rx) = conn.open_stream().await.unwrap();
        let entry = Entry {
            entry: 0,
            kind: EntryKind::File,
            path: "f.bin".into(),
            size: Some(1000),
            mtime: None,
        };
        write_message(
            &mut ctl_tx,
            &Message::Offer {
                transfer_id: "t".into(),
                block_size: BLOCK_SIZE,
                entries: vec![entry],
            },
        )
        .await
        .unwrap();
        assert_eq!(
            read_message(&mut ctl_rx).await.unwrap(),
            Some(Message::Accept {})
        );
        let (mut tx, _rx) = conn.open_stream().await.unwrap();
        let wrong = BlockHeader {
            entry: 0,
            index: 0,
            hash: [9; 32],
            length: 1000,
        };
        write_block(&mut tx, &wrong, &data).await.unwrap();
        tx.shutdown().await.unwrap();
        let real = file_hash(1000, [blake3::hash(&data).as_bytes()]);
        write_message(
            &mut ctl_tx,
            &Message::EntryDone {
                entry: 0,
                file_hash: real,
            },
        )
        .await
        .unwrap();
        let verdict = read_message(&mut ctl_rx).await.unwrap();
        ctl_tx.shutdown().await.unwrap();
        assert!(
            matches!(verdict, Some(Message::EntryResult { status: EntryStatus::Incomplete, ref code, .. }) if code.as_deref() == Some("BLOCK_HASH_MISMATCH")),
            "{verdict:?}"
        );
        assert!(matches!(
            recv.await.unwrap(),
            Err(TransferError::BlockHashMismatch)
        ));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    /// Throughput on loopback: raw QUIC stream vs the whole engine. Run with
    /// `cargo test --release -p zarpa-core throughput -- --ignored --nocapture`;
    /// `ZARPA_BENCH_DIR` picks the folder for the files (default: the temp folder).
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "benchmark; run in release"]
    async fn throughput() {
        const MIB: usize = 1024 * 1024;
        let size = 1024 * MIB;
        let base = std::env::var_os("ZARPA_BENCH_DIR").map(std::path::PathBuf::from);
        let dir = match &base {
            Some(b) => tempfile::tempdir_in(b).unwrap(),
            None => tempfile::tempdir().unwrap(),
        };
        let mib_s = |t: std::time::Instant| size as f64 / MIB as f64 / t.elapsed().as_secs_f64();

        let (a, b) = pair().await;
        let to = PeerAddr {
            id: b.local_id(),
            direct: b.local_addrs(),
        };
        let recv = tokio::spawn(async move {
            let conn = b.accept().await.unwrap();
            let (_tx, mut rx) = conn.accept_stream().await.unwrap();
            let mut buf = vec![0u8; 4 * MIB];
            for _ in 0..size / buf.len() {
                rx.read_exact(&mut buf).await.unwrap();
            }
            b
        });
        let conn = a.connect(&to).await.unwrap();
        let start = std::time::Instant::now();
        let (mut tx, _rx) = conn.open_stream().await.unwrap();
        let block = vec![7u8; 4 * MIB];
        for _ in 0..size / block.len() {
            tx.write_all(&block).await.unwrap();
        }
        let b = recv.await.unwrap();
        println!("raw QUIC stream : {:>6.0} MiB/s", mib_s(start));

        let src = dir.path().join("src.bin");
        std::fs::write(&src, pattern(size)).unwrap();
        let dest = dir.path().join("out");
        let recv = tokio::spawn(async move {
            let conn = b.accept().await.unwrap();
            receive(&conn, &dest, |_| true, |_| {}).await
        });
        let conn = a.connect(&to).await.unwrap();
        let start = std::time::Instant::now();
        send_file(&conn, &src, "f.bin", |_| {}).await.unwrap();
        recv.await.unwrap().unwrap();
        println!(
            "engine, to disk : {:>6.0} MiB/s  ({})",
            mib_s(start),
            dir.path().display()
        );
    }

    #[test]
    fn transfer_ids_are_uuid_v4_text() {
        let id = new_transfer_id();
        assert_eq!(id.len(), 36);
        assert_eq!(id.as_bytes()[14], b'4');
        assert_ne!(id, new_transfer_id());
    }
}
