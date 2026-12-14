// SPDX-License-Identifier: Apache-2.0
//! Transfer messages and their framing on QUIC streams (protocol §5, ADR-0004).
//!
//! - Control messages: `u32` big-endian length, then a CBOR map with a `type` key.
//! - Block frames on a data stream: `u32` big-endian length, a CBOR [`BlockHeader`], then
//!   `header.length` raw bytes.
//!
//! Every length read from the wire is bounded before anything is allocated.

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Largest control message accepted (an offer with many entries stays far below).
pub const MAX_CONTROL_LEN: u32 = 1 << 20;
/// Largest block header accepted.
pub const MAX_HEADER_LEN: u32 = 1 << 10;
/// Smallest allowed block size (protocol §5.1).
pub const MIN_BLOCK_SIZE: u32 = 64 * 1024;
/// Largest allowed block size (protocol §5.1).
pub const MAX_BLOCK_SIZE: u32 = 16 * 1024 * 1024;
/// Block size this implementation sends with.
pub const BLOCK_SIZE: u32 = 4 * 1024 * 1024;
/// Most entries accepted in one offer.
pub const MAX_ENTRIES: usize = 100_000;

/// A 32-byte BLAKE3 hash, encoded as a CBOR byte string.
pub type Hash = [u8; 32];

/// What an offered entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    /// A regular file.
    File,
    /// A directory (folders arrive in M2).
    Dir,
}

/// One file or directory in an [`Message::Offer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// Index of the entry within the offer.
    pub entry: u32,
    /// File or directory.
    pub kind: EntryKind,
    /// Relative path with `/` separators (protocol §5.5).
    pub path: String,
    /// Size in bytes (files only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Modification time, seconds since the Unix epoch (files only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtime: Option<u64>,
}

/// Outcome of one entry, in [`Message::EntryResult`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryStatus {
    /// Verified and moved to its final path.
    Committed,
    /// Not complete or not verified; see `missing` and `code`.
    Incomplete,
}

/// A control-stream message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum Message {
    /// The sender proposes a transfer (§5.1).
    Offer {
        /// Identifies the transfer, for logs and resume.
        transfer_id: String,
        /// Size of every block but the last of each file.
        block_size: u32,
        /// What will be sent.
        entries: Vec<Entry>,
    },
    /// The receiver takes the offer (§5.2). Resume data arrives in M2.
    Accept {},
    /// The receiver declines the offer (§5.2).
    Reject {
        /// Stable error code, normally `TRANSFER_REJECTED`.
        code: String,
        /// Why, for people.
        #[serde(default)]
        message: String,
    },
    /// The sender has sent every block of an entry (§5.4).
    EntryDone {
        /// The entry.
        entry: u32,
        /// `H("zarpa file v0", u64_le(size) || hash_0 || …)`.
        #[serde(with = "serde_bytes")]
        file_hash: Hash,
    },
    /// The receiver's verdict on an entry (§5.4).
    EntryResult {
        /// The entry.
        entry: u32,
        /// Committed or incomplete.
        status: EntryStatus,
        /// Block indices still missing, when incomplete.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        missing: Vec<u64>,
        /// Error code when incomplete, such as `FILE_HASH_MISMATCH`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
    },
}

/// The header in front of every block on a data stream (§5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    /// The entry the block belongs to.
    pub entry: u32,
    /// Block index within the entry.
    pub index: u64,
    /// BLAKE3 of the block bytes.
    #[serde(with = "serde_bytes")]
    pub hash: Hash,
    /// Number of bytes that follow.
    pub length: u32,
}

/// A framing or encoding failure.
#[derive(Debug, thiserror::Error)]
pub enum WireError {
    /// The stream failed or ended early.
    #[error("stream error: {0}")]
    Io(#[from] std::io::Error),
    /// A frame is too long, malformed or not the expected message.
    #[error("invalid message: {0}")]
    Invalid(String),
}

async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, body: &[u8]) -> Result<(), WireError> {
    let len = u32::try_from(body.len()).map_err(|_| WireError::Invalid("frame too long".into()))?;
    w.write_u32(len).await?;
    w.write_all(body).await?;
    Ok(())
}

/// Reads one length-prefixed frame; `Ok(None)` on a clean end of stream before the length.
async fn read_frame<R: AsyncRead + Unpin>(
    r: &mut R,
    max: u32,
) -> Result<Option<Vec<u8>>, WireError> {
    let len = match r.read_u32().await {
        Ok(len) => len,
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if len > max {
        return Err(WireError::Invalid(format!(
            "frame of {len} bytes exceeds {max}"
        )));
    }
    let mut body = vec![0; len as usize];
    r.read_exact(&mut body).await?;
    Ok(Some(body))
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>, WireError> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).map_err(|e| WireError::Invalid(e.to_string()))?;
    Ok(out)
}

fn decode<T: for<'de> Deserialize<'de>>(body: &[u8]) -> Result<T, WireError> {
    ciborium::from_reader(body).map_err(|e| WireError::Invalid(e.to_string()))
}

/// Writes a control message.
pub async fn write_message<W: AsyncWrite + Unpin>(
    w: &mut W,
    msg: &Message,
) -> Result<(), WireError> {
    write_cbor(w, msg).await
}

/// Reads the next control message; `Ok(None)` if the peer finished the stream.
pub async fn read_message<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<Message>, WireError> {
    read_cbor(r).await
}

/// Writes any CBOR message with the control-stream framing (also used by pairing, §4).
pub async fn write_cbor<W: AsyncWrite + Unpin>(
    w: &mut W,
    msg: &impl Serialize,
) -> Result<(), WireError> {
    write_frame(w, &encode(msg)?).await?;
    w.flush().await?;
    Ok(())
}

/// Reads the next CBOR message with the control-stream framing; `Ok(None)` at the end of the
/// stream.
pub async fn read_cbor<R: AsyncRead + Unpin, T: for<'de> Deserialize<'de>>(
    r: &mut R,
) -> Result<Option<T>, WireError> {
    match read_frame(r, MAX_CONTROL_LEN).await? {
        Some(body) => decode(&body).map(Some),
        None => Ok(None),
    }
}

/// Writes a block header and its bytes.
pub async fn write_block<W: AsyncWrite + Unpin>(
    w: &mut W,
    header: &BlockHeader,
    data: &[u8],
) -> Result<(), WireError> {
    if data.len() != header.length as usize {
        return Err(WireError::Invalid(
            "block length does not match its header".into(),
        ));
    }
    write_frame(w, &encode(header)?).await?;
    w.write_all(data).await?;
    Ok(())
}

/// Reads the next block header; `Ok(None)` at the end of the data stream. The caller must then
/// read exactly `header.length` bytes, after checking it against the offer.
pub async fn read_block_header<R: AsyncRead + Unpin>(
    r: &mut R,
) -> Result<Option<BlockHeader>, WireError> {
    match read_frame(r, MAX_HEADER_LEN).await? {
        Some(body) => decode(&body).map(Some),
        None => Ok(None),
    }
}

/// `H("zarpa file v0", u64_le(size) || hash_0 || hash_1 || …)` (protocol §5.4).
pub fn file_hash<'a>(size: u64, block_hashes: impl IntoIterator<Item = &'a Hash>) -> Hash {
    let mut h = blake3::Hasher::new_derive_key("zarpa file v0");
    h.update(&size.to_le_bytes());
    for block in block_hashes {
        h.update(block);
    }
    *h.finalize().as_bytes()
}

/// Number of blocks a file of `size` bytes has (an empty file has none).
pub fn block_count(size: u64, block_size: u32) -> u64 {
    size.div_ceil(u64::from(block_size))
}

/// Expected length of block `index` of a file of `size` bytes.
pub fn block_len(size: u64, block_size: u32, index: u64) -> Option<u32> {
    let start = index.checked_mul(u64::from(block_size))?;
    if start >= size {
        return None;
    }
    let len = (size - start).min(u64::from(block_size));
    u32::try_from(len).ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn messages_round_trip_through_frames() {
        let msgs = [
            Message::Offer {
                transfer_id: "t1".into(),
                block_size: BLOCK_SIZE,
                entries: vec![Entry {
                    entry: 0,
                    kind: EntryKind::File,
                    path: "a.txt".into(),
                    size: Some(5),
                    mtime: Some(1),
                }],
            },
            Message::Accept {},
            Message::Reject {
                code: "TRANSFER_REJECTED".into(),
                message: "no".into(),
            },
            Message::EntryDone {
                entry: 0,
                file_hash: [7; 32],
            },
            Message::EntryResult {
                entry: 0,
                status: EntryStatus::Incomplete,
                missing: vec![3],
                code: None,
            },
        ];
        let mut buf = Vec::new();
        for m in &msgs {
            write_message(&mut buf, m).await.unwrap();
        }
        let mut r = buf.as_slice();
        for m in &msgs {
            assert_eq!(read_message(&mut r).await.unwrap().as_ref(), Some(m));
        }
        assert_eq!(read_message(&mut r).await.unwrap(), None);
    }

    #[test]
    fn messages_are_cbor_maps_with_a_type_and_byte_string_hashes() {
        let body = encode(&Message::EntryDone {
            entry: 1,
            file_hash: [0xaa; 32],
        })
        .unwrap();
        let value: ciborium::Value = ciborium::from_reader(body.as_slice()).unwrap();
        let map = value.as_map().unwrap();
        let get = |k: &str| {
            map.iter()
                .find(|(key, _)| key.as_text() == Some(k))
                .map(|(_, v)| v.clone())
        };
        assert_eq!(get("type").unwrap().as_text(), Some("EntryDone"));
        assert_eq!(get("file_hash").unwrap().as_bytes().map(Vec::len), Some(32));
    }

    #[tokio::test]
    async fn unknown_keys_are_ignored() {
        let value = ciborium::Value::Map(vec![
            ("type".into(), "Accept".into()),
            ("future_field".into(), 1.into()),
        ]);
        let mut buf = Vec::new();
        write_frame(&mut buf, &encode(&value).unwrap())
            .await
            .unwrap();
        assert_eq!(
            read_message(&mut buf.as_slice()).await.unwrap(),
            Some(Message::Accept {})
        );
    }

    #[tokio::test]
    async fn oversized_and_truncated_frames_are_errors() {
        let mut big = Vec::new();
        big.extend_from_slice(&(MAX_CONTROL_LEN + 1).to_be_bytes());
        assert!(matches!(
            read_message(&mut big.as_slice()).await,
            Err(WireError::Invalid(_))
        ));

        let mut cut = Vec::new();
        cut.extend_from_slice(&10u32.to_be_bytes());
        cut.extend_from_slice(b"abc");
        assert!(matches!(
            read_message(&mut cut.as_slice()).await,
            Err(WireError::Io(_))
        ));
    }

    #[tokio::test]
    async fn blocks_round_trip_and_lengths_must_match() {
        let data = b"hello";
        let header = BlockHeader {
            entry: 0,
            index: 2,
            hash: *blake3::hash(data).as_bytes(),
            length: 5,
        };
        let mut buf = Vec::new();
        write_block(&mut buf, &header, data).await.unwrap();
        let mut r = buf.as_slice();
        assert_eq!(read_block_header(&mut r).await.unwrap(), Some(header));
        assert_eq!(r, data);
        let bad = BlockHeader {
            length: 4,
            ..header
        };
        assert!(write_block(&mut Vec::new(), &bad, data).await.is_err());
    }

    #[test]
    fn block_arithmetic() {
        let bs = MIN_BLOCK_SIZE;
        assert_eq!(block_count(0, bs), 0);
        assert_eq!(block_count(1, bs), 1);
        assert_eq!(block_count(u64::from(bs), bs), 1);
        assert_eq!(block_count(u64::from(bs) + 1, bs), 2);
        assert_eq!(block_len(u64::from(bs) + 1, bs, 0), Some(bs));
        assert_eq!(block_len(u64::from(bs) + 1, bs, 1), Some(1));
        assert_eq!(block_len(u64::from(bs) + 1, bs, 2), None);
        assert_eq!(block_len(10, bs, u64::MAX), None);
    }

    #[test]
    fn file_hash_depends_on_size_and_order() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        assert_ne!(file_hash(10, [&a, &b]), file_hash(10, [&b, &a]));
        assert_ne!(file_hash(10, [&a]), file_hash(11, [&a]));
        assert_eq!(file_hash(10, [&a, &b]), file_hash(10, vec![&a, &b]));
    }
}
