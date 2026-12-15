# 8. Streaming transfer integrity

- Status: accepted
- Date: 2026-12-14

## Context

The protocol draft put one BLAKE3 hash per block in the offer. The sender must then read every file in full
before sending the first byte: tens of seconds for 50 GB on a fast NVMe drive, several minutes on a hard disk or SD card.
The M1.1 spike also acknowledged a transfer when its streams ended, even with blocks missing.

QUIC's TLS encryption already authenticates every byte in transit, and the peer is a paired device. The hashes
do not defend against the network; they make resume safe and catch disk or memory corruption at either end.

## Decision

- The offer lists files (path, size, modification time) and no hashes.
- Each block travels with its BLAKE3 hash, computed by the sender while reading. The receiver checks it before
  writing to a temporary file and records it in a resume journal.
- After the last block the sender sends a file hash over the ordered block hashes and the size. The receiver
  computes it from its journal without reading the file again, and commits the file only on a match.
- Every entry ends with an explicit `committed` or `incomplete` result; success is reported only after all
  entries are committed.
- On resume the receiver lists the blocks it holds with their hashes; the sender re-reads and hashes those blocks
  and resends only the ones that differ.

## Consequences

- Sending starts as soon as files are listed, whatever their size.
- A file edited between attempts is still received correctly; the cost is that the sender re-reads already
  delivered blocks on resume (at disk speed, without sending them).
- A malicious paired peer can still send arbitrary content with matching hashes. That is outside the threat
  model: a paired device is trusted to send files.
- The file hash is Zarpa-specific (a hash over block hashes), not the plain BLAKE3 of the file, so it cannot be
  compared with `b3sum` output. Showing a plain BLAKE3 would need a second pass and is not required.

## Alternatives considered

- **All hashes up front (revision 1):** a slow start on large files. Rejected.
- **iroh-blobs (BLAKE3 verified streaming):** strong and well tested, but needs a full hash of each file before
  serving it, which brings back the slow start, and ties the transfer format to another crate's wire protocol.
  Worth revisiting for Phase 3 links, where content addressing helps.
- **No hashes, trust QUIC alone:** simplest, but resume after a restart could mix old and new data undetected.
