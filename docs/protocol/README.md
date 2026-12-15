# Zarpa Protocol — Draft v0

Status: **draft**, not stable. Wire compatibility is not guaranteed before 1.0.
The key words MUST, SHOULD and MAY are used as in RFC 2119.

Message encoding is defined by ADR-0004 (CBOR, accepted); this draft specifies messages
semantically (fields and meaning), not byte layouts. Pairing follows ADR-0007 and transfer
integrity follows ADR-0008.

## 1. Transport

- Peers communicate over QUIC with TLS 1.3, provided by iroh 1.x (ADR-0005).
- Each peer authenticates with its Ed25519 identity key (the iroh endpoint ID). Peers MUST NOT rely on
  certificate authorities. The key authenticated in the handshake is the only identity a peer may act on;
  self-reported keys or names MUST NOT be used to authenticate.
- Two ALPN identifiers are defined:

  | ALPN | Accepted from | Use |
  |---|---|---|
  | `zarpa/0` | trusted keys only | transfers (§5) |
  | `zarpa-pair/0` | any key, only while a pairing window is open | pairing (§4) |

- On `zarpa/0` a peer MUST close a connection from a key that is not in its trust list, with the
  error `DEVICE_NOT_PAIRED`, before reading any stream.
- On `zarpa-pair/0` a peer MUST refuse every connection when no pairing window is open, and MUST accept at
  most one pairing session per window.
- A third-party implementation needs a QUIC stack compatible with iroh's handshake conventions (ADR-0005).

## 2. Identity

- A device identity is an Ed25519 key pair. The **device ID** is the public key. In text form
  (API, CLI, files) it is written as 64 lowercase hexadecimal characters; the first 8 are used
  as a short display form only and MUST NOT be used to authenticate a peer.
- The display name is a human label, MUST NOT be used for authentication and MAY be changed at any time.
  Names received from peers are untrusted input: receivers MUST strip control and invisible formatting
  characters and limit them to 64 characters.

## 3. Discovery

- Devices advertise over mDNS with their device ID and their addresses, using iroh's local-network
  lookup (`iroh-mdns-address-lookup`) with the service name `zarpa0`: records are named
  `<endpoint id>._zarpa0._udp.local`, where the endpoint ID is the device ID in iroh's encoding.
- A device MAY leave addresses on virtual and VPN interfaces out of its advertisement. The address
  order is not preserved by mDNS, so receivers order the addresses themselves (implementations
  SHOULD prefer addresses on the same subnet as one of their physical interfaces).
- The advertisement MUST NOT contain the display name, a user name or a device model, except while a
  pairing window is open (§4). During a window it carries the flag `pairing=1` and the display name; both
  MUST be removed when the window closes.
- Both travel in iroh's user-data TXT attribute: `pairing=1;<display name>` while a window is open (cut to
  245 bytes at a character boundary), and `pairing=0` otherwise. A device writes `pairing=0` rather than
  removing the attribute, so that no stale name survives in other devices' caches. Receivers sanitize the
  name as in §2.
- Receivers of an advertisement MUST treat every field as untrusted; an advertised device ID is only a
  hint to dial, and is proven by the TLS handshake.

## 4. Pairing

Pairing is the only way an unknown key becomes trusted. It runs on `zarpa-pair/0`, only inside a
**pairing window**: opened by a person on the device, at most 2 minutes long, closed on success, on
cancel and on any failed or rejected attempt.

Messages are CBOR maps with a `type` key, framed as on the control stream (§5.0), on one bidirectional stream
opened by `A`. A connection that arrives while no window is open, or after the window already took one, is
closed with QUIC application code 2 (`no pairing window`); `A` reports `PAIRING_WINDOW_CLOSED`. Either side
can end the exchange with `PairFailed { code }`. Each side finishes its half of the stream after its last
message and waits for the peer's half to finish before closing, as in §5.0.

Below, `A` is the device that dials and `B` the device that accepts. `id_A` and `id_B` are the keys
authenticated in the TLS handshake. `H(context, data)` is BLAKE3 in key-derivation mode with the given
context string. `||` is concatenation.

### 4.1 QR method

1. `B` opens a window and shows a QR code with the URI
   `zarpa://pair?v=0&id=<id_B hex>&addr=<addresses>&s=<secret>`, where `secret` is 16 random bytes
   (base64url, no padding), fresh for this window, and `addresses` is a comma-separated list of at most 16
   socket addresses (`192.168.0.5:4000,[fd00::5]:4000`). Readers ignore fields they do not know.
2. `A` scans it and dials `B` on `zarpa-pair/0`, **expecting key `id_B`** (the dial fails otherwise).
3. `A` sends `PairProof { proof, name }` with
   `proof = H("zarpa pair qr v0", secret || id_A || id_B)`.
4. `B` compares `proof` in constant time. On a match it sends `PairDone { name }` and both store each
   other as trusted; otherwise it sends `PairFailed { code: PAIRING_CODE_MISMATCH }` and closes the window.

The QR delivers `id_B` authentically and the proof binds the secret to `id_A`, so no code comparison
is needed.

### 4.2 Code-comparison method

Both devices have a window open. `A` dials `B`, chosen by the user from the devices advertising `pairing=1`.

1. `A` draws a 32-byte nonce `n_A` and sends `PairCommit { c, name }` with
   `c = H("zarpa pair sas v0 commit", id_A || id_B || n_A)`.
2. `B` draws a 32-byte nonce `n_B` and sends `PairNonce { n_B, name }`.
3. `A` sends `PairReveal { n_A }`. `B` checks that it matches `c`; if not, it fails with
   `PAIRING_CODE_MISMATCH`.
4. Both compute `code = u32_le(H("zarpa pair sas v0 code", id_A || id_B || n_A || n_B)[0..4]) mod 1_000_000`,
   show it as 6 digits, and ask the user to confirm that both screens show the same code.
5. Each side sends `PairConfirm { accepted }`. Only when both accepted do both store each other as trusted.

`A` commits to `n_A` before it sees `n_B`, and `B` sends `n_B` before it sees `n_A`, so an attacker in the
middle cannot choose its values to make the two codes agree; it succeeds with probability 10⁻⁶ per window.
Deriving the code from the TLS session alone is NOT sufficient (ADR-0007).

## 5. Transfer

A connection on `zarpa/0` carries one **control stream**, opened by the sender, and zero or more **data
streams**. Sizes are in bytes; times are seconds since the Unix epoch.

### 5.0 Framing

- Both kinds of stream are QUIC bidirectional streams opened by the sender; the control stream is the first.
- On the control stream every message is a `u32` big-endian length followed by that many bytes of a CBOR map
  whose `type` key names the message (`Offer`, `Accept`, `Reject`, `EntryDone`, `EntryResult`). Receivers MUST
  reject a control message longer than 1 MiB.
- On a data stream every block is a `u32` big-endian length, a CBOR map with the block header (§5.3, at most
  1 KiB), then the block's raw bytes. Hashes are CBOR byte strings of 32 bytes.
- The sender finishes a data stream after its last block. Each side finishes its half of the control stream
  after its last message; the receiver keeps the connection open until the sender has finished its half, so
  that its last `EntryResult` is never lost by closing early.

### 5.1 Offer

```json
{
  "type": "Offer",
  "transfer_id": "b6c1f0e2-0d6a-4f0e-9c0b-3f0f6a1d2e11",
  "block_size": 4194304,
  "entries": [
    { "entry": 0, "kind": "file", "path": "videos/holiday.mp4", "size": 8388608, "mtime": 1798000000 },
    { "entry": 1, "kind": "dir",  "path": "videos/empty" }
  ]
}
```

The offer carries no block hashes, so the sender can send it as soon as the files are listed.
`block_size` MUST be between 64 KiB and 16 MiB.

### 5.2 Answer

The receiver answers `Accept` or `Reject { code, message }`: `TRANSFER_REJECTED` when it declines, or
`PATH_NOT_ALLOWED` when an offered path breaks §5.5. An offer is rejected as a whole, before any file is created. A receiver accepts offers from paired
devices automatically unless its user enabled "ask before receiving".

`Accept` MAY carry, per file entry, the blocks the receiver already holds from an earlier, interrupted
attempt (`resume: [{ "entry": 0, "have": [{ "index": 0, "hash": "<32 bytes>" }] }]`). A receiver MUST offer
only blocks from an earlier attempt by the same peer with the same path, size and modification time.

### 5.3 Blocks

- A data stream carries block frames: `entry`, `index`, `hash` (BLAKE3 of the block, 32 bytes), `length`,
  followed by `length` raw bytes. Every block is exactly `block_size` bytes except the last block of a file.
- The sender hashes each block while reading it. For blocks listed in `have`, the sender reads and hashes
  its current data and resends the block only if the hash differs.
- The receiver MUST check each block against its frame hash before writing it, MUST reject a block whose
  `entry` or `index` is not part of the offer, and writes blocks into a temporary file, never into the final path.

### 5.4 Completion

- After the last block of an entry the sender sends `EntryDone { entry, file_hash }` on the control stream,
  where `file_hash = H("zarpa file v0", u64_le(size) || hash_0 || hash_1 || …)` over the hashes of all its
  blocks in order (including blocks it did not resend).
- The receiver computes the same value from the blocks it holds. On a match it moves the temporary file to
  its final path and answers `EntryResult { entry, status: "committed" }`. Otherwise it answers
  `status: "incomplete"` with `missing: [indices]` and a `code` (`TRANSFER_INCOMPLETE`, `BLOCK_HASH_MISMATCH`
  or `FILE_HASH_MISMATCH`), after which it discards that entry's earlier blocks.
- A block whose bytes do not match its frame hash is never written; the entry then ends `incomplete` with
  `BLOCK_HASH_MISMATCH`.
- A transfer is complete only when every entry is `committed`. The sender MUST NOT report success before that.

### 5.5 Paths

- Paths use `/` as separator, MUST be relative, and MUST NOT contain empty, `.` or `..` components,
  drive letters, NUL or control characters.
- The receiver sanitizes every component for its file system (including names reserved on Windows), writes
  only inside its chosen download folder, never follows symbolic links, and never overwrites an existing
  file: a clash is saved as `name (1).ext`.

## 6. Errors

Errors carry a stable code: `DEVICE_UNREACHABLE`, `DEVICE_NOT_PAIRED`, `PAIRING_WINDOW_CLOSED`,
`PAIRING_CODE_MISMATCH`, `TRANSFER_REJECTED`, `TRANSFER_INCOMPLETE`, `BLOCK_HASH_MISMATCH`,
`FILE_HASH_MISMATCH`, `PATH_NOT_ALLOWED`, `DISK_FULL`, `UNSUPPORTED_VERSION`.

## 7. Versioning

The protocol version is carried in the ALPN identifiers. Incompatible changes bump the major number
(`zarpa/1`, `zarpa-pair/1`); peers that do not share a version MUST fail with `UNSUPPORTED_VERSION`.
Messages are CBOR maps; receivers MUST ignore unknown keys, so fields can be added without a version bump.
