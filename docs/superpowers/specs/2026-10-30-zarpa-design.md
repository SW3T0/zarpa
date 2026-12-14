# Zarpa — Design Specification

Date: 2026-10-30 · Revised: 2026-12-14 (revision 2) · Status: revision 2 approved in principle by the project
owner, pending written-spec review · License: Apache-2.0

## Revision 2 (2026-12-14)

Revision 1 contradicted itself in two places and left two technical questions open. This revision resolves them,
with the product choices made by the project owner and the reasoning recorded in ADR-0007 and ADR-0008:

| Topic | Revision 1 | Revision 2 |
|---|---|---|
| Unpaired devices | Could send, with the receiver confirming each transfer; but the protocol closed every connection from an unknown key | **Only paired devices transfer.** Unknown keys can reach the daemon only through a separate pairing channel that the user opens for a short window (§5, ADR-0007) |
| Discovery privacy | Name shown "only to trusted peers" over mDNS, which every host on the LAN hears | **mDNS carries no name.** Names come from the local trust list; a device shows its name only while the user has pairing mode open (§6) |
| Block hashes | All hashes in the offer, so a large file is read in full before the first byte is sent | **Hashed while sending**; whole-file BLAKE3 checked at the end; hashes keep resume safe (§7, ADR-0008) |
| Completion | Receiver acknowledged a transfer even with blocks missing (spike behaviour) | Completion is an explicit result: committed, or the list of what is missing (§7) |
| Speed claim | "Saturate the link with parallel QUIC streams" | Saturate a 1 Gbit/s LAN, measured on real hardware; parallel streams only where measurement shows a gain (§7) |
| Secret store | OS keyring preferred, file fallback | The store is chosen once and recorded; a locked or missing keyring stops the daemon instead of silently creating a new identity (§5) |
| Platform order | Windows first, mobile last | **Linux first, then iPhone**, then Windows/macOS, then Android (§15) |

## 1. Summary

Zarpa is an open-source, cross-platform file transfer tool for Linux, Windows, macOS, iOS and Android.
Its core promise: **right-click a file, pick one of your devices, done**: fast, private, no accounts,
no cloud. It is designed from day one to be **agent-friendly** (local API, JSON CLI, MCP server) and to
grow later into remote transfers (WireGuard-like) and transfers between people.

## 2. Goals and non-goals

**Goals (v1.0)**
- Send files and folders of any size between the user's **own, paired** devices on the same local network.
- Native shell integration (context menu / share sheet) on every platform.
- Dashboard with devices, live activity and searchable history.
- Fill a 1 Gbit/s LAN; start sending immediately, even for very large files; resumable and integrity-verified.
- End-to-end encrypted, zero-configuration after a one-time pairing.
- Agent-friendly: stable local API, `--json` CLI, MCP server with scoped permissions.
- A public, versioned protocol specification and a repository that follows open-source best practices.

**Non-goals (v1.0)**
- Transfers with unpaired devices of any kind, including "accept a file from a stranger" (Phase 3).
- Transfers over the internet, relays, hole punching (Phase 2).
- Links, asynchronous/store-and-forward hosting (Phase 3).
- Accounts, a central server, cloud storage, sync of folders.

## 3. Phases

| Phase | Scope |
|---|---|
| 1 | LAN only, paired devices only; context menu; dashboard; daemon with local API; `--json` CLI from the first milestone |
| 2 | Own devices across networks: NAT traversal with relay fallback (iroh) |
| 3 | Between people: live P2P via code/link first; optional self-hostable store-and-forward server later |

Phase 1 is built so that Phase 2 changes only the transport configuration (see §4.2).

## 4. Architecture

### 4.1 Components

```
              ┌──────────────── zarpad (daemon, Rust) ────────────────┐
              │ identity · pairing · discovery (mDNS) · QUIC transport │
              │ transfer engine · history (SQLite) · permissions · API │
              └────────────────────────────────────────────────────────┘
                     ▲            ▲            ▲            ▲
                  App/GUI    Shell extension   CLI        MCP server
```

- `zarpad` owns **all** logic. Every other component is a thin client of its local API.
- Desktop: runs as a per-user background service started at login (systemd user unit on Linux, LaunchAgent on
  macOS, a per-user startup entry on Windows). Mobile: embedded in the app and bound by OS background limits (§9).
- The local API is HTTP/1.1 + JSON over a **Unix domain socket** (Linux, macOS) or a **named pipe** (Windows),
  readable only by the user. It never listens on a TCP port. Live events (progress, incoming transfers) are a
  Server-Sent Events stream on the same socket. An OpenAPI document describes it.

### 4.2 Transport abstraction

Transport sits behind a trait (proved by the M1.1 spike and its conformance suite). v1 uses iroh (ADR-0005) with
the relay and every n0 lookup service disabled, bound to the LAN interfaces. Phase 2 turns on hole punching and
relays as an explicit, user-visible setting, without changes to clients or to the transfer engine.

The daemon registers two ALPNs on one endpoint (ADR-0007):

| ALPN | Who may connect | Purpose |
|---|---|---|
| `zarpa/0` | trusted keys only; anything else is closed right after the handshake | transfers and control |
| `zarpa-pair/0` | any key, **only while a pairing window is open**; refused otherwise | pairing |

## 5. Identity, pairing and trust

**Identity.** Each device generates an Ed25519 key pair once. The **device ID is the public key**; the display
name is a changeable label. The secret goes through a `SecretStore`:
- The store is chosen on first run (OS keyring if usable, otherwise an owner-only file) and **recorded in the
  daemon's config**. Later runs use only the recorded store. If it is unavailable (keyring locked, D-Bus missing)
  the daemon refuses to start and says why; it never falls back to another store, because that would create a
  new identity and silently break every pairing.
- Mobile platforms provide their own store (iOS Keychain, Android Keystore).

**Pairing** is the only way an unknown key becomes trusted. It is always started by a person on one device,
which opens a **pairing window** of 2 minutes (closed early on success, cancel or a failed attempt). Two methods:

1. **QR code (phone ↔ computer).** The initiator shows a QR with its device ID, its LAN addresses and a fresh
   128-bit one-time secret. The scanner dials the initiator on `zarpa-pair/0`, **pinning the key from the QR**,
   and proves knowledge of the secret, which binds the exchange to both keys. No code comparison is needed: the
   QR already carries the authentic key.
2. **Code comparison (computer ↔ computer, or no camera).** The user opens "pair new device" on both devices;
   each lists the others that have a window open (§6). The user picks one; the two devices run a
   commit-then-reveal exchange (the initiator commits to a random nonce before seeing the responder's nonce) and
   both show a 6-digit code derived from both keys and both nonces; the user confirms on both that the codes
   match. The commitment stops an attacker in the middle from trying many keys or nonces until the codes agree,
   so each attempt gives it a one-in-a-million chance, and each failed or rejected attempt closes the window.
   A code taken only from the TLS session would not be safe: the attacker could grind its own handshake values
   offline until both codes matched (ADR-0007).

On success each side stores the other in its trust list with the name the other announced (sanitized; the user
can rename it). Unpairing on one side makes the other side's connections fail with `DEVICE_NOT_PAIRED`, shown as
"this device no longer trusts you" with a re-pair action.

No central authority: peers authenticate by public key against the trust list, never by certificate authorities.

## 6. Discovery

- Each daemon advertises itself on the LAN over mDNS with its **device ID and addresses only**: no name, model
  or user name. Trusted peers recognise the ID and show the name from their own trust list.
- While a pairing window is open, the advertisement also carries a `pairing` flag and the display name, so the
  other device can list it under "pair new device". The name stops being advertised when the window closes.
- Known limitation: the device ID is stable, so a passive observer on the same networks can recognise a device
  over time (not identify its owner by name). Rotating identifiers are a later improvement, not v1.
- The device list refreshes periodically and whenever a client asks (e.g. when the context menu opens).
- If discovery fails (client isolation on guest Wi-Fi, VLANs, VPN routes) the app states the likely cause and
  offers manual connection by QR or address.
- Addresses: the daemon advertises its LAN addresses; virtual and VPN interfaces (Docker, Hyper-V, Tailscale)
  are advertised last or not at all, configurable, because iroh dials all of them.

## 7. Transfer protocol

- QUIC with TLS 1.3 (iroh), end-to-end encrypted, mutual authentication by Ed25519 keys on `zarpa/0`.
- **Offer.** The sender offers a manifest of entries: relative path, size, modification time, kind (file,
  empty folder). It carries **no block hashes**, so the offer is sent as soon as the files are listed. Every
  transfer from a paired device is accepted automatically into the download folder, unless the receiver turned
  on "ask before receiving"; then the receiver may accept or reject.
- **Blocks.** Files are read in fixed blocks (default 4 MiB). The sender hashes each block with BLAKE3 as it
  reads it and sends the block with its hash. The receiver checks the hash, writes the block into a temporary
  file and records `(index, hash)` in a resume journal. QUIC's encryption already protects data in transit; the
  hashes exist to make resume safe and to catch disk or memory corruption at either end.
- **Completion.** After the last block the sender sends a file hash computed over all its block hashes in
  order. The receiver computes the same value from the blocks it holds (no second read of the file), moves the
  temporary file to its final path only on a match, and answers with an explicit result: `committed`, or
  `incomplete` with the missing blocks. A transfer is reported as done only after `committed` for every entry.
- **Resume.** After a dropped connection or a restart, the sender offers the files again. If the receiver has
  blocks from an earlier attempt by the same peer for the same path, size and modification time, it lists them
  with their hashes. The sender reads and hashes those blocks of its current file and resends only the ones
  that differ, so a file edited in between is still received correctly.
- **Parallelism.** Entries and blocks may travel on several QUIC streams. The default number of streams is set
  by measurement on real LANs in M2, not assumed; the goal is to fill 1 Gbit/s (the spike reached about
  500 MiB/s on loopback with one stream).
- **File-system safety.** Paths in the manifest are relative and must not contain `..`, absolute components,
  drive letters or names reserved on any supported OS; the receiver sanitizes them and writes only inside the
  chosen download folder. Symbolic links are not followed or sent. A name that already exists is kept and the
  new file is saved as `name (1).ext`.
- The protocol is documented in `docs/protocol/` as a public, versioned specification with message definitions
  and examples. Control messages use CBOR (ADR-0004).

## 8. Local API and agent integration

- One local API (§4.1) with a published **OpenAPI** definition and stable JSON output.
- **CLI** `zarpa` with `--json` on every command from the first milestone; designed to be parsed without
  guessing text.
- **MCP server** exposing tools such as `list_devices`, `send_files`, `transfer_status`, `get_history`.
- API tokens are **scoped**: allowed folders to send from, allowed devices, and a **require-human-confirmation**
  policy, on by default for agent tokens. The CLI run by the user in their own shell uses the socket's
  file permissions and needs no token.
- Rationale: an agent that can send files is an exfiltration path if prompt-injected; permissions are deny-by-default.

## 9. Shell integration, app and dashboard

| OS | Mechanism | Order |
|---|---|---|
| Linux | Dolphin service menu and Nautilus extension, `.desktop` actions | first (M3) |
| iOS | Share extension that hands files to the app; app receives while in the foreground | second (M4) |
| Windows 11 | `IExplorerCommand` COM extension via sparse package, plus classic "Send to" fallback | M5 |
| macOS | Finder Sync extension, Share extension, Quick Action | M5 |
| Android | Share sheet with Direct Share (recent devices first) | M6 |

Desktop flow: right-click file -> **Send with Zarpa** -> list of paired devices -> click. The extension
transfers nothing itself; it asks the daemon.

App (Tauri 2; Flutter is the fallback if Tauri mobile proves inadequate on iOS in M4): tray icon with
drag-and-drop send, and a main window with **Devices** (paired devices, pair new device), **Activity** (speed,
ETA, pause, cancel), **History** (search, filters, open received files) and **Settings** (download folder,
device name, ask before receiving, agent permissions, API tokens, which secret store is in use). Incoming
transfers raise an OS notification.

iOS limits: the app receives only while it is in the foreground (or briefly after being backgrounded); sending
from the share extension hands the files to the app, which finishes the transfer. Building and signing for iOS
needs a Mac with Xcode and an Apple developer account (§16).

UX principles: zero configuration; never ask for what can be inferred (no IPs, ports, accounts); errors state
what happened and what to do next.

## 10. Errors

Typed errors with stable codes, returned identically by the API, CLI and MCP. Initial set:
`DEVICE_UNREACHABLE`, `DEVICE_NOT_PAIRED`, `PAIRING_WINDOW_CLOSED`, `PAIRING_CODE_MISMATCH`, `TRANSFER_REJECTED`,
`TRANSFER_INCOMPLETE`, `BLOCK_HASH_MISMATCH`, `FILE_HASH_MISMATCH`, `PATH_NOT_ALLOWED`, `DISK_FULL`,
`SECRET_STORE_UNAVAILABLE`, `UNSUPPORTED_VERSION`; and for the local API itself `DAEMON_NOT_RUNNING`,
`DAEMON_ALREADY_RUNNING`, `NOT_FOUND`, `INVALID_REQUEST`, `UNSUPPORTED`, `INTERNAL`. User-facing messages explain cause and remedy,
not internals.

## 11. Testing

- Unit tests with the code; property and fuzz tests for the CBOR parser, manifest and path handling.
- Transfer tests: large files, resume after interruption and after a daemon restart, a file changed between
  attempts, corrupted blocks, concurrent transfers, with simulated packet loss and latency in CI.
- Pairing tests: wrong QR secret, mismatching codes, expired window, unknown key on `zarpa/0`, unpairing.
- Integration: two daemons in CI covering pair -> send -> receive end to end.
- CI on Linux, Windows and macOS; the iOS and Android builds join CI when their milestone starts; on-device
  mobile checks are manual per release.

## 12. Security model

- Threats considered: hostile network peers, malicious file names/manifests, man-in-the-middle at pairing,
  prompt-injected agents, vulnerable dependencies, a passive observer on a shared network.
- Mitigations: unknown keys reach only the pairing channel, and only during a window the user opened;
  QR-pinned keys or code comparison at pairing; key-based mutual authentication; per-block and whole-file hashes;
  sanitized paths; no names in mDNS outside pairing; scoped agent tokens; local API on a user-only socket; no
  secrets or full paths in default logs; Dependabot + CodeQL + `cargo deny`.
- Vulnerabilities are reported privately per `SECURITY.md`.

## 13. Repository and OSS standards

Layout: `core/`, `daemon/`, `apps/`, `shell/`, `cli/`, `mcp/`, `docs/` (architecture, protocol, ADRs), `.github/`.
Required files: `README.md`, `LICENSE`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, `CHANGELOG.md`,
issue/PR templates, `CODEOWNERS`. Workflow: protected `main`, short-lived branches, squash-merged PRs, Conventional
Commits, DCO sign-off, Semantic Versioning, automated signed releases. Rust: `rustfmt`, `clippy -D warnings`,
`forbid(unsafe_code)` by default. Public-facing language is English. Full rules live in `AGENTS.md`.

Distribution targets: Flathub and AUR first, then App Store, winget, Homebrew, F-Droid and Google Play.

## 14. Technology stack

Rust core and daemon (QUIC via `iroh`, ADR-0005; CBOR via `ciborium`, ADR-0004; mDNS via
`iroh-mdns-address-lookup`), SQLite for history, Tauri 2 for the UI, UniFFI to expose the core to Swift/Kotlin,
native shell extensions per OS.

## 15. Milestones

| ID | Deliverable |
|---|---|
| M0 | Public repo with OSS base: license, CI, templates, draft protocol spec (done) |
| M1 | Two Linux PCs: identity and trust (M1.2, done), discovery (M1.3), pairing (M1.4), daemon + local API + `--json` CLI (M1.5), send one file end to end (M1.6) |
| M2 | Robust transfer: folders, resume across restarts, large files, history, measured throughput on a real LAN |
| M3 | Linux desktop: Tauri app with dashboard, tray, Dolphin/Nautilus menus, Flathub/AUR packages |
| M4 | iPhone: app with QR pairing, receive in foreground, share extension to send |
| M5 | Windows and macOS desktop with context menus |
| M6 | Android |
| M7 | Stable public API and MCP server |
| M8 | 1.0 release with package managers and stores |

## 16. Risks

- **iOS needs a Mac.** Building, signing and testing the iPhone app requires macOS with Xcode and an Apple
  developer account; the project owner works on Linux. Resolve before M4 (own or borrowed Mac, or a hosted macOS
  runner for builds plus a device for testing).
- iOS background limits constrain receiving when the app is closed (accepted; documented to users).
- Windows 11 modern context menu is the most fragile integration (mitigated by the classic fallback).
- Networks with client isolation block mDNS (mitigated by QR/address connection).
- Stable device IDs in mDNS allow passive recognition of a device across networks (accepted for v1, §6).
- Agent permissions are a security-sensitive surface; the default policy stays deny-by-default.
- **Name collision.** Another open-source Rust project named Zarpa (a PC ↔ phone file sender) appeared on
  GitHub in December 2026. Decide on the name, and check OEPM/EUIPO (classes 9, 42) and domains, before the
  first installable release (M3).
