# M1 First Transfer — Plan

Date: 2026-12-14 · Spec: design revision 2 (`docs/superpowers/specs/2026-10-30-zarpa-design.md`) ·
Protocol: `docs/protocol/README.md` · ADRs 0004–0008

## Goal

The first version someone can try: on Linux, a `zarpad` daemon and a `zarpa` CLI that pair two devices and send a
file between them over the LAN, end to end encrypted. Two daemons on one machine (separate state folders) must work
too, so it can be tried without a second computer.

Each step below ends in something runnable, so the project can be evaluated after every step rather than only at the
end. Each step is one PR. Detailed task lists are written at the start of each step, kept short (this plan replaces
the long per-task plans used for M0–M1.2).

## Where we start (measured 2026-12-14 on the owner's machine: KDE Wayland, CachyOS)

- `core/`: identity and trust store, 36 tests pass, clippy clean.
- `spikes/`: iroh and quinn transports, 30 tests pass. Two iroh instances found each other over mDNS in about a
  second; loopback throughput 510 MiB/s with iroh (1 GiB, one stream), about 4× what a 1 Gbit/s LAN carries.
- Discovery advertised the VPN address (`obscuravpn`, `10.75.x`) before the Ethernet one (`192.168.0.50`): address
  ordering from spec §6 is needed, not optional.

## Crates

| Crate | Path | Kind | Owns |
|---|---|---|---|
| `zarpa-core` | `core/` | library | identity, trust, protocol messages, transport, discovery, pairing, transfer engine |
| `zarpad` | `daemon/` | binary | state folder, config, local API server, wiring of `zarpa-core` |
| `zarpa` | `cli/` | binary | thin client of the local API; human output and `--json` |

The daemon is a separate crate so that the library stays free of server code and can be embedded in the mobile apps
(M4, M6). `AGENTS.md` lists `daemon/` in the repository layout.

State folder: `$XDG_STATE_HOME/zarpa` (default `~/.local/state/zarpa`), overridable with `ZARPA_HOME`. Downloads go to
`~/Downloads/Zarpa` by default (XDG download dir), overridable in config.

## Steps

### Step 1 — daemon and CLI skeleton (M1.5a)

- `zarpad` loads or creates the identity (recorded secret store, ADR-0006 amendment) and the trust list, and serves
  the local API on a Unix socket in `$XDG_RUNTIME_DIR` with mode 0600: `GET /v1/self`, `GET /v1/devices`.
- `zarpa status`, `zarpa devices`, each with `--json`. Errors use the codes in spec §10.
- `cargo deny` gains the iroh licenses (ADR-0005 follow-up) once iroh enters the workspace in step 2.
- **Try it:** `zarpad &` then `zarpa status` shows this device's ID, name and secret store.

### Step 2 — transport and discovery (M1.3)

- Move the iroh adapter from the spike into `zarpa-core::transport` behind the `Transport` trait, with the conformance
  suite as tests. Bind on LAN interfaces; relay and every n0 service off.
- Register the two ALPNs (`zarpa/0` trusted only, `zarpa-pair/0` closed until step 4).
- mDNS advertisement with device ID and addresses only; physical interfaces first, VPN and virtual interfaces last
  or excluded (configurable).
- `zarpa devices` lists paired devices with online/offline state and the addresses found.
- Done 2026-12-14: iroh 1.7 needs Rust 1.91, so the MSRV moved from 1.85 to 1.91; iroh's licenses are in
  `deny.toml`. mDNS does not keep the advertised address order, so the receiver orders addresses by its own
  subnets. Known iroh issue for step 3: dropping a connection unused while the peer closes it leaves that peer
  unreachable for 30 s; real code reads the refusal first (see the transport tests).
- **Try it:** two daemons (`ZARPA_HOME=/tmp/a zarpad`, `ZARPA_HOME=/tmp/b zarpad`) see each other as online once
  trusted; untrusted ones are not listed.

### Step 3 — send one file (M1.6, before pairing)

- Transfer engine per protocol §5: offer, accept, blocks hashed while sending, per-entry `committed` result, temporary
  file and atomic rename, path sanitizing, name clash `name (1).ext`. One file, one stream; resume is M2.
- `POST /v1/transfers`, `GET /v1/transfers/{id}`, events over Server-Sent Events.
- `zarpa send <file> <device>` with a progress bar, exits 0 only after `committed`.
- Until step 4 exists, the hidden `zarpa debug trust <device-id> <name>` (added in step 2, `POST /v1/debug/trust`)
  adds a key by hand on both sides. It stays as a documented manual method: typing the full 64-character ID on both
  devices is safe, only clumsy.
- **Try it:** send a 2 GB file between the two daemons, or between two PCs on the LAN; compare `b3sum` of both copies.
- Done 2026-12-14: 2 GiB between two release daemons on one Linux machine arrived identical (`sha256sum`), a
  second send became `big (1).bin`, each daemon stayed under 45 MB of memory. 2 GiB took 4.8 s (about 430 MiB/s)
  into a RAM folder and 5.5-16 s onto the SSD, where the disk and the final `fsync` set the pace. The loopback
  benchmark (`cargo test --release -p zarpa-core throughput -- --ignored --nocapture`) gives about 300 MiB/s for
  the engine against about 430 MiB/s for a bare QUIC stream; measuring a real LAN is M2. To reach a device without
  mDNS, the daemon also keeps addresses learned another way (tests now, pairing in step 4).

### Step 4 — pairing (M1.4)

- Pairing windows (2 minutes, one session) and the code-comparison method of protocol §4.2, with the commit-then-
  reveal exchange. The QR method (§4.1) is implemented in the core and exposed as `zarpa pair --qr` printing the URI,
  ready for the iPhone app in M4.
- `zarpa pair` (lists devices with an open window, shows the 6-digit code, asks for confirmation),
  `zarpa unpair <device>`, `zarpa rename <device> <name>`.
- Tests: mismatching codes, wrong QR secret, expired window, a second connection in the same window, unknown key on
  `zarpa/0`, unpair then send fails with `DEVICE_NOT_PAIRED`.
- **Try it:** pair two daemons by comparing codes, send a file, unpair, send again and read the error.
- Done 2026-12-14: two release daemons on one Linux machine found each other over mDNS, `zarpa pair <id>` on one
  and `zarpa pair` on the other showed the same code, both confirmed and the file sent. After `zarpa unpair` the
  sender no longer lists the device, and a send from the other side is refused with "the other device does not
  trust this one". Found on the way: while iroh resolves a device (any dial), its mDNS stops reporting that
  device's changes to subscribers, so a closed window looked open for good; discovery now rereads the mDNS cache
  for heard devices every 2 s. `zarpa pair` with no window on the other side fails after 10 s with a hint.

### Step 5 — first-version polish (M1 done)

- Home screen: `zarpa` with no arguments on a terminal opens a small TUI (ratatui + crossterm). On the left, the
  ship from `docs/brand/zarpa-ship.braille.txt` (a 3/4 bow view in braille, light-to-deep blue gradient) with smoke
  rising from the funnel and a braille sea, both animated at about 12 fps; on the right, the `ZARPA` banner, this
  device, daemon state and the paired devices with online dots. Keys: `s` send, `p` pair, `h` history, `?` help,
  `q` quit. It is a thin client of the local API like the rest of the CLI.
  - Not a terminal, `--json`, or any subcommand: no TUI, same output as today, so scripts and agents never meet it.
  - `NO_COLOR` or a 16-colour terminal: plain blue or no colour, no animation. Too narrow: banner only, no ship.
    No braille support (Linux console): banner only.
  - Art sources: `docs/brand/zarpa-ship.svg` (filled mark) and `zarpa-ship-outline.svg` (the braille is drawn from it).
- systemd user unit (`zarpad.service`), `zarpa` shell completions, a short user guide in `docs/` with copy-pasteable
  commands, and an end-to-end test in CI with two daemons: pair → send → verify hash.
- Tag `0.2.0`: first version others can try from source.
- Done 2026-12-14 (except the tag): `zarpa` alone opens the home screen, with send, pair, history and help inside
  it; scripts never meet it (no terminal, `--json` or a subcommand give the usage error as before). Tested in a real
  pseudo-terminal: it draws, answers keys and restores the terminal on quit, with or without a daemon. Also
  `daemon/systemd/zarpad.service`, `zarpa completions <shell>` and `docs/guide.md`. The two-daemon end-to-end check is
  the integration test `pairing_by_code_then_send_then_unpair` (pair, send 5 MiB, compare the received file), run
  by CI's Linux, macOS and Windows test jobs. The tag waits for the project name (open question below).

## Done when

- On a clean Linux machine: `cargo install --path daemon --path cli`, start two daemons, pair, send a 2 GB file, and
  the received file has the same BLAKE3 as the original.
- CI runs the two-daemon end-to-end test on Linux; Windows and macOS keep building and running unit tests.

## Not in M1

Folders, resume, several streams, history (M2); GUI and context menu (M3); iPhone (M4); Windows and macOS daemons
beyond building (M5); MCP server and agent tokens (M7).

## Open questions

- Second computer for the LAN test in step 3: the owner's other machine, or two daemons on one machine only.
- Project name (spec §16): decide before the first tag that others are asked to try (step 5).
