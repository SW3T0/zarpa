# Zarpa

**Right-click a file, pick one of your devices, done.**

Zarpa is an open-source, cross-platform file transfer tool for Linux, iOS, Windows, macOS and Android.
No accounts, no cloud, end-to-end encrypted between your own paired devices, fast enough to fill your
local network, and built to be driven by humans *and* AI agents.

> **Status: pre-alpha.** Two Linux machines can pair and send files from the command line, built from
> source: see the [user guide](docs/guide.md). Follow the [roadmap](#roadmap) or read the
> [design](docs/superpowers/specs/2026-10-30-zarpa-design.md).

## Why another one?

| Tool | Gap |
|---|---|
| LocalSend | LAN only, little native shell integration, no history/dashboard |
| Blip | Great UX but closed source |
| Taildrop | Requires Tailscale |
| croc / Magic Wormhole / sendme | Command line only |
| WeTransfer / SwissTransfer | Cloud upload, size limits, privacy trade-offs |

Zarpa aims to combine: open source + native context-menu integration + peer-to-peer transfers that later
work beyond your LAN + a first-class API and MCP server for agents.

## Planned features

- Context menu / share sheet on every OS: *Send with Zarpa* -> choose one of your devices.
- Pair each device once, by QR code or by comparing a 6-digit code; after that, no configuration.
- Private on shared networks: devices never announce their name except while you are pairing.
- Ed25519 device identity, QUIC + TLS 1.3; sending starts at once, even for huge files.
- Resumable, BLAKE3-verified transfers of files and folders.
- Dashboard with devices, live activity and searchable history.
- Local API, `--json` CLI and MCP server with scoped, deny-by-default permissions.

## Roadmap

| Milestone | Deliverable |
|---|---|
| M0 | Public repo, OSS foundation, draft protocol spec (done) |
| M1 | Two Linux PCs: identity, discovery, pairing, daemon, `--json` CLI, first file sent (in progress) |
| M2 | Robust transfers: folders, resume across restarts, large files, history |
| M3 | Linux desktop app with Dolphin/Nautilus menus |
| M4 | iPhone app |
| M5 | Windows and macOS |
| M6 | Android |
| M7 | Stable public API and MCP server |
| M8 | 1.0 release |

Later phases: transfers across networks (WireGuard-like), then between people.

## Contributing

We welcome issues and pull requests. Read [CONTRIBUTING.md](CONTRIBUTING.md) and
[AGENTS.md](AGENTS.md) first. Security issues: see [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE)
