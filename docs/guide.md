# Zarpa user guide

Zarpa sends files between your own devices on the same network: no accounts, no cloud. This guide covers the
first version, which runs on Linux from source. Windows, macOS and the phone apps come later (see the
[roadmap](../README.md#roadmap)).

Each device runs a small background program, `zarpad`. You talk to it with the `zarpa` command, either through its
home screen or with subcommands for scripts.

## Install

You need Rust 1.91 or newer ([rustup.rs](https://rustup.rs)). From a copy of the repository:

```bash
cargo install --path daemon
```

```bash
cargo install --path cli
```

This puts `zarpad` and `zarpa` in `~/.cargo/bin`.

## Start the daemon

To try it, run it in a terminal and leave it open:

```bash
zarpad
```

To have it start with your session, install the systemd user unit:

```bash
mkdir -p ~/.config/systemd/user && cp daemon/systemd/zarpad.service ~/.config/systemd/user/
```

```bash
systemctl --user enable --now zarpad
```

The first start creates this device's key. It goes to your desktop keyring when one is available, otherwise to a
file only you can read in `~/.local/state/zarpa`. Check that everything is up:

```bash
zarpa status
```

## The home screen

Run `zarpa` alone in a terminal:

```bash
zarpa
```

It shows this device, the daemon and your paired devices. Keys: `s` send, `p` pair, `h` history, `?` help, `q` quit.
Quitting the screen leaves the daemon running. Set `NO_COLOR=1` for a screen without colour or animation.

## Pair two devices

Pairing is done once per pair of devices. Both must be on the same network and run `zarpad`.

1. On both devices, run `zarpa pair` (or press `p` on the home screen). Each opens a pairing window for 2
   minutes.
2. On one of them, choose the other from the list.
3. Both show a 6-digit code. If the codes are the same, answer `y` on both. If they differ, answer `n`: something
   else answered in the other device's place.

To pair with a device you can name, without the list:

```bash
zarpa pair laptop
```

Only while a window is open does a device announce its name on the network; the rest of the time it announces
only a random-looking ID.

## Send a file

```bash
zarpa send ~/Videos/holidays.mkv laptop
```

The device can be its name or the first characters of its ID (see `zarpa devices`). The command shows progress and
ends once the other device has checked every block and saved the file. Received files go to `~/Downloads/Zarpa`;
when a name is taken, the new file becomes `name (1).ext`.

## Manage devices

```bash
zarpa devices
```

```bash
zarpa rename laptop "Work laptop"
```

```bash
zarpa unpair "Work laptop"
```

Unpairing is one-sided: the other device keeps listing this one, but its sends are refused until you pair again.

## Scripts and agents

Every command takes `--json` and then prints only JSON, errors included:

```bash
zarpa --json devices
```

```bash
zarpa --json send report.pdf laptop
```

Errors look like `{"error": {"code": "DEVICE_NOT_PAIRED", "message": "…"}}` and the exit status is not 0. The home
screen never opens with `--json`, with a subcommand, or when the output is not a terminal. The daemon's local API
is described in [local-api.md](local-api.md).

## Shell completions

```bash
mkdir -p ~/.local/share/bash-completion/completions && zarpa completions bash > ~/.local/share/bash-completion/completions/zarpa
```

```bash
zarpa completions fish > ~/.config/fish/completions/zarpa.fish
```

Zsh, Elvish and PowerShell work the same way (`zarpa completions zsh`, and so on).

## When devices do not see each other

- **Not on the list when pairing.** Devices find each other with mDNS (UDP port 5353). Guest Wi-Fi networks often
  isolate devices from each other, and some routers block mDNS between Wi-Fi and cable. Try both devices on the same
  Wi-Fi.
- **A firewall.** `zarpad` listens on UDP ports chosen at start (IPv4 and IPv6); `zarpa status` shows them. Allow
  incoming UDP for `zarpad`, or for those ports and 5353.
- **VPNs.** A VPN that takes all traffic can hide the local network. Discovery still works when the VPN allows
  local traffic.
- **Two daemons on one machine** (for testing): give each its own folder with `ZARPA_HOME`, and use the same
  `ZARPA_HOME` for its `zarpa` commands.

```bash
ZARPA_HOME=/tmp/zarpa-b zarpad
```

```bash
ZARPA_HOME=/tmp/zarpa-b zarpa status
```
