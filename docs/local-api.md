# Local API

`zarpad` serves HTTP with JSON on a socket that only your user can open. It never listens on the network.
The CLI, and later the GUI, shell extensions and MCP server, are clients of this API. Types are defined in
`core/src/api.rs`; an OpenAPI document will describe them once the API settles.

Status: **v1 draft**. Fields may still be added (clients must ignore unknown keys); nothing is renamed
without a new version prefix.

## Finding the socket

`zarpa status` uses the same rules as the daemon: `$ZARPA_HOME/zarpad.sock` when `ZARPA_HOME` is set, otherwise
`$XDG_RUNTIME_DIR/zarpa/zarpad.sock` or `~/.local/state/zarpa/zarpad.sock` on Linux. Examples below use:

```bash
S=$XDG_RUNTIME_DIR/zarpa/zarpad.sock
```

## Endpoints

| Method and path | What it does |
|---|---|
| `GET /v1/self` | This device: ID, name, key store, listening sockets, discovery on or off |
| `GET /v1/devices` | Paired devices, with `online`, `addrs` and `last_seen` from LAN discovery |
| `POST /v1/transfers` | Send a file: `{"device": "<64 hex>", "path": "/absolute/path"}`. Answers `202` with the transfer |
| `GET /v1/transfers` | Transfers since the daemon started, newest first |
| `GET /v1/transfers/{id}` | One transfer |
| `GET /v1/events` | Live events as Server-Sent Events |

Errors are `{"error": {"code": "…", "message": "…"}}` with a stable code (design spec §10). `POST /v1/transfers`
fails at once with `DEVICE_NOT_PAIRED` (404), `DEVICE_UNREACHABLE` (503) or `INVALID_REQUEST` (400); anything
that goes wrong later is reported on the transfer itself.

## Transfers

A transfer moves through `connecting` → `running` → `committed`, or ends `failed` with an `error`. A send is
`committed` only after the receiver verified every block and the whole file and saved it under its final
name, so `committed` is the one state that means "it arrived".

```json
{
  "id": "6f1c…",
  "direction": "send",
  "device": "92f5b598…",
  "name": "holiday.mp4",
  "size": 2147483648,
  "bytes": 2147483648,
  "state": "committed"
}
```

Received transfers also carry `saved_to`, the path of the saved file.

## Events

`GET /v1/events` streams every change from the moment it is opened. Each event has an SSE `event` name and a
JSON `data` line; every transfer event carries the transfer's whole current state, so a client that misses
some can always catch up with the next one. Lines starting with `:` are keep-alives.

```text
event: transfer
data: {"type":"transfer","transfer":{"id":"6f1c…","state":"running","bytes":41943040,…}}
```

To follow a send without missing its first events, open the stream **before** posting the transfer; this is
what `zarpa send` does.

## Examples

```bash
curl --unix-socket "$S" http://zarpad/v1/devices
```

```bash
curl --unix-socket "$S" -H 'content-type: application/json' \
  -d '{"device":"<full device id>","path":"/home/me/video.mp4"}' http://zarpad/v1/transfers
```

```bash
curl -N --unix-socket "$S" http://zarpad/v1/events
```
