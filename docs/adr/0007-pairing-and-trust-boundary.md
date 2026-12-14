# 7. Pairing and the trust boundary

- Status: accepted
- Date: 2026-12-14

## Context

Revision 1 of the design let unpaired devices send files with the receiver's confirmation, while the protocol
draft required closing every connection from a key outside the trust list. Pairing itself also needs a
connection between keys that do not trust each other yet. And the discovery section asked mDNS to show a
device's name "only to trusted peers", which mDNS cannot do: every host on the LAN hears every advertisement.

## Decision

1. **Only paired devices transfer** (project owner's choice). Sending to people outside one's own devices is
   Phase 3.
2. **Two ALPNs on one iroh endpoint.** `zarpa/0` accepts only trusted keys. `zarpa-pair/0` accepts unknown keys,
   but only while a pairing window is open: started by a person, at most 2 minutes, one session, closed on any
   failure.
3. **Two pairing methods.** A QR code carrying the device ID, addresses and a 128-bit one-time secret (phone ↔
   computer); and a 6-digit code comparison (computer ↔ computer) using a commit-then-reveal exchange of nonces.
4. **mDNS carries no name** (project owner's choice). Advertisements hold the device ID and addresses; trusted
   peers show the name from their own trust list. A device adds its name and a `pairing` flag only while its
   pairing window is open.

## Why a commitment for the 6-digit code

A code derived only from the TLS session (for example from exported keying material) is not safe. An attacker
in the middle runs two handshakes. It can finish the one with the second device first, learn that code, and then
try new ephemeral keys in the handshake with the first device until its code matches; a million tries take
seconds. With commit-then-reveal, each side's nonce is fixed before it sees the other's, so the codes are
independent random values to the attacker and it succeeds with probability 10⁻⁶ per attempt. This is the same
idea as Bluetooth's numeric comparison.

## Consequences

- Unknown keys can reach the daemon only during a short window the user opened, which shrinks the attack
  surface of the always-on daemon to authenticated, trusted peers.
- The protocol is consistent: every key that reaches transfer code is in the trust list.
- Strangers on a shared Wi-Fi learn that a Zarpa device is present and its stable ID, but not its name.
  Recognising a device across networks by its ID remains possible; rotating identifiers can come later.
- No PAKE library is needed; the primitives are BLAKE3 and the existing TLS handshake.
- "Send to a nearby stranger" (AirDrop "Everyone" mode) is not possible in v1.

## Alternatives considered

- **Unpaired sends with confirmation:** more convenient, but every daemon would accept connections from any key
  at any time and need a third trust state. Rejected for v1.
- **Advertising the name (as LocalSend does):** easier pairing from a list, but leaks names on public networks.
  Rejected; the name is advertised only during pairing.
- **Short code with a PAKE (SPAKE2/CPace):** typing a code instead of comparing one; adds a cryptographic
  dependency and still needs rate limiting. Kept in reserve if comparison proves awkward.
