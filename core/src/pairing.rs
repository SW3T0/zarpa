// SPDX-License-Identifier: Apache-2.0
//! Pairing: how an unknown key becomes trusted (protocol §4, ADR-0007).
//!
//! It runs on a `zarpa-pair/0` connection, which the transport hands over only while the user
//! has a pairing window open. `A` dials and `B` accepts. Two methods:
//!
//! - **QR** (§4.1): `B` shows a URI with its ID, addresses and a one-time secret; `A` proves it
//!   knows the secret, bound to both keys.
//! - **Code comparison** (§4.2): commit-then-reveal of two nonces gives a 6-digit code that both
//!   users compare; both must confirm.
//!
//! The functions here only run the exchange. Storing the peer as trusted is the caller's job,
//! and only after `Ok`.

use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

use crate::api::ErrorCode;
use crate::identity::DeviceId;
use crate::transport::{Connection, TransportError};
use crate::trust::sanitize_name;
use crate::wire::{read_cbor, write_cbor, Hash, WireError};

/// Longest pairing window (protocol §4).
pub const WINDOW: Duration = Duration::from_secs(120);
/// URI scheme and path of the QR method.
pub const QR_PREFIX: &str = "zarpa://pair?";
/// Most addresses accepted in a QR URI.
const MAX_QR_ADDRS: usize = 16;
/// How long to wait for the peer's next message. The window bounds the whole exchange anyway.
const STEP_TIMEOUT: Duration = WINDOW;

/// A pairing message on the pairing stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum PairMessage {
    /// QR method, `A` to `B`: proof of the secret.
    PairProof {
        /// `H("zarpa pair qr v0", secret || id_A || id_B)`.
        #[serde(with = "serde_bytes")]
        proof: Hash,
        /// `A`'s display name.
        name: String,
    },
    /// QR method, `B` to `A`: the proof matched.
    PairDone {
        /// `B`'s display name.
        name: String,
    },
    /// Code method, `A` to `B`: commitment to `n_A`.
    PairCommit {
        /// `H("zarpa pair sas v0 commit", id_A || id_B || n_A)`.
        #[serde(with = "serde_bytes")]
        c: Hash,
        /// `A`'s display name.
        name: String,
    },
    /// Code method, `B` to `A`: `B`'s nonce.
    PairNonce {
        /// `n_B`.
        #[serde(with = "serde_bytes")]
        n_b: Hash,
        /// `B`'s display name.
        name: String,
    },
    /// Code method, `A` to `B`: the nonce `A` committed to.
    PairReveal {
        /// `n_A`.
        #[serde(with = "serde_bytes")]
        n_a: Hash,
    },
    /// Code method, both ways: whether this side's user confirmed the code.
    PairConfirm {
        /// Confirmed.
        accepted: bool,
    },
    /// Either way: the exchange failed.
    PairFailed {
        /// Stable error code, such as `PAIRING_CODE_MISMATCH`.
        code: String,
    },
}

/// Why pairing failed. [`PairingError::code`] gives the stable API code.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PairingError {
    /// The codes were not confirmed on both devices, or a proof or commitment did not match.
    #[error("{0}")]
    CodeMismatch(String),
    /// No window is open on the other device, or it is busy with another device.
    #[error("the other device has no pairing window open; run `zarpa pair` on it too")]
    WindowClosed,
    /// The peer sent something the protocol does not allow.
    #[error("the other device broke the pairing protocol: {0}")]
    Protocol(String),
    /// The connection failed or timed out.
    #[error("connection lost during pairing: {0}")]
    Connection(String),
    /// A QR URI could not be read.
    #[error("not a Zarpa pairing link: {0}")]
    BadUri(String),
}

impl PairingError {
    /// The stable error code (spec §10).
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::CodeMismatch(_) => ErrorCode::PairingCodeMismatch,
            Self::WindowClosed => ErrorCode::PairingWindowClosed,
            Self::BadUri(_) => ErrorCode::InvalidRequest,
            Self::Protocol(_) | Self::Connection(_) => ErrorCode::Internal,
        }
    }

    fn declined() -> Self {
        Self::CodeMismatch("the code was not confirmed on both devices; nothing was paired".into())
    }
}

impl From<WireError> for PairingError {
    fn from(e: WireError) -> Self {
        match e {
            WireError::Io(e) => Self::Connection(e.to_string()),
            WireError::Invalid(m) => Self::Protocol(m),
        }
    }
}

impl From<TransportError> for PairingError {
    fn from(e: TransportError) -> Self {
        Self::Connection(e.to_string())
    }
}

/// The device on the other side of a successful pairing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paired {
    /// Its key, as proven in the handshake.
    pub id: DeviceId,
    /// Its display name, sanitized.
    pub name: String,
}

/// What the user is asked to compare in the code method.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comparison {
    /// The other device.
    pub peer: Paired,
    /// The 6-digit code, `0..1_000_000`.
    pub code: u32,
}

/// The QR pairing data `B` shows (protocol §4.1).
#[derive(Clone, PartialEq, Eq)]
pub struct QrInvite {
    /// `B`'s device ID.
    pub id: DeviceId,
    /// Where to dial `B`.
    pub addrs: Vec<SocketAddr>,
    /// The one-time secret.
    pub secret: [u8; 16],
}

impl std::fmt::Debug for QrInvite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QrInvite")
            .field("id", &self.id)
            .field("addrs", &self.addrs)
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl QrInvite {
    /// A fresh invite for `id` reachable at `addrs`.
    pub fn new(id: DeviceId, addrs: Vec<SocketAddr>) -> Self {
        let mut secret = [0u8; 16];
        OsRng.fill_bytes(&mut secret);
        Self { id, addrs, secret }
    }

    /// `zarpa://pair?v=0&id=<hex>&addr=<a,b>&s=<base64url>`.
    pub fn to_uri(&self) -> String {
        let addrs: Vec<String> = self.addrs.iter().map(|a| a.to_string()).collect();
        format!(
            "{QR_PREFIX}v=0&id={}&addr={}&s={}",
            self.id,
            addrs.join(","),
            data_encoding::BASE64URL_NOPAD.encode(&self.secret)
        )
    }

    /// Parses a URI made by [`QrInvite::to_uri`]. Every field is untrusted input.
    pub fn parse(uri: &str) -> Result<Self, PairingError> {
        let bad = |m: &str| PairingError::BadUri(m.to_string());
        let query = uri
            .trim()
            .strip_prefix(QR_PREFIX)
            .ok_or_else(|| bad("wrong prefix"))?;
        let (mut v, mut id, mut addr, mut s) = (None, None, None, None);
        for pair in query.split('&') {
            let (key, value) = pair.split_once('=').ok_or_else(|| bad("malformed field"))?;
            let slot = match key {
                "v" => &mut v,
                "id" => &mut id,
                "addr" => &mut addr,
                "s" => &mut s,
                _ => continue, // later versions may add fields
            };
            if slot.replace(value).is_some() {
                return Err(bad("repeated field"));
            }
        }
        if v != Some("0") {
            return Err(bad("unsupported version"));
        }
        let id: DeviceId = id
            .ok_or_else(|| bad("missing id"))?
            .parse()
            .map_err(|_| bad("bad id"))?;
        let addrs: Vec<SocketAddr> = match addr {
            None | Some("") => Vec::new(),
            Some(list) => list
                .split(',')
                .map(|a| a.parse().map_err(|_| bad("bad address")))
                .collect::<Result<_, _>>()?,
        };
        if addrs.len() > MAX_QR_ADDRS {
            return Err(bad("too many addresses"));
        }
        let secret = data_encoding::BASE64URL_NOPAD
            .decode(s.ok_or_else(|| bad("missing secret"))?.as_bytes())
            .ok()
            .and_then(|b| <[u8; 16]>::try_from(b).ok())
            .ok_or_else(|| bad("bad secret"))?;
        Ok(Self { id, addrs, secret })
    }
}

/// `H(context, data)`: BLAKE3 in key-derivation mode (protocol §4).
fn h(context: &str, parts: &[&[u8]]) -> Hash {
    let mut hasher = blake3::Hasher::new_derive_key(context);
    for part in parts {
        hasher.update(part);
    }
    *hasher.finalize().as_bytes()
}

/// Constant-time comparison of two hashes.
fn same(a: &Hash, b: &Hash) -> bool {
    blake3::Hash::from_bytes(*a) == blake3::Hash::from_bytes(*b)
}

/// The QR proof (§4.1).
pub fn qr_proof(secret: &[u8; 16], id_a: &DeviceId, id_b: &DeviceId) -> Hash {
    h(
        "zarpa pair qr v0",
        &[secret, id_a.as_bytes(), id_b.as_bytes()],
    )
}

/// The commitment to `n_A` (§4.2).
pub fn commitment(id_a: &DeviceId, id_b: &DeviceId, n_a: &Hash) -> Hash {
    h(
        "zarpa pair sas v0 commit",
        &[id_a.as_bytes(), id_b.as_bytes(), n_a],
    )
}

/// The 6-digit code both users compare (§4.2).
pub fn sas_code(id_a: &DeviceId, id_b: &DeviceId, n_a: &Hash, n_b: &Hash) -> u32 {
    let d = h(
        "zarpa pair sas v0 code",
        &[id_a.as_bytes(), id_b.as_bytes(), n_a, n_b],
    );
    u32::from_le_bytes([d[0], d[1], d[2], d[3]]) % 1_000_000
}

/// A code as people read it: `123 456`.
pub fn format_code(code: u32) -> String {
    let digits = format!("{code:06}");
    format!("{} {}", &digits[..3], &digits[3..])
}

fn nonce() -> Hash {
    let mut n = [0u8; 32];
    OsRng.fill_bytes(&mut n);
    n
}

async fn next<R: AsyncRead + Unpin>(rx: &mut R) -> Result<PairMessage, PairingError> {
    match tokio::time::timeout(STEP_TIMEOUT, read_cbor(rx)).await {
        Err(_) => Err(PairingError::Connection(
            "the other device stopped answering".into(),
        )),
        Ok(Ok(Some(msg))) => Ok(msg),
        Ok(Ok(None)) => Err(PairingError::Connection(
            "the other device ended the exchange".into(),
        )),
        Ok(Err(e)) => Err(e.into()),
    }
}

fn failure(msg: &PairMessage) -> PairingError {
    match msg {
        PairMessage::PairFailed { code } if code == "PAIRING_WINDOW_CLOSED" => {
            PairingError::WindowClosed
        }
        PairMessage::PairFailed { .. } | PairMessage::PairConfirm { accepted: false } => {
            PairingError::declined()
        }
        other => PairingError::Protocol(format!("unexpected {other:?}")),
    }
}

/// Finishes the send half and waits until the peer finished its own, so the last message is
/// never lost by closing first.
async fn finish<W: AsyncWriteExt + Unpin, R: AsyncRead + Unpin>(tx: &mut W, rx: &mut R) {
    let _ = tx.shutdown().await;
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), rx.read_to_end(&mut rest)).await;
}

/// Sends `PairFailed` and closes the stream properly; returns `err`.
async fn fail<W: AsyncWriteExt + Unpin, R: AsyncRead + Unpin>(
    tx: &mut W,
    rx: &mut R,
    err: PairingError,
) -> PairingError {
    let code = serde_json::to_value(err.code())
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default();
    let _ = write_cbor(tx, &PairMessage::PairFailed { code }).await;
    finish(tx, rx).await;
    err
}

/// Asks this side's user and reads the peer's answer at the same time, so a refusal on either
/// side ends the exchange at once. Succeeds only when both confirmed.
async fn compare<W, R, Fut>(tx: &mut W, rx: &mut R, ask: Fut) -> Result<(), PairingError>
where
    W: AsyncWriteExt + Unpin,
    R: AsyncRead + Unpin,
    Fut: Future<Output = bool>,
{
    let mut ask = std::pin::pin!(ask);
    let peer_first = tokio::select! {
        accepted = &mut ask => {
            write_cbor(tx, &PairMessage::PairConfirm { accepted }).await?;
            if !accepted {
                finish(tx, rx).await;
                return Err(PairingError::declined());
            }
            None
        }
        msg = next(rx) => Some(msg?),
    };
    let peer = match peer_first {
        Some(PairMessage::PairConfirm { accepted: true }) => {
            let accepted = ask.await;
            write_cbor(tx, &PairMessage::PairConfirm { accepted }).await?;
            if !accepted {
                finish(tx, rx).await;
                return Err(PairingError::declined());
            }
            finish(tx, rx).await;
            return Ok(());
        }
        Some(other) => return Err(failure(&other)),
        None => next(rx).await?,
    };
    finish(tx, rx).await;
    match peer {
        PairMessage::PairConfirm { accepted: true } => Ok(()),
        other => Err(failure(&other)),
    }
}

/// `A`, code method: runs §4.2 and calls `ask` with the code; `ask` resolves to the user's answer.
pub async fn initiate_code<C, F, Fut>(
    conn: &C,
    local: DeviceId,
    name: &str,
    ask: F,
) -> Result<Paired, PairingError>
where
    C: Connection,
    F: FnOnce(Comparison) -> Fut,
    Fut: Future<Output = bool>,
{
    let remote = conn.remote_id();
    let (mut tx, mut rx) = conn.open_stream().await?;
    let n_a = nonce();
    let c = commitment(&local, &remote, &n_a);
    write_cbor(
        &mut tx,
        &PairMessage::PairCommit {
            c,
            name: name.into(),
        },
    )
    .await?;
    let (n_b, peer_name) = match next(&mut rx).await? {
        PairMessage::PairNonce { n_b, name } => (n_b, name),
        other => return Err(failure(&other)),
    };
    write_cbor(&mut tx, &PairMessage::PairReveal { n_a }).await?;
    let peer = Paired {
        id: remote,
        name: sanitize_name(&peer_name, &remote),
    };
    let code = sas_code(&local, &remote, &n_a, &n_b);
    compare(
        &mut tx,
        &mut rx,
        ask(Comparison {
            peer: peer.clone(),
            code,
        }),
    )
    .await?;
    Ok(peer)
}

/// `A`, QR method: proves the secret from `invite` (§4.1). The connection must be to `invite.id`.
pub async fn initiate_qr<C: Connection>(
    conn: &C,
    local: DeviceId,
    name: &str,
    invite: &QrInvite,
) -> Result<Paired, PairingError> {
    let remote = conn.remote_id();
    if remote != invite.id {
        return Err(PairingError::Protocol("connected to another device".into()));
    }
    let (mut tx, mut rx) = conn.open_stream().await?;
    let proof = qr_proof(&invite.secret, &local, &remote);
    write_cbor(
        &mut tx,
        &PairMessage::PairProof {
            proof,
            name: name.into(),
        },
    )
    .await?;
    let reply = next(&mut rx).await?;
    finish(&mut tx, &mut rx).await;
    match reply {
        PairMessage::PairDone { name } => Ok(Paired {
            id: remote,
            name: sanitize_name(&name, &remote),
        }),
        other => Err(failure(&other)),
    }
}

/// `B`: answers whichever method `A` started. `qr_secret` is the secret of the QR shown in
/// this window, if any; `ask` is called only for the code method.
pub async fn respond<C, F, Fut>(
    conn: &C,
    local: DeviceId,
    name: &str,
    qr_secret: Option<[u8; 16]>,
    ask: F,
) -> Result<Paired, PairingError>
where
    C: Connection,
    F: FnOnce(Comparison) -> Fut,
    Fut: Future<Output = bool>,
{
    let remote = conn.remote_id();
    let (mut tx, mut rx) = conn.accept_stream().await?;
    match next(&mut rx).await? {
        PairMessage::PairProof {
            proof,
            name: peer_name,
        } => {
            let expected = qr_secret.map(|s| qr_proof(&s, &remote, &local));
            if !expected.is_some_and(|e| same(&e, &proof)) {
                let err = PairingError::CodeMismatch(
                    "the pairing link was not this window's; scan the current code".into(),
                );
                return Err(fail(&mut tx, &mut rx, err).await);
            }
            write_cbor(&mut tx, &PairMessage::PairDone { name: name.into() }).await?;
            finish(&mut tx, &mut rx).await;
            Ok(Paired {
                id: remote,
                name: sanitize_name(&peer_name, &remote),
            })
        }
        PairMessage::PairCommit { c, name: peer_name } => {
            let n_b = nonce();
            write_cbor(
                &mut tx,
                &PairMessage::PairNonce {
                    n_b,
                    name: name.into(),
                },
            )
            .await?;
            let n_a = match next(&mut rx).await? {
                PairMessage::PairReveal { n_a } => n_a,
                other => return Err(failure(&other)),
            };
            if !same(&commitment(&remote, &local, &n_a), &c) {
                let err = PairingError::CodeMismatch(
                    "the other device's commitment did not match; nothing was paired".into(),
                );
                return Err(fail(&mut tx, &mut rx, err).await);
            }
            let peer = Paired {
                id: remote,
                name: sanitize_name(&peer_name, &remote),
            };
            let code = sas_code(&remote, &local, &n_a, &n_b);
            compare(
                &mut tx,
                &mut rx,
                ask(Comparison {
                    peer: peer.clone(),
                    code,
                }),
            )
            .await?;
            Ok(peer)
        }
        other => {
            let err = PairingError::Protocol(format!("unexpected first message {other:?}"));
            Err(fail(&mut tx, &mut rx, err).await)
        }
    }
}

/// The mDNS user data while a pairing window is open: `pairing=1;<name>` (protocol §3).
pub fn advertisement(name: &str) -> String {
    let mut out = String::from("pairing=1;");
    for c in name.chars() {
        // iroh's user-data limit is 245 bytes.
        if out.len() + c.len_utf8() > 245 {
            break;
        }
        out.push(c);
    }
    out
}

/// The mDNS user data once the window closed: no name.
pub const ADVERTISEMENT_CLOSED: &str = "pairing=0";

/// The name in an advertisement from a device with an open window, sanitized; `None` otherwise.
pub fn parse_advertisement(data: &str, id: &DeviceId) -> Option<String> {
    data.strip_prefix("pairing=1;")
        .map(|name| sanitize_name(name, id))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::identity::Identity;
    use crate::transport::{BindScope, IrohTransport, PeerAddr, Transport, TrustPolicy};
    use std::sync::Arc;

    fn id(n: u8) -> DeviceId {
        Identity::from_secret([n; 32]).id()
    }

    #[test]
    fn qr_uris_round_trip_and_reject_bad_input() {
        let invite = QrInvite::new(
            id(2),
            vec![
                "192.168.0.5:4000".parse().unwrap(),
                "[fe80::1]:4000".parse().unwrap(),
            ],
        );
        let uri = invite.to_uri();
        assert!(uri.starts_with("zarpa://pair?v=0&id="));
        assert_eq!(QrInvite::parse(&uri).unwrap(), invite);
        assert_eq!(QrInvite::parse(&format!("{uri}&later=1")).unwrap(), invite);
        let secret = data_encoding::BASE64URL_NOPAD.encode(&invite.secret);
        for (case, bad) in [
            "https://example.com".to_string(),
            uri.replace("v=0", "v=1"),
            uri.replace(&secret, "AAAA"),
            uri.replace("192.168.0.5:4000", "nope"),
            format!("{uri}&s={secret}"),
            format!("{QR_PREFIX}v=0&s={secret}"),
        ]
        .iter()
        .enumerate()
        {
            // The links hold a secret, so name the case by its index only.
            assert!(QrInvite::parse(bad).is_err(), "accepted bad link #{case}");
        }
    }

    #[test]
    fn codes_depend_on_every_input_and_have_six_digits() {
        let (a, b, n1, n2) = (id(1), id(2), [1u8; 32], [2u8; 32]);
        let code = sas_code(&a, &b, &n1, &n2);
        assert!(code < 1_000_000);
        assert_ne!(code, sas_code(&b, &a, &n1, &n2));
        assert_ne!(code, sas_code(&a, &b, &n2, &n1));
        assert_ne!(commitment(&a, &b, &n1), commitment(&a, &b, &n2));
        assert_eq!(format_code(42), "000 042");
        assert_eq!(format_code(123_456), "123 456");
    }

    #[test]
    fn advertisements_carry_a_bounded_clean_name_only_while_open() {
        let me = id(1);
        assert_eq!(
            parse_advertisement(&advertisement("Laptop"), &me).as_deref(),
            Some("Laptop")
        );
        assert_eq!(parse_advertisement(ADVERTISEMENT_CLOSED, &me), None);
        assert_eq!(parse_advertisement("garbage", &me), None);
        assert!(advertisement(&"ñ".repeat(300)).len() <= 245);
        assert_eq!(
            parse_advertisement("pairing=1;\u{202E}evil", &me).as_deref(),
            Some("evil")
        );
    }

    /// Two endpoints that trust nobody, A dialing B on the pairing ALPN; B hands every
    /// pairing connection to a channel.
    async fn pair_endpoints() -> (
        IrohTransport,
        IrohTransport,
        tokio::sync::mpsc::Receiver<crate::transport::IrohConn>,
    ) {
        let nobody: Arc<dyn TrustPolicy> = Arc::new(|_: &DeviceId| false);
        let a = IrohTransport::bind(&[1; 32], nobody.clone(), BindScope::Loopback)
            .await
            .unwrap();
        let b = IrohTransport::bind(&[2; 32], nobody, BindScope::Loopback)
            .await
            .unwrap();
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        b.set_pairing_gate(Arc::new(move |conn| {
            tx.try_send(conn).map_err(|e| e.into_inner())
        }));
        let accept = b.clone();
        tokio::spawn(async move { while accept.accept().await.is_ok() {} });
        (a, b, rx)
    }

    async fn dial(a: &IrohTransport, b: &IrohTransport) -> crate::transport::IrohConn {
        a.connect_pair(&PeerAddr {
            id: b.local_id(),
            direct: b.local_addrs(),
        })
        .await
        .unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn code_method_pairs_when_both_confirm_and_both_see_the_same_code() {
        let (a, b, mut incoming) = pair_endpoints().await;
        let (ia, ib) = (a.local_id(), b.local_id());
        let conn_a = dial(&a, &b).await;
        let conn_b = incoming.recv().await.unwrap();
        let (code_a, code_b) = (
            Arc::new(std::sync::Mutex::new(None)),
            Arc::new(std::sync::Mutex::new(None)),
        );
        let (ca, cb) = (code_a.clone(), code_b.clone());
        let (ra, rb) = tokio::join!(
            initiate_code(&conn_a, ia, "Laptop", move |c| {
                *ca.lock().unwrap() = Some(c.code);
                async { true }
            }),
            respond(&conn_b, ib, "Desk", None, move |c| {
                *cb.lock().unwrap() = Some(c.code);
                async { true }
            }),
        );
        assert_eq!(
            ra.unwrap(),
            Paired {
                id: ib,
                name: "Desk".into()
            }
        );
        assert_eq!(
            rb.unwrap(),
            Paired {
                id: ia,
                name: "Laptop".into()
            }
        );
        assert!(code_a.lock().unwrap().is_some());
        assert_eq!(*code_a.lock().unwrap(), *code_b.lock().unwrap());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_refusal_on_either_side_fails_both_at_once() {
        for b_says in [true, false] {
            let (a, b, mut incoming) = pair_endpoints().await;
            let (ia, ib) = (a.local_id(), b.local_id());
            let conn_a = dial(&a, &b).await;
            let conn_b = incoming.recv().await.unwrap();
            // The side that accepts never answers on its own: it must learn of the refusal.
            let (ra, rb) = tokio::time::timeout(Duration::from_secs(10), async {
                tokio::join!(
                    initiate_code(&conn_a, ia, "A", move |_| async move {
                        if b_says {
                            false
                        } else {
                            std::future::pending().await
                        }
                    }),
                    respond(&conn_b, ib, "B", None, move |_| async move {
                        if b_says {
                            std::future::pending().await
                        } else {
                            false
                        }
                    }),
                )
            })
            .await
            .expect("a refusal did not end the exchange");
            assert!(matches!(ra, Err(PairingError::CodeMismatch(_))), "{ra:?}");
            assert!(matches!(rb, Err(PairingError::CodeMismatch(_))), "{rb:?}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn qr_method_needs_this_windows_secret() {
        for right in [true, false] {
            let (a, b, mut incoming) = pair_endpoints().await;
            let (ia, ib) = (a.local_id(), b.local_id());
            let shown = QrInvite::new(ib, b.local_addrs());
            let used = if right {
                shown.clone()
            } else {
                QrInvite::new(ib, b.local_addrs())
            };
            let conn_a = dial(&a, &b).await;
            let conn_b = incoming.recv().await.unwrap();
            let never = |_: Comparison| async { panic!("no code in the QR method") };
            let (ra, rb) = tokio::join!(
                initiate_qr(&conn_a, ia, "Phone", &used),
                respond(&conn_b, ib, "Desk", Some(shown.secret), never),
            );
            if right {
                assert_eq!(ra.unwrap().name, "Desk");
                assert_eq!(rb.unwrap().name, "Phone");
            } else {
                assert!(matches!(ra, Err(PairingError::CodeMismatch(_))), "{ra:?}");
                assert!(matches!(rb, Err(PairingError::CodeMismatch(_))), "{rb:?}");
            }
        }
    }

    /// A tampered reveal (as from an attacker in the middle) is caught by `B`.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_reveal_that_does_not_match_the_commitment_fails() {
        let (a, b, mut incoming) = pair_endpoints().await;
        let ib = b.local_id();
        let conn_a = dial(&a, &b).await;
        let conn_b = incoming.recv().await.unwrap();
        let liar = async {
            let (mut tx, mut rx) = conn_a.open_stream().await.unwrap();
            let c = commitment(&a.local_id(), &ib, &[1; 32]);
            write_cbor(
                &mut tx,
                &PairMessage::PairCommit {
                    c,
                    name: "M".into(),
                },
            )
            .await
            .unwrap();
            let _nonce = next(&mut rx).await.unwrap();
            write_cbor(&mut tx, &PairMessage::PairReveal { n_a: [2; 32] })
                .await
                .unwrap();
            next(&mut rx).await.unwrap()
        };
        let never = |_: Comparison| async { panic!("the code must not be shown") };
        let (reply, rb) = tokio::join!(liar, respond(&conn_b, ib, "B", None, never));
        assert_eq!(
            reply,
            PairMessage::PairFailed {
                code: "PAIRING_CODE_MISMATCH".into()
            }
        );
        assert!(matches!(rb, Err(PairingError::CodeMismatch(_))));
    }
}
