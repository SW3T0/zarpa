// SPDX-License-Identifier: Apache-2.0
//! Authenticated QUIC connections between devices (spec §5, ADR-0005, ADR-0007).
//!
//! [`Transport`] is the seam the rest of Zarpa uses; [`IrohTransport`] is the only
//! implementation. The device's Ed25519 secret is the iroh secret key, so the iroh endpoint ID
//! *is* the [`DeviceId`] and the TLS handshake proves it.
//!
//! iroh accepts any authenticated key, so trust is enforced here, right after the handshake:
//! on [`ALPN_TRANSFER`] only devices the [`TrustPolicy`] accepts get a connection, and
//! [`ALPN_PAIR`] is refused until pairing windows exist (M1 step 4).
//!
//! Local network only: relay disabled, no DNS or pkarr lookup, no net-report probes, no port
//! mapping (the `portmapper` feature is not compiled).

use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use iroh::endpoint::{presets, RecvStream, SendStream, VarInt};
use iroh::{
    Endpoint, EndpointAddr, NetReportConfig, PublicKey, RelayMode, SecretKey, TransportAddr,
};

use crate::identity::DeviceId;

/// ALPN of transfer connections: trusted devices only.
pub const ALPN_TRANSFER: &[u8] = b"zarpa/0";
/// ALPN of pairing connections: only while the user has a pairing window open.
pub const ALPN_PAIR: &[u8] = b"zarpa-pair/0";

/// QUIC close code sent when a connection is refused because of trust.
const CLOSE_UNTRUSTED: u32 = 1;
/// QUIC close code sent when a pairing connection arrives and no window takes it.
const CLOSE_NO_WINDOW: u32 = 2;

/// Errors from binding, accepting or dialing.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    /// The remote device is not in the trust list.
    #[error("device is not paired")]
    Untrusted,
    /// The endpoint could not be created.
    #[error("cannot start the network endpoint: {0}")]
    Bind(String),
    /// Dialing failed: unreachable, wrong key or handshake error.
    #[error("cannot connect: {0}")]
    Connect(String),
    /// The endpoint has been closed.
    #[error("network endpoint closed")]
    Closed,
    /// A stream operation failed.
    #[error("connection error: {0}")]
    Connection(String),
}

/// Decides which devices may open or receive transfer connections.
///
/// Read on every handshake, so changes to the trust list apply to the next connection.
pub trait TrustPolicy: Send + Sync + 'static {
    /// Whether `id` is a paired device.
    fn is_trusted(&self, id: &DeviceId) -> bool;
}

impl<F: Fn(&DeviceId) -> bool + Send + Sync + 'static> TrustPolicy for F {
    fn is_trusted(&self, id: &DeviceId) -> bool {
        self(id)
    }
}

/// Takes pairing connections while a pairing window is open (protocol §4).
///
/// `offer` is called for every authenticated `zarpa-pair/0` connection. It keeps the
/// connection (`Ok`) only if a window is open and has not served a connection yet, and must
/// decide that atomically; otherwise it hands the connection back and the transport closes it.
pub trait PairingGate: Send + Sync + 'static {
    /// Takes `conn` for a pairing session, or gives it back.
    fn offer(&self, conn: IrohConn) -> Result<(), IrohConn>;
}

impl<F: Fn(IrohConn) -> Result<(), IrohConn> + Send + Sync + 'static> PairingGate for F {
    fn offer(&self, conn: IrohConn) -> Result<(), IrohConn> {
        self(conn)
    }
}

/// Where to reach a device: its key and the direct addresses to try.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerAddr {
    /// The device that must answer; the handshake fails for any other key.
    pub id: DeviceId,
    /// Candidate socket addresses, best first.
    pub direct: Vec<SocketAddr>,
}

/// An endpoint that accepts and dials authenticated, trusted devices.
///
/// Contract (checked by the tests below):
/// - `accept` never returns a connection from a device the trust policy rejects;
/// - `connect` fails unless the remote proves `to.id` and that device is trusted;
/// - [`Connection::remote_id`] is the key proven in the handshake, never a claimed value.
pub trait Transport: Send + Sync + 'static {
    /// The connection type.
    type Conn: Connection;

    /// This device's ID.
    fn local_id(&self) -> DeviceId;

    /// The socket addresses the endpoint is bound to.
    fn local_addrs(&self) -> Vec<SocketAddr>;

    /// Waits for the next trusted transfer connection.
    fn accept(&self) -> impl Future<Output = Result<Self::Conn, TransportError>> + Send;

    /// Dials a trusted device on [`ALPN_TRANSFER`].
    fn connect(
        &self,
        to: &PeerAddr,
    ) -> impl Future<Output = Result<Self::Conn, TransportError>> + Send;
}

/// A mutually authenticated connection with bidirectional streams.
///
/// QUIC shows a stream to the peer only once data is written on it.
pub trait Connection: Send + Sync + 'static {
    /// Sending half of a stream.
    type Send: tokio::io::AsyncWrite + Unpin + Send + 'static;
    /// Receiving half of a stream.
    type Recv: tokio::io::AsyncRead + Unpin + Send + 'static;

    /// The device proven in the handshake.
    fn remote_id(&self) -> DeviceId;

    /// Opens a new bidirectional stream.
    fn open_stream(
        &self,
    ) -> impl Future<Output = Result<(Self::Send, Self::Recv), TransportError>> + Send;

    /// Waits for the peer to open a bidirectional stream.
    fn accept_stream(
        &self,
    ) -> impl Future<Output = Result<(Self::Send, Self::Recv), TransportError>> + Send;

    /// Closes the connection now.
    fn close(&self);

    /// Whether the peer closed the connection because it does not trust this device.
    fn refused_as_untrusted(&self) -> bool;
}

/// Where the endpoint listens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BindScope {
    /// All interfaces, so devices on the LAN can reach it (the daemon).
    #[default]
    Lan,
    /// `127.0.0.1` only (tests).
    Loopback,
}

/// [`Transport`] over an iroh endpoint.
#[derive(Clone)]
pub struct IrohTransport {
    endpoint: Endpoint,
    id: DeviceId,
    trust: Arc<dyn TrustPolicy>,
    pairing: Arc<RwLock<Option<Arc<dyn PairingGate>>>>,
}

impl std::fmt::Debug for IrohTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrohTransport")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl IrohTransport {
    /// Binds an endpoint for the device whose Ed25519 seed is `secret`.
    pub async fn bind(
        secret: &[u8; 32],
        trust: Arc<dyn TrustPolicy>,
        scope: BindScope,
    ) -> Result<Self, TransportError> {
        let bind_err = |e: &dyn std::fmt::Display| TransportError::Bind(e.to_string());
        // `Minimal` is an empty builder (no relay, no address lookup) plus the ring provider. The
        // explicit calls below keep that true even if the preset changes.
        let mut builder = Endpoint::builder(presets::Minimal)
            .secret_key(SecretKey::from_bytes(secret))
            .alpns(vec![ALPN_TRANSFER.to_vec(), ALPN_PAIR.to_vec()])
            .relay_mode(RelayMode::Disabled)
            .clear_address_lookup()
            .net_report_config(NetReportConfig::minimal());
        if scope == BindScope::Loopback {
            builder = builder
                .clear_ip_transports()
                .bind_addr(SocketAddr::from(([127, 0, 0, 1], 0)))
                .map_err(|e| bind_err(&e))?;
        }
        let endpoint = builder.bind().await.map_err(|e| bind_err(&e))?;
        let id = DeviceId::from_bytes(*endpoint.id().as_bytes());
        Ok(Self {
            endpoint,
            id,
            trust,
            pairing: Arc::default(),
        })
    }

    /// Sets the extra data advertised over mDNS (protocol §3: the pairing flag and name).
    /// iroh caps it at 245 bytes; longer data is not advertised.
    pub fn advertise(&self, data: &str) {
        match data.parse() {
            Ok(data) => self.endpoint.set_user_data_for_address_lookup(Some(data)),
            Err(_) => self.endpoint.set_user_data_for_address_lookup(None),
        }
    }

    /// Sets who takes pairing connections. Without a gate, every one is refused.
    pub fn set_pairing_gate(&self, gate: Arc<dyn PairingGate>) {
        *self.pairing.write().unwrap_or_else(|e| e.into_inner()) = Some(gate);
    }

    /// Dials `to` on [`ALPN_PAIR`]. No trust is needed: pairing is how trust starts. The
    /// handshake still proves `to.id`.
    pub async fn connect_pair(&self, to: &PeerAddr) -> Result<IrohConn, TransportError> {
        let conn = self.dial(to, ALPN_PAIR).await?;
        let remote = device_id(&conn.remote_id());
        if remote != to.id {
            conn.close(VarInt::from_u32(CLOSE_UNTRUSTED), b"wrong device");
            return Err(TransportError::Connect("another device answered".into()));
        }
        Ok(IrohConn { conn, remote })
    }

    async fn dial(
        &self,
        to: &PeerAddr,
        alpn: &[u8],
    ) -> Result<iroh::endpoint::Connection, TransportError> {
        let key = PublicKey::from_bytes(to.id.as_bytes())
            .map_err(|e| TransportError::Connect(e.to_string()))?;
        let addr = EndpointAddr::from_parts(key, to.direct.iter().copied().map(TransportAddr::Ip));
        self.endpoint
            .connect(addr, alpn)
            .await
            .map_err(|e| TransportError::Connect(e.to_string()))
    }

    /// The underlying iroh endpoint, for discovery.
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Closes the endpoint and all its connections.
    pub async fn shutdown(&self) {
        self.endpoint.close().await;
    }
}

fn device_id(key: &PublicKey) -> DeviceId {
    DeviceId::from_bytes(*key.as_bytes())
}

impl Transport for IrohTransport {
    type Conn = IrohConn;

    fn local_id(&self) -> DeviceId {
        self.id
    }

    fn local_addrs(&self) -> Vec<SocketAddr> {
        self.endpoint.bound_sockets()
    }

    async fn accept(&self) -> Result<IrohConn, TransportError> {
        loop {
            let incoming = self.endpoint.accept().await.ok_or(TransportError::Closed)?;
            // A failed handshake only concerns that peer; keep listening.
            let Ok(conn) = incoming.await else { continue };
            let remote = device_id(&conn.remote_id());
            if conn.alpn() == ALPN_TRANSFER && self.trust.is_trusted(&remote) {
                return Ok(IrohConn { conn, remote });
            }
            if conn.alpn() == ALPN_PAIR {
                let gate = self
                    .pairing
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                let conn = IrohConn { conn, remote };
                let refused = match gate {
                    Some(gate) => gate.offer(conn).err(),
                    None => Some(conn),
                };
                if let Some(c) = refused {
                    c.conn
                        .close(VarInt::from_u32(CLOSE_NO_WINDOW), b"no pairing window");
                }
                continue;
            }
            // Untrusted on `zarpa/0`.
            conn.close(VarInt::from_u32(CLOSE_UNTRUSTED), b"untrusted");
        }
    }

    async fn connect(&self, to: &PeerAddr) -> Result<IrohConn, TransportError> {
        if !self.trust.is_trusted(&to.id) {
            return Err(TransportError::Untrusted);
        }
        let conn = self.dial(to, ALPN_TRANSFER).await?;
        // iroh has proven `to.id` in the handshake; check again, it costs nothing.
        let remote = device_id(&conn.remote_id());
        if remote != to.id || !self.trust.is_trusted(&remote) {
            conn.close(VarInt::from_u32(CLOSE_UNTRUSTED), b"untrusted");
            return Err(TransportError::Untrusted);
        }
        Ok(IrohConn { conn, remote })
    }
}

/// An authenticated iroh connection.
#[derive(Debug)]
pub struct IrohConn {
    conn: iroh::endpoint::Connection,
    remote: DeviceId,
}

impl Connection for IrohConn {
    type Send = SendStream;
    type Recv = RecvStream;

    fn remote_id(&self) -> DeviceId {
        self.remote
    }

    async fn open_stream(&self) -> Result<(SendStream, RecvStream), TransportError> {
        self.conn
            .open_bi()
            .await
            .map_err(|e| TransportError::Connection(e.to_string()))
    }

    async fn accept_stream(&self) -> Result<(SendStream, RecvStream), TransportError> {
        self.conn
            .accept_bi()
            .await
            .map_err(|e| TransportError::Connection(e.to_string()))
    }

    fn close(&self) {
        self.conn.close(VarInt::from_u32(0), b"closed");
    }

    fn refused_as_untrusted(&self) -> bool {
        self.closed_with(CLOSE_UNTRUSTED)
    }
}

impl IrohConn {
    /// Whether the peer refused this pairing connection because no window took it.
    pub fn refused_no_window(&self) -> bool {
        self.closed_with(CLOSE_NO_WINDOW)
    }

    fn closed_with(&self, code: u32) -> bool {
        matches!(
            self.conn.close_reason(),
            Some(iroh::endpoint::ConnectionError::ApplicationClosed(close))
                if close.error_code == VarInt::from_u32(code)
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::identity::Identity;
    use std::collections::HashSet;
    use std::sync::RwLock;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::timeout;

    const T: Duration = Duration::from_secs(20);
    const SHORT: Duration = Duration::from_secs(2);

    fn secret(n: u8) -> [u8; 32] {
        [n; 32]
    }

    fn id(n: u8) -> DeviceId {
        Identity::from_secret(secret(n)).id()
    }

    /// A trust list the test can change while the endpoint runs.
    #[derive(Default)]
    struct List(RwLock<HashSet<DeviceId>>);

    impl List {
        fn of(ids: &[DeviceId]) -> Arc<Self> {
            Arc::new(Self(RwLock::new(ids.iter().copied().collect())))
        }
    }

    impl TrustPolicy for List {
        fn is_trusted(&self, id: &DeviceId) -> bool {
            self.0.read().unwrap().contains(id)
        }
    }

    async fn bind(n: u8, trusted: &[DeviceId]) -> IrohTransport {
        IrohTransport::bind(&secret(n), List::of(trusted), BindScope::Loopback)
            .await
            .unwrap()
    }

    fn addr_of(t: &IrohTransport) -> PeerAddr {
        PeerAddr {
            id: t.local_id(),
            direct: t.local_addrs(),
        }
    }

    #[tokio::test]
    async fn endpoint_id_is_the_device_id_and_loopback_only() {
        let t = bind(3, &[]).await;
        assert_eq!(t.local_id(), id(3));
        let addrs = t.local_addrs();
        assert!(!addrs.is_empty());
        assert!(addrs.iter().all(|a| a.ip().is_loopback()), "{addrs:?}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn trusted_devices_connect_and_stream_both_ways() {
        let a = bind(1, &[id(2)]).await;
        let b = bind(2, &[id(1)]).await;
        let to_b = addr_of(&b);
        let (ca, cb) = tokio::join!(a.connect(&to_b), b.accept());
        let (ca, cb) = (ca.unwrap(), cb.unwrap());
        assert_eq!(ca.remote_id(), id(2));
        assert_eq!(cb.remote_id(), id(1));

        let payload: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();
        let sent = payload.clone();
        let writer = tokio::spawn(async move {
            let (mut tx, mut rx) = ca.open_stream().await.unwrap();
            tx.write_all(&sent).await.unwrap();
            tx.shutdown().await.unwrap();
            let mut reply = Vec::new();
            AsyncReadExt::read_to_end(&mut rx, &mut reply)
                .await
                .unwrap();
            reply
        });
        let (mut tx, mut rx) = timeout(T, cb.accept_stream()).await.unwrap().unwrap();
        let mut got = Vec::new();
        timeout(T, AsyncReadExt::read_to_end(&mut rx, &mut got))
            .await
            .unwrap()
            .unwrap();
        tx.write_all(b"ok").await.unwrap();
        tx.shutdown().await.unwrap();
        assert_eq!(got, payload);
        assert_eq!(timeout(T, writer).await.unwrap().unwrap(), b"ok");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn accept_refuses_untrusted_and_returns_the_next_trusted() {
        let server = Arc::new(bind(2, &[id(1)]).await);
        let to = addr_of(&server);
        let acc = tokio::spawn({
            let server = Arc::clone(&server);
            async move { server.accept().await.map(|c| c.remote_id()) }
        });
        let intruder = bind(9, &[id(2)]).await;
        let _ = timeout(SHORT, intruder.connect(&to)).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !acc.is_finished(),
            "accept returned an untrusted connection"
        );

        let friend = bind(1, &[id(2)]).await;
        let _conn = friend.connect(&to).await.unwrap();
        let got = timeout(T, acc).await.unwrap().unwrap().unwrap();
        assert_eq!(got, id(1));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn connect_refuses_an_untrusted_device_before_dialing() {
        let server = bind(2, &[id(7)]).await;
        let client = bind(7, &[]).await;
        let err = client.connect(&addr_of(&server)).await.unwrap_err();
        assert!(matches!(err, TransportError::Untrusted), "{err}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn connect_fails_when_another_key_answers() {
        let server = bind(2, &[id(7)]).await;
        let client = bind(7, &[id(5)]).await;
        let mut to = addr_of(&server);
        to.id = id(5);
        let accept = tokio::spawn(async move { server.accept().await.map(|_| ()) });
        let res = timeout(T, client.connect(&to)).await;
        assert!(!matches!(res, Ok(Ok(_))), "connected to the wrong device");
        accept.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn trust_changes_apply_to_the_next_connection() {
        let list = List::of(&[]);
        let server = Arc::new(
            IrohTransport::bind(&secret(2), list.clone(), BindScope::Loopback)
                .await
                .unwrap(),
        );
        let to = addr_of(&server);
        let client = bind(1, &[id(2)]).await;
        let acc = tokio::spawn({
            let server = Arc::clone(&server);
            async move { server.accept().await.map(|c| c.remote_id()) }
        });
        // The handshake completes, then the server closes the connection. Use it the way real
        // code does, so the client sees the refusal. (Dropping it unused while the close is in
        // flight leaves iroh 1.7 unable to reach that peer again for 30 s.)
        // The refusal can arrive before the stream opens (seen on macOS) or after.
        if let Ok(conn) = timeout(SHORT, client.connect(&to)).await.unwrap() {
            if let Ok((mut tx, _rx)) = conn.open_stream().await {
                let _ = tx.write_all(b"hello").await;
                assert!(timeout(SHORT, conn.accept_stream()).await.unwrap().is_err());
            }
            assert!(conn.refused_as_untrusted());
        }
        assert!(!acc.is_finished(), "accepted before being trusted");

        list.0.write().unwrap().insert(id(1));
        let _conn = timeout(T, client.connect(&to)).await.unwrap().unwrap();
        assert_eq!(timeout(T, acc).await.unwrap().unwrap().unwrap(), id(1));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn pairing_alpn_is_refused_while_no_window_is_open() {
        let server = Arc::new(bind(2, &[id(1)]).await);
        let to = addr_of(&server);
        let acc = tokio::spawn({
            let server = Arc::clone(&server);
            async move { server.accept().await.map(|c| c.remote_id()) }
        });
        // Even a trusted device gets nothing on the pairing ALPN without a gate.
        let client = bind(1, &[id(2)]).await;
        if let Ok(conn) = timeout(SHORT, client.connect_pair(&to)).await.unwrap() {
            let _ = timeout(T, conn.accept_stream()).await.unwrap();
            assert!(conn.refused_no_window());
        }
        assert!(!acc.is_finished(), "accept returned a pairing connection");
        acc.abort();
    }

    /// The gate decides: here it takes one connection, like a window, and refuses the next.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_pairing_gate_takes_one_connection_per_window() {
        let server = Arc::new(bind(2, &[]).await);
        let to = addr_of(&server);
        let (tx, mut taken) = tokio::sync::mpsc::channel(1);
        let open = Arc::new(std::sync::atomic::AtomicBool::new(true));
        server.set_pairing_gate(Arc::new(move |conn: IrohConn| {
            if open.swap(false, std::sync::atomic::Ordering::SeqCst) {
                tx.try_send(conn).map_err(|e| e.into_inner())
            } else {
                Err(conn)
            }
        }));
        let acc = tokio::spawn({
            let server = Arc::clone(&server);
            async move { server.accept().await.map(|c| c.remote_id()) }
        });
        let first = bind(1, &[]).await;
        let _kept = timeout(T, first.connect_pair(&to)).await.unwrap().unwrap();
        assert_eq!(
            timeout(T, taken.recv()).await.unwrap().unwrap().remote_id(),
            id(1)
        );

        let second = bind(3, &[]).await;
        if let Ok(conn) = timeout(SHORT, second.connect_pair(&to)).await.unwrap() {
            let _ = timeout(T, conn.accept_stream()).await.unwrap();
            assert!(conn.refused_no_window());
        }
        assert!(!acc.is_finished(), "accept returned a pairing connection");
        acc.abort();
    }
}
