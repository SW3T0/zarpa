// SPDX-License-Identifier: Apache-2.0
//! A small HTTP client for the daemon's socket.

use std::path::{Path, PathBuf};

use hyper::Method;
use serde::de::DeserializeOwned;
use serde::Serialize;
use zarpa_core::api::{
    ApiError, DeviceInfo, DeviceList, ErrorBody, ErrorCode, Event, PairConfirmRequest,
    PairConnectRequest, PairingInfo, PairingRequest, RenameRequest, SelfInfo, SendRequest,
    TransferInfo, TrustRequest, API_PREFIX,
};
use zarpa_core::DeviceId;

/// Why a request to the daemon failed.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// Nothing answers on the socket.
    #[error("zarpad is not running (nothing answers on {}). Start it with: zarpad", .0.display())]
    NotRunning(PathBuf),
    /// The daemon answered with an error.
    #[error("{}", .0.message)]
    Api(ApiError),
    /// The daemon's answer could not be understood.
    #[error("unexpected answer from zarpad: {0}")]
    Protocol(String),
    /// This platform has no local API yet.
    #[error("zarpa cannot reach zarpad on this platform yet (planned for milestone M5)")]
    Unsupported,
}

impl ClientError {
    /// The error as the API would report it, for `--json` output.
    pub fn to_api(&self) -> ApiError {
        let code = match self {
            Self::NotRunning(_) => ErrorCode::DaemonNotRunning,
            Self::Api(e) => e.code,
            Self::Protocol(_) => ErrorCode::Internal,
            Self::Unsupported => ErrorCode::Unsupported,
        };
        ApiError::new(code, self.to_string())
    }
}

/// A client for the daemon listening on one socket.
#[derive(Debug, Clone)]
pub struct Client {
    socket: PathBuf,
}

impl Client {
    /// A client for the daemon on `socket`.
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }

    /// The socket this client talks to.
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// This device, as the daemon reports it.
    pub async fn self_info(&self) -> Result<SelfInfo, ClientError> {
        self.get("/self").await
    }

    /// The paired devices.
    pub async fn devices(&self) -> Result<DeviceList, ClientError> {
        self.get("/devices").await
    }

    /// Trusts a device by its full ID, without pairing.
    pub async fn debug_trust(&self, req: &TrustRequest) -> Result<DeviceInfo, ClientError> {
        self.post("/debug/trust", req).await
    }

    /// Starts sending a file.
    pub async fn send(&self, req: &SendRequest) -> Result<TransferInfo, ClientError> {
        self.post("/transfers", req).await
    }

    /// Opens a pairing window for 2 minutes.
    pub async fn pairing_open(&self, qr: bool) -> Result<PairingInfo, ClientError> {
        self.post("/pairing", &PairingRequest { qr }).await
    }

    /// The pairing state and the devices nearby with a window open.
    pub async fn pairing(&self) -> Result<PairingInfo, ClientError> {
        self.get("/pairing").await
    }

    /// Closes the pairing window.
    pub async fn pairing_close(&self) -> Result<PairingInfo, ClientError> {
        self.call(Method::DELETE, "/pairing", None).await
    }

    /// Starts pairing with a nearby device or through a QR link.
    pub async fn pairing_connect(
        &self,
        req: &PairConnectRequest,
    ) -> Result<PairingInfo, ClientError> {
        self.post("/pairing/connect", req).await
    }

    /// Answers whether this device shows the same code.
    pub async fn pairing_confirm(&self, accepted: bool) -> Result<PairingInfo, ClientError> {
        self.post("/pairing/confirm", &PairConfirmRequest { accepted })
            .await
    }

    /// Unpairs a device.
    pub async fn unpair(&self, id: &DeviceId) -> Result<(), ClientError> {
        self.call(Method::DELETE, &format!("/devices/{id}"), None)
            .await
    }

    /// Renames a paired device on this device.
    pub async fn rename(&self, id: &DeviceId, name: &str) -> Result<DeviceInfo, ClientError> {
        let body = encode(&RenameRequest { name: name.into() })?;
        self.call(Method::PATCH, &format!("/devices/{id}"), Some(body))
            .await
    }

    /// Opens the live event stream. Events that happen after this returns are delivered.
    pub async fn events(&self) -> Result<EventStream, ClientError> {
        let response = self
            .open(Method::GET, &format!("{API_PREFIX}/events"), None)
            .await?;
        if !response.status().is_success() {
            return Err(ClientError::Protocol(format!(
                "HTTP status {} for the event stream",
                response.status()
            )));
        }
        Ok(EventStream {
            body: response.into_body(),
            buf: Vec::new(),
        })
    }

    /// `GET` an API path (without the `/v1` prefix) and decode the JSON answer.
    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, ClientError> {
        self.call(Method::GET, path, None).await
    }

    /// `POST` a JSON body to an API path (without the `/v1` prefix) and decode the answer.
    pub async fn post<T: DeserializeOwned>(
        &self,
        path: &str,
        body: &impl Serialize,
    ) -> Result<T, ClientError> {
        let body = encode(body)?;
        self.call(Method::POST, path, Some(body)).await
    }

    async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<T, ClientError> {
        let (status, body) = self
            .request(method, &format!("{API_PREFIX}{path}"), body)
            .await?;
        if (200..300).contains(&status) {
            // `204 No Content` decodes as `()`.
            let body: &[u8] = if body.is_empty() { b"null" } else { &body };
            return serde_json::from_slice(body).map_err(|e| ClientError::Protocol(e.to_string()));
        }
        match serde_json::from_slice::<ErrorBody>(&body) {
            Ok(err) => Err(ClientError::Api(err.error)),
            Err(_) => Err(ClientError::Protocol(format!("HTTP status {status}"))),
        }
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<(u16, Vec<u8>), ClientError> {
        use http_body_util::BodyExt;
        let response = self.open(method, path, body).await?;
        let status = response.status().as_u16();
        let body = response
            .into_body()
            .collect()
            .await
            .map_err(|e| ClientError::Protocol(e.to_string()))?
            .to_bytes();
        Ok((status, body.to_vec()))
    }

    #[cfg(unix)]
    async fn open(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<hyper::Response<hyper::body::Incoming>, ClientError> {
        use http_body_util::Full;
        use hyper::body::Bytes;
        use hyper_util::rt::TokioIo;
        use tokio::net::UnixStream;

        let proto = |e: &dyn std::fmt::Display| ClientError::Protocol(e.to_string());
        let stream = UnixStream::connect(&self.socket)
            .await
            .map_err(|_| ClientError::NotRunning(self.socket.clone()))?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| proto(&e))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut builder = hyper::Request::builder().method(method).uri(path);
        if body.is_some() {
            builder = builder.header(hyper::header::CONTENT_TYPE, "application/json");
        }
        let request = builder
            .header(hyper::header::HOST, "zarpad")
            .body(Full::new(Bytes::from(body.unwrap_or_default())))
            .map_err(|e| proto(&e))?;
        sender.send_request(request).await.map_err(|e| proto(&e))
    }

    #[cfg(not(unix))]
    async fn open(
        &self,
        _method: Method,
        _path: &str,
        _body: Option<Vec<u8>>,
    ) -> Result<hyper::Response<hyper::body::Incoming>, ClientError> {
        Err(ClientError::Unsupported)
    }
}

fn encode(body: &impl Serialize) -> Result<Vec<u8>, ClientError> {
    serde_json::to_vec(body).map_err(|e| ClientError::Protocol(e.to_string()))
}

/// The daemon's Server-Sent Events stream, decoded into [`Event`]s.
#[derive(Debug)]
pub struct EventStream {
    body: hyper::body::Incoming,
    buf: Vec<u8>,
}

impl EventStream {
    /// The next event; `Ok(None)` when the daemon closed the stream.
    pub async fn next(&mut self) -> Result<Option<Event>, ClientError> {
        use http_body_util::BodyExt;
        loop {
            while let Some(block) = take_block(&mut self.buf) {
                if let Some(event) = parse_block(&block)? {
                    return Ok(Some(event));
                }
            }
            match self.body.frame().await {
                None => return Ok(None),
                Some(Err(e)) => return Err(ClientError::Protocol(e.to_string())),
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        self.buf.extend_from_slice(&data);
                    }
                }
            }
        }
    }
}

/// Removes and returns the first complete SSE block (up to a blank line) from `buf`.
///
/// Works on bytes: a frame can end in the middle of a UTF-8 character, which is only decoded
/// once its block is complete.
fn take_block(buf: &mut Vec<u8>) -> Option<String> {
    let (end, sep) = [&b"\r\n\r\n"[..], b"\n\n"]
        .iter()
        .filter_map(|sep| {
            buf.windows(sep.len())
                .position(|w| w == *sep)
                .map(|i| (i, sep.len()))
        })
        .min()?;
    let block = String::from_utf8_lossy(&buf[..end]).replace("\r\n", "\n");
    buf.drain(..end + sep);
    Some(block)
}

/// Decodes one SSE block; comments (keep-alives) and unknown events give `None`.
fn parse_block(block: &str) -> Result<Option<Event>, ClientError> {
    let data: Vec<&str> = block
        .lines()
        .filter_map(|l| l.strip_prefix("data:"))
        .map(|d| d.strip_prefix(' ').unwrap_or(d))
        .collect();
    if data.is_empty() {
        return Ok(None);
    }
    match serde_json::from_str(&data.join("\n")) {
        Ok(event) => Ok(Some(event)),
        // An event type this client does not know yet.
        Err(_) => Ok(None),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn sse_blocks_are_split_and_keep_alives_skipped() {
        let mut buf = b":\n\nevent: transfer\ndata: {\"type\":\"x\"}\n\nevent: tr".to_vec();
        assert_eq!(take_block(&mut buf).as_deref(), Some(":"));
        assert_eq!(parse_block(":").unwrap(), None);
        let block = take_block(&mut buf).unwrap();
        assert_eq!(block, "event: transfer\ndata: {\"type\":\"x\"}");
        assert_eq!(
            parse_block(&block).unwrap(),
            None,
            "unknown type is skipped"
        );
        assert_eq!(take_block(&mut buf), None);
        assert_eq!(buf, b"event: tr");
    }

    #[test]
    fn a_character_split_across_frames_survives() {
        let whole = "data: ñ\n\n".as_bytes();
        let split = whole.iter().position(|b| *b >= 0x80).unwrap() + 1;
        let mut buf = whole[..split].to_vec();
        assert_eq!(take_block(&mut buf), None);
        buf.extend_from_slice(&whole[split..]);
        assert_eq!(take_block(&mut buf).as_deref(), Some("data: ñ"));
        let mut crlf = b"data: 1\r\n\r\nrest".to_vec();
        assert_eq!(take_block(&mut crlf).as_deref(), Some("data: 1"));
        assert_eq!(crlf, b"rest");
    }
}
