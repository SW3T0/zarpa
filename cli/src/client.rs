// SPDX-License-Identifier: Apache-2.0
//! A small HTTP client for the daemon's socket.

use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::Serialize;
use zarpa_core::api::{
    ApiError, DeviceInfo, DeviceList, ErrorBody, ErrorCode, SelfInfo, TrustRequest, API_PREFIX,
};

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

    /// `GET` an API path (without the `/v1` prefix) and decode the JSON answer.
    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, ClientError> {
        self.call(path, None).await
    }

    /// `POST` a JSON body to an API path (without the `/v1` prefix) and decode the answer.
    pub async fn post<T: DeserializeOwned>(
        &self,
        path: &str,
        body: &impl Serialize,
    ) -> Result<T, ClientError> {
        let body = serde_json::to_vec(body).map_err(|e| ClientError::Protocol(e.to_string()))?;
        self.call(path, Some(body)).await
    }

    async fn call<T: DeserializeOwned>(
        &self,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<T, ClientError> {
        let (status, body) = self.request(&format!("{API_PREFIX}{path}"), body).await?;
        if (200..300).contains(&status) {
            return serde_json::from_slice(&body).map_err(|e| ClientError::Protocol(e.to_string()));
        }
        match serde_json::from_slice::<ErrorBody>(&body) {
            Ok(err) => Err(ClientError::Api(err.error)),
            Err(_) => Err(ClientError::Protocol(format!("HTTP status {status}"))),
        }
    }

    #[cfg(unix)]
    async fn request(
        &self,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<(u16, Vec<u8>), ClientError> {
        use http_body_util::{BodyExt, Full};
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
        let builder = match body {
            Some(_) => {
                hyper::Request::post(path).header(hyper::header::CONTENT_TYPE, "application/json")
            }
            None => hyper::Request::get(path),
        };
        let request = builder
            .header(hyper::header::HOST, "zarpad")
            .body(Full::new(Bytes::from(body.unwrap_or_default())))
            .map_err(|e| proto(&e))?;
        let response = sender.send_request(request).await.map_err(|e| proto(&e))?;
        let status = response.status().as_u16();
        let body = response
            .into_body()
            .collect()
            .await
            .map_err(|e| proto(&e))?
            .to_bytes();
        Ok((status, body.to_vec()))
    }

    #[cfg(not(unix))]
    async fn request(
        &self,
        _path: &str,
        _body: Option<Vec<u8>>,
    ) -> Result<(u16, Vec<u8>), ClientError> {
        Err(ClientError::Unsupported)
    }
}
