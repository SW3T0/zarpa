// SPDX-License-Identifier: Apache-2.0
//! HTTP routes of the local API. Types are in [`zarpa_core::api`].

use std::convert::Infallible;
use std::sync::Arc;

use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::sse::{self, KeepAlive, Sse};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::Stream;
use tokio::sync::broadcast::error::RecvError;
use zarpa_core::api::{
    ApiError, DeviceInfo, DeviceList, ErrorBody, ErrorCode, Event, SelfInfo, SendRequest,
    TransferInfo, TransferList, TrustRequest,
};

use crate::state::Daemon;
use crate::transfers::start_send;

/// The API routes, sharing `daemon`.
pub fn router(daemon: Arc<Daemon>) -> Router {
    Router::new()
        .route("/v1/self", get(get_self))
        .route("/v1/devices", get(get_devices))
        .route("/v1/transfers", post(post_transfer).get(get_transfers))
        .route("/v1/transfers/{id}", get(get_transfer))
        .route("/v1/events", get(get_events))
        .route("/v1/debug/trust", post(post_debug_trust))
        .fallback(not_found)
        .with_state(daemon)
}

async fn get_self(State(d): State<Arc<Daemon>>) -> Json<SelfInfo> {
    let paired_devices = d.trust().ids().len();
    Json(SelfInfo {
        id: d.identity.id(),
        name: d.config.name.clone(),
        secret_store: d.secret_store(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        paired_devices,
        listening: d.network().map(|n| n.listening()).unwrap_or_default(),
        discovery: d.network().is_some_and(|n| n.discovery_enabled()),
    })
}

/// Paired devices only: a device heard on the LAN but not trusted is never listed.
async fn get_devices(State(d): State<Arc<Daemon>>) -> Json<DeviceList> {
    let heard = d.network().map(|n| n.heard()).unwrap_or_default();
    let devices = d
        .trust()
        .list()
        .map(|t| {
            let presence = heard.get(&t.id);
            DeviceInfo {
                id: t.id,
                name: t.name.clone(),
                paired_at: t.paired_at,
                online: presence.is_some(),
                addrs: presence.map(|p| p.addrs.clone()).unwrap_or_default(),
                last_seen: presence.map(|p| p.last_seen),
            }
        })
        .collect();
    Json(DeviceList { devices })
}

type ApiResult<T> = Result<Json<T>, (StatusCode, Json<ErrorBody>)>;

fn error(
    status: StatusCode,
    code: ErrorCode,
    message: impl Into<String>,
) -> (StatusCode, Json<ErrorBody>) {
    (
        status,
        Json(ErrorBody {
            error: ApiError::new(code, message),
        }),
    )
}

/// Starts sending a file; follow it with `GET /v1/events` or `GET /v1/transfers/{id}`.
async fn post_transfer(
    State(d): State<Arc<Daemon>>,
    body: Result<Json<SendRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<TransferInfo>), (StatusCode, Json<ErrorBody>)> {
    let Json(req) = body.map_err(|e| {
        error(
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidRequest,
            format!(
                "expected {{\"device\": <64 hex characters>, \"path\": <absolute path>}}: {}",
                e.body_text()
            ),
        )
    })?;
    match start_send(&d, req) {
        Ok(info) => Ok((StatusCode::ACCEPTED, Json(info))),
        Err(e) => {
            let status = match e.code {
                ErrorCode::InvalidRequest => StatusCode::BAD_REQUEST,
                ErrorCode::DeviceNotPaired => StatusCode::NOT_FOUND,
                ErrorCode::DeviceUnreachable => StatusCode::SERVICE_UNAVAILABLE,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            Err((status, Json(ErrorBody { error: e })))
        }
    }
}

async fn get_transfers(State(d): State<Arc<Daemon>>) -> Json<TransferList> {
    Json(TransferList {
        transfers: d.transfers.list(),
    })
}

async fn get_transfer(
    State(d): State<Arc<Daemon>>,
    Path(id): Path<String>,
) -> ApiResult<TransferInfo> {
    d.transfers.get(&id).map(Json).ok_or_else(|| {
        error(
            StatusCode::NOT_FOUND,
            ErrorCode::NotFound,
            "no transfer with that ID",
        )
    })
}

/// Live events as Server-Sent Events. A subscriber that falls behind skips the events it
/// missed: each transfer event carries the whole current state, so the next one catches up.
async fn get_events(
    State(d): State<Arc<Daemon>>,
) -> Sse<impl Stream<Item = Result<sse::Event, Infallible>>> {
    let rx = d.transfers.subscribe();
    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(event) => return Some((Ok(to_sse(&event)), rx)),
                Err(RecvError::Lagged(_)) => continue,
                Err(RecvError::Closed) => return None,
            }
        }
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

fn to_sse(event: &Event) -> sse::Event {
    let name = match event {
        Event::Transfer { .. } => "transfer",
    };
    let data = serde_json::to_string(event).unwrap_or_else(|_| "{}".into());
    sse::Event::default().event(name).data(data)
}

/// Trusts a device by its full ID, without pairing (see [`TrustRequest`]).
async fn post_debug_trust(
    State(d): State<Arc<Daemon>>,
    body: Result<Json<TrustRequest>, JsonRejection>,
) -> ApiResult<DeviceInfo> {
    let Json(req) = body.map_err(|e| {
        error(
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidRequest,
            format!(
                "expected {{\"id\": <64 hex characters>, \"name\": …}}: {}",
                e.body_text()
            ),
        )
    })?;
    if req.id == d.identity.id() {
        return Err(error(
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidRequest,
            "that is this device's own ID",
        ));
    }
    let mut trust = d.trust();
    trust.trust(req.id, &req.name, now()).map_err(|e| {
        error(
            StatusCode::INTERNAL_SERVER_ERROR,
            ErrorCode::Internal,
            format!("cannot save the trust list: {e}"),
        )
    })?;
    let device = trust.get(&req.id).ok_or_else(|| {
        error(
            StatusCode::INTERNAL_SERVER_ERROR,
            ErrorCode::Internal,
            "device missing after saving",
        )
    })?;
    Ok(Json(DeviceInfo {
        id: device.id,
        name: device.name.clone(),
        paired_at: device.paired_at,
        online: false,
        addrs: Vec::new(),
        last_seen: None,
    }))
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

async fn not_found() -> (StatusCode, Json<ErrorBody>) {
    (
        StatusCode::NOT_FOUND,
        Json(ErrorBody {
            error: ApiError::new(ErrorCode::NotFound, "no such API endpoint"),
        }),
    )
}
