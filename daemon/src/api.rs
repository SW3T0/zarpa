// SPDX-License-Identifier: Apache-2.0
//! HTTP routes of the local API. Types are in [`zarpa_core::api`].

use std::sync::Arc;

use axum::extract::rejection::JsonRejection;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use zarpa_core::api::{
    ApiError, DeviceInfo, DeviceList, ErrorBody, ErrorCode, SelfInfo, TrustRequest,
};

use crate::state::Daemon;

/// The API routes, sharing `daemon`.
pub fn router(daemon: Arc<Daemon>) -> Router {
    Router::new()
        .route("/v1/self", get(get_self))
        .route("/v1/devices", get(get_devices))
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
