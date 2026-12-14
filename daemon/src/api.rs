// SPDX-License-Identifier: Apache-2.0
//! HTTP routes of the local API. Types are in [`zarpa_core::api`].

use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use zarpa_core::api::{ApiError, DeviceInfo, DeviceList, ErrorBody, ErrorCode, SelfInfo};

use crate::state::Daemon;

/// The API routes, sharing `daemon`.
pub fn router(daemon: Arc<Daemon>) -> Router {
    Router::new()
        .route("/v1/self", get(get_self))
        .route("/v1/devices", get(get_devices))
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
    })
}

async fn get_devices(State(d): State<Arc<Daemon>>) -> Json<DeviceList> {
    let devices = d
        .trust()
        .list()
        .map(|t| DeviceInfo {
            id: t.id,
            name: t.name.clone(),
            paired_at: t.paired_at,
        })
        .collect();
    Json(DeviceList { devices })
}

async fn not_found() -> (StatusCode, Json<ErrorBody>) {
    (
        StatusCode::NOT_FOUND,
        Json(ErrorBody {
            error: ApiError::new(ErrorCode::NotFound, "no such API endpoint"),
        }),
    )
}
