//! Grafana Remote Write backfeed HTTP handlers (`POST /api/v1/write` and `POST /api/v1/push`).

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use seriesgate_identity::PeerIdentity;

use crate::api::prom_error;
use crate::state::AppState;

pub async fn handle_write(State(state): State<Arc<AppState>>, peer: Option<Extension<PeerIdentity>>, headers: HeaderMap, body: Bytes) -> Response {
    handle_backfeed(state, peer.map(|Extension(p)| p), headers, body, "/api/v1/write").await
}

pub async fn handle_push(State(state): State<Arc<AppState>>, peer: Option<Extension<PeerIdentity>>, headers: HeaderMap, body: Bytes) -> Response {
    handle_backfeed(state, peer.map(|Extension(p)| p), headers, body, "/api/v1/push").await
}

async fn handle_backfeed(state: Arc<AppState>, peer: Option<PeerIdentity>, headers: HeaderMap, body: Bytes, path: &str) -> Response {
    let runtime = state.runtime();
    let Some(bridge) = &runtime.backfeed else {
        return prom_error(StatusCode::NOT_FOUND, "not_found", "remote-write backfeed is disabled");
    };
    if !bridge.config().endpoints.iter().any(|ep| ep == path) {
        return prom_error(StatusCode::NOT_FOUND, "not_found", format!("backfeed endpoint '{path}' is not enabled"));
    }

    let caller = match runtime.verifier.verify_write_caller(&headers, peer.as_ref()) {
        Ok(id) => id,
        Err(err) => {
            state.metrics.observe_backfeed(path, StatusCode::UNAUTHORIZED, 0, 0);
            return prom_error(StatusCode::UNAUTHORIZED, "unauthorized", err.to_string());
        }
    };

    match bridge.ingest(&headers, body, &caller).await {
        Ok(outcome) => {
            state.metrics.observe_backfeed(path, StatusCode::NO_CONTENT, outcome.series_accepted, outcome.duplicates_suppressed + outcome.conflict_suppressed);
            StatusCode::NO_CONTENT.into_response()
        }
        Err(err) => {
            let status = err.http_status();
            state.metrics.observe_backfeed(path, status, 0, 0);
            prom_error(status, "backfeed_error", err.to_string())
        }
    }
}
