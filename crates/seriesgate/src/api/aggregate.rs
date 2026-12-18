//! Prometheus Remote Write ingest handler for the lightweight Rust adaptive aggregation engine (`POST /api/v1/aggregate/write`).

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::api::prom_error;
use crate::state::AppState;

pub async fn handle_aggregate_write(State(state): State<Arc<AppState>>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(engine) = state.aggregator() else {
        return prom_error(StatusCode::NOT_FOUND, "not_found", "adaptive aggregator is disabled");
    };
    match engine.ingest(&headers, body).await {
        Ok(outcome) => {
            state.metrics.observe_aggregator_ingest(
                outcome.samples_kept,
                outcome.samples_dropped,
                outcome.samples_quarantined,
                outcome.samples_aggregated,
                outcome.samples_boosted,
            );
            StatusCode::NO_CONTENT.into_response()
        }
        Err(err) => {
            let status = err.http_status();
            prom_error(status, "aggregator_error", err.to_string())
        }
    }
}
