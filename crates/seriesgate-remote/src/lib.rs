//! Open HTTP remote-configuration pull and heartbeat protocol for Seriesgate.

pub mod cache;
pub mod client;
pub mod protocol;

use thiserror::Error;

pub use cache::{CachedConfig, DiskCache, sha256_hex};
pub use client::{PollOutcome, RemoteClient};
pub use protocol::{
    ARTIFACT_HEADER, AlertTriggerDelta, HeartbeatCounters, HeartbeatPayload, INSTANCE_HEADER, MetricDemandDelta, MetricSupplyDelta, RegexUsageDelta,
    RemoteStatus, UsagePayload, derive_heartbeat_url, derive_usage_url,
};

/// Error returned while initializing or communicating with a remote configuration server.
#[derive(Debug, Error)]
pub enum RemoteError {
    #[error("TLS / HTTP client initialization failed: {0}")]
    Tls(String),

    #[error("remote control-plane HTTP error: {0}")]
    Http(String),
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::Router;
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode, header};
    use axum::response::{IntoResponse, Response};
    use axum::routing::{get, post};
    use seriesgate_core::{Config, PromDuration, RemoteConfig};
    use tokio::net::TcpListener;

    use super::*;

    #[derive(Clone)]
    struct MockControlPlane {
        body: Arc<Mutex<String>>,
        expected_token: String,
        heartbeats: Arc<Mutex<Vec<(Option<String>, HeartbeatPayload)>>>,
    }

    async fn handle_config(State(cp): State<MockControlPlane>, headers: HeaderMap) -> Response {
        let auth = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or("");
        if auth != format!("Bearer {}", cp.expected_token) {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        let body = cp.body.lock().unwrap().clone();
        let etag = sha256_hex(body.as_bytes());
        if let Some(inm) = headers.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok())
            && inm.trim().trim_matches('"') == etag
        {
            return StatusCode::NOT_MODIFIED.into_response();
        }
        (StatusCode::OK, [(header::CONTENT_TYPE, "application/toml"), (header::ETAG, format!("\"{etag}\"").as_str())], body).into_response()
    }

    async fn handle_heartbeat(State(cp): State<MockControlPlane>, headers: HeaderMap, axum::Json(payload): axum::Json<HeartbeatPayload>) -> Response {
        let auth = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or("");
        if auth != format!("Bearer {}", cp.expected_token) {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        let art = headers.get(ARTIFACT_HEADER).and_then(|v| v.to_str().ok()).map(ToOwned::to_owned);
        cp.heartbeats.lock().unwrap().push((art, payload));
        StatusCode::NO_CONTENT.into_response()
    }

    const VALID_CFG: &str = r#"
[auth]
mode = "trusted_header"
[auth.trusted_header]
bearer_tokens = ["tok-1"]
[pools.operational]
url = "http://thanos-ops:9090"
[[routes]]
name = "default"
when = {}
pool = "operational"
"#;

    const INVALID_CFG: &str = r#"
[pools.operational]
url = "http://thanos-ops:9090"
[[routes]]
name = "broken"
when = {}
pool = "does_not_exist"
"#;

    #[tokio::test]
    async fn pulls_caches_retains_last_good_on_invalid_and_reports_heartbeats() {
        let cp = MockControlPlane {
            body: Arc::new(Mutex::new(VALID_CFG.to_owned())),
            expected_token: "cp-secret-token".to_owned(),
            heartbeats: Arc::new(Mutex::new(Vec::new())),
        };
        let app = Router::new()
            .route("/agent/v1/seriesgate/config", get(handle_config))
            .route("/agent/v1/seriesgate/heartbeat", post(handle_heartbeat))
            .with_state(cp.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cache_dir = std::env::temp_dir().join(format!("seriesgate-remote-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&cache_dir);

        let remote_cfg = RemoteConfig {
            url: format!("http://{addr}/agent/v1/seriesgate/config"),
            heartbeat_url: None,
            disable_heartbeat: false,
            usage_url: None,
            disable_usage: false,
            bearer_token: Some("cp-secret-token".to_owned()),
            bearer_token_file: None,
            instance_id: Some("sg-edge-01".to_owned()),
            poll_interval: PromDuration::from_secs(15),
            heartbeat_interval: PromDuration::from_secs(15),
            cache_dir: Some(cache_dir.to_string_lossy().into_owned()),
            ca_file: None,
            client_cert_file: None,
            client_key_file: None,
        };

        let client = RemoteClient::new(remote_cfg.clone(), "0.2.0").unwrap();
        assert_eq!(client.heartbeat_url(), Some(format!("http://{addr}/agent/v1/seriesgate/heartbeat").as_str()));

        // 1. Initial pull applies valid config
        let applied: Arc<Mutex<Option<Config>>> = Arc::new(Mutex::new(None));
        let applied_ref = Arc::clone(&applied);
        let first = client
            .poll_once(move |cfg| {
                *applied_ref.lock().unwrap() = Some(cfg);
                Ok(())
            })
            .await;
        let first_sha = match first {
            PollOutcome::Applied { sha256 } => sha256,
            other => panic!("expected Applied, got {other:?}"),
        };
        assert!(applied.lock().unwrap().is_some());

        // 2. Second pull with unchanged ETag returns NotModified (304)
        let second = client.poll_once(|_| panic!("must not re-apply on 304")).await;
        assert_eq!(second, PollOutcome::NotModified);

        // 3. Control plane serves invalid config -> ValidationFailed, live config untouched!
        *cp.body.lock().unwrap() = INVALID_CFG.to_owned();
        let third = client.poll_once(|_| panic!("invalid config must never reach apply_fn")).await;
        assert!(matches!(third, PollOutcome::ValidationFailed { .. }));

        // 4. Heartbeat reports applied_hash == first_sha AND status == reload_failed!
        client
            .send_heartbeat(1, 0, HeartbeatCounters { requests_total: 42, rbac_denied_total: 3, upstream_errors_total: 0, backfeed_series_total: 7 })
            .await
            .unwrap();
        {
            let hbs = cp.heartbeats.lock().unwrap();
            assert_eq!(hbs.len(), 1);
            assert_eq!(hbs[0].0.as_deref(), Some(first_sha.as_str()));
            assert_eq!(hbs[0].1.status, RemoteStatus::ReloadFailed);
            assert_eq!(hbs[0].1.applied_hash.as_deref(), Some(first_sha.as_str()));
            assert_ne!(hbs[0].1.desired_hash.as_deref(), Some(first_sha.as_str()));
            assert_eq!(hbs[0].1.counters.requests_total, 42);
        }

        // Restoring the applied revision answers 304 against its retained ETag.
        *cp.body.lock().unwrap() = VALID_CFG.to_owned();
        assert_eq!(client.poll_once(|_| panic!("rollback to active revision must not reapply")).await, PollOutcome::NotModified);
        client.send_heartbeat(1, 0, HeartbeatCounters::default()).await.unwrap();
        {
            let hbs = cp.heartbeats.lock().unwrap();
            let recovered = &hbs[1].1;
            assert_eq!(recovered.status, RemoteStatus::Healthy);
            assert_eq!(recovered.applied_hash.as_deref(), Some(first_sha.as_str()));
            assert_eq!(recovered.desired_hash, recovered.applied_hash);
            assert!(recovered.last_error.is_none());
        }

        *cp.body.lock().unwrap() = "[remote]\nbearer_token = \"private-marker".to_owned();
        let PollOutcome::ValidationFailed { error, .. } = client.poll_once(|_| panic!("invalid TOML")).await else { panic!("expected rejection") };
        assert!(!error.contains("private-marker"));

        // 5. Restart recovery loads last-good config from disk cache cleanly
        let restarted = RemoteClient::new(remote_cfg, "0.2.0").unwrap();
        let (cached_sha, cached_cfg) = restarted.load_cached_startup().await.expect("disk cache should recover");
        assert_eq!(cached_sha, first_sha);
        assert!(cached_cfg.pools.contains_key("operational"));

        let _ = std::fs::remove_dir_all(&cache_dir);
    }
}
