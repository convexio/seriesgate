//! Open HTTP remote-configuration pull and heartbeat protocol for Seriesgate.

pub mod cache;
pub mod client;
pub mod protocol;

use thiserror::Error;

pub use cache::{CachedConfig, DiskCache, sha256_hex};
pub use client::{CachedStartupOutcome, PollOutcome, RemoteClient};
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
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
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
        if_none_match_seen: Arc<Mutex<Vec<Option<String>>>>,
    }

    async fn handle_config(State(cp): State<MockControlPlane>, headers: HeaderMap) -> Response {
        let auth = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or("");
        if auth != format!("Bearer {}", cp.expected_token) {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        let inm = headers.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()).map(ToOwned::to_owned);
        cp.if_none_match_seen.lock().unwrap().push(inm.clone());
        let body = cp.body.lock().unwrap().clone();
        let etag = sha256_hex(body.as_bytes());
        if let Some(inm) = inm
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

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("seriesgate-remote-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            Self(dir)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn remote_config_for(url: String, cache_dir: &std::path::Path) -> RemoteConfig {
        RemoteConfig {
            url,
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
        }
    }

    async fn spawn_mock_cp(initial_body: &str) -> (MockControlPlane, std::net::SocketAddr) {
        let cp = MockControlPlane {
            body: Arc::new(Mutex::new(initial_body.to_owned())),
            expected_token: "cp-secret-token".to_owned(),
            heartbeats: Arc::new(Mutex::new(Vec::new())),
            if_none_match_seen: Arc::new(Mutex::new(Vec::new())),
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
        (cp, addr)
    }

    #[tokio::test]
    async fn pulls_caches_retains_last_good_on_invalid_and_reports_heartbeats() {
        let (cp, addr) = spawn_mock_cp(VALID_CFG).await;
        let cache_guard = TempDirGuard::new("pull-cache-hb");
        let remote_cfg = remote_config_for(format!("http://{addr}/agent/v1/seriesgate/config"), &cache_guard.0);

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
        let recovered_cfg: Arc<Mutex<Option<Config>>> = Arc::new(Mutex::new(None));
        let recovered_ref = Arc::clone(&recovered_cfg);
        let startup = restarted
            .apply_cached_startup(move |cfg| {
                *recovered_ref.lock().unwrap() = Some(cfg);
                Ok(())
            })
            .await;
        assert_eq!(startup, CachedStartupOutcome::Applied { sha256: first_sha.clone() });
        assert!(recovered_cfg.lock().unwrap().as_ref().unwrap().pools.contains_key("operational"));
        assert_eq!(restarted.status_snapshot().await, (Some(first_sha), RemoteStatus::Healthy, None));
    }

    #[tokio::test]
    async fn cached_startup_failure_leaves_cursor_uncommitted_and_recovers_on_same_revision() {
        let (cp, addr) = spawn_mock_cp(VALID_CFG).await;
        let cache_guard = TempDirGuard::new("startup-fail-recover");
        let expected_sha = sha256_hex(VALID_CFG.as_bytes());
        let cache = DiskCache::new(&cache_guard.0);
        cache.save(VALID_CFG, &expected_sha).unwrap();

        let remote_cfg = remote_config_for(format!("http://{addr}/agent/v1/seriesgate/config"), &cache_guard.0);
        let client = RemoteClient::new(remote_cfg, "0.6.0").unwrap();

        // 1. Cached startup fails runtime initialization (e.g. missing pool CA file).
        let startup = client.apply_cached_startup(|_cfg| Err("pool 'operational' HTTP client: missing ca_file".to_owned())).await;
        assert_eq!(
            startup,
            CachedStartupOutcome::Failed { sha256: Some(expected_sha.clone()), error: "pool 'operational' HTTP client: missing ca_file".to_owned() }
        );

        let (applied_hash, status, last_error) = client.status_snapshot().await;
        assert_eq!(applied_hash, None);
        assert_eq!(status, RemoteStatus::ReloadFailed);
        assert_eq!(last_error.as_deref(), Some("pool 'operational' HTTP client: missing ca_file"));

        // Disk cache files remain preserved for offline restart continuity.
        assert!(cache_guard.0.join("last-good.toml").exists());
        assert_eq!(cache.load().unwrap().map(|c| c.sha256), Some(expected_sha.clone()));

        // 2. Heartbeat reports reload_failed with null applied_hash, desired_hash == H, and no artifact header.
        client.send_heartbeat(0, 0, HeartbeatCounters::default()).await.unwrap();
        {
            let hbs = cp.heartbeats.lock().unwrap();
            assert_eq!(hbs.len(), 1);
            assert_eq!(hbs[0].0, None, "X-Seriesgate-Artifact-Hash must not be sent before activation");
            assert_eq!(hbs[0].1.status, RemoteStatus::ReloadFailed);
            assert_eq!(hbs[0].1.applied_hash, None);
            assert_eq!(hbs[0].1.desired_hash.as_deref(), Some(expected_sha.as_str()));
            assert_eq!(hbs[0].1.last_error.as_deref(), Some("pool 'operational' HTTP client: missing ca_file"));
        }

        // 3. Poll while dependency is still missing: no If-None-Match sent, identical bytes H re-attempted, still fails.
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_fail = Arc::clone(&attempts);
        let still_broken = client
            .poll_once(move |_cfg| {
                attempts_fail.fetch_add(1, Ordering::SeqCst);
                Err("pool 'operational' HTTP client: still missing ca_file".to_owned())
            })
            .await;
        assert_eq!(
            still_broken,
            PollOutcome::ValidationFailed { sha256: expected_sha.clone(), error: "pool 'operational' HTTP client: still missing ca_file".to_owned() }
        );
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert_eq!(cp.if_none_match_seen.lock().unwrap().as_slice(), &[None]);
        assert_eq!(client.status_snapshot().await.0, None);

        // 4. Dependency recovers: next poll sends no If-None-Match, gets 200 with same bytes H, applies once and commits cursor.
        let attempts_ok = Arc::clone(&attempts);
        let recovered = client
            .poll_once(move |cfg| {
                attempts_ok.fetch_add(1, Ordering::SeqCst);
                assert!(cfg.pools.contains_key("operational"));
                Ok(())
            })
            .await;
        assert_eq!(recovered, PollOutcome::Applied { sha256: expected_sha.clone() });
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert_eq!(cp.if_none_match_seen.lock().unwrap().as_slice(), &[None, None]);

        client.send_heartbeat(1, 0, HeartbeatCounters::default()).await.unwrap();
        {
            let hbs = cp.heartbeats.lock().unwrap();
            assert_eq!(hbs.len(), 2);
            assert_eq!(hbs[1].0.as_deref(), Some(expected_sha.as_str()));
            assert_eq!(hbs[1].1.status, RemoteStatus::Healthy);
            assert_eq!(hbs[1].1.applied_hash.as_deref(), Some(expected_sha.as_str()));
            assert_eq!(hbs[1].1.desired_hash.as_deref(), Some(expected_sha.as_str()));
            assert!(hbs[1].1.last_error.is_none());
        }

        // 5. Subsequent poll sends If-None-Match, receives 304 Not Modified, and does not invoke apply_fn again.
        let steady = client.poll_once(|_| panic!("steady-state 304 must not re-invoke apply_fn")).await;
        assert_eq!(steady, PollOutcome::NotModified);
        assert_eq!(cp.if_none_match_seen.lock().unwrap().last().unwrap().as_deref(), Some(format!("\"{expected_sha}\"").as_str()));
    }

    #[tokio::test]
    async fn cached_startup_failure_with_unreachable_control_plane_never_reports_healthy() {
        let cache_guard = TempDirGuard::new("startup-fail-offline");
        let expected_sha = sha256_hex(VALID_CFG.as_bytes());
        DiskCache::new(&cache_guard.0).save(VALID_CFG, &expected_sha).unwrap();

        // Bind and drop a listener to obtain a reliably unreachable local port.
        let unused_addr = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap()
        };
        let remote_cfg = remote_config_for(format!("http://{unused_addr}/agent/v1/seriesgate/config"), &cache_guard.0);
        let client = RemoteClient::new(remote_cfg, "0.6.0").unwrap();

        let startup = client.apply_cached_startup(|_| Err("missing ca_file".to_owned())).await;
        assert!(matches!(startup, CachedStartupOutcome::Failed { sha256: Some(ref sha), .. } if sha == &expected_sha));

        let poll = client.poll_once(|_| panic!("unreachable server must not invoke apply_fn")).await;
        assert!(matches!(poll, PollOutcome::FetchFailed { .. }));

        let (applied_hash, status, last_error) = client.status_snapshot().await;
        assert_eq!(applied_hash, None);
        assert_eq!(status, RemoteStatus::Degraded);
        assert!(last_error.is_some());
    }

    #[tokio::test]
    async fn cached_startup_success_commits_cursor_and_survives_unreachable_control_plane() {
        let cache_guard = TempDirGuard::new("startup-ok-offline");
        let expected_sha = sha256_hex(VALID_CFG.as_bytes());
        DiskCache::new(&cache_guard.0).save(VALID_CFG, &expected_sha).unwrap();

        let unused_addr = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap()
        };
        let remote_cfg = remote_config_for(format!("http://{unused_addr}/agent/v1/seriesgate/config"), &cache_guard.0);
        let client = RemoteClient::new(remote_cfg, "0.6.0").unwrap();

        let startup = client
            .apply_cached_startup(|cfg| {
                assert!(cfg.pools.contains_key("operational"));
                Ok(())
            })
            .await;
        assert_eq!(startup, CachedStartupOutcome::Applied { sha256: expected_sha.clone() });
        assert_eq!(client.status_snapshot().await, (Some(expected_sha.clone()), RemoteStatus::Healthy, None));

        let poll = client.poll_once(|_| panic!("unreachable server must not invoke apply_fn")).await;
        assert!(matches!(poll, PollOutcome::FetchFailed { .. }));

        let (applied_hash, status, last_error) = client.status_snapshot().await;
        assert_eq!(applied_hash, Some(expected_sha));
        assert_eq!(status, RemoteStatus::Degraded);
        assert!(last_error.is_some());
    }

    #[tokio::test]
    async fn cached_startup_invalid_toml_sanitizes_error_and_leaves_cursor_uncommitted() {
        let cache_guard = TempDirGuard::new("startup-invalid-toml");
        let broken_toml = "[remote]\nbearer_token = \"private-startup-secret";
        let broken_sha = sha256_hex(broken_toml.as_bytes());
        DiskCache::new(&cache_guard.0).save(broken_toml, &broken_sha).unwrap();

        let remote_cfg = remote_config_for("http://127.0.0.1:9/agent/v1/seriesgate/config".to_owned(), &cache_guard.0);
        let client = RemoteClient::new(remote_cfg, "0.6.0").unwrap();

        let startup = client.apply_cached_startup(|_| panic!("invalid TOML must not invoke apply_fn")).await;
        let CachedStartupOutcome::Failed { sha256, error } = startup else {
            panic!("expected Failed outcome");
        };
        assert_eq!(sha256, Some(broken_sha));
        assert!(!error.contains("private-startup-secret"));
        assert_eq!(client.status_snapshot().await, (None, RemoteStatus::ReloadFailed, Some(error)));
    }

    #[tokio::test]
    async fn listener_drift_rejects_fail_closed_reports_restart_required_and_clears_on_304_rollback() {
        let (cp, addr) = spawn_mock_cp(VALID_CFG).await;
        let cache_guard = TempDirGuard::new("listener-drift");
        let remote_cfg = remote_config_for(format!("http://{addr}/agent/v1/seriesgate/config"), &cache_guard.0);
        let bootstrap = Config::from_toml_str(VALID_CFG).unwrap();
        let client = RemoteClient::new(remote_cfg, "0.6.0").unwrap().with_bound_listeners(seriesgate_core::ListenerSettings::from_config(&bootstrap));

        // 1. Initial pull matching bound listeners applies cleanly.
        let PollOutcome::Applied { sha256: rev1 } = client.poll_once(|_| Ok(())).await else {
            panic!("expected initial Applied");
        };
        assert_eq!(client.restart_status().await, (false, Vec::new()));

        client.send_heartbeat(1, 0, HeartbeatCounters::default()).await.unwrap();
        {
            let hbs = cp.heartbeats.lock().unwrap();
            assert!(!hbs[0].1.restart_required);
            assert!(hbs[0].1.pending_restart_fields.is_empty());
            let json = serde_json::to_value(&hbs[0].1).unwrap();
            assert_eq!(json["restart_required"], false);
            assert!(json.get("pending_restart_fields").is_none(), "empty pending_restart_fields must be omitted");
        }

        // 2. Hot-reloadable change (extra pool) applies cleanly without restart.
        let hot_cfg = format!("{VALID_CFG}\n[pools.analytical]\nurl = \"http://thanos-ana:9090\"\n");
        *cp.body.lock().unwrap() = hot_cfg.clone();
        let PollOutcome::Applied { sha256: rev2 } = client.poll_once(|_| Ok(())).await else {
            panic!("expected hot-reload Applied");
        };
        assert_ne!(rev1, rev2);
        assert_eq!(client.restart_status().await, (false, Vec::new()));

        // 3. Revision altering listen + enabling store_filter is rejected fail-closed with restart_required metadata.
        let drift_cfg = format!(
            "listen = \"0.0.0.0:19090\"\n{hot_cfg}\n[store_filter]\nenabled = true\nlisten = \"0.0.0.0:10901\"\nupstream_url = \"http://thanos-store:10901\"\n"
        );
        let drift_sha = sha256_hex(drift_cfg.as_bytes());
        *cp.body.lock().unwrap() = drift_cfg;
        let outcome = client.poll_once(|_| panic!("restart-required config must not invoke apply_fn")).await;
        let PollOutcome::RestartRequired { sha256, fields, error } = outcome else {
            panic!("expected RestartRequired, got {outcome:?}");
        };
        assert_eq!(sha256, drift_sha);
        assert_eq!(fields, vec!["listen", "store_filter.enabled"]);
        assert!(error.contains("restart required"));
        assert_eq!(client.restart_status().await, (true, vec!["listen".to_owned(), "store_filter.enabled".to_owned()]));
        // Disk cache must still retain rev2 (never overwritten by rejected drift revision).
        assert_eq!(DiskCache::new(&cache_guard.0).load().unwrap().map(|c| c.sha256), Some(rev2.clone()));

        client.send_heartbeat(2, 0, HeartbeatCounters::default()).await.unwrap();
        {
            let hbs = cp.heartbeats.lock().unwrap();
            let hb = &hbs[1].1;
            assert_eq!(hbs[1].0.as_deref(), Some(rev2.as_str()));
            assert_eq!(hb.status, RemoteStatus::ReloadFailed);
            assert_eq!(hb.applied_hash.as_deref(), Some(rev2.as_str()));
            assert_eq!(hb.desired_hash.as_deref(), Some(drift_sha.as_str()));
            assert!(hb.restart_required);
            assert_eq!(hb.pending_restart_fields, vec!["listen", "store_filter.enabled"]);
        }

        // 4. Rolling back to rev2 answers 304 Not Modified and clears restart_required + last_error.
        *cp.body.lock().unwrap() = hot_cfg;
        assert_eq!(client.poll_once(|_| panic!("304 rollback must not re-apply")).await, PollOutcome::NotModified);
        assert_eq!(client.restart_status().await, (false, Vec::new()));
        client.send_heartbeat(2, 0, HeartbeatCounters::default()).await.unwrap();
        {
            let hbs = cp.heartbeats.lock().unwrap();
            let hb = &hbs[2].1;
            assert_eq!(hb.status, RemoteStatus::Healthy);
            assert_eq!(hb.applied_hash.as_deref(), Some(rev2.as_str()));
            assert_eq!(hb.desired_hash.as_deref(), Some(rev2.as_str()));
            assert!(!hb.restart_required);
            assert!(hb.pending_restart_fields.is_empty());
            assert!(hb.last_error.is_none());
        }
    }

    #[tokio::test]
    async fn cached_startup_listener_mismatch_rejects_fail_closed_until_bootstrap_matches() {
        let cache_guard = TempDirGuard::new("cached-listener-mismatch");
        let cached_toml = format!(
            "listen = \"127.0.0.1:19990\"\n{VALID_CFG}\n[store_filter]\nenabled = true\nlisten = \"127.0.0.1:19991\"\nupstream_url = \"http://thanos-store:10901\"\n"
        );
        let cached_sha = sha256_hex(cached_toml.as_bytes());
        DiskCache::new(&cache_guard.0).save(&cached_toml, &cached_sha).unwrap();

        let (cp, addr) = spawn_mock_cp(&cached_toml).await;
        let remote_cfg = remote_config_for(format!("http://{addr}/agent/v1/seriesgate/config"), &cache_guard.0);

        // Cold restart with mismatched bootstrap listeners -> fail-closed RestartRequired, applied_hash stays None.
        let mismatched_bootstrap = Config::from_toml_str(VALID_CFG).unwrap();
        let client =
            RemoteClient::new(remote_cfg.clone(), "0.6.0").unwrap().with_bound_listeners(seriesgate_core::ListenerSettings::from_config(&mismatched_bootstrap));
        let startup = client.apply_cached_startup(|_| panic!("mismatched cached listener config must not apply")).await;
        let CachedStartupOutcome::RestartRequired { sha256, fields, .. } = startup else {
            panic!("expected CachedStartupOutcome::RestartRequired, got {startup:?}");
        };
        assert_eq!(sha256, cached_sha);
        assert_eq!(fields, vec!["listen", "store_filter.enabled"]);
        assert_eq!(client.status_snapshot().await.0, None);
        assert_eq!(client.status_snapshot().await.1, RemoteStatus::ReloadFailed);
        assert_eq!(client.restart_status().await, (true, vec!["listen".to_owned(), "store_filter.enabled".to_owned()]));

        client.send_heartbeat(0, 0, HeartbeatCounters::default()).await.unwrap();
        {
            let hbs = cp.heartbeats.lock().unwrap();
            assert_eq!(hbs[0].0, None);
            assert_eq!(hbs[0].1.applied_hash, None);
            assert_eq!(hbs[0].1.desired_hash.as_deref(), Some(cached_sha.as_str()));
            assert_eq!(hbs[0].1.status, RemoteStatus::ReloadFailed);
            assert!(hbs[0].1.restart_required);
            assert_eq!(hbs[0].1.pending_restart_fields, vec!["listen", "store_filter.enabled"]);
        }

        // Cold restart after updating bootstrap config to match cached listeners -> applies cleanly!
        let matching_bootstrap = Config::from_toml_str(&cached_toml).unwrap();
        let matched_client =
            RemoteClient::new(remote_cfg, "0.6.0").unwrap().with_bound_listeners(seriesgate_core::ListenerSettings::from_config(&matching_bootstrap));
        let applied = matched_client.apply_cached_startup(|_| Ok(())).await;
        assert_eq!(applied, CachedStartupOutcome::Applied { sha256: cached_sha.clone() });
        assert_eq!(matched_client.status_snapshot().await, (Some(cached_sha), RemoteStatus::Healthy, None));
        assert_eq!(matched_client.restart_status().await, (false, Vec::new()));
    }
}
