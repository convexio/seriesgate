//! Integration tests for atomic apply-before-commit startup disk-cache recovery
//! with real [`RuntimeState::from_config`] pool TLS initialization.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use seriesgate::state::{AppState, RuntimeState};
use seriesgate_core::{Config, PromDuration, RemoteConfig};
use seriesgate_identity::tls::ensure_default_crypto_provider;
use seriesgate_remote::{
    ARTIFACT_HEADER, CachedStartupOutcome, DiskCache, HeartbeatCounters, HeartbeatPayload, PollOutcome, RemoteClient, RemoteStatus, sha256_hex,
};
use tokio::net::TcpListener;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("seriesgate-remote-startup-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn generate_ca_cert(dir: &Path, out_cert: &Path) {
    let key_path = dir.join("ca.key");
    let output = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            key_path.to_str().expect("utf-8 key path"),
            "-out",
            out_cert.to_str().expect("utf-8 cert path"),
            "-days",
            "2",
            "-subj",
            "/CN=Seriesgate Startup Test CA",
        ])
        .current_dir(dir)
        .output()
        .expect("openssl CLI must be installed for TLS startup integration tests");
    assert!(
        output.status.success(),
        "openssl req failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[derive(Clone)]
struct MockControlPlane {
    body: Arc<Mutex<String>>,
    if_none_match_seen: Arc<Mutex<Vec<Option<String>>>>,
    heartbeats: Arc<Mutex<Vec<(Option<String>, HeartbeatPayload)>>>,
}

async fn handle_config(State(cp): State<MockControlPlane>, headers: HeaderMap) -> Response {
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
    let art = headers.get(ARTIFACT_HEADER).and_then(|v| v.to_str().ok()).map(ToOwned::to_owned);
    cp.heartbeats.lock().unwrap().push((art, payload));
    StatusCode::NO_CONTENT.into_response()
}

const BOOTSTRAP_CFG: &str = r#"
[auth]
mode = "trusted_header"
[auth.trusted_header]
bearer_tokens = ["tok-bootstrap"]
[pools.bootstrap]
url = "http://thanos-bootstrap.example.internal:9090"
[[routes]]
name = "bootstrap-default"
when = {}
pool = "bootstrap"
"#;

fn remote_tls_config_toml(ca_file: &Path) -> String {
    format!(
        r#"
[auth]
mode = "trusted_header"
[auth.trusted_header]
bearer_tokens = ["tok-remote"]
[pools.remote_tls]
url = "https://thanos-remote.example.internal:9090"
ca_file = '{}'
[[routes]]
name = "remote-default"
when = {{}}
pool = "remote_tls"
"#,
        ca_file.display()
    )
}

fn remote_cfg(url: String, cache_dir: &Path) -> RemoteConfig {
    RemoteConfig {
        url,
        heartbeat_url: None,
        disable_heartbeat: false,
        usage_url: None,
        disable_usage: false,
        bearer_token: None,
        bearer_token_file: None,
        instance_id: Some("sg-startup-test".to_owned()),
        poll_interval: PromDuration::from_secs(15),
        heartbeat_interval: PromDuration::from_secs(15),
        cache_dir: Some(cache_dir.to_string_lossy().into_owned()),
        ca_file: None,
        client_cert_file: None,
        client_key_file: None,
    }
}

#[tokio::test]
async fn cached_startup_missing_pool_ca_recovers_after_ca_mount_on_same_revision() {
    ensure_default_crypto_provider();

    let tmp = TempDirGuard::new("missing-ca");
    let cache_dir = tmp.0.join("cache");
    let ca_file = tmp.0.join("pool-ca.pem");
    assert!(!ca_file.exists());

    let remote_toml = remote_tls_config_toml(&ca_file);
    let expected_sha = sha256_hex(remote_toml.as_bytes());
    let cache = DiskCache::new(&cache_dir);
    cache.save(&remote_toml, &expected_sha).unwrap();

    let cp = MockControlPlane {
        body: Arc::new(Mutex::new(remote_toml)),
        if_none_match_seen: Arc::new(Mutex::new(Vec::new())),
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

    let bootstrap_cfg = Config::from_toml_str(BOOTSTRAP_CFG).unwrap();
    let state = AppState::new(RuntimeState::from_config(bootstrap_cfg).unwrap(), None);
    let client = RemoteClient::new(remote_cfg(format!("http://{addr}/agent/v1/seriesgate/config"), &cache_dir), "0.6.0").unwrap();

    // 1. Cached startup fails real RuntimeState::from_config because pool ca_file is missing.
    let startup = client
        .apply_cached_startup(|cached_cfg| {
            let rt = RuntimeState::from_config(cached_cfg)?;
            state.swap_runtime(rt);
            Ok(())
        })
        .await;
    let CachedStartupOutcome::Failed { sha256, error } = startup else {
        panic!("expected cached startup failure when pool ca_file is absent");
    };
    assert_eq!(sha256, Some(expected_sha.clone()));
    assert!(error.contains("remote_tls"), "unexpected error: {error}");

    // Bootstrap runtime stays active, applied_hash remains None, and disk cache stays intact.
    assert!(state.runtime().config.pools.contains_key("bootstrap"));
    assert!(!state.runtime().config.pools.contains_key("remote_tls"));
    assert_eq!(client.status_snapshot().await, (None, RemoteStatus::ReloadFailed, Some(error)));
    assert!(cache_dir.join("last-good.toml").exists());

    client.send_heartbeat(1, 0, HeartbeatCounters::default()).await.unwrap();
    {
        let hbs = cp.heartbeats.lock().unwrap();
        assert_eq!(hbs.len(), 1);
        assert_eq!(hbs[0].0, None);
        assert_eq!(hbs[0].1.status, RemoteStatus::ReloadFailed);
        assert_eq!(hbs[0].1.applied_hash, None);
        assert_eq!(hbs[0].1.desired_hash.as_deref(), Some(expected_sha.as_str()));
    }

    // 2. Poll while ca_file is still missing: sends no If-None-Match and fails cleanly again.
    let still_missing = client
        .poll_once(|next_cfg| {
            let rt = RuntimeState::from_config(next_cfg)?;
            state.swap_runtime(rt);
            Ok(())
        })
        .await;
    assert!(matches!(still_missing, PollOutcome::ValidationFailed { ref sha256, .. } if sha256 == &expected_sha));
    assert!(state.runtime().config.pools.contains_key("bootstrap"));
    assert_eq!(client.status_snapshot().await.0, None);
    assert_eq!(cp.if_none_match_seen.lock().unwrap().as_slice(), &[None]);

    // 3. Mount/write the pool CA certificate; next poll with identical bytes H succeeds once and activates remote_tls.
    generate_ca_cert(&tmp.0, &ca_file);
    let successful_swaps = AtomicUsize::new(0);
    let recovered = client
        .poll_once(|next_cfg| {
            let rt = RuntimeState::from_config(next_cfg)?;
            state.swap_runtime(rt);
            successful_swaps.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .await;
    assert_eq!(recovered, PollOutcome::Applied { sha256: expected_sha.clone() });
    assert_eq!(successful_swaps.load(Ordering::SeqCst), 1);
    assert!(state.runtime().config.pools.contains_key("remote_tls"));
    assert!(!state.runtime().config.pools.contains_key("bootstrap"));
    assert_eq!(client.status_snapshot().await, (Some(expected_sha.clone()), RemoteStatus::Healthy, None));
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

    // 4. Subsequent poll sends If-None-Match and receives 304 Not Modified without rebuilding RuntimeState.
    let steady = client.poll_once(|_| panic!("304 Not Modified must not rebuild runtime")).await;
    assert_eq!(steady, PollOutcome::NotModified);
    assert_eq!(cp.if_none_match_seen.lock().unwrap().last().unwrap().as_deref(), Some(format!("\"{expected_sha}\"").as_str()));
}

#[tokio::test]
async fn cached_startup_valid_pool_ca_commits_and_survives_control_plane_outage() {
    ensure_default_crypto_provider();

    let tmp = TempDirGuard::new("valid-ca-offline");
    let cache_dir = tmp.0.join("cache");
    let ca_file = tmp.0.join("pool-ca.pem");
    generate_ca_cert(&tmp.0, &ca_file);

    let remote_toml = remote_tls_config_toml(&ca_file);
    let expected_sha = sha256_hex(remote_toml.as_bytes());
    DiskCache::new(&cache_dir).save(&remote_toml, &expected_sha).unwrap();

    let unused_addr = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap()
    };

    let bootstrap_cfg = Config::from_toml_str(BOOTSTRAP_CFG).unwrap();
    let state = AppState::new(RuntimeState::from_config(bootstrap_cfg).unwrap(), None);
    let client = RemoteClient::new(remote_cfg(format!("http://{unused_addr}/agent/v1/seriesgate/config"), &cache_dir), "0.6.0").unwrap();

    let startup = client
        .apply_cached_startup(|cached_cfg| {
            let rt = RuntimeState::from_config(cached_cfg)?;
            state.swap_runtime(rt);
            Ok(())
        })
        .await;
    assert_eq!(startup, CachedStartupOutcome::Applied { sha256: expected_sha.clone() });
    assert!(state.runtime().config.pools.contains_key("remote_tls"));
    assert_eq!(client.status_snapshot().await, (Some(expected_sha.clone()), RemoteStatus::Healthy, None));

    // Control plane is unreachable: cached runtime stays active and applied_hash remains committed.
    let poll = client.poll_once(|_| panic!("unreachable control plane must not invoke apply_fn")).await;
    assert!(matches!(poll, PollOutcome::FetchFailed { .. }));
    assert!(state.runtime().config.pools.contains_key("remote_tls"));
    let (applied_hash, status, last_error) = client.status_snapshot().await;
    assert_eq!(applied_hash, Some(expected_sha));
    assert_eq!(status, RemoteStatus::Degraded);
    assert!(last_error.is_some());
}
