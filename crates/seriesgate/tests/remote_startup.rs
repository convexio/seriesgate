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

fn config_with_listeners(listen: &str, metrics_listen: &str, extra_policy: Option<&str>, store_filter_listen: Option<&str>) -> String {
    let policy_block = extra_policy
        .map(|name| {
            format!(
                r#"
[[policies]]
name = "{name}"
groups = ["cn=g-{name},ou=groups,dc=example,dc=org"]
allow = [{{ env = "prod" }}]
"#
            )
        })
        .unwrap_or_default();
    let store_block = store_filter_listen
        .map(|addr| {
            format!(
                r#"
[store_filter]
enabled = true
listen = "{addr}"
upstream_url = "http://thanos-store.example.internal:10901"
"#
            )
        })
        .unwrap_or_default();
    format!(
        r#"
listen = "{listen}"
metrics_listen = "{metrics_listen}"

[auth]
mode = "trusted_header"
[auth.trusted_header]
bearer_tokens = ["tok-live"]

[pools.operational]
url = "http://thanos-ops.example.internal:9090"

[[routes]]
name = "default"
when = {{}}
pool = "operational"
{policy_block}
{store_block}
"#
    )
}

#[tokio::test]
async fn remote_listener_lifecycle_enforces_bound_ports_and_hot_reloads_store_config() {
    ensure_default_crypto_provider();

    // Bind real proxy and metrics TCP listeners and reserve an unbound port for a rejected store_filter.
    let _proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = _proxy_listener.local_addr().unwrap().to_string();
    let _metrics_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let metrics_addr = _metrics_listener.local_addr().unwrap().to_string();
    let unbound_store_addr = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap()
    };

    let tmp = TempDirGuard::new("listener-lifecycle");
    let cache_dir = tmp.0.join("cache");

    let rev1_toml = config_with_listeners(&proxy_addr, &metrics_addr, Some("team-a"), None);
    let rev1_sha = sha256_hex(rev1_toml.as_bytes());

    let cp = MockControlPlane {
        body: Arc::new(Mutex::new(rev1_toml.clone())),
        if_none_match_seen: Arc::new(Mutex::new(Vec::new())),
        heartbeats: Arc::new(Mutex::new(Vec::new())),
    };
    let app = Router::new()
        .route("/agent/v1/seriesgate/config", get(handle_config))
        .route("/agent/v1/seriesgate/heartbeat", post(handle_heartbeat))
        .with_state(cp.clone());
    let cp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cp_addr = cp_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(cp_listener, app).await;
    });

    let bootstrap_toml = config_with_listeners(&proxy_addr, &metrics_addr, None, None);
    let state = AppState::new(RuntimeState::from_config(Config::from_toml_str(&bootstrap_toml).unwrap()).unwrap(), None);
    let store_cfg_handle = state.store_config_handle();
    assert!(store_cfg_handle.load().policies.is_empty());

    let client = RemoteClient::new(remote_cfg(format!("http://{cp_addr}/agent/v1/seriesgate/config"), &cache_dir), "0.6.0")
        .unwrap()
        .with_bound_listeners(state.bound_listeners().clone());

    // 1. Initial pull matching bound listeners applies and updates both runtime and store_config_handle.
    let p1 = client
        .poll_once(|next| {
            let rt = RuntimeState::from_config(next)?;
            state.swap_runtime(rt);
            Ok(())
        })
        .await;
    assert_eq!(p1, PollOutcome::Applied { sha256: rev1_sha.clone() });
    assert_eq!(store_cfg_handle.load().policies.len(), 1);
    assert_eq!(store_cfg_handle.load().policies[0].name, "team-a");
    client.send_heartbeat(1, 1, HeartbeatCounters::default()).await.unwrap();
    assert!(!cp.heartbeats.lock().unwrap()[0].1.restart_required);

    // 2. Hot reload changing policies applies cleanly and live-updates StoreAPI store_config_handle.
    let rev2_toml = config_with_listeners(&proxy_addr, &metrics_addr, Some("team-b"), None);
    let rev2_sha = sha256_hex(rev2_toml.as_bytes());
    *cp.body.lock().unwrap() = rev2_toml;
    let p2 = client
        .poll_once(|next| {
            let rt = RuntimeState::from_config(next)?;
            state.swap_runtime(rt);
            Ok(())
        })
        .await;
    assert_eq!(p2, PollOutcome::Applied { sha256: rev2_sha.clone() });
    assert_eq!(state.runtime().config.policies[0].name, "team-b");
    assert_eq!(store_cfg_handle.load().policies[0].name, "team-b");

    // 3. Remote pull trying to enable [store_filter] on a new port is rejected fail-closed;
    // the requested port is never bound and never falsely acknowledged as applied/healthy.
    let rev3_toml = config_with_listeners(&proxy_addr, &metrics_addr, Some("team-c"), Some(&unbound_store_addr.to_string()));
    let rev3_sha = sha256_hex(rev3_toml.as_bytes());
    *cp.body.lock().unwrap() = rev3_toml.clone();
    let p3 = client.poll_once(|_| panic!("restart-required revision must not reach runtime swap")).await;
    let PollOutcome::RestartRequired { sha256, fields, .. } = p3 else {
        panic!("expected RestartRequired, got {p3:?}");
    };
    assert_eq!(sha256, rev3_sha);
    assert_eq!(fields, vec!["store_filter.enabled"]);
    assert!(tokio::net::TcpStream::connect(unbound_store_addr).await.is_err(), "unbound store_filter port must remain closed");
    assert_eq!(state.runtime().config.policies[0].name, "team-b");
    assert_eq!(store_cfg_handle.load().policies[0].name, "team-b");

    client.send_heartbeat(1, 1, HeartbeatCounters::default()).await.unwrap();
    {
        let hbs = cp.heartbeats.lock().unwrap();
        let hb = &hbs[1].1;
        assert_eq!(hb.status, RemoteStatus::ReloadFailed);
        assert_eq!(hb.applied_hash.as_deref(), Some(rev2_sha.as_str()));
        assert_eq!(hb.desired_hash.as_deref(), Some(rev3_sha.as_str()));
        assert!(hb.restart_required);
        assert_eq!(hb.pending_restart_fields, vec!["store_filter.enabled"]);
    }

    // 4. Cold restart with cached config enabling store_filter vs mismatched bootstrap -> rejected;
    // cold restart with matching bootstrap listeners -> applies cleanly and reports Healthy.
    DiskCache::new(&cache_dir).save(&rev3_toml, &rev3_sha).unwrap();
    let mismatched_state = AppState::new(RuntimeState::from_config(Config::from_toml_str(&bootstrap_toml).unwrap()).unwrap(), None);
    let mismatched_client = RemoteClient::new(remote_cfg(format!("http://{cp_addr}/agent/v1/seriesgate/config"), &cache_dir), "0.6.0")
        .unwrap()
        .with_bound_listeners(mismatched_state.bound_listeners().clone());
    let cold_rejected = mismatched_client.apply_cached_startup(|_| panic!("must reject mismatched cached listeners")).await;
    assert!(matches!(cold_rejected, CachedStartupOutcome::RestartRequired { ref sha256, ref fields, .. }
        if sha256 == &rev3_sha && fields == &vec!["store_filter.enabled".to_owned()]));
    assert_eq!(mismatched_client.status_snapshot().await.0, None);
    assert!(mismatched_client.restart_status().await.0);

    let matching_bootstrap_toml = config_with_listeners(&proxy_addr, &metrics_addr, None, Some(&unbound_store_addr.to_string()));
    let matched_state = AppState::new(RuntimeState::from_config(Config::from_toml_str(&matching_bootstrap_toml).unwrap()).unwrap(), None);
    let matched_client = RemoteClient::new(remote_cfg(format!("http://{cp_addr}/agent/v1/seriesgate/config"), &cache_dir), "0.6.0")
        .unwrap()
        .with_bound_listeners(matched_state.bound_listeners().clone());
    let cold_applied = matched_client
        .apply_cached_startup(|next| {
            let rt = RuntimeState::from_config(next)?;
            matched_state.swap_runtime(rt);
            Ok(())
        })
        .await;
    assert_eq!(cold_applied, CachedStartupOutcome::Applied { sha256: rev3_sha.clone() });
    assert_eq!(matched_state.store_config_handle().load().policies[0].name, "team-c");
    assert_eq!(matched_client.status_snapshot().await, (Some(rev3_sha), RemoteStatus::Healthy, None));
    assert_eq!(matched_client.restart_status().await, (false, Vec::new()));
}

#[test]
fn sighup_reload_from_disk_hot_reloads_store_config_and_rejects_listener_drift() {
    ensure_default_crypto_provider();
    let tmp = TempDirGuard::new("sighup-boundary");
    let cfg_path = tmp.0.join("seriesgate.toml");

    let initial = config_with_listeners("127.0.0.1:19090", "127.0.0.1:19091", Some("team-a"), None);
    fs::write(&cfg_path, &initial).unwrap();

    let state = AppState::new(RuntimeState::from_config(Config::from_toml_str(&initial).unwrap()).unwrap(), Some(cfg_path.clone()));
    let store_handle = state.store_config_handle();
    assert_eq!(store_handle.load().policies[0].name, "team-a");

    // Hot-reloadable policy change on disk succeeds and updates both proxy and StoreAPI config handles.
    let updated = config_with_listeners("127.0.0.1:19090", "127.0.0.1:19091", Some("team-b"), None);
    fs::write(&cfg_path, &updated).unwrap();
    state.reload_from_disk().expect("hot-reloadable policy update must succeed");
    assert_eq!(state.runtime().config.policies[0].name, "team-b");
    assert_eq!(store_handle.load().policies[0].name, "team-b");

    // Listener change on disk is rejected fail-closed and retains last-known-good state.
    let drifted = config_with_listeners("127.0.0.1:29090", "127.0.0.1:19091", Some("team-c"), None);
    fs::write(&cfg_path, &drifted).unwrap();
    let err = state.reload_from_disk().expect_err("listener change via SIGHUP must fail closed");
    assert!(err.contains("restart required") && err.contains("listen"), "unexpected error: {err}");
    assert_eq!(state.runtime().config.policies[0].name, "team-b");
    assert_eq!(store_handle.load().policies[0].name, "team-b");
}
