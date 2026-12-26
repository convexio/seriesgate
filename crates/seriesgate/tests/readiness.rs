//! Readiness (`/readyz`) and liveness (`/healthz`) probe tests across all Seriesgate serving modes.

use std::sync::Arc;

use arc_swap::ArcSwap;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use seriesgate::metrics::metrics_router;
use seriesgate::state::{AppState, RuntimeState, ServingMode};
use seriesgate_core::Config;
use seriesgate_storeapi::serve_store_filter;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tower::ServiceExt;

const EMPTY_POOLS_PROXY_TOML: &str = r#"
[auth]
mode = "trusted_header"
"#;

const SINGLE_POOL_PROXY_TOML: &str = r#"
[auth]
mode = "trusted_header"

[pools.operational]
url = "http://thanos-ops.example.internal:9090"

[[routes]]
name = "default"
when = {}
pool = "operational"
"#;

const STORE_FILTER_ONLY_TOML: &str = r#"
[store_filter]
enabled = true
listen = "127.0.0.1:0"
upstream_url = "http://thanos-store.example.internal:10901"

[[policies]]
name = "billing"
groups = ["cn=billing,ou=groups,dc=example,dc=org"]
allow = [{ env = "prod", app = "billing" }]
"#;

const COHOSTED_WITH_POOL_TOML: &str = r#"
[auth]
mode = "trusted_header"

[pools.operational]
url = "http://thanos-ops.example.internal:9090"

[[routes]]
name = "default"
when = {}
pool = "operational"

[store_filter]
enabled = true
listen = "127.0.0.1:0"
upstream_url = "http://thanos-store.example.internal:10901"

[[policies]]
name = "billing"
groups = ["cn=billing,ou=groups,dc=example,dc=org"]
allow = [{ env = "prod", app = "billing" }]
"#;

fn runtime_from_toml(toml: &str) -> RuntimeState {
    let cfg = Config::from_toml_str(toml).expect("valid Seriesgate TOML fixture");
    RuntimeState::from_config(cfg).expect("runtime state initialization")
}

async fn get_json(app: &Router, path: &str) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(Request::builder().uri(path).body(Body::empty()).unwrap()).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("invalid JSON ({e}): {}", String::from_utf8_lossy(&bytes)));
    (status, body)
}

#[tokio::test]
async fn proxy_mode_requires_upstream_pools_and_preserves_healthz() {
    // Default AppState::new() uses ServingMode::Proxy and returns 503 with zero pools.
    let zero_pool_state = Arc::new(AppState::new(runtime_from_toml(EMPTY_POOLS_PROXY_TOML), None));
    assert_eq!(zero_pool_state.serving_mode(), ServingMode::Proxy);
    let zero_pool_app = metrics_router(zero_pool_state);

    let (health_status, health_body) = get_json(&zero_pool_app, "/healthz").await;
    assert_eq!(health_status, StatusCode::OK);
    assert_eq!(health_body, json!({"status": "ok"}));

    let (ready_status, ready_body) = get_json(&zero_pool_app, "/readyz").await;
    assert_eq!(ready_status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(ready_body, json!({"status": "not_ready", "reason": "no upstream pools configured"}));

    // With at least one configured HTTP pool, Proxy mode is ready even without StoreAPI initialized.
    let pooled_state = Arc::new(AppState::new(runtime_from_toml(SINGLE_POOL_PROXY_TOML), None));
    assert!(!pooled_state.is_store_filter_ready());
    let pooled_app = metrics_router(pooled_state);

    let (health_status, health_body) = get_json(&pooled_app, "/healthz").await;
    assert_eq!(health_status, StatusCode::OK);
    assert_eq!(health_body, json!({"status": "ok"}));

    let (ready_status, ready_body) = get_json(&pooled_app, "/readyz").await;
    assert_eq!(ready_status, StatusCode::OK);
    assert_eq!(ready_body, json!({"status": "ready", "pools": 1}));
}

#[tokio::test]
async fn cohosted_proxy_and_store_filter_requires_both_pools_and_store_listener() {
    // Zero pools in co-hosted mode remains not_ready even if StoreAPI listener is marked initialized.
    let zero_pool_state = Arc::new(AppState::new(runtime_from_toml(STORE_FILTER_ONLY_TOML), None).with_serving_mode(ServingMode::ProxyAndStoreFilter));
    let zero_pool_app = metrics_router(Arc::clone(&zero_pool_state));

    let (status, body) = get_json(&zero_pool_app, "/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, json!({"status": "not_ready", "reason": "no upstream pools configured"}));

    zero_pool_state.set_store_filter_ready(true);
    let (status, body) = get_json(&zero_pool_app, "/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, json!({"status": "not_ready", "reason": "no upstream pools configured"}));

    let (health_status, health_body) = get_json(&zero_pool_app, "/healthz").await;
    assert_eq!(health_status, StatusCode::OK);
    assert_eq!(health_body, json!({"status": "ok"}));

    // With pools configured, co-hosted mode requires StoreAPI listener initialization before becoming ready.
    let cohosted_state = Arc::new(AppState::new(runtime_from_toml(COHOSTED_WITH_POOL_TOML), None).with_serving_mode(ServingMode::ProxyAndStoreFilter));
    let cohosted_app = metrics_router(Arc::clone(&cohosted_state));

    let (status, body) = get_json(&cohosted_app, "/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, json!({"status": "not_ready", "reason": "store_filter listener not initialized"}));

    cohosted_state.set_store_filter_ready(true);
    let (status, body) = get_json(&cohosted_app, "/readyz").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({"status": "ready", "pools": 1}));

    // Clearing StoreAPI readiness (e.g. during shutdown) transitions /readyz back to 503 while /healthz stays 200.
    cohosted_state.set_store_filter_ready(false);
    let (status, body) = get_json(&cohosted_app, "/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, json!({"status": "not_ready", "reason": "store_filter listener not initialized"}));

    let (health_status, health_body) = get_json(&cohosted_app, "/healthz").await;
    assert_eq!(health_status, StatusCode::OK);
    assert_eq!(health_body, json!({"status": "ok"}));
}

#[tokio::test]
async fn dedicated_store_filter_mode_ready_with_zero_pools_once_listener_initialized() {
    let state = Arc::new(AppState::new(runtime_from_toml(STORE_FILTER_ONLY_TOML), None).with_serving_mode(ServingMode::StoreFilter));
    assert_eq!(state.runtime().config.pools.len(), 0);
    let app = metrics_router(Arc::clone(&state));

    // Before StoreAPI listener initialization: /readyz -> 503, /healthz -> 200.
    let (health_status, health_body) = get_json(&app, "/healthz").await;
    assert_eq!(health_status, StatusCode::OK);
    assert_eq!(health_body, json!({"status": "ok"}));

    let (status, body) = get_json(&app, "/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, json!({"status": "not_ready", "reason": "store_filter listener not initialized"}));

    // Once StoreAPI listener is bound/initialized: /readyz -> 200 even with 0 HTTP query pools.
    state.set_store_filter_ready(true);
    let (status, body) = get_json(&app, "/readyz").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({"status": "ready", "pools": 0}));

    // Clearing readiness on shutdown transitions /readyz back to 503 while /healthz remains 200.
    state.set_store_filter_ready(false);
    let (status, body) = get_json(&app, "/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, json!({"status": "not_ready", "reason": "store_filter listener not initialized"}));

    let (health_status, health_body) = get_json(&app, "/healthz").await;
    assert_eq!(health_status, StatusCode::OK);
    assert_eq!(health_body, json!({"status": "ok"}));

    // Dedicated StoreAPI mode with pools still present in a shared config also gates on StoreAPI listener init.
    let shared_cfg_state = Arc::new(AppState::new(runtime_from_toml(COHOSTED_WITH_POOL_TOML), None).with_serving_mode(ServingMode::StoreFilter));
    let shared_cfg_app = metrics_router(Arc::clone(&shared_cfg_state));

    let (status, body) = get_json(&shared_cfg_app, "/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, json!({"status": "not_ready", "reason": "store_filter listener not initialized"}));

    shared_cfg_state.set_store_filter_ready(true);
    let (status, body) = get_json(&shared_cfg_app, "/readyz").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({"status": "ready", "pools": 1}));
}

#[tokio::test]
async fn dedicated_store_filter_loopback_listener_tracks_readyz_across_lifecycle() {
    let runtime = runtime_from_toml(STORE_FILTER_ONLY_TOML);
    let cfg_snapshot = runtime.config.clone();
    let sf_cfg = cfg_snapshot.store_filter.clone().expect("store_filter configured");
    let state = Arc::new(AppState::new(runtime, None).with_serving_mode(ServingMode::StoreFilter));

    let metrics_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind metrics listener");
    let metrics_addr = metrics_listener.local_addr().unwrap();
    let (metrics_shutdown_tx, metrics_shutdown_rx) = oneshot::channel::<()>();

    let metrics_app = metrics_router(Arc::clone(&state));
    let metrics_task = tokio::spawn(async move {
        axum::serve(metrics_listener, metrics_app)
            .with_graceful_shutdown(async move {
                let _ = metrics_shutdown_rx.await;
            })
            .await
            .expect("metrics server exits cleanly");
    });

    let client = reqwest::Client::new();
    let readyz_url = format!("http://{metrics_addr}/readyz");
    let healthz_url = format!("http://{metrics_addr}/healthz");

    // 1. Before StoreAPI listener binds, /readyz reports 503 and /healthz reports 200.
    let resp = client.get(&readyz_url).send().await.expect("GET /readyz before bind");
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(resp.json::<Value>().await.unwrap(), json!({"status": "not_ready", "reason": "store_filter listener not initialized"}));

    let health = client.get(&healthz_url).send().await.expect("GET /healthz before bind");
    assert_eq!(health.status(), StatusCode::OK);
    assert_eq!(health.json::<Value>().await.unwrap(), json!({"status": "ok"}));

    // 2. Bind and start the StoreAPI listener on loopback; mark state ready -> /readyz returns 200 with pools: 0.
    let store_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind store_filter listener");
    state.set_store_filter_ready(true);
    let (store_shutdown_tx, store_shutdown_rx) = oneshot::channel::<()>();
    let store_state = Arc::clone(&state);
    let store_task = tokio::spawn(async move {
        let res = serve_store_filter(store_listener, Arc::new(ArcSwap::from_pointee(cfg_snapshot)), sf_cfg, async move {
            let _ = store_shutdown_rx.await;
        })
        .await;
        store_state.set_store_filter_ready(false);
        res.expect("store filter server exits cleanly");
    });

    let resp = client.get(&readyz_url).send().await.expect("GET /readyz after bind");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.json::<Value>().await.unwrap(), json!({"status": "ready", "pools": 0}));

    // 3. Shut down StoreAPI listener -> /readyz returns 503 again while /healthz stays 200.
    let _ = store_shutdown_tx.send(());
    store_task.await.expect("store filter task joined");

    let resp = client.get(&readyz_url).send().await.expect("GET /readyz after store shutdown");
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(resp.json::<Value>().await.unwrap(), json!({"status": "not_ready", "reason": "store_filter listener not initialized"}));

    let health = client.get(&healthz_url).send().await.expect("GET /healthz after store shutdown");
    assert_eq!(health.status(), StatusCode::OK);
    assert_eq!(health.json::<Value>().await.unwrap(), json!({"status": "ok"}));

    let _ = metrics_shutdown_tx.send(());
    metrics_task.await.expect("metrics task joined");
}
