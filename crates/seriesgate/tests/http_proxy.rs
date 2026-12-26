//! End-to-end in-process HTTP proxy integration tests against mock Thanos upstreams.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::State;
use axum::http::{HeaderMap, Method, Request, StatusCode, Uri, header};
use axum::response::IntoResponse;
use axum::routing::any;
use serde_json::{Value, json};
use seriesgate::api::proxy_router;
use seriesgate::explain::{ExplainRequest, explain_query};
use seriesgate::metrics::metrics_router;
use seriesgate::params::now_unix_ms;
use seriesgate::state::{AppState, RuntimeState};
use seriesgate_backfeed::codec::encode_snappy_write_request;
use seriesgate_backfeed::proto::{Label, Sample, TimeSeries, WriteRequest};
use seriesgate_core::{CallerClass, Config, EndpointKind};
use seriesgate_identity::StaticGroupResolver;
use seriesgate_remote::UsagePayload;
use tokio::net::TcpListener;
use tower::ServiceExt;

#[derive(Debug, Clone)]
struct CapturedRequest {
    pool: String,
    method: String,
    path: String,
    query: String,
    body: String,
    thanos_tenant: Option<String>,
    scope_org_id: Option<String>,
    traceparent: Option<String>,
    tracestate: Option<String>,
}

#[derive(Clone)]
struct MockPoolState {
    name: String,
    captured: Arc<Mutex<Vec<CapturedRequest>>>,
}

async fn spawn_mock_pool(name: &str, captured: Arc<Mutex<Vec<CapturedRequest>>>) -> String {
    let state = MockPoolState { name: name.to_owned(), captured };
    let app = Router::new().fallback(any(mock_pool_handler)).with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

async fn mock_pool_handler(State(state): State<MockPoolState>, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> impl IntoResponse {
    let thanos_tenant = headers.get("THANOS-TENANT").and_then(|v| v.to_str().ok()).map(ToOwned::to_owned);
    let scope_org_id = headers.get("X-Scope-OrgID").and_then(|v| v.to_str().ok()).map(ToOwned::to_owned);
    let traceparent = headers.get("traceparent").and_then(|v| v.to_str().ok()).map(ToOwned::to_owned);
    let tracestate = headers.get("tracestate").and_then(|v| v.to_str().ok()).map(ToOwned::to_owned);

    state.captured.lock().unwrap().push(CapturedRequest {
        pool: state.name.clone(),
        method: method.to_string(),
        path: uri.path().to_owned(),
        query: uri.query().unwrap_or("").to_owned(),
        body: String::from_utf8_lossy(&body).into_owned(),
        thanos_tenant,
        scope_org_id,
        traceparent,
        tracestate,
    });

    let payload = match uri.path() {
        "/api/v1/metadata" => json!({
            "status": "success",
            "data": {
                "http_requests_total": [{"type": "counter", "help": "Requests"}],
                "internal_secret_gauge": [{"type": "gauge", "help": "Secret"}]
            }
        }),
        "/api/v1/alerts" => json!({
            "status": "success",
            "data": {
                "alerts": [
                    {"labels": {"alertname": "BillingDown", "env": "prod", "app": "billing"}, "state": "firing"},
                    {"labels": {"alertname": "PaymentsDown", "env": "dev", "app": "payments"}, "state": "firing"}
                ]
            }
        }),
        "/api/v1/rules" => json!({
            "status": "success",
            "data": {
                "groups": [
                    {
                        "name": "mixed-group",
                        "rules": [
                            {
                                "type": "alerting",
                                "name": "BillingRule",
                                "labels": {"env": "prod", "app": "billing"},
                                "alerts": [
                                    {"labels": {"env": "prod", "app": "billing"}, "state": "firing"},
                                    {"labels": {"env": "dev", "app": "payments"}, "state": "firing"}
                                ]
                            },
                            {
                                "type": "recording",
                                "name": "internal_secret_ratio",
                                "labels": {"env": "prod", "app": "billing"}
                            }
                        ]
                    },
                    {
                        "name": "payments-only-group",
                        "rules": [
                            {"type": "alerting", "name": "PaymentsRule", "labels": {"env": "dev", "app": "payments"}, "alerts": []}
                        ]
                    }
                ]
            }
        }),
        "/api/v1/stores" => json!({"status": "success", "data": {"receive": [{"name": "receive-0"}]}}),
        _ => json!({"status": "success", "data": {"resultType": "vector", "result": [], "pool": state.name}}),
    };

    (StatusCode::OK, [(header::CONTENT_TYPE, "application/json")], payload.to_string())
}

async fn setup_fixture() -> (Router, Router, Arc<AppState>, Arc<Mutex<Vec<CapturedRequest>>>, Config) {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let ops_url = spawn_mock_pool("operational", Arc::clone(&captured)).await;
    let ana_url = spawn_mock_pool("analytical", Arc::clone(&captured)).await;
    let alert_url = spawn_mock_pool("alerting", Arc::clone(&captured)).await;

    let toml = format!(
        r#"
[auth]
mode = "trusted_header"

[auth.trusted_header]
user_header = "X-Grafana-User"
bearer_tokens = ["proxy-read-secret"]

[auth.alerting]
bearer_tokens = ["grafana-alert-secret"]
folder_header = "X-Rule-Folder"
allow_unscoped = false

[pools.operational]
url = "{ops_url}"
timeout = "10s"
max_source_resolution = "0s"
partial_response = false
enforce_dedup = true

[pools.analytical]
url = "{ana_url}"
timeout = "30s"
max_source_resolution = "auto"
partial_response = true
engine = "thanos"
enforce_dedup = true

[pools.alerting]
url = "{alert_url}"
timeout = "10s"
max_source_resolution = "0s"
partial_response = false
enforce_dedup = true

[[routes]]
name = "grafana-alerting"
when = {{ caller = "alerting" }}
pool = "alerting"

[[routes]]
name = "recent-operational"
when = {{ max_age = "24h", max_span = "24h" }}
pool = "operational"

[[routes]]
name = "longterm-analytical"
when = {{}}
pool = "analytical"

[global_deny]
__name__ = "!~internal_.*"

[[policies]]
name = "billing-team"
groups = ["cn=billing,ou=groups,dc=example,dc=org"]
folders = ["Billing"]
allow = [{{ env = "prod", app = "billing" }}]

[[policies]]
name = "payments-dev"
groups = ["cn=payments-dev,ou=groups,dc=example,dc=org"]
allow = [{{ env = "dev", app = "payments" }}]

[[policies]]
name = "platform-admin"
groups = ["cn=platform-admins,ou=groups,dc=example,dc=org"]
allow = [{{}}]
admin_endpoints = true
"#
    );

    let cfg = Config::from_toml_str(&toml).unwrap();
    let resolver = StaticGroupResolver::new(BTreeMap::from([
        ("alice".to_owned(), vec!["cn=billing,ou=groups,dc=example,dc=org".to_owned()]),
        ("bob".to_owned(), vec!["cn=billing,ou=groups,dc=example,dc=org".to_owned(), "cn=payments-dev,ou=groups,dc=example,dc=org".to_owned()]),
        ("carol".to_owned(), vec!["cn=platform-admins,ou=groups,dc=example,dc=org".to_owned()]),
    ]));
    let runtime = RuntimeState::from_config_with_resolver(cfg.clone(), Arc::new(resolver)).unwrap();
    let state = Arc::new(AppState::new(runtime, None));
    (proxy_router(Arc::clone(&state)), metrics_router(Arc::clone(&state)), state, captured, cfg)
}

async fn read_json(resp: axum::response::Response) -> (StatusCode, Value) {
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("invalid JSON ({e}): {}", String::from_utf8_lossy(&bytes)));
    (status, json)
}

#[tokio::test]
async fn routes_ast_30d_rate_to_analytical_and_5m_to_operational_with_lbac_and_hygiene() {
    let (app, _metrics, _state, captured, _cfg) = setup_fixture().await;
    let now_s = now_unix_ms() / 1000;
    let start_s = now_s - 3600;

    // 1. Short 1h window with 5m rate -> operational pool; client THANOS-TENANT & storeMatch[] stripped!
    let req_ops = Request::builder()
        .method("POST")
        .uri("/api/v1/query_range")
        .header("Authorization", "Bearer proxy-read-secret")
        .header("X-Grafana-User", "alice")
        .header("THANOS-TENANT", "spoofed-tenant")
        .header("X-Scope-OrgID", "spoofed-org")
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "query=rate(http_requests_total[5m])&start={start_s}&end={now_s}&step=60&storeMatch[]=%7B__address__%3D%22evil%22%7D&replicaLabels[]=replica"
        )))
        .unwrap();

    let (status, _) = read_json(app.clone().oneshot(req_ops).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);

    // 2. Same 1h dashboard window, but AST has rate(...[30d]) -> analytical pool!
    let req_ana = Request::builder()
        .method("GET")
        .uri(format!("/api/v1/query_range?query=rate(http_requests_total%5B30d%5D)&start={start_s}&end={now_s}&step=60"))
        .header("Authorization", "Bearer proxy-read-secret")
        .header("X-Grafana-User", "alice")
        .body(Body::empty())
        .unwrap();

    let (status, _) = read_json(app.oneshot(req_ana).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);

    let log = captured.lock().unwrap();
    assert_eq!(log.len(), 2);

    assert_eq!(log[0].pool, "operational");
    assert_eq!(log[0].method, "POST");
    assert_eq!(log[0].path, "/api/v1/query_range");
    assert!(log[0].thanos_tenant.as_deref().unwrap().starts_with("lbac-"));
    assert_ne!(log[0].thanos_tenant.as_deref(), Some("spoofed-tenant"));
    assert_eq!(log[0].scope_org_id, None);
    assert!(!log[0].body.contains("storeMatch"));
    assert!(!log[0].body.contains("replicaLabels"));
    assert!(log[0].body.contains("dedup=true"));
    assert!(log[0].body.contains("max_source_resolution=0s"));
    assert!(log[0].body.contains("billing"));

    assert_eq!(log[1].pool, "analytical");
    assert_eq!(log[1].method, "GET");
    assert_eq!(log[1].thanos_tenant, log[0].thanos_tenant);
    assert!(log[1].query.contains("engine=thanos"));
    assert!(log[1].query.contains("max_source_resolution=auto"));
}

#[tokio::test]
async fn short_circuits_contradictory_query_and_enforces_multi_scope_fail_closed() {
    let (app, _metrics, _state, captured, _cfg) = setup_fixture().await;

    // Contradictory query for alice (billing-only user asking for payments) -> 200 empty, zero upstream hits!
    let req_contra = Request::builder()
        .method("GET")
        .uri("/api/v1/query?query=http_requests_total%7Bapp%3D%22payments%22%7D")
        .header("Authorization", "Bearer proxy-read-secret")
        .header("X-Grafana-User", "alice")
        .body(Body::empty())
        .unwrap();
    let (status, body) = read_json(app.clone().oneshot(req_contra).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["result"], json!([]));
    assert!(captured.lock().unwrap().is_empty(), "short-circuited query must not contact Thanos");

    // Multi-scope user bob without narrowing -> 403 naming distinguishing labels
    let req_ambig = Request::builder()
        .method("GET")
        .uri("/api/v1/query?query=rate(http_requests_total%5B5m%5D)")
        .header("Authorization", "Bearer proxy-read-secret")
        .header("X-Grafana-User", "bob")
        .body(Body::empty())
        .unwrap();
    let (status, body) = read_json(app.clone().oneshot(req_ambig).await.unwrap()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let err_msg = body["error"].as_str().unwrap();
    assert!(err_msg.contains("app") && err_msg.contains("env"), "unexpected error: {err_msg}");

    // Multi-scope user bob narrowed by env="prod" -> exact single billing clause injected!
    let req_narrow = Request::builder()
        .method("GET")
        .uri("/api/v1/query?query=rate(http_requests_total%7Benv%3D%22prod%22%7D%5B5m%5D)")
        .header("Authorization", "Bearer proxy-read-secret")
        .header("X-Grafana-User", "bob")
        .body(Body::empty())
        .unwrap();
    let (status, _) = read_json(app.oneshot(req_narrow).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(captured.lock().unwrap().len(), 1);
    assert!(captured.lock().unwrap()[0].query.contains("billing"));
}

#[tokio::test]
async fn filters_metadata_alerts_rules_and_gates_admin_endpoints() {
    let (app, _metrics, _state, _captured, _cfg) = setup_fixture().await;

    // /api/v1/metadata filters out global_deny __name__!~"internal_.*"
    let req_meta = Request::builder()
        .uri("/api/v1/metadata")
        .header("Authorization", "Bearer proxy-read-secret")
        .header("X-Grafana-User", "alice")
        .body(Body::empty())
        .unwrap();
    let (status, body) = read_json(app.clone().oneshot(req_meta).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["data"]["http_requests_total"].is_array());
    assert!(body["data"].get("internal_secret_gauge").is_none());

    // /api/v1/alerts filters out payments alert for billing-only alice
    let req_alerts = Request::builder()
        .uri("/api/v1/alerts")
        .header("Authorization", "Bearer proxy-read-secret")
        .header("X-Grafana-User", "alice")
        .body(Body::empty())
        .unwrap();
    let (status, body) = read_json(app.clone().oneshot(req_alerts).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    let alerts = body["data"]["alerts"].as_array().unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0]["labels"]["alertname"], "BillingDown");

    // /api/v1/rules filters out payments group, internal recording rule, and payments nested alert
    let req_rules = Request::builder()
        .uri("/api/v1/rules")
        .header("Authorization", "Bearer proxy-read-secret")
        .header("X-Grafana-User", "alice")
        .body(Body::empty())
        .unwrap();
    let (status, body) = read_json(app.clone().oneshot(req_rules).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    let groups = body["data"]["groups"].as_array().unwrap();
    assert_eq!(groups.len(), 1);
    let rules = groups[0]["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0]["name"], "BillingRule");
    assert_eq!(rules[0]["alerts"].as_array().unwrap().len(), 1);

    // /api/v1/stores denied for alice, allowed for admin carol
    let req_stores_alice = Request::builder()
        .uri("/api/v1/stores")
        .header("Authorization", "Bearer proxy-read-secret")
        .header("X-Grafana-User", "alice")
        .body(Body::empty())
        .unwrap();
    let (status, _) = read_json(app.clone().oneshot(req_stores_alice).await.unwrap()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let req_stores_carol = Request::builder()
        .uri("/api/v1/stores")
        .header("Authorization", "Bearer proxy-read-secret")
        .header("X-Grafana-User", "carol")
        .body(Body::empty())
        .unwrap();
    let (status, _) = read_json(app.clone().oneshot(req_stores_carol).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);

    // Default-deny unknown endpoint -> 404
    let req_unknown = Request::builder()
        .uri("/api/v1/admin/tsdb/delete_series")
        .header("Authorization", "Bearer proxy-read-secret")
        .header("X-Grafana-User", "carol")
        .body(Body::empty())
        .unwrap();
    let (status, _) = read_json(app.oneshot(req_unknown).await.unwrap()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn scopes_from_alert_to_folder_and_routes_to_alerting_pool() {
    let (app, _metrics, _state, captured, _cfg) = setup_fixture().await;

    // Dedicated alerting caller with X-Rule-Folder: Billing -> alerting pool + billing LBAC
    let req = Request::builder()
        .uri("/api/v1/query?query=up")
        .header("Authorization", "Bearer grafana-alert-secret")
        .header("FromAlert", "true")
        .header("X-Rule-Uid", "rule-1")
        .header("X-Rule-Folder", "Billing")
        .body(Body::empty())
        .unwrap();
    let (status, _) = read_json(app.clone().oneshot(req).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);

    {
        let log = captured.lock().unwrap();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].pool, "alerting");
        assert!(log[0].query.contains("billing"));
    }

    // Alerting caller missing folder header -> 403 fail-closed
    let req_no_folder = Request::builder()
        .uri("/api/v1/query?query=up")
        .header("Authorization", "Bearer grafana-alert-secret")
        .header("FromAlert", "true")
        .body(Body::empty())
        .unwrap();
    let (status, _) = read_json(app.oneshot(req_no_folder).await.unwrap()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn metadata_series_injects_default_lookback_and_metrics_endpoints_work() {
    let (app, metrics_app, _state, captured, cfg) = setup_fixture().await;

    let req = Request::builder()
        .uri("/api/v1/series")
        .header("Authorization", "Bearer proxy-read-secret")
        .header("X-Grafana-User", "bob")
        .header("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
        .header("tracestate", "grafana=1")
        .body(Body::empty())
        .unwrap();
    let (status, _) = read_json(app.oneshot(req).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);

    {
        let log = captured.lock().unwrap();
        assert_eq!(log.len(), 1);
        assert!(log[0].query.contains("start="));
        assert!(log[0].query.contains("end="));
        // bob has 2 DNF clauses -> expanded into 2 match[] parameters
        assert_eq!(log[0].query.matches("match%5B%5D=").count(), 2);
        // W3C traceparent propagates the same trace-id with a new child span-id + tracestate
        let tp = log[0].traceparent.as_deref().expect("traceparent forwarded to upstream");
        assert!(tp.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"));
        assert!(!tp.contains("00f067aa0ba902b7"));
        assert_eq!(log[0].tracestate.as_deref(), Some("grafana=1"));
    }

    // Self-metrics and health endpoints
    let health = metrics_app.clone().oneshot(Request::builder().uri("/healthz").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    let ready = metrics_app.clone().oneshot(Request::builder().uri("/readyz").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(ready.status(), StatusCode::OK);
    let prom = metrics_app.oneshot(Request::builder().uri("/metrics").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(prom.status(), StatusCode::OK);
    let prom_text = String::from_utf8(to_bytes(prom.into_body(), 1024 * 1024).await.unwrap().to_vec()).unwrap();
    assert!(prom_text.contains("seriesgate_requests_total"));
    assert!(prom_text.contains("seriesgate_pool_dispatches_total"));
    assert!(prom_text.contains("seriesgate_ldap_lookups_total"));
    assert!(prom_text.contains("seriesgate_ldap_lookup_duration_seconds"));

    // Explain dry-run matches live routing
    let report = explain_query(
        &cfg,
        &ExplainRequest {
            caller: CallerClass::Interactive,
            groups: vec!["cn=billing,ou=groups,dc=example,dc=org".to_owned()],
            folder: None,
            endpoint: EndpointKind::QueryRange,
            query: "rate(http_requests_total[30d])".to_owned(),
            start: Some("1700000000".to_owned()),
            end: Some("1700003600".to_owned()),
            step: Some("60s".to_owned()),
            lookback_delta: None,
            now: Some("1700003600".to_owned()),
        },
    )
    .unwrap();
    assert_eq!(report.chosen_pool.as_deref(), Some("analytical"));
    assert!(report.rewritten_query.as_deref().unwrap().contains(r#"app="billing""#));
    assert!(report.thanos_tenant_hash.starts_with("lbac-"));
}

#[tokio::test]
async fn splits_cross_tier_query_range_and_stitches_matrix_responses() {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let now_s = now_unix_ms() / 1000;
    // Keep the retention boundary off the evaluation grid despite wall-clock jitter.
    let start_s = now_s - 48 * 3600 - 60;
    let end_s = now_s;

    let ops_captured = Arc::clone(&captured);
    let ops_app = Router::new().route(
        "/api/v1/query_range",
        axum::routing::get(move |uri: Uri, headers: HeaderMap| {
            let cap = Arc::clone(&ops_captured);
            async move {
                cap.lock().unwrap().push(CapturedRequest {
                    pool: "operational".into(),
                    method: "GET".into(),
                    path: uri.path().to_owned(),
                    query: uri.query().unwrap_or("").to_owned(),
                    body: String::new(),
                    thanos_tenant: headers.get("THANOS-TENANT").and_then(|v| v.to_str().ok()).map(ToOwned::to_owned),
                    scope_org_id: None,
                    traceparent: None,
                    tracestate: None,
                });
                let body = json!({
                    "status": "success",
                    "data": {
                        "resultType": "matrix",
                        "result": [{
                            "metric": { "__name__": "up", "env": "prod", "app": "billing" },
                            "values": [[end_s - 3600, "1"], [end_s, "2"]]
                        }]
                    }
                });
                (StatusCode::OK, [(header::CONTENT_TYPE, "application/json")], body.to_string())
            }
        }),
    );
    let ops_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ops_addr = ops_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ops_listener, ops_app).await;
    });

    let ana_captured = Arc::clone(&captured);
    let ana_app = Router::new().route(
        "/api/v1/query_range",
        axum::routing::get(move |uri: Uri, headers: HeaderMap| {
            let cap = Arc::clone(&ana_captured);
            async move {
                cap.lock().unwrap().push(CapturedRequest {
                    pool: "analytical".into(),
                    method: "GET".into(),
                    path: uri.path().to_owned(),
                    query: uri.query().unwrap_or("").to_owned(),
                    body: String::new(),
                    thanos_tenant: headers.get("THANOS-TENANT").and_then(|v| v.to_str().ok()).map(ToOwned::to_owned),
                    scope_org_id: None,
                    traceparent: None,
                    tracestate: None,
                });
                let body = json!({
                    "status": "success",
                    "data": {
                        "resultType": "matrix",
                        "result": [{
                            "metric": { "__name__": "up", "env": "prod", "app": "billing" },
                            "values": [[start_s, "0.5"], [start_s + 3600, "0.8"]]
                        }]
                    }
                });
                (StatusCode::OK, [(header::CONTENT_TYPE, "application/json")], body.to_string())
            }
        }),
    );
    let ana_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ana_addr = ana_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ana_listener, ana_app).await;
    });

    let toml = format!(
        r#"
[auth]
mode = "trusted_header"

[auth.trusted_header]
user_header = "X-Grafana-User"
bearer_tokens = ["proxy-read-secret"]

[pools.operational]
url = "http://{ops_addr}"

[pools.analytical]
url = "http://{ana_addr}"

[split]
enabled = true
boundary_age = "24h"
hot_pool = "operational"
cold_pool = "analytical"
min_split_span = "1h"

[[routes]]
name = "default"
when = {{}}
pool = "analytical"

[[policies]]
name = "billing"
groups = ["billing-ops"]
allow = [{{ env = "prod", app = "billing" }}]
"#
    );

    let cfg = Config::from_toml_str(&toml).unwrap();
    let report = explain_query(
        &cfg,
        &ExplainRequest {
            caller: CallerClass::Interactive,
            groups: vec!["billing-ops".into()],
            folder: None,
            endpoint: EndpointKind::QueryRange,
            query: "up".into(),
            start: Some(start_s.to_string()),
            end: Some(end_s.to_string()),
            step: Some("3600".into()),
            lookback_delta: None,
            now: Some(now_s.to_string()),
        },
    )
    .unwrap();
    assert!(report.chosen_pool.is_none() && report.matched_route.is_none());
    let split = report.split_plan.unwrap();
    assert_eq!(split.cold_end_ms + split.step_ms as i64, split.hot_start_ms);
    let resolver = StaticGroupResolver::new(BTreeMap::from([("alice".to_owned(), vec!["billing-ops".to_owned()])]));
    let runtime = RuntimeState::from_config_with_resolver(cfg, Arc::new(resolver)).unwrap();
    let state = Arc::new(AppState::new(runtime, None));
    let app = proxy_router(Arc::clone(&state));
    let metrics_app = metrics_router(state);

    let req = Request::builder()
        .uri(format!("/api/v1/query_range?query=up&start={start_s}&end={end_s}&step=3600"))
        .header("Authorization", "Bearer proxy-read-secret")
        .header("X-Grafana-User", "alice")
        .body(Body::empty())
        .unwrap();

    let (status, json) = read_json(app.oneshot(req).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["status"], "success");
    assert_eq!(json["data"]["resultType"], "matrix");
    let values = json["data"]["result"][0]["values"].as_array().unwrap();
    assert_eq!(values.len(), 4);
    assert_eq!(values[0][1], "0.5");
    assert_eq!(values[3][1], "2");

    // Both tiers received LBAC-enforced sub-queries with matching THANOS-TENANT isolation.
    {
        let log = captured.lock().unwrap();
        assert_eq!(log.len(), 2);
        for (pool, key, ms) in [(&split.cold_pool, "end", split.cold_end_ms), (&split.hot_pool, "start", split.hot_start_ms)] {
            let captured = log.iter().find(|r| r.pool == *pool).unwrap();
            assert!(captured.query.contains(&format!("{key}={}", ms / 1000)));
            assert_eq!(captured.thanos_tenant.as_ref(), Some(&report.thanos_tenant_hash));
        }
        assert!(log.iter().any(|r| r.pool == "operational" && r.query.contains("app%3D%22billing%22")));
        assert!(log.iter().any(|r| r.pool == "analytical" && r.query.contains("app%3D%22billing%22")));
    }

    let prom = metrics_app.oneshot(Request::builder().uri("/metrics").body(Body::empty()).unwrap()).await.unwrap();
    let prom_text = String::from_utf8(to_bytes(prom.into_body(), 1024 * 1024).await.unwrap().to_vec()).unwrap();
    assert!(prom_text.contains(r#"seriesgate_split_queries_total{result="ok"} 1"#), "{prom_text}");
}

#[tokio::test]
async fn admin_usage_endpoint_is_non_consuming_for_supply_deltas() {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let ops_url = spawn_mock_pool("operational", Arc::clone(&captured)).await;
    let receive_url = spawn_mock_pool("receive", Arc::clone(&captured)).await;

    let toml = format!(
        r#"
[auth]
mode = "trusted_header"

[auth.trusted_header]
user_header = "X-Grafana-User"
bearer_tokens = ["proxy-read-secret"]

[pools.operational]
url = "{ops_url}"

[[routes]]
name = "default"
when = {{}}
pool = "operational"

[[policies]]
name = "billing"
groups = ["billing-ops"]
allow = [{{ env = "prod" }}]

[aggregator]
enabled = true
default_receive_url = "{receive_url}/api/v1/receive"
default_tenant = "prod"
quarantine_tenant = "quarantine"
bearer_tokens = ["agg-write-secret"]

[[aggregator.rules]]
name = "agg-http"
metric = "http_requests_total"
action = "aggregate"
metric_type = "counter"
keep_labels = ["service"]
aggregations = ["sum"]

[[aggregator.rules]]
name = "drop-noisy"
metric = "noisy_metric"
action = "drop"

[[aggregator.rules]]
name = "quarantine-debug"
metric = "debug_.*"
action = "quarantine"
"#
    );

    let cfg = Config::from_toml_str(&toml).unwrap();
    let resolver = StaticGroupResolver::new(BTreeMap::from([("alice".to_owned(), vec!["billing-ops".to_owned()])]));
    let runtime = RuntimeState::from_config_with_resolver(cfg, Arc::new(resolver)).unwrap();
    let state = Arc::new(AppState::new(runtime, None));
    let app = proxy_router(Arc::clone(&state));
    let metrics_app = metrics_router(Arc::clone(&state));

    let now_ms = now_unix_ms();
    let mk_ts = |name: &str, labels: &[(&str, &str)], value: f64| {
        let mut lbls = vec![Label { name: "__name__".into(), value: name.into() }];
        for (k, v) in labels {
            lbls.push(Label { name: (*k).into(), value: (*v).into() });
        }
        lbls.sort_by(|a, b| a.name.cmp(&b.name));
        TimeSeries { labels: lbls, samples: vec![Sample { value, timestamp: now_ms }], ..Default::default() }
    };

    let write_req = WriteRequest {
        timeseries: vec![
            mk_ts("http_requests_total", &[("service", "api"), ("pod", "p0")], 10.0),
            mk_ts("http_requests_total", &[("service", "api"), ("pod", "p1")], 20.0),
            mk_ts("noisy_metric", &[("service", "api")], 1.0),
            mk_ts("debug_noise", &[("service", "api")], 5.0),
        ],
        ..Default::default()
    };
    let snappy_body = encode_snappy_write_request(&write_req).unwrap();

    let ingest_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/aggregate/write")
                .header(header::AUTHORIZATION, "Bearer agg-write-secret")
                .header(header::CONTENT_ENCODING, "snappy")
                .body(Body::from(snappy_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ingest_resp.status(), StatusCode::NO_CONTENT);

    let fetch_usage = || {
        let router = metrics_app.clone();
        async move {
            let resp = router.oneshot(Request::builder().uri("/admin/v1/usage").body(Body::empty()).unwrap()).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
            serde_json::from_slice::<UsagePayload>(&bytes).expect("valid UsagePayload JSON")
        }
    };

    let usage1 = fetch_usage().await;
    let usage2 = fetch_usage().await;

    assert_eq!(usage1.supply, usage2.supply);
    assert_eq!(usage1.supply.len(), 3);

    let http = usage1.supply.iter().find(|d| d.metric == "http_requests_total").unwrap();
    assert_eq!(http.active_series_in, 2);
    assert_eq!(http.samples_in, 2);
    assert_eq!(http.samples_aggregated, 2);

    let dropped = usage1.supply.iter().find(|d| d.metric == "noisy_metric").unwrap();
    assert_eq!(dropped.samples_in, 1);
    assert_eq!(dropped.samples_dropped, 1);

    let quarantined = usage1.supply.iter().find(|d| d.metric == "debug_noise").unwrap();
    assert_eq!(quarantined.samples_in, 1);
    assert_eq!(quarantined.samples_quarantined, 1);

    // Subsequent periodic flush drain still receives the full pending supply deltas.
    let flushed_supply = state.aggregator().expect("aggregator enabled").drain_supply_deltas("default");
    assert_eq!(flushed_supply, usage1.supply);

    // After the flush drains the counters, a subsequent admin usage peek sees zero pending samples.
    let usage_after_drain = fetch_usage().await;
    assert_eq!(usage_after_drain.supply.len(), 3);
    for d in &usage_after_drain.supply {
        assert_eq!(d.samples_in, 0);
        assert_eq!(d.samples_out, 0);
        assert_eq!(d.samples_dropped, 0);
        assert_eq!(d.samples_quarantined, 0);
        assert_eq!(d.samples_aggregated, 0);
        assert_eq!(d.samples_boosted, 0);
    }
}
