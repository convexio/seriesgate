//! End-to-end integration tests for Grafana Remote Write alert & recording-rule backfeeding.

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use prost::Message;
use seriesgate::api::proxy_router;
use seriesgate::state::{AppState, RuntimeState};
use seriesgate_backfeed::codec::encode_snappy_write_request;
use seriesgate_backfeed::proto::{Label, STALE_NAN_BITS, Sample, TimeSeries, WriteRequest, stale_nan};
use seriesgate_core::Config;
use seriesgate_identity::NoopGroupResolver;
use tokio::net::TcpListener;
use tower::ServiceExt;

#[derive(Debug, Clone)]
struct ReceivedBatch {
    ring: String,
    tenant: Option<String>,
    request: WriteRequest,
}

#[derive(Clone)]
struct MockReceiveState {
    ring: String,
    return_status: StatusCode,
    captured: Arc<Mutex<Vec<ReceivedBatch>>>,
}

async fn spawn_mock_receive(ring: &str, return_status: StatusCode, captured: Arc<Mutex<Vec<ReceivedBatch>>>) -> String {
    let state = MockReceiveState { ring: ring.to_owned(), return_status, captured };
    let app = Router::new().route("/api/v1/receive", post(mock_receive_handler)).with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}/api/v1/receive")
}

async fn mock_receive_handler(State(state): State<MockReceiveState>, headers: HeaderMap, body: Bytes) -> impl IntoResponse {
    let raw = snap::raw::Decoder::new().decompress_vec(&body).expect("Thanos Receive expects raw snappy");
    let decoded = WriteRequest::decode(raw.as_slice()).expect("valid prompb.WriteRequest");
    let tenant = headers.get("X-Scope-OrgID").and_then(|v| v.to_str().ok()).map(ToOwned::to_owned);
    state.captured.lock().unwrap().push(ReceivedBatch { ring: state.ring.clone(), tenant, request: decoded });
    state.return_status
}

async fn build_app(dedup_mode: &str, receive_status: StatusCode) -> (Router, Arc<Mutex<Vec<ReceivedBatch>>>) {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let prod_url = spawn_mock_receive("prod-ring", receive_status, Arc::clone(&captured)).await;
    let default_url = spawn_mock_receive("default-ring", receive_status, Arc::clone(&captured)).await;

    let toml = format!(
        r#"
[auth]
mode = "trusted_header"

[auth.trusted_header]
user_header = "X-Grafana-User"
bearer_tokens = ["proxy-read-secret"]

[pools.operational]
url = "http://127.0.0.1:19999"

[[routes]]
name = "default"
when = {{}}
pool = "operational"

[backfeed]
enabled = true
endpoints = ["/api/v1/write", "/api/v1/push"]
bearer_tokens = ["grafana-write-secret"]
allowed_metrics = ["GRAFANA_ALERTS", "ALERTS", "rec:.*"]
replica_label = "rule_replica"
dedup_mode = "{dedup_mode}"
coalesce_window = "15s"
tenant_header = "X-Scope-OrgID"

[[backfeed.routes]]
match = {{ env = "prod" }}
receive_url = "{prod_url}"
tenant = "prod-alerts"

[[backfeed.routes]]
match = {{}}
receive_url = "{default_url}"
tenant = "default-alerts"
"#
    );

    let cfg = Config::from_toml_str(&toml).unwrap();
    let runtime = RuntimeState::from_config_with_resolver(cfg, Arc::new(NoopGroupResolver)).unwrap();
    let state = Arc::new(AppState::new(runtime, None));
    (proxy_router(state), captured)
}

#[tokio::test]
async fn partitions_snappy_and_zstd_batches_preserving_stale_nan_and_separating_credentials() {
    let (app, captured) = build_app("replica_stamp", StatusCode::OK).await;

    let write_req = WriteRequest {
        timeseries: vec![
            TimeSeries {
                labels: vec![
                    Label { name: "__name__".to_owned(), value: "GRAFANA_ALERTS".to_owned() },
                    Label { name: "env".to_owned(), value: "prod".to_owned() },
                    Label { name: "alertname".to_owned(), value: "HighErrorRate".to_owned() },
                ],
                samples: vec![Sample { value: 1.0, timestamp: 1_700_000_000_000 }, Sample { value: stale_nan(), timestamp: 1_700_000_060_000 }],
                exemplars: Vec::new(),
                histograms: Vec::new(),
            },
            TimeSeries {
                labels: vec![
                    Label { name: "__name__".to_owned(), value: "rec:slo_burn_rate".to_owned() },
                    Label { name: "env".to_owned(), value: "dev".to_owned() },
                ],
                samples: vec![Sample { value: 0.42, timestamp: 1_700_000_000_000 }],
                exemplars: Vec::new(),
                histograms: Vec::new(),
            },
        ],
        metadata: Vec::new(),
    };

    // 1. Read token MUST be rejected on /api/v1/write
    let snappy_body = encode_snappy_write_request(&write_req).unwrap();
    let req_wrong_tok = Request::builder()
        .method("POST")
        .uri("/api/v1/write")
        .header("Authorization", "Bearer proxy-read-secret")
        .header("Content-Encoding", "snappy")
        .body(Body::from(snappy_body.clone()))
        .unwrap();
    let resp = app.clone().oneshot(req_wrong_tok).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Write token accepted on /api/v1/write (Snappy) and fans out to both rings with bit-exact StaleNaN!
    let req_snappy = Request::builder()
        .method("POST")
        .uri("/api/v1/write")
        .header("Authorization", "Bearer grafana-write-secret")
        .header("X-Grafana-Replica", "grafana-0")
        .header("Content-Encoding", "snappy")
        .body(Body::from(snappy_body))
        .unwrap();
    let resp = app.clone().oneshot(req_snappy).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    {
        let batches = captured.lock().unwrap();
        assert_eq!(batches.len(), 2);

        let prod = batches.iter().find(|b| b.ring == "prod-ring").unwrap();
        assert_eq!(prod.tenant.as_deref(), Some("prod-alerts"));
        let ts = &prod.request.timeseries[0];
        assert!(ts.labels.iter().any(|l| l.name == "rule_replica" && l.value == "grafana-0"));
        assert_eq!(ts.samples[1].value.to_bits(), STALE_NAN_BITS);

        let def = batches.iter().find(|b| b.ring == "default-ring").unwrap();
        assert_eq!(def.tenant.as_deref(), Some("default-alerts"));
    }

    // 3. zstd payload accepted on /api/v1/push (Grafana Mimir-type datasource path)
    let mut proto_buf = Vec::new();
    write_req.encode(&mut proto_buf).unwrap();
    let zstd_body = zstd::bulk::compress(&proto_buf, 1).unwrap();
    let req_zstd = Request::builder()
        .method("POST")
        .uri("/api/v1/push")
        .header("Authorization", "Bearer grafana-write-secret")
        .header("Content-Encoding", "zstd")
        .body(Body::from(zstd_body))
        .unwrap();
    let resp = app.clone().oneshot(req_zstd).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    // 4. Unauthorized metric rejected with 403 Forbidden
    let bad_req = WriteRequest {
        timeseries: vec![TimeSeries {
            labels: vec![Label { name: "__name__".to_owned(), value: "evil_injected_metric".to_owned() }],
            samples: vec![Sample { value: 999.0, timestamp: 1_700_000_000_000 }],
            exemplars: Vec::new(),
            histograms: Vec::new(),
        }],
        metadata: Vec::new(),
    };
    let req_bad = Request::builder()
        .method("POST")
        .uri("/api/v1/write")
        .header("Authorization", "Bearer grafana-write-secret")
        .header("Content-Encoding", "snappy")
        .body(Body::from(encode_snappy_write_request(&bad_req).unwrap()))
        .unwrap();
    let resp = app.oneshot(req_bad).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn coalesce_mode_handles_ha_duplicates_and_idempotent_409_conflict() {
    let (app, captured) = build_app("coalesce", StatusCode::CONFLICT).await;

    let write_req = WriteRequest {
        timeseries: vec![TimeSeries {
            labels: vec![Label { name: "__name__".to_owned(), value: "GRAFANA_ALERTS".to_owned() }, Label { name: "env".to_owned(), value: "prod".to_owned() }],
            samples: vec![Sample { value: 1.0, timestamp: 1_700_000_000_000 }],
            exemplars: Vec::new(),
            histograms: Vec::new(),
        }],
        metadata: Vec::new(),
    };
    let snappy_body = encode_snappy_write_request(&write_req).unwrap();

    // First send hits upstream Receive returning 409 Conflict -> idempotently treated as 204 No Content!
    let req1 = Request::builder()
        .method("POST")
        .uri("/api/v1/write")
        .header("Authorization", "Bearer grafana-write-secret")
        .body(Body::from(snappy_body.clone()))
        .unwrap();
    let resp1 = app.clone().oneshot(req1).await.unwrap();
    assert_eq!(resp1.status(), StatusCode::NO_CONTENT);
    assert_eq!(captured.lock().unwrap().len(), 1);

    // Second send within coalesce window -> suppressed locally without hitting upstream again!
    let req2 =
        Request::builder().method("POST").uri("/api/v1/write").header("Authorization", "Bearer grafana-write-secret").body(Body::from(snappy_body)).unwrap();
    let resp2 = app.oneshot(req2).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::NO_CONTENT);
    assert_eq!(captured.lock().unwrap().len(), 1);
}
