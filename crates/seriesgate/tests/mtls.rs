//! End-to-end integration tests for inbound TLS/mTLS (`serve_tls`), `PeerIdentity` CN extraction,
//! `trusted_header.require_mtls`, mTLS-authenticated backfeed, and `file://` / `${ENV}` secret refs.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use prost::Message;
use seriesgate::api::proxy_router;
use seriesgate::state::{AppState, RuntimeState};
use seriesgate::tls_server::serve_tls;
use seriesgate_backfeed::codec::encode_snappy_write_request;
use seriesgate_backfeed::proto::{Label, Sample, TimeSeries, WriteRequest};
use seriesgate_core::{Config, ServerTlsConfig};
use seriesgate_identity::StaticGroupResolver;
use seriesgate_identity::tls::build_reqwest_client_with_mtls;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

struct TempCerts {
    dir: PathBuf,
    ca_cert: PathBuf,
    server_cert: PathBuf,
    server_key: PathBuf,
    client_cert: PathBuf,
    client_key: PathBuf,
}

impl Drop for TempCerts {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn run_openssl(args: &[&str], dir: &Path) {
    let output = Command::new("openssl").args(args).current_dir(dir).output().expect("openssl CLI must be installed for mTLS integration tests");
    assert!(
        output.status.success(),
        "openssl {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn generate_ephemeral_certs(tag: &str) -> TempCerts {
    let dir = std::env::temp_dir().join(format!("seriesgate-mtls-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // 1. CA key + self-signed CA cert
    run_openssl(
        &[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "ca.key",
            "-out",
            "ca.crt",
            "-days",
            "2",
            "-subj",
            "/CN=Seriesgate Test CA",
        ],
        &dir,
    );

    // 2. Server cert with SAN DNS:localhost,IP:127.0.0.1
    fs::write(dir.join("server.ext"), "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n").unwrap();
    run_openssl(
        &[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "server.key",
            "-out",
            "server.csr",
            "-subj",
            "/CN=localhost",
        ],
        &dir,
    );
    run_openssl(
        &[
            "x509",
            "-req",
            "-in",
            "server.csr",
            "-CA",
            "ca.crt",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            "server.crt",
            "-days",
            "2",
            "-extfile",
            "server.ext",
        ],
        &dir,
    );

    // 3. Client cert with CN=grafana-proxy-01
    fs::write(dir.join("client.ext"), "extendedKeyUsage=clientAuth\n").unwrap();
    run_openssl(
        &[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "client.key",
            "-out",
            "client.csr",
            "-subj",
            "/O=Example Org/CN=grafana-proxy-01",
        ],
        &dir,
    );
    run_openssl(
        &[
            "x509",
            "-req",
            "-in",
            "client.csr",
            "-CA",
            "ca.crt",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            "client.crt",
            "-days",
            "2",
            "-extfile",
            "client.ext",
        ],
        &dir,
    );

    TempCerts {
        ca_cert: dir.join("ca.crt"),
        server_cert: dir.join("server.crt"),
        server_key: dir.join("server.key"),
        client_cert: dir.join("client.crt"),
        client_key: dir.join("client.key"),
        dir,
    }
}

#[derive(Clone)]
struct MockUpstream {
    queries: Arc<Mutex<Vec<String>>>,
    writes: Arc<Mutex<Vec<WriteRequest>>>,
}

async fn spawn_mock_upstream() -> (String, MockUpstream) {
    let state = MockUpstream { queries: Arc::new(Mutex::new(Vec::new())), writes: Arc::new(Mutex::new(Vec::new())) };
    let app = Router::new()
        .route(
            "/api/v1/query",
            get(|State(st): State<MockUpstream>, axum::extract::RawQuery(q): axum::extract::RawQuery| async move {
                st.queries.lock().unwrap().push(q.unwrap_or_default());
                (StatusCode::OK, r#"{"status":"success","data":{"resultType":"vector","result":[]}}"#)
            }),
        )
        .route(
            "/api/v1/receive",
            post(|State(st): State<MockUpstream>, _headers: HeaderMap, body: Bytes| async move {
                let raw = snap::raw::Decoder::new().decompress_vec(&body).unwrap();
                let decoded = WriteRequest::decode(raw.as_slice()).unwrap();
                st.writes.lock().unwrap().push(decoded);
                StatusCode::NO_CONTENT
            }),
        )
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), state)
}

#[tokio::test]
async fn mtls_authenticates_trusted_header_and_backfeed_and_rejects_unauthenticated_clients() {
    let certs = generate_ephemeral_certs("e2e");
    let (upstream_url, upstream) = spawn_mock_upstream().await;

    let write_secret_file = certs.dir.join("write.secret");
    fs::write(&write_secret_file, "file-resolved-write-token\n").unwrap();

    let toml = format!(
        r#"
[tls]
cert_file = "{server_cert}"
key_file = "{server_key}"
client_ca_file = "{ca_cert}"
require_client_cert = true

[auth]
mode = "trusted_header"

[auth.trusted_header]
user_header = "X-Grafana-User"
require_mtls = true

[pools.operational]
url = "{upstream_url}"

[[routes]]
name = "default"
when = {{}}
pool = "operational"

[[policies]]
name = "billing"
groups = ["billing-ops"]
allow = [{{ tenant = "billing" }}]

[backfeed]
enabled = true
endpoints = ["/api/v1/write"]
require_mtls = true
bearer_tokens = ["file://{write_secret}"]
allowed_metrics = ["GRAFANA_ALERTS"]
replica_label = "rule_replica"
dedup_mode = "replica_stamp"

[[backfeed.routes]]
match = {{}}
receive_url = "{upstream_url}/api/v1/receive"
tenant = "alerts"
"#,
        server_cert = certs.server_cert.display(),
        server_key = certs.server_key.display(),
        ca_cert = certs.ca_cert.display(),
        write_secret = write_secret_file.display(),
    );

    let cfg = Config::from_toml_str(&toml).unwrap();
    let tls_cfg: ServerTlsConfig = cfg.tls.clone().unwrap();

    let mut groups = BTreeMap::new();
    groups.insert("alice".to_owned(), vec!["billing-ops".to_owned()]);
    let runtime = RuntimeState::from_config_with_resolver(cfg, Arc::new(StaticGroupResolver::new(groups))).unwrap();
    let state = Arc::new(AppState::new(runtime, None));
    let router = proxy_router(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let srv_handle = tokio::spawn(async move {
        serve_tls(listener, router, &tls_cfg, async {
            let _ = shutdown_rx.await;
        })
        .await
    });

    // 1. Client WITH valid mTLS client cert succeeds on trusted_header.require_mtls=true without any bearer token.
    let mtls_client = build_reqwest_client_with_mtls(
        Some(certs.ca_cert.to_str().unwrap()),
        Some(certs.client_cert.to_str().unwrap()),
        Some(certs.client_key.to_str().unwrap()),
        10,
    )
    .unwrap();

    let resp = mtls_client.get(format!("https://127.0.0.1:{}/api/v1/query?query=up", addr.port())).header("X-Grafana-User", "alice").send().await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let recorded_queries = upstream.queries.lock().unwrap().clone();
    assert_eq!(recorded_queries.len(), 1);
    assert!(recorded_queries[0].contains("tenant%3D%22billing%22"), "expected LBAC rewrite, got: {}", recorded_queries[0]);

    // 2. Same mTLS client verifies `file://`-resolved backfeed bearer token (wrong token rejected,
    //    resolved token accepted) and stamps verified mTLS CN as `rule_replica`.
    let wr = WriteRequest {
        timeseries: vec![TimeSeries {
            labels: vec![Label { name: "__name__".to_owned(), value: "GRAFANA_ALERTS".to_owned() }],
            samples: vec![Sample { value: 1.0, timestamp: 1_700_000_000_000 }],
            exemplars: Vec::new(),
            histograms: Vec::new(),
        }],
        metadata: Vec::new(),
    };
    let payload = encode_snappy_write_request(&wr).unwrap();

    let bad_write = mtls_client
        .post(format!("https://127.0.0.1:{}/api/v1/write", addr.port()))
        .header("Authorization", "Bearer wrong-token")
        .header("Content-Encoding", "snappy")
        .header("Content-Type", "application/x-protobuf")
        .body(payload.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(bad_write.status(), StatusCode::UNAUTHORIZED);

    let write_resp = mtls_client
        .post(format!("https://127.0.0.1:{}/api/v1/write", addr.port()))
        .header("Authorization", "Bearer file-resolved-write-token")
        .header("Content-Encoding", "snappy")
        .header("Content-Type", "application/x-protobuf")
        .body(payload)
        .send()
        .await
        .unwrap();
    assert_eq!(write_resp.status(), StatusCode::NO_CONTENT);

    let writes = upstream.writes.lock().unwrap().clone();
    assert_eq!(writes.len(), 1);
    let labels = &writes[0].timeseries[0].labels;
    assert!(
        labels.iter().any(|l| l.name == "rule_replica" && l.value == "grafana-proxy-01"),
        "expected mTLS CN 'grafana-proxy-01' stamped as rule_replica, got: {labels:?}"
    );

    // 3. Client WITHOUT client cert fails TLS handshake when require_client_cert = true.
    let no_cert_client = build_reqwest_client_with_mtls(Some(certs.ca_cert.to_str().unwrap()), None, None, 5).unwrap();
    let no_cert_res = no_cert_client.get(format!("https://127.0.0.1:{}/api/v1/query?query=up", addr.port())).header("X-Grafana-User", "alice").send().await;
    assert!(no_cert_res.is_err(), "expected TLS handshake rejection without client certificate");

    let _ = shutdown_tx.send(());
    srv_handle.await.unwrap().unwrap();
}
