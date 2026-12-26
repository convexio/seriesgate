//! End-to-end integration tests for inbound TLS/mTLS (`serve_tls`), `PeerIdentity` CN extraction,
//! `trusted_header.require_mtls`, mTLS-authenticated backfeed, and `file://` / `${ENV}` secret refs.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use prost::Message;
use rustls::{NamedGroup, ProtocolVersion};
use rustls_pki_types::ServerName;
use seriesgate::api::proxy_router;
use seriesgate::metrics::Metrics;
use seriesgate::state::{AppState, RuntimeState};
use seriesgate::tls_server::{serve_tls, serve_tls_with_reload, serve_tls_with_reload_and_drain_timeout};
use seriesgate_backfeed::codec::encode_snappy_write_request;
use seriesgate_backfeed::proto::{Label, Sample, TimeSeries, WriteRequest};
use seriesgate_core::{Config, PromDuration, ServerTlsConfig};
use seriesgate_identity::StaticGroupResolver;
use seriesgate_identity::tls::{build_reqwest_client_with_mtls, build_rustls_client_config_with_mtls, extract_peer_identity};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, oneshot};
use tokio_rustls::TlsConnector;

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

    // 3. Verify TLS 1.3 negotiates post-quantum hybrid X25519MLKEM768 key exchange.
    let pqc_client_cfg = build_rustls_client_config_with_mtls(
        Some(certs.ca_cert.to_str().unwrap()),
        Some(certs.client_cert.to_str().unwrap()),
        Some(certs.client_key.to_str().unwrap()),
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
    )
    .unwrap();
    let pqc_connector = TlsConnector::from(pqc_client_cfg);
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls_stream = pqc_connector.connect(ServerName::try_from("localhost").unwrap(), tcp).await.unwrap();
    let (_, conn) = tls_stream.get_ref();
    assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3), "expected TLS 1.3");
    assert_eq!(
        conn.negotiated_key_exchange_group().map(|g| g.name()),
        Some(NamedGroup::X25519MLKEM768),
        "expected post-quantum hybrid X25519MLKEM768 key exchange"
    );
    drop(tls_stream);

    // 4. Client WITHOUT client cert fails TLS handshake when require_client_cert = true.
    let no_cert_client = build_reqwest_client_with_mtls(Some(certs.ca_cert.to_str().unwrap()), None, None, 5).unwrap();
    let no_cert_res = no_cert_client.get(format!("https://127.0.0.1:{}/api/v1/query?query=up", addr.port())).header("X-Grafana-User", "alice").send().await;
    assert!(no_cert_res.is_err(), "expected TLS handshake rejection without client certificate");

    let _ = shutdown_tx.send(());
    srv_handle.await.unwrap().unwrap();
}

fn generate_server_cert_signed_by_ca(dir: &Path, prefix: &str, cn: &str) -> (PathBuf, PathBuf) {
    let key = dir.join(format!("{prefix}.key"));
    let csr = dir.join(format!("{prefix}.csr"));
    let crt = dir.join(format!("{prefix}.crt"));
    let subj = format!("/CN={cn}");
    run_openssl(
        &[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            key.to_str().unwrap(),
            "-out",
            csr.to_str().unwrap(),
            "-subj",
            &subj,
        ],
        dir,
    );
    run_openssl(
        &[
            "x509",
            "-req",
            "-in",
            csr.to_str().unwrap(),
            "-CA",
            "ca.crt",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            crt.to_str().unwrap(),
            "-days",
            "2",
            "-extfile",
            "server.ext",
        ],
        dir,
    );
    (crt, key)
}

async fn fetch_server_leaf_cert_info(addr: std::net::SocketAddr, ca_cert: &Path) -> (Option<String>, Vec<u8>) {
    let client_cfg = build_rustls_client_config_with_mtls(Some(ca_cert.to_str().unwrap()), None, None, vec![b"http/1.1".to_vec()]).unwrap();
    let connector = TlsConnector::from(client_cfg);
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls_stream = connector.connect(ServerName::try_from("localhost").unwrap(), tcp).await.unwrap();
    let (_, conn) = tls_stream.get_ref();
    assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(conn.negotiated_key_exchange_group().map(|g| g.name()), Some(NamedGroup::X25519MLKEM768));
    let certs = conn.peer_certificates().expect("server must present leaf certificate");
    let cn = extract_peer_identity(Some(certs)).and_then(|id| id.common_name);
    let der = certs[0].as_ref().to_vec();
    (cn, der)
}

#[tokio::test]
async fn live_tls_cert_hot_reload_swaps_cert_without_restart_and_retains_valid_on_error() {
    let certs = generate_ephemeral_certs("hot-reload");

    // Generate distinct initial cert v1 with explicit CN=seriesgate-v1.
    let (v1_crt, v1_key) = generate_server_cert_signed_by_ca(&certs.dir, "v1", "seriesgate-v1");
    fs::copy(&v1_crt, &certs.server_cert).unwrap();
    fs::copy(&v1_key, &certs.server_key).unwrap();

    let tls_cfg = ServerTlsConfig {
        cert_file: certs.server_cert.to_string_lossy().into_owned(),
        key_file: certs.server_key.to_string_lossy().into_owned(),
        client_ca_file: None,
        require_client_cert: false,
        reload_interval: Some(PromDuration::from_millis(100)),
    };

    let router = Router::new().route("/ping", get(|| async { StatusCode::OK }));
    let metrics = Arc::new(Metrics::new());
    let (reload_tx, reload_rx) = broadcast::channel::<()>(8);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let srv_metrics = Arc::clone(&metrics);
    let srv_handle = tokio::spawn(async move {
        serve_tls_with_reload(listener, router, &tls_cfg, Some(reload_rx), Some(srv_metrics), async {
            let _ = shutdown_rx.await;
        })
        .await
    });

    // 1. Initial connection serves v1 certificate over TLS 1.3 + X25519MLKEM768.
    let (cn1, der1) = fetch_server_leaf_cert_info(addr, &certs.ca_cert).await;
    assert_eq!(cn1.as_deref(), Some("seriesgate-v1"));

    // 2. Overwrite server cert+key on disk with freshly generated v2 cert and wait for periodic hot-reload.
    let (v2_crt, v2_key) = generate_server_cert_signed_by_ca(&certs.dir, "v2", "seriesgate-v2");
    fs::rename(&v2_crt, &certs.server_cert).unwrap();
    fs::rename(&v2_key, &certs.server_key).unwrap();

    let mut observed_v2 = None;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let (cn, der) = fetch_server_leaf_cert_info(addr, &certs.ca_cert).await;
        if cn.as_deref() == Some("seriesgate-v2") && der != der1 {
            observed_v2 = Some(der);
            break;
        }
    }
    let der2 = observed_v2.expect("expected live TLS cert hot-reload to serve seriesgate-v2 without restart");
    assert_ne!(der1, der2);

    let prom_after_v2 = metrics.encode_text().unwrap();
    assert!(
        prom_after_v2.contains("seriesgate_tls_reloads_total{result=\"ok\"}"),
        "expected seriesgate_tls_reloads_total{{result=\"ok\"}} metric, got:\n{prom_after_v2}"
    );

    // 3. Corrupt cert on disk: reload must fail safely, increment error metric, and keep serving v2.
    fs::write(&certs.server_cert, b"NOT-A-VALID-PEM-CERT\n").unwrap();
    let mut saw_error_metric = false;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if metrics.encode_text().unwrap().contains("seriesgate_tls_reloads_total{result=\"error\"}") {
            saw_error_metric = true;
            break;
        }
    }
    assert!(saw_error_metric, "expected seriesgate_tls_reloads_total{{result=\"error\"}} after corrupt PEM");

    let (cn_after_err, der_after_err) = fetch_server_leaf_cert_info(addr, &certs.ca_cert).await;
    assert_eq!(cn_after_err.as_deref(), Some("seriesgate-v2"), "must retain last valid TLS acceptor on reload error");
    assert_eq!(der_after_err, der2);

    // 4. Write v3 cert+key and trigger immediate reload via broadcast channel (same path as SIGHUP).
    let (v3_crt, v3_key) = generate_server_cert_signed_by_ca(&certs.dir, "v3", "seriesgate-v3");
    fs::rename(&v3_crt, &certs.server_cert).unwrap();
    fs::rename(&v3_key, &certs.server_key).unwrap();
    let _ = reload_tx.send(());

    let mut observed_v3 = false;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(25)).await;
        let (cn, der) = fetch_server_leaf_cert_info(addr, &certs.ca_cert).await;
        if cn.as_deref() == Some("seriesgate-v3") && der != der2 {
            observed_v3 = true;
            break;
        }
    }
    assert!(observed_v3, "expected SIGHUP/broadcast trigger to reload seriesgate-v3 immediately");

    let _ = shutdown_tx.send(());
    srv_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn https_graceful_shutdown_drains_in_flight_delayed_response() {
    let certs = generate_ephemeral_certs("shutdown-drain");
    let tls_cfg = ServerTlsConfig {
        cert_file: certs.server_cert.to_string_lossy().into_owned(),
        key_file: certs.server_key.to_string_lossy().into_owned(),
        client_ca_file: None,
        require_client_cert: false,
        reload_interval: None,
    };

    let (entered_tx, entered_rx) = oneshot::channel::<()>();
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
    let release_rx = Arc::new(Mutex::new(Some(release_rx)));

    let router = Router::new().route(
        "/slow",
        get({
            let entered_tx = Arc::clone(&entered_tx);
            let release_rx = Arc::clone(&release_rx);
            move || {
                let entered_tx = Arc::clone(&entered_tx);
                let release_rx = Arc::clone(&release_rx);
                async move {
                    let tx = entered_tx.lock().unwrap().take();
                    if let Some(tx) = tx {
                        let _ = tx.send(());
                    }
                    let rx = release_rx.lock().unwrap().take();
                    if let Some(rx) = rx {
                        let _ = rx.await;
                    }
                    (StatusCode::OK, "drained-ok")
                }
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let srv_handle = tokio::spawn(async move {
        serve_tls_with_reload_and_drain_timeout(
            listener,
            router,
            &tls_cfg,
            None,
            None,
            async {
                let _ = shutdown_rx.await;
            },
            Duration::from_secs(5),
        )
        .await
    });

    let client = build_reqwest_client_with_mtls(Some(certs.ca_cert.to_str().unwrap()), None, None, 10).unwrap();
    let req_handle = tokio::spawn({
        let client = client.clone();
        async move { client.get(format!("https://127.0.0.1:{}/slow", addr.port())).send().await }
    });

    tokio::time::timeout(Duration::from_secs(2), entered_rx).await.expect("timed out waiting for handler entry").unwrap();

    // Trigger shutdown while the HTTPS request is actively in flight.
    let _ = shutdown_tx.send(());
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!srv_handle.is_finished(), "HTTPS server must wait for in-flight connection to drain before returning");
    assert!(TcpStream::connect(addr).await.is_err(), "HTTPS listener should stop accepting new connections once shutdown begins");

    // Release the delayed response and verify it completes cleanly before server exit.
    let _ = release_tx.send(());
    let resp = tokio::time::timeout(Duration::from_secs(2), req_handle)
        .await
        .expect("timed out waiting for in-flight HTTPS response")
        .unwrap()
        .expect("in-flight HTTPS request must complete cleanly during graceful shutdown");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "drained-ok");

    tokio::time::timeout(Duration::from_secs(2), srv_handle).await.expect("timed out waiting for HTTPS server to exit after draining").unwrap().unwrap();
}

#[tokio::test]
async fn https_graceful_shutdown_enforces_bounded_drain_deadline_on_stalled_connection() {
    let certs = generate_ephemeral_certs("shutdown-deadline");
    let tls_cfg = ServerTlsConfig {
        cert_file: certs.server_cert.to_string_lossy().into_owned(),
        key_file: certs.server_key.to_string_lossy().into_owned(),
        client_ca_file: None,
        require_client_cert: false,
        reload_interval: None,
    };

    let (entered_tx, entered_rx) = oneshot::channel::<()>();
    let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));

    let router = Router::new().route(
        "/hang",
        get({
            let entered_tx = Arc::clone(&entered_tx);
            move || {
                let entered_tx = Arc::clone(&entered_tx);
                async move {
                    let tx = entered_tx.lock().unwrap().take();
                    if let Some(tx) = tx {
                        let _ = tx.send(());
                    }
                    std::future::pending::<()>().await;
                    StatusCode::OK
                }
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let drain_timeout = Duration::from_millis(200);
    let srv_handle = tokio::spawn(async move {
        serve_tls_with_reload_and_drain_timeout(
            listener,
            router,
            &tls_cfg,
            None,
            None,
            async {
                let _ = shutdown_rx.await;
            },
            drain_timeout,
        )
        .await
    });

    let client = build_reqwest_client_with_mtls(Some(certs.ca_cert.to_str().unwrap()), None, None, 10).unwrap();
    let req_handle = tokio::spawn(async move { client.get(format!("https://127.0.0.1:{}/hang", addr.port())).send().await });

    tokio::time::timeout(Duration::from_secs(2), entered_rx).await.expect("timed out waiting for handler entry").unwrap();

    let started = Instant::now();
    let _ = shutdown_tx.send(());

    tokio::time::timeout(Duration::from_secs(2), srv_handle).await.expect("HTTPS server must return promptly once drain deadline expires").unwrap().unwrap();
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(150), "expected server to wait for drain deadline (~200ms), exited too early in {elapsed:?}");
    assert!(elapsed < Duration::from_secs(2), "expected server to exit promptly after drain deadline, took {elapsed:?}");

    let req_res =
        tokio::time::timeout(Duration::from_secs(2), req_handle).await.expect("stalled client request should terminate once server aborts connection").unwrap();
    assert!(req_res.is_err(), "expected stalled HTTPS request to fail once server aborted connection after drain deadline");
}
