//! End-to-end HTTP/2 gRPC loopback integration tests for `seriesgate-storeapi`
//! (both plaintext h2c and end-to-end TLS/mTLS HTTP/2 with ALPN `h2` and `X25519MLKEM768`).

use std::convert::Infallible;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use bytes::{Bytes, BytesMut};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, header};
use http_body_util::{BodyExt, Full};
use hyper::body::{Frame, Incoming};
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use prost::Message;
use rustls::{NamedGroup, ProtocolVersion};
use rustls_pki_types::ServerName;
use seriesgate_core::{Config, ServerTlsConfig};
use seriesgate_identity::tls::{build_rustls_client_config_with_mtls, build_rustls_server_config_with_alpn, extract_peer_identity};
use seriesgate_storeapi::grpc::{GrpcFrameBuffer, decode_unary_grpc, encode_grpc_frame};
use seriesgate_storeapi::proto::{
    Label, LabelNamesRequest, LabelNamesResponse, LabelValuesRequest, LabelValuesResponse, Series, SeriesBatch, SeriesResponse, series_response,
};
use seriesgate_storeapi::{StoreConnector, serve_store_filter, serve_store_filter_with_reload_and_drain_timeout};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::{TlsAcceptor, TlsConnector};

async fn handle_mock_thanos_store_request(req: Request<Incoming>) -> Result<Response<TwoFrameBody>, Infallible> {
    let path = req.uri().path().to_owned();
    let body = req.into_body().collect().await.unwrap().to_bytes();

    let resp_bytes = match path.as_str() {
        "/thanos.info.Info/Info" => Bytes::from_static(&[0, 0, 0, 0, 0]),
        "/thanos.Store/Series" => {
            let mut out = BytesMut::new();
            // Frame 1: allowed prod/billing series (single)
            out.extend_from_slice(&encode_grpc_frame(&SeriesResponse {
                result: Some(series_response::Result::Series(Series {
                    labels: vec![
                        Label { name: "__name__".into(), value: "http_requests_total".into() },
                        Label { name: "env".into(), value: "prod".into() },
                        Label { name: "app".into(), value: "billing".into() },
                    ],
                    chunks: vec![vec![0xDE, 0xAD, 0xBE, 0xEF]],
                })),
            }));
            // Frame 2: cross-dimensional forbidden series (prod/payments) -> MUST BE DROPPED!
            out.extend_from_slice(&encode_grpc_frame(&SeriesResponse {
                result: Some(series_response::Result::Series(Series {
                    labels: vec![
                        Label { name: "__name__".into(), value: "http_requests_total".into() },
                        Label { name: "env".into(), value: "prod".into() },
                        Label { name: "app".into(), value: "payments".into() },
                    ],
                    chunks: vec![vec![0x01]],
                })),
            }));
            // Frame 3: batched mixed series (dev/payments allowed + dev/billing denied)
            out.extend_from_slice(&encode_grpc_frame(&SeriesResponse {
                result: Some(series_response::Result::Batch(SeriesBatch {
                    series: vec![
                        Series {
                            labels: vec![
                                Label { name: "__name__".into(), value: "http_requests_total".into() },
                                Label { name: "env".into(), value: "dev".into() },
                                Label { name: "app".into(), value: "payments".into() },
                            ],
                            chunks: vec![vec![0xCA, 0xFE]],
                        },
                        Series {
                            labels: vec![
                                Label { name: "__name__".into(), value: "http_requests_total".into() },
                                Label { name: "env".into(), value: "dev".into() },
                                Label { name: "app".into(), value: "billing".into() },
                            ],
                            chunks: vec![vec![0x02]],
                        },
                    ],
                })),
            }));
            // Frame 4: warning frame passes through
            out.extend_from_slice(&encode_grpc_frame(&SeriesResponse { result: Some(series_response::Result::Warning("partial-store".into())) }));
            out.freeze()
        }
        "/thanos.Store/LabelNames" => {
            let req_msg: LabelNamesRequest = decode_unary_grpc(&body).unwrap();
            let has_billing = req_msg.matchers.iter().any(|m| m.name == "app" && m.value == "billing");
            let has_payments = req_msg.matchers.iter().any(|m| m.name == "app" && m.value == "payments");
            let mut names = vec!["__name__".to_owned(), "env".to_owned()];
            if has_billing {
                names.push("billing_tier".to_owned());
            }
            if has_payments {
                names.push("payment_rail".to_owned());
            }
            encode_grpc_frame(&LabelNamesResponse { names, warnings: vec![], hints: None })
        }
        "/thanos.Store/LabelValues" => {
            let req_msg: LabelValuesRequest = decode_unary_grpc(&body).unwrap();
            let has_billing = req_msg.matchers.iter().any(|m| m.name == "app" && m.value == "billing");
            let has_payments = req_msg.matchers.iter().any(|m| m.name == "app" && m.value == "payments");
            let mut values = Vec::new();
            if req_msg.label == "app" {
                if has_billing {
                    values.push("billing".to_owned());
                }
                if has_payments {
                    values.push("payments".to_owned());
                }
            }
            encode_grpc_frame(&LabelValuesResponse { values, warnings: vec![], hints: None })
        }
        _ => Bytes::new(),
    };

    let mut trailers = HeaderMap::new();
    trailers.insert(HeaderName::from_static("grpc-status"), HeaderValue::from_static("0"));
    let body = TwoFrameBody { data: Some(resp_bytes), trailers: Some(trailers) };
    Ok(Response::builder().status(StatusCode::OK).header(header::CONTENT_TYPE, "application/grpc").body(body).unwrap())
}

async fn spawn_mock_thanos_store() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(handle_mock_thanos_store_request);
                let _ = http2::Builder::new(TokioExecutor::new()).serve_connection(io, svc).await;
            });
        }
    });

    format!("http://{addr}")
}

struct TwoFrameBody {
    data: Option<Bytes>,
    trailers: Option<HeaderMap>,
}

impl hyper::body::Body for TwoFrameBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(mut self: std::pin::Pin<&mut Self>, _cx: &mut std::task::Context<'_>) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(d) = self.data.take() {
            return std::task::Poll::Ready(Some(Ok(Frame::data(d))));
        }
        if let Some(t) = self.trailers.take() {
            return std::task::Poll::Ready(Some(Ok(Frame::trailers(t))));
        }
        std::task::Poll::Ready(None)
    }
}

#[tokio::test]
async fn filters_multi_dimensional_dnf_series_and_merges_label_metadata_over_http2_grpc() {
    let upstream_url = spawn_mock_thanos_store().await;

    let toml = format!(
        r#"
[pools.operational]
url = "http://127.0.0.1:19999"

[store_filter]
enabled = true
listen = "127.0.0.1:0"
upstream_url = "{upstream_url}"

[[policies]]
name = "prod-billing"
groups = ["cn=billing,ou=groups,dc=example,dc=org"]
allow = [{{ env = "prod", app = "billing" }}]

[[policies]]
name = "dev-payments"
groups = ["cn=payments,ou=groups,dc=example,dc=org"]
allow = [{{ env = "dev", app = "payments" }}]
"#
    );

    let cfg = Config::from_toml_str(&toml).unwrap();
    let sf = cfg.store_filter.clone().unwrap();
    let cfg_swap = Arc::new(ArcSwap::from_pointee(cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        serve_store_filter(listener, cfg_swap, sf, async {
            let _ = rx.await;
        })
        .await
    });

    let client = Client::builder(TokioExecutor::new()).http2_only(true).build_http::<Full<Bytes>>();
    let groups_hdr = "cn=billing,ou=groups,dc=example,dc=org;cn=payments,ou=groups,dc=example,dc=org";

    // 1. Multi-dimensional DNF Series filtering (zero cross-dimensional leakage + chunks preserved!)
    let series_req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{proxy_addr}/thanos.Store/Series").parse::<Uri>().unwrap())
        .header(header::CONTENT_TYPE, "application/grpc")
        .header("x-seriesgate-groups", groups_hdr)
        .body(Full::new(Bytes::from_static(&[0, 0, 0, 0, 0])))
        .unwrap();
    let resp = client.request(series_req).await.unwrap();
    let collected = resp.into_body().collect().await.unwrap();
    assert_eq!(collected.trailers().and_then(|t| t.get("grpc-status")).and_then(|v| v.to_str().ok()), Some("0"));

    let mut fb = GrpcFrameBuffer::default();
    fb.push(&collected.to_bytes());
    let mut kept_series = Vec::new();
    let mut warnings = Vec::new();
    while let Some(payload) = fb.next_frame().unwrap() {
        let msg = SeriesResponse::decode(payload).unwrap();
        match msg.result.unwrap() {
            series_response::Result::Series(s) => kept_series.push(s),
            series_response::Result::Batch(b) => kept_series.extend(b.series),
            series_response::Result::Warning(w) => warnings.push(w),
            series_response::Result::Hints(_) => {}
        }
    }
    assert_eq!(kept_series.len(), 2, "expected exact 2 allowed series (prod/billing & dev/payments)");
    assert_eq!(kept_series[0].chunks, vec![vec![0xDE, 0xAD, 0xBE, 0xEF]]);
    assert_eq!(kept_series[1].chunks, vec![vec![0xCA, 0xFE]]);
    assert_eq!(warnings, vec!["partial-store"]);

    // 2. LabelNames fans out across both DNF clauses and merges exact union
    let ln_req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{proxy_addr}/thanos.Store/LabelNames").parse::<Uri>().unwrap())
        .header(header::CONTENT_TYPE, "application/grpc")
        .header("x-seriesgate-groups", groups_hdr)
        .body(Full::new(encode_grpc_frame(&LabelNamesRequest::default())))
        .unwrap();
    let ln_resp = client.request(ln_req).await.unwrap().into_body().collect().await.unwrap();
    let ln: LabelNamesResponse = decode_unary_grpc(&ln_resp.to_bytes()).unwrap();
    assert_eq!(ln.names, vec!["__name__", "billing_tier", "env", "payment_rail"]);

    // 3. LabelValues fans out across both DNF clauses
    let lv_req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{proxy_addr}/thanos.Store/LabelValues").parse::<Uri>().unwrap())
        .header(header::CONTENT_TYPE, "application/grpc")
        .header("x-seriesgate-groups", groups_hdr)
        .body(Full::new(encode_grpc_frame(&LabelValuesRequest { label: "app".into(), ..Default::default() })))
        .unwrap();
    let lv_resp = client.request(lv_req).await.unwrap().into_body().collect().await.unwrap();
    let lv: LabelValuesResponse = decode_unary_grpc(&lv_resp.to_bytes()).unwrap();
    assert_eq!(lv.values, vec!["billing", "payments"]);

    // 4. Missing caller metadata fails closed with gRPC PERMISSION_DENIED (status 7)
    let unauth_req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{proxy_addr}/thanos.Store/Series").parse::<Uri>().unwrap())
        .header(header::CONTENT_TYPE, "application/grpc")
        .body(Full::new(Bytes::from_static(&[0, 0, 0, 0, 0])))
        .unwrap();
    let unauth_resp = client.request(unauth_req).await.unwrap().into_body().collect().await.unwrap();
    assert_eq!(unauth_resp.trailers().and_then(|t| t.get("grpc-status")).and_then(|v| v.to_str().ok()), Some("7"));

    // 5. /thanos.info.Info/Info passes through transparently
    let info_req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{proxy_addr}/thanos.info.Info/Info").parse::<Uri>().unwrap())
        .header(header::CONTENT_TYPE, "application/grpc")
        .body(Full::new(Bytes::from_static(&[0, 0, 0, 0, 0])))
        .unwrap();
    let info_resp = client.request(info_req).await.unwrap().into_body().collect().await.unwrap();
    assert_eq!(info_resp.trailers().and_then(|t| t.get("grpc-status")).and_then(|v| v.to_str().ok()), Some("0"));

    let _ = tx.send(());
    srv.await.unwrap().unwrap();
}

struct TempStoreCerts {
    dir: PathBuf,
    ca_cert: PathBuf,
    upstream_cert: PathBuf,
    upstream_key: PathBuf,
    filter_cert: PathBuf,
    filter_key: PathBuf,
    client_cert: PathBuf,
    client_key: PathBuf,
}

impl Drop for TempStoreCerts {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn run_openssl(args: &[&str], dir: &Path) {
    let output = Command::new("openssl").args(args).current_dir(dir).output().expect("openssl CLI must be installed for StoreAPI TLS integration tests");
    assert!(
        output.status.success(),
        "openssl {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn generate_store_certs(tag: &str) -> TempStoreCerts {
    let dir = std::env::temp_dir().join(format!("seriesgate-storeapi-tls-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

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
            "/CN=Seriesgate StoreAPI Test CA",
        ],
        &dir,
    );

    let issue_cert = |prefix: &str, subj: &str, ext_contents: &str| -> (PathBuf, PathBuf) {
        let ext = dir.join(format!("{prefix}.ext"));
        fs::write(&ext, ext_contents).unwrap();
        let key = dir.join(format!("{prefix}.key"));
        let csr = dir.join(format!("{prefix}.csr"));
        let crt = dir.join(format!("{prefix}.crt"));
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
                subj,
            ],
            &dir,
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
                ext.to_str().unwrap(),
            ],
            &dir,
        );
        (crt, key)
    };

    let (upstream_cert, upstream_key) = issue_cert(
        "upstream",
        "/CN=thanos-store.example.internal",
        "subjectAltName=DNS:thanos-store.example.internal,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n",
    );
    let (filter_cert, filter_key) = issue_cert("filter", "/CN=localhost", "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n");
    let (client_cert, client_key) = issue_cert("client", "/CN=seriesgate-store-client", "extendedKeyUsage=clientAuth\n");

    TempStoreCerts { ca_cert: dir.join("ca.crt"), upstream_cert, upstream_key, filter_cert, filter_key, client_cert, client_key, dir }
}

#[derive(Debug, Clone)]
struct UpstreamTlsObservation {
    protocol: Option<ProtocolVersion>,
    alpn: Option<Vec<u8>>,
    kx_group: Option<NamedGroup>,
    client_cn: Option<String>,
}

async fn spawn_mock_thanos_store_tls(tls_cfg: ServerTlsConfig) -> (String, Arc<Mutex<Vec<UpstreamTlsObservation>>>) {
    let server_cfg = build_rustls_server_config_with_alpn(&tls_cfg, vec![b"h2".to_vec()]).unwrap();
    let acceptor = TlsAcceptor::from(server_cfg);
    let observations: Arc<Mutex<Vec<UpstreamTlsObservation>>> = Arc::new(Mutex::new(Vec::new()));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let obs = Arc::clone(&observations);

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { break };
            let acceptor = acceptor.clone();
            let obs = Arc::clone(&obs);
            tokio::spawn(async move {
                let Ok(tls_stream) = acceptor.accept(stream).await else { return };
                {
                    let (_, conn) = tls_stream.get_ref();
                    obs.lock().unwrap().push(UpstreamTlsObservation {
                        protocol: conn.protocol_version(),
                        alpn: conn.alpn_protocol().map(|p| p.to_vec()),
                        kx_group: conn.negotiated_key_exchange_group().map(|g| g.name()),
                        client_cn: extract_peer_identity(conn.peer_certificates()).and_then(|id| id.common_name),
                    });
                }
                let io = TokioIo::new(tls_stream);
                let svc = service_fn(handle_mock_thanos_store_request);
                let _ = http2::Builder::new(TokioExecutor::new()).serve_connection(io, svc).await;
            });
        }
    });

    (format!("https://{addr}"), observations)
}

#[tokio::test]
async fn filters_multi_dimensional_dnf_over_end_to_end_tls_mtls_http2() {
    let certs = generate_store_certs("e2e");

    let upstream_tls_server_cfg = ServerTlsConfig {
        cert_file: certs.upstream_cert.to_string_lossy().into_owned(),
        key_file: certs.upstream_key.to_string_lossy().into_owned(),
        client_ca_file: Some(certs.ca_cert.to_string_lossy().into_owned()),
        require_client_cert: true,
        reload_interval: None,
    };
    let (upstream_url, upstream_obs) = spawn_mock_thanos_store_tls(upstream_tls_server_cfg).await;

    let toml = format!(
        r#"
[pools.operational]
url = "http://127.0.0.1:19999"

[store_filter]
enabled = true
listen = "127.0.0.1:0"
upstream_url = "{upstream_url}"

[store_filter.tls]
cert_file = "{filter_cert}"
key_file = "{filter_key}"
client_ca_file = "{ca_cert}"
require_client_cert = true
reload_interval = "100ms"

[store_filter.upstream_tls]
ca_file = "{ca_cert}"
client_cert_file = "{client_cert}"
client_key_file = "{client_key}"
server_name = "thanos-store.example.internal"

[[policies]]
name = "prod-billing"
groups = ["cn=billing,ou=groups,dc=example,dc=org"]
allow = [{{ env = "prod", app = "billing" }}]

[[policies]]
name = "dev-payments"
groups = ["cn=payments,ou=groups,dc=example,dc=org"]
allow = [{{ env = "dev", app = "payments" }}]
"#,
        filter_cert = certs.filter_cert.display(),
        filter_key = certs.filter_key.display(),
        ca_cert = certs.ca_cert.display(),
        client_cert = certs.client_cert.display(),
        client_key = certs.client_key.display(),
    );

    let cfg = Config::from_toml_str(&toml).unwrap();
    let sf = cfg.store_filter.clone().unwrap();
    let cfg_swap = Arc::new(ArcSwap::from_pointee(cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        serve_store_filter(listener, cfg_swap, sf, async {
            let _ = rx.await;
        })
        .await
    });

    // 1. Verify inbound StoreAPI listener negotiates TLS 1.3 + ALPN h2 + X25519MLKEM768.
    let mtls_client_cfg = build_rustls_client_config_with_mtls(
        Some(certs.ca_cert.to_str().unwrap()),
        Some(certs.client_cert.to_str().unwrap()),
        Some(certs.client_key.to_str().unwrap()),
        vec![b"h2".to_vec()],
    )
    .unwrap();
    {
        let connector = TlsConnector::from(Arc::clone(&mtls_client_cfg));
        let tcp = TcpStream::connect(proxy_addr).await.unwrap();
        let tls_stream = connector.connect(ServerName::try_from("localhost").unwrap(), tcp).await.unwrap();
        let (_, conn) = tls_stream.get_ref();
        assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(conn.alpn_protocol(), Some(b"h2".as_slice()));
        assert_eq!(conn.negotiated_key_exchange_group().map(|g| g.name()), Some(NamedGroup::X25519MLKEM768));
    }

    // 2. Client WITHOUT client cert is rejected at inbound mTLS handshake.
    {
        let no_cert_cfg = build_rustls_client_config_with_mtls(Some(certs.ca_cert.to_str().unwrap()), None, None, vec![b"h2".to_vec()]).unwrap();
        let bad_connector = StoreConnector::with_tls(no_cert_cfg, Some(ServerName::try_from("localhost").unwrap()));
        let bad_client = Client::builder(TokioExecutor::new()).http2_only(true).build::<_, Full<Bytes>>(bad_connector);
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("https://{proxy_addr}/thanos.info.Info/Info").parse::<Uri>().unwrap())
            .header(header::CONTENT_TYPE, "application/grpc")
            .body(Full::new(Bytes::from_static(&[0, 0, 0, 0, 0])))
            .unwrap();
        assert!(bad_client.request(req).await.is_err(), "expected inbound mTLS rejection without client certificate");
    }

    // 3. Authenticated mTLS HTTP/2 client executes full LBAC Series + LabelNames + LabelValues over end-to-end TLS/mTLS.
    let connector = StoreConnector::with_tls(mtls_client_cfg, Some(ServerName::try_from("localhost").unwrap()));
    let client = Client::builder(TokioExecutor::new()).http2_only(true).build::<_, Full<Bytes>>(connector);
    let groups_hdr = "cn=billing,ou=groups,dc=example,dc=org;cn=payments,ou=groups,dc=example,dc=org";

    let series_req = Request::builder()
        .method(Method::POST)
        .uri(format!("https://{proxy_addr}/thanos.Store/Series").parse::<Uri>().unwrap())
        .header(header::CONTENT_TYPE, "application/grpc")
        .header("x-seriesgate-groups", groups_hdr)
        .body(Full::new(Bytes::from_static(&[0, 0, 0, 0, 0])))
        .unwrap();
    let resp = client.request(series_req).await.unwrap();
    let collected = resp.into_body().collect().await.unwrap();
    assert_eq!(collected.trailers().and_then(|t| t.get("grpc-status")).and_then(|v| v.to_str().ok()), Some("0"));

    let mut fb = GrpcFrameBuffer::default();
    fb.push(&collected.to_bytes());
    let mut kept_series = Vec::new();
    let mut warnings = Vec::new();
    while let Some(payload) = fb.next_frame().unwrap() {
        let msg = SeriesResponse::decode(payload).unwrap();
        match msg.result.unwrap() {
            series_response::Result::Series(s) => kept_series.push(s),
            series_response::Result::Batch(b) => kept_series.extend(b.series),
            series_response::Result::Warning(w) => warnings.push(w),
            series_response::Result::Hints(_) => {}
        }
    }
    assert_eq!(kept_series.len(), 2, "expected exact 2 allowed series over TLS/mTLS HTTP/2");
    assert_eq!(kept_series[0].chunks, vec![vec![0xDE, 0xAD, 0xBE, 0xEF]]);
    assert_eq!(kept_series[1].chunks, vec![vec![0xCA, 0xFE]]);
    assert_eq!(warnings, vec!["partial-store"]);

    let ln_req = Request::builder()
        .method(Method::POST)
        .uri(format!("https://{proxy_addr}/thanos.Store/LabelNames").parse::<Uri>().unwrap())
        .header(header::CONTENT_TYPE, "application/grpc")
        .header("x-seriesgate-groups", groups_hdr)
        .body(Full::new(encode_grpc_frame(&LabelNamesRequest::default())))
        .unwrap();
    let ln_resp = client.request(ln_req).await.unwrap().into_body().collect().await.unwrap();
    let ln: LabelNamesResponse = decode_unary_grpc(&ln_resp.to_bytes()).unwrap();
    assert_eq!(ln.names, vec!["__name__", "billing_tier", "env", "payment_rail"]);

    let lv_req = Request::builder()
        .method(Method::POST)
        .uri(format!("https://{proxy_addr}/thanos.Store/LabelValues").parse::<Uri>().unwrap())
        .header(header::CONTENT_TYPE, "application/grpc")
        .header("x-seriesgate-groups", groups_hdr)
        .body(Full::new(encode_grpc_frame(&LabelValuesRequest { label: "app".into(), ..Default::default() })))
        .unwrap();
    let lv_resp = client.request(lv_req).await.unwrap().into_body().collect().await.unwrap();
    let lv: LabelValuesResponse = decode_unary_grpc(&lv_resp.to_bytes()).unwrap();
    assert_eq!(lv.values, vec!["billing", "payments"]);

    // 4. Verify upstream Thanos Store observed TLS 1.3 + ALPN h2 + X25519MLKEM768 + verified mTLS client CN!
    let obs = upstream_obs.lock().unwrap().clone();
    assert!(!obs.is_empty(), "expected upstream TLS connection observation");
    for item in &obs {
        assert_eq!(item.protocol, Some(ProtocolVersion::TLSv1_3));
        assert_eq!(item.alpn.as_deref(), Some(b"h2".as_slice()));
        assert_eq!(item.kx_group, Some(NamedGroup::X25519MLKEM768));
        assert_eq!(item.client_cn.as_deref(), Some("seriesgate-store-client"));
    }

    let _ = tx.send(());
    srv.await.unwrap().unwrap();
}

struct MpscFrameBody {
    rx: mpsc::Receiver<Frame<Bytes>>,
}

impl hyper::body::Body for MpscFrameBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            std::task::Poll::Ready(Some(frame)) => std::task::Poll::Ready(Some(Ok(frame))),
            std::task::Poll::Ready(None) => std::task::Poll::Ready(None),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

fn allowed_series_frame(chunk: Vec<u8>) -> Bytes {
    encode_grpc_frame(&SeriesResponse {
        result: Some(series_response::Result::Series(Series {
            labels: vec![
                Label { name: "__name__".into(), value: "http_requests_total".into() },
                Label { name: "env".into(), value: "prod".into() },
                Label { name: "app".into(), value: "billing".into() },
            ],
            chunks: vec![chunk],
        })),
    })
}

async fn spawn_controlled_streaming_thanos_store(release: Option<oneshot::Receiver<()>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let release = Arc::new(Mutex::new(release));

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { break };
            let release = Arc::clone(&release);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let release = Arc::clone(&release);
                    async move {
                        let _ = req.into_body().collect().await;
                        let (tx, rx) = mpsc::channel(8);
                        let release_rx = release.lock().unwrap().take();
                        tokio::spawn(async move {
                            // Emit first gRPC Series frame immediately so the client observes an open stream.
                            if tx.send(Frame::data(allowed_series_frame(vec![0x11, 0x22]))).await.is_err() {
                                return;
                            }
                            if let Some(rx) = release_rx {
                                let _ = rx.await;
                                if tx.send(Frame::data(allowed_series_frame(vec![0x33, 0x44]))).await.is_err() {
                                    return;
                                }
                                let mut trailers = HeaderMap::new();
                                trailers.insert(HeaderName::from_static("grpc-status"), HeaderValue::from_static("0"));
                                let _ = tx.send(Frame::trailers(trailers)).await;
                            } else {
                                // Stall until the proxy aborts the connection and drops the stream receiver.
                                tx.closed().await;
                            }
                        });
                        Ok::<_, Infallible>(
                            Response::builder().status(StatusCode::OK).header(header::CONTENT_TYPE, "application/grpc").body(MpscFrameBody { rx }).unwrap(),
                        )
                    }
                });
                let _ = http2::Builder::new(TokioExecutor::new()).serve_connection(io, svc).await;
            });
        }
    });

    format!("http://{addr}")
}

fn build_storeapi_shutdown_config(upstream_url: &str, inbound_tls: Option<&TempStoreCerts>) -> Config {
    let tls_block = if let Some(certs) = inbound_tls {
        format!(
            r#"
[store_filter.tls]
cert_file = "{}"
key_file = "{}"
"#,
            certs.filter_cert.display(),
            certs.filter_key.display(),
        )
    } else {
        String::new()
    };

    let toml = format!(
        r#"
[pools.operational]
url = "http://127.0.0.1:19999"

[store_filter]
enabled = true
listen = "127.0.0.1:0"
upstream_url = "{upstream_url}"
{tls_block}

[[policies]]
name = "prod-billing"
groups = ["cn=billing,ou=groups,dc=example,dc=org"]
allow = [{{ env = "prod", app = "billing" }}]
"#
    );

    Config::from_toml_str(&toml).unwrap()
}

fn build_storeapi_test_client(inbound_tls: Option<&TempStoreCerts>) -> Client<StoreConnector, Full<Bytes>> {
    let connector = if let Some(certs) = inbound_tls {
        let client_cfg = build_rustls_client_config_with_mtls(Some(certs.ca_cert.to_str().unwrap()), None, None, vec![b"h2".to_vec()]).unwrap();
        StoreConnector::with_tls(client_cfg, Some(ServerName::try_from("localhost").unwrap()))
    } else {
        StoreConnector::plaintext()
    };
    Client::builder(TokioExecutor::new()).http2_only(true).build::<_, Full<Bytes>>(connector)
}

async fn assert_storeapi_drains_in_flight_stream(use_tls: bool) {
    let certs = use_tls.then(|| generate_store_certs("shutdown-drain"));
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let upstream_url = spawn_controlled_streaming_thanos_store(Some(release_rx)).await;

    let cfg = build_storeapi_shutdown_config(&upstream_url, certs.as_ref());
    let sf = cfg.store_filter.clone().unwrap();
    let cfg_swap = Arc::new(ArcSwap::from_pointee(cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        serve_store_filter_with_reload_and_drain_timeout(
            listener,
            cfg_swap,
            sf,
            None,
            None,
            async {
                let _ = shutdown_rx.await;
            },
            Duration::from_secs(5),
        )
        .await
    });

    let client = build_storeapi_test_client(certs.as_ref());
    let scheme = if use_tls { "https" } else { "http" };
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("{scheme}://{proxy_addr}/thanos.Store/Series").parse::<Uri>().unwrap())
        .header(header::CONTENT_TYPE, "application/grpc")
        .header("x-seriesgate-groups", "cn=billing,ou=groups,dc=example,dc=org")
        .body(Full::new(Bytes::from_static(&[0, 0, 0, 0, 0])))
        .unwrap();

    let mut resp = tokio::time::timeout(Duration::from_secs(2), client.request(req)).await.expect("timed out starting StoreAPI Series stream").unwrap();
    let mut fb = GrpcFrameBuffer::default();
    let mut kept_chunks: Vec<Vec<u8>> = Vec::new();
    let mut grpc_status: Option<String> = None;

    // Wait until Frame 1 arrives so we know the HTTP/2 gRPC stream is actively open and mid-flight.
    tokio::time::timeout(Duration::from_secs(2), async {
        while kept_chunks.is_empty() {
            let frame = resp.body_mut().frame().await.expect("stream ended before first frame").unwrap();
            if let Some(data) = frame.data_ref() {
                fb.push(data);
                while let Some(payload) = fb.next_frame().unwrap() {
                    let msg = SeriesResponse::decode(payload).unwrap();
                    if let Some(series_response::Result::Series(s)) = msg.result {
                        kept_chunks.extend(s.chunks);
                    }
                }
            }
        }
    })
    .await
    .expect("timed out waiting for first gRPC Series frame");
    assert_eq!(kept_chunks, vec![vec![0x11, 0x22]]);

    // Trigger graceful shutdown while the HTTP/2 stream is still open.
    let _ = shutdown_tx.send(());
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!srv.is_finished(), "StoreAPI server must wait for active HTTP/2 stream to finish draining");
    assert!(TcpStream::connect(proxy_addr).await.is_err(), "StoreAPI listener should stop accepting new connections once shutdown begins");

    // Release the second frame + trailers from upstream and verify the client receives the full stream.
    let _ = release_tx.send(());
    tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(frame_res) = resp.body_mut().frame().await {
            let frame = frame_res.expect("in-flight HTTP/2 gRPC stream must complete cleanly during graceful shutdown");
            if let Some(data) = frame.data_ref() {
                fb.push(data);
                while let Some(payload) = fb.next_frame().unwrap() {
                    let msg = SeriesResponse::decode(payload).unwrap();
                    if let Some(series_response::Result::Series(s)) = msg.result {
                        kept_chunks.extend(s.chunks);
                    }
                }
            } else if let Some(tr) = frame.trailers_ref() {
                grpc_status = tr.get("grpc-status").and_then(|v| v.to_str().ok()).map(str::to_owned);
            }
        }
    })
    .await
    .expect("timed out draining remaining gRPC frames");

    assert_eq!(kept_chunks, vec![vec![0x11, 0x22], vec![0x33, 0x44]]);
    assert_eq!(grpc_status.as_deref(), Some("0"));

    tokio::time::timeout(Duration::from_secs(2), srv).await.expect("StoreAPI server should exit promptly once active stream drains").unwrap().unwrap();
}

async fn assert_storeapi_enforces_drain_deadline(use_tls: bool) {
    let certs = use_tls.then(|| generate_store_certs("shutdown-deadline"));
    let upstream_url = spawn_controlled_streaming_thanos_store(None).await;

    let cfg = build_storeapi_shutdown_config(&upstream_url, certs.as_ref());
    let sf = cfg.store_filter.clone().unwrap();
    let cfg_swap = Arc::new(ArcSwap::from_pointee(cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let drain_timeout = Duration::from_millis(200);
    let srv = tokio::spawn(async move {
        serve_store_filter_with_reload_and_drain_timeout(
            listener,
            cfg_swap,
            sf,
            None,
            None,
            async {
                let _ = shutdown_rx.await;
            },
            drain_timeout,
        )
        .await
    });

    let client = build_storeapi_test_client(certs.as_ref());
    let scheme = if use_tls { "https" } else { "http" };
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("{scheme}://{proxy_addr}/thanos.Store/Series").parse::<Uri>().unwrap())
        .header(header::CONTENT_TYPE, "application/grpc")
        .header("x-seriesgate-groups", "cn=billing,ou=groups,dc=example,dc=org")
        .body(Full::new(Bytes::from_static(&[0, 0, 0, 0, 0])))
        .unwrap();

    let mut resp = tokio::time::timeout(Duration::from_secs(2), client.request(req)).await.expect("timed out starting StoreAPI Series stream").unwrap();
    let mut fb = GrpcFrameBuffer::default();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let frame = resp.body_mut().frame().await.expect("stream ended before first frame").unwrap();
            if let Some(data) = frame.data_ref() {
                fb.push(data);
                if fb.next_frame().unwrap().is_some() {
                    break;
                }
            }
        }
    })
    .await
    .expect("timed out waiting for first gRPC Series frame");

    let started = Instant::now();
    let _ = shutdown_tx.send(());

    tokio::time::timeout(Duration::from_secs(2), srv).await.expect("StoreAPI server must return promptly once drain deadline expires").unwrap().unwrap();
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(150), "expected StoreAPI server to wait for drain deadline (~200ms), exited too early in {elapsed:?}");
    assert!(elapsed < Duration::from_secs(2), "expected StoreAPI server to exit promptly after drain deadline, took {elapsed:?}");

    // The stalled stream must terminate without clean gRPC trailers once the connection is aborted.
    let tail_res =
        tokio::time::timeout(Duration::from_secs(2), resp.body_mut().frame()).await.expect("stalled gRPC stream should terminate after server abort");
    assert!(matches!(tail_res, Some(Err(_)) | None), "expected stalled gRPC stream to error or close cleanly without completion trailers, got: {tail_res:?}");
}

#[tokio::test]
async fn storeapi_graceful_shutdown_drains_in_flight_http2_stream_plaintext_and_tls() {
    assert_storeapi_drains_in_flight_stream(false).await;
    assert_storeapi_drains_in_flight_stream(true).await;
}

#[tokio::test]
async fn storeapi_graceful_shutdown_enforces_bounded_drain_deadline_plaintext_and_tls() {
    assert_storeapi_enforces_drain_deadline(false).await;
    assert_storeapi_enforces_drain_deadline(true).await;
}
