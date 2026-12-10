//! End-to-end HTTP/2 gRPC loopback integration tests for `seriesgate-storeapi`.

use std::convert::Infallible;
use std::sync::Arc;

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
use seriesgate_core::Config;
use seriesgate_storeapi::grpc::{GrpcFrameBuffer, decode_unary_grpc, encode_grpc_frame};
use seriesgate_storeapi::proto::{
    Label, LabelNamesRequest, LabelNamesResponse, LabelValuesRequest, LabelValuesResponse, Series, SeriesBatch, SeriesResponse, series_response,
};
use seriesgate_storeapi::serve_store_filter;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

async fn spawn_mock_thanos_store() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(|req: Request<Incoming>| async move {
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
                            out.extend_from_slice(&encode_grpc_frame(&SeriesResponse {
                                result: Some(series_response::Result::Warning("partial-store".into())),
                            }));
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
                    Ok::<_, Infallible>(Response::builder().status(StatusCode::OK).header(header::CONTENT_TYPE, "application/grpc").body(body).unwrap())
                });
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
