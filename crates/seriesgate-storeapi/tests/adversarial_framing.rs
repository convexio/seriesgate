//! Adversarial framing and malformed-protobuf robustness tests for `seriesgate-storeapi`.
//!
//! Verifies graceful gRPC error handling with zero panics under truncated frames,
//! invalid varints, oversized frame headers, compressed frames, unknown wire tags,
//! and empty label sets.

use std::convert::Infallible;
use std::sync::Arc;

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, header};
use http_body_util::{BodyExt, Full};
use hyper::body::{Frame, Incoming};
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use prost::Message;
use seriesgate_core::{Config, ConjunctiveClause, DnfPolicy, LabelMatcher};
use seriesgate_storeapi::filter::filter_series_response;
use seriesgate_storeapi::grpc::{GrpcFrameBuffer, MAX_GRPC_FRAME_BYTES, decode_unary_grpc, encode_grpc_frame};
use seriesgate_storeapi::proto::{LabelNamesRequest, LabelValuesRequest, Series, SeriesBatch, SeriesResponse, series_response};
use seriesgate_storeapi::serve_store_filter;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

#[test]
fn frame_buffer_handles_truncation_compression_and_oversized_limits_gracefully() {
    // 1. Truncated headers (0..5 bytes) never panic and wait for more data.
    for len in 0..5 {
        let mut fb = GrpcFrameBuffer::default();
        fb.push(&vec![0u8; len]);
        assert!(fb.next_frame().unwrap().is_none());
        assert_eq!(fb.has_trailing_bytes(), len > 0);
    }

    // 2. Truncated payload (header claims 100 bytes, only 10 delivered).
    let mut fb = GrpcFrameBuffer::default();
    let mut truncated = vec![0u8, 0, 0, 0, 100];
    truncated.extend_from_slice(&[0xAA; 10]);
    fb.push(&truncated);
    assert!(fb.next_frame().unwrap().is_none());
    assert!(fb.has_trailing_bytes());
    assert!(decode_unary_grpc::<LabelNamesRequest>(&truncated).is_err());

    // 3. Compressed frames rejected cleanly (both flag=1 and flag=0xFF).
    for flag in [1u8, 0x7F, 0xFF] {
        let mut fb = GrpcFrameBuffer::default();
        fb.push(&[flag, 0, 0, 0, 0]);
        let err = fb.next_frame().unwrap_err();
        assert!(err.contains("compressed"), "unexpected error: {err}");
    }

    // 4. Oversized frame limit enforcement (MAX + 1 and u32::MAX) fails immediately without huge allocation.
    for bad_len in [(MAX_GRPC_FRAME_BYTES as u32) + 1, u32::MAX] {
        let mut fb = GrpcFrameBuffer::default();
        let mut hdr = vec![0u8];
        hdr.extend_from_slice(&bad_len.to_be_bytes());
        fb.push(&hdr);
        let err = fb.next_frame().unwrap_err();
        assert!(err.contains("exceeds maximum"), "unexpected error: {err}");
    }

    // 5. Byte-by-byte trickle delivery of valid frame reassembles cleanly.
    let valid = encode_grpc_frame(&LabelNamesRequest { start: 100, end: 200, ..LabelNamesRequest::default() });
    let mut fb = GrpcFrameBuffer::default();
    let mut extracted = None;
    for byte in valid.iter() {
        fb.push(&[*byte]);
        if let Some(frame) = fb.next_frame().unwrap() {
            extracted = Some(frame);
        }
    }
    let decoded = LabelNamesRequest::decode(extracted.expect("frame should complete")).unwrap();
    assert_eq!(decoded.start, 100);
    assert_eq!(decoded.end, 200);
    assert!(!fb.has_trailing_bytes());
}

#[test]
fn malformed_protobuf_varints_and_wire_tags_never_panic() {
    let malformed_payloads: &[&[u8]] = &[
        // Unterminated 12-byte varint
        &[0x08, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80],
        // Truncated length-delimited field claiming 250 bytes
        &[0x0A, 0xFA, 0x01, 0x02, 0x03],
        // Invalid wire types (6 and 7)
        &[0x0E, 0x01, 0x02],
        &[0x0F, 0x01, 0x02],
        // Invalid UTF-8 in LabelValuesRequest.label (field 1, wire type 2)
        &[0x0A, 0x04, 0xFF, 0xFE, 0xFD, 0xFC],
        // Field 0 (invalid protobuf tag)
        &[0x00, 0x01],
        // Truncated fixed64 / fixed32
        &[0x09, 0x01, 0x02],
        &[0x0D, 0x01, 0x02],
    ];

    for payload in malformed_payloads {
        let mut frame = vec![0u8];
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(payload);

        assert!(decode_unary_grpc::<LabelNamesRequest>(&frame).is_err(), "LabelNamesRequest must reject {payload:02x?}");
        assert!(decode_unary_grpc::<LabelValuesRequest>(&frame).is_err(), "LabelValuesRequest must reject {payload:02x?}");
        let _ = SeriesResponse::decode(*payload);
    }

    // Valid unknown wire tags (e.g. future Thanos field tag 99, wire type 0 varint = 42, and tag 100 wire type 2 bytes)
    // must decode cleanly without panicking and without breaking LBAC filtering.
    let unknown_fields_payload: &[u8] = &[
        0x98, 0x06, 0x2A, // tag 99, varint 42
        0xA2, 0x06, 0x03, b'a', b'b', b'c', // tag 100, length-delimited "abc"
    ];
    let decoded = SeriesResponse::decode(unknown_fields_payload).unwrap();
    assert!(decoded.result.is_none());
}

#[test]
fn empty_label_sets_fail_closed_under_restrictive_policy_and_pass_when_unrestricted() {
    let restrictive = DnfPolicy::from_clauses(vec![ConjunctiveClause::new(vec![LabelMatcher::eq("env", "prod")]).unwrap()]).unwrap();
    let unrestricted = DnfPolicy::unrestricted();

    let empty_series = SeriesResponse { result: Some(series_response::Result::Series(Series { labels: Vec::new(), chunks: vec![vec![0xAA]] })) };
    assert!(filter_series_response(empty_series.clone(), &restrictive).unwrap().is_none(), "empty label set must fail closed");
    assert!(filter_series_response(empty_series, &unrestricted).unwrap().is_some(), "unrestricted policy allows empty label set");

    let empty_batch =
        SeriesResponse { result: Some(series_response::Result::Batch(SeriesBatch { series: vec![Series { labels: Vec::new(), chunks: vec![vec![0xBB]] }] })) };
    assert!(filter_series_response(empty_batch, &restrictive).unwrap().is_none(), "batch of empty label sets must fail closed");
}

struct RawBody {
    data: Option<Bytes>,
    trailers: Option<HeaderMap>,
}

impl hyper::body::Body for RawBody {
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

async fn handle_adversarial_upstream(req: Request<Incoming>) -> Result<Response<RawBody>, Infallible> {
    let body = req.into_body().collect().await.unwrap().to_bytes();
    // Test mode selected via first byte of request payload.
    let resp_bytes = match body.first().copied() {
        Some(0x01) => {
            // Truncated gRPC frame (claims 50 bytes, sends only 4)
            Bytes::from_static(&[0, 0, 0, 0, 50, 1, 2, 3, 4])
        }
        Some(0x02) => {
            // Invalid protobuf payload inside valid gRPC frame
            Bytes::from_static(&[0, 0, 0, 0, 5, 0x0A, 0xFA, 0x01, 0x02, 0x03])
        }
        Some(0x03) => {
            // Oversized gRPC frame header (u32::MAX)
            Bytes::from_static(&[0, 0xFF, 0xFF, 0xFF, 0xFF])
        }
        _ => encode_grpc_frame(&SeriesResponse { result: Some(series_response::Result::Warning("healthy".into())) }),
    };

    let mut trailers = HeaderMap::new();
    trailers.insert(HeaderName::from_static("grpc-status"), HeaderValue::from_static("0"));
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/grpc")
        .body(RawBody { data: Some(resp_bytes), trailers: Some(trailers) })
        .unwrap())
}

#[tokio::test]
async fn server_returns_clean_grpc_errors_on_malformed_client_and_upstream_frames() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = upstream_listener.accept().await else { break };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let _ = http2::Builder::new(TokioExecutor::new()).serve_connection(io, service_fn(handle_adversarial_upstream)).await;
            });
        }
    });

    let toml = format!(
        r#"
[pools.operational]
url = "http://127.0.0.1:19999"

[store_filter]
enabled = true
listen = "127.0.0.1:0"
upstream_url = "http://{upstream_addr}"

[[policies]]
name = "prod-billing"
groups = ["billing"]
allow = [{{ env = "prod", app = "billing" }}]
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

    // 1. Malformed client frames to LabelNames / LabelValues -> gRPC INVALID_ARGUMENT (code 3).
    for path in ["/thanos.Store/LabelNames", "/thanos.Store/LabelValues"] {
        for bad_body in [
            Bytes::from_static(&[0, 0, 0]),                         // truncated header
            Bytes::from_static(&[1, 0, 0, 0, 0]),                   // compressed frame
            Bytes::from_static(&[0, 0xFF, 0xFF, 0xFF, 0xFF]),       // oversized frame
            Bytes::from_static(&[0, 0, 0, 0, 4, 0x0A, 0xFA, 1, 2]), // malformed protobuf
        ] {
            let req = Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_addr}{path}").parse::<Uri>().unwrap())
                .header(header::CONTENT_TYPE, "application/grpc")
                .header("x-seriesgate-groups", "billing")
                .body(Full::new(bad_body))
                .unwrap();
            let collected = client.request(req).await.unwrap().into_body().collect().await.unwrap();
            let status = collected.trailers().and_then(|t| t.get("grpc-status")).and_then(|v| v.to_str().ok());
            assert_eq!(status, Some("3"), "expected INVALID_ARGUMENT (3) on {path}");
        }
    }

    // 2. Malformed/truncated/oversized upstream Series frames -> gRPC INTERNAL (code 13).
    for selector_byte in [0x01u8, 0x02, 0x03] {
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{proxy_addr}/thanos.Store/Series").parse::<Uri>().unwrap())
            .header(header::CONTENT_TYPE, "application/grpc")
            .header("x-seriesgate-groups", "billing")
            .body(Full::new(Bytes::from(vec![selector_byte])))
            .unwrap();
        let collected = client.request(req).await.unwrap().into_body().collect().await.unwrap();
        let status = collected.trailers().and_then(|t| t.get("grpc-status")).and_then(|v| v.to_str().ok());
        assert_eq!(status, Some("13"), "expected INTERNAL (13) for adversarial upstream mode {selector_byte}");
    }

    // 3. Server remains healthy after adversarial inputs.
    let ok_req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{proxy_addr}/thanos.Store/Series").parse::<Uri>().unwrap())
        .header(header::CONTENT_TYPE, "application/grpc")
        .header("x-seriesgate-groups", "billing")
        .body(Full::new(Bytes::from_static(&[0x00])))
        .unwrap();
    let ok_collected = client.request(ok_req).await.unwrap().into_body().collect().await.unwrap();
    assert_eq!(ok_collected.trailers().and_then(|t| t.get("grpc-status")).and_then(|v| v.to_str().ok()), Some("0"));

    let _ = tx.send(());
    srv.await.unwrap().unwrap();
}
