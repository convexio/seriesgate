//! HTTP/2 gRPC server implementing a transparent LBAC-enforcing Thanos StoreAPI filter,
//! with optional inbound and upstream TLS/mTLS (ALPN `h2`, post-quantum hybrid `X25519MLKEM768`)
//! and live inbound certificate/key/client-CA hot-reload.

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, header};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::rt::{Read, ReadBufCursor, Write};
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::rt::{TokioExecutor, TokioIo};
use prost::Message;
use rustls_pki_types::ServerName;
use seriesgate_core::{Config, DnfPolicy, StoreFilterConfig};
use seriesgate_identity::tls::{ReloadableTlsAcceptor, TlsReloadCallback, build_rustls_client_config_with_mtls};
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tower::Service;
use tracing::{debug, info, warn};

use crate::filter::{dnf_clause_to_store_matchers, filter_series_response, merge_label_names, merge_label_values};
use crate::grpc::{GrpcFrameBuffer, decode_unary_grpc, encode_grpc_frame};
use crate::proto::{LabelNamesRequest, LabelNamesResponse, LabelValuesRequest, LabelValuesResponse, SeriesResponse};

/// Error returned while initializing or running the StoreAPI gRPC LBAC filter.
#[derive(Debug, Error)]
pub enum StoreFilterError {
    #[error("store filter config invalid: {0}")]
    InvalidConfig(String),
    #[error("TCP bind failed: {0}")]
    Bind(String),
    #[error("TLS initialization failed: {0}")]
    Tls(String),
}

/// Transport stream returned by [`StoreConnector`] supporting plaintext TCP or `tokio-rustls` TLS.
pub enum StoreIo {
    Plain(TokioIo<TcpStream>),
    Tls(TokioIo<Box<tokio_rustls::client::TlsStream<TcpStream>>>),
}

impl Read for StoreIo {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: ReadBufCursor<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(io) => Pin::new(io).poll_read(cx, buf),
            Self::Tls(io) => Pin::new(io).poll_read(cx, buf),
        }
    }
}

impl Write for StoreIo {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(io) => Pin::new(io).poll_write(cx, buf),
            Self::Tls(io) => Pin::new(io).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(io) => Pin::new(io).poll_flush(cx),
            Self::Tls(io) => Pin::new(io).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(io) => Pin::new(io).poll_shutdown(cx),
            Self::Tls(io) => Pin::new(io).poll_shutdown(cx),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Plain(io) => io.is_write_vectored(),
            Self::Tls(io) => io.is_write_vectored(),
        }
    }

    fn poll_write_vectored(self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[io::IoSlice<'_>]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(io) => Pin::new(io).poll_write_vectored(cx, bufs),
            Self::Tls(io) => Pin::new(io).poll_write_vectored(cx, bufs),
        }
    }
}

impl Connection for StoreIo {
    fn connected(&self) -> Connected {
        match self {
            Self::Plain(_) => Connected::new(),
            Self::Tls(io) => {
                let mut conn = Connected::new();
                if io.inner().get_ref().1.alpn_protocol() == Some(b"h2") {
                    conn = conn.negotiated_h2();
                }
                conn
            }
        }
    }
}

#[derive(Clone)]
struct StoreTlsClient {
    connector: TlsConnector,
    server_name_override: Option<ServerName<'static>>,
}

/// HTTP/2 connector for Thanos StoreAPI supporting plaintext h2c and `tokio-rustls` TLS/mTLS (ALPN `h2`).
#[derive(Clone)]
pub struct StoreConnector {
    tls: Option<Arc<StoreTlsClient>>,
}

impl StoreConnector {
    /// Construct a plaintext HTTP/2 (h2c) connector.
    pub fn plaintext() -> Self {
        Self { tls: None }
    }

    /// Construct a TLS/mTLS HTTP/2 connector backed by `tokio-rustls`.
    pub fn with_tls(client_cfg: Arc<rustls::ClientConfig>, server_name_override: Option<ServerName<'static>>) -> Self {
        Self { tls: Some(Arc::new(StoreTlsClient { connector: TlsConnector::from(client_cfg), server_name_override })) }
    }
}

impl Service<Uri> for StoreConnector {
    type Response = StoreIo;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, dst: Uri) -> Self::Future {
        let tls = self.tls.clone();
        Box::pin(async move {
            let raw_host = dst.host().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("URI '{dst}' missing host")))?;
            let host = raw_host.trim_start_matches('[').trim_end_matches(']').to_owned();
            let port = dst.port_u16().unwrap_or(if tls.is_some() || dst.scheme_str() == Some("https") { 443 } else { 80 });

            let stream = TcpStream::connect((host.as_str(), port)).await?;
            let _ = stream.set_nodelay(true);

            if let Some(tls_client) = tls {
                let server_name = match &tls_client.server_name_override {
                    Some(sn) => sn.clone(),
                    None => ServerName::try_from(host).map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid TLS server name: {err}")))?,
                };
                let tls_stream = tls_client.connector.connect(server_name, stream).await?;
                Ok(StoreIo::Tls(TokioIo::new(Box::new(tls_stream))))
            } else {
                Ok(StoreIo::Plain(TokioIo::new(stream)))
            }
        })
    }
}

type H2Client = Client<StoreConnector, Full<Bytes>>;

/// Channel-backed HTTP/2 streaming body supporting both DATA frames and gRPC TRAILERS.
struct ChannelBody {
    rx: mpsc::Receiver<Frame<Bytes>>,
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(frame)) => Poll::Ready(Some(Ok(frame))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

fn unary_grpc_response(payload: Bytes, status: &str, message: Option<&str>) -> Response<ChannelBody> {
    let (tx, rx) = mpsc::channel(4);
    let mut trailers = HeaderMap::new();
    trailers.insert(HeaderName::from_static("grpc-status"), HeaderValue::from_str(status).unwrap_or_else(|_| HeaderValue::from_static("13")));
    if let Some(msg) = message
        && let Ok(val) = HeaderValue::from_str(msg)
    {
        trailers.insert(HeaderName::from_static("grpc-message"), val);
    }
    let _ = tx.try_send(Frame::data(payload));
    let _ = tx.try_send(Frame::trailers(trailers));
    Response::builder().status(StatusCode::OK).header(header::CONTENT_TYPE, "application/grpc").body(ChannelBody { rx }).expect("valid gRPC response")
}

fn grpc_error_response(status: &str, message: &str) -> Response<ChannelBody> {
    let (tx, rx) = mpsc::channel(2);
    let mut trailers = HeaderMap::new();
    trailers.insert(HeaderName::from_static("grpc-status"), HeaderValue::from_str(status).unwrap_or_else(|_| HeaderValue::from_static("13")));
    if let Ok(val) = HeaderValue::from_str(message) {
        trailers.insert(HeaderName::from_static("grpc-message"), val);
    }
    let _ = tx.try_send(Frame::trailers(trailers));
    Response::builder().status(StatusCode::OK).header(header::CONTENT_TYPE, "application/grpc").body(ChannelBody { rx }).expect("valid gRPC error response")
}

fn resolve_caller_dnf(cfg: &Config, sf: &StoreFilterConfig, headers: &HeaderMap) -> Result<DnfPolicy, (String, String)> {
    // 1. Alerting folder header takes precedence when explicitly provided.
    if let Some(folder) = headers.get(&sf.folder_header).and_then(|v| v.to_str().ok()).map(str::trim).filter(|s| !s.is_empty()) {
        return cfg.resolve_access_for_folder(folder).map(|a| a.dnf).map_err(|e| ("13".to_owned(), format!("policy error: {e}")));
    }

    // 2. Group headers (repeated or semicolon-delimited; never split on comma so LDAP DNs stay intact).
    let mut groups: Vec<String> = Vec::new();
    for val in headers.get_all(&sf.groups_header) {
        if let Ok(s) = val.to_str() {
            for part in s.split(';') {
                let trimmed = part.trim();
                if !trimmed.is_empty() {
                    groups.push(trimmed.to_owned());
                }
            }
        }
    }
    if !groups.is_empty() {
        return cfg.resolve_access_for_groups(&groups).map(|a| a.dnf).map_err(|e| ("13".to_owned(), format!("policy error: {e}")));
    }

    // 3. Dedicated static sidecar scope if explicitly configured.
    if !sf.static_groups.is_empty() {
        return cfg.resolve_access_for_groups(&sf.static_groups).map(|a| a.dnf).map_err(|e| ("13".to_owned(), format!("policy error: {e}")));
    }

    // Fail-closed: PERMISSION_DENIED (gRPC code 7).
    Err(("7".to_owned(), format!("missing required '{}' or '{}' gRPC metadata", sf.groups_header, sf.folder_header)))
}

async fn send_upstream_grpc(client: &H2Client, upstream_base: &str, path: &str, body: Bytes, req_headers: &HeaderMap) -> Result<Response<Incoming>, String> {
    let uri: Uri = format!("{}{}", upstream_base.trim_end_matches('/'), path).parse().map_err(|e| format!("invalid upstream URI: {e}"))?;
    let mut builder = Request::builder().method(Method::POST).uri(uri).header(header::CONTENT_TYPE, "application/grpc").header("te", "trailers");
    for h in ["traceparent", "tracestate", "thanos-tenant"] {
        if let Some(v) = req_headers.get(h) {
            builder = builder.header(h, v);
        }
    }
    let req = builder.body(Full::new(body)).map_err(|e| format!("failed building upstream gRPC request: {e}"))?;
    client.request(req).await.map_err(|e| format!("upstream StoreAPI transport error: {e}"))
}

async fn handle_grpc_request(
    req: Request<Incoming>,
    config_swap: Arc<ArcSwap<Config>>,
    sf: Arc<StoreFilterConfig>,
    client: H2Client,
) -> Result<Response<ChannelBody>, Infallible> {
    let path = req.uri().path().to_owned();
    let headers = req.headers().clone();
    let raw_body = match req.into_body().collect().await {
        Ok(b) => b.to_bytes(),
        Err(err) => return Ok(grpc_error_response("13", &format!("failed reading gRPC request body: {err}"))),
    };

    // Transparently forward Thanos StoreAPI capability discovery (`Info`) and gRPC health probes.
    if path.starts_with("/thanos.info.Info/") || path.starts_with("/grpc.health.v1.Health/") {
        return Ok(passthrough_unary(&client, &sf.upstream_url, &path, raw_body, &headers).await);
    }

    let cfg = config_swap.load();
    let dnf = match resolve_caller_dnf(&cfg, &sf, &headers) {
        Ok(d) => d,
        Err((code, msg)) => return Ok(grpc_error_response(&code, &msg)),
    };

    match path.as_str() {
        "/thanos.Store/Series" => Ok(handle_series(&client, &sf.upstream_url, raw_body, &headers, dnf).await),
        "/thanos.Store/LabelNames" => Ok(handle_label_names(&client, &sf.upstream_url, raw_body, &headers, &dnf).await),
        "/thanos.Store/LabelValues" => Ok(handle_label_values(&client, &sf.upstream_url, raw_body, &headers, &dnf).await),
        _ => Ok(grpc_error_response("12", &format!("unimplemented StoreAPI RPC: {path}"))),
    }
}

async fn passthrough_unary(client: &H2Client, upstream_base: &str, path: &str, raw_body: Bytes, headers: &HeaderMap) -> Response<ChannelBody> {
    let mut upstream = match send_upstream_grpc(client, upstream_base, path, raw_body, headers).await {
        Ok(r) => r,
        Err(err) => return grpc_error_response("14", &err),
    };
    let (tx, rx) = mpsc::channel(16);
    tokio::spawn(async move {
        let mut saw_trailers = false;
        loop {
            let frame_res = tokio::select! {
                () = tx.closed() => return,
                next = upstream.body_mut().frame() => match next {
                    Some(res) => res,
                    None => break,
                },
            };
            match frame_res {
                Ok(frame) => {
                    if frame.is_trailers() {
                        saw_trailers = true;
                    }
                    if tx.send(frame).await.is_err() {
                        return;
                    }
                }
                Err(err) => {
                    warn!(error = %err, "upstream StoreAPI stream error");
                    break;
                }
            }
        }
        if !saw_trailers {
            let mut t = HeaderMap::new();
            t.insert(HeaderName::from_static("grpc-status"), HeaderValue::from_static("0"));
            let _ = tx.send(Frame::trailers(t)).await;
        }
    });
    Response::builder().status(StatusCode::OK).header(header::CONTENT_TYPE, "application/grpc").body(ChannelBody { rx }).expect("valid gRPC response")
}

async fn handle_series(client: &H2Client, upstream_base: &str, raw_body: Bytes, headers: &HeaderMap, dnf: DnfPolicy) -> Response<ChannelBody> {
    if dnf.is_deny_all() {
        return grpc_error_response("0", "");
    }

    let mut upstream = match send_upstream_grpc(client, upstream_base, "/thanos.Store/Series", raw_body, headers).await {
        Ok(r) => r,
        Err(err) => return grpc_error_response("14", &err),
    };

    let (tx, rx) = mpsc::channel(32);
    tokio::spawn(async move {
        let mut fb = GrpcFrameBuffer::default();
        let mut final_trailers: Option<HeaderMap> = None;

        loop {
            let frame_res = tokio::select! {
                () = tx.closed() => return,
                next = upstream.body_mut().frame() => match next {
                    Some(res) => res,
                    None => break,
                },
            };
            let frame = match frame_res {
                Ok(f) => f,
                Err(err) => {
                    let mut t = HeaderMap::new();
                    t.insert(HeaderName::from_static("grpc-status"), HeaderValue::from_static("14"));
                    if let Ok(v) = HeaderValue::from_str(&format!("upstream stream error: {err}")) {
                        t.insert(HeaderName::from_static("grpc-message"), v);
                    }
                    let _ = tx.send(Frame::trailers(t)).await;
                    return;
                }
            };

            if let Some(data) = frame.data_ref() {
                fb.push(data);
                loop {
                    match fb.next_frame() {
                        Ok(Some(payload)) => match SeriesResponse::decode(payload) {
                            Ok(msg) => match filter_series_response(msg, &dnf) {
                                Ok(Some(filtered)) => {
                                    if tx.send(Frame::data(encode_grpc_frame(&filtered))).await.is_err() {
                                        return;
                                    }
                                }
                                Ok(None) => {}
                                Err(err) => {
                                    let mut t = HeaderMap::new();
                                    t.insert(HeaderName::from_static("grpc-status"), HeaderValue::from_static("13"));
                                    if let Ok(v) = HeaderValue::from_str(&format!("LBAC filter error: {err}")) {
                                        t.insert(HeaderName::from_static("grpc-message"), v);
                                    }
                                    let _ = tx.send(Frame::trailers(t)).await;
                                    return;
                                }
                            },
                            Err(err) => {
                                let mut t = HeaderMap::new();
                                t.insert(HeaderName::from_static("grpc-status"), HeaderValue::from_static("13"));
                                if let Ok(v) = HeaderValue::from_str(&format!("invalid upstream SeriesResponse: {err}")) {
                                    t.insert(HeaderName::from_static("grpc-message"), v);
                                }
                                let _ = tx.send(Frame::trailers(t)).await;
                                return;
                            }
                        },
                        Ok(None) => break,
                        Err(err) => {
                            let mut t = HeaderMap::new();
                            t.insert(HeaderName::from_static("grpc-status"), HeaderValue::from_static("13"));
                            if let Ok(v) = HeaderValue::from_str(&err) {
                                t.insert(HeaderName::from_static("grpc-message"), v);
                            }
                            let _ = tx.send(Frame::trailers(t)).await;
                            return;
                        }
                    }
                }
            } else if let Some(tr) = frame.trailers_ref() {
                final_trailers = Some(tr.clone());
            }
        }

        if fb.has_trailing_bytes() {
            let mut t = HeaderMap::new();
            t.insert(HeaderName::from_static("grpc-status"), HeaderValue::from_static("13"));
            t.insert(HeaderName::from_static("grpc-message"), HeaderValue::from_static("truncated trailing gRPC frame from upstream"));
            let _ = tx.send(Frame::trailers(t)).await;
            return;
        }

        let trailers = final_trailers.unwrap_or_else(|| {
            let mut t = HeaderMap::new();
            t.insert(HeaderName::from_static("grpc-status"), HeaderValue::from_static("0"));
            t
        });
        let _ = tx.send(Frame::trailers(trailers)).await;
    });

    Response::builder().status(StatusCode::OK).header(header::CONTENT_TYPE, "application/grpc").body(ChannelBody { rx }).expect("valid gRPC Series response")
}

async fn handle_label_names(client: &H2Client, upstream_base: &str, raw_body: Bytes, headers: &HeaderMap, dnf: &DnfPolicy) -> Response<ChannelBody> {
    if dnf.is_deny_all() {
        return unary_grpc_response(encode_grpc_frame(&LabelNamesResponse::default()), "0", None);
    }
    let req: LabelNamesRequest = match decode_unary_grpc(&raw_body) {
        Ok(r) => r,
        Err(err) => return grpc_error_response("3", &err),
    };
    if dnf.is_unrestricted() {
        return passthrough_unary(client, upstream_base, "/thanos.Store/LabelNames", raw_body, headers).await;
    }

    let mut responses = Vec::with_capacity(dnf.clauses().len());
    for clause in dnf.clauses() {
        let mut sub_req = req.clone();
        sub_req.matchers.extend(dnf_clause_to_store_matchers(clause));
        let upstream = match send_upstream_grpc(client, upstream_base, "/thanos.Store/LabelNames", encode_grpc_frame(&sub_req), headers).await {
            Ok(r) => r,
            Err(err) => return grpc_error_response("14", &err),
        };
        let bytes = match upstream.into_body().collect().await {
            Ok(c) => c.to_bytes(),
            Err(err) => return grpc_error_response("14", &format!("upstream LabelNames read failed: {err}")),
        };
        let parsed: LabelNamesResponse = match decode_unary_grpc(&bytes) {
            Ok(p) => p,
            Err(err) => return grpc_error_response("13", &err),
        };
        responses.push(parsed);
    }

    let merged = merge_label_names(responses, req.limit);
    unary_grpc_response(encode_grpc_frame(&merged), "0", None)
}

async fn handle_label_values(client: &H2Client, upstream_base: &str, raw_body: Bytes, headers: &HeaderMap, dnf: &DnfPolicy) -> Response<ChannelBody> {
    if dnf.is_deny_all() {
        return unary_grpc_response(encode_grpc_frame(&LabelValuesResponse::default()), "0", None);
    }
    let req: LabelValuesRequest = match decode_unary_grpc(&raw_body) {
        Ok(r) => r,
        Err(err) => return grpc_error_response("3", &err),
    };
    if dnf.is_unrestricted() {
        return passthrough_unary(client, upstream_base, "/thanos.Store/LabelValues", raw_body, headers).await;
    }

    let mut responses = Vec::with_capacity(dnf.clauses().len());
    for clause in dnf.clauses() {
        let mut sub_req = req.clone();
        sub_req.matchers.extend(dnf_clause_to_store_matchers(clause));
        let upstream = match send_upstream_grpc(client, upstream_base, "/thanos.Store/LabelValues", encode_grpc_frame(&sub_req), headers).await {
            Ok(r) => r,
            Err(err) => return grpc_error_response("14", &err),
        };
        let bytes = match upstream.into_body().collect().await {
            Ok(c) => c.to_bytes(),
            Err(err) => return grpc_error_response("14", &format!("upstream LabelValues read failed: {err}")),
        };
        let parsed: LabelValuesResponse = match decode_unary_grpc(&bytes) {
            Ok(p) => p,
            Err(err) => return grpc_error_response("13", &err),
        };
        responses.push(parsed);
    }

    let merged = merge_label_values(responses, req.limit);
    unary_grpc_response(encode_grpc_frame(&merged), "0", None)
}

/// Default maximum time to wait for active StoreAPI HTTP/2 connections to drain during graceful shutdown.
pub const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(15);

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow_and_update() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow_and_update() {
            return;
        }
    }
}

async fn serve_h2_connection<I, S>(io: I, svc: S, peer_addr: SocketAddr, conn_shutdown_rx: &mut watch::Receiver<bool>, tls: bool)
where
    I: Read + Write + Unpin + Send + 'static,
    S: hyper::service::Service<Request<Incoming>, Response = Response<ChannelBody>, Error = Infallible>,
    S::Future: Future<Output = Result<Response<ChannelBody>, Infallible>> + Send + 'static,
{
    let conn = http2::Builder::new(TokioExecutor::new()).serve_connection(io, svc);
    tokio::pin!(conn);

    let served = tokio::select! {
        res = conn.as_mut() => res,
        () = wait_for_shutdown(conn_shutdown_rx) => {
            conn.as_mut().graceful_shutdown();
            conn.await
        }
    };
    if let Err(err) = served {
        if tls {
            debug!(peer = %peer_addr, error = %err, "StoreAPI gRPC TLS connection closed");
        } else {
            debug!(peer = %peer_addr, error = %err, "StoreAPI gRPC connection closed");
        }
    }
}

/// Serve the Thanos StoreAPI gRPC LBAC filter on `listener` until `shutdown` completes.
///
/// Automatically enables inbound TLS/mTLS (with periodic disk hot-reload) when `sf.tls` is set,
/// and upstream TLS/mTLS (ALPN `h2`, `X25519MLKEM768`) when `sf.upstream_url` starts with
/// `https://` or `sf.upstream_tls` is configured.
pub async fn serve_store_filter<F>(listener: TcpListener, config_swap: Arc<ArcSwap<Config>>, sf: StoreFilterConfig, shutdown: F) -> Result<(), StoreFilterError>
where
    F: Future<Output = ()> + Send + 'static,
{
    serve_store_filter_with_reload(listener, config_swap, sf, None, None, shutdown).await
}

/// Serve the Thanos StoreAPI gRPC LBAC filter on `listener` with optional `SIGHUP`/broadcast TLS
/// reload triggers and reload telemetry callback.
pub async fn serve_store_filter_with_reload<F>(
    listener: TcpListener,
    config_swap: Arc<ArcSwap<Config>>,
    sf: StoreFilterConfig,
    reload_rx: Option<broadcast::Receiver<()>>,
    on_tls_reload: Option<TlsReloadCallback>,
    shutdown: F,
) -> Result<(), StoreFilterError>
where
    F: Future<Output = ()> + Send + 'static,
{
    serve_store_filter_with_reload_and_drain_timeout(listener, config_swap, sf, reload_rx, on_tls_reload, shutdown, DEFAULT_DRAIN_TIMEOUT).await
}

/// Serve the Thanos StoreAPI gRPC LBAC filter on `listener` with optional TLS hot-reload and a
/// configurable bounded graceful connection drain deadline after `shutdown` resolves.
pub async fn serve_store_filter_with_reload_and_drain_timeout<F>(
    listener: TcpListener,
    config_swap: Arc<ArcSwap<Config>>,
    sf: StoreFilterConfig,
    reload_rx: Option<broadcast::Receiver<()>>,
    on_tls_reload: Option<TlsReloadCallback>,
    shutdown: F,
    drain_timeout: Duration,
) -> Result<(), StoreFilterError>
where
    F: Future<Output = ()> + Send + 'static,
{
    let use_upstream_tls = sf.upstream_url.starts_with("https://") || sf.upstream_tls.is_some();
    let connector = if use_upstream_tls {
        let up = sf.upstream_tls.as_ref();
        let client_cfg = build_rustls_client_config_with_mtls(
            up.and_then(|u| u.ca_file.as_deref()),
            up.and_then(|u| u.client_cert_file.as_deref()),
            up.and_then(|u| u.client_key_file.as_deref()),
            vec![b"h2".to_vec()],
        )
        .map_err(|err| StoreFilterError::Tls(err.to_string()))?;

        let server_name_override = match up.and_then(|u| u.server_name.as_deref()) {
            Some(sn) => Some(
                ServerName::try_from(sn.to_owned())
                    .map_err(|err| StoreFilterError::InvalidConfig(format!("invalid store_filter.upstream_tls.server_name '{sn}': {err}")))?,
            ),
            None => None,
        };
        StoreConnector::with_tls(client_cfg, server_name_override)
    } else {
        StoreConnector::plaintext()
    };

    let inbound_tls: Option<(Arc<ArcSwap<TlsAcceptor>>, oneshot::Sender<()>, tokio::task::JoinHandle<()>)> = if let Some(tls_cfg) = &sf.tls {
        let reloadable =
            Arc::new(ReloadableTlsAcceptor::new(tls_cfg.clone(), vec![b"h2".to_vec()], on_tls_reload).map_err(|err| StoreFilterError::Tls(err.to_string()))?);
        let acceptor_swap = reloadable.acceptor_handle();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let reload_task = tokio::spawn(Arc::clone(&reloadable).run_reload_loop(reload_rx, async move {
            let _ = stop_rx.await;
        }));
        Some((acceptor_swap, stop_tx, reload_task))
    } else {
        None
    };

    let listen_addr = listener.local_addr().map(|a| a.to_string()).unwrap_or_else(|_| sf.listen.clone());
    info!(
        listen = %listen_addr,
        upstream = %sf.upstream_url,
        inbound_tls = inbound_tls.is_some(),
        upstream_tls = use_upstream_tls,
        "seriesgate Thanos StoreAPI gRPC LBAC filter listening"
    );

    let client: H2Client = Client::builder(TokioExecutor::new()).http2_only(true).build(connector);
    let sf = Arc::new(sf);
    let (conn_shutdown_tx, conn_shutdown_rx) = watch::channel(false);
    let mut connections: JoinSet<()> = JoinSet::new();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept() => {
                let (stream, peer_addr) = match accepted {
                    Ok(p) => p,
                    Err(err) => {
                        warn!(error = %err, "TCP accept error on StoreAPI gRPC listener");
                        continue;
                    }
                };
                let cfg_swap = Arc::clone(&config_swap);
                let sf = Arc::clone(&sf);
                let client = client.clone();
                let acceptor: Option<Arc<TlsAcceptor>> = inbound_tls.as_ref().map(|(swap, _, _)| swap.load_full());
                let mut conn_shutdown_rx = conn_shutdown_rx.clone();

                connections.spawn(async move {
                    let svc = service_fn(move |req| {
                        handle_grpc_request(req, Arc::clone(&cfg_swap), Arc::clone(&sf), client.clone())
                    });
                    if let Some(tls_acceptor) = acceptor {
                        let tls_stream = tokio::select! {
                            res = tls_acceptor.accept(stream) => match res {
                                Ok(s) => s,
                                Err(err) => {
                                    debug!(peer = %peer_addr, error = %err, "StoreAPI gRPC TLS handshake failed");
                                    return;
                                }
                            },
                            () = wait_for_shutdown(&mut conn_shutdown_rx) => {
                                debug!(peer = %peer_addr, "aborting incomplete StoreAPI gRPC TLS handshake on shutdown");
                                return;
                            }
                        };
                        serve_h2_connection(TokioIo::new(tls_stream), svc, peer_addr, &mut conn_shutdown_rx, true).await;
                    } else {
                        serve_h2_connection(TokioIo::new(stream), svc, peer_addr, &mut conn_shutdown_rx, false).await;
                    }
                });
            }
        }
    }

    drop(listener);
    let _ = conn_shutdown_tx.send(true);

    if !connections.is_empty() {
        let drain_res = tokio::time::timeout(drain_timeout, async { while connections.join_next().await.is_some() {} }).await;

        if drain_res.is_err() {
            let remaining = connections.len();
            warn!(
                remaining,
                drain_timeout_ms = drain_timeout.as_millis() as u64,
                "StoreAPI gRPC graceful shutdown drain deadline expired; aborting remaining connections"
            );
            connections.abort_all();
            while connections.join_next().await.is_some() {}
        }
    }

    if let Some((_, stop_tx, reload_task)) = inbound_tls {
        let _ = stop_tx.send(());
        let _ = reload_task.await;
    }

    Ok(())
}
