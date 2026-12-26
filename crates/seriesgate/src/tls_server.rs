//! Native inbound TLS / mTLS HTTP server wrapping an Axum [`Router`] with verified [`PeerIdentity`] injection
//! and zero-downtime live certificate / key / client-CA hot-reload.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use axum::Router;
use axum::body::Body;
use axum::http::Request;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use seriesgate_core::ServerTlsConfig;
use seriesgate_identity::tls::{ReloadableTlsAcceptor, TlsReloadCallback, extract_peer_identity};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, oneshot, watch};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use tracing::{debug, warn};

use crate::metrics::Metrics;

/// Default maximum time to wait for active HTTPS connections to drain during graceful shutdown.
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

/// Serve `router` over TLS/mTLS on `listener`, injecting verified [`seriesgate_identity::PeerIdentity`]
/// into request extensions on every connection presenting a verified client certificate,
/// and automatically hot-reloading certificate/key/client-CA files on disk per `tls_cfg.reload_interval`.
pub async fn serve_tls<F>(listener: TcpListener, router: Router, tls_cfg: &ServerTlsConfig, shutdown: F) -> Result<(), String>
where
    F: Future<Output = ()> + Send + 'static,
{
    serve_tls_with_reload(listener, router, tls_cfg, None, None, shutdown).await
}

/// Serve `router` over TLS/mTLS on `listener` with an `Arc<ArcSwap<TlsAcceptor>>` reloaded both
/// periodically (supporting Kubernetes `cert-manager` symlink/atomic-replace rotations) and
/// immediately whenever `reload_rx` fires (e.g. on `SIGHUP`), recording outcomes to `metrics`.
pub async fn serve_tls_with_reload<F>(
    listener: TcpListener,
    router: Router,
    tls_cfg: &ServerTlsConfig,
    reload_rx: Option<broadcast::Receiver<()>>,
    metrics: Option<Arc<Metrics>>,
    shutdown: F,
) -> Result<(), String>
where
    F: Future<Output = ()> + Send + 'static,
{
    serve_tls_with_reload_and_drain_timeout(listener, router, tls_cfg, reload_rx, metrics, shutdown, DEFAULT_DRAIN_TIMEOUT).await
}

/// Serve `router` over TLS/mTLS on `listener` with live certificate hot-reload and a configurable
/// bounded graceful connection drain deadline after `shutdown` resolves.
pub async fn serve_tls_with_reload_and_drain_timeout<F>(
    listener: TcpListener,
    router: Router,
    tls_cfg: &ServerTlsConfig,
    reload_rx: Option<broadcast::Receiver<()>>,
    metrics: Option<Arc<Metrics>>,
    shutdown: F,
    drain_timeout: Duration,
) -> Result<(), String>
where
    F: Future<Output = ()> + Send + 'static,
{
    let on_reload: Option<TlsReloadCallback> = metrics.map(|m| {
        Arc::new(move |ok: bool| {
            m.inc_tls_reload(if ok { "ok" } else { "error" });
        }) as TlsReloadCallback
    });

    let reloadable =
        Arc::new(ReloadableTlsAcceptor::new(tls_cfg.clone(), vec![b"h2".to_vec(), b"http/1.1".to_vec()], on_reload).map_err(|err| err.to_string())?);
    let acceptor_swap: Arc<ArcSwap<TlsAcceptor>> = reloadable.acceptor_handle();

    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let reload_task = tokio::spawn(Arc::clone(&reloadable).run_reload_loop(reload_rx, async move {
        let _ = stop_rx.await;
    }));

    let (conn_shutdown_tx, conn_shutdown_rx) = watch::channel(false);
    let mut connections: JoinSet<()> = JoinSet::new();

    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => {
                break;
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept() => {
                let (stream, remote_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        warn!(error = %err, "TCP accept error on TLS listener");
                        continue;
                    }
                };
                let acceptor: Arc<TlsAcceptor> = acceptor_swap.load_full();
                let app = router.clone();
                let mut conn_shutdown_rx = conn_shutdown_rx.clone();

                connections.spawn(async move {
                    let tls_stream = tokio::select! {
                        res = acceptor.accept(stream) => match res {
                            Ok(s) => s,
                            Err(err) => {
                                debug!(peer = %remote_addr, error = %err, "TLS handshake failed");
                                return;
                            }
                        },
                        () = wait_for_shutdown(&mut conn_shutdown_rx) => {
                            debug!(peer = %remote_addr, "aborting incomplete TLS handshake on shutdown");
                            return;
                        }
                    };

                    let peer_identity = extract_peer_identity(tls_stream.get_ref().1.peer_certificates());
                    let io = TokioIo::new(tls_stream);

                    let svc = service_fn(move |req: Request<Incoming>| {
                        let app = app.clone();
                        let peer = peer_identity.clone();
                        async move {
                            let (mut parts, body) = req.into_parts();
                            if let Some(id) = peer {
                                parts.extensions.insert(id);
                            }
                            let axum_req = Request::from_parts(parts, Body::new(body));
                            app.oneshot(axum_req).await
                        }
                    });

                    let builder = Builder::new(TokioExecutor::new());
                    let conn = builder.serve_connection(io, svc);
                    tokio::pin!(conn);

                    let served = tokio::select! {
                        res = conn.as_mut() => res,
                        () = wait_for_shutdown(&mut conn_shutdown_rx) => {
                            conn.as_mut().graceful_shutdown();
                            conn.await
                        }
                    };
                    if let Err(err) = served {
                        debug!(peer = %remote_addr, error = %err, "HTTPS connection closed with error");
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
                "HTTPS graceful shutdown drain deadline expired; aborting remaining connections"
            );
            connections.abort_all();
            while connections.join_next().await.is_some() {}
        }
    }

    let _ = stop_tx.send(());
    let _ = reload_task.await;
    Ok(())
}
