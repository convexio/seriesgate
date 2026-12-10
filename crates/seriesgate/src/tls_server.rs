//! Native inbound TLS / mTLS HTTP server wrapping an Axum [`Router`] with verified [`PeerIdentity`] injection.

use std::future::Future;

use axum::Router;
use axum::body::Body;
use axum::http::Request;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use seriesgate_core::ServerTlsConfig;
use seriesgate_identity::tls::{build_rustls_server_config, extract_peer_identity};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use tracing::{debug, warn};

/// Serve `router` over TLS/mTLS on `listener`, injecting verified [`seriesgate_identity::PeerIdentity`]
/// into request extensions on every connection presenting a verified client certificate.
pub async fn serve_tls<F>(listener: TcpListener, router: Router, tls_cfg: &ServerTlsConfig, shutdown: F) -> Result<(), String>
where
    F: Future<Output = ()> + Send + 'static,
{
    let server_cfg = build_rustls_server_config(tls_cfg).map_err(|err| err.to_string())?;
    let acceptor = TlsAcceptor::from(server_cfg);
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                break;
            }
            accepted = listener.accept() => {
                let (stream, remote_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        warn!(error = %err, "TCP accept error on TLS listener");
                        continue;
                    }
                };
                let acceptor = acceptor.clone();
                let app = router.clone();

                tokio::spawn(async move {
                    let tls_stream = match acceptor.accept(stream).await {
                        Ok(s) => s,
                        Err(err) => {
                            debug!(peer = %remote_addr, error = %err, "TLS handshake failed");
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
                    if let Err(err) = builder.serve_connection(io, svc).await {
                        debug!(peer = %remote_addr, error = %err, "HTTPS connection closed with error");
                    }
                });
            }
        }
    }

    Ok(())
}
