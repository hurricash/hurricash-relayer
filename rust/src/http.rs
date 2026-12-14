//! Loopback HTTP/1.1 endpoints served behind Caddy.
use anyhow::Result;
use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    http::{HeaderMap, StatusCode},
};
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use std::path::Path;
use std::{sync::Arc, time::Duration};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};

pub fn tls(cert: &Path, key: &Path) -> Result<TlsAcceptor> {
    let chain = CertificateDer::pem_file_iter(cert)?.collect::<Result<Vec<_>, _>>()?;
    let secret = PrivateKeyDer::from_pem_file(key)?;
    let cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain, secret)?;
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

pub async fn serve(
    listener: TcpListener,
    app: Router,
    header_seconds: u64,
    stop: watch::Receiver<bool>,
) -> Result<()> {
    serve_with_tls(listener, app, header_seconds, stop, None).await
}

pub async fn serve_with_tls(
    listener: TcpListener,
    app: Router,
    header_seconds: u64,
    mut stop: watch::Receiver<bool>,
    tls: Option<TlsAcceptor>,
) -> Result<()> {
    let limit = Arc::new(Semaphore::new(64));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = stop.changed() => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => (),
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                let Ok(permit) = limit.clone().try_acquire_owned() else { continue };
                let svc = TowerToHyperService::new(app.clone());
                let mut shutdown = stop.clone();
                let tls=tls.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    let stream:Box<dyn Stream> = if let Some(tls) = tls {
                        let Ok(Ok(secure))=timeout(Duration::from_secs(header_seconds),tls.accept(stream)).await else {return};
                        Box::new(secure)
                    } else { Box::new(stream) };
                    let mut settings = http1::Builder::new();
                    settings.timer(TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(header_seconds))
                        .max_headers(100).max_buf_size(32 * 1024);
                    let conn = settings.serve_connection(TokioIo::new(stream),svc);
                    tokio::pin!(conn);
                    tokio::select! {
                        _ = &mut conn => (),
                        _ = shutdown.changed() => {
                            conn.as_mut().graceful_shutdown();
                            let _ = conn.await;
                        }
                    }
                });
            }
        }
    }
    drop(listener);
    let _ = timeout(Duration::from_secs(10), async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

pub fn shutdown() -> Result<watch::Receiver<bool>> {
    let (tx, rx) = watch::channel(false);
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::spawn(async move {
        tokio::select! {
            _ = term.recv() => (),
            _ = tokio::signal::ctrl_c() => (),
        }
        let _ = tx.send(true);
    });
    Ok(rx)
}

pub fn header<'a>(headers: &'a HeaderMap, key: &str) -> Option<&'a str> {
    headers.get(key)?.to_str().ok()
}

pub fn json_type(headers: &HeaderMap) -> bool {
    header(headers, "content-type")
        .and_then(|s| s.split(';').next())
        .map(str::trim)
        == Some("application/json")
}

pub async fn read(body: Body, max: usize, seconds: u64) -> Result<Bytes, StatusCode> {
    timeout(Duration::from_secs(seconds), to_bytes(body, max))
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
        .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)
}
