//! The accept loop: every connection passes the connection limits, and a
//! client that is slow to send its request headers is cut off.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::{body::Body, extract::ConnectInfo, http::Request, Router};
use hyper::body::Incoming;
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto::Builder,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
};
use tower_service::Service;

use crate::{
    limits::{ConnectionGuard, Limits},
    tls::TlsListener,
};

/// How long a client has to send a request's headers, and how long an idle
/// connection waits for the next request. Slow-header attacks hold a
/// connection open with a byte at a time; without this they never end.
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(15);

/// Serve plain http.
pub async fn plain(listener: TcpListener, app: Router, limits: Arc<Limits>) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(connection) => connection,
            Err(err) => {
                // Usually out of file handles. Wait instead of spinning.
                eprintln!("razorwire: cannot accept a connection: {err}");
                tokio::time::sleep(Duration::from_millis(250)).await;
                continue;
            }
        };
        let Some(guard) = limits.connection(peer.ip()) else {
            continue; // dropping the stream closes it
        };
        // Streamed replies go out event by event. Without TCP_NODELAY,
        // Nagle's algorithm holds each small write back until the client
        // acknowledges the last one, which costs about 40 ms a reply.
        let _ = stream.set_nodelay(true);
        let app = app.clone();
        tokio::spawn(async move {
            // A connection that sends nothing is closed. Without this, idle
            // connections from a crowd of machines are held until the
            // connection limit is full. (Over https the handshake has its
            // own timeout.)
            let mut first = [0u8; 1];
            match tokio::time::timeout(HEADER_TIMEOUT, stream.peek(&mut first)).await {
                Ok(Ok(read)) if read > 0 => serve_connection(stream, peer, app, guard).await,
                _ => drop(guard),
            }
        });
    }
}

/// Serve https. The listener applies the connection limits before the
/// handshake.
pub async fn tls(mut listener: TlsListener, app: Router) {
    loop {
        let (stream, peer, guard) = listener.next().await;
        tokio::spawn(serve_connection(stream, peer, app.clone(), guard));
    }
}

async fn serve_connection<I>(io: I, peer: SocketAddr, app: Router, guard: ConnectionGuard)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    {
        let _guard = guard;
        let service = hyper::service::service_fn(move |mut request: Request<Incoming>| {
            // Handlers read the client's address as they did under axum::serve.
            request.extensions_mut().insert(ConnectInfo(peer));
            let mut app = app.clone();
            async move { app.call(request.map(Body::new)).await }
        });
        let mut builder = Builder::new(TokioExecutor::new());
        builder
            .http1()
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_TIMEOUT);
        builder
            .http2()
            .timer(TokioTimer::new())
            .keep_alive_interval(Some(Duration::from_secs(30)))
            .keep_alive_timeout(Duration::from_secs(10))
            .max_concurrent_streams(64);
        let _ = builder
            .serve_connection_with_upgrades(TokioIo::new(io), service)
            .await;
    }
}
