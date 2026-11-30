//! What the API server and the MCP server share: logging setup and serving a router.

use std::net::SocketAddr;

use axum::Router;
use tokio::net::TcpListener;
use tracing_subscriber::{filter::Targets, layer::SubscriberExt, util::SubscriberInitExt};

use crate::auth::Auth;

/// Without IRULESCAN_LOG: info, and warnings only from the MCP SDK, which logs every request at info.
const DEFAULT_LOG_FILTER: &str = "info,rmcp=warn";

/// IRULESCAN_LOG takes a level (trace, debug, info, warn, error) or a filter such as "info,rmcp=debug".
pub fn init_logging() {
    let filter = std::env::var("IRULESCAN_LOG").unwrap_or_else(|_| DEFAULT_LOG_FILTER.into());
    let targets = filter.parse::<Targets>().unwrap_or_else(|e| {
        eprintln!("Warning: IRULESCAN_LOG ('{filter}') is not a valid log filter ({e}), using {DEFAULT_LOG_FILTER}");
        DEFAULT_LOG_FILTER.parse().unwrap_or_default()
    });
    tracing_subscriber::registry().with(tracing_subscriber::fmt::layer()).with(targets).init();
}

pub fn log_auth(auth: Option<&Auth>) {
    let Some(auth) = auth else {
        tracing::info!("authentication: none, every request is accepted");
        return;
    };
    if let Some(tokens) = auth.static_tokens() {
        tracing::info!("authentication: bearer token required ({} configured)", tokens.token_count());
        if tokens.has_short_token() {
            tracing::warn!("authentication: a configured token is shorter than 32 characters");
        }
    }
    if let Some(oauth) = auth.oauth() {
        tracing::info!("authentication: {}", oauth.describe());
    }
}

/// Resolves on Ctrl-C or SIGTERM, so a container stops without waiting for the kill timeout.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

/// Binds and serves until a shutdown signal arrives. With `graceful` requests in flight are
/// finished first; without, the server stops at once (long-lived response streams would
/// otherwise keep it running).
pub async fn serve(listen_addr: SocketAddr, router: Router, graceful: bool) -> Result<(), String> {
    let listener = TcpListener::bind(listen_addr)
        .await
        .map_err(|e| format!("failed to bind to address {listen_addr}: {e}"))?;
    let result = if graceful {
        axum::serve(listener, router).with_graceful_shutdown(shutdown_signal()).await
    } else {
        tokio::select! {
            result = axum::serve(listener, router) => result,
            _ = shutdown_signal() => Ok(()),
        }
    };
    result.map_err(|e| format!("server error: {e}"))
}
