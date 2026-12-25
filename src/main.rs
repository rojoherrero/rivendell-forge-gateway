use std::future::IntoFuture;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use tokio::net::TcpListener;

use rivendell_forge_gateway::adapter::crypto::AesGcmSessionCipher;
use rivendell_forge_gateway::adapter::http::{build_router, AppState};
use rivendell_forge_gateway::adapter::identity::{HttpHealthProber, HttpIdentityClient};
use rivendell_forge_gateway::adapter::jwks::{JwksTokenVerifier, JwksVerifierConfig};
use rivendell_forge_gateway::adapter::proxy::HttpReverseProxy;
use rivendell_forge_gateway::adapter::ratelimit::TokenBucketRateLimiter;
use rivendell_forge_gateway::app::BffService;
use rivendell_forge_gateway::config::{load_config, load_healthcheck_port};
use rivendell_forge_gateway::observability::init_tracing;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    if std::env::args().any(|arg| arg == "--healthcheck") {
        return run_healthcheck().await;
    }

    let cfg = load_config().context("load gateway configuration")?;
    let tracer_guard =
        init_tracing(&cfg.observability, &cfg.logging).context("initialize tracing")?;

    tracing::info!(
        port = cfg.server.port,
        trust_proxy_headers = cfg.server.trust_proxy_headers,
        cookie_secure = cfg.session.cookie_secure,
        auth_rate_limit_per_min = cfg.rate_limit.auth_per_minute,
        otel_enabled = tracer_guard.is_enabled(),
        "starting rivendell-forge-gateway (Rust Edge Gateway + Lean BFF)"
    );

    let cipher = Arc::new(AesGcmSessionCipher::new(cfg.session_key));
    let jwks = Arc::new(
        JwksTokenVerifier::from_config(JwksVerifierConfig {
            jwks_url: cfg.auth.jwks_url.clone(),
            issuer: cfg.auth.issuer.clone(),
            audience: cfg.auth.audience.clone(),
            cache_ttl: cfg.auth.jwks_cache_ttl,
            min_refresh_interval: cfg.auth.jwks_min_refresh_interval,
            http_timeout: cfg.auth.jwks_http_timeout,
            jwt_leeway: cfg.auth.jwt_leeway,
        })
        .context("build jwks verifier")?,
    );

    // Opportunistic warm-up of JWKS cache on startup without failing if identity is still starting.
    if let Err(err) = jwks.refresh().await {
        tracing::warn!(error = %err, "initial JWKS warm-up deferred; will fetch lazily");
    }

    let identity_client = Arc::new(
        HttpIdentityClient::new(cfg.upstreams.identity.clone(), cfg.proxy.request_timeout)
            .context("build identity http client")?,
    );
    let health_prober = Arc::new(
        HttpHealthProber::new(cfg.upstreams.clone(), cfg.health.probe_timeout)
            .context("build health prober")?,
    );
    let bff = Arc::new(BffService::new(
        cipher,
        jwks,
        identity_client,
        health_prober,
        cfg.session.refresh_skew,
        cfg.session.refresh_grace_ttl,
    ));
    let proxy = HttpReverseProxy::new(
        cfg.upstreams.clone(),
        cfg.proxy.request_timeout,
        cfg.proxy.max_body_bytes,
    )
    .context("build reverse proxy")?;
    let rate_limiter = Arc::new(TokenBucketRateLimiter::new(
        cfg.rate_limit.auth_per_minute,
        cfg.rate_limit.auth_burst,
    ));

    let app = build_router(AppState {
        bff,
        proxy,
        rate_limiter,
        session_cfg: cfg.session.clone(),
        csrf_cfg: cfg.csrf.clone(),
        trust_proxy_headers: cfg.server.trust_proxy_headers,
    });

    let addr = SocketAddr::from(([0, 0, 0, 0], cfg.server.port));
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("bind gateway listener on {addr}"))?;

    tracing::info!(%addr, "rivendell-forge-gateway listening");

    let shutdown_timeout = cfg.server.shutdown_timeout;
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

    let server_fut = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        let _ = shutdown_rx.wait_for(|&signaled| signaled).await;
    })
    .into_future();
    tokio::pin!(server_fut);

    let serve_result = tokio::select! {
        res = &mut server_fut => Some(res),
        () = shutdown_signal() => {
            tracing::info!(
                shutdown_timeout_secs = shutdown_timeout.as_secs(),
                "shutdown signal received; draining active connections"
            );
            let _ = shutdown_tx.send(true);
            match tokio::time::timeout(shutdown_timeout, &mut server_fut).await {
                Ok(res) => Some(res),
                Err(_) => {
                    tracing::warn!(
                        shutdown_timeout_secs = shutdown_timeout.as_secs(),
                        "graceful shutdown timed out; forcing exit"
                    );
                    None
                }
            }
        }
    };

    tracer_guard.shutdown().await;

    if let Some(res) = serve_result {
        res.context("serve gateway http")?;
    }
    Ok(())
}

async fn run_healthcheck() -> anyhow::Result<()> {
    let port = load_healthcheck_port().context("resolve healthcheck port")?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()?;
    let resp = client
        .get(format!("http://127.0.0.1:{port}/readyz"))
        .send()
        .await?;
    if !resp.status().is_success() {
        anyhow::bail!("healthcheck failed with HTTP {}", resp.status());
    }
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
