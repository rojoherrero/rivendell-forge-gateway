use std::sync::Arc;

use axum::middleware;
use axum::routing::{get, post};
use axum::Router;

use crate::adapter::proxy::HttpReverseProxy;
use crate::app::BffService;
use crate::config::{CsrfConfig, SessionConfig};
use crate::domain::ports::RateLimiter;

use super::handlers::{
    bff_health, bff_login, bff_logout, bff_session, healthz, proxy_fallback, readyz,
};
use super::middleware::trace_and_request_id;

#[derive(Clone)]
pub struct AppState {
    pub bff: Arc<BffService>,
    pub proxy: HttpReverseProxy,
    pub rate_limiter: Arc<dyn RateLimiter>,
    pub session_cfg: SessionConfig,
    pub csrf_cfg: CsrfConfig,
    pub trust_proxy_headers: bool,
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/bff/health", get(bff_health))
        .route("/bff/auth/login", post(bff_login))
        .route("/bff/auth/session", get(bff_session))
        .route("/bff/auth/logout", post(bff_logout))
        .fallback(proxy_fallback)
        .layer(middleware::from_fn(trace_and_request_id))
        .with_state(state)
}
