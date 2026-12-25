use std::net::SocketAddr;

use axum::body::to_bytes;
use axum::extract::rejection::JsonRejection;
use axum::extract::{ConnectInfo, Request, State};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use http::header::{AUTHORIZATION, ORIGIN, SET_COOKIE};
use http::{HeaderMap, HeaderValue, StatusCode};
use http_body_util::LengthLimitError;
use serde::{Deserialize, Serialize};

use crate::adapter::proxy::ForwardRequest;
use crate::domain::errors::GatewayError;
use crate::domain::model::AuthUser;
use crate::domain::policy::{classify_route, is_mutating_method, validate_csrf};

use super::cookie::{build_clear_cookie, build_session_cookie, extract_cookie};
use super::error::error_response;
use super::middleware::RequestId;
use super::router::AppState;

#[derive(Serialize)]
struct HealthBody {
    status: &'static str,
}

#[derive(Deserialize)]
pub struct LoginRequest {
    email: String,
    password: String,
}

#[derive(Serialize)]
struct BffUserResponse {
    user: AuthUser,
}

pub async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, Json(HealthBody { status: "ok" }))
}

pub async fn readyz() -> impl IntoResponse {
    (StatusCode::OK, Json(HealthBody { status: "ok" }))
}

pub async fn bff_health(
    State(state): State<AppState>,
    Extension(RequestId(req_id)): Extension<RequestId>,
) -> impl IntoResponse {
    let health = state.bff.aggregated_health(&req_id).await;
    (StatusCode::OK, Json(health))
}

pub async fn bff_login(
    State(state): State<AppState>,
    Extension(RequestId(req_id)): Extension<RequestId>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    payload: Result<Json<LoginRequest>, JsonRejection>,
) -> Response {
    let peer = connect_info.map(|Extension(ci)| ci.0);
    if let Err(err) = check_auth_rate_limit(&state, &headers, peer) {
        return error_response(err, &req_id, &state.session_cfg);
    }
    if let Err(err) = check_csrf(&state, &headers) {
        return error_response(err, &req_id, &state.session_cfg);
    }
    let Json(payload) = match payload {
        Ok(json) => json,
        Err(rejection) => {
            return error_response(
                GatewayError::BadRequest(format!(
                    "invalid login request payload: {}",
                    rejection.body_text()
                )),
                &req_id,
                &state.session_cfg,
            );
        }
    };
    if payload.email.trim().is_empty() || payload.password.is_empty() {
        return error_response(
            GatewayError::BadRequest("email and password are required".into()),
            &req_id,
            &state.session_cfg,
        );
    }

    match state
        .bff
        .login(payload.email.trim(), &payload.password, &req_id)
        .await
    {
        Ok((user, sealed)) => {
            let mut resp = (StatusCode::OK, Json(BffUserResponse { user })).into_response();
            attach_session_cookie(&mut resp, &state, &sealed);
            resp
        }
        Err(err) => error_response(err, &req_id, &state.session_cfg),
    }
}

pub async fn bff_session(
    State(state): State<AppState>,
    Extension(RequestId(req_id)): Extension<RequestId>,
    headers: HeaderMap,
) -> Response {
    let cookie = extract_cookie(&headers, &state.session_cfg.cookie_name);
    match state.bff.session(cookie.as_deref(), &req_id).await {
        Ok((user, maybe_updated)) => {
            let mut resp = (StatusCode::OK, Json(BffUserResponse { user })).into_response();
            if let Some(updated) = maybe_updated {
                attach_session_cookie(&mut resp, &state, &updated);
            }
            resp
        }
        Err(err) => error_response(err, &req_id, &state.session_cfg),
    }
}

pub async fn bff_logout(
    State(state): State<AppState>,
    Extension(RequestId(req_id)): Extension<RequestId>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = check_csrf(&state, &headers) {
        return error_response(err, &req_id, &state.session_cfg);
    }
    let cookie = extract_cookie(&headers, &state.session_cfg.cookie_name);
    state.bff.logout(cookie.as_deref(), &req_id).await;

    let mut resp = StatusCode::NO_CONTENT.into_response();
    let cleared = build_clear_cookie(
        &state.session_cfg.cookie_name,
        state.session_cfg.cookie_secure,
    );
    if let Ok(val) = HeaderValue::from_str(&cleared) {
        resp.headers_mut().append(SET_COOKIE, val);
    }
    resp
}

pub async fn proxy_fallback(
    State(state): State<AppState>,
    Extension(RequestId(req_id)): Extension<RequestId>,
    req: Request,
) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(ToString::to_string);
    let headers = req.headers().clone();

    let decision = classify_route(&path);

    if decision.rate_limited {
        if let Err(err) = check_auth_rate_limit(&state, &headers, peer) {
            return error_response(err, &req_id, &state.session_cfg);
        }
    }

    let bearer_header = extract_bearer(&headers);
    let session_cookie = extract_cookie(&headers, &state.session_cfg.cookie_name);
    let mut updated_cookie: Option<String> = None;
    let mut resolved_bearer: Option<String> = None;

    if decision.requires_auth {
        // Cookie-authenticated mutations require stateless CSRF verification;
        // direct Bearer JWT clients (Bruno / Android) bypass CSRF.
        if bearer_header.is_none()
            && session_cookie.is_some()
            && is_mutating_method(method.as_str())
        {
            if let Err(err) = check_csrf(&state, &headers) {
                return error_response(err, &req_id, &state.session_cfg);
            }
        }

        match state
            .bff
            .resolve_api_auth(bearer_header.as_deref(), session_cookie.as_deref(), &req_id)
            .await
        {
            Ok(resolved) => {
                resolved_bearer = Some(resolved.bearer_token);
                updated_cookie = resolved.updated_cookie;
            }
            Err(err) => return error_response(err, &req_id, &state.session_cfg),
        }
    }

    let body_bytes = match to_bytes(req.into_body(), state.proxy.max_body_bytes()).await {
        Ok(bytes) => bytes,
        Err(err) => {
            let gw_err = if is_body_limit_error(err) {
                GatewayError::PayloadTooLarge("request body exceeds gateway size limit".into())
            } else {
                GatewayError::BadRequest("failed to read request body".into())
            };
            return error_response(gw_err, &req_id, &state.session_cfg);
        }
    };

    match state
        .proxy
        .forward(ForwardRequest {
            decision: &decision,
            method,
            path: &path,
            query: query.as_deref(),
            incoming_headers: &headers,
            body_bytes,
            request_id: &req_id,
            resolved_bearer: resolved_bearer.as_deref(),
        })
        .await
    {
        Ok(mut resp) => {
            if let Some(ref sealed) = updated_cookie {
                attach_session_cookie(&mut resp, &state, sealed);
            }
            resp
        }
        Err(err) => error_response(err, &req_id, &state.session_cfg),
    }
}

fn is_body_limit_error(err: axum::Error) -> bool {
    let inner = err.into_inner();
    if inner.is::<LengthLimitError>() {
        return true;
    }
    let mut source = inner.source();
    while let Some(cause) = source {
        if cause.is::<LengthLimitError>() {
            return true;
        }
        source = cause.source();
    }
    false
}

fn attach_session_cookie(resp: &mut Response, state: &AppState, sealed: &str) {
    let cookie = build_session_cookie(
        &state.session_cfg.cookie_name,
        sealed,
        state.session_cfg.cookie_max_age,
        state.session_cfg.cookie_secure,
    );
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(SET_COOKIE, val);
    }
}

fn extract_bearer(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(AUTHORIZATION)?.to_str().ok()?.trim();
    let rest = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))?;
    let token = rest.trim();
    (!token.is_empty()).then(|| token.to_string())
}

fn check_csrf(state: &AppState, headers: &HeaderMap) -> Result<(), GatewayError> {
    let header_val = headers
        .get(state.csrf_cfg.header_name.as_str())
        .and_then(|v| v.to_str().ok());
    let origin = headers.get(ORIGIN).and_then(|v| v.to_str().ok());
    let sec_fetch_site = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok());
    validate_csrf(
        &state.csrf_cfg.header_value,
        header_val,
        origin,
        sec_fetch_site,
        &state.csrf_cfg.allowed_origins,
    )
}

fn check_auth_rate_limit(
    state: &AppState,
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
) -> Result<(), GatewayError> {
    let client_ip = resolve_client_ip(headers, peer, state.trust_proxy_headers);
    let decision = state.rate_limiter.check(&client_ip);
    if decision.allowed {
        Ok(())
    } else {
        Err(GatewayError::RateLimited {
            retry_after_secs: decision.retry_after_secs,
        })
    }
}

pub(super) fn resolve_client_ip(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    trust_proxy_headers: bool,
) -> String {
    if trust_proxy_headers {
        if let Some(xff) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.rsplit(',').map(str::trim).find(|part| !part.is_empty()))
        {
            return xff.to_string();
        }
    }
    peer.map(|addr| addr.ip().to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string())
}
