use axum::response::{IntoResponse, Response};
use axum::Json;
use http::header::{RETRY_AFTER, SET_COOKIE};
use http::{HeaderValue, StatusCode};
use serde::Serialize;

use crate::config::SessionConfig;
use crate::domain::errors::GatewayError;

use super::cookie::build_clear_cookie;

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: &'static str,
    message: String,
    request_id: &'a str,
}

/// Converts a `GatewayError` into a uniform `{code, message, request_id}` JSON response,
/// attaching `X-Request-Id`, `Retry-After` (for 429), and cookie-clear headers when needed.
pub fn error_response(
    err: GatewayError,
    request_id: &str,
    session_cfg: &SessionConfig,
) -> Response {
    let status =
        StatusCode::from_u16(err.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let body = ErrorBody {
        code: err.code(),
        message: err.to_string(),
        request_id,
    };

    let mut resp = (status, Json(body)).into_response();
    if let Ok(val) = HeaderValue::from_str(request_id) {
        resp.headers_mut().insert("x-request-id", val);
    }
    if let Some(secs) = err.retry_after_secs() {
        if let Ok(val) = HeaderValue::from_str(&secs.to_string()) {
            resp.headers_mut().insert(RETRY_AFTER, val);
        }
    }
    if err.should_clear_cookie() {
        let cleared = build_clear_cookie(&session_cfg.cookie_name, session_cfg.cookie_secure);
        if let Ok(val) = HeaderValue::from_str(&cleared) {
            resp.headers_mut().append(SET_COOKIE, val);
        }
    }
    resp
}
