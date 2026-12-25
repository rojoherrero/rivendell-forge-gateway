use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use http::HeaderValue;
use opentelemetry::trace::Status;
use tracing::Instrument;
use tracing_opentelemetry::OpenTelemetrySpanExt;
use uuid::Uuid;

use crate::observability::extract_http_headers;

/// Request extension holding the normalized `X-Request-Id` for downstream handlers.
#[derive(Debug, Clone)]
pub struct RequestId(pub String);

/// Assigns or preserves `X-Request-Id`, opens the root OpenTelemetry `SERVER` span
/// (skipping `/healthz` and `/readyz` per ADR 0012), and echoes `X-Request-Id` on responses.
pub async fn trace_and_request_id(mut req: Request, next: Next) -> Response {
    let req_id = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    req.extensions_mut().insert(RequestId(req_id.clone()));

    let path = req.uri().path().to_string();
    let method = req.method().to_string();

    let mut resp = if path == "/healthz" || path == "/readyz" {
        next.run(req).await
    } else {
        let parent_cx = extract_http_headers(req.headers());
        let span = tracing::info_span!(
            "http.server.request",
            otel.name = %format!("{method} {path}"),
            otel.kind = "server",
            http.request.method = %method,
            url.path = %path,
            request_id = %req_id,
            http.response.status_code = tracing::field::Empty,
            otel.status_code = tracing::field::Empty,
        );
        let _ = span.set_parent(parent_cx);

        let response = next.run(req).instrument(span.clone()).await;
        let status_u16 = response.status().as_u16();
        span.record("http.response.status_code", i64::from(status_u16));
        if status_u16 >= 500 {
            span.record("otel.status_code", "ERROR");
            span.set_status(Status::error(format!("HTTP {status_u16}")));
        }
        response
    };

    if let Ok(val) = HeaderValue::from_str(&req_id) {
        resp.headers_mut().insert("x-request-id", val);
    }
    resp
}
