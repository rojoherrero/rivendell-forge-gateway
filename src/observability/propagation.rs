use opentelemetry::global;
use opentelemetry::trace::TraceContextExt;
use opentelemetry::Context;
use opentelemetry_http::{HeaderExtractor, HeaderInjector};
use tracing_opentelemetry::OpenTelemetrySpanExt;

/// Extracts W3C Trace Context from incoming HTTP headers.
pub fn extract_http_headers(headers: &http::HeaderMap) -> Context {
    global::get_text_map_propagator(|propagator| propagator.extract(&HeaderExtractor(headers)))
}

/// Injects an explicit OpenTelemetry `Context` into outbound HTTP headers.
pub fn inject_http_headers(cx: &Context, headers: &mut http::HeaderMap) {
    global::get_text_map_propagator(|propagator| {
        propagator.inject_context(cx, &mut HeaderInjector(headers));
    });
}

/// Injects the active tracing span's W3C Trace Context into outbound HTTP headers.
pub fn inject_current_http_headers(headers: &mut http::HeaderMap) {
    let cx = tracing::Span::current().context();
    inject_http_headers(&cx, headers);
}

/// Returns `(trace_id, span_id)` as lowercase hex strings (`32` and `16` chars)
/// when an active valid OpenTelemetry span exists, or `None` otherwise.
pub fn current_trace_and_span_ids() -> Option<(String, String)> {
    let tracing_cx = tracing::Span::current().context();
    if let Some(ids) = span_ids_from_context(&tracing_cx) {
        return Some(ids);
    }
    let ambient_cx = Context::current();
    span_ids_from_context(&ambient_cx)
}

fn span_ids_from_context(cx: &Context) -> Option<(String, String)> {
    let span = cx.span();
    let sc = span.span_context();
    if !sc.is_valid() {
        return None;
    }
    Some((sc.trace_id().to_string(), sc.span_id().to_string()))
}
