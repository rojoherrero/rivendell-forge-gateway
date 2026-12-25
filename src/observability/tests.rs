use std::fs;

use axum::routing::post;
use axum::Router;
use http::{HeaderMap, StatusCode};
use opentelemetry::trace::{TraceContextExt, TracerProvider};
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider};
use tokio::net::TcpListener;
use tracing_subscriber::layer::SubscriberExt;

use crate::config::{LoggingConfig, ObservabilityConfig};
use crate::logging::{DailyFileWriter, StdoutAndDailyFile};

use super::log_format::otel_json_fmt_layer;
use super::otlp_logs::{build_logger_provider, is_internal_telemetry_target, logs_endpoint};
use super::propagation::{
    current_trace_and_span_ids, extract_http_headers, inject_current_http_headers,
};
use super::tracer::{
    build_sampler, build_tracer_provider, build_tracing_subscriber, traces_endpoint,
    ReqwestOtlpHttpClient, TracerGuard, OTLP_HTTP_TIMEOUT,
};
use opentelemetry_http::{Bytes, HttpClient};
use tracing_subscriber::fmt::MakeWriter;

#[test]
fn endpoints_samplers_and_internal_targets() {
    assert_eq!(
        traces_endpoint("http://otel-lgtm:4318/"),
        "http://otel-lgtm:4318/v1/traces"
    );
    assert_eq!(
        traces_endpoint("http://otel-lgtm:4318/v1/traces"),
        "http://otel-lgtm:4318/v1/traces"
    );
    assert_eq!(
        logs_endpoint("http://otel-lgtm:4318"),
        "http://otel-lgtm:4318/v1/logs"
    );
    assert_eq!(
        logs_endpoint("http://otel-lgtm:4318/v1/logs"),
        "http://otel-lgtm:4318/v1/logs"
    );

    for name in [
        "always_on",
        "always_off",
        "traceidratio",
        "parentbased_always_on",
        "parentbased_always_off",
        "parentbased_traceidratio",
    ] {
        assert!(build_sampler(name, 0.5).is_ok());
    }
    assert!(build_sampler("bogus", 1.0).is_err());
    assert!(build_sampler("always_on", 2.0).is_err());

    assert!(is_internal_telemetry_target("opentelemetry_sdk::trace"));
    assert!(is_internal_telemetry_target("hyper::client"));
    assert!(is_internal_telemetry_target("reqwest::connect"));
    assert!(is_internal_telemetry_target("h2::codec"));
    assert!(!is_internal_telemetry_target("rivendell_forge_gateway"));
}

#[test]
fn daily_file_writer_and_otel_json_formatter() {
    let dir = tempfile::tempdir().unwrap();
    let writer = DailyFileWriter::new(dir.path(), "gateway").unwrap();
    let tee = StdoutAndDailyFile::new(writer.clone());
    use std::io::Write;
    let mut handle = tee.make_writer();
    writeln!(handle, "{{\"msg\":\"hello\"}}").unwrap();
    handle.flush().unwrap();

    let entries: Vec<_> = fs::read_dir(dir.path()).unwrap().collect();
    assert_eq!(entries.len(), 1);
    let content = fs::read_to_string(entries[0].as_ref().unwrap().path()).unwrap();
    assert!(content.contains("hello"));

    // Verify OtelJsonFormat enriches logs with trace_id and span_id when inside an active span
    opentelemetry::global::set_text_map_propagator(TraceContextPropagator::new());
    let exporter = InMemorySpanExporter::default();
    let provider = SdkTracerProvider::builder()
        .with_simple_exporter(exporter)
        .build();
    let tracer = provider.tracer("gateway-test");
    let otel_layer = tracing_opentelemetry::layer().with_tracer(tracer);
    let subscriber = tracing_subscriber::Registry::default()
        .with(otel_layer)
        .with(otel_json_fmt_layer().with_writer(StdoutAndDailyFile::new(writer)));

    tracing::subscriber::with_default(subscriber, || {
        let span = tracing::info_span!("test_root");
        let _entered = span.enter();
        let ids = current_trace_and_span_ids();
        assert!(ids.is_some());
        let mut headers = HeaderMap::new();
        inject_current_http_headers(&mut headers);
        assert!(headers.contains_key("traceparent"));
        let extracted = extract_http_headers(&headers);
        assert!(extracted.span().span_context().is_valid());
        tracing::info!("correlated event");
    });

    let updated = fs::read_to_string(entries[0].as_ref().unwrap().path()).unwrap();
    assert!(updated.contains("\"trace_id\""));
    assert!(updated.contains("\"span_id\""));
}

#[test]
fn daily_file_writer_rolls_over_when_utc_date_advances() {
    use chrono::NaiveDate;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;

    let dir = tempfile::tempdir().unwrap();
    let day = Arc::new(AtomicU32::new(25));
    let day_clone = Arc::clone(&day);
    let writer = DailyFileWriter::with_clock(
        dir.path(),
        "gateway",
        Box::new(move || {
            NaiveDate::from_ymd_opt(2026, 12, day_clone.load(Ordering::SeqCst)).unwrap()
        }),
    )
    .unwrap();

    writer.write_bytes(b"day-25-line\n").unwrap();
    day.store(26, Ordering::SeqCst);
    writer.write_bytes(b"day-26-line\n").unwrap();

    let day25 = fs::read_to_string(dir.path().join("gateway-2026-12-25.log")).unwrap();
    let day26 = fs::read_to_string(dir.path().join("gateway-2026-12-26.log")).unwrap();
    assert!(day25.contains("day-25-line"));
    assert!(!day25.contains("day-26-line"));
    assert!(day26.contains("day-26-line"));
}

#[tokio::test]
async fn builds_noop_and_otlp_providers_and_shuts_down_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let noop_obs = ObservabilityConfig {
        service_name: "rivendell-forge-gateway".into(),
        otlp_endpoint: "".into(),
        sampler: "parentbased_always_on".into(),
        sampler_arg: 1.0,
    };
    let log_cfg = LoggingConfig {
        level: "info".into(),
        dir: dir.path().to_string_lossy().to_string(),
    };
    assert!(build_tracer_provider(&noop_obs).unwrap().is_none());
    assert!(build_logger_provider(&noop_obs).unwrap().is_none());

    let (_, guard) = build_tracing_subscriber(&noop_obs, &log_cfg).unwrap();
    assert!(!guard.is_enabled());
    guard.shutdown().await;
    TracerGuard::noop().shutdown().await;

    // Spin up a dummy OTLP HTTP receiver and verify active OTLP providers + ReqwestOtlpHttpClient
    let app = Router::new()
        .route("/v1/traces", post(|| async { StatusCode::OK }))
        .route("/v1/logs", post(|| async { StatusCode::OK }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let http_client = ReqwestOtlpHttpClient::new(OTLP_HTTP_TIMEOUT).unwrap();
    let req = http::Request::builder()
        .method("POST")
        .uri(format!("http://{addr}/v1/traces"))
        .body(Bytes::from_static(b"ok"))
        .unwrap();
    let resp = http_client.send_bytes(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let active_obs = ObservabilityConfig {
        service_name: "rivendell-forge-gateway".into(),
        otlp_endpoint: format!("http://{addr}"),
        sampler: "parentbased_always_on".into(),
        sampler_arg: 1.0,
    };
    let (subscriber, active_guard) = build_tracing_subscriber(&active_obs, &log_cfg).unwrap();
    assert!(active_guard.is_enabled());
    tracing::subscriber::with_default(subscriber, || {
        let span = tracing::info_span!("otlp_root");
        let _g = span.enter();
        tracing::info!("otlp log event");
    });
    active_guard.shutdown().await;
}
