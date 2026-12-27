use std::collections::HashMap;
use std::fs;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;

use super::duration::parse_duration_str;
use super::{
    decode_session_key, load_config_from, load_healthcheck_port, load_healthcheck_port_from,
    validate_config, AppConfig,
};

fn load_valid_config() -> AppConfig {
    let mut env = HashMap::new();
    env.insert("SESSION_KEY".to_string(), "ab".repeat(32));
    load_config_from("config/default.yaml", None, |k| env.get(k).cloned()).unwrap()
}

#[test]
fn loads_default_yaml_with_overlay_env_and_secret_file() {
    let dir = tempfile::tempdir().unwrap();
    let overlay_path = dir.path().join("overlay.yaml");
    let secret_path = dir.path().join("session_key");
    let raw_key = [42u8; 32];
    fs::write(&secret_path, STANDARD.encode(raw_key)).unwrap();
    fs::write(
        &overlay_path,
        "server:\n  port: 8090\nsession:\n  cookie_secure: true\n",
    )
    .unwrap();

    let mut env = HashMap::new();
    env.insert(
        "SESSION_KEY_FILE".to_string(),
        secret_path.to_string_lossy().to_string(),
    );
    env.insert("RATE_LIMIT_AUTH_PER_MINUTE".to_string(), "25".to_string());
    env.insert("TRUST_PROXY_HEADERS".to_string(), "true".to_string());
    env.insert("JWT_ISSUER".to_string(), "custom-issuer".to_string());
    env.insert("JWT_AUDIENCE".to_string(), "custom-aud".to_string());
    env.insert(
        "OTEL_EXPORTER_OTLP_ENDPOINT".to_string(),
        "http://otel-lgtm:4318".to_string(),
    );

    let cfg = load_config_from(
        "config/default.yaml",
        Some(overlay_path.to_str().unwrap()),
        |k| env.get(k).cloned(),
    )
    .unwrap();

    assert_eq!(cfg.server.port, 8090);
    assert!(cfg.server.trust_proxy_headers);
    assert!(cfg.session.cookie_secure);
    assert_eq!(cfg.rate_limit.auth_per_minute, 25);
    assert_eq!(cfg.auth.issuer, "custom-issuer");
    assert_eq!(cfg.auth.audience, "custom-aud");
    assert_eq!(cfg.session_key, raw_key);
    assert_eq!(
        cfg.observability.otlp_endpoint(),
        Some("http://otel-lgtm:4318")
    );
    assert_eq!(
        cfg.logging.tracing_filter_directive().unwrap(),
        "rivendell_forge_gateway=info"
    );
}

#[test]
fn debug_and_display_redact_session_key() {
    let cfg = load_valid_config();
    let dbg = format!("{cfg:?}");
    let disp = format!("{cfg}");

    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("171, 171, 171"));
    assert!(disp.contains("session_key=[REDACTED]"));
    assert!(!disp.contains("171"));
}

#[test]
fn rejects_unknown_yaml_fields_including_legacy_jwt_issuer() {
    let dir = tempfile::tempdir().unwrap();
    let overlay_path = dir.path().join("bad-overlay.yaml");
    fs::write(&overlay_path, "auth:\n  jwt_issuer: legacy\n").unwrap();

    let mut env = HashMap::new();
    env.insert("SESSION_KEY".to_string(), "ab".repeat(32));

    let err = load_config_from(
        "config/default.yaml",
        Some(overlay_path.to_str().unwrap()),
        |k| env.get(k).cloned(),
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("unknown field"));
}

#[test]
fn port_precedence_and_yaml_aware_healthcheck_port_without_session_key() {
    let dir = tempfile::tempdir().unwrap();
    let overlay_path = dir.path().join("port-overlay.yaml");
    fs::write(&overlay_path, "server:\n  port: 8095\n").unwrap();

    // Base default without SESSION_KEY
    assert_eq!(
        load_healthcheck_port_from("config/default.yaml", None, |_| None).unwrap(),
        8080
    );
    // Overlay port without SESSION_KEY
    assert_eq!(
        load_healthcheck_port_from(
            "config/default.yaml",
            Some(overlay_path.to_str().unwrap()),
            |_| None
        )
        .unwrap(),
        8095
    );
    // SERVER_PORT alias overrides YAML
    assert_eq!(
        load_healthcheck_port_from(
            "config/default.yaml",
            Some(overlay_path.to_str().unwrap()),
            |k| (k == "SERVER_PORT").then(|| "8096".to_string())
        )
        .unwrap(),
        8096
    );
    // PORT takes precedence over SERVER_PORT
    let mut env = HashMap::new();
    env.insert("PORT".to_string(), "8097".to_string());
    env.insert("SERVER_PORT".to_string(), "8096".to_string());
    assert_eq!(
        load_healthcheck_port_from(
            "config/default.yaml",
            Some(overlay_path.to_str().unwrap()),
            |k| env.get(k).cloned()
        )
        .unwrap(),
        8097
    );
    // Full load_config_from also respects PORT > SERVER_PORT
    env.insert("SESSION_KEY".to_string(), "ab".repeat(32));
    let cfg = load_config_from("config/default.yaml", None, |k| env.get(k).cloned()).unwrap();
    assert_eq!(cfg.server.port, 8097);
}

#[test]
fn validates_zero_durations_empty_auth_claims_and_sampler() {
    let base = load_valid_config();
    assert!(validate_config(&base).is_ok());

    let mut bad = base.clone();
    bad.server.shutdown_timeout = Duration::ZERO;
    assert!(validate_config(&bad).is_err());

    let mut bad = base.clone();
    bad.proxy.request_timeout = Duration::ZERO;
    assert!(validate_config(&bad).is_err());

    let mut bad = base.clone();
    bad.auth.jwks_cache_ttl = Duration::ZERO;
    assert!(validate_config(&bad).is_err());

    let mut bad = base.clone();
    bad.auth.jwks_min_refresh_interval = Duration::ZERO;
    assert!(validate_config(&bad).is_err());

    let mut bad = base.clone();
    bad.auth.jwks_http_timeout = Duration::ZERO;
    assert!(validate_config(&bad).is_err());

    let mut bad = base.clone();
    bad.session.cookie_max_age = Duration::ZERO;
    assert!(validate_config(&bad).is_err());

    let mut bad = base.clone();
    bad.health.probe_timeout = Duration::ZERO;
    assert!(validate_config(&bad).is_err());

    let mut bad = base.clone();
    bad.auth.issuer = "   ".into();
    assert!(validate_config(&bad).is_err());

    let mut bad = base.clone();
    bad.auth.audience = "".into();
    assert!(validate_config(&bad).is_err());

    // Invalid sampler rejected even when otlp_endpoint is empty
    let mut bad = base.clone();
    bad.observability.otlp_endpoint = "".into();
    bad.observability.sampler = "bogus_sampler".into();
    assert!(validate_config(&bad).is_err());

    // HTTPS upstreams are permitted; non-HTTP(S) schemes are rejected.
    let mut https_ok = base.clone();
    https_ok.upstreams.identity = "https://identity.rivendell.internal".into();
    assert!(validate_config(&https_ok).is_ok());

    let mut bad = base.clone();
    bad.upstreams.identity = "ftp://identity.rivendell.internal".into();
    assert!(validate_config(&bad).is_err());

    // Zero port / max_body_bytes / empty cookie_name rejected.
    let mut bad = base.clone();
    bad.server.port = 0;
    assert!(validate_config(&bad).is_err());

    let mut bad = base.clone();
    bad.proxy.max_body_bytes = 0;
    assert!(validate_config(&bad).is_err());

    let mut bad = base.clone();
    bad.session.cookie_name = "  ".into();
    assert!(validate_config(&bad).is_err());

    // Either empty CSRF header_name or empty header_value is rejected independently.
    let mut bad = base.clone();
    bad.csrf.header_name = " ".into();
    assert!(validate_config(&bad).is_err());

    let mut bad = base.clone();
    bad.csrf.header_value = "".into();
    assert!(validate_config(&bad).is_err());

    // Either zero auth_per_minute or zero auth_burst is rejected independently.
    let mut bad = base.clone();
    bad.rate_limit.auth_per_minute = 0;
    assert!(validate_config(&bad).is_err());

    let mut bad = base.clone();
    bad.rate_limit.auth_burst = 0;
    assert!(validate_config(&bad).is_err());

    // Out-of-range or non-finite sampler_arg is rejected.
    for invalid_arg in [f64::NAN, f64::INFINITY, -0.1, 1.1] {
        let mut bad = base.clone();
        bad.observability.sampler_arg = invalid_arg;
        assert!(validate_config(&bad).is_err());
    }
}

#[test]
fn parses_false_and_invalid_boolean_env_overrides() {
    let dir = tempfile::tempdir().unwrap();
    let overlay_path = dir.path().join("bool-overlay.yaml");
    fs::write(
        &overlay_path,
        "server:\n  trust_proxy_headers: true\nsession:\n  cookie_secure: true\n",
    )
    .unwrap();

    for (val_a, val_b) in [("false", "0"), ("no", "FALSE")] {
        let mut env = HashMap::new();
        env.insert("SESSION_KEY".to_string(), "ab".repeat(32));
        env.insert("TRUST_PROXY_HEADERS".to_string(), val_a.to_string());
        env.insert("SESSION_COOKIE_SECURE".to_string(), val_b.to_string());

        let cfg = load_config_from(
            "config/default.yaml",
            Some(overlay_path.to_str().unwrap()),
            |k| env.get(k).cloned(),
        )
        .unwrap();
        assert!(!cfg.server.trust_proxy_headers);
        assert!(!cfg.session.cookie_secure);
    }

    let mut bad_env = HashMap::new();
    bad_env.insert("SESSION_KEY".to_string(), "ab".repeat(32));
    bad_env.insert("TRUST_PROXY_HEADERS".to_string(), "maybe".to_string());
    assert!(load_config_from("config/default.yaml", None, |k| bad_env.get(k).cloned()).is_err());
}

#[test]
fn default_healthcheck_port_reads_local_default_yaml() {
    assert_eq!(load_healthcheck_port().unwrap(), 8080);
}

#[test]
fn fails_fast_without_session_key_or_invalid_key() {
    let err = load_config_from("config/default.yaml", None, |_| None).unwrap_err();
    assert!(err.to_string().contains("session key"));

    assert!(decode_session_key("").is_err());
    assert!(decode_session_key("too-short").is_err());
    assert_eq!(decode_session_key(&"ab".repeat(32)).unwrap(), [0xabu8; 32]);

    // 43-char URL-safe base64 key made entirely of ASCII hex digits must still decode as base64,
    // not hex (ensuring hex fast-path requires BOTH len == 64 AND all hex digits).
    let b64_all_hex = "A".repeat(43);
    assert_eq!(decode_session_key(&b64_all_hex).unwrap(), [0u8; 32]);
}

#[test]
fn parses_durations_and_rejects_invalid_values() {
    assert_eq!(parse_duration_str("250ms").unwrap().as_millis(), 250);
    assert_eq!(parse_duration_str("15s").unwrap().as_secs(), 15);
    assert_eq!(parse_duration_str("5m").unwrap().as_secs(), 300);
    assert_eq!(parse_duration_str("2h").unwrap().as_secs(), 7200);
    assert!(parse_duration_str("").is_err());
    assert!(parse_duration_str("10d").is_err());
}
