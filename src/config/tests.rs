use std::collections::HashMap;
use std::fs;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;

use super::duration::parse_duration_str;
use super::{decode_session_key, load_config_from};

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
    assert_eq!(cfg.session_key, raw_key);
    assert_eq!(
        cfg.observability.otlp_endpoint(),
        Some("http://otel-lgtm:4318")
    );
}

#[test]
fn fails_fast_without_session_key_or_invalid_key() {
    let err = load_config_from("config/default.yaml", None, |_| None).unwrap_err();
    assert!(err.to_string().contains("session key"));

    assert!(decode_session_key("").is_err());
    assert!(decode_session_key("too-short").is_err());
    assert_eq!(decode_session_key(&"ab".repeat(32)).unwrap(), [0xabu8; 32]);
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
