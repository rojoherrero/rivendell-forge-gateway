use std::fs;
use std::path::Path;

use anyhow::{bail, Context};
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_yaml_ng::Value;
use url::Url;

use super::duration::parse_duration_str;
use super::schema::AppConfig;

const BAKED_DEFAULT_PATH: &str = "/etc/forge/default.yaml";
const LOCAL_DEFAULT_PATH: &str = "config/default.yaml";

/// Loads configuration through ADR 0011's 4-layer hierarchy:
/// 1. Baked/local `default.yaml`
/// 2. Optional `CONFIG_FILE` YAML overlay
/// 3. Standard environment variable overrides
/// 4. Required `SESSION_KEY_FILE` / `SESSION_KEY` secret (32-byte AES-256-GCM key)
pub fn load_config() -> anyhow::Result<AppConfig> {
    let base_path = if Path::new(BAKED_DEFAULT_PATH).exists() {
        BAKED_DEFAULT_PATH
    } else {
        LOCAL_DEFAULT_PATH
    };
    let overlay = std::env::var("CONFIG_FILE")
        .ok()
        .filter(|v| !v.trim().is_empty());
    load_config_from(base_path, overlay.as_deref(), |k| std::env::var(k).ok())
}

pub fn load_config_from<F>(
    base_path: &str,
    overlay_path: Option<&str>,
    get_env: F,
) -> anyhow::Result<AppConfig>
where
    F: Fn(&str) -> Option<String>,
{
    let base_raw =
        fs::read_to_string(base_path).with_context(|| format!("read base config {base_path}"))?;
    let mut merged: Value = serde_yaml_ng::from_str(&base_raw)
        .with_context(|| format!("parse base config {base_path}"))?;

    if let Some(path) = overlay_path {
        let overlay_raw =
            fs::read_to_string(path).with_context(|| format!("read overlay config {path}"))?;
        let overlay_val: Value = serde_yaml_ng::from_str(&overlay_raw)
            .with_context(|| format!("parse overlay config {path}"))?;
        deep_merge(&mut merged, overlay_val);
    }

    let mut cfg: AppConfig =
        serde_yaml_ng::from_value(merged).context("deserialize merged gateway config")?;

    apply_env_overrides(&mut cfg, &get_env)?;
    cfg.session_key = load_session_key(&get_env)?;
    validate_config(&cfg)?;
    Ok(cfg)
}

fn deep_merge(base: &mut Value, overlay: Value) {
    match (base, overlay) {
        (Value::Mapping(base_map), Value::Mapping(overlay_map)) => {
            for (k, v) in overlay_map {
                if let Some(existing) = base_map.get_mut(&k) {
                    deep_merge(existing, v);
                } else {
                    base_map.insert(k, v);
                }
            }
        }
        (slot, new_val) => *slot = new_val,
    }
}

fn apply_env_overrides<F>(cfg: &mut AppConfig, get_env: &F) -> anyhow::Result<()>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(v) = non_empty(get_env("SERVER_PORT")) {
        cfg.server.port = v.parse().context("parse SERVER_PORT")?;
    }
    if let Some(v) = non_empty(get_env("TRUST_PROXY_HEADERS")) {
        cfg.server.trust_proxy_headers = parse_bool(&v, "TRUST_PROXY_HEADERS")?;
    }
    if let Some(v) = non_empty(get_env("JWKS_URL")) {
        cfg.auth.jwks_url = v;
    }
    if let Some(v) = non_empty(get_env("SESSION_COOKIE_SECURE")) {
        cfg.session.cookie_secure = parse_bool(&v, "SESSION_COOKIE_SECURE")?;
    }
    if let Some(v) = non_empty(get_env("RATE_LIMIT_AUTH_PER_MINUTE")) {
        cfg.rate_limit.auth_per_minute = v.parse().context("parse RATE_LIMIT_AUTH_PER_MINUTE")?;
    }
    if let Some(v) = non_empty(get_env("RATE_LIMIT_AUTH_BURST")) {
        cfg.rate_limit.auth_burst = v.parse().context("parse RATE_LIMIT_AUTH_BURST")?;
    }
    if let Some(v) = non_empty(get_env("PROXY_REQUEST_TIMEOUT")) {
        cfg.proxy.request_timeout = parse_duration_str(&v).map_err(anyhow::Error::msg)?;
    }
    if let Some(v) = non_empty(get_env("LOG_LEVEL")) {
        cfg.logging.level = v;
    }
    if let Some(v) = get_env("LOG_DIR") {
        cfg.logging.dir = v;
    }
    if let Some(v) = non_empty(get_env("OTEL_SERVICE_NAME")) {
        cfg.observability.service_name = v;
    }
    if let Some(v) = get_env("OTEL_EXPORTER_OTLP_ENDPOINT") {
        cfg.observability.otlp_endpoint = v;
    }
    if let Some(v) = non_empty(get_env("OTEL_TRACES_SAMPLER")) {
        cfg.observability.sampler = v;
    }
    if let Some(v) = non_empty(get_env("OTEL_TRACES_SAMPLER_ARG")) {
        cfg.observability.sampler_arg = v.parse().context("parse OTEL_TRACES_SAMPLER_ARG")?;
    }
    Ok(())
}

fn load_session_key<F>(get_env: &F) -> anyhow::Result<[u8; 32]>
where
    F: Fn(&str) -> Option<String>,
{
    let raw = if let Some(path) = non_empty(get_env("SESSION_KEY_FILE")) {
        fs::read_to_string(&path).with_context(|| format!("read SESSION_KEY_FILE {path}"))?
    } else if let Some(val) = non_empty(get_env("SESSION_KEY")) {
        val
    } else {
        bail!("missing required gateway session key (set SESSION_KEY_FILE or SESSION_KEY)");
    };
    decode_session_key(&raw)
}

pub fn decode_session_key(raw: &str) -> anyhow::Result<[u8; 32]> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("session key must not be empty");
    }
    let decoded = if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        decode_hex(trimmed)?
    } else {
        STANDARD
            .decode(trimmed)
            .or_else(|_| URL_SAFE.decode(trimmed))
            .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
            .context("session key must be 32 bytes encoded as base64 or 64-char hex")?
    };
    let arr: [u8; 32] = decoded.try_into().map_err(|v: Vec<u8>| {
        anyhow::anyhow!(
            "session key must decode to exactly 32 bytes (got {})",
            v.len()
        )
    })?;
    Ok(arr)
}

fn decode_hex(s: &str) -> anyhow::Result<Vec<u8>> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let chunk = std::str::from_utf8(pair)?;
        out.push(u8::from_str_radix(chunk, 16)?);
    }
    Ok(out)
}

pub fn validate_config(cfg: &AppConfig) -> anyhow::Result<()> {
    if cfg.server.port == 0 {
        bail!("server.port must be > 0");
    }
    for (name, url_str) in [
        ("upstreams.identity", &cfg.upstreams.identity),
        ("upstreams.smiths", &cfg.upstreams.smiths),
        ("upstreams.materials", &cfg.upstreams.materials),
        ("upstreams.commissions", &cfg.upstreams.commissions),
        ("upstreams.web", &cfg.upstreams.web),
        ("upstreams.mf_inventory", &cfg.upstreams.mf_inventory),
        ("upstreams.mf_workforce", &cfg.upstreams.mf_workforce),
        ("upstreams.mf_commerce", &cfg.upstreams.mf_commerce),
        ("auth.jwks_url", &cfg.auth.jwks_url),
    ] {
        let parsed = Url::parse(url_str).with_context(|| format!("invalid URL for {name}"))?;
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            bail!("{name} must use http or https scheme");
        }
    }
    if cfg.proxy.max_body_bytes == 0 {
        bail!("proxy.max_body_bytes must be > 0");
    }
    if cfg.session.cookie_name.trim().is_empty() {
        bail!("session.cookie_name must not be empty");
    }
    if cfg.csrf.header_name.trim().is_empty() || cfg.csrf.header_value.trim().is_empty() {
        bail!("csrf.header_name and csrf.header_value must not be empty");
    }
    if cfg.rate_limit.auth_per_minute == 0 || cfg.rate_limit.auth_burst == 0 {
        bail!("rate_limit.auth_per_minute and auth_burst must be > 0");
    }
    cfg.logging.tracing_filter_directive()?;
    if !cfg.observability.sampler_arg.is_finite()
        || !(0.0..=1.0).contains(&cfg.observability.sampler_arg)
    {
        bail!("observability.sampler_arg must be in 0.0..=1.0");
    }
    Ok(())
}

fn non_empty(v: Option<String>) -> Option<String> {
    v.and_then(|s| {
        let t = s.trim();
        (!t.is_empty()).then(|| t.to_string())
    })
}

fn parse_bool(raw: &str, name: &str) -> anyhow::Result<bool> {
    match raw.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        _ => bail!("invalid boolean for {name}: {raw:?}"),
    }
}
