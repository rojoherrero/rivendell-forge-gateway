use std::fmt;
use std::time::Duration;

use anyhow::bail;
use serde::Deserialize;

use super::duration::deserialize_duration;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppConfig {
    pub server: ServerConfig,
    pub upstreams: UpstreamsConfig,
    pub proxy: ProxyConfig,
    pub auth: AuthConfig,
    pub session: SessionConfig,
    pub csrf: CsrfConfig,
    pub rate_limit: RateLimitConfig,
    pub health: HealthConfig,
    pub logging: LoggingConfig,
    pub observability: ObservabilityConfig,
    #[serde(skip)]
    pub session_key: [u8; 32],
}

impl fmt::Debug for AppConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppConfig")
            .field("server", &self.server)
            .field("upstreams", &self.upstreams)
            .field("proxy", &self.proxy)
            .field("auth", &self.auth)
            .field("session", &self.session)
            .field("csrf", &self.csrf)
            .field("rate_limit", &self.rate_limit)
            .field("health", &self.health)
            .field("logging", &self.logging)
            .field("observability", &self.observability)
            .field("session_key", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Display for AppConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "AppConfig(port={}, service={}, session_key=[REDACTED])",
            self.server.port, self.observability.service_name
        )
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub port: u16,
    #[serde(deserialize_with = "deserialize_duration")]
    pub shutdown_timeout: Duration,
    pub trust_proxy_headers: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamsConfig {
    pub identity: String,
    pub smiths: String,
    pub materials: String,
    pub commissions: String,
    pub web: String,
    pub mf_inventory: String,
    pub mf_workforce: String,
    pub mf_commerce: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    #[serde(deserialize_with = "deserialize_duration")]
    pub request_timeout: Duration,
    pub max_body_bytes: usize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    pub jwks_url: String,
    #[serde(deserialize_with = "deserialize_duration")]
    pub jwks_cache_ttl: Duration,
    #[serde(deserialize_with = "deserialize_duration")]
    pub jwks_min_refresh_interval: Duration,
    #[serde(deserialize_with = "deserialize_duration")]
    pub jwks_http_timeout: Duration,
    pub issuer: String,
    pub audience: String,
    #[serde(deserialize_with = "deserialize_duration")]
    pub jwt_leeway: Duration,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionConfig {
    pub cookie_name: String,
    pub cookie_secure: bool,
    #[serde(deserialize_with = "deserialize_duration")]
    pub cookie_max_age: Duration,
    #[serde(deserialize_with = "deserialize_duration")]
    pub refresh_skew: Duration,
    #[serde(deserialize_with = "deserialize_duration")]
    pub refresh_grace_ttl: Duration,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CsrfConfig {
    pub header_name: String,
    pub header_value: String,
    pub allowed_origins: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    pub auth_per_minute: u32,
    pub auth_burst: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthConfig {
    #[serde(deserialize_with = "deserialize_duration")]
    pub probe_timeout: Duration,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingConfig {
    pub level: String,
    pub dir: String,
}

impl LoggingConfig {
    pub fn log_dir(&self) -> Option<&str> {
        let trimmed = self.dir.trim();
        (!trimmed.is_empty()).then_some(trimmed)
    }

    pub fn tracing_filter_directive(&self) -> anyhow::Result<String> {
        let lvl = self.level.trim().to_ascii_lowercase();
        match lvl.as_str() {
            "trace" | "debug" | "info" | "warn" | "error" => {
                Ok(format!("rivendell_forge_gateway={lvl}"))
            }
            other => bail!("unsupported logging.level {other:?}"),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservabilityConfig {
    pub service_name: String,
    pub otlp_endpoint: String,
    pub sampler: String,
    pub sampler_arg: f64,
}

impl ObservabilityConfig {
    pub fn otlp_endpoint(&self) -> Option<&str> {
        let trimmed = self.otlp_endpoint.trim();
        (!trimmed.is_empty()).then_some(trimmed)
    }
}
