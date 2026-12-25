use std::collections::HashMap;
use std::time::{Duration, Instant};

use jsonwebtoken::DecodingKey;
use opentelemetry::trace::Status;
use serde::Deserialize;
use tokio::sync::{Mutex, RwLock};
use tracing::Instrument;
use tracing_opentelemetry::OpenTelemetrySpanExt;

use crate::domain::errors::GatewayError;
use crate::observability::inject_current_http_headers;

#[derive(Debug, Deserialize)]
struct JwksDocument {
    keys: Vec<JwkEntry>,
}

#[derive(Debug, Deserialize)]
struct JwkEntry {
    kty: String,
    crv: String,
    kid: String,
    alg: Option<String>,
    x: String,
}

struct KeyCache {
    keys: HashMap<String, DecodingKey>,
    last_fetched: Option<Instant>,
    last_attempt: Option<Instant>,
}

pub(super) struct JwksKeyStore {
    jwks_url: Option<String>,
    http_client: reqwest::Client,
    cache_ttl: Duration,
    min_refresh_interval: Duration,
    cache: RwLock<KeyCache>,
    refresh_lock: Mutex<()>,
}

impl JwksKeyStore {
    pub(super) fn new_remote(
        jwks_url: String,
        cache_ttl: Duration,
        min_refresh_interval: Duration,
        http_timeout: Duration,
    ) -> Result<Self, reqwest::Error> {
        let http_client = reqwest::Client::builder().timeout(http_timeout).build()?;
        Ok(Self {
            jwks_url: Some(jwks_url),
            http_client,
            cache_ttl,
            min_refresh_interval,
            cache: RwLock::new(KeyCache {
                keys: HashMap::new(),
                last_fetched: None,
                last_attempt: None,
            }),
            refresh_lock: Mutex::new(()),
        })
    }

    pub(super) fn from_static_keys(
        keys_b64url: Vec<(String, String)>,
    ) -> Result<Self, GatewayError> {
        let mut keys = HashMap::new();
        for (kid, x) in keys_b64url {
            let dk = DecodingKey::from_ed_components(&x)
                .map_err(|e| GatewayError::Internal(format!("invalid static ed25519 key: {e}")))?;
            keys.insert(kid, dk);
        }
        let now = Instant::now();
        Ok(Self {
            jwks_url: None,
            http_client: reqwest::Client::new(),
            cache_ttl: Duration::from_secs(3600),
            min_refresh_interval: Duration::from_secs(3600),
            cache: RwLock::new(KeyCache {
                keys,
                last_fetched: Some(now),
                last_attempt: Some(now),
            }),
            refresh_lock: Mutex::new(()),
        })
    }

    pub(super) async fn refresh(&self) -> Result<(), GatewayError> {
        let _guard = self.refresh_lock.lock().await;
        self.fetch_and_update().await
    }

    async fn fetch_and_update(&self) -> Result<(), GatewayError> {
        let Some(ref url) = self.jwks_url else {
            return Ok(());
        };
        let span = tracing::info_span!(
            "http.client.jwks",
            otel.name = "GET /.well-known/jwks.json",
            otel.kind = "client",
            http.request.method = "GET",
            url.full = %url,
            http.response.status_code = tracing::field::Empty,
            otel.status_code = tracing::field::Empty,
        );

        let result = self.fetch_remote_jwks(url, &span).await;
        let now = Instant::now();
        let mut guard = self.cache.write().await;
        guard.last_attempt = Some(now);
        match result {
            Ok(parsed) => {
                guard.keys = parsed;
                guard.last_fetched = Some(now);
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    async fn fetch_remote_jwks(
        &self,
        url: &str,
        span: &tracing::Span,
    ) -> Result<HashMap<String, DecodingKey>, GatewayError> {
        let resp = async {
            let mut headers = http::HeaderMap::new();
            inject_current_http_headers(&mut headers);
            self.http_client
                .get(url)
                .headers(headers)
                .send()
                .await
                .map_err(|e| GatewayError::ServiceUnavailable(format!("fetch jwks: {e}")))
        }
        .instrument(span.clone())
        .await;

        let resp = match resp {
            Ok(resp) => resp,
            Err(err) => {
                span.record("otel.status_code", "ERROR");
                span.set_status(Status::error(err.to_string()));
                return Err(err);
            }
        };

        let status = resp.status();
        span.record("http.response.status_code", i64::from(status.as_u16()));
        if !status.is_success() {
            let msg = format!("jwks endpoint returned status {status}");
            span.record("otel.status_code", "ERROR");
            span.set_status(Status::error(msg.clone()));
            return Err(GatewayError::ServiceUnavailable(msg));
        }

        let doc: JwksDocument = resp.json().await.map_err(|e| {
            let msg = format!("parse jwks json: {e}");
            span.record("otel.status_code", "ERROR");
            span.set_status(Status::error(msg.clone()));
            GatewayError::ServiceUnavailable(msg)
        })?;

        Ok(parse_jwks_entries(doc.keys))
    }

    fn is_expired(&self, cache: &KeyCache) -> bool {
        cache
            .last_fetched
            .is_none_or(|t| t.elapsed() >= self.cache_ttl)
    }

    fn can_attempt_refresh(&self, cache: &KeyCache) -> bool {
        cache
            .last_attempt
            .is_none_or(|t| t.elapsed() >= self.min_refresh_interval)
    }

    pub(super) async fn get_key(&self, kid: &str) -> Result<Option<DecodingKey>, GatewayError> {
        let (found, expired, can_attempt) = {
            let guard = self.cache.read().await;
            (
                guard.keys.get(kid).cloned(),
                self.is_expired(&guard),
                self.can_attempt_refresh(&guard),
            )
        };

        if let Some(key) = found {
            if !expired || self.jwks_url.is_none() || !can_attempt {
                return Ok(Some(key));
            }
            let _refresh_guard = self.refresh_lock.lock().await;
            {
                let guard = self.cache.read().await;
                if !self.is_expired(&guard) {
                    return Ok(guard.keys.get(kid).cloned());
                }
                if !self.can_attempt_refresh(&guard) {
                    return Ok(guard.keys.get(kid).cloned().or(Some(key)));
                }
            }
            if let Err(err) = self.fetch_and_update().await {
                tracing::warn!(error = %err, "failed to refresh expired jwks; using cached key");
                return Ok(Some(key));
            }
            let guard = self.cache.read().await;
            return Ok(guard.keys.get(kid).cloned());
        }

        if self.jwks_url.is_none() || !can_attempt {
            return Ok(None);
        }

        let _refresh_guard = self.refresh_lock.lock().await;
        {
            let guard = self.cache.read().await;
            if let Some(key) = guard.keys.get(kid).cloned() {
                return Ok(Some(key));
            }
            if !self.can_attempt_refresh(&guard) {
                return Ok(None);
            }
        }
        self.fetch_and_update().await?;
        let guard = self.cache.read().await;
        Ok(guard.keys.get(kid).cloned())
    }

    pub(super) async fn try_refresh_after_signature_mismatch(
        &self,
        kid: &str,
    ) -> Option<DecodingKey> {
        self.jwks_url.as_ref()?;
        {
            let guard = self.cache.read().await;
            if !self.can_attempt_refresh(&guard) {
                return None;
            }
        }

        let _refresh_guard = self.refresh_lock.lock().await;
        {
            let guard = self.cache.read().await;
            if !self.can_attempt_refresh(&guard) {
                let recently_fetched = guard
                    .last_fetched
                    .is_some_and(|t| t.elapsed() < self.min_refresh_interval);
                return if recently_fetched {
                    guard.keys.get(kid).cloned()
                } else {
                    None
                };
            }
        }
        if let Err(err) = self.fetch_and_update().await {
            tracing::warn!(%kid, error = %err, "failed to refresh jwks after signature mismatch");
            return None;
        }
        let guard = self.cache.read().await;
        guard.keys.get(kid).cloned()
    }
}

fn parse_jwks_entries(entries: Vec<JwkEntry>) -> HashMap<String, DecodingKey> {
    let mut parsed = HashMap::new();
    for entry in entries {
        if entry.kty != "OKP" || entry.crv != "Ed25519" {
            continue;
        }
        if entry.alg.as_deref().is_some_and(|alg| alg != "EdDSA") {
            continue;
        }
        if let Ok(key) = DecodingKey::from_ed_components(&entry.x) {
            parsed.insert(entry.kid, key);
        }
    }
    parsed
}
