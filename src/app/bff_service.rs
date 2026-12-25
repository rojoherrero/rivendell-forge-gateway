use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::domain::errors::GatewayError;
use crate::domain::model::{AggregatedHealth, AuthUser, ResolvedApiAuth, SessionTokens};
use crate::domain::ports::{HealthProber, IdentityClient, SessionCipher, TokenVerifier};

use super::session_manager::SessionManager;

/// Core application service implementing the Lean Token-Handler BFF,
/// Defense-in-Depth edge JWT verification, and aggregated health checks.
pub struct BffService {
    cipher: Arc<dyn SessionCipher>,
    verifier: Arc<dyn TokenVerifier>,
    identity: Arc<dyn IdentityClient>,
    health_prober: Arc<dyn HealthProber>,
    sessions: SessionManager,
    refresh_skew: Duration,
}

impl BffService {
    pub fn new(
        cipher: Arc<dyn SessionCipher>,
        verifier: Arc<dyn TokenVerifier>,
        identity: Arc<dyn IdentityClient>,
        health_prober: Arc<dyn HealthProber>,
        refresh_skew: Duration,
        refresh_grace_ttl: Duration,
    ) -> Self {
        let sessions = SessionManager::new(Arc::clone(&identity), refresh_grace_ttl);
        Self {
            cipher,
            verifier,
            identity,
            health_prober,
            sessions,
            refresh_skew,
        }
    }

    /// Authenticates a browser user against `identity`, fetches their profile,
    /// and seals the token pair into an AEAD cookie value.
    pub async fn login(
        &self,
        email: &str,
        password: &str,
        request_id: &str,
    ) -> Result<(AuthUser, String), GatewayError> {
        let tokens = self.identity.login(email, password, request_id).await?;
        let user = self
            .identity
            .get_me(&tokens.access_token, request_id)
            .await?;
        let sealed = self.cipher.seal(&tokens)?;
        Ok((user, sealed))
    }

    /// Resolves the current browser session from an encrypted cookie,
    /// refreshing transparently if expired or within `refresh_skew`.
    pub async fn session(
        &self,
        sealed_cookie: Option<&str>,
        request_id: &str,
    ) -> Result<(AuthUser, Option<String>), GatewayError> {
        let Some(raw_cookie) = sealed_cookie.filter(|s| !s.trim().is_empty()) else {
            return Err(GatewayError::Unauthorized(
                "no active browser session".to_string(),
            ));
        };

        let resolved = self.resolve_cookie_session(raw_cookie, request_id).await?;
        let user = self
            .identity
            .get_me(&resolved.bearer_token, request_id)
            .await
            .map_err(|err| match err {
                GatewayError::Unauthorized(msg) => GatewayError::UnauthorizedClearCookie(msg),
                other => other,
            })?;
        Ok((user, resolved.updated_cookie))
    }

    /// Best-effort revokes the session's refresh token in `identity` and evicts
    /// any local grace-cache entry. Always succeeds so the caller clears the cookie.
    pub async fn logout(&self, sealed_cookie: Option<&str>, request_id: &str) {
        let Some(raw_cookie) = sealed_cookie.filter(|s| !s.trim().is_empty()) else {
            return;
        };
        if let Ok(tokens) = self.cipher.open(raw_cookie) {
            self.sessions.evict(&tokens.refresh_token).await;
            let _ = self
                .identity
                .logout(&tokens.refresh_token, request_id)
                .await;
        }
    }

    /// Resolves and verifies authentication for a protected `/v1/*` request.
    /// Supports both direct `Authorization: Bearer <jwt>` (Bruno / Android)
    /// and browser `forge_session` AEAD cookies (with transparent refresh).
    pub async fn resolve_api_auth(
        &self,
        bearer_header: Option<&str>,
        sealed_cookie: Option<&str>,
        request_id: &str,
    ) -> Result<ResolvedApiAuth, GatewayError> {
        if let Some(raw_token) = bearer_header.filter(|t| !t.trim().is_empty()) {
            self.verifier.verify(raw_token).await?;
            return Ok(ResolvedApiAuth {
                bearer_token: raw_token.to_string(),
                updated_cookie: None,
            });
        }

        if let Some(raw_cookie) = sealed_cookie.filter(|c| !c.trim().is_empty()) {
            return self.resolve_cookie_session(raw_cookie, request_id).await;
        }

        Err(GatewayError::Unauthorized(
            "missing or invalid authentication credentials".to_string(),
        ))
    }

    /// Probes all backend microservices concurrently and summarizes Forge health.
    pub async fn aggregated_health(&self, request_id: &str) -> AggregatedHealth {
        let services = self.health_prober.probe_all(request_id).await;
        let all_ok =
            services.identity && services.smiths && services.materials && services.commissions;
        AggregatedHealth {
            status: if all_ok { "ok" } else { "degraded" }.to_string(),
            services,
        }
    }

    async fn resolve_cookie_session(
        &self,
        sealed_cookie: &str,
        request_id: &str,
    ) -> Result<ResolvedApiAuth, GatewayError> {
        let tokens = self
            .cipher
            .open(sealed_cookie)
            .map_err(|_| GatewayError::UnauthorizedClearCookie("invalid session cookie".into()))?;

        if let Ok(claims) = self.verifier.verify(&tokens.access_token).await {
            if !needs_proactive_refresh(claims.exp, self.refresh_skew) {
                return Ok(ResolvedApiAuth {
                    bearer_token: tokens.access_token,
                    updated_cookie: None,
                });
            }
        }

        let refreshed = self.refresh_tokens(&tokens, request_id).await?;
        self.verifier.verify(&refreshed.access_token).await?;
        let new_cookie = self.cipher.seal(&refreshed)?;
        Ok(ResolvedApiAuth {
            bearer_token: refreshed.access_token,
            updated_cookie: Some(new_cookie),
        })
    }

    async fn refresh_tokens(
        &self,
        tokens: &SessionTokens,
        request_id: &str,
    ) -> Result<SessionTokens, GatewayError> {
        self.sessions
            .refresh_single_flight(&tokens.refresh_token, request_id)
            .await
            .map_err(|err| match err {
                GatewayError::Unauthorized(msg) => GatewayError::UnauthorizedClearCookie(msg),
                other => other,
            })
    }
}

fn needs_proactive_refresh(exp_unix: i64, skew: Duration) -> bool {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    exp_unix <= now.saturating_add(skew.as_secs() as i64)
}
