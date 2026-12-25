use async_trait::async_trait;

use super::errors::GatewayError;
use super::model::{AuthUser, RateLimitDecision, ServiceHealthMap, SessionTokens, VerifiedClaims};

/// Seals and opens AEAD-encrypted `forge_session` cookies.
pub trait SessionCipher: Send + Sync {
    fn seal(&self, tokens: &SessionTokens) -> Result<String, GatewayError>;
    fn open(&self, sealed: &str) -> Result<SessionTokens, GatewayError>;
}

/// Verifies Ed25519 JWTs locally using cached JWKS.
#[async_trait]
pub trait TokenVerifier: Send + Sync {
    async fn verify(&self, token: &str) -> Result<VerifiedClaims, GatewayError>;
}

/// Calls `rivendell-forge-identity` auth endpoints on behalf of the BFF.
#[async_trait]
pub trait IdentityClient: Send + Sync {
    async fn login(
        &self,
        email: &str,
        password: &str,
        request_id: &str,
    ) -> Result<SessionTokens, GatewayError>;

    async fn refresh(
        &self,
        refresh_token: &str,
        request_id: &str,
    ) -> Result<SessionTokens, GatewayError>;

    async fn logout(&self, refresh_token: &str, request_id: &str) -> Result<(), GatewayError>;

    async fn get_me(&self, access_token: &str, request_id: &str) -> Result<AuthUser, GatewayError>;
}

/// Probes backend `/readyz` endpoints concurrently for `GET /bff/health`.
#[async_trait]
pub trait HealthProber: Send + Sync {
    async fn probe_all(&self, request_id: &str) -> ServiceHealthMap;
}

/// Evaluates per-IP token-bucket rate limits for public auth routes.
pub trait RateLimiter: Send + Sync {
    fn check(&self, client_key: &str) -> RateLimitDecision;
}
