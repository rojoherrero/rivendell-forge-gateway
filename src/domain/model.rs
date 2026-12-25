use serde::{Deserialize, Serialize};

/// Token pair sealed inside the AES-256-GCM `forge_session` cookie.
/// Compact JSON keys keep the encrypted cookie well under 1 KB.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTokens {
    #[serde(rename = "a")]
    pub access_token: String,
    #[serde(rename = "r")]
    pub refresh_token: String,
}

/// Authenticated identity returned by `/bff/auth/login` and `/bff/auth/session`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthUser {
    pub id: String,
    pub email: String,
    pub display_name: String,
    pub roles: Vec<String>,
    pub status: String,
    pub created_at: String,
    pub updated_at: String,
}

/// Verified JWT metadata extracted by the edge JWKS verifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedClaims {
    pub subject: String,
    pub email: String,
    pub roles: Vec<String>,
    /// Unix epoch seconds (`exp` claim).
    pub exp: i64,
}

/// Result of resolving client authentication for a protected `/v1/*` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedApiAuth {
    pub bearer_token: String,
    /// Present when a browser cookie session was transparently refreshed and
    /// requires emitting an updated `Set-Cookie` header.
    pub updated_cookie: Option<String>,
}

/// Logical upstream target selected by the route policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamKind {
    Identity,
    Smiths,
    Materials,
    Commissions,
    Web,
    MfInventory,
    MfWorkforce,
    MfCommerce,
}

/// Routing decision computed purely from request path and method.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteDecision {
    pub upstream: UpstreamKind,
    /// Optional prefix stripped before forwarding (e.g., `/mf/commerce`).
    pub strip_prefix: Option<&'static str>,
    /// Optional exact upstream path rewrite (e.g., `/health/smiths` -> `/readyz`).
    pub rewrite_path: Option<&'static str>,
    pub requires_auth: bool,
    pub rate_limited: bool,
    pub strip_cookies: bool,
}

/// Per-service readiness booleans returned by `GET /bff/health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceHealthMap {
    pub identity: bool,
    pub smiths: bool,
    pub materials: bool,
    pub commissions: bool,
}

/// Aggregated response returned by `GET /bff/health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggregatedHealth {
    pub status: String,
    pub services: ServiceHealthMap,
}

/// Result of checking a per-IP rate limit bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitDecision {
    pub allowed: bool,
    pub retry_after_secs: u64,
}
