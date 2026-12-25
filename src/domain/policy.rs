use super::errors::GatewayError;
use super::model::{RouteDecision, UpstreamKind};

/// Classifies an incoming HTTP path into its upstream target, auth requirement,
/// rate-limit requirement, and cookie-stripping rule.
pub fn classify_route(path: &str) -> RouteDecision {
    match path {
        "/health/identity" => health_route(UpstreamKind::Identity),
        "/health/smiths" => health_route(UpstreamKind::Smiths),
        "/health/materials" => health_route(UpstreamKind::Materials),
        "/health/commissions" => health_route(UpstreamKind::Commissions),
        "/.well-known/jwks.json" => public_api_route(UpstreamKind::Identity, false),
        "/v1/auth/login" | "/v1/auth/register" => public_api_route(UpstreamKind::Identity, true),
        "/v1/auth/refresh" | "/v1/auth/logout" => public_api_route(UpstreamKind::Identity, false),
        _ if path == "/v1/auth/me" || path.starts_with("/v1/identities") => {
            protected_api_route(UpstreamKind::Identity)
        }
        _ if path.starts_with("/v1/auth/") => protected_api_route(UpstreamKind::Identity),
        _ if path.starts_with("/v1/smiths") => protected_api_route(UpstreamKind::Smiths),
        _ if path.starts_with("/v1/materials") => protected_api_route(UpstreamKind::Materials),
        _ if path.starts_with("/v1/commissions") => protected_api_route(UpstreamKind::Commissions),
        _ if path == "/mf/inventory" || path.starts_with("/mf/inventory/") => {
            mfe_route(UpstreamKind::MfInventory, "/mf/inventory")
        }
        _ if path == "/mf/workforce" || path.starts_with("/mf/workforce/") => {
            mfe_route(UpstreamKind::MfWorkforce, "/mf/workforce")
        }
        _ if path == "/mf/commerce" || path.starts_with("/mf/commerce/") => {
            mfe_route(UpstreamKind::MfCommerce, "/mf/commerce")
        }
        _ => RouteDecision {
            upstream: UpstreamKind::Web,
            strip_prefix: None,
            rewrite_path: None,
            requires_auth: false,
            rate_limited: false,
            strip_cookies: false,
        },
    }
}

fn health_route(upstream: UpstreamKind) -> RouteDecision {
    RouteDecision {
        upstream,
        strip_prefix: None,
        rewrite_path: Some("/readyz"),
        requires_auth: false,
        rate_limited: false,
        strip_cookies: true,
    }
}

fn public_api_route(upstream: UpstreamKind, rate_limited: bool) -> RouteDecision {
    RouteDecision {
        upstream,
        strip_prefix: None,
        rewrite_path: None,
        requires_auth: false,
        rate_limited,
        strip_cookies: true,
    }
}

fn protected_api_route(upstream: UpstreamKind) -> RouteDecision {
    RouteDecision {
        upstream,
        strip_prefix: None,
        rewrite_path: None,
        requires_auth: true,
        rate_limited: false,
        strip_cookies: true,
    }
}

fn mfe_route(upstream: UpstreamKind, prefix: &'static str) -> RouteDecision {
    RouteDecision {
        upstream,
        strip_prefix: Some(prefix),
        rewrite_path: None,
        requires_auth: false,
        rate_limited: false,
        strip_cookies: false,
    }
}

/// Returns true for HTTP methods that mutate state and require CSRF verification
/// when authenticated via browser cookies.
pub fn is_mutating_method(method: &str) -> bool {
    matches!(method, "POST" | "PUT" | "PATCH" | "DELETE")
}

/// Validates stateless CSRF signals for cookie-based browser mutations:
/// 1. Required custom header (`X-Forge-CSRF: 1`).
/// 2. `Origin` header (when present) must match `allowed_origins`.
/// 3. `Sec-Fetch-Site` header (when present) must be `same-origin` or `none`.
pub fn validate_csrf(
    expected_header_value: &str,
    actual_header_value: Option<&str>,
    origin: Option<&str>,
    sec_fetch_site: Option<&str>,
    allowed_origins: &[String],
) -> Result<(), GatewayError> {
    if actual_header_value.map(str::trim) != Some(expected_header_value) {
        return Err(GatewayError::Forbidden(
            "missing or invalid CSRF protection header".to_string(),
        ));
    }

    if let Some(origin_val) = origin.map(str::trim).filter(|v| !v.is_empty()) {
        let allowed = allowed_origins
            .iter()
            .any(|candidate| candidate.eq_ignore_ascii_case(origin_val));
        if !allowed {
            return Err(GatewayError::Forbidden(
                "request origin is not permitted".to_string(),
            ));
        }
    }

    if let Some(site) = sec_fetch_site.map(str::trim).filter(|v| !v.is_empty()) {
        if !site.eq_ignore_ascii_case("same-origin") && !site.eq_ignore_ascii_case("none") {
            return Err(GatewayError::Forbidden(
                "cross-site request rejected by fetch metadata policy".to_string(),
            ));
        }
    }

    Ok(())
}
