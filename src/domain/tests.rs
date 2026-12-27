use super::errors::GatewayError;
use super::model::UpstreamKind;
use super::policy::{classify_route, is_mutating_method, validate_csrf};

#[test]
fn route_classification_matches_spec_009() {
    let login = classify_route("/v1/auth/login");
    assert_eq!(login.upstream, UpstreamKind::Identity);
    assert!(!login.requires_auth);
    assert!(login.rate_limited);
    assert!(login.strip_cookies);

    let reg = classify_route("/v1/auth/register");
    assert!(!reg.requires_auth);
    assert!(reg.rate_limited);

    let jwks = classify_route("/.well-known/jwks.json");
    assert_eq!(jwks.upstream, UpstreamKind::Identity);
    assert!(!jwks.requires_auth);
    assert!(!jwks.rate_limited);
    assert!(jwks.strip_cookies);

    for public_auth in ["/v1/auth/refresh", "/v1/auth/logout"] {
        let decision = classify_route(public_auth);
        assert_eq!(decision.upstream, UpstreamKind::Identity);
        assert!(!decision.requires_auth);
        assert!(!decision.rate_limited);
        assert!(decision.strip_cookies);
    }

    for (path, expected_upstream) in [
        ("/v1/auth/me", UpstreamKind::Identity),
        ("/v1/auth/sessions", UpstreamKind::Identity),
        ("/v1/identities", UpstreamKind::Identity),
        ("/v1/smiths", UpstreamKind::Smiths),
        ("/v1/materials/123", UpstreamKind::Materials),
        ("/v1/commissions/abc/approve", UpstreamKind::Commissions),
    ] {
        let decision = classify_route(path);
        assert_eq!(decision.upstream, expected_upstream, "{path} upstream");
        assert!(decision.requires_auth, "{path} should require auth");
        assert!(decision.strip_cookies, "{path} should strip cookies");
    }

    for (path, expected_upstream) in [
        ("/health/identity", UpstreamKind::Identity),
        ("/health/smiths", UpstreamKind::Smiths),
        ("/health/materials", UpstreamKind::Materials),
        ("/health/commissions", UpstreamKind::Commissions),
    ] {
        let health = classify_route(path);
        assert_eq!(health.upstream, expected_upstream);
        assert_eq!(health.rewrite_path, Some("/readyz"));
        assert!(!health.requires_auth);
        assert!(health.strip_cookies);
    }

    let mfe = classify_route("/mf/commerce/entry.js");
    assert_eq!(mfe.upstream, UpstreamKind::MfCommerce);
    assert_eq!(mfe.strip_prefix, Some("/mf/commerce"));
    assert!(!mfe.requires_auth);
    assert!(mfe.strip_cookies);

    let inv = classify_route("/mf/inventory/remoteEntry.js");
    assert_eq!(inv.upstream, UpstreamKind::MfInventory);
    assert_eq!(inv.strip_prefix, Some("/mf/inventory"));
    assert!(inv.strip_cookies);

    let wf = classify_route("/mf/workforce/remoteEntry.js");
    assert_eq!(wf.upstream, UpstreamKind::MfWorkforce);
    assert_eq!(wf.strip_prefix, Some("/mf/workforce"));
    assert!(wf.strip_cookies);

    let spa = classify_route("/commissions");
    assert_eq!(spa.upstream, UpstreamKind::Web);
    assert!(!spa.requires_auth);
    assert!(spa.strip_cookies);
}

#[test]
fn csrf_validation_enforces_header_origin_and_fetch_site() {
    let allowed = vec!["http://localhost:8080".to_string()];

    assert!(is_mutating_method("POST"));
    assert!(is_mutating_method("DELETE"));
    assert!(!is_mutating_method("GET"));

    assert!(validate_csrf(
        "1",
        Some("1"),
        Some("http://localhost:8080"),
        Some("same-origin"),
        &allowed
    )
    .is_ok());

    assert!(validate_csrf("1", Some("1"), None, Some("none"), &allowed).is_ok());

    assert_eq!(
        validate_csrf("1", None, Some("http://localhost:8080"), None, &allowed)
            .unwrap_err()
            .code(),
        "csrf_rejected"
    );
    assert_eq!(
        validate_csrf("1", Some("1"), Some("https://evil.example"), None, &allowed)
            .unwrap_err()
            .status_code(),
        403
    );
    assert_eq!(
        validate_csrf(
            "1",
            Some("1"),
            Some("http://localhost:8080"),
            Some("cross-site"),
            &allowed
        )
        .unwrap_err()
        .status_code(),
        403
    );
}

#[test]
fn gateway_error_mappings() {
    assert_eq!(GatewayError::BadRequest("x".into()).status_code(), 400);
    assert_eq!(GatewayError::PayloadTooLarge("x".into()).status_code(), 413);
    assert_eq!(
        GatewayError::RateLimited {
            retry_after_secs: 12
        }
        .retry_after_secs(),
        Some(12)
    );
    assert_eq!(GatewayError::BadGateway("x".into()).code(), "bad_gateway");
    assert_eq!(
        GatewayError::ServiceUnavailable("x".into()).status_code(),
        503
    );
    assert_eq!(GatewayError::GatewayTimeout("x".into()).status_code(), 504);
    assert_eq!(GatewayError::Internal("x".into()).status_code(), 500);
}
