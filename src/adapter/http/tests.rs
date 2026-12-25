use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::Request as AxumRequest;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE};
use http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::Serialize;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tower::ServiceExt;

use crate::adapter::crypto::AesGcmSessionCipher;
use crate::adapter::identity::{HttpHealthProber, HttpIdentityClient};
use crate::adapter::jwks::JwksTokenVerifier;
use crate::adapter::proxy::HttpReverseProxy;
use crate::adapter::ratelimit::TokenBucketRateLimiter;
use crate::app::BffService;
use crate::config::{CsrfConfig, SessionConfig, UpstreamsConfig};

use super::{build_router, AppState};

#[derive(Serialize)]
struct JwtPayload {
    sub: String,
    email: String,
    roles: Vec<String>,
    iss: String,
    aud: String,
    exp: i64,
}

async fn spawn_mock_server(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

fn make_jwt(pkcs8: &[u8], exp_offset_secs: i64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let enc = EncodingKey::from_ed_der(pkcs8);
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some("test-kid".into());
    encode(
        &header,
        &JwtPayload {
            sub: "00000000-0000-0000-0000-000000000001".into(),
            email: "elrond@rivendell.elf".into(),
            roles: vec!["steward".into()],
            iss: "rivendell-forge-identity".into(),
            aud: "rivendell-forge".into(),
            exp: now + exp_offset_secs,
        },
        &enc,
    )
    .unwrap()
}

async fn setup_gateway_and_upstreams(auth_burst: u32) -> (Router, String, String) {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pub_b64 = URL_SAFE_NO_PAD.encode(pair.public_key().as_ref());

    let valid_jwt = make_jwt(pkcs8.as_ref(), 600);
    let refreshed_jwt = make_jwt(pkcs8.as_ref(), 900);

    let login_jwt = valid_jwt.clone();
    let refresh_jwt = refreshed_jwt.clone();
    let id_app = Router::new()
        .route("/readyz", get(|| async { Json(json!({"status": "ok"})) }))
        .route(
            "/v1/auth/login",
            post(move |Json(body): Json<Value>| {
                let jwt = login_jwt.clone();
                async move {
                    if body["password"] == "mithril" {
                        (
                            StatusCode::OK,
                            Json(json!({
                                "access_token": jwt,
                                "refresh_token": "rt-initial"
                            })),
                        )
                    } else {
                        (
                            StatusCode::UNAUTHORIZED,
                            Json(json!({"code": "unauthorized", "message": "bad password"})),
                        )
                    }
                }
            }),
        )
        .route(
            "/v1/auth/refresh",
            post(move || {
                let jwt = refresh_jwt.clone();
                async move {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "access_token": jwt,
                            "refresh_token": "rt-rotated"
                        })),
                    )
                }
            }),
        )
        .route("/v1/auth/logout", post(|| async { StatusCode::NO_CONTENT }))
        .route(
            "/v1/auth/me",
            get(|| async {
                Json(json!({
                    "id": "00000000-0000-0000-0000-000000000001",
                    "email": "elrond@rivendell.elf",
                    "display_name": "Elrond",
                    "roles": ["steward"],
                    "status": "active",
                    "created_at": "2026-12-25T00:00:00Z",
                    "updated_at": "2026-12-25T00:00:00Z"
                }))
            }),
        );

    let smiths_app = Router::new()
        .route("/readyz", get(|| async { Json(json!({"status": "ok"})) }))
        .route(
            "/v1/smiths",
            get(|headers: HeaderMap| async move {
                let has_cookie = headers.contains_key(COOKIE);
                let has_auth = headers.contains_key(AUTHORIZATION);
                let req_id = headers
                    .get("x-request-id")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                Json(json!({
                    "has_cookie": has_cookie,
                    "has_auth": has_auth,
                    "request_id": req_id
                }))
            })
            .post(|headers: HeaderMap| async move {
                let has_cookie = headers.contains_key(COOKIE);
                Json(json!({"created": true, "has_cookie": has_cookie}))
            }),
        );

    let mf_app = Router::new().route(
        "/entry.js",
        get(|| async {
            (
                StatusCode::OK,
                [
                    (CONTENT_TYPE, "text/javascript"),
                    (CACHE_CONTROL, "no-cache"),
                ],
                "export function mount() {}",
            )
        }),
    );

    let web_app = Router::new().fallback(|req: AxumRequest| async move {
        (StatusCode::OK, format!("SPA:{}", req.uri().path()))
    });

    let id_url = spawn_mock_server(id_app).await;
    let smiths_url = spawn_mock_server(smiths_app).await;
    let mf_url = spawn_mock_server(mf_app).await;
    let web_url = spawn_mock_server(web_app).await;

    let upstreams = UpstreamsConfig {
        identity: id_url.clone(),
        smiths: smiths_url.clone(),
        materials: smiths_url.clone(),
        commissions: smiths_url,
        web: web_url,
        mf_inventory: mf_url.clone(),
        mf_workforce: mf_url.clone(),
        mf_commerce: mf_url,
    };

    let verifier = Arc::new(
        JwksTokenVerifier::from_static_keys(
            "rivendell-forge-identity".into(),
            "rivendell-forge".into(),
            vec![("test-kid".into(), pub_b64)],
        )
        .unwrap(),
    );
    let cipher = Arc::new(AesGcmSessionCipher::new([5u8; 32]));
    let id_client = Arc::new(HttpIdentityClient::new(id_url, Duration::from_secs(5)).unwrap());
    let prober =
        Arc::new(HttpHealthProber::new(upstreams.clone(), Duration::from_secs(2)).unwrap());
    let bff = Arc::new(BffService::new(
        cipher,
        verifier,
        id_client,
        prober,
        Duration::from_secs(30),
        Duration::from_secs(15),
    ));
    let proxy = HttpReverseProxy::new(upstreams, Duration::from_secs(5), 1024 * 1024).unwrap();
    let rate_limiter = Arc::new(TokenBucketRateLimiter::new(auth_burst, auth_burst));

    let router = build_router(AppState {
        bff,
        proxy,
        rate_limiter,
        session_cfg: SessionConfig {
            cookie_name: "forge_session".into(),
            cookie_secure: false,
            cookie_max_age: Duration::from_secs(3600),
            refresh_skew: Duration::from_secs(30),
            refresh_grace_ttl: Duration::from_secs(15),
        },
        csrf_cfg: CsrfConfig {
            header_name: "X-Forge-CSRF".into(),
            header_value: "1".into(),
            allowed_origins: vec!["http://localhost:8080".into()],
        },
        trust_proxy_headers: true,
    });

    (router, valid_jwt, make_jwt(pkcs8.as_ref(), -120))
}

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn full_bff_cookie_csrf_bearer_and_proxy_flow() {
    let (router, valid_jwt, expired_jwt) = setup_gateway_and_upstreams(10).await;

    // 1. Health & aggregated BFF health
    let resp = router
        .clone()
        .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = router
        .clone()
        .oneshot(Request::get("/bff/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let h = body_json(resp).await;
    assert_eq!(h["status"], "ok");
    assert_eq!(h["services"]["commissions"], true);

    // 2. Unauthenticated protected route fails fast at edge with uniform JSON
    let resp = router
        .clone()
        .oneshot(Request::get("/v1/smiths").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(resp.headers().contains_key("x-request-id"));
    let err_body = body_json(resp).await;
    assert_eq!(err_body["code"], "unauthorized");

    // 3. BFF login without CSRF header -> 403
    let resp = router
        .clone()
        .oneshot(
            Request::post("/bff/auth/login")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"email":"elrond@rivendell.elf","password":"mithril"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 4. BFF login with CSRF header -> 200 + HttpOnly cookie + zero raw tokens in body
    let resp = router
        .clone()
        .oneshot(
            Request::post("/bff/auth/login")
                .header(CONTENT_TYPE, "application/json")
                .header("X-Forge-CSRF", "1")
                .header(ORIGIN, "http://localhost:8080")
                .body(Body::from(
                    r#"{"email":"elrond@rivendell.elf","password":"mithril"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let set_cookie = resp
        .headers()
        .get(SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie.contains("forge_session=v1."));
    assert!(set_cookie.contains("HttpOnly"));
    let cookie_pair = set_cookie.split(';').next().unwrap().to_string();
    let login_json = body_json(resp).await;
    assert_eq!(login_json["user"]["display_name"], "Elrond");
    assert!(login_json.get("access_token").is_none());

    // 5. Protected GET with cookie strips Cookie and injects Authorization upstream
    let resp = router
        .clone()
        .oneshot(
            Request::get("/v1/smiths")
                .header(COOKIE, &cookie_pair)
                .header("x-request-id", "trace-req-42")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let proxied = body_json(resp).await;
    assert_eq!(proxied["has_cookie"], false);
    assert_eq!(proxied["has_auth"], true);
    assert_eq!(proxied["request_id"], "trace-req-42");

    // 6. Cookie-authenticated POST without CSRF -> 403; with CSRF -> 200
    let resp = router
        .clone()
        .oneshot(
            Request::post("/v1/smiths")
                .header(COOKIE, &cookie_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let resp = router
        .clone()
        .oneshot(
            Request::post("/v1/smiths")
                .header(COOKIE, &cookie_pair)
                .header("X-Forge-CSRF", "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 7. Direct Bearer JWT (Bruno/Android) bypasses CSRF cleanly; expired JWT fails fast
    let resp = router
        .clone()
        .oneshot(
            Request::post("/v1/smiths")
                .header(AUTHORIZATION, format!("Bearer {valid_jwt}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = router
        .clone()
        .oneshot(
            Request::get("/v1/smiths")
                .header(AUTHORIZATION, format!("Bearer {expired_jwt}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 8. MFE route strips prefix and preserves Cache-Control
    let resp = router
        .clone()
        .oneshot(
            Request::get("/mf/commerce/entry.js")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get(CACHE_CONTROL).unwrap(), "no-cache");

    // 9. BFF session + logout clears cookie
    let resp = router
        .clone()
        .oneshot(
            Request::get("/bff/auth/session")
                .header(COOKIE, &cookie_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = router
        .clone()
        .oneshot(
            Request::post("/bff/auth/logout")
                .header(COOKIE, &cookie_pair)
                .header("X-Forge-CSRF", "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    assert!(resp
        .headers()
        .get(SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("Max-Age=0"));

    // 10. Expired access token inside cookie triggers transparent server-side refresh + Set-Cookie
    let cipher = AesGcmSessionCipher::new([5u8; 32]);
    use crate::domain::model::SessionTokens;
    use crate::domain::ports::SessionCipher;
    let stale_sealed = cipher
        .seal(&SessionTokens {
            access_token: expired_jwt.clone(),
            refresh_token: "rt-initial".into(),
        })
        .unwrap();
    let resp = router
        .clone()
        .oneshot(
            Request::get("/bff/auth/session")
                .header(COOKIE, format!("forge_session={stale_sealed}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp
        .headers()
        .get(SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("forge_session=v1."));

    // 11. Bad login password returns 401; SPA fallback & /health/smiths proxy work
    let resp = router
        .clone()
        .oneshot(
            Request::post("/bff/auth/login")
                .header(CONTENT_TYPE, "application/json")
                .header("X-Forge-CSRF", "1")
                .body(Body::from(
                    r#"{"email":"elrond@rivendell.elf","password":"nope"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let resp = router
        .clone()
        .oneshot(Request::get("/health/smiths").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = router
        .clone()
        .oneshot(Request::get("/commissions").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn enforces_rate_limit_on_public_auth_endpoints() {
    let (router, _, _) = setup_gateway_and_upstreams(2).await;

    for _ in 0..2 {
        let resp = router
            .clone()
            .oneshot(
                Request::post("/v1/auth/login")
                    .header(CONTENT_TYPE, "application/json")
                    .header("x-forwarded-for", "203.0.113.9")
                    .body(Body::from(r#"{"email":"a","password":"wrong"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    let throttled = router
        .clone()
        .oneshot(
            Request::post("/v1/auth/login")
                .header(CONTENT_TYPE, "application/json")
                .header("x-forwarded-for", "203.0.113.9")
                .body(Body::from(r#"{"email":"a","password":"wrong"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(throttled.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(throttled.headers().contains_key("retry-after"));
    assert_eq!(body_json(throttled).await["code"], "rate_limited");
}

#[test]
fn resolve_client_ip_uses_rightmost_xff_when_trusted_and_peer_otherwise() {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use super::handlers::resolve_client_ip;

    let peer = Some(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
        4321,
    ));

    let mut headers = HeaderMap::new();
    headers.insert("x-forwarded-for", "1.2.3.4, 203.0.113.9".parse().unwrap());
    assert_eq!(resolve_client_ip(&headers, peer, true), "203.0.113.9");
    assert_eq!(resolve_client_ip(&headers, peer, false), "10.0.0.5");

    let mut trailing = HeaderMap::new();
    trailing.insert(
        "x-forwarded-for",
        "spoofed, 198.51.100.7, ".parse().unwrap(),
    );
    assert_eq!(resolve_client_ip(&trailing, peer, true), "198.51.100.7");

    let mut blank = HeaderMap::new();
    blank.insert("x-forwarded-for", " , ".parse().unwrap());
    assert_eq!(resolve_client_ip(&blank, peer, true), "10.0.0.5");
}

#[tokio::test]
async fn bff_login_enforces_rate_limit_and_csrf_before_json_parsing_and_returns_uniform_400() {
    let (router, _, _) = setup_gateway_and_upstreams(2).await;

    // 1. Malformed JSON without CSRF -> 403 CSRF rejected (not Axum plain-text 400).
    let resp = router
        .clone()
        .oneshot(
            Request::post("/bff/auth/login")
                .header(CONTENT_TYPE, "application/json")
                .header("x-forwarded-for", "198.51.100.55")
                .body(Body::from("{not-valid-json"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(resp).await["code"], "csrf_rejected");

    // 2. Malformed JSON with CSRF -> uniform 400 JSON {code, message, request_id}.
    let resp = router
        .clone()
        .oneshot(
            Request::post("/bff/auth/login")
                .header(CONTENT_TYPE, "application/json")
                .header("X-Forge-CSRF", "1")
                .header("x-forwarded-for", "198.51.100.55")
                .body(Body::from("{not-valid-json"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = body_json(resp).await;
    assert_eq!(body["code"], "bad_request");
    assert!(body["request_id"].is_string());

    // 3. Third malformed request from same IP -> 429 rate limited (rate limit runs before JSON parse).
    let resp = router
        .clone()
        .oneshot(
            Request::post("/bff/auth/login")
                .header(CONTENT_TYPE, "application/json")
                .header("x-forwarded-for", "198.51.100.55")
                .body(Body::from("{not-valid-json"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body_json(resp).await["code"], "rate_limited");
}

#[tokio::test]
async fn proxy_strips_cookies_on_web_and_mfe_strips_dynamic_connection_headers_and_maps_body_and_upstream_errors(
) {
    use http::header::CONNECTION;

    let echo_app = Router::new()
        .route(
            "/entry.js",
            get(|headers: HeaderMap| async move {
                let has_cookie = headers.contains_key(COOKIE);
                let has_custom_hop = headers.contains_key("x-custom-hop");
                let has_regular = headers.contains_key("x-keep-me");
                (
                    StatusCode::OK,
                    [
                        (CONNECTION, "x-resp-hop"),
                        (
                            http::HeaderName::from_static("x-resp-hop"),
                            "must-be-stripped",
                        ),
                        (http::HeaderName::from_static("x-resp-keep"), "preserved"),
                    ],
                    Json(json!({
                        "has_cookie": has_cookie,
                        "has_custom_hop": has_custom_hop,
                        "has_regular": has_regular
                    })),
                )
            }),
        )
        .route(
            "/slow",
            get(|| async {
                tokio::time::sleep(Duration::from_millis(300)).await;
                StatusCode::OK
            }),
        )
        .fallback(|headers: HeaderMap| async move {
            Json(json!({ "has_cookie": headers.contains_key(COOKIE) }))
        });

    let echo_url = spawn_mock_server(echo_app).await;
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_url = format!("http://{}", dead_listener.local_addr().unwrap());
    drop(dead_listener);

    let upstreams = UpstreamsConfig {
        identity: dead_url.clone(),
        smiths: dead_url.clone(),
        materials: dead_url.clone(),
        commissions: dead_url,
        web: echo_url.clone(),
        mf_inventory: echo_url.clone(),
        mf_workforce: echo_url.clone(),
        mf_commerce: echo_url,
    };

    let verifier = Arc::new(
        JwksTokenVerifier::from_static_keys(
            "rivendell-forge-identity".into(),
            "rivendell-forge".into(),
            vec![],
        )
        .unwrap(),
    );
    let cipher = Arc::new(AesGcmSessionCipher::new([7u8; 32]));
    let id_client = Arc::new(
        HttpIdentityClient::new(upstreams.identity.clone(), Duration::from_millis(100)).unwrap(),
    );
    let prober =
        Arc::new(HttpHealthProber::new(upstreams.clone(), Duration::from_millis(100)).unwrap());
    let bff = Arc::new(BffService::new(
        cipher,
        verifier,
        id_client,
        prober,
        Duration::from_secs(30),
        Duration::from_secs(15),
    ));
    // Small max_body_bytes (16 bytes) and short request_timeout (100ms) for testing 413 & 504.
    let proxy = HttpReverseProxy::new(upstreams, Duration::from_millis(100), 16).unwrap();
    let rate_limiter = Arc::new(TokenBucketRateLimiter::new(100, 100));

    let router = build_router(AppState {
        bff,
        proxy,
        rate_limiter,
        session_cfg: SessionConfig {
            cookie_name: "forge_session".into(),
            cookie_secure: false,
            cookie_max_age: Duration::from_secs(3600),
            refresh_skew: Duration::from_secs(30),
            refresh_grace_ttl: Duration::from_secs(15),
        },
        csrf_cfg: CsrfConfig {
            header_name: "X-Forge-CSRF".into(),
            header_value: "1".into(),
            allowed_origins: vec!["http://localhost:8080".into()],
        },
        trust_proxy_headers: true,
    });

    // 1. MFE route strips Cookie + dynamic Connection-nominated hop-by-hop headers in both directions.
    let resp = router
        .clone()
        .oneshot(
            Request::get("/mf/commerce/entry.js")
                .header(COOKIE, "forge_session=v1.secret")
                .header(CONNECTION, "x-custom-hop, keep-alive")
                .header("x-custom-hop", "drop-me")
                .header("x-keep-me", "ok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().get("x-resp-hop").is_none());
    assert_eq!(resp.headers().get("x-resp-keep").unwrap(), "preserved");
    let body = body_json(resp).await;
    assert_eq!(body["has_cookie"], false);
    assert_eq!(body["has_custom_hop"], false);
    assert_eq!(body["has_regular"], true);

    // 2. Web SPA fallback route strips Cookie.
    let resp = router
        .clone()
        .oneshot(
            Request::get("/dashboard")
                .header(COOKIE, "forge_session=v1.secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["has_cookie"], false);

    // 3. Oversized body returns 413 Payload Too Large.
    let resp = router
        .clone()
        .oneshot(
            Request::post("/dashboard")
                .body(Body::from("0123456789abcdef-too-big"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(body_json(resp).await["code"], "payload_too_large");

    // 4. Abruptly failing body stream returns 400 Bad Request (NOT 413).
    let failing_stream = futures::stream::once(async {
        Err::<bytes::Bytes, std::io::Error>(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "client disconnected",
        ))
    });
    let resp = router
        .clone()
        .oneshot(
            Request::post("/dashboard")
                .body(Body::from_stream(failing_stream))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(resp).await["code"], "bad_request");

    // 5. Unreachable upstream maps to 502 Bad Gateway.
    let resp = router
        .clone()
        .oneshot(Request::get("/health/smiths").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(body_json(resp).await["code"], "bad_gateway");

    // 6. Slow upstream exceeding proxy.request_timeout maps to 504 Gateway Timeout.
    let resp = router
        .clone()
        .oneshot(Request::get("/slow").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(body_json(resp).await["code"], "gateway_timeout");
}

#[tokio::test]
async fn proxy_injects_client_span_traceparent_as_child_of_server_span() {
    use opentelemetry::trace::TracerProvider;
    use opentelemetry_sdk::propagation::TraceContextPropagator;
    use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider};
    use tracing::instrument::WithSubscriber;
    use tracing::Instrument;
    use tracing_subscriber::layer::SubscriberExt;

    opentelemetry::global::set_text_map_propagator(TraceContextPropagator::new());
    let exporter = InMemorySpanExporter::default();
    let provider = SdkTracerProvider::builder()
        .with_simple_exporter(exporter.clone())
        .build();
    let tracer = provider.tracer("gateway-proxy-span-test");
    let subscriber = tracing_subscriber::Registry::default()
        .with(tracing_opentelemetry::layer().with_tracer(tracer));

    let received_traceparent = Arc::new(tokio::sync::Mutex::new(None::<String>));
    let tp_clone = Arc::clone(&received_traceparent);
    let upstream_app = Router::new().route(
        "/ping",
        get(move |headers: HeaderMap| {
            let tp = Arc::clone(&tp_clone);
            async move {
                *tp.lock().await = headers
                    .get("traceparent")
                    .and_then(|v| v.to_str().ok())
                    .map(ToString::to_string);
                StatusCode::OK
            }
        }),
    );
    let upstream_url = spawn_mock_server(upstream_app).await;
    let upstreams = UpstreamsConfig {
        identity: upstream_url.clone(),
        smiths: upstream_url.clone(),
        materials: upstream_url.clone(),
        commissions: upstream_url.clone(),
        web: upstream_url.clone(),
        mf_inventory: upstream_url.clone(),
        mf_workforce: upstream_url.clone(),
        mf_commerce: upstream_url,
    };
    let proxy = HttpReverseProxy::new(upstreams, Duration::from_secs(5), 1024).unwrap();

    let resp = async {
        let root_span = tracing::info_span!("http.server.request", otel.kind = "server");
        let decision = crate::domain::policy::classify_route("/ping");
        let headers = HeaderMap::new();
        proxy
            .forward(crate::adapter::proxy::ForwardRequest {
                decision: &decision,
                method: http::Method::GET,
                path: "/ping",
                query: None,
                incoming_headers: &headers,
                body_bytes: bytes::Bytes::new(),
                request_id: "req-trace",
                resolved_bearer: None,
            })
            .instrument(root_span)
            .await
            .unwrap()
    }
    .with_subscriber(subscriber)
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    let spans = exporter.get_finished_spans().unwrap();
    let client_span = spans
        .iter()
        .find(|s| s.name == "GET /ping")
        .expect("expected http.client.proxy span");
    let server_span = spans
        .iter()
        .find(|s| s.name == "http.server.request")
        .expect("expected http.server.request span");

    // Client span must be a child of server span.
    assert_eq!(
        client_span.parent_span_id,
        server_span.span_context.span_id()
    );
    // Outbound traceparent must carry the CLIENT span's span_id, not the SERVER span's.
    let tp = received_traceparent.lock().await.clone().unwrap();
    let client_span_hex = client_span.span_context.span_id().to_string();
    assert!(
        tp.contains(&client_span_hex),
        "traceparent {tp} should reference client span_id {client_span_hex}"
    );
}
