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
