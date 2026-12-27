use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::Serialize;
use serde_json::json;
use tokio::net::TcpListener;

use crate::domain::ports::TokenVerifier;

use super::{JwksTokenVerifier, JwksVerifierConfig};

#[derive(Serialize)]
struct JwtClaims {
    sub: String,
    email: String,
    roles: Vec<String>,
    iss: String,
    aud: String,
    exp: i64,
}

fn gen_keypair() -> (Vec<u8>, String) {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pub_b64 = URL_SAFE_NO_PAD.encode(pair.public_key().as_ref());
    (pkcs8.as_ref().to_vec(), pub_b64)
}

fn sign(pkcs8: &[u8], kid: &str) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some(kid.to_string());
    encode(
        &header,
        &JwtClaims {
            sub: "u-1".into(),
            email: "elrond@rivendell.elf".into(),
            roles: vec!["steward".into()],
            iss: "rivendell-forge-identity".into(),
            aud: "rivendell-forge".into(),
            exp: now + 300,
        },
        &EncodingKey::from_ed_der(pkcs8),
    )
    .unwrap()
}

#[tokio::test]
async fn remote_jwks_fetch_unknown_kid_and_key_rotation_refresh() {
    let (pkcs8_1, pub_1) = gen_keypair();
    let (pkcs8_2, pub_2) = gen_keypair();
    let step = Arc::new(AtomicUsize::new(0));
    let step_clone = Arc::clone(&step);

    let app = Router::new().route(
        "/.well-known/jwks.json",
        get(move || {
            let s = step_clone.load(Ordering::SeqCst);
            let p1 = pub_1.clone();
            let p2 = pub_2.clone();
            async move {
                if s == 0 {
                    Json(json!({
                        "keys": [
                            {"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": "k1", "x": p1},
                            {"kty": "RSA", "crv": "", "kid": "ignored", "x": "abc"}
                        ]
                    }))
                } else {
                    Json(json!({
                        "keys": [
                            {"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": "k1", "x": p2},
                            {"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": "k2", "x": p2}
                        ]
                    }))
                }
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let verifier = JwksTokenVerifier::from_config(JwksVerifierConfig {
        jwks_url: format!("http://{addr}/.well-known/jwks.json"),
        issuer: "rivendell-forge-identity".into(),
        audience: "rivendell-forge".into(),
        cache_ttl: Duration::from_millis(20),
        min_refresh_interval: Duration::from_millis(1),
        http_timeout: Duration::from_secs(2),
        jwt_leeway: Duration::from_secs(30),
    })
    .unwrap();

    // Initial lazy fetch on unknown kid k1
    let tok1 = sign(&pkcs8_1, "k1");
    assert_eq!(verifier.verify(&tok1).await.unwrap().subject, "u-1");

    // Simulate key rotation under same kid k1 -> signature mismatch triggers refresh
    step.store(1, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(5)).await;
    let tok1_rotated = sign(&pkcs8_2, "k1");
    assert_eq!(verifier.verify(&tok1_rotated).await.unwrap().subject, "u-1");

    // TTL expiry refresh + new kid k2
    tokio::time::sleep(Duration::from_millis(25)).await;
    let tok2 = sign(&pkcs8_2, "k2");
    assert_eq!(verifier.verify(&tok2).await.unwrap().subject, "u-1");
}

#[tokio::test]
async fn successful_ttl_refresh_rejects_revoked_kid() {
    let (pkcs8_1, pub_1) = gen_keypair();
    let (_, pub_2) = gen_keypair();
    let revoked = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let revoked_clone = Arc::clone(&revoked);

    let app = Router::new().route(
        "/.well-known/jwks.json",
        get(move || {
            let is_revoked = revoked_clone.load(Ordering::SeqCst);
            let p1 = pub_1.clone();
            let p2 = pub_2.clone();
            async move {
                if !is_revoked {
                    Json(json!({
                        "keys": [
                            {"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": "k1", "x": p1}
                        ]
                    }))
                } else {
                    Json(json!({
                        "keys": [
                            {"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": "k2", "x": p2}
                        ]
                    }))
                }
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let verifier = JwksTokenVerifier::from_config(JwksVerifierConfig {
        jwks_url: format!("http://{addr}/.well-known/jwks.json"),
        issuer: "rivendell-forge-identity".into(),
        audience: "rivendell-forge".into(),
        cache_ttl: Duration::from_millis(20),
        min_refresh_interval: Duration::from_millis(1),
        http_timeout: Duration::from_secs(2),
        jwt_leeway: Duration::from_secs(30),
    })
    .unwrap();

    let tok1 = sign(&pkcs8_1, "k1");
    assert!(verifier.verify(&tok1).await.is_ok());

    // Revoke k1 from JWKS and wait for cache_ttl to expire.
    revoked.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Must reject k1 immediately after successful refresh rather than falling back to stale key.
    let err = verifier.verify(&tok1).await.unwrap_err();
    assert_eq!(err.status_code(), 401);
}

#[tokio::test]
async fn failed_ttl_refresh_falls_back_to_cached_key_and_throttles_retries() {
    use http::StatusCode;

    let (pkcs8_1, pub_1) = gen_keypair();
    let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hits = Arc::new(AtomicUsize::new(0));
    let fail_clone = Arc::clone(&fail);
    let hits_clone = Arc::clone(&hits);

    let app = Router::new().route(
        "/.well-known/jwks.json",
        get(move || {
            hits_clone.fetch_add(1, Ordering::SeqCst);
            let should_fail = fail_clone.load(Ordering::SeqCst);
            let p1 = pub_1.clone();
            async move {
                if should_fail {
                    (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "down"})))
                } else {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "keys": [
                                {"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": "k1", "x": p1}
                            ]
                        })),
                    )
                }
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let verifier = JwksTokenVerifier::from_config(JwksVerifierConfig {
        jwks_url: format!("http://{addr}/.well-known/jwks.json"),
        issuer: "rivendell-forge-identity".into(),
        audience: "rivendell-forge".into(),
        cache_ttl: Duration::from_millis(20),
        min_refresh_interval: Duration::from_millis(80),
        http_timeout: Duration::from_secs(2),
        jwt_leeway: Duration::from_secs(30),
    })
    .unwrap();

    let tok1 = sign(&pkcs8_1, "k1");
    assert!(verifier.verify(&tok1).await.is_ok());
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Fail upstream, wait past TTL + min_refresh_interval -> 1 failed attempt, falls back to cached key.
    fail.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(95)).await;
    assert!(verifier.verify(&tok1).await.is_ok());
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // Immediate subsequent verifications must be throttled by last_attempt (no extra HTTP hits).
    for _ in 0..5 {
        assert!(verifier.verify(&tok1).await.is_ok());
    }
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn concurrent_unknown_kid_and_expired_ttl_coalesce_to_single_http_call() {
    let (pkcs8_1, pub_1) = gen_keypair();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);

    let app = Router::new().route(
        "/.well-known/jwks.json",
        get(move || {
            hits_clone.fetch_add(1, Ordering::SeqCst);
            let p1 = pub_1.clone();
            async move {
                tokio::time::sleep(Duration::from_millis(40)).await;
                Json(json!({
                    "keys": [
                        {"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": "k1", "x": p1}
                    ]
                }))
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let verifier = Arc::new(
        JwksTokenVerifier::from_config(JwksVerifierConfig {
            jwks_url: format!("http://{addr}/.well-known/jwks.json"),
            issuer: "rivendell-forge-identity".into(),
            audience: "rivendell-forge".into(),
            cache_ttl: Duration::from_millis(30),
            min_refresh_interval: Duration::from_millis(20),
            http_timeout: Duration::from_secs(2),
            jwt_leeway: Duration::from_secs(30),
        })
        .unwrap(),
    );

    let tok1 = sign(&pkcs8_1, "k1");

    // 8 concurrent cold-start unknown-kid requests coalesce into 1 HTTP request.
    let mut handles = Vec::new();
    for _ in 0..8 {
        let v = Arc::clone(&verifier);
        let t = tok1.clone();
        handles.push(tokio::spawn(async move { v.verify(&t).await }));
    }
    for h in handles {
        assert!(h.await.unwrap().is_ok());
    }
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Expire cache_ttl, then fire 8 concurrent requests -> coalesce into 1 more HTTP request.
    tokio::time::sleep(Duration::from_millis(40)).await;
    let mut handles = Vec::new();
    for _ in 0..8 {
        let v = Arc::clone(&verifier);
        let t = tok1.clone();
        handles.push(tokio::spawn(async move { v.verify(&t).await }));
    }
    for h in handles {
        assert!(h.await.unwrap().is_ok());
    }
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn explicit_refresh_cache_hit_and_expired_jwt_do_not_trigger_extra_fetches() {
    let (pkcs8_1, pub_1) = gen_keypair();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);

    let app = Router::new().route(
        "/.well-known/jwks.json",
        get(move || {
            hits_clone.fetch_add(1, Ordering::SeqCst);
            let p1 = pub_1.clone();
            async move {
                Json(json!({
                    "keys": [
                        {"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": "k1", "x": p1}
                    ]
                }))
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let verifier = JwksTokenVerifier::from_config(JwksVerifierConfig {
        jwks_url: format!("http://{addr}/.well-known/jwks.json"),
        issuer: "rivendell-forge-identity".into(),
        audience: "rivendell-forge".into(),
        cache_ttl: Duration::from_secs(60),
        min_refresh_interval: Duration::from_millis(1),
        http_timeout: Duration::from_secs(2),
        jwt_leeway: Duration::from_secs(30),
    })
    .unwrap();

    // Explicit warm-up refresh populates the cache in 1 HTTP call.
    verifier.refresh().await.unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Wait past min_refresh_interval while cache_ttl is still fresh -> must NOT refetch.
    tokio::time::sleep(Duration::from_millis(10)).await;
    let tok1 = sign(&pkcs8_1, "k1");
    assert_eq!(verifier.verify(&tok1).await.unwrap().subject, "u-1");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Expired JWT signed by the valid key must fail 401 WITHOUT triggering a signature-mismatch refetch.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some("k1".into());
    let expired = encode(
        &header,
        &JwtClaims {
            sub: "u-1".into(),
            email: "elrond@rivendell.elf".into(),
            roles: vec!["steward".into()],
            iss: "rivendell-forge-identity".into(),
            aud: "rivendell-forge".into(),
            exp: now - 120,
        },
        &EncodingKey::from_ed_der(&pkcs8_1),
    )
    .unwrap();
    assert_eq!(
        verifier.verify(&expired).await.unwrap_err().status_code(),
        401
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Explicit refresh against an unreachable endpoint surfaces an error.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);
    let broken = JwksTokenVerifier::from_config(JwksVerifierConfig {
        jwks_url: format!("http://{dead_addr}/.well-known/jwks.json"),
        issuer: "rivendell-forge-identity".into(),
        audience: "rivendell-forge".into(),
        cache_ttl: Duration::from_secs(60),
        min_refresh_interval: Duration::from_millis(1),
        http_timeout: Duration::from_millis(200),
        jwt_leeway: Duration::from_secs(30),
    })
    .unwrap();
    assert!(broken.refresh().await.is_err());
}

#[tokio::test]
async fn concurrent_signature_mismatch_coalesces_refresh_and_serves_rotated_key_to_waiters() {
    let (pkcs8_1, pub_1) = gen_keypair();
    let (pkcs8_2, pub_2) = gen_keypair();
    let rotated = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hits = Arc::new(AtomicUsize::new(0));
    let rotated_clone = Arc::clone(&rotated);
    let hits_clone = Arc::clone(&hits);

    let app = Router::new().route(
        "/.well-known/jwks.json",
        get(move || {
            hits_clone.fetch_add(1, Ordering::SeqCst);
            let is_rotated = rotated_clone.load(Ordering::SeqCst);
            let p1 = pub_1.clone();
            let p2 = pub_2.clone();
            async move {
                if is_rotated {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                }
                let x = if is_rotated { p2 } else { p1 };
                Json(json!({
                    "keys": [
                        {"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": "k1", "x": x}
                    ]
                }))
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let verifier = Arc::new(
        JwksTokenVerifier::from_config(JwksVerifierConfig {
            jwks_url: format!("http://{addr}/.well-known/jwks.json"),
            issuer: "rivendell-forge-identity".into(),
            audience: "rivendell-forge".into(),
            cache_ttl: Duration::from_secs(60),
            min_refresh_interval: Duration::from_millis(150),
            http_timeout: Duration::from_secs(2),
            jwt_leeway: Duration::from_secs(30),
        })
        .unwrap(),
    );

    // Prime cache with initial key k1.
    let tok1 = sign(&pkcs8_1, "k1");
    assert!(verifier.verify(&tok1).await.is_ok());
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Rotate key under the same kid and wait past min_refresh_interval.
    rotated.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(160)).await;

    // 6 concurrent signature-mismatch requests coalesce into 1 refresh; all 6 succeed.
    let tok2 = sign(&pkcs8_2, "k1");
    let mut handles = Vec::new();
    for _ in 0..6 {
        let v = Arc::clone(&verifier);
        let t = tok2.clone();
        handles.push(tokio::spawn(async move { v.verify(&t).await }));
    }
    for h in handles {
        assert_eq!(h.await.unwrap().unwrap().subject, "u-1");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}
