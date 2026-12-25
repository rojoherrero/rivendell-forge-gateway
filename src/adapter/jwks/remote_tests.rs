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
