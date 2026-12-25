mod cache;

#[cfg(test)]
mod remote_tests;

use std::time::Duration;

use async_trait::async_trait;
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, TokenData, Validation};
use serde::Deserialize;

use crate::domain::errors::GatewayError;
use crate::domain::model::VerifiedClaims;
use crate::domain::ports::TokenVerifier;

use self::cache::JwksKeyStore;

#[derive(Debug, Deserialize)]
struct RawJwtClaims {
    sub: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    roles: Vec<String>,
    exp: i64,
}

pub struct JwksVerifierConfig {
    pub jwks_url: String,
    pub issuer: String,
    pub audience: String,
    pub cache_ttl: Duration,
    pub min_refresh_interval: Duration,
    pub http_timeout: Duration,
    pub jwt_leeway: Duration,
}

pub struct JwksTokenVerifier {
    key_store: JwksKeyStore,
    issuer: String,
    audience: String,
    leeway_secs: u64,
}

impl JwksTokenVerifier {
    pub fn from_config(cfg: JwksVerifierConfig) -> Result<Self, reqwest::Error> {
        let key_store = JwksKeyStore::new_remote(
            cfg.jwks_url,
            cfg.cache_ttl,
            cfg.min_refresh_interval,
            cfg.http_timeout,
        )?;
        Ok(Self {
            key_store,
            issuer: cfg.issuer,
            audience: cfg.audience,
            leeway_secs: cfg.jwt_leeway.as_secs(),
        })
    }

    pub fn from_static_keys(
        issuer: String,
        audience: String,
        keys_b64url: Vec<(String, String)>,
    ) -> Result<Self, GatewayError> {
        let key_store = JwksKeyStore::from_static_keys(keys_b64url)?;
        Ok(Self {
            key_store,
            issuer,
            audience,
            leeway_secs: 30,
        })
    }

    pub async fn refresh(&self) -> Result<(), GatewayError> {
        self.key_store.refresh().await
    }

    async fn decode_with_sig_retry(
        &self,
        token: &str,
        kid: &str,
        key: &DecodingKey,
        validation: &Validation,
    ) -> Result<TokenData<RawJwtClaims>, GatewayError> {
        match decode::<RawJwtClaims>(token, key, validation) {
            Ok(data) => Ok(data),
            Err(err) if *err.kind() == ErrorKind::InvalidSignature => {
                let Some(refreshed) = self
                    .key_store
                    .try_refresh_after_signature_mismatch(kid)
                    .await
                else {
                    return Err(GatewayError::Unauthorized("invalid or expired jwt".into()));
                };
                decode::<RawJwtClaims>(token, &refreshed, validation)
                    .map_err(|_| GatewayError::Unauthorized("invalid or expired jwt".into()))
            }
            Err(_) => Err(GatewayError::Unauthorized("invalid or expired jwt".into())),
        }
    }

    fn build_validation(&self) -> Validation {
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.set_issuer(&[self.issuer.as_str()]);
        validation.set_audience(&[self.audience.as_str()]);
        validation.leeway = self.leeway_secs;
        validation
    }
}

#[async_trait]
impl TokenVerifier for JwksTokenVerifier {
    async fn verify(&self, token: &str) -> Result<VerifiedClaims, GatewayError> {
        let header = decode_header(token)
            .map_err(|_| GatewayError::Unauthorized("malformed jwt header".into()))?;
        if header.alg != Algorithm::EdDSA {
            return Err(GatewayError::Unauthorized(
                "unsupported jwt algorithm".into(),
            ));
        }
        let kid = header
            .kid
            .ok_or_else(|| GatewayError::Unauthorized("missing jwt kid".into()))?;
        let key = self
            .key_store
            .get_key(&kid)
            .await?
            .ok_or_else(|| GatewayError::Unauthorized("unknown signing key".into()))?;

        let validation = self.build_validation();
        let data = self
            .decode_with_sig_retry(token, &kid, &key, &validation)
            .await?;

        Ok(VerifiedClaims {
            subject: data.claims.sub,
            email: data.claims.email,
            roles: data.claims.roles,
            exp: data.claims.exp,
        })
    }
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use jsonwebtoken::{encode, EncodingKey, Header};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use serde::Serialize;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    #[derive(Serialize)]
    struct TestClaims {
        sub: String,
        email: String,
        roles: Vec<String>,
        iss: String,
        aud: String,
        exp: i64,
    }

    #[tokio::test]
    async fn verifies_valid_ed25519_jwt_and_rejects_expired_or_tampered() {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_b64 = URL_SAFE_NO_PAD.encode(pair.public_key().as_ref());

        let verifier = JwksTokenVerifier::from_static_keys(
            "rivendell-forge-identity".into(),
            "rivendell-forge".into(),
            vec![("k1".into(), pub_b64)],
        )
        .unwrap();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let enc = EncodingKey::from_ed_der(pkcs8.as_ref());
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("k1".into());

        let token = encode(
            &header,
            &TestClaims {
                sub: "u-1".into(),
                email: "elrond@rivendell.elf".into(),
                roles: vec!["steward".into()],
                iss: "rivendell-forge-identity".into(),
                aud: "rivendell-forge".into(),
                exp: now + 300,
            },
            &enc,
        )
        .unwrap();

        let verified = verifier.verify(&token).await.unwrap();
        assert_eq!(verified.subject, "u-1");
        assert_eq!(verified.exp, now + 300);

        // Expired token rejected
        let expired = encode(
            &header,
            &TestClaims {
                sub: "u-1".into(),
                email: "elrond@rivendell.elf".into(),
                roles: vec!["steward".into()],
                iss: "rivendell-forge-identity".into(),
                aud: "rivendell-forge".into(),
                exp: now - 120,
            },
            &enc,
        )
        .unwrap();
        assert!(verifier.verify(&expired).await.is_err());

        // Malformed rejected
        assert!(verifier.verify("not-a-jwt").await.is_err());
    }
}
