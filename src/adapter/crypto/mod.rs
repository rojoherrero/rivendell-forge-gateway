use aes_gcm::aead::{Aead, AeadCore, KeyInit, OsRng, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

use crate::domain::errors::GatewayError;
use crate::domain::model::SessionTokens;
use crate::domain::ports::SessionCipher;

const COOKIE_VERSION_PREFIX: &str = "v1.";
const SESSION_AAD: &[u8] = b"rivendell-forge-session-v1";
const NONCE_LEN: usize = 12;

/// Pure-Rust AES-256-GCM AEAD cipher for stateless `forge_session` cookies.
pub struct AesGcmSessionCipher {
    cipher: Aes256Gcm,
}

impl AesGcmSessionCipher {
    pub fn new(key_bytes: [u8; 32]) -> Self {
        let key = Key::<Aes256Gcm>::from_slice(&key_bytes);
        Self {
            cipher: Aes256Gcm::new(key),
        }
    }
}

impl SessionCipher for AesGcmSessionCipher {
    fn seal(&self, tokens: &SessionTokens) -> Result<String, GatewayError> {
        let plaintext = serde_json::to_vec(tokens)
            .map_err(|e| GatewayError::Internal(format!("serialize session tokens: {e}")))?;
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let ciphertext = self
            .cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: &plaintext,
                    aad: SESSION_AAD,
                },
            )
            .map_err(|_| GatewayError::Internal("encrypt session cookie".to_string()))?;

        let mut combined = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        combined.extend_from_slice(nonce.as_slice());
        combined.extend_from_slice(&ciphertext);
        Ok(format!(
            "{COOKIE_VERSION_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(combined)
        ))
    }

    fn open(&self, sealed: &str) -> Result<SessionTokens, GatewayError> {
        let encoded = sealed.strip_prefix(COOKIE_VERSION_PREFIX).ok_or_else(|| {
            GatewayError::Unauthorized("unsupported session cookie version".into())
        })?;
        let raw = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| GatewayError::Unauthorized("malformed session cookie encoding".into()))?;
        if raw.len() <= NONCE_LEN {
            return Err(GatewayError::Unauthorized(
                "truncated session cookie".into(),
            ));
        }
        let (nonce_bytes, ct) = raw.split_at(NONCE_LEN);
        let nonce = Nonce::from_slice(nonce_bytes);
        let plaintext = self
            .cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ct,
                    aad: SESSION_AAD,
                },
            )
            .map_err(|_| GatewayError::Unauthorized("invalid session cookie signature".into()))?;

        serde_json::from_slice(&plaintext)
            .map_err(|_| GatewayError::Unauthorized("corrupt session cookie payload".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_and_open_roundtrip_and_tamper_rejection() {
        let cipher = AesGcmSessionCipher::new([7u8; 32]);
        let tokens = SessionTokens {
            access_token: "eyJhbGciOiJFZERTQSJ9.payload.sig".into(),
            refresh_token: "refresh-token-12345".into(),
        };

        let sealed1 = cipher.seal(&tokens).unwrap();
        let sealed2 = cipher.seal(&tokens).unwrap();
        assert!(sealed1.starts_with("v1."));
        assert_ne!(sealed1, sealed2, "each seal must use a fresh random nonce");
        assert!(sealed1.len() < 1024);

        let opened = cipher.open(&sealed1).unwrap();
        assert_eq!(opened, tokens);

        // Wrong key rejects
        let other = AesGcmSessionCipher::new([9u8; 32]);
        assert!(other.open(&sealed1).is_err());

        // Tampered payload rejects
        let mut tampered = sealed1.clone();
        tampered.push('A');
        assert!(cipher.open(&tampered).is_err());
        assert!(cipher.open("v2.abc").is_err());
        assert!(cipher.open("v1.short").is_err());
    }
}
