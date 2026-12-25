use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use tokio::sync::{watch, Mutex};

use crate::domain::errors::GatewayError;
use crate::domain::model::SessionTokens;
use crate::domain::ports::IdentityClient;

const MAX_GRACE_ENTRIES: usize = 10_000;

type RefreshOutcome = Result<SessionTokens, GatewayError>;

struct GraceEntry {
    tokens: SessionTokens,
    expires_at: Instant,
}

struct RefreshState {
    inflight: HashMap<[u8; 32], watch::Receiver<Option<RefreshOutcome>>>,
    grace: HashMap<[u8; 32], GraceEntry>,
}

/// Coordinates server-side refresh-token rotation across concurrent browser requests:
/// - Coalesces in-flight refresh calls sharing the same refresh token (single-flight),
///   running the upstream refresh inside a detached task so leader cancellation never
///   poisons followers or leaks in-flight entries.
/// - Retains a bounded short-lived grace cache (`refresh_grace_ttl`, default 15s) keyed by
///   `SHA-256(old_refresh_token)` so straggler parallel requests arriving before the
///   browser applies `Set-Cookie` do not trigger false refresh-reuse revocation.
/// - Immediately evicts grace entries matching either the old or rotated refresh token on logout.
pub struct SessionManager {
    identity: Arc<dyn IdentityClient>,
    grace_ttl: Duration,
    max_grace_entries: usize,
    state: Arc<Mutex<RefreshState>>,
}

impl SessionManager {
    pub fn new(identity: Arc<dyn IdentityClient>, grace_ttl: Duration) -> Self {
        Self::with_max_grace_entries(identity, grace_ttl, MAX_GRACE_ENTRIES)
    }

    pub(crate) fn with_max_grace_entries(
        identity: Arc<dyn IdentityClient>,
        grace_ttl: Duration,
        max_grace_entries: usize,
    ) -> Self {
        Self {
            identity,
            grace_ttl,
            max_grace_entries,
            state: Arc::new(Mutex::new(RefreshState {
                inflight: HashMap::new(),
                grace: HashMap::new(),
            })),
        }
    }

    pub async fn refresh_single_flight(
        &self,
        refresh_token: &str,
        request_id: &str,
    ) -> RefreshOutcome {
        let key = digest_key(refresh_token);

        let mut rx = {
            let mut guard = self.state.lock().await;
            let now = Instant::now();
            guard.grace.retain(|_, entry| entry.expires_at > now);

            if let Some(entry) = guard.grace.get(&key) {
                return Ok(entry.tokens.clone());
            }

            if let Some(existing_rx) = guard.inflight.get(&key) {
                existing_rx.clone()
            } else {
                let (tx, rx) = watch::channel(None);
                guard.inflight.insert(key, rx.clone());

                let identity = Arc::clone(&self.identity);
                let state = Arc::clone(&self.state);
                let grace_ttl = self.grace_ttl;
                let max_grace_entries = self.max_grace_entries;
                let rt = refresh_token.to_string();
                let req_id = request_id.to_string();

                tokio::spawn(async move {
                    let outcome = identity.refresh(&rt, &req_id).await;
                    {
                        let mut guard = state.lock().await;
                        guard.inflight.remove(&key);
                        if let Ok(ref tokens) = outcome {
                            insert_grace_entry(
                                &mut guard.grace,
                                key,
                                tokens.clone(),
                                grace_ttl,
                                max_grace_entries,
                            );
                        }
                    }
                    let _ = tx.send(Some(outcome));
                });

                rx
            }
        };

        loop {
            if let Some(outcome) = rx.borrow().clone() {
                return outcome;
            }
            if rx.changed().await.is_err() {
                return Err(GatewayError::UnauthorizedClearCookie(
                    "session refresh interrupted".to_string(),
                ));
            }
        }
    }

    pub async fn evict(&self, refresh_token: &str) {
        let key = digest_key(refresh_token);
        let mut guard = self.state.lock().await;
        guard
            .grace
            .retain(|k, entry| *k != key && entry.tokens.refresh_token != refresh_token);
    }

    #[cfg(test)]
    pub(crate) async fn grace_len(&self) -> usize {
        self.state.lock().await.grace.len()
    }
}

fn insert_grace_entry(
    grace: &mut HashMap<[u8; 32], GraceEntry>,
    key: [u8; 32],
    tokens: SessionTokens,
    grace_ttl: Duration,
    max_grace_entries: usize,
) {
    if grace_ttl.is_zero() || max_grace_entries == 0 {
        return;
    }
    let now = Instant::now();
    grace.retain(|_, entry| entry.expires_at > now);

    while !grace.contains_key(&key) && grace.len() >= max_grace_entries {
        let Some(oldest_key) = grace
            .iter()
            .min_by_key(|(_, entry)| entry.expires_at)
            .map(|(k, _)| *k)
        else {
            break;
        };
        grace.remove(&oldest_key);
    }

    grace.insert(
        key,
        GraceEntry {
            tokens,
            expires_at: now + grace_ttl,
        },
    );
}

fn digest_key(token: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hasher.finalize().into()
}
