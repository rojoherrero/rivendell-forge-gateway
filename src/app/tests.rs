use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use tokio::sync::Mutex;

use crate::domain::errors::GatewayError;
use crate::domain::model::{AuthUser, ServiceHealthMap, SessionTokens, VerifiedClaims};
use crate::domain::ports::{HealthProber, IdentityClient, SessionCipher, TokenVerifier};

use super::BffService;

struct FakeCipher;

impl SessionCipher for FakeCipher {
    fn seal(&self, tokens: &SessionTokens) -> Result<String, GatewayError> {
        Ok(format!(
            "sealed:{}|{}",
            tokens.access_token, tokens.refresh_token
        ))
    }

    fn open(&self, sealed: &str) -> Result<SessionTokens, GatewayError> {
        let rest = sealed
            .strip_prefix("sealed:")
            .ok_or_else(|| GatewayError::Unauthorized("bad cookie".into()))?;
        let (a, r) = rest
            .split_once('|')
            .ok_or_else(|| GatewayError::Unauthorized("bad cookie".into()))?;
        Ok(SessionTokens {
            access_token: a.to_string(),
            refresh_token: r.to_string(),
        })
    }
}

struct FakeVerifier {
    exp_override: Mutex<i64>,
}

impl FakeVerifier {
    fn new(exp: i64) -> Self {
        Self {
            exp_override: Mutex::new(exp),
        }
    }
}

#[async_trait]
impl TokenVerifier for FakeVerifier {
    async fn verify(&self, token: &str) -> Result<VerifiedClaims, GatewayError> {
        if token == "invalid" || token == "expired-jwt" {
            return Err(GatewayError::Unauthorized("expired or invalid jwt".into()));
        }
        let exp = if token == "expiring-soon" {
            now_unix() + 5
        } else {
            *self.exp_override.lock().await
        };
        Ok(VerifiedClaims {
            subject: "user-1".into(),
            email: "elrond@rivendell.elf".into(),
            roles: vec!["steward".into()],
            exp,
        })
    }
}

struct FakeIdentity {
    refresh_calls: AtomicUsize,
    logout_calls: AtomicUsize,
    fail_refresh: bool,
    delay_refresh: Duration,
}

impl FakeIdentity {
    fn new() -> Self {
        Self {
            refresh_calls: AtomicUsize::new(0),
            logout_calls: AtomicUsize::new(0),
            fail_refresh: false,
            delay_refresh: Duration::from_millis(0),
        }
    }
}

#[async_trait]
impl IdentityClient for FakeIdentity {
    async fn login(
        &self,
        email: &str,
        password: &str,
        _request_id: &str,
    ) -> Result<SessionTokens, GatewayError> {
        if password != "secret" {
            return Err(GatewayError::Unauthorized("invalid credentials".into()));
        }
        Ok(SessionTokens {
            access_token: format!("jwt-for-{email}"),
            refresh_token: "rt-1".into(),
        })
    }

    async fn refresh(
        &self,
        refresh_token: &str,
        _request_id: &str,
    ) -> Result<SessionTokens, GatewayError> {
        if !self.delay_refresh.is_zero() {
            tokio::time::sleep(self.delay_refresh).await;
        }
        let n = self.refresh_calls.fetch_add(1, Ordering::SeqCst) + 1;
        if self.fail_refresh || refresh_token == "revoked" {
            return Err(GatewayError::Unauthorized("refresh revoked".into()));
        }
        Ok(SessionTokens {
            access_token: format!("fresh-jwt-{n}"),
            refresh_token: format!("rt-rotated-{n}"),
        })
    }

    async fn logout(&self, _refresh_token: &str, _request_id: &str) -> Result<(), GatewayError> {
        self.logout_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn get_me(
        &self,
        access_token: &str,
        _request_id: &str,
    ) -> Result<AuthUser, GatewayError> {
        if access_token == "me-unauthorized" {
            return Err(GatewayError::Unauthorized("deactivated".into()));
        }
        Ok(AuthUser {
            id: "u-1".into(),
            email: "elrond@rivendell.elf".into(),
            display_name: "Elrond".into(),
            roles: vec!["steward".into()],
            status: "active".into(),
            created_at: "2026-12-25T00:00:00Z".into(),
            updated_at: "2026-12-25T00:00:00Z".into(),
        })
    }
}

struct FakeProber(ServiceHealthMap);

#[async_trait]
impl HealthProber for FakeProber {
    async fn probe_all(&self, _request_id: &str) -> ServiceHealthMap {
        self.0.clone()
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn make_service(identity: Arc<FakeIdentity>, health: ServiceHealthMap) -> BffService {
    BffService::new(
        Arc::new(FakeCipher),
        Arc::new(FakeVerifier::new(now_unix() + 600)),
        identity,
        Arc::new(FakeProber(health)),
        Duration::from_secs(30),
        Duration::from_secs(15),
    )
}

#[tokio::test]
async fn login_session_and_logout_flow() {
    let identity = Arc::new(FakeIdentity::new());
    let svc = make_service(
        Arc::clone(&identity),
        ServiceHealthMap {
            identity: true,
            smiths: true,
            materials: true,
            commissions: true,
        },
    );

    let (user, cookie) = svc
        .login("elrond@rivendell.elf", "secret", "req-1")
        .await
        .unwrap();
    assert_eq!(user.display_name, "Elrond");
    assert!(cookie.starts_with("sealed:jwt-for-elrond@rivendell.elf|rt-1"));

    let (sess_user, updated) = svc.session(Some(&cookie), "req-2").await.unwrap();
    assert_eq!(sess_user.email, "elrond@rivendell.elf");
    assert!(updated.is_none());

    svc.logout(Some(&cookie), "req-3").await;
    assert_eq!(identity.logout_calls.load(Ordering::SeqCst), 1);

    // Missing cookie -> 401 without clearing
    let err = svc.session(None, "req-4").await.unwrap_err();
    assert_eq!(err.status_code(), 401);
    assert!(!err.should_clear_cookie());

    // Tampered cookie -> 401 + clear cookie
    let err = svc.session(Some("corrupt"), "req-5").await.unwrap_err();
    assert_eq!(err.status_code(), 401);
    assert!(err.should_clear_cookie());
}

#[tokio::test]
async fn single_flight_and_grace_cache_prevent_double_refresh() {
    let mut id = FakeIdentity::new();
    id.delay_refresh = Duration::from_millis(40);
    let identity = Arc::new(id);
    let svc = Arc::new(make_service(
        Arc::clone(&identity),
        ServiceHealthMap {
            identity: true,
            smiths: true,
            materials: true,
            commissions: true,
        },
    ));

    let expired_cookie = "sealed:expired-jwt|rt-concurrent";
    let (r1, r2, r3) = tokio::join!(
        svc.resolve_api_auth(None, Some(expired_cookie), "req-a"),
        svc.resolve_api_auth(None, Some(expired_cookie), "req-b"),
        svc.resolve_api_auth(None, Some(expired_cookie), "req-c"),
    );

    let r1 = r1.unwrap();
    let r2 = r2.unwrap();
    let r3 = r3.unwrap();
    assert_eq!(r1.bearer_token, "fresh-jwt-1");
    assert_eq!(r2.bearer_token, "fresh-jwt-1");
    assert_eq!(r3.bearer_token, "fresh-jwt-1");
    assert!(r1.updated_cookie.is_some());
    assert_eq!(identity.refresh_calls.load(Ordering::SeqCst), 1);

    // Straggler arriving right after leader finished still hits 15s grace cache!
    let straggler = svc
        .resolve_api_auth(None, Some(expired_cookie), "req-straggler")
        .await
        .unwrap();
    assert_eq!(straggler.bearer_token, "fresh-jwt-1");
    assert_eq!(identity.refresh_calls.load(Ordering::SeqCst), 1);

    // Logout evicts the grace cache entry
    svc.logout(Some(expired_cookie), "req-logout").await;
    let after_evict = svc
        .resolve_api_auth(None, Some(expired_cookie), "req-after")
        .await
        .unwrap();
    assert_eq!(after_evict.bearer_token, "fresh-jwt-2");
    assert_eq!(identity.refresh_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn proactive_refresh_bearer_passthrough_and_health_aggregation() {
    let identity = Arc::new(FakeIdentity::new());
    let svc = make_service(
        Arc::clone(&identity),
        ServiceHealthMap {
            identity: true,
            smiths: false,
            materials: true,
            commissions: true,
        },
    );

    // Expiring soon triggers proactive refresh
    let res = svc
        .resolve_api_auth(None, Some("sealed:expiring-soon|rt-skew"), "req-1")
        .await
        .unwrap();
    assert_eq!(res.bearer_token, "fresh-jwt-1");
    assert!(res.updated_cookie.is_some());

    // Direct Bearer JWT passes through without cookie
    let bearer = svc
        .resolve_api_auth(Some("valid-bearer"), None, "req-2")
        .await
        .unwrap();
    assert_eq!(bearer.bearer_token, "valid-bearer");
    assert!(bearer.updated_cookie.is_none());

    // Invalid Bearer fails fast
    assert_eq!(
        svc.resolve_api_auth(Some("invalid"), None, "req-3")
            .await
            .unwrap_err()
            .status_code(),
        401
    );

    // Revoked refresh clears cookie
    let revoked_err = svc
        .resolve_api_auth(None, Some("sealed:expired-jwt|revoked"), "req-4")
        .await
        .unwrap_err();
    assert!(revoked_err.should_clear_cookie());

    // Health aggregation reports degraded when any service is false
    let health = svc.aggregated_health("req-5").await;
    assert_eq!(health.status, "degraded");
    assert!(!health.services.smiths);
}

#[tokio::test]
async fn leader_cancellation_does_not_poison_followers_or_subsequent_refreshes() {
    use super::session_manager::SessionManager;

    let mut id = FakeIdentity::new();
    id.delay_refresh = Duration::from_millis(60);
    let identity = Arc::new(id);
    let mgr = Arc::new(SessionManager::new(
        Arc::clone(&identity) as Arc<dyn IdentityClient>,
        Duration::from_secs(15),
    ));

    // Spawn leader and abort it mid-flight before identity.refresh finishes.
    let leader_mgr = Arc::clone(&mgr);
    let leader = tokio::spawn(async move {
        leader_mgr
            .refresh_single_flight("rt-cancel", "req-leader")
            .await
    });

    // Give leader a moment to register inflight, then launch follower.
    tokio::time::sleep(Duration::from_millis(10)).await;
    let follower_mgr = Arc::clone(&mgr);
    let follower = tokio::spawn(async move {
        follower_mgr
            .refresh_single_flight("rt-cancel", "req-follower")
            .await
    });

    tokio::time::sleep(Duration::from_millis(10)).await;
    leader.abort();
    let _ = leader.await;

    // Follower completes cleanly because upstream refresh ran in a detached task.
    let tokens = follower.await.unwrap().unwrap();
    assert_eq!(tokens.access_token, "fresh-jwt-1");
    assert_eq!(tokens.refresh_token, "rt-rotated-1");
    assert_eq!(identity.refresh_calls.load(Ordering::SeqCst), 1);

    // Subsequent call hits grace cache rather than hanging on a stale inflight entry.
    let cached = mgr
        .refresh_single_flight("rt-cancel", "req-after")
        .await
        .unwrap();
    assert_eq!(cached.access_token, "fresh-jwt-1");
    assert_eq!(identity.refresh_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn evict_by_rotated_refresh_token_invalidates_old_token_grace_entry() {
    use super::session_manager::SessionManager;

    let identity = Arc::new(FakeIdentity::new());
    let mgr = SessionManager::new(
        Arc::clone(&identity) as Arc<dyn IdentityClient>,
        Duration::from_secs(15),
    );

    let rotated = mgr.refresh_single_flight("rt-old", "req-1").await.unwrap();
    assert_eq!(rotated.refresh_token, "rt-rotated-1");
    assert_eq!(identity.refresh_calls.load(Ordering::SeqCst), 1);

    // Logout using the freshly rotated refresh token must also evict the old token's grace entry.
    mgr.evict(&rotated.refresh_token).await;

    let again = mgr.refresh_single_flight("rt-old", "req-2").await.unwrap();
    assert_eq!(again.refresh_token, "rt-rotated-2");
    assert_eq!(identity.refresh_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn grace_cache_enforces_capacity_cap_by_evicting_earliest_expiring() {
    use super::session_manager::SessionManager;

    let identity = Arc::new(FakeIdentity::new());
    let mgr = SessionManager::with_max_grace_entries(
        Arc::clone(&identity) as Arc<dyn IdentityClient>,
        Duration::from_secs(30),
        2,
    );

    mgr.refresh_single_flight("rt-1", "req-1").await.unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    mgr.refresh_single_flight("rt-2", "req-2").await.unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    mgr.refresh_single_flight("rt-3", "req-3").await.unwrap();

    assert_eq!(mgr.grace_len().await, 2);
    assert_eq!(identity.refresh_calls.load(Ordering::SeqCst), 3);

    // rt-2 and rt-3 still hit grace cache; rt-1 was evicted so it triggers a new refresh.
    mgr.refresh_single_flight("rt-2", "req-4").await.unwrap();
    mgr.refresh_single_flight("rt-3", "req-5").await.unwrap();
    assert_eq!(identity.refresh_calls.load(Ordering::SeqCst), 3);

    mgr.refresh_single_flight("rt-1", "req-6").await.unwrap();
    assert_eq!(identity.refresh_calls.load(Ordering::SeqCst), 4);
    assert_eq!(mgr.grace_len().await, 2);
}

#[tokio::test]
async fn zero_grace_ttl_or_zero_capacity_disables_grace_caching() {
    use super::session_manager::SessionManager;

    // Zero grace_ttl with non-zero capacity must not cache rotated tokens.
    let identity_zero_ttl = Arc::new(FakeIdentity::new());
    let mgr_zero_ttl = SessionManager::new(
        Arc::clone(&identity_zero_ttl) as Arc<dyn IdentityClient>,
        Duration::ZERO,
    );
    mgr_zero_ttl
        .refresh_single_flight("rt-z1", "req-1")
        .await
        .unwrap();
    assert_eq!(mgr_zero_ttl.grace_len().await, 0);
    mgr_zero_ttl
        .refresh_single_flight("rt-z1", "req-2")
        .await
        .unwrap();
    assert_eq!(identity_zero_ttl.refresh_calls.load(Ordering::SeqCst), 2);

    // Non-zero grace_ttl with zero capacity must also not cache rotated tokens.
    let identity_zero_cap = Arc::new(FakeIdentity::new());
    let mgr_zero_cap = SessionManager::with_max_grace_entries(
        Arc::clone(&identity_zero_cap) as Arc<dyn IdentityClient>,
        Duration::from_secs(30),
        0,
    );
    mgr_zero_cap
        .refresh_single_flight("rt-z2", "req-3")
        .await
        .unwrap();
    assert_eq!(mgr_zero_cap.grace_len().await, 0);
    mgr_zero_cap
        .refresh_single_flight("rt-z2", "req-4")
        .await
        .unwrap();
    assert_eq!(identity_zero_cap.refresh_calls.load(Ordering::SeqCst), 2);
}
