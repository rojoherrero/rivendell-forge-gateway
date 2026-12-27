use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::domain::model::RateLimitDecision;
use crate::domain::ports::RateLimiter;

const MAX_TRACKED_KEYS: usize = 10_000;
const IDLE_EVICT_AFTER: Duration = Duration::from_secs(600);
const OVERFLOW_BUCKET_KEY: &str = "__overflow__";

struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

/// In-memory per-IP token-bucket rate limiter for public auth endpoints.
pub struct TokenBucketRateLimiter {
    capacity: f64,
    refill_per_sec: f64,
    max_tracked_keys: usize,
    buckets: Mutex<HashMap<String, Bucket>>,
}

impl TokenBucketRateLimiter {
    pub fn new(per_minute: u32, burst: u32) -> Self {
        Self::with_max_keys(per_minute, burst, MAX_TRACKED_KEYS)
    }

    pub(crate) fn with_max_keys(per_minute: u32, burst: u32, max_keys: usize) -> Self {
        let cap = f64::from(burst.max(1));
        let rate = f64::from(per_minute.max(1)) / 60.0;
        Self {
            capacity: cap,
            refill_per_sec: rate,
            max_tracked_keys: max_keys,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    #[cfg(test)]
    fn tracked_key_count(&self) -> usize {
        self.buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    pub(crate) fn check_at(&self, client_key: &str, now: Instant) -> RateLimitDecision {
        let mut guard = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let effective_key: &str = if guard.contains_key(client_key) {
            client_key
        } else if guard.len() >= self.max_tracked_keys {
            guard.retain(|_, b| now.duration_since(b.last_refill) < IDLE_EVICT_AFTER);
            if guard.len() >= self.max_tracked_keys {
                OVERFLOW_BUCKET_KEY
            } else {
                client_key
            }
        } else {
            client_key
        };

        if !guard.contains_key(effective_key) {
            guard.insert(
                effective_key.to_string(),
                Bucket {
                    tokens: self.capacity,
                    last_refill: now,
                },
            );
        }
        let bucket = guard
            .get_mut(effective_key)
            .expect("rate limit bucket must exist after insertion");

        let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        bucket.last_refill = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            RateLimitDecision {
                allowed: true,
                retry_after_secs: 0,
            }
        } else {
            let needed = 1.0 - bucket.tokens;
            let wait = (needed / self.refill_per_sec).ceil().max(1.0) as u64;
            RateLimitDecision {
                allowed: false,
                retry_after_secs: wait,
            }
        }
    }
}

impl RateLimiter for TokenBucketRateLimiter {
    fn check(&self, client_key: &str) -> RateLimitDecision {
        self.check_at(client_key, Instant::now())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_burst_and_isolates_per_ip() {
        let limiter = TokenBucketRateLimiter::new(6, 2);

        assert!(limiter.check("10.0.0.1").allowed);
        assert!(limiter.check("10.0.0.1").allowed);

        let blocked = limiter.check("10.0.0.1");
        assert!(!blocked.allowed);
        assert!(blocked.retry_after_secs >= 1);

        // Separate IP still has full burst
        assert!(limiter.check("10.0.0.2").allowed);
    }

    #[test]
    fn bounds_tracked_keys_via_shared_overflow_bucket_without_evicting_blocked_ips() {
        let limiter = TokenBucketRateLimiter::with_max_keys(6, 2, 2);

        // Exhaust IP 1 and fill tracked map to max_keys (2).
        assert!(limiter.check("198.51.100.1").allowed);
        assert!(limiter.check("198.51.100.1").allowed);
        assert!(!limiter.check("198.51.100.1").allowed);
        assert!(limiter.check("198.51.100.2").allowed);
        assert_eq!(limiter.tracked_key_count(), 2);

        // Unique flood keys beyond max_keys share the "__overflow__" bucket.
        assert!(limiter.check("203.0.113.10").allowed);
        assert!(limiter.check("203.0.113.11").allowed);
        // Overflow bucket burst (2) is now exhausted across distinct overflow IPs.
        assert!(!limiter.check("203.0.113.12").allowed);
        assert!(!limiter.check("203.0.113.13").allowed);

        // Map size is strictly bounded to max_keys + 1.
        assert_eq!(limiter.tracked_key_count(), 3);

        // Existing tracked IPs remain isolated and untouched.
        assert!(!limiter.check("198.51.100.1").allowed);
        assert!(limiter.check("198.51.100.2").allowed);
    }

    #[test]
    fn refills_tokens_accurately_and_computes_exact_retry_after_seconds() {
        // 6 req/min => 0.1 tokens/sec (10s per token), burst = 2.
        let limiter = TokenBucketRateLimiter::new(6, 2);
        let t0 = Instant::now();

        assert!(limiter.check_at("10.0.0.1", t0).allowed);
        assert!(limiter.check_at("10.0.0.1", t0).allowed);

        // Immediately depleted: 0.0 tokens -> needs 1.0 token -> 10s wait.
        let blocked_zero = limiter.check_at("10.0.0.1", t0);
        assert!(!blocked_zero.allowed);
        assert_eq!(blocked_zero.retry_after_secs, 10);

        // After 5s: refilled to 0.5 tokens -> needs 0.5 tokens -> 5s wait.
        let t1 = t0 + Duration::from_secs(5);
        let blocked_half = limiter.check_at("10.0.0.1", t1);
        assert!(!blocked_half.allowed);
        assert_eq!(blocked_half.retry_after_secs, 5);

        // After another 5s (10s total): refilled to 1.0 token -> allowed.
        let t2 = t1 + Duration::from_secs(5);
        assert!(limiter.check_at("10.0.0.1", t2).allowed);
    }

    #[test]
    fn evicts_idle_buckets_at_exact_idle_boundary() {
        let limiter = TokenBucketRateLimiter::with_max_keys(6, 2, 1);
        let t0 = Instant::now();

        assert!(limiter.check_at("10.0.0.1", t0).allowed);
        assert_eq!(limiter.tracked_key_count(), 1);

        // Just before IDLE_EVICT_AFTER: key is not idle, new IP routes to overflow bucket.
        let t_before = t0 + IDLE_EVICT_AFTER - Duration::from_secs(1);
        assert!(limiter.check_at("10.0.0.2", t_before).allowed);
        assert_eq!(limiter.tracked_key_count(), 2);

        // At exact IDLE_EVICT_AFTER since both last refills: idle entries are evicted,
        // leaving room to track the new IP directly without overflow.
        let t_at_boundary = t_before + IDLE_EVICT_AFTER;
        assert!(limiter.check_at("10.0.0.3", t_at_boundary).allowed);
        assert_eq!(limiter.tracked_key_count(), 1);
    }
}
