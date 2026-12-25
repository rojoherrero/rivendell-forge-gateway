use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::domain::model::RateLimitDecision;
use crate::domain::ports::RateLimiter;

const MAX_TRACKED_KEYS: usize = 10_000;
const IDLE_EVICT_AFTER: Duration = Duration::from_secs(600);

struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

/// In-memory per-IP token-bucket rate limiter for public auth endpoints.
pub struct TokenBucketRateLimiter {
    capacity: f64,
    refill_per_sec: f64,
    buckets: Mutex<HashMap<String, Bucket>>,
}

impl TokenBucketRateLimiter {
    pub fn new(per_minute: u32, burst: u32) -> Self {
        let cap = f64::from(burst.max(1));
        let rate = f64::from(per_minute.max(1)) / 60.0;
        Self {
            capacity: cap,
            refill_per_sec: rate,
            buckets: Mutex::new(HashMap::new()),
        }
    }
}

impl RateLimiter for TokenBucketRateLimiter {
    fn check(&self, client_key: &str) -> RateLimitDecision {
        let now = Instant::now();
        let mut guard = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if guard.len() > MAX_TRACKED_KEYS {
            guard.retain(|_, b| now.duration_since(b.last_refill) < IDLE_EVICT_AFTER);
        }

        let bucket = guard
            .entry(client_key.to_string())
            .or_insert_with(|| Bucket {
                tokens: self.capacity,
                last_refill: now,
            });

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
}
