//! Bounded D-05 rate limiter that never evicts active/depleted buckets.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Mutex;
use std::time::Instant;

use ossyra_domain::{
    ApplicationId, PolicyVersionId, RateLimitKey, RateLimitOverflowPolicy, RouteId, canonicalize_ip,
};
use ossyra_policy::AppliedRateLimit;
use ossyra_telemetry::RateLimitScope;

/// Request context used to derive bounded rate-limit keys.
#[derive(Clone, Debug)]
pub struct RateLimitRequestContext<'a> {
    pub application_id: Option<ApplicationId>,
    pub route_id: Option<RouteId>,
    pub client_ip: IpAddr,
    pub trusted_identity: Option<&'a str>,
    pub trusted_tenant: Option<&'a str>,
    pub headers: &'a [(&'a str, &'a [u8])],
}

/// Outcome of evaluating a rate-limit rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RateLimitDecision {
    Allow,
    AllowWithOverflowAlert,
    Reject {
        scope: RateLimitScope,
        retry_after_secs: u64,
    },
}

#[derive(Clone, Debug)]
struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(capacity: f64, now: Instant) -> Self {
        Self {
            tokens: capacity,
            last_refill: now,
        }
    }

    fn refill(&mut self, capacity: f64, rate_per_sec: f64, now: Instant) {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * rate_per_sec).min(capacity);
            self.last_refill = now;
        }
    }

    fn is_expired_or_full(&self, capacity: f64, rate_per_sec: f64, now: Instant) -> bool {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        (self.tokens + elapsed * rate_per_sec) >= capacity
    }

    fn try_consume(&mut self, capacity: f64, rate_per_sec: f64, now: Instant) -> Result<(), u64> {
        self.refill(capacity, rate_per_sec, now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else {
            let needed = 1.0 - self.tokens;
            let wait_secs = if rate_per_sec > 0.0 {
                (needed / rate_per_sec).ceil().max(1.0) as u64
            } else {
                1
            };
            Err(wait_secs)
        }
    }
}

#[derive(Debug)]
struct RuleState {
    buckets: HashMap<String, TokenBucket>,
    overflow_bucket: TokenBucket,
}

/// Thread-safe bounded token-bucket rate limiter enforcing Decision D-05:
/// - Evicts ONLY expired/fully-refilled entries (NEVER active/depleted buckets).
/// - Applies configured [`RateLimitOverflowPolicy`] (`BoundedOverflowBucket`, `FailClosed`, or
///   `FailOpenWithAlert`) when cardinality exceeds `max_tracked_keys`.
#[derive(Debug, Default)]
pub struct RateLimiter {
    rules: Mutex<HashMap<PolicyVersionId, RuleState>>,
}

impl RateLimiter {
    /// Creates an empty rate limiter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Evaluates a single [`AppliedRateLimit`] rule against `ctx` at timestamp `now`.
    #[must_use]
    pub fn check(
        &self,
        rule: &AppliedRateLimit,
        ctx: &RateLimitRequestContext<'_>,
        now: Instant,
    ) -> RateLimitDecision {
        let capacity = f64::from(rule.burst.max(1));
        let window_secs = f64::from(rule.window_secs.max(1));
        let rate_per_sec = f64::from(rule.limit.max(1)) / window_secs;
        let max_keys = usize::try_from(rule.max_tracked_keys.max(1)).unwrap_or(usize::MAX);
        let (key, scope) = derive_key(&rule.key, ctx);

        let mut guard = self.rules.lock().expect("rate limiter mutex poisoned");
        let state = guard.entry(rule.version_id).or_insert_with(|| RuleState {
            buckets: HashMap::new(),
            overflow_bucket: TokenBucket::new(capacity, now),
        });

        if let Some(bucket) = state.buckets.get_mut(&key) {
            return match bucket.try_consume(capacity, rate_per_sec, now) {
                Ok(()) => RateLimitDecision::Allow,
                Err(retry_after_secs) => RateLimitDecision::Reject {
                    scope,
                    retry_after_secs,
                },
            };
        }

        // Cardinality bound check: evict ONLY expired/fully-refilled buckets (NEVER active/depleted).
        if state.buckets.len() >= max_keys {
            let expired_key = state
                .buckets
                .iter()
                .find(|(_, b)| b.is_expired_or_full(capacity, rate_per_sec, now))
                .map(|(k, _)| k.clone());
            if let Some(evict) = expired_key {
                state.buckets.remove(&evict);
            } else {
                return match rule.overflow_policy {
                    RateLimitOverflowPolicy::BoundedOverflowBucket => {
                        match state
                            .overflow_bucket
                            .try_consume(capacity, rate_per_sec, now)
                        {
                            Ok(()) => RateLimitDecision::Allow,
                            Err(retry_after_secs) => RateLimitDecision::Reject {
                                scope: RateLimitScope::Overflow,
                                retry_after_secs,
                            },
                        }
                    }
                    RateLimitOverflowPolicy::FailClosed => RateLimitDecision::Reject {
                        scope: RateLimitScope::Overflow,
                        retry_after_secs: u64::from(rule.window_secs.max(1)),
                    },
                    RateLimitOverflowPolicy::FailOpenWithAlert => {
                        RateLimitDecision::AllowWithOverflowAlert
                    }
                };
            }
        }

        let mut bucket = TokenBucket::new(capacity, now);
        let decision = match bucket.try_consume(capacity, rate_per_sec, now) {
            Ok(()) => RateLimitDecision::Allow,
            Err(retry_after_secs) => RateLimitDecision::Reject {
                scope,
                retry_after_secs,
            },
        };
        state.buckets.insert(key, bucket);
        decision
    }

    /// Prunes state for retired policy versions not present in `active_policy_versions`.
    pub fn prune_inactive(
        &self,
        active_policy_versions: &std::collections::HashSet<PolicyVersionId>,
    ) -> usize {
        let mut guard = self.rules.lock().expect("rate limiter mutex poisoned");
        let before = guard.len();
        guard.retain(|version_id, _| active_policy_versions.contains(version_id));
        before.saturating_sub(guard.len())
    }

    /// Returns the number of policy versions currently tracked in memory.
    #[must_use]
    pub fn tracked_rule_count(&self) -> usize {
        self.rules
            .lock()
            .expect("rate limiter mutex poisoned")
            .len()
    }
}

fn derive_key(
    key_spec: &RateLimitKey,
    ctx: &RateLimitRequestContext<'_>,
) -> (String, RateLimitScope) {
    match key_spec {
        RateLimitKey::Global => ("global".to_owned(), RateLimitScope::Global),
        RateLimitKey::Application => (
            ctx.application_id
                .map_or_else(|| "app:none".to_owned(), |id| format!("app:{id}")),
            RateLimitScope::Application,
        ),
        RateLimitKey::Route => (
            ctx.route_id
                .map_or_else(|| "route:none".to_owned(), |id| format!("route:{id}")),
            RateLimitScope::Route,
        ),
        RateLimitKey::ClientIp { ipv6_prefix_len } => {
            let canon = canonicalize_ip(ctx.client_ip);
            let k = match canon {
                IpAddr::V4(v4) => format!("ip4:{v4}"),
                IpAddr::V6(v6) => {
                    let prefix = (*ipv6_prefix_len).clamp(32, 128);
                    let masked = mask_ipv6(v6, prefix);
                    format!("ip6:{masked}/{prefix}")
                }
            };
            (k, RateLimitScope::ClientIp)
        }
        RateLimitKey::TrustedIdentity => (
            format!("id:{}", ctx.trusted_identity.unwrap_or("__anonymous__")),
            RateLimitScope::Identity,
        ),
        RateLimitKey::TrustedTenant => (
            format!("tenant:{}", ctx.trusted_tenant.unwrap_or("__anonymous__")),
            RateLimitScope::Tenant,
        ),
        RateLimitKey::CustomHeader {
            name,
            max_key_bytes,
        } => {
            let max_len = usize::from((*max_key_bytes).clamp(1, 256));
            let val = ctx
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| *v);
            let bounded = match val {
                None => "__missing__".to_owned(),
                Some(bytes) => match std::str::from_utf8(bytes) {
                    Ok(s) => truncate_utf8(s, max_len).to_owned(),
                    Err(_) => {
                        let take = bytes.len().min(max_len);
                        let mut hex = String::with_capacity(4 + take * 2);
                        hex.push_str("hex:");
                        for &b in &bytes[..take] {
                            use std::fmt::Write as _;
                            let _ = write!(&mut hex, "{b:02x}");
                        }
                        hex
                    }
                },
            };
            (
                format!("hdr:{}:{bounded}", name.to_ascii_lowercase()),
                RateLimitScope::CustomHeader,
            )
        }
    }
}

fn mask_ipv6(addr: Ipv6Addr, prefix_len: u8) -> Ipv6Addr {
    if prefix_len >= 128 {
        return addr;
    }
    let mask = !0u128 << (128 - u32::from(prefix_len));
    Ipv6Addr::from(u128::from(addr) & mask)
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut idx = max_bytes;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    &s[..idx]
}
