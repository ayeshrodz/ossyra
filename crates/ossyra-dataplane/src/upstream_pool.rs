//! Upstream load balancing, passive health tracking, and circuit breaking.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ossyra_domain::{
    LoadBalancingStrategy, Timestamp, Upstream, UpstreamHealthSnapshot, UpstreamId, UpstreamTarget,
};
use thiserror::Error;

/// Error returned when no healthy upstream target can be selected.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum UpstreamPoolError {
    #[error("upstream {0} has no configured targets")]
    NoTargets(UpstreamId),
    #[error("upstream {0} circuit breaker is open")]
    CircuitOpen(UpstreamId),
    #[error("upstream {0} has reached max_in_flight capacity")]
    MaxInFlightExceeded(UpstreamId),
}

/// RAII lease decrementing in-flight counts when a request completes or is dropped.
#[derive(Debug)]
pub struct TargetLease {
    pub target_index: usize,
    pub target: UpstreamTarget,
    upstream_in_flight: Arc<AtomicUsize>,
    target_in_flight: Arc<AtomicUsize>,
}

impl Drop for TargetLease {
    fn drop(&mut self) {
        self.target_in_flight.fetch_sub(1, Ordering::Relaxed);
        self.upstream_in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Debug)]
struct TargetHealth {
    consecutive_failures: u32,
    open_until: Option<Instant>,
    /// Set by active health probes; independent of the passive circuit breaker.
    probed_down: bool,
    probe_streak: u32,
    in_flight: Arc<AtomicUsize>,
}

impl Default for TargetHealth {
    fn default() -> Self {
        Self {
            consecutive_failures: 0,
            open_until: None,
            probed_down: false,
            probe_streak: 0,
            in_flight: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl TargetHealth {
    fn is_available(&self, now: Instant) -> bool {
        !self.probed_down && self.open_until.is_none_or(|until| now >= until)
    }
}

#[derive(Debug)]
struct UpstreamState {
    target_specs: Vec<UpstreamTarget>,
    targets: Vec<TargetHealth>,
    rr_cursor: usize,
    in_flight: Arc<AtomicUsize>,
}

impl UpstreamState {
    fn new(target_specs: &[UpstreamTarget]) -> Self {
        Self {
            target_specs: target_specs.to_vec(),
            targets: (0..target_specs.len())
                .map(|_| TargetHealth::default())
                .collect(),
            rr_cursor: 0,
            in_flight: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn ensure_targets(&mut self, target_specs: &[UpstreamTarget]) {
        if self.target_specs != target_specs {
            self.target_specs = target_specs.to_vec();
            self.targets = (0..target_specs.len())
                .map(|_| TargetHealth::default())
                .collect();
            self.rr_cursor = 0;
        }
    }
}

/// Manages per-upstream load balancing, in-flight counters, and passive circuit breakers.
#[derive(Debug, Default)]
pub struct UpstreamPoolManager {
    states: Mutex<HashMap<UpstreamId, UpstreamState>>,
}

impl UpstreamPoolManager {
    /// Creates an empty pool manager.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Selects a healthy target from `upstream` respecting `load_balancing`, `circuit_breaker`,
    /// and `pool_limits.max_in_flight`.
    pub fn select_target(
        &self,
        upstream: &Upstream,
        now: Instant,
    ) -> Result<TargetLease, UpstreamPoolError> {
        if upstream.targets.is_empty() {
            return Err(UpstreamPoolError::NoTargets(upstream.id));
        }

        let mut guard = self.states.lock().expect("upstream pool mutex poisoned");
        let state = guard
            .entry(upstream.id)
            .or_insert_with(|| UpstreamState::new(&upstream.targets));
        state.ensure_targets(&upstream.targets);

        let max_in_flight = upstream.pool_limits.max_in_flight.max(1);
        if state.in_flight.load(Ordering::Relaxed) >= max_in_flight {
            return Err(UpstreamPoolError::MaxInFlightExceeded(upstream.id));
        }

        let healthy_indices: Vec<usize> = state
            .targets
            .iter()
            .enumerate()
            .filter(|(_, h)| h.is_available(now))
            .map(|(i, _)| i)
            .collect();

        if healthy_indices.is_empty() {
            return Err(UpstreamPoolError::CircuitOpen(upstream.id));
        }

        let chosen_idx = match upstream.load_balancing {
            LoadBalancingStrategy::RoundRobin => {
                let idx = healthy_indices[state.rr_cursor % healthy_indices.len()];
                state.rr_cursor = state.rr_cursor.wrapping_add(1);
                idx
            }
            LoadBalancingStrategy::WeightedRoundRobin => {
                let total_weight: usize = healthy_indices
                    .iter()
                    .map(|&i| usize::from(upstream.targets[i].weight.max(1)))
                    .sum();
                let mut slot = state.rr_cursor % total_weight.max(1);
                state.rr_cursor = state.rr_cursor.wrapping_add(1);
                let mut picked = healthy_indices[0];
                for &i in &healthy_indices {
                    let w = usize::from(upstream.targets[i].weight.max(1));
                    if slot < w {
                        picked = i;
                        break;
                    }
                    slot -= w;
                }
                picked
            }
            LoadBalancingStrategy::LeastConnections => *healthy_indices
                .iter()
                .min_by_key(|&&i| state.targets[i].in_flight.load(Ordering::Relaxed))
                .unwrap_or(&healthy_indices[0]),
        };

        state.in_flight.fetch_add(1, Ordering::Relaxed);
        state.targets[chosen_idx]
            .in_flight
            .fetch_add(1, Ordering::Relaxed);

        Ok(TargetLease {
            target_index: chosen_idx,
            target: upstream.targets[chosen_idx].clone(),
            upstream_in_flight: Arc::clone(&state.in_flight),
            target_in_flight: Arc::clone(&state.targets[chosen_idx].in_flight),
        })
    }

    /// Records a successful upstream response, closing any half-open circuit breaker.
    pub fn record_success(&self, upstream: &Upstream, target_index: usize) {
        let mut guard = self.states.lock().expect("upstream pool mutex poisoned");
        if let Some(state) = guard.get_mut(&upstream.id)
            && let Some(t) = state.targets.get_mut(target_index)
        {
            t.consecutive_failures = 0;
            t.open_until = None;
        }
    }

    /// Records a passive failure on `target_index`, opening the circuit breaker once
    /// `upstream.circuit_breaker.consecutive_failures` is reached.
    pub fn record_failure(&self, upstream: &Upstream, target_index: usize, now: Instant) {
        let mut guard = self.states.lock().expect("upstream pool mutex poisoned");
        let state = guard
            .entry(upstream.id)
            .or_insert_with(|| UpstreamState::new(&upstream.targets));
        state.ensure_targets(&upstream.targets);

        if let Some(t) = state.targets.get_mut(target_index) {
            t.consecutive_failures = t.consecutive_failures.saturating_add(1);
            let threshold = upstream.circuit_breaker.consecutive_failures.max(1);
            if t.consecutive_failures >= threshold {
                t.open_until =
                    Some(now + Duration::from_millis(upstream.circuit_breaker.open_duration_ms));
            }
        }
    }

    /// Records an active probe result. A target changes state only after
    /// `unhealthy_threshold` failures or `healthy_threshold` successes in a row.
    pub fn record_probe(&self, upstream: &Upstream, target_index: usize, ok: bool) {
        let mut guard = self.states.lock().expect("upstream pool mutex poisoned");
        let state = guard
            .entry(upstream.id)
            .or_insert_with(|| UpstreamState::new(&upstream.targets));
        state.ensure_targets(&upstream.targets);

        let Some(t) = state.targets.get_mut(target_index) else {
            return;
        };
        if ok != t.probed_down {
            t.probe_streak = 0;
            return;
        }
        t.probe_streak = t.probe_streak.saturating_add(1);
        let needed = if ok {
            upstream.health_check.healthy_threshold
        } else {
            upstream.health_check.unhealthy_threshold
        };
        if t.probe_streak >= needed.max(1) {
            t.probed_down = !ok;
            t.probe_streak = 0;
            if ok {
                t.consecutive_failures = 0;
                t.open_until = None;
            }
        }
    }

    /// Forgets probe results, so turning checks off cannot leave a target marked down.
    pub fn clear_probes(&self, upstream_id: UpstreamId) {
        let mut guard = self.states.lock().expect("upstream pool mutex poisoned");
        if let Some(state) = guard.get_mut(&upstream_id) {
            for target in &mut state.targets {
                target.probed_down = false;
                target.probe_streak = 0;
            }
        }
    }

    /// Prunes circuit-breaker and round-robin state for upstreams not in `active_upstreams`.
    pub fn prune_inactive(
        &self,
        active_upstreams: &std::collections::HashSet<UpstreamId>,
    ) -> usize {
        let mut guard = self.states.lock().expect("upstream pool mutex poisoned");
        let before = guard.len();
        guard.retain(|id, _| active_upstreams.contains(id));
        before.saturating_sub(guard.len())
    }

    /// Returns the number of upstream pools currently tracked in memory.
    #[must_use]
    pub fn tracked_upstream_count(&self) -> usize {
        self.states
            .lock()
            .expect("upstream pool mutex poisoned")
            .len()
    }

    /// Returns a point-in-time [`UpstreamHealthSnapshot`].
    #[must_use]
    pub fn health_snapshot(
        &self,
        upstream: &Upstream,
        now: Instant,
        observed_at: Timestamp,
    ) -> UpstreamHealthSnapshot {
        let guard = self.states.lock().expect("upstream pool mutex poisoned");
        let total_targets = upstream.targets.len();
        let healthy_targets = match guard.get(&upstream.id) {
            Some(state) if state.target_specs == upstream.targets => {
                state.targets.iter().filter(|t| t.is_available(now)).count()
            }
            _ => total_targets,
        };
        UpstreamHealthSnapshot {
            upstream_id: upstream.id,
            healthy_targets,
            total_targets,
            circuit_open: total_targets > 0 && healthy_targets == 0,
            observed_at,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ossyra_domain::{
        CircuitBreakerConfig, ConfigOrigin, ConnectionPoolLimits, HealthCheckConfig, Provenance,
        UpstreamHost, UpstreamResponseLimits, UpstreamScheme, UpstreamTimeouts,
    };
    use std::net::{IpAddr, Ipv4Addr};

    fn sample_upstream() -> Upstream {
        Upstream {
            id: UpstreamId::new(),
            name: "svc".to_owned(),
            targets: vec![UpstreamTarget {
                host: UpstreamHost::LiteralIp(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                port: 8080,
                scheme: UpstreamScheme::Http,
                tls_server_name: None,
                weight: 1,
            }],
            allow_private_dns_targets: false,
            load_balancing: LoadBalancingStrategy::RoundRobin,
            health_check: HealthCheckConfig::default(),
            circuit_breaker: CircuitBreakerConfig {
                consecutive_failures: 2,
                open_duration_ms: 500,
            },
            timeouts: UpstreamTimeouts::default(),
            response_limits: UpstreamResponseLimits::default(),
            pool_limits: ConnectionPoolLimits::default(),
            tls_client_config: None,
            origin: ConfigOrigin::StaticFile {
                source_path: "ossyra.toml".to_owned(),
            },
            provenance: Provenance::Declared,
        }
    }

    #[test]
    fn probes_change_state_only_after_the_configured_streak() {
        let mgr = UpstreamPoolManager::new();
        let up = sample_upstream();
        let now = Instant::now();
        let healthy = |mgr: &UpstreamPoolManager| {
            mgr.health_snapshot(&up, now, Timestamp::from_epoch_millis(0))
                .healthy_targets
        };
        let all = up.targets.len();

        mgr.record_probe(&up, 0, false);
        mgr.record_probe(&up, 0, false);
        mgr.record_probe(&up, 0, true);
        mgr.record_probe(&up, 0, false);
        mgr.record_probe(&up, 0, false);
        assert_eq!(healthy(&mgr), all, "an interrupted streak must not count");
        mgr.record_probe(&up, 0, false);
        assert_eq!(healthy(&mgr), all - 1);
        mgr.record_probe(&up, 0, true);
        assert_eq!(healthy(&mgr), all - 1);
        mgr.record_probe(&up, 0, true);
        assert_eq!(healthy(&mgr), all);

        for _ in 0..3 {
            mgr.record_probe(&up, 0, false);
        }
        mgr.clear_probes(up.id);
        assert_eq!(
            healthy(&mgr),
            all,
            "disabled checks must not keep a target down"
        );
    }

    #[test]
    fn circuit_breaker_opens_on_failures_and_recovers_after_open_duration() {
        let up = sample_upstream();

        let mgr = UpstreamPoolManager::new();
        let t0 = Instant::now();
        let lease = mgr.select_target(&up, t0).unwrap();
        assert_eq!(lease.target_index, 0);
        drop(lease);

        mgr.record_failure(&up, 0, t0);
        assert!(mgr.select_target(&up, t0).is_ok());

        mgr.record_failure(&up, 0, t0);
        assert!(matches!(
            mgr.select_target(&up, t0),
            Err(UpstreamPoolError::CircuitOpen(_))
        ));
        let snap = mgr.health_snapshot(&up, t0, Timestamp::from_epoch_millis(1_000));
        assert!(snap.circuit_open);
        assert_eq!(snap.healthy_targets, 0);

        // After open_duration_ms elapses -> half-open allows probe, and record_success closes it.
        let t1 = t0 + Duration::from_millis(600);
        assert!(mgr.select_target(&up, t1).is_ok());
        mgr.record_success(&up, 0);
        assert!(
            !mgr.health_snapshot(&up, t1, Timestamp::from_epoch_millis(2_000))
                .circuit_open
        );
    }
}
