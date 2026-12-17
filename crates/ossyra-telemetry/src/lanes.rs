//! Bounded dual-lane non-blocking telemetry channels and atomic drop accounting.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use ossyra_domain::{
    ApplicationId, HttpMethod, ListenerId, PolicyVersionId, Provenance, RouteId,
    SecurityEventCategory, SecurityEventId, SecurityPolicyId, Severity, TelemetryDropSummary,
    Timestamp, UpstreamId,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::mpsc;

/// Default bounded capacity for the traffic telemetry lane (ADR-0002 §3.2).
pub const DEFAULT_TRAFFIC_LANE_CAPACITY: usize = 16_384;

/// Default bounded capacity for the security telemetry lane (ADR-0002 §3.2).
pub const DEFAULT_SECURITY_LANE_CAPACITY: usize = 4_096;

/// Telemetry lane identifier for drop metrics and errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryLane {
    Traffic,
    Security,
}

impl TelemetryLane {
    /// Canonical Prometheus label value.
    #[must_use]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Traffic => "traffic",
            Self::Security => "security",
        }
    }
}

/// Reason a telemetry record was dropped on the hot path.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DropReason {
    Full,
    Closed,
}

impl DropReason {
    /// Canonical Prometheus label value.
    #[must_use]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Closed => "closed",
        }
    }
}

/// Configuration for dual-lane telemetry channels.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryConfig {
    pub traffic_lane_capacity: usize,
    pub security_lane_capacity: usize,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            traffic_lane_capacity: DEFAULT_TRAFFIC_LANE_CAPACITY,
            security_lane_capacity: DEFAULT_SECURITY_LANE_CAPACITY,
        }
    }
}

/// Error returned when constructing telemetry channels.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum TelemetryError {
    #[error("telemetry {lane:?} lane capacity must be greater than zero")]
    InvalidCapacity { lane: TelemetryLane },
}

/// Error returned by non-blocking telemetry emission on the hot path.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum TelemetryEmitError {
    #[error("telemetry {lane:?} lane is full; event dropped")]
    Full { lane: TelemetryLane },
    #[error("telemetry {lane:?} lane is closed; event dropped")]
    Closed { lane: TelemetryLane },
}

/// Redacted request metadata record emitted on the traffic lane.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrafficEvent {
    pub timestamp: Timestamp,
    pub listener_id: Option<ListenerId>,
    pub application_id: Option<ApplicationId>,
    pub route_id: Option<RouteId>,
    pub upstream_id: Option<UpstreamId>,
    pub method: HttpMethod,
    pub path: String,
    pub status_code: u16,
    pub duration_us: u64,
    pub request_bytes: u64,
    pub response_bytes: u64,
    pub headers: Vec<(String, String)>,
    pub snapshot_generation: u64,
}

/// Security-relevant event emitted on the isolated security lane.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityEvent {
    pub id: SecurityEventId,
    pub timestamp: Timestamp,
    pub category: SecurityEventCategory,
    pub severity: Severity,
    pub provenance: Provenance,
    pub listener_id: Option<ListenerId>,
    pub application_id: Option<ApplicationId>,
    pub route_id: Option<RouteId>,
    pub policy_id: Option<SecurityPolicyId>,
    pub policy_version_id: Option<PolicyVersionId>,
    pub action: String,
    pub reason: String,
    pub path: Option<String>,
    pub snapshot_generation: u64,
}

/// Lock-free atomic drop counters backing `ossyra_telemetry_dropped_total{lane, reason}`.
#[derive(Debug, Default)]
pub struct TelemetryDropCounters {
    traffic_full: AtomicU64,
    traffic_closed: AtomicU64,
    security_full: AtomicU64,
    security_closed: AtomicU64,
}

impl TelemetryDropCounters {
    /// Creates zero-initialized drop counters.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn counter_for(&self, lane: TelemetryLane, reason: DropReason) -> &AtomicU64 {
        match (lane, reason) {
            (TelemetryLane::Traffic, DropReason::Full) => &self.traffic_full,
            (TelemetryLane::Traffic, DropReason::Closed) => &self.traffic_closed,
            (TelemetryLane::Security, DropReason::Full) => &self.security_full,
            (TelemetryLane::Security, DropReason::Closed) => &self.security_closed,
        }
    }

    /// Increments the drop counter for `(lane, reason)`.
    pub fn record_drop(&self, lane: TelemetryLane, reason: DropReason) {
        self.counter_for(lane, reason)
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Reads the current drop count for `(lane, reason)`.
    #[must_use]
    pub fn count(&self, lane: TelemetryLane, reason: DropReason) -> u64 {
        self.counter_for(lane, reason).load(Ordering::Relaxed)
    }

    /// Returns total dropped traffic-lane events (`full + closed`).
    #[must_use]
    pub fn total_traffic_dropped(&self) -> u64 {
        self.traffic_full
            .load(Ordering::Relaxed)
            .saturating_add(self.traffic_closed.load(Ordering::Relaxed))
    }

    /// Returns total dropped security-lane events (`full + closed`).
    #[must_use]
    pub fn total_security_dropped(&self) -> u64 {
        self.security_full
            .load(Ordering::Relaxed)
            .saturating_add(self.security_closed.load(Ordering::Relaxed))
    }

    /// Returns a domain [`TelemetryDropSummary`].
    ///
    /// Maps `dropped_observations` to traffic-lane drops and `dropped_events` to security-lane drops.
    #[must_use]
    pub fn summary(&self) -> TelemetryDropSummary {
        TelemetryDropSummary {
            dropped_events: self.total_security_dropped(),
            dropped_observations: self.total_traffic_dropped(),
        }
    }
}

/// Strictly non-blocking dual-lane telemetry emitter for the data-plane hot path.
#[derive(Clone, Debug)]
pub struct TelemetryEmitter {
    traffic_tx: mpsc::Sender<TrafficEvent>,
    security_tx: mpsc::Sender<SecurityEvent>,
    drop_counters: Arc<TelemetryDropCounters>,
}

impl TelemetryEmitter {
    /// Attempts to enqueue a traffic event without blocking.
    pub fn try_emit_traffic(&self, event: TrafficEvent) -> Result<(), TelemetryEmitError> {
        self.traffic_tx.try_send(event).map_err(|err| match err {
            mpsc::error::TrySendError::Full(_) => {
                self.drop_counters
                    .record_drop(TelemetryLane::Traffic, DropReason::Full);
                TelemetryEmitError::Full {
                    lane: TelemetryLane::Traffic,
                }
            }
            mpsc::error::TrySendError::Closed(_) => {
                self.drop_counters
                    .record_drop(TelemetryLane::Traffic, DropReason::Closed);
                TelemetryEmitError::Closed {
                    lane: TelemetryLane::Traffic,
                }
            }
        })
    }

    /// Attempts to enqueue a security event without blocking.
    pub fn try_emit_security(&self, event: SecurityEvent) -> Result<(), TelemetryEmitError> {
        self.security_tx.try_send(event).map_err(|err| match err {
            mpsc::error::TrySendError::Full(_) => {
                self.drop_counters
                    .record_drop(TelemetryLane::Security, DropReason::Full);
                TelemetryEmitError::Full {
                    lane: TelemetryLane::Security,
                }
            }
            mpsc::error::TrySendError::Closed(_) => {
                self.drop_counters
                    .record_drop(TelemetryLane::Security, DropReason::Closed);
                TelemetryEmitError::Closed {
                    lane: TelemetryLane::Security,
                }
            }
        })
    }

    /// Returns the shared atomic drop counters.
    #[must_use]
    pub fn drop_counters(&self) -> &Arc<TelemetryDropCounters> {
        &self.drop_counters
    }

    /// Returns the current [`TelemetryDropSummary`].
    #[must_use]
    pub fn drop_summary(&self) -> TelemetryDropSummary {
        self.drop_counters.summary()
    }
}

/// Consumer half for the traffic lane alone.
#[derive(Debug)]
pub struct TrafficConsumer {
    rx: mpsc::Receiver<TrafficEvent>,
}

impl TrafficConsumer {
    /// Receives the next traffic event asynchronously.
    pub async fn recv(&mut self) -> Option<TrafficEvent> {
        self.rx.recv().await
    }

    /// Receives up to `max_batch` traffic events into `buffer`.
    pub async fn recv_batch(&mut self, buffer: &mut Vec<TrafficEvent>, max_batch: usize) -> usize {
        self.rx.recv_many(buffer, max_batch).await
    }

    /// Attempts to receive a traffic event without awaiting.
    pub fn try_recv(&mut self) -> Result<TrafficEvent, mpsc::error::TryRecvError> {
        self.rx.try_recv()
    }

    /// Closes the channel so emitters immediately observe `Closed`.
    pub fn close(&mut self) {
        self.rx.close();
    }
}

/// Consumer half for the security lane alone.
#[derive(Debug)]
pub struct SecurityConsumer {
    rx: mpsc::Receiver<SecurityEvent>,
}

impl SecurityConsumer {
    /// Receives the next security event asynchronously.
    pub async fn recv(&mut self) -> Option<SecurityEvent> {
        self.rx.recv().await
    }

    /// Receives up to `max_batch` security events into `buffer`.
    pub async fn recv_batch(&mut self, buffer: &mut Vec<SecurityEvent>, max_batch: usize) -> usize {
        self.rx.recv_many(buffer, max_batch).await
    }

    /// Attempts to receive a security event without awaiting.
    pub fn try_recv(&mut self) -> Result<SecurityEvent, mpsc::error::TryRecvError> {
        self.rx.try_recv()
    }

    /// Closes the channel so emitters immediately observe `Closed`.
    pub fn close(&mut self) {
        self.rx.close();
    }
}

/// Combined dual-lane consumer owned by `ossyra-controlplane`.
#[derive(Debug)]
pub struct TelemetryConsumer {
    traffic: TrafficConsumer,
    security: SecurityConsumer,
    drop_counters: Arc<TelemetryDropCounters>,
}

impl TelemetryConsumer {
    /// Receives the next traffic event asynchronously.
    pub async fn recv_traffic(&mut self) -> Option<TrafficEvent> {
        self.traffic.recv().await
    }

    /// Receives the next security event asynchronously.
    pub async fn recv_security(&mut self) -> Option<SecurityEvent> {
        self.security.recv().await
    }

    /// Receives up to `max_batch` traffic events into `buffer`.
    pub async fn recv_traffic_batch(
        &mut self,
        buffer: &mut Vec<TrafficEvent>,
        max_batch: usize,
    ) -> usize {
        self.traffic.recv_batch(buffer, max_batch).await
    }

    /// Receives up to `max_batch` security events into `buffer`.
    pub async fn recv_security_batch(
        &mut self,
        buffer: &mut Vec<SecurityEvent>,
        max_batch: usize,
    ) -> usize {
        self.security.recv_batch(buffer, max_batch).await
    }

    /// Attempts to receive a traffic event without awaiting.
    pub fn try_recv_traffic(&mut self) -> Result<TrafficEvent, mpsc::error::TryRecvError> {
        self.traffic.try_recv()
    }

    /// Attempts to receive a security event without awaiting.
    pub fn try_recv_security(&mut self) -> Result<SecurityEvent, mpsc::error::TryRecvError> {
        self.security.try_recv()
    }

    /// Closes both lanes.
    pub fn close(&mut self) {
        self.traffic.close();
        self.security.close();
    }

    /// Returns the shared atomic drop counters.
    #[must_use]
    pub fn drop_counters(&self) -> &Arc<TelemetryDropCounters> {
        &self.drop_counters
    }

    /// Splits into independent traffic and security lane consumers.
    #[must_use]
    pub fn into_split(self) -> (TrafficConsumer, SecurityConsumer) {
        (self.traffic, self.security)
    }
}

/// Creates a bounded dual-lane telemetry channel pair with fresh drop counters.
pub fn telemetry_channel(
    config: TelemetryConfig,
) -> Result<(TelemetryEmitter, TelemetryConsumer), TelemetryError> {
    telemetry_channel_with_counters(config, Arc::new(TelemetryDropCounters::new()))
}

/// Creates a bounded dual-lane telemetry channel pair sharing existing drop counters.
pub fn telemetry_channel_with_counters(
    config: TelemetryConfig,
    drop_counters: Arc<TelemetryDropCounters>,
) -> Result<(TelemetryEmitter, TelemetryConsumer), TelemetryError> {
    if config.traffic_lane_capacity == 0 {
        return Err(TelemetryError::InvalidCapacity {
            lane: TelemetryLane::Traffic,
        });
    }
    if config.security_lane_capacity == 0 {
        return Err(TelemetryError::InvalidCapacity {
            lane: TelemetryLane::Security,
        });
    }

    let (traffic_tx, traffic_rx) = mpsc::channel(config.traffic_lane_capacity);
    let (security_tx, security_rx) = mpsc::channel(config.security_lane_capacity);

    let emitter = TelemetryEmitter {
        traffic_tx,
        security_tx,
        drop_counters: Arc::clone(&drop_counters),
    };
    let consumer = TelemetryConsumer {
        traffic: TrafficConsumer { rx: traffic_rx },
        security: SecurityConsumer { rx: security_rx },
        drop_counters,
    };
    Ok((emitter, consumer))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_traffic(path: &str) -> TrafficEvent {
        TrafficEvent {
            timestamp: Timestamp::from_epoch_millis(1_700_000_000_000),
            listener_id: None,
            application_id: None,
            route_id: None,
            upstream_id: None,
            method: HttpMethod::Get,
            path: path.to_owned(),
            status_code: 200,
            duration_us: 120,
            request_bytes: 0,
            response_bytes: 512,
            headers: vec![],
            snapshot_generation: 1,
        }
    }

    fn sample_security(reason: &str) -> SecurityEvent {
        SecurityEvent {
            id: SecurityEventId::new(),
            timestamp: Timestamp::from_epoch_millis(1_700_000_000_000),
            category: SecurityEventCategory::PolicyViolation,
            severity: Severity::High,
            provenance: Provenance::Declared,
            listener_id: None,
            application_id: None,
            route_id: None,
            policy_id: None,
            policy_version_id: None,
            action: "deny".to_owned(),
            reason: reason.to_owned(),
            path: Some("/admin".to_owned()),
            snapshot_generation: 1,
        }
    }

    #[test]
    fn invalid_zero_capacity_is_rejected() {
        assert_eq!(
            telemetry_channel(TelemetryConfig {
                traffic_lane_capacity: 0,
                security_lane_capacity: 16,
            })
            .unwrap_err(),
            TelemetryError::InvalidCapacity {
                lane: TelemetryLane::Traffic,
            }
        );
        assert_eq!(
            telemetry_channel(TelemetryConfig {
                traffic_lane_capacity: 16,
                security_lane_capacity: 0,
            })
            .unwrap_err(),
            TelemetryError::InvalidCapacity {
                lane: TelemetryLane::Security,
            }
        );
    }

    #[tokio::test]
    async fn emit_and_receive_individual_and_batched_events() {
        let (emitter, mut consumer) = telemetry_channel(TelemetryConfig {
            traffic_lane_capacity: 8,
            security_lane_capacity: 8,
        })
        .expect("valid config");

        emitter.try_emit_traffic(sample_traffic("/a")).unwrap();
        emitter.try_emit_traffic(sample_traffic("/b")).unwrap();
        emitter.try_emit_traffic(sample_traffic("/c")).unwrap();
        emitter
            .try_emit_security(sample_security("blocked-1"))
            .unwrap();
        emitter
            .try_emit_security(sample_security("blocked-2"))
            .unwrap();

        let first = consumer.recv_traffic().await.expect("traffic event");
        assert_eq!(first.path, "/a");

        let mut traffic_batch = Vec::new();
        let n = consumer.recv_traffic_batch(&mut traffic_batch, 4).await;
        assert_eq!(n, 2);
        assert_eq!(traffic_batch[0].path, "/b");
        assert_eq!(traffic_batch[1].path, "/c");

        let mut sec_batch = Vec::new();
        let m = consumer.recv_security_batch(&mut sec_batch, 4).await;
        assert_eq!(m, 2);
        assert_eq!(sec_batch[0].reason, "blocked-1");
        assert_eq!(sec_batch[1].reason, "blocked-2");
    }

    #[test]
    fn traffic_lane_full_drops_immediately_without_blocking_and_counts_accurately() {
        let (emitter, _consumer) = telemetry_channel(TelemetryConfig {
            traffic_lane_capacity: 2,
            security_lane_capacity: 2,
        })
        .expect("valid config");

        assert!(emitter.try_emit_traffic(sample_traffic("/1")).is_ok());
        assert!(emitter.try_emit_traffic(sample_traffic("/2")).is_ok());
        for idx in 3..=5 {
            assert_eq!(
                emitter.try_emit_traffic(sample_traffic(&format!("/{idx}"))),
                Err(TelemetryEmitError::Full {
                    lane: TelemetryLane::Traffic,
                })
            );
        }

        let counters = emitter.drop_counters();
        assert_eq!(counters.count(TelemetryLane::Traffic, DropReason::Full), 3);
        assert_eq!(
            counters.count(TelemetryLane::Traffic, DropReason::Closed),
            0
        );
        assert_eq!(
            emitter.drop_summary(),
            TelemetryDropSummary {
                dropped_events: 0,
                dropped_observations: 3,
            }
        );
    }

    #[test]
    fn traffic_lane_saturation_never_drops_security_lane_events() {
        let (emitter, mut consumer) = telemetry_channel(TelemetryConfig {
            traffic_lane_capacity: 1,
            security_lane_capacity: 4,
        })
        .expect("valid config");

        // Saturate traffic lane with 100 events (1 buffered, 99 dropped).
        for idx in 0..100 {
            let _ = emitter.try_emit_traffic(sample_traffic(&format!("/req-{idx}")));
        }
        assert_eq!(
            emitter
                .drop_counters()
                .count(TelemetryLane::Traffic, DropReason::Full),
            99
        );

        // Security lane must remain completely unaffected.
        for idx in 0..4 {
            assert!(
                emitter
                    .try_emit_security(sample_security(&format!("sec-{idx}")))
                    .is_ok()
            );
        }
        assert_eq!(
            emitter
                .drop_counters()
                .count(TelemetryLane::Security, DropReason::Full),
            0
        );
        for idx in 0..4 {
            let ev = consumer
                .try_recv_security()
                .expect("security event present");
            assert_eq!(ev.reason, format!("sec-{idx}"));
        }
    }

    #[test]
    fn closed_lane_returns_closed_error_and_increments_closed_counter() {
        let (emitter, mut consumer) = telemetry_channel(TelemetryConfig {
            traffic_lane_capacity: 4,
            security_lane_capacity: 4,
        })
        .expect("valid config");

        consumer.close();

        assert_eq!(
            emitter.try_emit_traffic(sample_traffic("/closed")),
            Err(TelemetryEmitError::Closed {
                lane: TelemetryLane::Traffic,
            })
        );
        assert_eq!(
            emitter.try_emit_security(sample_security("closed")),
            Err(TelemetryEmitError::Closed {
                lane: TelemetryLane::Security,
            })
        );

        let counters = emitter.drop_counters();
        assert_eq!(
            counters.count(TelemetryLane::Traffic, DropReason::Closed),
            1
        );
        assert_eq!(
            counters.count(TelemetryLane::Security, DropReason::Closed),
            1
        );
        assert_eq!(
            emitter.drop_summary(),
            TelemetryDropSummary {
                dropped_events: 1,
                dropped_observations: 1,
            }
        );
    }

    #[tokio::test]
    async fn split_consumers_receive_independently() {
        let (emitter, consumer) = telemetry_channel(TelemetryConfig {
            traffic_lane_capacity: 4,
            security_lane_capacity: 4,
        })
        .expect("valid config");
        let (mut traffic_rx, mut security_rx) = consumer.into_split();

        emitter.try_emit_traffic(sample_traffic("/t")).unwrap();
        emitter.try_emit_security(sample_security("s")).unwrap();

        assert_eq!(traffic_rx.recv().await.unwrap().path, "/t");
        assert_eq!(security_rx.recv().await.unwrap().reason, "s");
    }

    #[test]
    fn security_lane_full_drops_and_increments_security_full_counter() {
        let (emitter, _consumer) = telemetry_channel(TelemetryConfig {
            traffic_lane_capacity: 4,
            security_lane_capacity: 1,
        })
        .expect("valid config");

        assert!(emitter.try_emit_security(sample_security("first")).is_ok());
        assert_eq!(
            emitter.try_emit_security(sample_security("overflow")),
            Err(TelemetryEmitError::Full {
                lane: TelemetryLane::Security,
            })
        );
        assert_eq!(
            emitter
                .drop_counters()
                .count(TelemetryLane::Security, DropReason::Full),
            1
        );
        assert_eq!(
            emitter.drop_summary(),
            TelemetryDropSummary {
                dropped_events: 1,
                dropped_observations: 0,
            }
        );
    }
}
