# ADR-0002: Modular Monolith & Data-Plane / Control-Plane Boundary

> Grounded in the Ossyra product specification (Sections 2, 4, 5, 6, 7, 8, 9, 11, 12).

---

## 1. Modular Monolith Cargo Workspace Architecture

Ossyra is built as a **single-binary modular monolith** structured into **8 cohesive Cargo crates** (7 libraries + 1 binary). Cargo's crate dependency graph is used as a compile-time architectural boundary: the Data Plane literally cannot import storage, control-plane jobs, management HTTP handlers, or external intelligence provider clients.

### 1.1 Workspace Layout

```text
ossyra/
├── Cargo.toml                      # Workspace root (pinned deps, shared lints, edition)
├── Cargo.lock                      # Committed reproducible lockfile
└── crates/
    ├── ossyra-domain/              # Pure domain model (16 core entities), Provenance, typed IDs,
    │                               # value types, config domain schemas, snapshot & telemetry DTOs
    ├── ossyra-policy/              # Policy AST, validator, conflict detector, lifecycle state machine,
    │                               # deterministic compiler -> CompiledRuntimeSnapshot, hot-path evaluator,
    │                               # historical simulator (Phase 7)
    ├── ossyra-telemetry/           # Bounded async channels, TelemetryEmitter/Consumer, default secret
    │                               # redaction, drop/overload accounting, Prometheus metrics registry
    ├── ossyra-storage/             # SQLite WAL engine, single-writer channel, read pool, versioned
    │                               # migrations, repository traits & impls, retention/compaction, SecretStore
    ├── ossyra-dataplane/           # Listeners, TCP/TLS, HTTP forwarding/streaming, request normalisation,
    │                               # trusted-proxy extraction, routing, load balancing, health checks,
    │                               # circuit breaking, bounded rate limiter, compiled filter enforcement
    ├── ossyra-controlplane/        # Config domain loader & precedence resolver, SnapshotPublisher,
    │                               # app/route/upstream inventory, OpenAPI import, telemetry aggregator,
    │                               # baselines/incidents, policy rollout/rollback supervisor, audit writer,
    │                               # optional provider-independent intelligence adapter trait
    ├── ossyra-admin/               # Versioned management API (/api/v1/*), authN/authZ middleware,
    │                               # transport DTOs, loopback-by-default listener, future MCP tool facade
    └── ossyra/                     # Binary & CLI entrypoint (init, validate, start, status, backup),
                                    # bootstrap loader, composition root, graceful shutdown supervisor
```

### 1.2 Crate Dependency DAG

```mermaid
flowchart TD
    bin["ossyra (bin / CLI / Composition Root)"]
    admin["ossyra-admin (Management API /v1)"]
    cp["ossyra-controlplane (Orchestration / Intel / Rollout)"]
    dp["ossyra-dataplane (Live Proxy / Enforcement)"]
    store["ossyra-storage (SQLite WAL / SecretStore)"]
    tel["ossyra-telemetry (Bounded Channels / Redaction / Metrics)"]
    pol["ossyra-policy (Validation / Compilation / Evaluation)"]
    dom["ossyra-domain (16 Core Entities / Provenance / Contracts)"]

    bin --> admin
    bin --> cp
    bin --> dp
    bin --> store
    bin --> tel
    bin --> pol
    bin --> dom

    admin --> cp
    admin --> dom

    cp --> store
    cp --> tel
    cp --> pol
    cp --> dom

    dp --> tel
    dp --> pol
    dp --> dom

    store --> dom
    tel --> dom
    pol --> dom
```

### 1.3 Compile-Time Architectural Invariants

1. **Zero Data-Plane coupling to Control Plane or Storage:** `ossyra-dataplane` has no dependency on `ossyra-controlplane`, `ossyra-storage`, or `ossyra-admin`. It communicates exclusively through shared runtime contracts wired by the `ossyra` binary.
2. **Framework & Storage Decoupling:** `ossyra-domain` depends only on lightweight, pure-Rust crates (`serde`, `time`, `ipnet`, `uuid`, `thiserror`). It never imports HTTP framework types (`hyper`, `pingora`, `axum`) or SQLite driver types (`rusqlite`, `sqlx`).
3. **Deterministic Policy Parity:** Because both `ossyra-dataplane` (live enforcement) and `ossyra-controlplane` (validation, shadow/historical simulation) depend on `ossyra-policy`, simulated and enforced rule semantics are guaranteed identical.
4. **Networking Foundation Isolation:** The selected proxy networking stack (evaluated independently in ADR-0001: Pingora vs. Hyper) is encapsulated strictly inside `ossyra-dataplane`, preventing protocol-layer types from leaking into the domain or control plane.

---

## 2. ADR-0002: Modular Monolith & Data-Plane / Control-Plane Boundary

- **Status:** Proposed (Phase 0 Architecture Validation)
- **Context:** Ossyra must launch as a single self-hosted Rust binary with deterministic, fast, local request processing that continues enforcing its last-known-good (LKG) snapshot even when the control plane, local storage, or optional external intelligence providers fail or are unavailable (Spec Sections 1.1, 4.1, 4.2, 9.1, 9.3, 11).

### 2.1 Decision

Deploy Ossyra as a **modular monolith** in one OS process with strict logical separation across three narrow, explicitly typed runtime contracts:

1. **Control Plane -> Data Plane:** Atomic, immutable `CompiledRuntimeSnapshot` published via lock-free pointer swap (`ArcSwap`) plus a generation watch signal for background reconciliation.
2. **Data Plane -> Control Plane:** Non-blocking, bounded asynchronous telemetry lanes (`try_send`) with explicit drop accounting and backpressure isolation.
3. **Data Plane -> Control Plane / Admin (Read-Only):** Lock-free atomic health and operational metric views.

### 2.2 Runtime Boundary Contracts

```mermaid
flowchart LR
    subgraph CP["Control Plane (Async / Stateful / Fallible)"]
        Compiler["Config & Policy Compiler"]
        Pub["SnapshotPublisher (ArcSwap Writer + LKG Ring)"]
        Consumer["TelemetryConsumer (Micro-batch Aggregator)"]
        Intel["Optional Intelligence Adapter (Off Hot Path)"]
    end

    subgraph DP["Data Plane (Deterministic / Lock-Free Hot Path)"]
        Reader["SnapshotReader (ArcSwap Wait-Free Guard)"]
        Req["HTTP Request Pipeline"]
        State["Keyed Runtime State (Pools / Health / RateLimiter)"]
        Emit["TelemetryEmitter (try_send + Drop Counters)"]
        Health["DataPlaneHealthView (Atomics)"]
    end

    Compiler -->|"Validated Arc&lt;CompiledRuntimeSnapshot&gt;"| Pub
    Pub -.->|"Wait-free atomic swap + watch&lt;Generation&gt;"| Reader
    Reader --> Req
    Req <--> State
    Req -->|"Non-blocking try_send()"| Emit
    Emit -.->|"Bounded mpsc (Traffic + Security lanes)"| Consumer
    Health -.->|"Atomic snapshot read"| CP
    Consumer --> Intel
```

#### A. Snapshot Publication & Lock-Free Hot-Path Read Contract

```rust
/// Monotonic generation + cryptographic digest identifying an immutable runtime snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotMetadata {
    pub snapshot_id: SnapshotId,
    pub generation: u64,
    pub content_digest: Sha256Digest,
    pub compiled_at: Timestamp,
    pub policy_versions: Vec<(SecurityPolicyId, PolicyVersionId)>,
}

/// Complete, pre-validated, pre-indexed immutable state consumed by the Data Plane.
/// Every lookup structure here is read-only and optimized for zero-allocation hot-path matching.
pub struct CompiledRuntimeSnapshot {
    pub meta: SnapshotMetadata,
    pub trusted_proxies: Arc<CompiledTrustedProxySet>,   // Prefix/CIDR trie
    pub router: Arc<CompiledRouter>,                     // Host map + deterministic path radix tree
    pub upstreams: Arc<HashMap<UpstreamId, CompiledUpstreamPool>>, // Explicit allowlist only
    pub policy_table: Arc<CompiledPolicyTable>,          // Compiled IP/CIDR, rate-limit, filter & shadow rules
    pub tls_contexts: Arc<CompiledTlsRegistry>,          // SNI -> validated cert/key config
    pub redaction: Arc<CompiledRedactionRules>,          // Default secret-stripping headers/fields
}

/// Read-only handle held by the Data Plane. Wait-free on every request.
pub struct SnapshotReader {
    inner: Arc<ArcSwap<CompiledRuntimeSnapshot>>,
    generation_rx: tokio::sync::watch::Receiver<u64>,
}

impl SnapshotReader {
    /// Acquires a pinned snapshot for a single request with zero lock contention.
    /// The returned guard guarantees intra-request consistency across normalisation,
    /// policy evaluation, routing, upstream forwarding, and response headers.
    #[inline]
    pub fn load_for_request(&self) -> Arc<CompiledRuntimeSnapshot> {
        self.inner.load_full()
    }

    pub fn generation_updates(&self) -> tokio::sync::watch::Receiver<u64> {
        self.generation_rx.clone()
    }
}

/// Write-only handle owned exclusively by the Control Plane.
pub struct SnapshotPublisher {
    inner: Arc<ArcSwap<CompiledRuntimeSnapshot>>,
    generation_tx: tokio::sync::watch::Sender<u64>,
    lkg_history: parking_lot::Mutex<VecDeque<Arc<CompiledRuntimeSnapshot>>>, // Bounded ring (e.g. N=5)
}

impl SnapshotPublisher {
    /// Atomically activates a validated snapshot and retains previous snapshots for O(1) rollback.
    pub fn publish(&self, candidate: Arc<CompiledRuntimeSnapshot>) -> SnapshotMetadata {
        let meta = candidate.meta.clone();
        let previous = self.inner.swap(Arc::clone(&candidate));
        {
            let mut history = self.lkg_history.lock();
            if history.len() == MAX_LKG_SNAPSHOTS {
                history.pop_front();
            }
            history.push_back(previous);
        }
        let _ = self.generation_tx.send(meta.generation);
        meta
    }

    /// Immediate O(1) rollback to the most recent known-good snapshot, even if SQLite is degraded.
    pub fn rollback_to_last_known_good(&self) -> Option<SnapshotMetadata> {
        let mut history = self.lkg_history.lock();
        let lkg = history.pop_back()?;
        let meta = lkg.meta.clone();
        self.inner.store(Arc::clone(&lkg));
        let _ = self.generation_tx.send(meta.generation);
        Some(meta)
    }
}
```

**Key Properties:**
- **Zero Lock Contention on the Hot Path:** `ArcSwap` provides wait-free atomic loads; worker threads never block on `RwLock` writers during policy deployments or rollbacks.
- **Intra-Request Consistency:** Each incoming request pins `Arc<CompiledRuntimeSnapshot>` once at ingress. In-flight requests finish cleanly on the snapshot under which they began; previous snapshots are automatically reclaimed via `Arc` drop once all in-flight references drain.
- **Continuity of Long-Lived Runtime State:** Upstream connection pools, active/passive health states, circuit-breaker counters, and bounded token-bucket rate-limiter tables are stored in Data-Plane keyed registries (`UpstreamRuntimeRegistry`, `BoundedRateLimiterTable`) indexed by stable `UpstreamId` and `PolicyRuleKey`. A background reconciler listening on `generation_updates()` adds/removes changed entries without tearing down healthy upstream connections or resetting active rate-limit windows.
- **Zero Control-Plane / Storage / AI Dependency:** Once Generation 1 is published at startup, the Data Plane never touches SQLite, never awaits Control-Plane tasks, and never invokes external intelligence providers.

#### B. Bounded Async Telemetry Contract & Backpressure Isolation

To guarantee that telemetry ingestion or SQLite latency can never stall live HTTP traffic (Spec Sections 4.2, 7.2, 10, 11), the Data Plane emits metadata via **two isolated bounded channels** using strictly non-blocking `try_send`:

1. **`traffic_lane` (Bounded `mpsc`, default capacity 16,384):** High-volume redacted request metadata summaries (`RequestTelemetryRecord`) and passive route discovery observations.
2. **`security_lane` (Bounded `mpsc`, default capacity 4,096):** Lower-volume deterministic policy denials, rate-limit trips, invariant signals, and circuit-breaker state transitions. Isolating this lane ensures volumetric access-traffic spikes cannot evict security-enforcement telemetry.

```rust
pub enum TelemetryLane {
    TrafficSummary,
    SecuritySignal,
}

#[derive(Default)]
pub struct TelemetryDropCounters {
    pub traffic_dropped_full: AtomicU64,
    pub traffic_dropped_closed: AtomicU64,
    pub security_dropped_full: AtomicU64,
    pub security_dropped_closed: AtomicU64,
}

#[derive(Clone)]
pub struct TelemetryEmitter {
    traffic_tx: tokio::sync::mpsc::Sender<RequestTelemetryRecord>,
    security_tx: tokio::sync::mpsc::Sender<SecuritySignalRecord>,
    drops: Arc<TelemetryDropCounters>,
}

impl TelemetryEmitter {
    /// Strictly non-blocking. Never awaits, never blocks request forwarding.
    #[inline]
    pub fn try_emit_traffic(&self, record: RequestTelemetryRecord) {
        match self.traffic_tx.try_send(record) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                self.drops.traffic_dropped_full.fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Closed(_)) => {
                self.drops.traffic_dropped_closed.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    #[inline]
    pub fn try_emit_security(&self, record: SecuritySignalRecord) {
        match self.security_tx.try_send(record) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                self.drops.security_dropped_full.fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Closed(_)) => {
                self.drops.security_dropped_closed.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}
```

- **Overload Behavior:** When a queue saturates, the record is immediately dropped, the corresponding atomic drop counter and Prometheus counter (`ossyra_telemetry_dropped_total{lane,reason}`) increment, and the request completes normally.
- **Default Redaction Before Enqueue:** Sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`, `X-Api-Key`, plus configured patterns) are never copied into `RequestTelemetryRecord`. Complete request/response bodies are not buffered or captured by default.

#### C. Read-Only Runtime Health View

```rust
pub trait DataPlaneHealthView: Send + Sync {
    fn active_snapshot_generation(&self) -> u64;
    fn active_connections(&self) -> u64;
    fn upstream_health_summary(&self) -> Vec<UpstreamHealthSnapshot>;
    fn telemetry_drop_summary(&self) -> TelemetryDropSummary;
}
```

### 2.3 Startup, Hot Reload, and Graceful Shutdown

- **Fail-Closed Startup:** The `ossyra` binary validates Bootstrap Config -> opens/migrates SQLite -> loads Static + Dynamic + Active Policies -> compiles Generation 1 `CompiledRuntimeSnapshot` -> verifies zero conflicts -> publishes Generation 1 **before** binding/accepting live proxy traffic. Invalid bootstrap or conflicting initial config aborts startup with structured diagnostics (Spec Section 11).
- **Hot Reload vs. Restart-Required Changes:**
  - *Hot-swappable via atomic snapshot:* routes, upstreams, load-balancing weights, health-check parameters, TLS certificates/SNI mappings, trusted proxies, rate limits, IP/CIDR rules, and security policies.
  - *Restart-required (Bootstrap domain):* listener bind addresses/ports, admin bind address, SQLite path, and hard memory/queue ceilings. Attempting to alter these via hot reload is rejected with an explicit `RestartRequired` error.
- **Ordered Graceful Shutdown (`CancellationToken` hierarchy):**
  1. `SIGTERM`/`SIGINT` -> mark readiness endpoint `503` -> stop accepting new TCP connections on proxy and admin listeners.
  2. Drain in-flight HTTP requests up to `bootstrap.graceful_shutdown_timeout` (e.g., 30s) while maintaining the current snapshot.
  3. Drop Data-Plane `TelemetryEmitter` handles -> `TelemetryConsumer` drains queued items and flushes final micro-batch to SQLite up to `bootstrap.telemetry_flush_timeout` (e.g., 5s).
  4. Cancel Control-Plane background jobs (baselines, anomaly evaluation, retention loops).
  5. Run `PRAGMA wal_checkpoint(TRUNCATE)` and close the SQLite writer cleanly.

### 2.4 Failure Isolation Limits & Future Multi-Node Separation Path

- **Honest Single-Process Failure Boundary (Spec Section 4.2):** Task panics in Control-Plane jobs (e.g., OpenAPI parser, baseline calculator, intelligence adapter) are isolated via Tokio task boundaries (`JoinHandle` supervision with panic containment and backoff restarts) so they do not interrupt proxy tasks. However, a process-wide fatal condition (host crash, kernel OOM killer, native abort) terminates both planes; high availability requires multi-node deployment.
- **Zero-Rewrite Evolution to Distributed Edge (Spec Section 9.3):** Because `ossyra-dataplane` depends only on `SnapshotReader`, `TelemetryEmitter`, and `DataPlaneHealthView`:
  - A future edge-only binary replaces `ossyra-controlplane` with an `EdgeBundleAgent` that receives authenticated, cryptographically signed policy/config bundles from a central controller, validates and compiles them locally, persists the signed LKG bundle to local disk for disconnected restarts, and invokes `SnapshotPublisher::publish()`.
  - `TelemetryConsumer` is swapped for a bounded remote batch exporter with local drop accounting.

---
