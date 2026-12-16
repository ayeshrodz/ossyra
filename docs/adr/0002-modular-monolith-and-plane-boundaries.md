# ADR-0002: Modular Monolith & Data-Plane / Control-Plane Boundary

- **Status:** Proposed (Phase 0 Architecture Validation)
- **Date:** 2026-12-16
- **Deciders:** Ossyra Architecture & Core Engineering
- **Supersedes:** None

---

## 1. Context

Ossyra must launch as a single self-hosted Rust binary with deterministic, fast, local request processing that continues enforcing its last-known-good (LKG) snapshot even when the control plane, local SQLite storage, or optional external intelligence providers fail or are unavailable. The architecture must prevent accidental coupling between hot-path proxy execution and stateful control-plane operations at compile time while preserving a clean evolution path to a distributed multi-node edge model.

---

## 2. Modular Monolith Cargo Workspace Architecture

Ossyra is structured as a **single-binary modular monolith** of **8 production Cargo crates** (7 libraries + 1 binary) plus **1 dev-only test harness crate** (`ossyra-test-harness`, referenced exclusively under `[dev-dependencies]` and never linked into the release binary). Cargo's dependency DAG acts as a compile-time architectural boundary: the Data Plane cannot import storage, control-plane jobs, management HTTP handlers, or external intelligence provider clients.

### 2.1 Workspace Layout & Explicit Contract Ownership

```text
ossyra/
├── Cargo.toml                      # Workspace root (pinned deps, #![forbid(unsafe_code)], edition)
├── Cargo.lock                      # Committed reproducible lockfile
├── rust-toolchain.toml             # Pinned stable toolchain (added when workspace initializes in Issue #1)
└── crates/
    ├── ossyra-domain/              # Pure domain model (16 core entities), Provenance, typed IDs,
    │                               # validating NormalizedPath & SecretRef, config schemas, SecretScope,
    │                               # SecretReader/SecretWriter traits, UpstreamHealthSnapshot,
    │                               # TelemetryDropSummary, TlsReloader & StagedTlsBundle (zero HTTP/TLS/SQLite/Tokio deps)
    ├── ossyra-policy/              # Policy AST, validator, conflict detector, lifecycle state machine,
    │                               # sealed EnforceableProvenance, CompiledEnforcedAction & TrustedContextBinding,
    │                               # CompiledRuntimeSnapshot (NO TLS keys), CompiledRouter,
    │                               # CompiledTrustedProxyMap (per ListenerId),
    │                               # SnapshotReader & SnapshotPublisher (arc-swap + std::sync::Mutex + watch),
    │                               # deterministic hot-path evaluator, historical simulator (Phase 7)
    ├── ossyra-telemetry/           # Bounded dual-lane async channels (TelemetryEmitter/Consumer),
    │                               # default secret & query-string redaction, drop/overload accounting,
    │                               # Prometheus Registry (ossyra_telemetry_dropped_total{lane,reason}),
    │                               # DataPlaneHealthView trait
    ├── ossyra-storage/             # SQLite WAL engine, single-writer channel, read-only pool, versioned
    │                               # checksummed migrations, repository traits & impls, retention/compaction,
    │                               # scoped SecretReader/SecretWriter implementations
    ├── ossyra-dataplane/           # Listeners, TCP/TLS (tokio-rustls + dedicated TlsCertStore / TlsReloader),
    │                               # Hyper 1.x forwarding/streaming, RFC hygiene, DNS-pinned UpstreamTransport,
    │                               # per-listener ForwardedHeaderPolicy, host/path routing, LB, health checks,
    │                               # circuit breaking, bounded rate limiter, compiled policy enforcement
    ├── ossyra-controlplane/        # Config domain loader & precedence resolver, snapshot compilation &
    │                               # SnapshotPublisher owner, app/route/upstream inventory, OpenAPI import,
    │                               # telemetry aggregator, baselines/incidents, policy rollout & targeted
    │                               # rollback supervisor, audit writer, optional intelligence adapter trait
    ├── ossyra-admin/               # Versioned management API (/api/v1/*), loopback/UDS listener,
    │                               # mandatory authN/authZ (SO_PEERCRED / constant-time bearer token),
    │                               # Host/CSRF guards, /metrics endpoint, transport DTOs, future MCP facade
    ├── ossyra/                     # Binary & CLI entrypoint (init, validate, start, status, backup),
    │                               # bootstrap loader, composition root (wires TlsReloader & stores),
    │                               # graceful shutdown supervisor, full-stack TestProxy integration tests
    └── ossyra-test-harness/        # [dev-only] Wire-level TestUpstream, TestTlsPki (rcgen), RawHttpClient,
                                    # FakeClock, MockDnsResolver (never depends on CP/Admin/Storage)
```

*Note:* During Issue #1 (ADR-0001 bounded technical spike), only `crates/ossyra-test-harness` and an isolated temporary `crates/ossyra-net-spike` crate are initialized so there are zero empty placeholder crates. Full Phase 1 crates are introduced incrementally once ADR-0001 transitions to `Accepted`.

### 2.2 Production Crate Dependency DAG

```mermaid
flowchart TD
    bin["ossyra (bin / CLI / Composition Root)"]
    admin["ossyra-admin (Management API /v1 & /metrics)"]
    cp["ossyra-controlplane (Orchestration / Intel / Rollout)"]
    dp["ossyra-dataplane (Live Proxy / TlsCertStore / Enforcement)"]
    store["ossyra-storage (SQLite WAL / Scoped SecretStore)"]
    tel["ossyra-telemetry (Bounded Lanes / Redaction / HealthView)"]
    pol["ossyra-policy (Validation / CompiledRuntimeSnapshot / Publisher)"]
    dom["ossyra-domain (16 Core Entities / Provenance / Traits)"]

    bin --> admin
    bin --> cp
    bin --> dp
    bin --> store
    bin --> tel
    bin --> pol
    bin --> dom

    admin --> cp
    admin --> tel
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

### 2.3 Compile-Time Architectural Invariants

1. **Zero Data-Plane coupling to Control Plane, Storage, or Admin:** `ossyra-dataplane` depends only on `ossyra-domain`, `ossyra-policy`, and `ossyra-telemetry`. It never imports SQLite, admin handlers, or external intelligence clients.
2. **Pure Domain Core:** `ossyra-domain` depends only on pure-Rust utility crates (`serde`, `time`, `ipnet`, `uuid`, `thiserror`, `zeroize`, `async-trait`). It never imports `hyper`, `rustls`, `tokio`, `axum`, or `rusqlite`.
3. **Deterministic Policy Parity:** Both `ossyra-dataplane` (live enforcement) and `ossyra-controlplane` (validation, shadow/historical simulation) depend on `ossyra-policy`, ensuring simulated and enforced semantics are identical.
4. **Networking & TLS Isolation:** Hyper, `rustls`, and `TlsCertStore` are encapsulated strictly inside `ossyra-dataplane`. `ossyra-controlplane` triggers validated TLS reloads solely through the abstract `TlsReloader` trait injected at the `ossyra` composition root.
5. **Dev-Only Test Harness Isolation:** `ossyra-test-harness` contains pure wire fixtures (`TestUpstream`, `TestTlsPki`, `RawHttpClient`, `FakeClock`, `MockDnsResolver`) with zero dependency on `ossyra-controlplane`, `ossyra-storage`, or `ossyra-admin`. Full-stack `TestProxy` integration harnesses live in `ossyra/tests/`.

---

## 3. Runtime Boundary Contracts

```mermaid
flowchart LR
    subgraph CP["Control Plane (Async / Stateful / Fallible)"]
        Compiler["Config & Policy Compiler"]
        Pub["SnapshotPublisher (Mutex + ArcSwap + LKG Ring)"]
        TlsCtrl["TlsReloader Caller (Pre-Validate -> Commit)"]
        Consumer["TelemetryConsumer (Micro-batch Aggregator)"]
        Intel["Optional Intelligence Adapter (Off Hot Path)"]
    end

    subgraph DP["Data Plane (Deterministic / Lock-Free Hot Path)"]
        Reader["SnapshotReader (ArcSwap Wait-Free Load)"]
        CertStore["TlsCertStore (Dedicated ArcSwap, No Key LKG)"]
        Req["HTTP Request Pipeline"]
        State["Keyed State (Pools by ID+Digest / Health / RateLimiter)"]
        Emit["TelemetryEmitter (try_send + Drop Counters)"]
        Health["DataPlaneHealthView (Atomics)"]
    end

    Compiler -->|"Validated Arc&lt;CompiledRuntimeSnapshot&gt;"| Pub
    Pub -.->|"Serialized atomic swap + watch&lt;Generation&gt;"| Reader
    TlsCtrl -.->|"Pre-validated TLS cert swap (decoupled)"| CertStore
    Reader --> Req
    CertStore --> Req
    Req <--> State
    Req -->|"Non-blocking try_send()"| Emit
    Emit -.->|"Bounded mpsc (Traffic + Security lanes)"| Consumer
    Health -.->|"Atomic snapshot read"| CP
    Consumer --> Intel
```

### 3.1 Snapshot Publication, Lock-Free Hot-Path Reads & Safe Rollback (`ossyra-policy`)

```rust
/// Monotonic generation + canonical SHA-256 digest identifying an immutable runtime snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotMetadata {
    pub snapshot_id: SnapshotId,
    pub generation: u64, // Strictly monotonic across ALL publishes AND rollbacks
    pub content_digest: Sha256Digest,
    pub compiled_at: Timestamp,
    pub is_canary: bool,
    pub policy_versions: Vec<(SecurityPolicyId, PolicyVersionId)>,
}

/// Complete, pre-validated, pre-indexed immutable state consumed by the Data Plane.
/// Intentionally contains ZERO TLS private key material (managed separately by TlsCertStore).
pub struct CompiledRuntimeSnapshot {
    pub meta: SnapshotMetadata,
    pub listener_policies: Arc<HashMap<ListenerId, CompiledListenerRuntimePolicy>>, // Per-listener TrustedProxy & limits
    pub router: Arc<CompiledRouter>,                                                // Host map (exact > wildcard) -> path radix (exact > longest prefix)
    pub upstreams: Arc<HashMap<UpstreamId, CompiledUpstreamPoolSpec>>,              // Allowlisted targets + config digest
    pub policy_table: Arc<CompiledPolicyTable>,                                     // Global pre-routing + App/Route compiled policies
    pub redaction: Arc<CompiledRedactionRules>,                                     // Header & query-string redaction rules
}

/// Read-only handle held by the Data Plane. Wait-free on every request.
pub struct SnapshotReader {
    inner: Arc<ArcSwap<CompiledRuntimeSnapshot>>,
    generation_rx: tokio::sync::watch::Receiver<u64>,
}

impl SnapshotReader {
    #[inline]
    pub fn load_for_request(&self) -> Arc<CompiledRuntimeSnapshot> {
        self.inner.load_full()
    }

    pub fn generation_updates(&self) -> tokio::sync::watch::Receiver<u64> {
        self.generation_rx.clone()
    }
}

struct PublisherState {
    next_generation: u64,
    /// Bounded ring of verified NON-CANARY known-good snapshots for emergency degraded-storage fallback only.
    verified_lkg_history: VecDeque<Arc<CompiledRuntimeSnapshot>>,
}

/// Write-only handle owned exclusively by the Control Plane.
/// Uses std::sync::Mutex to serialize publish/rollback and guarantee monotonic generations.
pub struct SnapshotPublisher {
    inner: Arc<ArcSwap<CompiledRuntimeSnapshot>>,
    generation_tx: tokio::sync::watch::Sender<u64>,
    state: std::sync::Mutex<PublisherState>,
}

impl SnapshotPublisher {
    /// Atomically assigns the next monotonic generation, swaps the active snapshot,
    /// updates verified LKG history (only for non-canary snapshots), and notifies reconcilers.
    pub fn publish(&self, mut candidate: CompiledRuntimeSnapshot) -> SnapshotMetadata {
        let mut guard = self.state.lock().expect("snapshot publisher mutex poisoned");
        guard.next_generation += 1;
        candidate.meta.generation = guard.next_generation;
        let meta = candidate.meta.clone();
        let candidate_arc = Arc::new(candidate);

        let previous = self.inner.swap(Arc::clone(&candidate_arc));
        if !previous.meta.is_canary {
            if guard.verified_lkg_history.len() == MAX_LKG_SNAPSHOTS {
                guard.verified_lkg_history.pop_front();
            }
            guard.verified_lkg_history.push_back(previous);
        }
        let _ = self.generation_tx.send(meta.generation);
        meta
    }

    /// Emergency degraded-storage fallback ONLY: restores a specific verified non-canary snapshot
    /// by target SnapshotId while minting a strictly NEW monotonic generation number.
    /// Normal policy rollbacks instead recompile a targeted snapshot via `publish()`.
    pub fn emergency_rollback_to_snapshot(
        &self,
        target_snapshot_id: SnapshotId,
    ) -> Option<SnapshotMetadata> {
        let mut guard = self.state.lock().expect("snapshot publisher mutex poisoned");
        let target = guard
            .verified_lkg_history
            .iter()
            .rev()
            .find(|s| s.meta.snapshot_id == target_snapshot_id)?
            .clone();

        guard.next_generation += 1;
        let mut restored = (*target).clone();
        restored.meta.generation = guard.next_generation;
        let meta = restored.meta.clone();
        self.inner.store(Arc::new(restored));
        let _ = self.generation_tx.send(meta.generation);
        Some(meta)
    }
}
```

**Key Properties:**
- **Serialized Publish/Rollback & Strictly Monotonic Generations:** The entire critical section (`next_generation` increment + `inner.swap` + `verified_lkg_history` update + `generation_tx.send`) executes under a single `std::sync::Mutex`, eliminating out-of-order swaps and ensuring every activation — including rollbacks — advances `generation` monotonically.
- **Targeted Policy Rollback vs. Emergency LKG Fallback:** Normal manual or canary-threshold rollbacks do **not** blindly pop whole snapshots; `ossyra-controlplane` recompiles a fresh snapshot reverting *only* the target `PolicyVersion` to `previous_version_id` (preserving concurrent emergency `Deny` blocks, route changes, and TLS rotations) and calls `publish()`. `emergency_rollback_to_snapshot(target_snapshot_id)` is reserved strictly for degraded-storage/compiler emergencies and targets only verified non-canary snapshots (see ADR-0003 §3.2).
- **Serialized Decoupled TLS Certificate Reload (`TlsReloader` + RAII `StagedTlsBundle`):** `ossyra-dataplane` owns `TlsCertStore` (`ArcSwap<CompiledTlsRegistry>`). `TlsReloader` (async trait defined in `ossyra-domain` via `#[async_trait]` with zero `rustls`/`tokio` deps) uses a **value-returning RAII staging handle** rather than mutable server-side staging slots:
  - `async fn stage_and_validate(&self, bundle) -> Result<StagedTlsBundle, TlsReloadError>`: awaits `SecretRef` resolution via a `TlsKey`-scoped `SecretReader`, verifies `0600` key-file perms, parses PEM, cross-checks cert/key match and expiry, and returns an opaque `StagedTlsBundle(Box<dyn Any + Send>)` whose inner `Drop` implementation immediately zeroizes and drops private key material if dropped uncommitted (e.g., when snapshot compilation fails).
  - `fn commit(&self, staged: StagedTlsBundle)`: atomically swaps `TlsCertStore` and drops the prior key immediately (zero multi-generation key retention).
  - **Control-Plane Snapshot Transaction Serialization:** `ossyra-controlplane` wraps **all** control-plane read-compile-publish transactions (static/TLS reload, dynamic config mutation, policy rollout, and targeted rollback — excluding only degraded-storage emergency fallback if lock contention must be bounded) under a single `snapshot_tx_lock: tokio::sync::Mutex<()>` so concurrent mutations can never interleave TLS commits or cause lost updates across snapshot generations. Policy rollbacks never revert TLS certificates.
- **Security-Safe Long-Lived Runtime State:** Upstream connection pools are keyed in `UpstreamRuntimeRegistry` by **`(UpstreamId, target_tls_ssrf_config_digest)`**. Unchanged upstreams retain warm keep-alive pools across reloads; any change to upstream target addresses, `tls_client_config`, CA bundle, or SSRF policy changes the digest so new requests immediately use fresh validated pools while old pools drain.

### 3.2 Bounded Async Telemetry Contract & Backpressure Isolation (`ossyra-telemetry`)

The Data Plane emits redacted metadata via **two isolated bounded channels** using strictly non-blocking `try_send`:

1. **`traffic_lane` (Bounded `mpsc`, default capacity 16,384):** Redacted request metadata summaries (`RequestTelemetryRecord`) and passive route discovery observations.
2. **`security_lane` (Bounded `mpsc`, default capacity 4,096):** Deterministic policy denials, rate-limit trips, invariant signals, and circuit-breaker state transitions. Isolating this lane ensures volumetric access-traffic spikes cannot evict security telemetry.

- **Overload Behavior:** On `TrySendError::Full` or `Closed`, the record is dropped immediately without awaiting, incrementing the atomic counter and canonical Prometheus metric **`ossyra_telemetry_dropped_total{lane,reason}`**.
- **Default Redaction Before Enqueue:** Sensitive headers (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `X-Auth-Token`, plus configured patterns) are never copied into telemetry records. **Query strings are stripped/omitted by default** from telemetry records and structured access logs (redacting all query values unless specific non-sensitive keys are explicitly allowlisted per route). Complete request/response bodies are never buffered or captured by default.

### 3.3 Read-Only Runtime Health View (`ossyra-telemetry`)

```rust
/// Defined in ossyra-telemetry; implemented by ossyra-dataplane; consumed by ossyra-controlplane & ossyra-admin.
pub trait DataPlaneHealthView: Send + Sync {
    fn active_snapshot_generation(&self) -> u64;
    fn active_connections(&self) -> u64;
    fn upstream_health_summary(&self) -> Vec<UpstreamHealthSnapshot>;
    fn telemetry_drop_summary(&self) -> TelemetryDropSummary;
}
```

---

## 4. Startup, Hot Reload, and Graceful Shutdown

- **Fail-Closed Startup:** The `ossyra` binary validates Bootstrap Config (including admin exposure/auth rules and SSRF ceilings) -> runs transactional SQLite migrations -> reconciles any `Pending` deployments or local emergency rollback markers -> pre-validates and loads initial TLS certificates into `TlsCertStore` -> compiles Generation 1 `CompiledRuntimeSnapshot` -> verifies zero conflicts -> publishes Generation 1 **before** binding/accepting live proxy traffic.
- **Hot Reload vs. Restart-Required Changes:**
  - *Hot-swappable:* routes, upstreams, load-balancing weights, health-check parameters, TLS certificates/SNI mappings (via `TlsReloader`), per-listener `ForwardedHeaderPolicy` / `TrustedProxy` sets, rate limits, IP/CIDR rules, and security policies.
  - *Restart-required (Bootstrap domain):* listener bind addresses/ports, admin bind address/UDS path, SQLite path, intelligence egress mode, and hard resource ceilings. Attempting to alter these via hot reload returns an explicit `RestartRequired` error.
- **Ordered Graceful Shutdown (`CancellationToken` hierarchy):**
  1. `SIGTERM`/`SIGINT` -> mark readiness endpoint (`/api/v1/system/ready` or dedicated readiness check) `503 Service Unavailable` **while keeping the admin/readiness listener open** so supervisors observe `503` throughout draining -> immediately stop accepting new TCP connections on public proxy listeners.
  2. Drain in-flight proxy HTTP requests up to `bootstrap.graceful_shutdown_timeout` (default 30s) while keeping the current snapshot active.
  3. Once proxy drain finishes (or deadline expires), stop accepting new connections on the admin listener and drain in-flight admin requests (short timeout, e.g., 5s).
  4. Drop Data-Plane `TelemetryEmitter` handles -> `TelemetryConsumer` drains queued items and flushes final micro-batch to SQLite up to `bootstrap.telemetry_flush_timeout` (default 5s).
  5. Cancel Control-Plane background jobs (baselines, anomaly evaluation, retention loops).
  6. Run `PRAGMA wal_checkpoint(TRUNCATE)` and close the SQLite writer cleanly.

---

## 5. Failure Isolation Limits & Future Multi-Node Separation Path

- **Honest Single-Process Failure Boundary:** Control-Plane task panics (OpenAPI parser, baseline calculator, optional intelligence adapter) are isolated via Tokio task supervision (`JoinHandle` + bounded restart backoff) so proxy workers continue unaffected. Fatal process/host failures (kernel OOM, native abort, host crash) terminate both planes; multi-node HA is a later milestone.
- **Zero-Rewrite Evolution to Distributed Edge:** Because `ossyra-dataplane` depends solely on `SnapshotReader`, `TlsCertStore`, `TelemetryEmitter`, and `DataPlaneHealthView`, a future distributed edge binary swaps `ossyra-controlplane` for an `EdgeBundleAgent` receiving cryptographically signed policy bundles, validating/compiling them locally, persisting signed LKG bundles to disk for controller-disconnected operation, and invoking `SnapshotPublisher::publish()`.
