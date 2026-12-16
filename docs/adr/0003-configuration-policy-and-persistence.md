# ADR-0003: Configuration Domains, Policy Lifecycle & Persistence Boundaries

- **Status:** Proposed (Phase 0 Architecture Validation)
- **Context:** Ossyra must clearly separate its 6 configuration domains with deterministic precedence and zero silent overrides, enforce a safe typed policy lifecycle with atomic snapshots and LKG rollback, and persist standalone state in SQLite without degrading proxy throughput or exposing secrets (Spec Sections 4.3, 5.13, 5.14, 7.1–7.4, 11).

### 4.1 The 6 Configuration Domains, Precedence & Conflict Semantics

| # | Configuration Domain | Primary Source | Mutability | Authoritative for Routing/Enforcement? |
|---|---|---|---|---|
| **1** | **Bootstrap Configuration** | CLI flags, env vars, `bootstrap.toml` (bind addresses, admin loopback default, SQLite path, secret backend, hard resource ceilings, SSRF CIDR deny-lists) | Startup-only (restart required) | **Hard ceiling & transport invariants** |
| **2** | **Static Proxy Configuration** | Declarative `ossyra.toml` / `conf.d/*.toml` (`Listener` TLS refs, `TrustedProxy`, static `Application`, `Route`, `Upstream`) | Validated file reload | **Yes** (`ConfigOrigin::StaticFile`) |
| **3** | **Dynamic Runtime Configuration** | Management API `/api/v1/*` & CLI, persisted in SQLite (dynamic `Application`, `Route`, `Upstream`, OpenAPI imports, expected-event annotations) | Runtime API (validated snapshot) | **Yes** (`ConfigOrigin::DynamicApi`) |
| **4** | **Security Policies** | Typed, versioned `SecurityPolicy` / `PolicyVersion` / `PolicyDeployment` in SQLite | Policy Lifecycle state machine only | **Yes** (enforced layer only when `CANARY`/`ACTIVE` and non-inferred) |
| **5** | **Observed Application State** | Control-plane passive discovery, traffic baselines, drift detectors, inferred workflows | Continuous control-plane updates | **Never** (advisory / evidence / `PROPOSED` drafts only) |
| **6** | **Persisted Event / Audit History** | SQLite append-only `AuditRecord`, `SecurityEvent`, `Incident`, aggregated metadata rollups | Append / retention-pruned | **Never** (read-only evidence & simulation input) |

#### Exact Precedence & Explicit Conflict Rejection Rules (Zero Silent Overrides)

1. **Bootstrap Hard Ceilings Always Win (Reject, Never Silently Clamp):**
   - Bootstrap defines non-overridable safety limits (`max_connections`, `max_header_bytes`, `max_body_bytes`, telemetry queue sizes, admin interface exposure defaults, SSRF blocked upstream ranges).
   - If Domain 2, 3, or 4 specifies a value exceeding a Bootstrap ceiling (e.g., `max_body_bytes` larger than Bootstrap max, or an upstream target inside a Bootstrap-denied link-local/metadata CIDR), validation **explicitly fails with `ValidationError::ExceedsBootstrapCeiling`**. Ossyra never silently clamps or ignores the offending configuration.
2. **Disjoint Ownership Between Domain 2 (Static) and Domain 3 (Dynamic):**
   - Every `Application`, `Route`, `Upstream`, and `TrustedProxy` records `origin: ConfigOrigin`.
   - **API mutation against a Static entity -> Rejected (`409 Conflict / ConfigOwnershipConflict`).** Operators cannot mutate file-managed resources via the API without first migrating ownership explicitly.
   - **Static file reload colliding with a Dynamic entity (same ID/slug, or overlapping ambiguous `(host, path_matcher, method)`) -> Entire candidate reload rejected; LKG snapshot retained.**
   - **Same-domain duplicates:** Ambiguous routes or duplicate slugs within Static files or within Dynamic state are rejected at validation time.
3. **Domain 4 (Security Policies) Layers Deterministically Without Mutating Domains 2/3:**
   - Policies attach to `Global`, `Application`, or `Route` scopes and compile into `CompiledPolicyTable` with strict evaluation order:
     1. Bootstrap transport limits & `TrustedProxy` client IP extraction.
     2. Compiled Security Policies ordered by `(scope_specificity_or_configured_order, explicit_priority DESC)`.
     3. **Policy Conflict Rejection:** Two active/candidate policies on overlapping scopes and conditions with the *same `priority`* and *contradictory actions* (e.g., `Allow` vs. `Deny` for the same CIDR + route) are **rejected during `VALIDATING` with `PolicyConflictError`**.
     4. Deterministic Route matching & allowlisted Upstream forwarding (`RerouteToPool` may reference only an existing allowlisted `UpstreamId`).
4. **Domains 5 & 6 Cannot Mutate Domains 1–4:**
   - Observed routes, behavioral baselines, and inferred workflows never auto-create active routes or enforcement rules. They surface drift alerts and may seed `PolicyLifecycleState::Proposed` drafts that must traverse the full validation and approval pipeline.

### 4.2 Typed Policy Lifecycle State Machine & Rollback Invariants

Policies are represented strictly as **typed, versioned, declarative Rust/serde AST structures** (never executable scripts or raw text fragments).

```mermaid
stateDiagram-v2
    [*] --> PROPOSED
    PROPOSED --> VALIDATING : submit_for_validation
    VALIDATING --> REJECTED : schema / conflict / ceiling / provenance failure
    VALIDATING --> SIMULATING : validation_passed

    SIMULATING --> AWAITING_APPROVAL : simulation_complete (Medium/High/Critical or Inferred)
    SIMULATING --> CANARY : low_risk_automation_envelope_matched

    AWAITING_APPROVAL --> REJECTED : operator_rejected
    AWAITING_APPROVAL --> CANARY : operator_approved (AuditRecord)
    AWAITING_APPROVAL --> ACTIVE : operator_approved_direct (explicit override, audited)

    CANARY --> ACTIVE : canary_window_healthy
    CANARY --> ROLLED_BACK : threshold_breach_or_manual_rollback
    CANARY --> PAUSED : operator_pause

    ACTIVE --> PAUSED : operator_pause
    ACTIVE --> ROLLED_BACK : threshold_breach_or_manual_rollback
    ACTIVE --> EXPIRED : expires_at_reached
    ACTIVE --> REASSESSED : route_drift_or_review_trigger

    PAUSED --> VALIDATING : resume_requires_revalidation
    PAUSED --> ROLLED_BACK : operator_rollback

    REASSESSED --> PROPOSED : create_new_policy_version
    EXPIRED --> [*]
    REJECTED --> [*]
    ROLLED_BACK --> [*]
```

#### Transition Gates & Safety Invariants

- **`PROPOSED -> VALIDATING`:** Runs deterministic checks: schema version, condition syntax, target scope existence, Bootstrap ceiling compliance, provenance/trust-context checks (`EnforceableProvenance`), and pairwise conflict detection against the current active snapshot. Any failure transitions to `REJECTED` with structured errors and an `AuditRecord`.
- **`VALIDATING -> SIMULATING`:** Evaluates the typed policy against retained redacted historical metadata (and optionally schedules live shadow evaluation via `PolicyAction::Advisory { ShadowEvaluate }`). Emits an immutable `SimulationReport` stating evaluated request count, projected allow/limit/deny counts, sample coverage, conflicts, and explicit unknowns (e.g., noting that payload bodies were not inspected).
- **`SIMULATING -> AWAITING_APPROVAL` (Default Gate):** Mandatory for `Medium`, `High`, and `Critical` risk policies, and mandatory for **all** policies originating from `Provenance::Inferred` or an optional intelligence adapter.
- **Controlled Automation Envelope (`SIMULATING -> CANARY`):** Permitted *only* for `RiskClass::Low` when an operator has explicitly configured an `AutomationEnvelope` restricting allowed actions (e.g., bounded temporary rate limit or enhanced monitoring), maximum expiry TTL, and target scopes. Intelligence providers can never modify the `AutomationEnvelope` or their own permissions (Spec Section 5.15).
- **`CANARY -> ACTIVE` / Automatic Rollback:** Canary enforcement runs over a restricted scope (e.g., specific route or subset) while the Control Plane monitors `RollbackThresholds` (error-rate delta, unexpected deny-rate spike, p99 latency delta). A breach triggers immediate automatic transition to `ROLLED_BACK`.
- **`PAUSED -> VALIDATING`:** Resuming a paused policy always re-runs `VALIDATING` against the *current* active snapshot to catch route/policy drift introduced while paused.
- **`ACTIVE -> EXPIRED`:** A Control-Plane expiry supervisor watches `expires_at`, compiles a replacement snapshot without the expired policy, swaps atomically, and writes an `AuditRecord`.
- **Last-Known-Good (LKG) & Two-Phase Atomic Activation:**
  1. Control Plane compiles the complete candidate `CompiledRuntimeSnapshot` off the hot path.
  2. Persists `PolicyDeployment` (`status = Pending`) + `AuditRecord` intent in SQLite.
  3. Atomically swaps `Arc<CompiledRuntimeSnapshot>` via `SnapshotPublisher::publish()`, pushing the prior snapshot into the in-memory LKG ring buffer.
  4. Marks `PolicyDeployment` as `Active` (or `Canary`).
  5. **Degraded-Storage Rollback Guarantee:** Because `SnapshotPublisher` retains the last `N` (default 5) compiled `Arc<CompiledRuntimeSnapshot>` objects in memory, manual or threshold-triggered rollback completes in O(1) via `rollback_to_last_known_good()` **even if SQLite is momentarily unavailable**, with the rollback `AuditRecord` queued for durable persistence immediately thereafter.

### 4.3 SQLite Persistence & Secret-Storage Boundaries

#### A. SQLite Engine Configuration & Concurrency Model
- **Connection Pragmas (Applied on Open):**
  - `PRAGMA journal_mode = WAL;` (concurrent Control-Plane/Admin reads alongside single-writer commits)
  - `PRAGMA synchronous = NORMAL;` (durable against process crashes in WAL mode; Bootstrap option `strict_durability = true` upgrades to `FULL`)
  - `PRAGMA foreign_keys = ON;`
  - `PRAGMA busy_timeout = 5000;`
  - `PRAGMA auto_vacuum = INCREMENTAL;`
  - `PRAGMA temp_store = MEMORY;`
- **Single-Writer / Multi-Reader Topology:**
  - **1 dedicated `SqliteWriter` task** owns the sole read-write SQLite connection behind a bounded `mpsc` command channel, eliminating `SQLITE_BUSY` write-lock contention.
  - **Read-only pool (2–4 connections)** opened with `SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON` serves Management API queries, OpenAPI lookups, and historical simulation scans without contending with writes.
  - **No Per-Request Synchronous Writes:** The Data Plane never accesses SQLite. The Control Plane's `TelemetryConsumer` micro-batches drained records (flush every `250ms` or `500` records, whichever arrives first) into a single SQLite transaction.

#### B. Schema Versioning & Migrations
- Embedded, forward-only, SHA-256 checksummed SQL migrations tracked in `schema_migrations(version INTEGER PRIMARY KEY, name TEXT NOT NULL, checksum TEXT NOT NULL, applied_at TEXT NOT NULL)`.
- Applied inside exclusive transactions during startup prior to compiling Generation 1.
- Startup refuses to proceed if an applied migration checksum mismatches or if the database schema version exceeds the binary's known version (preventing silent corruption on binary downgrade).

#### C. Retention, Storage Limits, Backup & Future PostgreSQL Path
- **Per-Class Retention & Hard Disk Budgets (Bounded by Bootstrap Ceilings):**
  - *Traffic rollups & metadata summaries:* Short TTL (default 14 days) + hard database size ceiling (default `1 GiB`).
  - *Security events & incidents:* Medium TTL (default 90 days) with resolved-event compaction.
  - *Audit records & policy versions:* Long retention (default 365 days), exempt from aggressive telemetry eviction; requires explicit operator export/archive before purge.
- **Non-Disruptive Cleanup:** Periodic background job runs bounded `DELETE ... LIMIT 1000` batches followed by `PRAGMA incremental_vacuum(200)` and passive WAL checkpoints (`PRAGMA wal_checkpoint(PASSIVE)`) so maintenance never stalls writers or readers.
- **Safe Online Backup & Restore:** CLI commands (`ossyra backup`, `ossyra restore`) use SQLite's Online Backup API / `VACUUM INTO` rather than raw file copies of live `-wal`/`-shm` files.
- **PostgreSQL Evolution (Spec Section 7.3):** `ossyra-storage` defines async repository traits (`ApplicationRepo`, `RouteRepo`, `PolicyRepo`, `EventRepo`, `AuditRepo`) returning `ossyra-domain` types, enabling a future PostgreSQL implementation with zero changes to `ossyra-policy`, `ossyra-controlplane`, or `ossyra-admin`.

#### D. Secret-Storage Boundary
- **Hard Prohibition:** Plaintext TLS private keys, intelligence-provider API keys, admin signing keys, and upstream client secrets are **never** stored in `ossyra.toml`, ordinary SQLite settings tables, telemetry records, or logs (Spec Sections 5.9, 7.1).
- **`SecretStore` Trait & Implementations:**
  ```rust
  #[async_trait]
  pub trait SecretStore: Send + Sync {
      async fn get(&self, secret_ref: &SecretRef) -> Result<ZeroizingSecret, SecretError>;
      async fn put(&self, secret_ref: &SecretRef, value: ZeroizingSecret) -> Result<(), SecretError>;
      async fn delete(&self, secret_ref: &SecretRef) -> Result<(), SecretError>;
  }
  ```
  1. **OS Secret Store (Preferred on desktop/workstation):** Linux Secret Service / kernel keyring, macOS Keychain.
  2. **Encrypted Local Vault (Preferred on headless Linux servers):** Authenticated encryption (`XChaCha20-Poly1305` or `AES-256-GCM`) in `secrets.enc` with master key supplied via `systemd` `CREDENTIALS_DIRECTORY`, restricted `0600` keyfile, or dedicated bootstrap environment variable.
- **In-Memory & Log Hygiene:** Secrets in memory are wrapped in `ZeroizingSecret` (zeroized on drop; custom `Debug` prints `"[REDACTED]"`; `Serialize` intentionally omitted). Intelligence adapters never receive raw secret store write permissions (Spec Section 5.15).
