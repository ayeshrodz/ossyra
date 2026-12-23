# ADR-0003: Configuration Domains, Policy Lifecycle, Admin Boundary & Persistence

- **Status:** Proposed (Phase 0 Architecture Validation; Decisions D-01..D-09 Ratified by Maintainer)
- **Date:** 2026-12-16
- **Deciders:** Ossyra Architecture & Core Engineering
- **Supersedes:** None

---

## 1. Context

Ossyra must clearly separate its 6 configuration domains with deterministic precedence and zero silent overrides, enforce a safe typed policy lifecycle with atomic snapshots and targeted rollback, secure its local Management API from Phase 1 onward, and persist standalone state in SQLite without degrading proxy throughput or leaking secrets.

---

## 2. The 6 Configuration Domains, Precedence & Conflict Semantics

| # | Configuration Domain | Primary Source | Mutability | Authoritative for Routing/Enforcement? |
|---|---|---|---|---|
| **1** | **Bootstrap Configuration** | CLI flags, env vars, `bootstrap.toml` (listener bind addresses, admin transport/auth, SQLite path, secret backend, hard resource ceilings, SSRF policies, `intelligence.egress`) | Startup-only (restart required) | **Hard ceilings & security invariants** |
| **2** | **Static Proxy Configuration** | Declarative `ossyra.toml` / `conf.d/*.toml` (`ListenerRuntimePolicy`, `TrustedProxy`, static `Application`, `Route`, `Upstream`) | Validated file reload | **Yes** (`ConfigOrigin::StaticFile`) |
| **3** | **Dynamic Runtime Configuration** | Management API `/api/v1/*` & CLI, persisted in SQLite (dynamic `Application`, `Route`, `Upstream`, OpenAPI imports, expected-event annotations) | Runtime API (validated snapshot) | **Yes** (`ConfigOrigin::DynamicApi`) |
| **4** | **Security Policies** | Typed, versioned `SecurityPolicy` / `PolicyVersion` / `PolicyDeployment` in SQLite | Policy Lifecycle state machine only | **Yes** (enforced layer only when `CANARY`/`ACTIVE` and `EnforceableProvenance`) |
| **5** | **Observed Application State** | Control-plane passive discovery, traffic baselines, drift detectors, inferred workflows | Continuous control-plane updates | **Never** (advisory / evidence / `PROPOSED` drafts only) |
| **6** | **Persisted Event / Audit History** | SQLite append-only `AuditRecord`, `SecurityEvent`, `Incident`, aggregated metadata rollups | Append / retention-pruned | **Never** (read-only evidence & simulation input) |

### 2.1 Precedence, SSRF Ceilings & Explicit Conflict Rejection (Zero Silent Overrides)

1. **Bootstrap Hard Ceilings Always Win (Reject, Never Silently Clamp):**
   - Bootstrap defines non-overridable limits (`max_connections`, `max_header_bytes`, `max_body_bytes`, `max_response_header_bytes`, telemetry queue sizes, admin exposure/auth rules, `intelligence.egress = "disabled" | "local_only" | "remote_allowed"` [default `"disabled"`; changing requires explicit administrator configuration and restart; `"local_only"` must never transmit application data to external providers], and SSRF policies).
   - **SSRF Upstream Target Policy (Proposed Default D-01):**
     - **Unconditionally blocked for ALL upstreams (static or dynamic, literal or DNS-resolved — NEVER overridable by `allow_private_dns_targets` or Bootstrap):**
       - Ossyra's own Management API bind address/port and Ossyra's own proxy listener bind addresses/ports (when any listener binds to wildcard `0.0.0.0` or `::`, self-SSRF validation blocks ALL loopback addresses `127.0.0.0/8`, `::1`, `::ffff:127.0.0.0/104` and enumerated local host interface IPs on that bound port);
       - Cloud metadata endpoint **`169.254.169.254`** (always rejected unconditionally as an upstream target);
       - Unspecified (`0.0.0.0/8`, `::/128`), multicast (`224.0.0.0/4`, `ff00::/8`), and broadcast (`255.255.255.255/32`) addresses.
     - **Other link-local destinations (`169.254.0.0/16` excluding `169.254.169.254`, and IPv6 `fe80::/10`):** Blocked by default for both literal and DNS-resolved upstreams; never permitted by `allow_private_dns_targets`. Any link-local exception (strictly excluding `169.254.169.254`) requires an explicit Bootstrap CIDR allowlist opt-in.
     - **Static literal IP upstreams (`ConfigOrigin::StaticFile`):** Explicitly written literal loopback (`127.0.0.1:<port>`, `[::1]:<port>`) and private ranges (RFC1918 `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`; IPv6 ULA `fc00::/7`; CGNAT `100.64.0.0/10`) are permitted for standalone self-hosted deployments (subject to the unconditional blocks above).
     - **Dynamic API literal IP upstreams (`ConfigOrigin::DynamicApi`):**
       - Literal loopback (`127.0.0.0/8`, `::1/128`, `::ffff:127.0.0.0/104`) is blocked by default unless Bootstrap `allow_dynamic_loopback_upstreams = true` is explicitly configured;
       - Literal RFC1918, IPv6 ULA (`fc00::/7`), and CGNAT (`100.64.0.0/10`) are blocked by default unless explicitly permitted within Bootstrap `allowed_dynamic_private_cidrs` (preventing lateral pivot into internal networks via API compromise).
     - **DNS-resolved upstreams (Static or Dynamic):** DNS resolution must validate **every** returned address (unwrapping IPv4-mapped IPv6 `::ffff:0:0/96`), pin the validated `SocketAddr` directly to the TCP connection (preventing TOCTOU DNS rebinding), and preserve configured hostname SNI/SAN validation in TLS. By default, DNS-resolved loopback, link-local, metadata, multicast, unspecified, and private ranges (RFC1918, ULA, CGNAT) are blocked. Per-upstream `allow_private_dns_targets = true` permits **only** RFC1918, ULA, and CGNAT destinations within Bootstrap's hard `allowed_private_dns_cidrs` restrictions — and **never** overrides `169.254.169.254`, other link-local, loopback, multicast, unspecified, or self-SSRF protections.
   - Any Domain 2, 3, or 4 value violating a Bootstrap ceiling fails validation explicitly with `ValidationError::ExceedsBootstrapCeiling` (never silently clamped).
2. **Disjoint Ownership Between Domain 2 (Static) and Domain 3 (Dynamic):**
   - Every `Application`, `Route`, and `Upstream` records `origin: ConfigOrigin` (`StaticFile` or `DynamicApi`). Both `Listener` (Bootstrap + Static) and `TrustedProxy` (Domain 2 Static only, referenced exclusively by `ListenerRuntimePolicy`) forbid `ConfigOrigin::DynamicApi` so listener trust boundaries cannot dangle or mutate outside validated static reloads.
   - **API mutation against a Static entity -> Rejected (`409 Conflict / ConfigOwnershipConflict`).**
   - **Static file reload colliding with a Dynamic entity (same ID/slug, or duplicate `(host_pattern, path_matcher, method)`) -> Entire candidate reload rejected; LKG snapshot retained.**
3. **Deterministic Request & Security-Policy Evaluation Order (No Broad-`Allow` Bypass):**
   Requests pass through an exact, unambiguous 6-stage pipeline:
   1. **Transport, Framing & Identity Extraction:** Enforce listener connection/header/body bounds, validate HTTP framing & SNI-vs-`Host`/`:authority` (`421`), normalize path (rejecting `..`, `\`, `%00`, invalid `%`, and `%2f`/`%5c` by default per D-04), strip RFC 9110 hop-by-hop headers (protecting non-strippable headers), and resolve client IP via per-listener `ForwardedHeaderPolicy` / `TrustedProxy`.
   2. **Global Pre-Routing Gate (`PolicyScope::Global`):**
      - Evaluate `pinned_emergency: true` `Global` `Deny` / `TemporaryRestriction` rules first (`priority DESC`). Any match **terminates immediately** and can never be overridden by narrower `Application` or `Route` `Allow` rules.
      - Evaluate pre-routing `Global` `RateLimit` and orthogonal advisory actions (`ObserveOnly`, `EnhancedMonitoring`, `ShadowEvaluate`, `EmitSecurityEvent`).
      - **Non-bypass rule:** Non-pinned `Global` `Allow` (and non-pinned `Global` `Deny`) NEVER short-circuit in Stage 2; they defer to Stage 4's scope-ordered evaluation. `RerouteToPool` is **forbidden** at `PolicyScope::Global` (rejected at `VALIDATING`; valid only at `Application`/`Route` post-routing).
   3. **Deterministic Route Matching (Strict Virtual-Host Isolation):** Match `Host` first (**Exact Host > Most-Specific Wildcard Host**), then path within the matched virtual host (**Exact Path > Longest Prefix Path**), then validate `HttpMethod` (`405` if host+path match but method is disallowed; `404` if no virtual host or path matches). Once a more-specific virtual host matches (e.g., `api.test`), if no path matches on `api.test`, return `404` strictly — never fall back to a wildcard host (`*.test`).
   4. **Post-Routing Security Policies (`Route`, `Application`, Non-Pinned `Global`):**
      - **Terminal Access Decisions (`Deny`, `TemporaryRestriction`, `Allow`, `RerouteToPool`):** Evaluate **most-specific scope first (`Route` → `Application` → non-pinned `Global`)**, ordered by `priority DESC` within each scope, **first-match-wins**. If the winning terminal decision is `Deny` or `TemporaryRestriction`, emit orthogonal advisories and terminate immediately (`403`) *without* charging shared `Application`/`Route` `RateLimit` buckets (preventing denied traffic from starving legitimate quota). Consequently: (a) a narrower `Route` `Deny` ALWAYS overrides a broader `Application` or `Global` `Allow`; (b) a narrower `Route` `Allow` may intentionally override only a *non-pinned* `Global` `Deny` (never Stage 2's `pinned_emergency: true` `Global` `Deny`/`TemporaryRestriction`).
      - **Non-Bypassable Rate Limits & Advisories:** Whenever the terminal access decision is `Allow`, `RerouteToPool`, or no-match, evaluate matching `RateLimit` rules and orthogonal advisory actions across **every** applicable tier (`Application` and `Route`, in addition to Stage 2's `Global` `RateLimit`). An `Allow` match at any scope NEVER skips `RateLimit` or advisory evaluation.
      - **Conflict Rejection:** Two active/candidate policies on the **same scope** (`Global`, same `ApplicationId`, or same `RouteId`) and overlapping conditions with the same `priority` and contradictory terminal actions are **rejected during `VALIDATING` with `PolicyConflictError`** (cross-scope ordering is already deterministic via `Route > Application > non-pinned Global`).
   5. **Validated Path Rewrite:** If the matched `Route` defines `path_rewrite`, apply the rewrite and **re-validate** the resulting path against traversal (`..`), NUL, CRLF, and query/fragment injection before forwarding.
   6. **Allowlisted Upstream Forwarding:** Forward to the matched route's allowlisted `UpstreamId` (or Stage 4 policy-selected allowlisted `RerouteToPool` `UpstreamId`).
4. **Domains 5 & 6 Cannot Mutate Domains 1–4:**
   - Observed routes, behavioral baselines, and inferred workflows never auto-create active routes or enforcement rules; they surface drift alerts and `PROPOSED` drafts only.

---

## 3. Typed Policy Lifecycle State Machine & Safe Rollback

Policies are represented strictly as **typed, versioned, declarative Rust/serde AST structures** (never executable scripts or raw config fragments).

```mermaid
stateDiagram-v2
    [*] --> PROPOSED
    PROPOSED --> VALIDATING : submit_for_validation
    VALIDATING --> REJECTED : schema / conflict / ceiling / provenance failure
    VALIDATING --> SIMULATING : validation_passed

    SIMULATING --> AWAITING_APPROVAL : simulation_complete (Medium/High/Critical, Inferred, or Imported)
    SIMULATING --> CANARY : low_risk_automation_envelope_matched (Declared/Observed only)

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

### 3.1 Transition Gates & Immutability

- **`PolicyVersion` Immutability:** `PolicyVersion` stores an immutable `PolicyActionSpec` hashed into `content_digest` (canonical sorted-key JSON / RFC 8785 with domain separator) upon creation. Approval attaches an `ApprovalRecord` + `AuditRecordId` without mutating the policy specification or breaking `content_digest`. At compilation time, `ossyra-policy` verifies `lifecycle_state`, `approval`, `AuditRecordId`, and provenance to mint a non-deserializable, crate-sealed `CompiledEnforcedAction`.
- **Mandatory Human Approval Gate:** `AWAITING_APPROVAL` is mandatory for all `Medium`/`High`/`Critical` policies, **all `Provenance::Inferred` policies** (no `AutomationEnvelope` bypass), **all `Provenance::Imported` policies**, and all proposals from optional intelligence adapters.
- **Controlled Automation Envelope (`SIMULATING -> CANARY`):** Permitted strictly for `RiskClass::Low` `Declared` or `Observed` policies (never `Inferred` and never `Imported`) matching an operator-configured `AutomationEnvelope` (bounded actions, max expiry TTL, target scope). Intelligence adapters cannot modify the `AutomationEnvelope`.
- **`PAUSED -> VALIDATING`:** Resuming a paused policy always re-validates against the current snapshot.

### 3.2 Two-Phase Activation, Targeted Rollback & Degraded-SQLite Reconciliation

1. **Normal Activation (Two-Phase):**
   - Compile complete candidate `CompiledRuntimeSnapshot` off the hot path.
   - Persist `PolicyDeployment(status = Pending)` + `AuditRecord` in SQLite (if SQLite write fails, return `503` and do **not** swap live snapshot).
   - Atomically swap via `SnapshotPublisher::publish()` (allocating monotonic `generation + 1`).
   - Update `PolicyDeployment` to `Active` (or `Canary`).
   - **Startup Recovery for `Pending` Crash Gap:** If Ossyra crashes between swap and marking `Active`, startup deterministically transitions any `Pending` `PolicyDeployment` to `Failed` (never silently activating an unconfirmed deployment) and writes a reconciliation `AuditRecord`.
2. **Targeted Policy Rollback (Default):**
   - Reverts *only* the target `SecurityPolicy` to its `previous_version_id` (or removes it if none existed) by recompiling a fresh monotonic-generation snapshot and calling `SnapshotPublisher::publish()`.
   - **Preserves concurrent changes:** Concurrent emergency `Deny` / `TemporaryRestriction` policies, route edits, and TLS cert rotations are preserved intact. Rolling back a pinned emergency `Deny` or `TemporaryRestriction` policy requires an explicit `confirm_unpin_emergency = true` parameter and audit entry.
3. **Degraded-SQLite Emergency Auto-Rollback Exception (Including `ENOSPC` / Read-Only / Storage I/O Errors):**
   - General admin mutations **Fail-Closed (`503`)** when SQLite is unavailable (never activating unaudited config changes).
   - **Narrow Safety Exception:** Automatic canary threshold-breach rollback (or explicit operator emergency rollback) MAY proceed when SQLite is temporarily unavailable by executing:
     1. Synchronously emit the rollback `AuditRecord` to an independent durable structured audit log / stderr sink before swapping;
     2. Attempt atomic persistence (`write + fsync + rename`) of a small local rollback-override marker file (`rollback-overrides.json`, `0600`, optionally configurable on a separate volume) recording the rolled-back `PolicyDeploymentId`. **If persistence fails due to disk full (`ENOSPC`) or other storage I/O errors (`EROFS`, `EDQUOT`, `EIO`), still proceed with Step 3 to halt an active outage immediately**, emit a `CRITICAL` structured stderr alert and sticky `ossyra_unpersisted_emergency_rollback` metric/health warning, and continue rejecting normal admin mutations until storage and SQLite recover;
     3. First attempt **in-memory targeted recompilation** excluding only the failed canary (preserving concurrent in-memory pinned `Deny` blocks and TLS rotations) via `SnapshotPublisher::publish()`; fall back to `SnapshotPublisher::emergency_rollback_to_snapshot(target_snapshot_id)` (verified non-canary snapshot with new monotonic generation) only if in-memory recompilation fails.
   - **Fail-Closed Startup Reconciliation:** On startup, if `rollback-overrides.json` exists and is corrupt/unparseable or fails `0600` permission checks, **Fail-Closed** (refuse startup with an actionable diagnostic) rather than ignoring it. When valid, startup applies the overrides before compiling Generation 1 so a rolled-back canary cannot silently re-activate from stale SQLite rows, reconciles SQLite once writable, and persists the durable `AuditRecord`.

---

## 4. Local Management API & `/metrics` Security Boundary (`ossyra-admin`, Decision D-02)

- **Transport & Exposure Defaults:**
  - **Default (Unix):** Unix Domain Socket (`0600` permissions, peer UID verified via `SO_PEERCRED`).
  - **Explicit Alternative:** Authenticated loopback HTTP (`127.0.0.1` / `::1`) with a mandatory auto-generated high-entropy bearer token stored in a `0600` file (zero unauthenticated mode).
  - Remote (non-loopback) binding refuses startup unless **both** TLS and strong authentication are explicitly configured.
- **AuthN / AuthZ & Anti-CSRF / Anti-DNS-Rebinding:**
  - Constant-time bearer token verification (`subtle::ConstantTimeEq`).
  - Explicit least-privilege scopes: `system:read`, `config:write`, `policy:propose`, `policy:approve`, `policy:rollback`, `audit:read`.
  - The web console is served by the loopback HTTP listener. Its static files are public and hold no
    data; every API call still needs the token. A request with an `Origin` header is accepted only
    when it equals `http://<Host>` of this listener. All other origins are rejected.
  - Admin HTTP listener validates `Host` header strictly against configured loopback/admin hostnames, requires `Authorization` + `Content-Type: application/json` for mutations, sends zero permissive CORS headers by default, and enforces connection, body-size, and auth-failure rate limits.
- **Prometheus `/metrics` Placement:** Exposed strictly on the authenticated Management API (`/api/v1/metrics`) or an explicitly configured loopback-only metrics listener; **forbidden** on public proxy listeners.

---

## 5. SQLite Persistence & Scoped Secret-Storage Boundaries (`ossyra-storage`)

### 5.1 SQLite Engine & Concurrency Model

- **Pragmas on Open:** `journal_mode = WAL`, `synchronous = NORMAL` (optional `FULL` via Bootstrap `strict_durability = true`), `foreign_keys = ON`, `busy_timeout = 5000`, `auto_vacuum = INCREMENTAL`, `temp_store = MEMORY`. Enforce `0600` DB file / `0700` data directory permissions (warn or refuse per Bootstrap policy if group/world-accessible).
- **Single-Writer / Multi-Reader Topology:** 1 dedicated `SqliteWriter` task behind a bounded `mpsc` command channel + 2–4 read-only connections (`SQLITE_OPEN_READ_ONLY`, `PRAGMA query_only = ON`).
- **No Per-Request Synchronous Writes:** `TelemetryConsumer` micro-batches drained records (flush every `250ms` or `500` records) in a single transaction.
- **Migrations & Integrity:** Embedded forward-only SHA-256 checksummed SQL migrations tracked in `schema_migrations`; startup refuses mismatched checksums or unknown newer schema versions. `TryFrom<*Row>` re-validates domain invariants and canonical `Sha256Digest` on load.
- **Audit Hash-Chaining & Integrity Limits (Decision D-08):** Enable `prev_record_digest` + `record_digest` SHA-256 hash-chaining across `AuditRecord` rows from the initial SQLite schema alongside an append-only application API (zero delete/update endpoints). **Explicit limitation:** SHA-256 hash-chaining provides tamper-evidence (detecting silent edits or deletions in historical SQLite rows) and is **not** equivalent to tamper-proof or genuinely immutable audit storage; an attacker with local disk write access could truncate or recompute the chain unless anchored via external checkpoints or remote immutable audit storage (evaluated in a later milestone).
- **Retention & Online Backup:** Per-class TTLs (traffic rollups 14d + 1 GiB cap; events/incidents 90d; audit/policy versions 365d), bounded chunked deletion (`LIMIT 1000`) + `incremental_vacuum`, and online backup via SQLite Backup API / `VACUUM INTO` (`ossyra backup` / `ossyra restore`).
- **PostgreSQL Evolution:** `ossyra-storage` exposes async repository traits returning `ossyra-domain` types so PostgreSQL can be added later without changing upper crates.

### 5.2 Scoped Secret-Storage Boundary (Proposed Default D-06)

Plaintext TLS private keys, admin tokens, and provider API keys are **never** stored in `ossyra.toml`, SQLite settings tables, telemetry records, or logs.

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecretScope {
    TlsKey,
    AdminAuth,
    ProviderApiKey,
}

/// Least-privilege read interface parameterized/restricted to an explicit SecretScope.
#[async_trait]
pub trait SecretReader: Send + Sync {
    fn allowed_scope(&self) -> SecretScope;
    async fn get(&self, secret_ref: &SecretRef) -> Result<ZeroizingSecret, SecretError>;
}

/// Separate write interface granted ONLY to explicit admin/CLI secret management paths
/// (never granted to Data Plane or Intelligence Adapters).
#[async_trait]
pub trait SecretWriter: Send + Sync {
    async fn put(&self, scope: SecretScope, secret_ref: &SecretRef, value: ZeroizingSecret) -> Result<(), SecretError>;
    async fn delete(&self, scope: SecretScope, secret_ref: &SecretRef) -> Result<(), SecretError>;
}
```

**Phased Secret Backend Roadmap & Scope Enforcement:**
- **Mandatory Scope Isolation Across All Schemes:** `SecretReader` implementations must enforce `allowed_scope()` binding at resolution time via Bootstrap-registered per-scope secret directories (`file://` — canonicalizing or opening with `O_NOFOLLOW` to prevent symlink escape outside the registered directory), per-scope environment variable allowlists/prefixes (`env://`, e.g., `OSSYRA_TLS_*`, `OSSYRA_ADMIN_*`, `OSSYRA_PROVIDER_*`), and per-scope credential name allowlists (`systemd-cred://` — rejecting `/` or `\` separators). Any attempt to resolve a `SecretRef` outside the reader's `allowed_scope()` fails closed with `SecretError::ScopeDenied`.
- **Phase 1–3 (Standalone MVP):** `SecretRef` URI schemes `systemd-cred://<name>` (`CREDENTIALS_DIRECTORY`, **preferred for systemd deployments**), `file://<abs-path>` (enforcing `0600` owner-only permissions on Unix; refuses startup/reload if group/world-readable), and `env://<VAR>`. In-memory values wrapped in `ZeroizingSecret` (`zeroize` on drop, `Debug` prints `"[REDACTED]"`, `Serialize` intentionally omitted). Secrets are never persisted in normal configuration records or audit logs.
- **Phase 6+ (Provider API Keys):** Add OS keyring (`Secret Service` / macOS Keychain) and optional encrypted local vault implementations behind the exact same scoped `SecretReader` / `SecretWriter` traits without changing domain or control-plane code.
