# Ossyra — Initial Domain Model

This document defines the 16 core domain entities, canonical value primitives, and validation boundaries in `ossyra-domain`, together with the sealed policy-compilation proof types owned strictly by `ossyra-policy` (`EnforceableProvenance`, `CompiledEnforcedAction`, `TrustedContextBinding`). All domain types remain strictly decoupled from HTTP framework crates (`hyper`, `axum`, `rustls`) and storage driver types (`rusqlite`).

---

## 1. Provenance & Compile-Time Guard Against Untrusted / `Inferred` Enforcement

Ossyra separates directly observed facts, imported specifications, explicit operator declarations, trusted instrumentation, and inferred hypotheses. **`Inferred` and `Imported` attributes must never silently become hard enforcement rules.**

```rust
/// Universal provenance tag carried across observations, models, events, and policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Provenance {
    Observed,      // Directly observed in live edge traffic
    Imported,      // Extracted from an imported specification (e.g., OpenAPI — untrusted/informational)
    Declared,      // Explicitly configured by the application owner/operator
    Instrumented,  // Supplied via a trusted, authenticated application integration
    Inferred,      // Hypothesised from observations or analysis; uncertain
}

/// Crate ownership: `ossyra-policy` (NOT `ossyra-domain`).
/// Sealed proof witness minted ONLY inside `ossyra-policy` after verifying lifecycle state,
/// operator approval, and persisted AuditRecord existence.
/// Because it lives in `ossyra-policy` with private fields and NO `pub` constructors or `Deserialize`,
/// neither `ossyra-admin`, `ossyra-storage`, nor `ossyra-controlplane` can forge it at compile time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnforceableProvenance(EnforceableProvenanceInner);

#[derive(Debug, Clone, PartialEq, Eq)]
enum EnforceableProvenanceInner {
    Declared,
    Instrumented,
    /// Observed, Imported, or Inferred candidates may enforce ONLY after an explicit,
    /// audited promotion workflow (human approval is ALWAYS mandatory for Inferred and Imported;
    /// low-risk AutomationEnvelope applies only to Declared/Observed within configured bounds).
    ExplicitlyPromoted {
        original: Provenance,
        approved_by: ActorRef,
        approval_audit_id: AuditRecordId,
        approved_at: Timestamp,
    },
}
```

### 1.1 Immutable Policy Specification vs. Sealed Compiled Enforcement

To preserve `PolicyVersion` immutability across `PROPOSED -> VALIDATING -> SIMULATING -> AWAITING_APPROVAL -> ACTIVE` (keeping `content_digest` and `simulation_report_id` valid after approval), `PolicyVersion` stores an immutable `PolicyActionSpec`, while `ossyra-policy` compiles a **non-deserializable, sealed `CompiledEnforcedAction`** only when compiling an approved snapshot:

```rust
/// Advisory actions may carry any Provenance, including Inferred and Imported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdvisoryAction {
    ObserveOnly,
    EnhancedMonitoring { sample_rate_bps: u16 },
    ShadowEvaluate { simulated_action: Box<HardEnforcementActionSpec> },
    EmitSecurityEvent { category: SecurityEventCategory, severity: Severity },
}

/// Rate-limit key and bounded-state parameters (prevents cardinality DoS and eviction bypass).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RateLimitKey {
    Global,
    Application,
    Route,
    ClientIp { ipv6_prefix_len: u8 },                 // Default: 64 (valid range 32..=128)
    TrustedIdentity,                                  // Requires authenticated IdentityContext
    TrustedTenant,                                    // Requires authenticated IdentityContext
    CustomHeader { name: String, max_key_bytes: u16 },// Bounded key length (default <= 128 bytes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RateLimitOverflowPolicy {
    /// Default: evict expired/fully-refilled entries only (NEVER evict active/depleted buckets);
    /// route excess distinct keys into a bounded per-route overflow bucket returning 429 when spent.
    BoundedOverflowBucket,
    FailClosed,
    /// Explicit low-risk opt-in only.
    FailOpenWithAlert,
}

/// Immutable declarative specification stored on `PolicyVersion` and hashed in `content_digest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HardEnforcementActionSpec {
    Allow,
    Deny { status_code: u16, reason_code: String, pinned_emergency: bool },
    RateLimit {
        limit: u32,
        window_secs: u32,
        burst: u32,
        key: RateLimitKey,
        max_tracked_keys: u32,
        overflow_policy: RateLimitOverflowPolicy,
    },
    TemporaryRestriction { duration_secs: u64, reason_code: String, pinned_emergency: bool },
    RerouteToPool { target_upstream_id: UpstreamId }, // Must reference an allowlisted UpstreamId
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyActionSpec {
    Advisory(AdvisoryAction),
    Enforce(HardEnforcementActionSpec),
}

/// Crate ownership: `ossyra-policy` (NOT `ossyra-domain`).
/// Sealed runtime enforcement token minted ONLY by `ossyra-policy`'s compiler after
/// verifying `lifecycle_state`, `ApprovalRecord`, `AuditRecordId`, and provenance rules.
/// Cannot be deserialized from external DTOs or SQLite rows directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledEnforcedAction {
    action: HardEnforcementActionSpec,
    authority: EnforceableProvenance,
}
```

**Why this prevents bypasses:**
- External API DTOs, SQLite rows, and intelligence proposals can only construct `PolicyActionSpec` on a `PolicyLifecycleState::Proposed` draft — they can **never** deserialize or forge `CompiledEnforcedAction` or `EnforceableProvenance`.
- `Provenance::Imported` (OpenAPI) and `Provenance::Inferred` cannot compile into `CompiledEnforcedAction` without an audited human `ApprovalRecord` backed by a verified `AuditRecordId`.

---

## 2. Strongly Typed Identifiers & Validated Value Primitives

All 16 entities use distinct UUIDv7 newtypes (`ApplicationId`, `RouteId`, `UpstreamId`, `ListenerId`, `TrustedProxyId`, `SecurityPolicyId`, `PolicyVersionId`, `PolicyDeploymentId`, `SecurityEventId`, `IncidentId`, `ApplicationOperationId`, `ApplicationWorkflowId`, `SecurityInvariantId`, `AuditRecordId`, `SnapshotId`, `SimulationReportId`).

```rust
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub enum HttpMethod { Get, Post, Put, Patch, Delete, Head, Options, Custom(ValidatedHttpToken) }
// Invariant: Custom methods validate strictly against RFC 9110 `tchar` (no whitespace/CRLF/CTL)
// and reject `CONNECT` and `TRACE` by default.

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConfigOrigin {
    StaticFile { source_path: String },
    DynamicApi,
}

/// Validated, canonicalized URI path.
/// Intentionally does NOT derive `Deserialize`; implements custom validating `Deserialize`
/// and `TryFrom<String>` enforcing leading '/', RFC 3986 dot-segment collapse, and rejecting
/// root-escaping `..`, backslashes (`\`), NUL (`%00`), control chars, invalid `%` escapes,
/// and encoded path separators (`%2f`/`%5c`) unless explicitly permitted per route.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct NormalizedPath(String);

/// Opaque typed reference to a secret managed by scoped `SecretReader` (never plaintext).
/// Intentionally does NOT derive `Deserialize`; implements custom validating `Deserialize`
/// and `TryFrom<String>` enforcing strict Phase 1-3 URI grammar (`file://<abs-path>`,
/// `env://<VAR>`, `systemd-cred://<name>`) and rejecting relative paths (`..`),
/// malformed schemes, and raw plaintext values.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct SecretRef(String);

/// Canonical SHA-256 digest computed over deterministic sorted-key JSON (RFC 8785)
/// with a type-specific domain separator; verified on SQLite load (`TryFrom<*Row>`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Sha256Digest([u8; 32]);
```

---

## 3. The 16 Core Domain Entities

### 1. `Application`
Registered or discovered backend service protected by Ossyra.
```rust
pub struct Application {
    pub id: ApplicationId,
    pub slug: String,                           // Unique URL-safe identifier
    pub display_name: String,
    pub description: Option<String>,
    pub hosts: Vec<HostPattern>,                // Explicit virtual hosts (exact or validated *.domain)
    pub default_upstream_id: Option<UpstreamId>,
    pub metadata: BTreeMap<String, String>,
    pub origin: ConfigOrigin,
    pub provenance: Provenance,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}
```
- **Invariants:** Non-empty unique `slug`; at least one valid `HostPattern`; bare `*` wildcard host forbidden unless explicitly opted in.

### 2. `Route`
Deterministic ingress matching rule binding host/path/method to an allowlisted `Upstream`.
```rust
pub struct Route {
    pub id: RouteId,
    pub application_id: ApplicationId,
    pub name: String,
    pub hosts: Vec<HostPattern>,                // Inherits Application hosts if empty
    pub path_matcher: PathMatcher,              // Exact(NormalizedPath) | Prefix(NormalizedPath)
    pub methods: BTreeSet<HttpMethod>,          // Non-empty explicit method allowlist
    pub upstream_id: UpstreamId,
    pub path_rewrite: Option<PathRewrite>,      // Output re-validated against traversal/NUL/CRLF
    pub allow_encoded_slashes: bool,            // Default: false (Proposed Default D-04)
    pub header_policy: HeaderPolicy,
    pub timeouts: Option<UpstreamTimeouts>,
    pub retry_policy: RetryPolicy,
    pub sensitivity: ResourceSensitivity,
    pub origin: ConfigOrigin,
    pub provenance: Provenance,
    pub enabled: bool,
}
```
- **Invariants:** Non-empty `methods`; canonical route precedence is strictly **Exact Host > Most-Specific Wildcard Host > Exact Path > Longest Prefix Path** with strict virtual-host isolation (once a more-specific host matches, an unmatched path returns `404` and never falls back to a wildcard host); duplicate `(host_pattern, path_matcher, method)` tuples are rejected at validation; `retry_policy` forbids retries on non-idempotent methods (`POST`, `PATCH`) unless explicitly overridden; `path_rewrite` runs after policy evaluation and its output is re-canonicalized and checked against traversal/injection.

### 3. `Upstream`
Allowlisted backend pool with SSRF, TLS, timeout, response-bound, health-check, and circuit-breaking controls.
```rust
pub struct UpstreamTimeouts {
    pub connect_ms: u64,
    pub tls_handshake_ms: u64,
    pub response_header_ms: u64,
    pub body_idle_ms: u64,                      // Streaming-safe stall timeout
    pub pool_idle_ms: u64,
    pub total_request_ms: Option<u64>,          // Optional hard cap; None allows large streams
}

pub struct UpstreamResponseLimits {
    pub max_response_header_bytes: usize,       // Default e.g. 32 KiB
    pub max_response_header_count: usize,       // Default e.g. 100
    pub max_response_body_bytes: Option<u64>,
}

pub struct UpstreamTarget {
    pub host: UpstreamHost,                     // LiteralIp(IpAddr) | Hostname(String)
    pub port: u16,
    pub scheme: UpstreamScheme,                 // Http | Https
    pub tls_server_name: Option<String>,        // Explicit SNI/SAN target; defaults to Hostname
    pub weight: u16,                            // >= 1
}

pub struct Upstream {
    pub id: UpstreamId,
    pub name: String,
    pub targets: Vec<UpstreamTarget>,
    pub allow_private_dns_targets: bool,        // Default: false (Proposed Default D-01)
    pub load_balancing: LoadBalancingStrategy,  // RoundRobin | WeightedRoundRobin | LeastConnections
    pub health_check: HealthCheckConfig,
    pub circuit_breaker: CircuitBreakerConfig,
    pub timeouts: UpstreamTimeouts,
    pub response_limits: UpstreamResponseLimits,
    pub pool_limits: ConnectionPoolLimits,
    pub tls_client_config: Option<UpstreamTlsConfig>, // verify_server_cert = true by default
    pub origin: ConfigOrigin,
    pub provenance: Provenance,
}
```
- **Invariants:** Non-empty `targets`; positive weights (`>= 1`); explicit allowlisted targets only (unconditionally rejects Ossyra's own proxy/admin bind addresses, `169.254.169.254`, multicast, broadcast, and unspecified addresses — never overridable by `allow_private_dns_targets` or Bootstrap; other link-local `169.254.0.0/16` excl. `.254` and `fe80::/10` blocked by default; `allow_private_dns_targets` permits only RFC1918/ULA/CGNAT within Bootstrap restrictions); `tls_server_name` required for HTTPS targets specified by literal IP; pool runtime identity includes `(UpstreamId, target_tls_ssrf_config_digest)`.

### 4. `Listener`
Split cleanly into restart-required Bootstrap socket config and hot-reloadable runtime policy.
```rust
pub struct ListenerTimeouts {
    pub tls_handshake_ms: u64,
    pub header_read_ms: u64,
    pub body_stall_ms: u64,
    pub keepalive_idle_ms: u64,
}

pub struct ForwardedHeaderPolicy {
    pub header_strategy: ForwardedHeaderStrategy, // Rfc7239Forwarded | XForwardedFor
    pub max_hops: u8,                             // >= 1
    pub strip_untrusted_forwarded_headers: bool,  // Default: true (enforced EVEN when trusted_proxy_ids is empty)
}

/// Restart-required Bootstrap configuration (Domain 1).
pub struct ListenerBootstrapConfig {
    pub id: ListenerId,
    pub name: String,
    pub bind_addr: SocketAddr,
    pub protocols: ListenerProtocols,           // Http1Only (default for plaintext) | Http1AndHttp2 (TLS ALPN; h2c requires explicit opt-in)
}

/// Hot-reloadable runtime configuration (Domain 2 Static only; DynamicApi forbidden).
pub struct ListenerRuntimePolicy {
    pub listener_id: ListenerId,
    pub tls: Option<ListenerTlsConfig>,         // SecretRef (TlsKey scope), cert source, min TLS 1.2/1.3
    pub limits: ListenerLimits,                 // Bounded by Bootstrap ceilings
    pub timeouts: ListenerTimeouts,
    pub forwarded_header_policy: ForwardedHeaderPolicy,
    pub trusted_proxy_ids: Vec<TrustedProxyId>, // Default: empty (zero-trust)
}

pub struct Listener {
    pub bootstrap: ListenerBootstrapConfig,
    pub runtime: ListenerRuntimePolicy,
}
```
- **Invariants:** Plaintext listeners (`tls: None`) forbid cleartext `h2c` by default; `strip_untrusted_forwarded_headers` defaults to `true` regardless of whether `trusted_proxy_ids` is empty; `Listener` cannot have `ConfigOrigin::DynamicApi`.

### 5. `TrustedProxy`
Named CIDR group defining trusted downstream proxy peers (Domain 2 Static-only, attached per-listener via `ListenerRuntimePolicy`).
```rust
pub struct TrustedProxy {
    pub id: TrustedProxyId,
    pub name: String,
    pub cidrs: Vec<IpNet>,                      // Canonicalized (IPv4-mapped IPv6 unwrapped to IPv4)
    pub source_path: String,                    // Domain 2 StaticFile only; DynamicApi forbidden
}
```
- **Invariants:** Non-empty `cidrs`; IPv4-mapped IPv6 (`::ffff:0:0/96`) canonicalized to IPv4 during compilation and matching; aggregate CIDR validation rejects full-space or split full-space coverage (`0.0.0.0/0`, `::/0`, `0.0.0.0/1 + 128.0.0.0/1`, `::/1 + 8000::/1`, or prefix `<= 1` unless explicitly overridden).

### 6. `SecurityPolicy`
Top-level logical security policy entity tracking identity, scope, active/canary/LKG versions, and runtime failure mode.
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyRuntimeFailureMode {
    FailClosed,
    FailOpenWithAlert,
}

pub struct SecurityPolicy {
    pub id: SecurityPolicyId,
    pub name: String,
    pub rationale: String,
    pub scope: PolicyScope,                     // Global | Application(ApplicationId) | Route(RouteId)
    pub active_version_id: Option<PolicyVersionId>,
    pub canary_version_id: Option<PolicyVersionId>, // Allows simultaneous active + canary tracking
    pub last_known_good_version_id: Option<PolicyVersionId>,
    pub risk_class: RiskClass,                  // Low | Medium | High | Critical
    pub runtime_failure_mode: PolicyRuntimeFailureMode, // Distinct from reload LKG invariant
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}
```
- **Invariants:** Active, canary, and LKG version IDs must all belong to this `SecurityPolicyId`; reload failures unconditionally retain the last-known-good snapshot independently of `runtime_failure_mode`.

### 7. `PolicyVersion`
Immutable, versioned policy specification governed by the policy lifecycle state machine.
```rust
pub struct PolicyVersion {
    pub id: PolicyVersionId,
    pub policy_id: SecurityPolicyId,
    pub version: u64,                           // Strictly monotonic per policy_id
    pub schema_version: u32,
    pub lifecycle_state: PolicyLifecycleState,
    pub conditions: PolicyConditionSet,         // Typed predicate AST
    pub action_spec: PolicyActionSpec,          // Immutable spec hashed in content_digest
    pub priority: i32,
    pub effective_from: Option<Timestamp>,
    pub expires_at: Option<Timestamp>,
    pub provenance: Provenance,
    pub evidence: Vec<EvidenceRef>,
    pub proposed_by: ActorRef,
    pub approval: Option<ApprovalRecord>,       // Audited promotion; does not mutate action_spec
    pub simulation_report_id: Option<SimulationReportId>,
    pub content_digest: Sha256Digest,
    pub created_at: Timestamp,
}
```
- **Invariants:** Specification fields (`conditions`, `action_spec`, `priority`, `effective_from`, `expires_at`) are immutable once persisted; `expires_at > effective_from` when both exist; `content_digest` is verified on SQLite load.

### 8. `PolicyDeployment`
Auditable rollout record linking a `PolicyVersion` to a compiled runtime snapshot and rollback thresholds.
```rust
pub struct PolicyDeployment {
    pub id: PolicyDeploymentId,
    pub policy_id: SecurityPolicyId,
    pub policy_version_id: PolicyVersionId,
    pub previous_version_id: Option<PolicyVersionId>,
    pub snapshot_id: SnapshotId,
    pub mode: DeploymentMode,                   // Shadow | Canary(CanaryScope) | Enforcing
    pub status: DeploymentStatus,               // Pending | Active | Completed | RolledBack | Failed
    pub rollback_thresholds: Option<RollbackThresholds>,
    pub deployed_by: ActorRef,
    pub deployed_at: Timestamp,
    pub concluded_at: Option<Timestamp>,
    pub rollback_reason: Option<String>,
}
```
- **Invariants:** `Canary` requires non-empty `CanaryScope` and explicit `rollback_thresholds`; `RolledBack` requires `rollback_reason`; startup deterministically marks any crashed `Pending` row as `Failed`.

### 9. `SecurityEvent`
Evidence-backed security observation or detection with explicit uncertainty and deduplication support.
```rust
pub struct SecurityEvent {
    pub id: SecurityEventId,
    pub application_id: ApplicationId,
    pub route_id: Option<RouteId>,
    pub operation_id: Option<ApplicationOperationId>,
    pub detected_at: Timestamp,
    pub last_seen_at: Timestamp,
    pub category: SecurityEventCategory,
    pub severity: Severity,                     // Info | Low | Medium | High | Critical
    pub confidence: ConfidenceAssessment,       // score (0.0..=1.0), sample_size, coverage_notes
    pub provenance: Provenance,
    pub evidence: Vec<EvidenceItem>,            // Secret- and query-string-redacted metadata only
    pub related_event_ids: Vec<SecurityEventId>,
    pub detection_source: DetectionSource,
    pub suggested_response: Option<SuggestedResponse>,
    pub handling_state: EventHandlingState,
    pub dedup_key: String,
    pub occurrence_count: u64,
}
```
- **Invariants:** Evidence is redacted prior to persistence; sustained attack waves aggregate via `dedup_key` + window.

### 10. `Incident`
Correlated investigation container grouping related `SecurityEvent`s, analytical notes, and proposed mitigations.
```rust
pub struct Incident {
    pub id: IncidentId,
    pub application_id: ApplicationId,
    pub title: String,
    pub summary: String,
    pub severity: Severity,
    pub status: IncidentStatus,                 // Open | Investigating | Contained | Resolved | Dismissed
    pub event_ids: Vec<SecurityEventId>,
    pub proposed_policy_version_ids: Vec<PolicyVersionId>,
    pub investigation_log: Vec<InvestigationEntry>,
    pub opened_at: Timestamp,
    pub updated_at: Timestamp,
    pub resolved_at: Option<Timestamp>,
    pub owner: Option<ActorRef>,
}
```
- **Invariants:** Non-empty `title`; every `InvestigationEntry` distinguishes facts from hypotheses and never directly mutates policies.

### 11. `ApplicationOperation`
Semantic API operation bridging raw HTTP routes and OpenAPI/application models.
```rust
pub struct ApplicationOperation {
    pub id: ApplicationOperationId,
    pub application_id: ApplicationId,
    pub route_id: Option<RouteId>,
    pub external_operation_id: Option<String>,
    pub method: HttpMethod,
    pub path_template: String,
    pub classification: OperationClassification,
    pub sensitivity: ResourceSensitivity,
    pub declared_auth_schemes: Vec<String>,     // Informational only; NEVER runtime authZ proof
    pub tags: Vec<String>,
    pub drift_status: OperationDriftStatus,     // Matched | UndocumentedObserved | DeclaredUnseen | Changed
    pub provenance: Provenance,
    pub updated_at: Timestamp,
}
```

### 12. `ApplicationWorkflow`
Multi-step operational sequence model (e.g., authenticate -> create order -> calculate total -> pay).
```rust
pub struct ApplicationWorkflow {
    pub id: ApplicationWorkflowId,
    pub application_id: ApplicationId,
    pub name: String,
    pub description: Option<String>,
    pub steps: Vec<WorkflowStep>,
    pub correlation_key: Option<CorrelationKeySpec>,
    pub provenance: Provenance,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}
```
- **Invariants:** Every referenced `ApplicationOperationId` belongs to `application_id`; `Observed`/`Inferred`/`Imported` workflows are strictly advisory until explicitly declared/promoted.

### 13. `SecurityInvariant`
Explicit application-level security property (Application Intent Firewall foundation).
```rust
pub struct SecurityInvariant {
    pub id: SecurityInvariantId,
    pub application_id: ApplicationId,
    pub name: String,
    pub description: String,
    pub predicate: InvariantPredicate,
    pub required_context: ContextRequirements,
    pub mode: InvariantModeSpec,                // DetectOnly | EnforceRequested (compiled via sealed TrustedContextBinding)
    pub provenance: Provenance,
    pub created_at: Timestamp,
}
```
- **Invariants:** Compiles into a hard-enforcing invariant only when `ossyra-policy` verifies both `EnforceableProvenance` AND a sealed `TrustedContextBinding` (owned in `ossyra-policy`, non-deserializable) proving all `required_context` fields originate from a cryptographically verified or `Instrumented` channel (never raw client headers).

### 14. `IdentityContext`
Request-scoped principal and tenant context extracted exclusively from authenticated/trusted channels.
```rust
pub struct IdentityContext {
    pub principal_id: Option<String>,
    pub tenant_id: Option<String>,
    pub scopes: Vec<String>,
    pub trust_source: ContextTrustSource,       // VerifiedJwt | MutualTls | InstrumentedSdk | TrustedInternalHeader
    pub provenance: Provenance,
    pub verified_at: Timestamp,
}
```

### 15. `ResourceContext`
Request-scoped target resource classification and ownership metadata.
```rust
pub struct ResourceContext {
    pub resource_type: String,
    pub resource_id: Option<String>,
    pub owner_tenant_id: Option<String>,
    pub owner_principal_id: Option<String>,
    pub sensitivity: ResourceSensitivity,
    pub correlation_id: Option<String>,
    pub trust_source: ContextTrustSource,
    pub provenance: Provenance,
}
```

### 16. `AuditRecord`
Immutable, append-only, hash-chained record of all administrative, configuration, policy, and approval actions.
```rust
pub struct AuditRecord {
    pub id: AuditRecordId,
    pub timestamp: Timestamp,
    pub actor: ActorRef,
    pub action: AuditAction,
    pub target_kind: AuditTargetKind,
    pub target_id: String,
    pub scope: Option<PolicyScope>,
    pub reason: Option<String>,
    pub before_digest: Option<Sha256Digest>,
    pub after_digest: Option<Sha256Digest>,
    pub validation_result: ValidationOutcome,
    pub deployment_result: Option<DeploymentOutcome>,
    pub metadata: BTreeMap<String, String>,     // Redacted source interface / correlation metadata
    pub prev_record_digest: Sha256Digest,       // Genesis zero-digest for row 1; mandatory chain (Proposed Default D-08)
    pub record_digest: Sha256Digest,
}
```
- **Invariants:** Append-only (zero update/delete API); redacted prior to persistence; cannot be disabled by dynamic config or intelligence integrations.

---

## 4. Entity Relationships & Boundary Mapping

```mermaid
erDiagram
    Listener }o--o{ TrustedProxy : "trusts"
    Application ||--o{ Route : "exposes"
    Route }o--|| Upstream : "forwards_to"
    Application ||--o{ ApplicationOperation : "defines"
    Route |o--o{ ApplicationOperation : "maps_to"
    Application ||--o{ ApplicationWorkflow : "declares"
    ApplicationWorkflow }o--|{ ApplicationOperation : "orders"
    Application ||--o{ SecurityInvariant : "governs"

    SecurityPolicy ||--|{ PolicyVersion : "versions"
    PolicyVersion ||--o{ PolicyDeployment : "rolled_out_via"
    SecurityPolicy }o--o| Application : "scoped_to"
    SecurityPolicy }o--o| Route : "scoped_to"

    Application ||--o{ SecurityEvent : "generates"
    Route |o--o{ SecurityEvent : "associated_with"
    Incident ||--o{ SecurityEvent : "correlates"
    Incident }o--o{ PolicyVersion : "proposes"

    IdentityContext ||..o{ SecurityInvariant : "evaluated_by"
    ResourceContext ||..o{ SecurityInvariant : "evaluated_by"
    AuditRecord ||..o{ PolicyVersion : "audits_approval"
    AuditRecord ||..o{ PolicyDeployment : "audits_rollout"
```

- **HTTP Management Boundary (`ossyra-admin`):** Versioned transport DTOs (`v1::*`) validate untrusted wire input and convert via `TryFrom` into `ossyra-domain` types; external DTOs cannot instantiate `CompiledEnforcedAction` or bypass `NormalizedPath` validation.
- **SQLite Boundary (`ossyra-storage`):** Private `*Row` structs convert via `TryFrom<*Row>` re-validating invariants, `Sha256Digest` integrity, and `AuditRecordId` referential existence on read.
