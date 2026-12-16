# Ossyra — Initial Domain Model

## 3. Initial Domain Model (Section 6)

All 16 required domain entities live in `ossyra-domain`, decoupled from HTTP frameworks and SQLite row schemas.

### 3.1 Provenance & Compile-Time Guard Against Silent `Inferred` Enforcement

Per Spec Section 2.1, Ossyra must rigorously separate facts from hypotheses and guarantee that **`Inferred` attributes cannot silently become hard enforcement rules**.

```rust
/// Universal provenance tag carried across observations, models, events, and policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Provenance {
    Observed,      // Directly observed in live edge traffic
    Imported,      // Extracted from a supplied specification (e.g., OpenAPI)
    Declared,      // Explicitly configured by the application owner/operator
    Instrumented,  // Supplied via a trusted application integration / verified channel
    Inferred,      // Hypothesised from observations or analysis; uncertain
}

/// Proof witness required to construct ANY hard-enforcement policy or invariant.
/// Critically, `Provenance::Inferred` has NO direct conversion into `EnforceableProvenance`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnforceableProvenance {
    Declared,
    Imported,
    Instrumented,
    /// An Observed or Inferred candidate may become enforceable ONLY after an explicit,
    /// audited human approval (or explicitly configured low-risk AutomationEnvelope).
    ExplicitlyPromoted {
        original: Provenance,
        approved_by: ActorRef,
        approval_audit_id: AuditRecordId,
        approved_at: Timestamp,
    },
}

/// Advisory actions may carry any Provenance, including Inferred.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdvisoryAction {
    ObserveOnly,
    EnhancedMonitoring { sample_rate_bps: u16 },
    ShadowEvaluate { simulated_action: Box<HardEnforcementAction> },
    EmitSecurityEvent { category: SecurityEventCategory, severity: Severity },
}

/// Hard enforcement actions affect live request handling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HardEnforcementAction {
    Allow,
    Deny { status_code: u16, reason_code: String },
    RateLimit { limit: u32, window_secs: u32, burst: u32, key: RateLimitKey },
    TemporaryRestriction { duration_secs: u64, reason_code: String },
    RerouteToPool { target_upstream_id: UpstreamId }, // Must be an allowlisted UpstreamId
}

/// Private-field wrapper enforcing at compile time that hard actions carry EnforceableProvenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnforcedAction {
    action: HardEnforcementAction,
    authority: EnforceableProvenance,
}

impl EnforcedAction {
    /// Compile-time barrier: callers with only `Provenance::Inferred` cannot call this
    /// without going through an audited promotion workflow that mints `EnforceableProvenance`.
    pub fn new(action: HardEnforcementAction, authority: EnforceableProvenance) -> Self {
        Self { action, authority }
    }

    pub fn action(&self) -> &HardEnforcementAction { &self.action }
    pub fn authority(&self) -> &EnforceableProvenance { &self.authority }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyAction {
    Advisory {
        action: AdvisoryAction,
        provenance: Provenance,
    },
    Enforced(EnforcedAction),
}
```

**Why this works:**
- The Data Plane's `CompiledPolicyTable` enforces only `PolicyAction::Enforced(EnforcedAction)`.
- Any intelligence proposal, anomaly detector, or passive discovery job produces `Provenance::Inferred` (or `Provenance::Observed`) and can only emit `PolicyAction::Advisory` or a `PolicyLifecycleState::Proposed` draft.
- Converting a `Proposed` draft with `Provenance::Inferred` into an `EnforcedAction` is **impossible at compile time** without constructing `EnforceableProvenance::ExplicitlyPromoted` backed by an `AuditRecordId`.

### 3.2 Strongly Typed Identifiers & Value Primitives

All entities use distinct newtype wrappers (UUIDv7 for time-ordered uniqueness) to eliminate cross-entity ID mixups and decouple from SQLite integer `ROWID`s:

```rust
// Generated via a minimal macro for each entity:
// ApplicationId, RouteId, UpstreamId, ListenerId, TrustedProxyId,
// SecurityPolicyId, PolicyVersionId, PolicyDeploymentId, SecurityEventId,
// IncidentId, ApplicationOperationId, ApplicationWorkflowId,
// SecurityInvariantId, AuditRecordId, SnapshotId, SimulationReportId

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HttpMethod { Get, Post, Put, Patch, Delete, Head, Options, Custom(String) }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConfigOrigin {
    StaticFile { source_path: String },
    DynamicApi,
}

/// Validated, canonicalized path (leading '/', normalized segments, no raw '..').
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NormalizedPath(String);

/// Opaque reference to a secret managed by SecretStore (never plaintext in domain structs).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SecretRef(String);
```

### 3.3 The 16 Required Domain Entities

#### 1. `Application`
Represents a registered or discovered backend service protected by Ossyra.
```rust
pub struct Application {
    pub id: ApplicationId,
    pub slug: String,                           // Unique URL-safe identifier
    pub display_name: String,
    pub description: Option<String>,
    pub hosts: Vec<HostPattern>,                // Explicit virtual hosts
    pub default_upstream_id: Option<UpstreamId>,
    pub metadata: BTreeMap<String, String>,
    pub origin: ConfigOrigin,
    pub provenance: Provenance,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}
```
- **Invariants:** Non-empty unique `slug`; at least one valid `HostPattern`; wildcard host `*` forbidden unless explicitly opted in (prevents accidental open-proxy semantics).

#### 2. `Route`
Deterministic ingress matching rule binding host/path/method to an allowlisted `Upstream`.
```rust
pub struct Route {
    pub id: RouteId,
    pub application_id: ApplicationId,
    pub name: String,
    pub hosts: Vec<HostPattern>,                // Inherits Application hosts if empty
    pub path_matcher: PathMatcher,              // Exact(NormalizedPath) | Prefix(NormalizedPath)
    pub methods: BTreeSet<HttpMethod>,          // Empty rejected; explicit method allowlist
    pub precedence_rank: u32,                   // Deterministic tie-breaker
    pub upstream_id: UpstreamId,
    pub path_rewrite: Option<PathRewrite>,
    pub header_policy: HeaderPolicy,
    pub timeouts: Option<TimeoutOverride>,
    pub retry_policy: RetryPolicy,
    pub sensitivity: ResourceSensitivity,
    pub origin: ConfigOrigin,
    pub provenance: Provenance,
    pub enabled: bool,
}
```
- **Invariants:** Non-empty `methods`; canonicalized path; deterministic route precedence (`Exact` > longer `Prefix` > `precedence_rank`); duplicate ambiguous `(host, path_matcher, method)` tuples rejected at validation; `retry_policy` forbids retries on non-idempotent methods (`POST`, `PATCH`) unless explicitly overridden by the application owner.

#### 3. `Upstream`
Allowlisted backend pool with load-balancing, health-checking, and circuit-breaking controls.
```rust
pub struct Upstream {
    pub id: UpstreamId,
    pub name: String,
    pub targets: Vec<UpstreamTarget>,           // Host/IP + port, scheme (Http/Https), weight, TLS opts
    pub load_balancing: LoadBalancingStrategy,  // RoundRobin | WeightedRoundRobin | LeastConnections
    pub health_check: HealthCheckConfig,        // Active probe + passive failure thresholds
    pub circuit_breaker: CircuitBreakerConfig,
    pub timeouts: UpstreamTimeouts,             // connect_ms, request_ms, idle_ms
    pub pool_limits: ConnectionPoolLimits,      // max_idle_per_target, max_in_flight
    pub tls_client_config: Option<UpstreamTlsConfig>, // Verify server cert = true by default
    pub origin: ConfigOrigin,
    pub provenance: Provenance,
}
```
- **Invariants:** Non-empty `targets`; positive weights (`>= 1`); explicit allowlisted endpoints only (no client-driven dynamic host resolution); TLS certificate verification enabled by default for HTTPS targets; subject to Bootstrap SSRF/DNS-rebinding CIDR guardrails.

#### 4. `Listener`
Network ingress socket and transport-layer boundary configuration.
```rust
pub struct Listener {
    pub id: ListenerId,
    pub name: String,
    pub bind_addr: SocketAddr,
    pub protocols: ListenerProtocols,           // Http1Only | Http1AndHttp2
    pub tls: Option<ListenerTlsConfig>,         // SecretRef for key, cert source, min TLS 1.2/1.3
    pub limits: ListenerLimits,                 // max_connections, max_header_bytes, max_body_bytes
    pub timeouts: ListenerTimeouts,             // header_read_ms, idle_ms
    pub trusted_proxy_ids: Vec<TrustedProxyId>,
    pub origin: ConfigOrigin,
}
```
- **Invariants:** Bounded `max_connections`, `max_header_bytes`, and `max_body_bytes` (must not exceed Bootstrap ceilings); TLS private keys referenced solely via `SecretRef`.

#### 5. `TrustedProxy`
Explicit trust boundary for extracting client IP addresses from forwarded headers.
```rust
pub struct TrustedProxy {
    pub id: TrustedProxyId,
    pub name: String,
    pub cidrs: Vec<IpNet>,
    pub header_strategy: ForwardedHeaderStrategy, // Rfc7239Forwarded | XForwardedFor
    pub max_hops: u8,
    pub strip_untrusted_forwarded_headers: bool,
    pub origin: ConfigOrigin,
}
```
- **Invariants:** Non-empty `cidrs`; `max_hops >= 1`; `0.0.0.0/0` or `::/0` rejected by default so client-supplied `Forwarded`/`X-Forwarded-For` headers are never blindly trusted (Spec Section 5.5).

#### 6. `SecurityPolicy`
Top-level logical security policy entity tracking identity, scope, risk envelope, and active/LKG versions.
```rust
pub struct SecurityPolicy {
    pub id: SecurityPolicyId,
    pub name: String,
    pub rationale: String,
    pub scope: PolicyScope,                     // Global | Application(ApplicationId) | Route(RouteId)
    pub active_version_id: Option<PolicyVersionId>,
    pub last_known_good_version_id: Option<PolicyVersionId>,
    pub risk_class: RiskClass,                  // Low | Medium | High | Critical
    pub failure_mode: PolicyFailureMode,        // FailClosed | FailOpenWithAlert | RetainLastKnownGood
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}
```
- **Invariants:** Explicit `failure_mode` per policy category (no universal fail-open/fail-closed rule per Spec Section 11); `active_version_id` and `last_known_good_version_id` must belong to this `SecurityPolicyId`.

#### 7. `PolicyVersion`
Immutable, versioned policy specification governed by the policy lifecycle state machine.
```rust
pub struct PolicyVersion {
    pub id: PolicyVersionId,
    pub policy_id: SecurityPolicyId,
    pub version: u64,                           // Strictly monotonic per policy_id
    pub schema_version: u32,
    pub lifecycle_state: PolicyLifecycleState,
    pub conditions: PolicyConditionSet,         // Typed predicate AST (CIDR, method, headers, route, etc.)
    pub action: PolicyAction,                   // Compile-time guard: Advisory vs EnforcedAction
    pub priority: i32,
    pub effective_from: Option<Timestamp>,
    pub expires_at: Option<Timestamp>,
    pub provenance: Provenance,
    pub evidence: Vec<EvidenceRef>,
    pub proposed_by: ActorRef,
    pub approval: Option<ApprovalRecord>,
    pub simulation_report_id: Option<SimulationReportId>,
    pub content_digest: Sha256Digest,
    pub created_at: Timestamp,
}
```
- **Invariants:** Content fields (`conditions`, `action`, `priority`, `effective_from`, `expires_at`) are immutable once persisted (edits create `version + 1`); if both timestamps exist, `expires_at > effective_from`; hard enforcement actions require `EnforceableProvenance`.

#### 8. `PolicyDeployment`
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
    pub rollback_thresholds: Option<RollbackThresholds>, // error-rate delta, latency delta, deny-rate cap
    pub deployed_by: ActorRef,
    pub deployed_at: Timestamp,
    pub concluded_at: Option<Timestamp>,
    pub rollback_reason: Option<String>,
}
```
- **Invariants:** `Canary` mode requires non-empty `CanaryScope` and explicit `rollback_thresholds`; `RolledBack` status requires `rollback_reason` and restores `previous_version_id` (or removes policy if none existed).

#### 9. `SecurityEvent`
Evidence-backed security observation or detection with explicit uncertainty and deduplication support.
```rust
pub struct SecurityEvent {
    pub id: SecurityEventId,
    pub application_id: ApplicationId,
    pub route_id: Option<RouteId>,
    pub operation_id: Option<ApplicationOperationId>,
    pub detected_at: Timestamp,
    pub last_seen_at: Timestamp,
    pub category: SecurityEventCategory,        // RateAnomaly | Enumeration | SequenceDeviation | PolicyDeny | ...
    pub severity: Severity,                     // Info | Low | Medium | High | Critical
    pub confidence: ConfidenceAssessment,       // score (0.0..=1.0), sample_size, coverage_notes
    pub provenance: Provenance,
    pub evidence: Vec<EvidenceItem>,            // Structured, secret-redacted metadata only
    pub related_event_ids: Vec<SecurityEventId>,
    pub detection_source: DetectionSource,      // DeterministicFilter | StatisticalBaseline | InvariantEngine | Intelligence
    pub suggested_response: Option<SuggestedResponse>,
    pub handling_state: EventHandlingState,     // New | Acknowledged | Suppressed | Investigating | Mitigated | Resolved | FalsePositive
    pub dedup_key: String,
    pub occurrence_count: u64,
}
```
- **Invariants:** Evidence payloads are redacted before persistence (zero secrets/tokens/raw cookies); deduplication aggregates sustained attack waves by `dedup_key` + time window rather than flooding operators with one event per request (Spec Section 5.11).

#### 10. `Incident`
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
    pub investigation_log: Vec<InvestigationEntry>, // Each entry records actor, provenance, assumptions & unknowns
    pub opened_at: Timestamp,
    pub updated_at: Timestamp,
    pub resolved_at: Option<Timestamp>,
    pub owner: Option<ActorRef>,
}
```
- **Invariants:** Non-empty `title`; every `InvestigationEntry` distinguishes observed facts from inferred hypotheses; intelligence-generated entries never directly mutate `SecurityPolicy` state.

#### 11. `ApplicationOperation`
Semantic API operation (e.g., `POST /payments`) bridging raw HTTP routes and OpenAPI/application models.
```rust
pub struct ApplicationOperation {
    pub id: ApplicationOperationId,
    pub application_id: ApplicationId,
    pub route_id: Option<RouteId>,
    pub external_operation_id: Option<String>,  // e.g., OpenAPI operationId
    pub method: HttpMethod,
    pub path_template: String,                  // e.g., "/customers/{id}"
    pub classification: OperationClassification,// Read | Write | Auth | Payment | Export | Admin | Health | Unknown
    pub sensitivity: ResourceSensitivity,
    pub declared_auth_schemes: Vec<String>,     // Informational only; NEVER treated as runtime authZ proof
    pub tags: Vec<String>,
    pub drift_status: OperationDriftStatus,     // Matched | UndocumentedObserved | DeclaredUnseen | Changed
    pub provenance: Provenance,
    pub updated_at: Timestamp,
}
```
- **Invariants:** `declared_auth_schemes` is explicitly marked non-authoritative (Spec Section 5.8: an OpenAPI security declaration is not proof that a request is authorized).

#### 12. `ApplicationWorkflow`
Multi-step operational sequence model (e.g., authenticate -> create order -> calculate total -> pay).
```rust
pub struct ApplicationWorkflow {
    pub id: ApplicationWorkflowId,
    pub application_id: ApplicationId,
    pub name: String,
    pub description: Option<String>,
    pub steps: Vec<WorkflowStep>,               // operation_id, allowed_predecessors, optional alternatives
    pub correlation_key: Option<CorrelationKeySpec>,
    pub provenance: Provenance,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}
```
- **Invariants:** Every referenced `ApplicationOperationId` belongs to `application_id`; workflows with `Provenance::Observed` or `Provenance::Inferred` are strictly advisory/anomaly-detection inputs and may not block traffic without explicit `Declared` promotion (Spec Section 2.1).

#### 13. `SecurityInvariant`
Explicit application-level security property (Application Intent Firewall foundation, Spec Section 5.12).
```rust
pub struct SecurityInvariant {
    pub id: SecurityInvariantId,
    pub application_id: ApplicationId,
    pub name: String,
    pub description: String,
    pub predicate: InvariantPredicate,          // TenantIsolation | RequiredPrecedingOp | SensitiveOpRateBound | ...
    pub required_context: ContextRequirements,  // Which trusted Identity/Resource fields must be present
    pub mode: InvariantMode,                    // DetectOnly | Enforce(EnforceableProvenance, TrustedContextBinding)
    pub provenance: Provenance,
    pub created_at: Timestamp,
}
```
- **Invariants:** `InvariantMode::Enforce` is unconstructable unless (a) `EnforceableProvenance` is satisfied AND (b) `TrustedContextBinding` proves that all `required_context` fields are populated from a trusted source (`Instrumented` or cryptographically verified), never raw client-controlled headers (Spec Sections 1.2, 5.12).

#### 14. `IdentityContext`
Request-scoped principal and tenant context extracted only from verified/trusted channels.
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
- **Invariants:** Untrusted client headers cannot instantiate a trusted `IdentityContext`; `trust_source` is always recorded alongside `provenance` so downstream evaluators know whether identity-based rate limits or invariants may fire.

#### 15. `ResourceContext`
Request-scoped target resource classification and ownership metadata.
```rust
pub struct ResourceContext {
    pub resource_type: String,
    pub resource_id: Option<String>,
    pub owner_tenant_id: Option<String>,
    pub owner_principal_id: Option<String>,
    pub sensitivity: ResourceSensitivity,       // Public | Internal | Confidential | Restricted
    pub correlation_id: Option<String>,
    pub trust_source: ContextTrustSource,
    pub provenance: Provenance,
}
```
- **Invariants:** `owner_tenant_id` / `owner_principal_id` may participate in hard `SecurityInvariant` enforcement only when `trust_source` is `InstrumentedSdk` or cryptographically verified (never inferred from URL path parsing alone).

#### 16. `AuditRecord`
Immutable, append-only record of all administrative, configuration, policy, and approval actions.
```rust
pub struct AuditRecord {
    pub id: AuditRecordId,
    pub timestamp: Timestamp,
    pub actor: ActorRef,                        // CliOperator | ApiPrincipal | SystemSupervisor | IntelligenceAdapter
    pub action: AuditAction,                    // PolicyProposed | PolicyApproved | SnapshotPublished | RollbackExecuted | ...
    pub target_kind: AuditTargetKind,
    pub target_id: String,
    pub scope: Option<PolicyScope>,
    pub reason: Option<String>,
    pub before_digest: Option<Sha256Digest>,
    pub after_digest: Option<Sha256Digest>,
    pub validation_result: ValidationOutcome,
    pub deployment_result: Option<DeploymentOutcome>,
    pub metadata: BTreeMap<String, String>,     // Redacted source interface / correlation metadata
    pub prev_record_digest: Option<Sha256Digest>, // Optional tamper-evident hash chain
}
```
- **Invariants:** Strictly append-only (no update/delete API); secrets redacted prior to persistence; cannot be disabled by intelligence integrations or dynamic configuration (Spec Section 5.15).

### 3.4 Entity Relationships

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

### 3.5 Serialization & Persistence Boundary Rules

- **HTTP Management Boundary (`ossyra-admin`):** Uses explicit versioned transport DTOs (`v1::CreateRouteRequest`, `v1::PolicyResponse`) that validate wire inputs and map via `TryFrom` into `ossyra-domain` types, insulating domain invariants from API evolution.
- **SQLite Boundary (`ossyra-storage`):** Owns private `*Row` structs (`RouteRow`, `PolicyVersionRow`). Conversion `TryFrom<*Row> for DomainEntity` re-validates invariants on read so schema drift or manual DB tampering fails loudly rather than producing invalid runtime state.

---
