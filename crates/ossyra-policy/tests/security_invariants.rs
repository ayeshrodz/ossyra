use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use ossyra_domain::{
    ActorRef, AdvisoryAction, Application, ApplicationId, ApprovalRecord, AuditRecordId,
    CircuitBreakerConfig, ConfigOrigin, ConnectionPoolLimits, ForwardedHeaderPolicy,
    ForwardedHeaderStrategy, HardEnforcementActionSpec, HeaderPolicy, HealthCheckConfig,
    HostPattern, HttpMethod, IpCidr, ListenerId, ListenerLimits, ListenerRuntimePolicy,
    ListenerTimeouts, LoadBalancingStrategy, NormalizedPath, PathMatcher, PathRewrite,
    PolicyActionSpec, PolicyCondition, PolicyLifecycleState, PolicyRuntimeFailureMode, PolicyScope,
    PolicyVersion, PolicyVersionId, Provenance, RateLimitKey, RateLimitOverflowPolicy,
    ResourceSensitivity, RetryPolicy, RiskClass, Route, RouteId, SecurityEventCategory,
    SecurityPolicy, SecurityPolicyId, Severity, Sha256Digest, Timestamp, TrustedProxy,
    TrustedProxyId, Upstream, UpstreamHost, UpstreamId, UpstreamResponseLimits, UpstreamScheme,
    UpstreamTarget, UpstreamTimeouts,
};
use ossyra_policy::{
    CompiledRouter, CompiledTrustedProxyMap, EvaluationDecision, EvaluationRequest,
    PolicyLifecycleError, ProvenanceError, RouteLookupResult, SnapshotCompileError,
    SnapshotCompileInput, SnapshotCompiler, SnapshotPublisher, SnapshotRollbackError,
    TransitionContext, TrustedProxyCompileError, detect_same_scope_conflicts, evaluate,
    validate_policy_for_scope, validate_transition,
};

fn ts(secs: i64) -> Timestamp {
    Timestamp::from_epoch_millis(secs * 1_000)
}

fn make_upstream(name: &str) -> Upstream {
    Upstream {
        id: UpstreamId::new(),
        name: name.to_owned(),
        targets: vec![UpstreamTarget {
            host: UpstreamHost::LiteralIp(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            port: 8080,
            scheme: UpstreamScheme::Http,
            tls_server_name: None,
            weight: 1,
        }],
        allow_private_dns_targets: false,
        load_balancing: LoadBalancingStrategy::RoundRobin,
        health_check: HealthCheckConfig::default(),
        circuit_breaker: CircuitBreakerConfig::default(),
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

fn make_app(slug: &str, hosts: &[&str], default_upstream_id: Option<UpstreamId>) -> Application {
    Application {
        id: ApplicationId::new(),
        slug: slug.to_owned(),
        display_name: slug.to_owned(),
        description: None,
        hosts: hosts
            .iter()
            .map(|h| HostPattern::parse(h).unwrap())
            .collect(),
        default_upstream_id,
        metadata: BTreeMap::new(),
        origin: ConfigOrigin::StaticFile {
            source_path: "ossyra.toml".to_owned(),
        },
        provenance: Provenance::Declared,
        created_at: ts(100),
        updated_at: ts(100),
    }
}

fn make_route(
    app_id: ApplicationId,
    upstream_id: UpstreamId,
    hosts: &[&str],
    matcher: PathMatcher,
    methods: &[HttpMethod],
) -> Route {
    Route {
        id: RouteId::new(),
        application_id: app_id,
        name: "route".to_owned(),
        hosts: hosts
            .iter()
            .map(|h| HostPattern::parse(h).unwrap())
            .collect(),
        path_matcher: matcher,
        methods: methods.iter().cloned().collect(),
        upstream_id,
        path_rewrite: None,
        allow_encoded_slashes: false,
        header_policy: HeaderPolicy::default(),
        timeouts: None,
        retry_policy: RetryPolicy::default(),
        sensitivity: ResourceSensitivity::Standard,
        origin: ConfigOrigin::StaticFile {
            source_path: "ossyra.toml".to_owned(),
        },
        provenance: Provenance::Declared,
        enabled: true,
    }
}

fn make_policy(
    scope: PolicyScope,
    priority: i32,
    state: PolicyLifecycleState,
    provenance: Provenance,
    action: PolicyActionSpec,
    conditions: Vec<PolicyCondition>,
    approval: Option<ApprovalRecord>,
) -> (SecurityPolicy, PolicyVersion) {
    let policy_id = SecurityPolicyId::new();
    let version_id = PolicyVersionId::new();
    let policy = SecurityPolicy {
        id: policy_id,
        name: "test-policy".to_owned(),
        rationale: "test".to_owned(),
        scope,
        active_version_id: (state == PolicyLifecycleState::Active).then_some(version_id),
        canary_version_id: (state == PolicyLifecycleState::Canary).then_some(version_id),
        last_known_good_version_id: None,
        risk_class: RiskClass::Medium,
        runtime_failure_mode: PolicyRuntimeFailureMode::FailClosed,
        created_at: ts(100),
        updated_at: ts(100),
    };
    let version = PolicyVersion {
        id: version_id,
        policy_id,
        version: 1,
        schema_version: 1,
        lifecycle_state: state,
        conditions,
        action_spec: action,
        priority,
        effective_from: None,
        expires_at: None,
        provenance,
        evidence: Vec::new(),
        proposed_by: ActorRef::new("operator", "alice"),
        approval,
        simulation_report_id: None,
        content_digest: Sha256Digest::compute("ossyra.policy.v1", b"test"),
        created_at: ts(100),
    };
    (policy, version)
}

fn valid_approval() -> ApprovalRecord {
    ApprovalRecord {
        approved_by: ActorRef::new("operator", "alice"),
        approval_audit_id: AuditRecordId::new(),
        approved_at: ts(105),
        rationale: "reviewed simulation report".to_owned(),
    }
}

#[test]
fn inferred_and_imported_cannot_compile_to_enforcement_without_audited_approval() {
    let up = make_upstream("backend");
    for prov in [Provenance::Inferred, Provenance::Imported] {
        let (pol, ver) = make_policy(
            PolicyScope::Global,
            10,
            PolicyLifecycleState::Active,
            prov,
            PolicyActionSpec::Enforce(HardEnforcementActionSpec::Deny {
                status_code: 403,
                reason_code: "blocked".to_owned(),
                pinned_emergency: false,
            }),
            vec![],
            None,
        );
        let err = SnapshotCompiler::compile(
            SnapshotCompileInput {
                upstreams: vec![up.clone()],
                policies: vec![(pol, ver)],
                ..Default::default()
            },
            1,
            ts(200),
        )
        .expect_err("unapproved Inferred/Imported must fail compilation");

        assert!(matches!(
            err,
            SnapshotCompileError::Policy(PolicyLifecycleError::Provenance(
                ProvenanceError::ApprovalRequired { provenance }
            )) if provenance == prov
        ));
    }

    // With an audited human ApprovalRecord, compilation succeeds.
    let (pol, ver) = make_policy(
        PolicyScope::Global,
        10,
        PolicyLifecycleState::Active,
        Provenance::Inferred,
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::Deny {
            status_code: 403,
            reason_code: "blocked".to_owned(),
            pinned_emergency: false,
        }),
        vec![],
        Some(valid_approval()),
    );
    assert!(
        SnapshotCompiler::compile(
            SnapshotCompileInput {
                upstreams: vec![up],
                policies: vec![(pol, ver)],
                ..Default::default()
            },
            1,
            ts(200),
        )
        .is_ok()
    );
}

#[test]
fn lifecycle_transitions_and_scope_constraints_enforced() {
    let approval = valid_approval();

    // Valid low-risk Declared automation envelope Simulating -> Canary.
    let ctx_auto = TransitionContext {
        risk_class: RiskClass::Low,
        provenance: Provenance::Declared,
        approval: None,
        automation_envelope_matched: true,
        confirm_direct_activation: false,
    };
    assert!(
        validate_transition(
            PolicyLifecycleState::Simulating,
            PolicyLifecycleState::Canary,
            &ctx_auto,
        )
        .is_ok()
    );

    // Inferred & Imported can NEVER bypass AwaitingApproval via AutomationEnvelope.
    for prov in [Provenance::Inferred, Provenance::Imported] {
        let ctx_bad = TransitionContext {
            risk_class: RiskClass::Low,
            provenance: prov,
            approval: None,
            automation_envelope_matched: true,
            confirm_direct_activation: false,
        };
        assert!(matches!(
            validate_transition(
                PolicyLifecycleState::Simulating,
                PolicyLifecycleState::Canary,
                &ctx_bad,
            ),
            Err(PolicyLifecycleError::AutomationEnvelopeNotPermitted { .. })
        ));
    }

    // AwaitingApproval -> Canary requires ApprovalRecord.
    let ctx_no_approval = TransitionContext {
        risk_class: RiskClass::High,
        provenance: Provenance::Declared,
        approval: None,
        automation_envelope_matched: false,
        confirm_direct_activation: false,
    };
    assert!(
        validate_transition(
            PolicyLifecycleState::AwaitingApproval,
            PolicyLifecycleState::Canary,
            &ctx_no_approval,
        )
        .is_err()
    );

    let ctx_approved = TransitionContext {
        risk_class: RiskClass::High,
        provenance: Provenance::Declared,
        approval: Some(&approval),
        automation_envelope_matched: false,
        confirm_direct_activation: false,
    };
    assert!(
        validate_transition(
            PolicyLifecycleState::AwaitingApproval,
            PolicyLifecycleState::Canary,
            &ctx_approved,
        )
        .is_ok()
    );

    // RerouteToPool rejected at Global scope, and rejected for unknown UpstreamId.
    let known_up = UpstreamId::new();
    let unknown_up = UpstreamId::new();
    let known_set = BTreeSet::from([known_up]);

    let (global_reroute_pol, global_reroute_ver) = make_policy(
        PolicyScope::Global,
        10,
        PolicyLifecycleState::Validating,
        Provenance::Declared,
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::RerouteToPool {
            target_upstream_id: known_up,
        }),
        vec![],
        None,
    );
    assert!(matches!(
        validate_policy_for_scope(&global_reroute_pol, &global_reroute_ver, &known_set),
        Err(PolicyLifecycleError::RerouteForbiddenAtGlobalScope { .. })
    ));

    let (unknown_reroute_pol, unknown_reroute_ver) = make_policy(
        PolicyScope::Route(RouteId::new()),
        10,
        PolicyLifecycleState::Validating,
        Provenance::Declared,
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::RerouteToPool {
            target_upstream_id: unknown_up,
        }),
        vec![],
        None,
    );
    assert!(matches!(
        validate_policy_for_scope(&unknown_reroute_pol, &unknown_reroute_ver, &known_set),
        Err(PolicyLifecycleError::UnknownRerouteUpstream { .. })
    ));
}

#[test]
fn same_scope_contradictory_terminal_policies_at_equal_priority_are_rejected() {
    let route_id = RouteId::new();
    let (_, v_allow) = make_policy(
        PolicyScope::Route(route_id),
        50,
        PolicyLifecycleState::Active,
        Provenance::Declared,
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::Allow),
        vec![PolicyCondition::MethodIn(vec![HttpMethod::Get])],
        None,
    );
    let (_, v_deny) = make_policy(
        PolicyScope::Route(route_id),
        50,
        PolicyLifecycleState::Active,
        Provenance::Declared,
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::Deny {
            status_code: 403,
            reason_code: "no".to_owned(),
            pinned_emergency: false,
        }),
        vec![PolicyCondition::MethodIn(vec![
            HttpMethod::Get,
            HttpMethod::Post,
        ])],
        None,
    );

    assert!(
        detect_same_scope_conflicts(&[
            (PolicyScope::Route(route_id), &v_allow),
            (PolicyScope::Route(route_id), &v_deny),
        ])
        .is_err()
    );

    // Disjoint HTTP methods on same scope & priority do NOT conflict.
    let (_, v_post_deny) = make_policy(
        PolicyScope::Route(route_id),
        50,
        PolicyLifecycleState::Active,
        Provenance::Declared,
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::Deny {
            status_code: 403,
            reason_code: "no-post".to_owned(),
            pinned_emergency: false,
        }),
        vec![PolicyCondition::MethodIn(vec![HttpMethod::Post])],
        None,
    );
    assert!(
        detect_same_scope_conflicts(&[
            (PolicyScope::Route(route_id), &v_allow),
            (PolicyScope::Route(route_id), &v_post_deny),
        ])
        .is_ok()
    );
}

#[test]
fn router_enforces_strict_virtual_host_isolation_and_405_vs_404() {
    let up = make_upstream("api");
    let up_set = BTreeSet::from([up.id]);

    let exact_app = make_app("exact", &["api.example.com"], Some(up.id));
    let wild_app = make_app("wild", &["*.example.com"], Some(up.id));

    let r_exact = make_route(
        exact_app.id,
        up.id,
        &[],
        PathMatcher::Exact(NormalizedPath::parse("/v1/health").unwrap()),
        &[HttpMethod::Get],
    );
    let r_wild = make_route(
        wild_app.id,
        up.id,
        &[],
        PathMatcher::Prefix(NormalizedPath::parse("/").unwrap()),
        &[HttpMethod::Get],
    );

    let router = CompiledRouter::compile(
        &[exact_app, wild_app],
        &[r_exact.clone(), r_wild.clone()],
        &up_set,
    )
    .expect("compile router");

    // Exact host + exact path + allowed method -> Matched exact route.
    let hit = router.match_request(
        "API.Example.COM",
        &NormalizedPath::parse("/v1/health").unwrap(),
        &HttpMethod::Get,
    );
    assert!(matches!(hit, RouteLookupResult::Matched(m) if m.route_id == r_exact.id));

    // Exact host + exact path + disallowed method -> 405 Method Not Allowed.
    let mna = router.match_request(
        "api.example.com",
        &NormalizedPath::parse("/v1/health").unwrap(),
        &HttpMethod::Post,
    );
    assert_eq!(
        mna,
        RouteLookupResult::MethodNotAllowed {
            allowed_methods: vec![HttpMethod::Get]
        }
    );

    // STRICT VHOST ISOLATION: exact host matched, path /other does NOT exist on api.example.com ->
    // MUST return 404 NotFound and NEVER fall back to *.example.com!
    let miss = router.match_request(
        "api.example.com",
        &NormalizedPath::parse("/other").unwrap(),
        &HttpMethod::Get,
    );
    assert_eq!(miss, RouteLookupResult::NotFound);

    // Unlisted subdomain falls into *.example.com.
    let wild_hit = router.match_request(
        "blog.example.com",
        &NormalizedPath::parse("/other").unwrap(),
        &HttpMethod::Get,
    );
    assert!(matches!(wild_hit, RouteLookupResult::Matched(m) if m.route_id == r_wild.id));
}

#[test]
fn trusted_proxy_map_blocks_untrusted_spoofing_and_extracts_right_to_left() {
    let listener_id = ListenerId::new();
    let proxy_id = TrustedProxyId::new();
    let listener = ListenerRuntimePolicy {
        listener_id,
        tls: None,
        limits: ListenerLimits::default(),
        timeouts: ListenerTimeouts::default(),
        forwarded_header_policy: ForwardedHeaderPolicy {
            header_strategy: ForwardedHeaderStrategy::XForwardedFor,
            max_hops: 2,
            strip_untrusted_forwarded_headers: true,
        },
        trusted_proxy_ids: vec![proxy_id],
    };
    let proxy = TrustedProxy {
        id: proxy_id,
        name: "edge-lb".to_owned(),
        cidrs: vec![IpCidr::v4(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap()],
        source_path: "ossyra.toml".to_owned(),
    };

    let map = CompiledTrustedProxyMap::compile(&[listener], &[proxy]).expect("compile proxy map");

    // Untrusted peer cannot spoof XFF.
    let spoofed = map.extract_client_ip(
        listener_id,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        &["203.0.113.5"],
    );
    assert_eq!(
        spoofed.client_ip,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))
    );
    assert!(!spoofed.trusted_proxy_matched);
    assert!(spoofed.strip_forwarded_headers);

    // Trusted proxy chain: client 203.0.113.5 -> internal proxy 10.1.2.3 -> peer 10.0.0.1.
    let real = map.extract_client_ip(
        listener_id,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        &["192.0.2.99, 203.0.113.5, 10.1.2.3"],
    );
    assert_eq!(real.client_ip, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)));
    assert!(real.trusted_proxy_matched);
}

#[test]
fn snapshot_publisher_monotonic_generation_across_publish_and_rollback() {
    let up = make_upstream("svc");
    let s1 = SnapshotCompiler::compile(
        SnapshotCompileInput {
            upstreams: vec![up.clone()],
            is_canary: false,
            ..Default::default()
        },
        1,
        ts(100),
    )
    .unwrap();
    let s1_id = s1.metadata.snapshot_id;

    let publisher = SnapshotPublisher::new(s1, 4);
    let reader = publisher.reader();
    assert_eq!(reader.load().metadata.generation, 1);

    // Publish canary (generation 2).
    let s2_canary = SnapshotCompiler::compile(
        SnapshotCompileInput {
            upstreams: vec![up.clone()],
            is_canary: true,
            ..Default::default()
        },
        0,
        ts(200),
    )
    .unwrap();
    let s2_id = s2_canary.metadata.snapshot_id;
    let published_canary = publisher.publish(s2_canary);
    assert_eq!(published_canary.metadata.generation, 2);
    assert_eq!(reader.load().metadata.generation, 2);

    // Cannot emergency-rollback to a canary snapshot.
    assert!(matches!(
        publisher.emergency_rollback_to_snapshot(s2_id),
        Err(SnapshotRollbackError::CannotRollbackToCanary(_))
    ));

    // Roll back to s1 -> generation MUST strictly increase to 3 (never go backward!).
    let rolled = publisher
        .emergency_rollback_to_snapshot(s1_id)
        .expect("rollback to non-canary LKG");
    assert_eq!(rolled.metadata.generation, 3);
    assert_eq!(reader.load().metadata.generation, 3);
    assert!(!rolled.metadata.is_canary);
}

#[test]
fn evaluator_enforces_pinned_emergency_non_override_and_non_bypassable_rate_limits() {
    let up_primary = make_upstream("primary");
    let up_quarantine = make_upstream("quarantine");
    let app = make_app("shop", &["shop.example.com"], Some(up_primary.id));
    let mut route = make_route(
        app.id,
        up_primary.id,
        &[],
        PathMatcher::Prefix(NormalizedPath::parse("/api").unwrap()),
        &[HttpMethod::Get],
    );
    route.path_rewrite = Some(PathRewrite {
        replace_prefix: NormalizedPath::parse("/v2").unwrap(),
    });

    // 1. Pinned emergency Global Deny beats Route Allow even if Route Allow has higher priority.
    let (pinned_pol, pinned_ver) = make_policy(
        PolicyScope::Global,
        10,
        PolicyLifecycleState::Active,
        Provenance::Declared,
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::Deny {
            status_code: 403,
            reason_code: "emergency-block".to_owned(),
            pinned_emergency: true,
        }),
        vec![PolicyCondition::HeaderEquals {
            name: "x-bad-actor".to_owned(),
            value: "1".to_owned(),
        }],
        None,
    );
    let (route_allow_pol, route_allow_ver) = make_policy(
        PolicyScope::Route(route.id),
        1_000,
        PolicyLifecycleState::Active,
        Provenance::Declared,
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::Allow),
        vec![],
        None,
    );
    let (global_rl_pol, global_rl_ver) = make_policy(
        PolicyScope::Global,
        5,
        PolicyLifecycleState::Active,
        Provenance::Declared,
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::RateLimit {
            limit: 100,
            window_secs: 60,
            burst: 20,
            key: RateLimitKey::default_client_ip(),
            max_tracked_keys: 10_000,
            overflow_policy: RateLimitOverflowPolicy::BoundedOverflowBucket,
        }),
        vec![],
        None,
    );
    let (route_rl_pol, route_rl_ver) = make_policy(
        PolicyScope::Route(route.id),
        5,
        PolicyLifecycleState::Active,
        Provenance::Declared,
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::RateLimit {
            limit: 10,
            window_secs: 60,
            burst: 5,
            key: RateLimitKey::Route,
            max_tracked_keys: 1_000,
            overflow_policy: RateLimitOverflowPolicy::BoundedOverflowBucket,
        }),
        vec![],
        None,
    );
    let (adv_pol, adv_ver) = make_policy(
        PolicyScope::Application(app.id),
        1,
        PolicyLifecycleState::Active,
        Provenance::Inferred,
        PolicyActionSpec::Advisory(AdvisoryAction::EmitSecurityEvent {
            category: SecurityEventCategory::PolicyViolation,
            severity: Severity::Low,
        }),
        vec![],
        None,
    );

    let snapshot = SnapshotCompiler::compile(
        SnapshotCompileInput {
            applications: vec![app.clone()],
            routes: vec![route.clone()],
            upstreams: vec![up_primary.clone(), up_quarantine.clone()],
            policies: vec![
                (pinned_pol.clone(), pinned_ver),
                (route_allow_pol, route_allow_ver),
                (global_rl_pol.clone(), global_rl_ver),
                (route_rl_pol.clone(), route_rl_ver),
                (adv_pol.clone(), adv_ver),
            ],
            ..Default::default()
        },
        1,
        ts(100),
    )
    .expect("compile snapshot");

    // Request matching pinned emergency header -> MUST Deny immediately (cannot be overridden by Route Allow).
    let path = NormalizedPath::parse("/api/orders").unwrap();
    let pinned_decision = evaluate(
        &snapshot,
        &EvaluationRequest {
            host: "shop.example.com",
            path: &path,
            query: None,
            method: &HttpMethod::Get,
            headers: &[("X-Bad-Actor", b"1")],
            now: ts(150),
        },
    );
    assert!(matches!(
        pinned_decision,
        EvaluationDecision::Deny {
            pinned_emergency: true,
            policy_id,
            ..
        } if policy_id == pinned_pol.id
    ));

    // Normal request -> Route Allow wins, STILL collects BOTH Global and Route RateLimits AND Application Advisory,
    // and applies validated path_rewrite (/api/orders -> /v2/orders)!
    let forward_decision = evaluate(
        &snapshot,
        &EvaluationRequest {
            host: "shop.example.com",
            path: &path,
            query: None,
            method: &HttpMethod::Get,
            headers: &[],
            now: ts(150),
        },
    );
    match forward_decision {
        EvaluationDecision::Forward {
            route_id,
            application_id,
            upstream_id,
            rewritten_path,
            rate_limits,
            advisories,
            body_inspection_rules,
            max_body_inspect_bytes,
        } => {
            assert_eq!(route_id, route.id);
            assert_eq!(application_id, app.id);
            assert_eq!(upstream_id, up_primary.id);
            assert_eq!(rewritten_path.as_str(), "/v2/orders");
            assert_eq!(rate_limits.len(), 2);
            assert!(
                rate_limits
                    .iter()
                    .any(|rl| rl.policy_id == global_rl_pol.id)
            );
            assert!(rate_limits.iter().any(|rl| rl.policy_id == route_rl_pol.id));
            assert_eq!(advisories.len(), 1);
            assert_eq!(advisories[0].policy_id, adv_pol.id);
            assert!(body_inspection_rules.is_empty());
            assert_eq!(max_body_inspect_bytes, 0);
        }
        other => panic!("expected Forward, got {other:?}"),
    }
}

#[test]
fn router_most_specific_wildcard_isolation_prefix_boundaries_and_duplicate_rejection() {
    let up = make_upstream("api");
    let up_set = BTreeSet::from([up.id]);

    let specific_wild = make_app("specific-wild", &["*.api.example.com"], Some(up.id));
    let broad_wild = make_app("broad-wild", &["*.example.com"], Some(up.id));

    let r_spec_short = make_route(
        specific_wild.id,
        up.id,
        &[],
        PathMatcher::Prefix(NormalizedPath::parse("/api").unwrap()),
        &[HttpMethod::Get],
    );
    let r_spec_long = make_route(
        specific_wild.id,
        up.id,
        &[],
        PathMatcher::Prefix(NormalizedPath::parse("/api/v1").unwrap()),
        &[HttpMethod::Get],
    );
    let r_broad = make_route(
        broad_wild.id,
        up.id,
        &[],
        PathMatcher::Prefix(NormalizedPath::parse("/").unwrap()),
        &[HttpMethod::Get],
    );

    let router = CompiledRouter::compile(
        &[specific_wild.clone(), broad_wild],
        &[r_spec_short.clone(), r_spec_long.clone(), r_broad],
        &up_set,
    )
    .expect("compile router");

    // Longest prefix wins within matched wildcard vhost.
    let hit_long = router.match_request(
        "eu.api.example.com",
        &NormalizedPath::parse("/api/v1/items").unwrap(),
        &HttpMethod::Get,
    );
    assert!(matches!(hit_long, RouteLookupResult::Matched(m) if m.route_id == r_spec_long.id));

    // Prefix boundary: /apiv2 must NOT match /api, AND must NOT fall back to *.example.com!
    let miss_boundary = router.match_request(
        "eu.api.example.com",
        &NormalizedPath::parse("/apiv2").unwrap(),
        &HttpMethod::Get,
    );
    assert_eq!(miss_boundary, RouteLookupResult::NotFound);

    // Duplicate (host, path_matcher, method) tuple must be rejected at compile time.
    let dup = make_route(
        specific_wild.id,
        up.id,
        &[],
        PathMatcher::Prefix(NormalizedPath::parse("/api").unwrap()),
        &[HttpMethod::Get],
    );
    assert!(CompiledRouter::compile(&[specific_wild], &[r_spec_short, dup], &up_set).is_err());
}

#[test]
fn stage4_deny_does_not_charge_app_or_route_rate_limits_and_scope_precedence_holds() {
    let up_primary = make_upstream("primary");
    let up_canary = make_upstream("canary");
    let app = make_app("app", &["app.example.com"], Some(up_primary.id));
    let route_denied = make_route(
        app.id,
        up_primary.id,
        &[],
        PathMatcher::Exact(NormalizedPath::parse("/admin").unwrap()),
        &[HttpMethod::Get],
    );
    let route_rerouted = make_route(
        app.id,
        up_primary.id,
        &[],
        PathMatcher::Exact(NormalizedPath::parse("/beta").unwrap()),
        &[HttpMethod::Get],
    );

    // Non-pinned Global Deny (can be overridden by Route Allow or RerouteToPool).
    let (global_deny_pol, global_deny_ver) = make_policy(
        PolicyScope::Global,
        10,
        PolicyLifecycleState::Active,
        Provenance::Declared,
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::Deny {
            status_code: 403,
            reason_code: "global-default-deny".to_owned(),
            pinned_emergency: false,
        }),
        vec![],
        None,
    );
    // Application Allow (overridden by Route Deny on /admin).
    let (app_allow_pol, app_allow_ver) = make_policy(
        PolicyScope::Application(app.id),
        10,
        PolicyLifecycleState::Active,
        Provenance::Declared,
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::Allow),
        vec![],
        None,
    );
    // Route Deny on /admin.
    let (route_deny_pol, route_deny_ver) = make_policy(
        PolicyScope::Route(route_denied.id),
        10,
        PolicyLifecycleState::Active,
        Provenance::Declared,
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::Deny {
            status_code: 403,
            reason_code: "admin-blocked".to_owned(),
            pinned_emergency: false,
        }),
        vec![],
        None,
    );
    // Route RateLimit on /admin (MUST NOT be charged when Route Deny fires).
    let (route_rl_pol, route_rl_ver) = make_policy(
        PolicyScope::Route(route_denied.id),
        10,
        PolicyLifecycleState::Active,
        Provenance::Declared,
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::RateLimit {
            limit: 5,
            window_secs: 60,
            burst: 2,
            key: RateLimitKey::Route,
            max_tracked_keys: 100,
            overflow_policy: RateLimitOverflowPolicy::BoundedOverflowBucket,
        }),
        vec![],
        None,
    );
    // Route RerouteToPool on /beta (overrides non-pinned Global Deny and selects up_canary).
    let (reroute_pol, reroute_ver) = make_policy(
        PolicyScope::Route(route_rerouted.id),
        10,
        PolicyLifecycleState::Active,
        Provenance::Declared,
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::RerouteToPool {
            target_upstream_id: up_canary.id,
        }),
        vec![],
        None,
    );

    let snapshot = SnapshotCompiler::compile(
        SnapshotCompileInput {
            applications: vec![app.clone()],
            routes: vec![route_denied.clone(), route_rerouted.clone()],
            upstreams: vec![up_primary.clone(), up_canary.clone()],
            policies: vec![
                (global_deny_pol, global_deny_ver),
                (app_allow_pol, app_allow_ver),
                (route_deny_pol.clone(), route_deny_ver),
                (route_rl_pol, route_rl_ver),
                (reroute_pol, reroute_ver),
            ],
            ..Default::default()
        },
        1,
        ts(100),
    )
    .expect("compile snapshot");

    // 1. /admin -> Route Deny overrides Application Allow, and rate_limits MUST be empty (no Route RL charged).
    let admin_path = NormalizedPath::parse("/admin").unwrap();
    let denied = evaluate(
        &snapshot,
        &EvaluationRequest {
            host: "app.example.com",
            path: &admin_path,
            query: None,
            method: &HttpMethod::Get,
            headers: &[],
            now: ts(150),
        },
    );
    match denied {
        EvaluationDecision::Deny {
            policy_id,
            rate_limits,
            pinned_emergency,
            ..
        } => {
            assert_eq!(policy_id, route_deny_pol.id);
            assert!(!pinned_emergency);
            assert!(
                rate_limits.is_empty(),
                "Stage 4 Deny must not charge App/Route RateLimit buckets"
            );
        }
        other => panic!("expected Deny, got {other:?}"),
    }

    // 2. /beta -> Route RerouteToPool overrides non-pinned Global Deny and targets up_canary.
    let beta_path = NormalizedPath::parse("/beta").unwrap();
    let rerouted = evaluate(
        &snapshot,
        &EvaluationRequest {
            host: "app.example.com",
            path: &beta_path,
            query: None,
            method: &HttpMethod::Get,
            headers: &[],
            now: ts(150),
        },
    );
    assert!(matches!(
        rerouted,
        EvaluationDecision::Forward { upstream_id, .. } if upstream_id == up_canary.id
    ));
}

#[test]
fn canary_publishes_never_evict_verified_lkg_snapshots() {
    let up = make_upstream("svc");
    let s1 = SnapshotCompiler::compile(
        SnapshotCompileInput {
            upstreams: vec![up.clone()],
            is_canary: false,
            ..Default::default()
        },
        1,
        ts(100),
    )
    .unwrap();
    let s1_id = s1.metadata.snapshot_id;
    let publisher = SnapshotPublisher::new(s1, 2);

    // Publish 5 canaries in a row with max_lkg_history = 2.
    for i in 0..5 {
        let canary = SnapshotCompiler::compile(
            SnapshotCompileInput {
                upstreams: vec![up.clone()],
                is_canary: true,
                ..Default::default()
            },
            0,
            ts(200 + i),
        )
        .unwrap();
        publisher.publish(canary);
    }

    assert_eq!(publisher.lkg_len(), 1);
    let rolled = publisher
        .rollback_to_latest_lkg()
        .expect("LKG must still be preserved after canary publishes");
    assert_eq!(rolled.metadata.snapshot_id, s1_id);
    assert_eq!(rolled.metadata.generation, 7);
}

#[test]
fn header_equals_contradictory_policies_at_equal_priority_conflict() {
    let route_id = RouteId::new();
    let (_, v_allow) = make_policy(
        PolicyScope::Route(route_id),
        50,
        PolicyLifecycleState::Active,
        Provenance::Declared,
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::Allow),
        vec![PolicyCondition::HeaderEquals {
            name: "x-role".to_owned(),
            value: "viewer".to_owned(),
        }],
        None,
    );
    let (_, v_deny) = make_policy(
        PolicyScope::Route(route_id),
        50,
        PolicyLifecycleState::Active,
        Provenance::Declared,
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::Deny {
            status_code: 403,
            reason_code: "blocked-role".to_owned(),
            pinned_emergency: false,
        }),
        vec![PolicyCondition::HeaderEquals {
            name: "x-role".to_owned(),
            value: "banned".to_owned(),
        }],
        None,
    );

    // Repeated HTTP headers can carry both x-role: viewer and x-role: banned on the same request.
    assert!(
        detect_same_scope_conflicts(&[
            (PolicyScope::Route(route_id), &v_allow),
            (PolicyScope::Route(route_id), &v_deny),
        ])
        .is_err(),
        "contradictory equal-priority HeaderEquals policies must fail with PolicyConflictError"
    );
}

#[test]
fn router_canonicalizes_non_root_prefix_trailing_slash_for_duplicates_and_methods() {
    let up = make_upstream("api");
    let up_set = BTreeSet::from([up.id]);
    let app = make_app("api", &["api.example.com"], Some(up.id));

    // Duplicate detection: Prefix("/api") and Prefix("/api/") with same host & method MUST conflict.
    let r_no_slash = make_route(
        app.id,
        up.id,
        &[],
        PathMatcher::Prefix(NormalizedPath::parse("/api").unwrap()),
        &[HttpMethod::Get],
    );
    let r_with_slash = make_route(
        app.id,
        up.id,
        &[],
        PathMatcher::Prefix(NormalizedPath::parse("/api/").unwrap()),
        &[HttpMethod::Get],
    );
    assert!(
        CompiledRouter::compile(
            std::slice::from_ref(&app),
            &[r_no_slash.clone(), r_with_slash],
            &up_set
        )
        .is_err(),
        "Prefix('/api') and Prefix('/api/') on same host & method must be rejected as DuplicateRoute"
    );

    // Distinct methods on Prefix("/api") (GET) and Prefix("/api/") (POST) must NOT cause false 405
    // when matching GET /api/items (both share the same canonical prefix length).
    let r_post_slash = make_route(
        app.id,
        up.id,
        &[],
        PathMatcher::Prefix(NormalizedPath::parse("/api/").unwrap()),
        &[HttpMethod::Post],
    );
    let router =
        CompiledRouter::compile(&[app], &[r_no_slash.clone(), r_post_slash.clone()], &up_set)
            .expect("distinct methods on /api and /api/ should compile");

    let get_hit = router.match_request(
        "api.example.com",
        &NormalizedPath::parse("/api/items").unwrap(),
        &HttpMethod::Get,
    );
    assert!(
        matches!(get_hit, RouteLookupResult::Matched(m) if m.route_id == r_no_slash.id),
        "GET /api/items must match GET /api route instead of returning false 405"
    );

    let post_hit = router.match_request(
        "api.example.com",
        &NormalizedPath::parse("/api/items").unwrap(),
        &HttpMethod::Post,
    );
    assert!(matches!(post_hit, RouteLookupResult::Matched(m) if m.route_id == r_post_slash.id));
}

#[test]
fn snapshot_digest_includes_listeners_and_trusted_proxies_and_rejects_canary_in_non_canary() {
    let up = make_upstream("svc");
    let listener_id = ListenerId::new();
    let proxy_id = TrustedProxyId::new();
    let listener = ListenerRuntimePolicy {
        listener_id,
        tls: None,
        limits: ListenerLimits::default(),
        timeouts: ListenerTimeouts::default(),
        forwarded_header_policy: ForwardedHeaderPolicy::default(),
        trusted_proxy_ids: vec![proxy_id],
    };
    let proxy_a = TrustedProxy {
        id: proxy_id,
        name: "edge".to_owned(),
        cidrs: vec![IpCidr::v4(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap()],
        source_path: "ossyra.toml".to_owned(),
    };
    let proxy_b = TrustedProxy {
        id: proxy_id,
        name: "edge".to_owned(),
        cidrs: vec![IpCidr::v4(Ipv4Addr::new(172, 16, 0, 0), 12).unwrap()],
        source_path: "ossyra.toml".to_owned(),
    };

    let snap_a = SnapshotCompiler::compile(
        SnapshotCompileInput {
            listeners: vec![listener.clone()],
            trusted_proxies: vec![proxy_a],
            upstreams: vec![up.clone()],
            ..Default::default()
        },
        1,
        ts(100),
    )
    .unwrap();
    let snap_b = SnapshotCompiler::compile(
        SnapshotCompileInput {
            listeners: vec![listener],
            trusted_proxies: vec![proxy_b],
            upstreams: vec![up.clone()],
            ..Default::default()
        },
        1,
        ts(100),
    )
    .unwrap();
    assert_ne!(
        snap_a.metadata.digest, snap_b.metadata.digest,
        "snapshot digest must reflect changes to listeners and trusted_proxies"
    );

    // Reject PolicyLifecycleState::Canary version when input.is_canary == false.
    let (canary_pol, canary_ver) = make_policy(
        PolicyScope::Global,
        10,
        PolicyLifecycleState::Canary,
        Provenance::Declared,
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::Allow),
        vec![],
        None,
    );
    assert!(
        SnapshotCompiler::compile(
            SnapshotCompileInput {
                upstreams: vec![up],
                policies: vec![(canary_pol, canary_ver)],
                is_canary: false,
                ..Default::default()
            },
            1,
            ts(100),
        )
        .is_err(),
        "non-canary snapshot must reject Canary policy versions"
    );
}

#[test]
fn snapshot_publisher_lkg_rollback_works_with_history_1_and_never_rolls_forward() {
    let up = make_upstream("svc");
    let s1 = SnapshotCompiler::compile(
        SnapshotCompileInput {
            upstreams: vec![up.clone()],
            is_canary: false,
            ..Default::default()
        },
        1,
        ts(100),
    )
    .unwrap();
    let s1_id = s1.metadata.snapshot_id;

    let s2 = SnapshotCompiler::compile(
        SnapshotCompileInput {
            upstreams: vec![up],
            is_canary: false,
            ..Default::default()
        },
        2,
        ts(200),
    )
    .unwrap();

    // With max_lkg_history = 1, publishing s2 must still allow rolling back to s1.
    let publisher = SnapshotPublisher::new(s1, 1);
    publisher.publish(s2);

    let rolled = publisher
        .rollback_to_latest_lkg()
        .expect("max_lkg_history=1 must allow rolling back from s2 to s1");
    assert_eq!(rolled.metadata.snapshot_id, s1_id);
    assert_eq!(rolled.metadata.generation, 3);

    // Calling rollback_to_latest_lkg() a second time MUST NOT roll forward back to failed s2.
    assert!(matches!(
        publisher.rollback_to_latest_lkg(),
        Err(SnapshotRollbackError::NoLkgAvailable)
    ));
}

#[test]
fn provenance_allowlists_only_explicit_human_actor_kinds_for_inferred_and_imported() {
    let up = make_upstream("svc");
    for disallowed_kind in ["service", "agent", "ai", "automation", "system", "bot"] {
        let approval = ApprovalRecord {
            approved_by: ActorRef::new(disallowed_kind, "worker-1"),
            approval_audit_id: AuditRecordId::new(),
            approved_at: ts(105),
            rationale: "attempting promotion".to_owned(),
        };
        let (pol, ver) = make_policy(
            PolicyScope::Global,
            10,
            PolicyLifecycleState::Active,
            Provenance::Inferred,
            PolicyActionSpec::Enforce(HardEnforcementActionSpec::Deny {
                status_code: 403,
                reason_code: "blocked".to_owned(),
                pinned_emergency: false,
            }),
            vec![],
            Some(approval),
        );
        assert!(
            SnapshotCompiler::compile(
                SnapshotCompileInput {
                    upstreams: vec![up.clone()],
                    policies: vec![(pol, ver)],
                    ..Default::default()
                },
                1,
                ts(200),
            )
            .is_err(),
            "actor kind '{disallowed_kind}' must NOT be allowed to promote Inferred policies"
        );
    }

    for allowed_kind in ["operator", "human", "admin"] {
        let approval = ApprovalRecord {
            approved_by: ActorRef::new(allowed_kind, "alice"),
            approval_audit_id: AuditRecordId::new(),
            approved_at: ts(105),
            rationale: "human reviewed".to_owned(),
        };
        let (pol, ver) = make_policy(
            PolicyScope::Global,
            10,
            PolicyLifecycleState::Active,
            Provenance::Imported,
            PolicyActionSpec::Enforce(HardEnforcementActionSpec::Deny {
                status_code: 403,
                reason_code: "blocked".to_owned(),
                pinned_emergency: false,
            }),
            vec![],
            Some(approval),
        );
        assert!(
            SnapshotCompiler::compile(
                SnapshotCompileInput {
                    upstreams: vec![up.clone()],
                    policies: vec![(pol, ver)],
                    ..Default::default()
                },
                1,
                ts(200),
            )
            .is_ok(),
            "actor kind '{allowed_kind}' must be allowed to promote Imported policies"
        );
    }
}

#[test]
fn trusted_proxy_halts_fail_closed_on_malformed_or_unknown_forwarded_hops() {
    let listener_xff_id = ListenerId::new();
    let listener_rfc_id = ListenerId::new();
    let proxy_id = TrustedProxyId::new();

    let listener_xff = ListenerRuntimePolicy {
        listener_id: listener_xff_id,
        tls: None,
        limits: ListenerLimits::default(),
        timeouts: ListenerTimeouts::default(),
        forwarded_header_policy: ForwardedHeaderPolicy {
            header_strategy: ForwardedHeaderStrategy::XForwardedFor,
            max_hops: 3,
            strip_untrusted_forwarded_headers: true,
        },
        trusted_proxy_ids: vec![proxy_id],
    };
    let listener_rfc = ListenerRuntimePolicy {
        listener_id: listener_rfc_id,
        tls: None,
        limits: ListenerLimits::default(),
        timeouts: ListenerTimeouts::default(),
        forwarded_header_policy: ForwardedHeaderPolicy {
            header_strategy: ForwardedHeaderStrategy::Rfc7239Forwarded,
            max_hops: 3,
            strip_untrusted_forwarded_headers: true,
        },
        trusted_proxy_ids: vec![proxy_id],
    };
    let proxy = TrustedProxy {
        id: proxy_id,
        name: "edge-lb".to_owned(),
        cidrs: vec![IpCidr::v4(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap()],
        source_path: "ossyra.toml".to_owned(),
    };

    let map = CompiledTrustedProxyMap::compile(&[listener_xff, listener_rfc], &[proxy])
        .expect("compile proxy map");
    let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));

    // Spoofed XFF with invalid rightmost hop must fail closed to peer IP (not skip to 203.0.113.5).
    let res_xff = map.extract_client_ip(listener_xff_id, peer, &["203.0.113.5, garbage"]);
    assert_eq!(res_xff.client_ip, peer);

    // Spoofed RFC 7239 with for=unknown rightmost hop must fail closed to peer IP.
    let res_rfc_unknown =
        map.extract_client_ip(listener_rfc_id, peer, &["for=203.0.113.5, for=unknown"]);
    assert_eq!(res_rfc_unknown.client_ip, peer);

    // Bracketed IPv4 and trailing garbage after IPv6 bracket must be rejected (fail closed to peer).
    let res_rfc_v4_bracket = map.extract_client_ip(
        listener_rfc_id,
        peer,
        &["for=203.0.113.5, for=\"[1.2.3.4]\""],
    );
    assert_eq!(res_rfc_v4_bracket.client_ip, peer);

    let res_rfc_v6_garbage = map.extract_client_ip(
        listener_rfc_id,
        peer,
        &["for=203.0.113.5, for=\"[2001:db8::1]garbage\""],
    );
    assert_eq!(res_rfc_v6_garbage.client_ip, peer);
}

#[test]
fn evaluator_rejects_encoded_slash_when_route_disallows_it_without_path_rewrite() {
    let up = make_upstream("svc");
    let app = make_app("app", &["app.example.com"], Some(up.id));
    let route = make_route(
        app.id,
        up.id,
        &[],
        PathMatcher::Prefix(NormalizedPath::parse("/items").unwrap()),
        &[HttpMethod::Get],
    );
    let snapshot = SnapshotCompiler::compile(
        SnapshotCompileInput {
            applications: vec![app],
            routes: vec![route],
            upstreams: vec![up],
            ..Default::default()
        },
        1,
        ts(100),
    )
    .unwrap();

    let encoded_path = NormalizedPath::parse_with_encoded_slash_opt_in("/items/a%2Fb").unwrap();
    let decision = evaluate(
        &snapshot,
        &EvaluationRequest {
            host: "app.example.com",
            path: &encoded_path,
            query: None,
            method: &HttpMethod::Get,
            headers: &[],
            now: ts(150),
        },
    );
    assert!(matches!(
        decision,
        EvaluationDecision::InvalidRewrittenPath { .. }
    ));
}

#[test]
fn trusted_proxy_compile_rejects_empty_cidrs_unknown_id_and_overly_broad_cidrs() {
    let listener_id = ListenerId::new();
    let proxy_id = TrustedProxyId::new();
    let missing_id = TrustedProxyId::new();

    let base_listener = |ids: Vec<TrustedProxyId>| ListenerRuntimePolicy {
        listener_id,
        tls: None,
        limits: ListenerLimits::default(),
        timeouts: ListenerTimeouts::default(),
        forwarded_header_policy: ForwardedHeaderPolicy::default(),
        trusted_proxy_ids: ids,
    };

    // 1. Empty cidrs rejected.
    let empty_proxy = TrustedProxy {
        id: proxy_id,
        name: "empty".to_owned(),
        cidrs: vec![],
        source_path: "ossyra.toml".to_owned(),
    };
    assert!(matches!(
        CompiledTrustedProxyMap::compile(&[base_listener(vec![proxy_id])], &[empty_proxy]),
        Err(TrustedProxyCompileError::EmptyCidrs { proxy_id: id }) if id == proxy_id
    ));

    // 2. Unknown trusted_proxy_id rejected.
    let valid_proxy = TrustedProxy {
        id: proxy_id,
        name: "valid".to_owned(),
        cidrs: vec![IpCidr::v4(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap()],
        source_path: "ossyra.toml".to_owned(),
    };
    assert!(matches!(
        CompiledTrustedProxyMap::compile(
            &[base_listener(vec![missing_id])],
            std::slice::from_ref(&valid_proxy)
        ),
        Err(TrustedProxyCompileError::UnknownTrustedProxy {
            listener_id: lid,
            proxy_id: pid,
        }) if lid == listener_id && pid == missing_id
    ));

    // 3. Overly broad CIDRs (0.0.0.0/0, 0.0.0.0/1, ::/0) rejected — including via SnapshotCompiler.
    for broad in [
        IpCidr::v4(Ipv4Addr::UNSPECIFIED, 0).unwrap(),
        IpCidr::v4(Ipv4Addr::UNSPECIFIED, 1).unwrap(),
        IpCidr::v6(std::net::Ipv6Addr::UNSPECIFIED, 0).unwrap(),
    ] {
        let broad_proxy = TrustedProxy {
            id: proxy_id,
            name: "broad".to_owned(),
            cidrs: vec![broad],
            source_path: "ossyra.toml".to_owned(),
        };
        assert!(matches!(
            CompiledTrustedProxyMap::compile(
                &[base_listener(vec![proxy_id])],
                std::slice::from_ref(&broad_proxy)
            ),
            Err(TrustedProxyCompileError::OverlyBroadCidr { .. })
        ));
        assert!(matches!(
            SnapshotCompiler::compile(
                SnapshotCompileInput {
                    listeners: vec![base_listener(vec![proxy_id])],
                    trusted_proxies: vec![broad_proxy],
                    ..Default::default()
                },
                1,
                ts(100),
            ),
            Err(SnapshotCompileError::TrustedProxy(
                TrustedProxyCompileError::OverlyBroadCidr { .. }
            ))
        ));
    }
}

#[test]
fn inspection_policies_enforce_provenance_gating_metadata_and_deferred_body_rules() {
    use ossyra_domain::{InspectionMatcher, InspectionRule, InspectionTarget};
    use ossyra_policy::{BodyInspectionOutcome, evaluate_body_inspection_policies};

    let up = make_upstream("api");
    let app = make_app("api", &["api.example.com"], Some(up.id));
    let route = make_route(
        app.id,
        up.id,
        &[],
        PathMatcher::Prefix(NormalizedPath::parse("/").unwrap()),
        &[HttpMethod::Get, HttpMethod::Post],
    );

    // 1. Inferred/Imported inspection enforcement policies MUST still fail compile without approval.
    for prov in [Provenance::Inferred, Provenance::Imported] {
        let (unapproved_pol, unapproved_ver) = make_policy(
            PolicyScope::Route(route.id),
            50,
            PolicyLifecycleState::Active,
            prov,
            PolicyActionSpec::Enforce(HardEnforcementActionSpec::Deny {
                status_code: 403,
                reason_code: "inferred-inspect".to_owned(),
                pinned_emergency: false,
            }),
            vec![PolicyCondition::Inspect(InspectionRule {
                target: InspectionTarget::BoundedBodyPrefix {
                    max_inspect_bytes: 1024,
                },
                matcher: InspectionMatcher::ContainsAsciiCaseInsensitive("drop table".to_owned()),
            })],
            None,
        );
        let err = SnapshotCompiler::compile(
            SnapshotCompileInput {
                applications: vec![app.clone()],
                routes: vec![route.clone()],
                upstreams: vec![up.clone()],
                policies: vec![(unapproved_pol, unapproved_ver)],
                ..Default::default()
            },
            1,
            ts(100),
        )
        .expect_err("unapproved Inferred/Imported inspection policy must fail compile");
        assert!(matches!(
            err,
            SnapshotCompileError::Policy(PolicyLifecycleError::Provenance(
                ProvenanceError::ApprovalRequired { .. }
            ))
        ));
    }

    // 2. Advisory (ShadowEvaluate) + Enforced body inspection + metadata query inspection.
    let (query_pol, query_ver) = make_policy(
        PolicyScope::Global,
        100,
        PolicyLifecycleState::Active,
        Provenance::Declared,
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::Deny {
            status_code: 403,
            reason_code: "query-sqli".to_owned(),
            pinned_emergency: true,
        }),
        vec![PolicyCondition::Inspect(InspectionRule {
            target: InspectionTarget::QueryString,
            matcher: InspectionMatcher::ContainsAsciiCaseInsensitive("union+select".to_owned()),
        })],
        None,
    );
    let (body_deny_pol, body_deny_ver) = make_policy(
        PolicyScope::Route(route.id),
        50,
        PolicyLifecycleState::Active,
        Provenance::Declared,
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::Deny {
            status_code: 403,
            reason_code: "body-sqli".to_owned(),
            pinned_emergency: false,
        }),
        vec![
            PolicyCondition::MethodIn(vec![HttpMethod::Post]),
            PolicyCondition::Inspect(InspectionRule {
                target: InspectionTarget::BoundedBodyPrefix {
                    max_inspect_bytes: 2048,
                },
                matcher: InspectionMatcher::ContainsAsciiCaseInsensitive("drop table".to_owned()),
            }),
        ],
        None,
    );
    let (shadow_pol, shadow_ver) = make_policy(
        PolicyScope::Route(route.id),
        10,
        PolicyLifecycleState::Active,
        Provenance::Inferred,
        PolicyActionSpec::Advisory(AdvisoryAction::ShadowEvaluate {
            simulated_action: Box::new(HardEnforcementActionSpec::Deny {
                status_code: 403,
                reason_code: "shadow-hit".to_owned(),
                pinned_emergency: false,
            }),
        }),
        vec![PolicyCondition::Inspect(InspectionRule {
            target: InspectionTarget::BoundedBodyPrefix {
                max_inspect_bytes: 512,
            },
            matcher: InspectionMatcher::ContainsAsciiCaseInsensitive("audit-marker".to_owned()),
        })],
        None,
    );

    let snapshot = SnapshotCompiler::compile(
        SnapshotCompileInput {
            applications: vec![app],
            routes: vec![route],
            upstreams: vec![up],
            policies: vec![
                (query_pol.clone(), query_ver),
                (body_deny_pol.clone(), body_deny_ver),
                (shadow_pol.clone(), shadow_ver),
            ],
            ..Default::default()
        },
        1,
        ts(100),
    )
    .expect("compile snapshot with inspection policies");

    // Metadata query inspection denies immediately.
    let path = NormalizedPath::parse("/search").unwrap();
    let q_decision = evaluate(
        &snapshot,
        &EvaluationRequest {
            host: "api.example.com",
            path: &path,
            query: Some("q=1+UnIoN+SeLeCt+1"),
            method: &HttpMethod::Get,
            headers: &[],
            now: ts(150),
        },
    );
    assert!(matches!(
        q_decision,
        EvaluationDecision::Deny {
            status_code: 403,
            policy_id,
            ..
        } if policy_id == query_pol.id
    ));

    // POST request defers both body_deny_pol (2048) and shadow_pol (512) -> max 2048.
    let post_decision = evaluate(
        &snapshot,
        &EvaluationRequest {
            host: "api.example.com",
            path: &path,
            query: None,
            method: &HttpMethod::Post,
            headers: &[],
            now: ts(150),
        },
    );
    let EvaluationDecision::Forward {
        body_inspection_rules,
        max_body_inspect_bytes,
        ..
    } = post_decision
    else {
        panic!("expected Forward with deferred body inspection");
    };
    assert_eq!(body_inspection_rules.len(), 2);
    assert_eq!(max_body_inspect_bytes, 2048);

    // Malicious body prefix triggers Deny.
    let deny_outcome =
        evaluate_body_inspection_policies(&body_inspection_rules, b"payload DROP TABLE users");
    assert!(matches!(
        deny_outcome,
        BodyInspectionOutcome::Deny {
            status_code: 403,
            policy_id,
            ..
        } if policy_id == body_deny_pol.id
    ));

    // Advisory-only body prefix returns Allow with ShadowEvaluate advisory.
    let allow_outcome =
        evaluate_body_inspection_policies(&body_inspection_rules, b"benign audit-marker ok");
    match allow_outcome {
        BodyInspectionOutcome::Allow { advisories } => {
            assert_eq!(advisories.len(), 1);
            assert_eq!(advisories[0].0, shadow_pol.id);
        }
        other => panic!("expected Allow with advisory, got {other:?}"),
    }
}

#[test]
fn compound_boolean_ast_with_bounded_body_prefix_preserves_any_not_and_all() {
    use ossyra_domain::{InspectionMatcher, InspectionRule, InspectionTarget};
    use ossyra_policy::{BodyInspectionOutcome, evaluate_body_inspection_policies};

    let up = make_upstream("api");
    let app = make_app("api", &["api.example.com"], Some(up.id));
    let route = make_route(
        app.id,
        up.id,
        &[],
        PathMatcher::Prefix(NormalizedPath::parse("/").unwrap()),
        &[HttpMethod::Get, HttpMethod::Post],
    );

    let rule_a = PolicyCondition::Inspect(InspectionRule {
        target: InspectionTarget::BoundedBodyPrefix {
            max_inspect_bytes: 128,
        },
        matcher: InspectionMatcher::ContainsAsciiCaseInsensitive("bad_a".to_owned()),
    });
    let rule_b = PolicyCondition::Inspect(InspectionRule {
        target: InspectionTarget::BoundedBodyPrefix {
            max_inspect_bytes: 128,
        },
        matcher: InspectionMatcher::ContainsAsciiCaseInsensitive("bad_b".to_owned()),
    });

    // 1. Any([rule_a, rule_b]) -> must deny if EITHER matches (not AND).
    let (any_pol, any_ver) = make_policy(
        PolicyScope::Route(route.id),
        100,
        PolicyLifecycleState::Active,
        Provenance::Declared,
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::Deny {
            status_code: 403,
            reason_code: "any-hit".to_owned(),
            pinned_emergency: false,
        }),
        vec![PolicyCondition::Any(vec![rule_a.clone(), rule_b.clone()])],
        None,
    );

    // 2. All([MethodIn([POST]), rule_a]) -> MUST NOT match GET, MUST defer on POST.
    let (all_pol, all_ver) = make_policy(
        PolicyScope::Route(route.id),
        90,
        PolicyLifecycleState::Active,
        Provenance::Declared,
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::Deny {
            status_code: 403,
            reason_code: "all-post-hit".to_owned(),
            pinned_emergency: false,
        }),
        vec![PolicyCondition::All(vec![
            PolicyCondition::MethodIn(vec![HttpMethod::Post]),
            rule_a.clone(),
        ])],
        None,
    );

    // 3. Not(rule_b) wrapped in All([HeaderPresent("x-require-b"), Not(rule_b)]) ->
    //    denies when header is present AND body does NOT contain "bad_b".
    let (not_pol, not_ver) = make_policy(
        PolicyScope::Route(route.id),
        80,
        PolicyLifecycleState::Active,
        Provenance::Declared,
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::Deny {
            status_code: 403,
            reason_code: "not-b-hit".to_owned(),
            pinned_emergency: false,
        }),
        vec![PolicyCondition::All(vec![
            PolicyCondition::HeaderPresent("x-require-b".to_owned()),
            PolicyCondition::Not(Box::new(rule_b)),
        ])],
        None,
    );

    let snap_any = SnapshotCompiler::compile(
        SnapshotCompileInput {
            applications: vec![app.clone()],
            routes: vec![route.clone()],
            upstreams: vec![up.clone()],
            policies: vec![(any_pol.clone(), any_ver)],
            ..Default::default()
        },
        1,
        ts(100),
    )
    .unwrap();
    let path = NormalizedPath::parse("/items").unwrap();
    let EvaluationDecision::Forward {
        body_inspection_rules: any_rules,
        ..
    } = evaluate(
        &snap_any,
        &EvaluationRequest {
            host: "api.example.com",
            path: &path,
            query: None,
            method: &HttpMethod::Post,
            headers: &[],
            now: ts(150),
        },
    )
    else {
        panic!("expected Forward");
    };
    assert!(matches!(
        evaluate_body_inspection_policies(&any_rules, b"only bad_b here"),
        BodyInspectionOutcome::Deny { policy_id, .. } if policy_id == any_pol.id
    ));
    assert!(matches!(
        evaluate_body_inspection_policies(&any_rules, b"clean body"),
        BodyInspectionOutcome::Allow { .. }
    ));

    // All([MethodIn([POST]), rule_a]): GET request must NOT defer any body rules.
    let snap_all = SnapshotCompiler::compile(
        SnapshotCompileInput {
            applications: vec![app.clone()],
            routes: vec![route.clone()],
            upstreams: vec![up.clone()],
            policies: vec![(all_pol.clone(), all_ver)],
            ..Default::default()
        },
        1,
        ts(100),
    )
    .unwrap();
    let EvaluationDecision::Forward {
        body_inspection_rules: get_rules,
        ..
    } = evaluate(
        &snap_all,
        &EvaluationRequest {
            host: "api.example.com",
            path: &path,
            query: None,
            method: &HttpMethod::Get,
            headers: &[],
            now: ts(150),
        },
    )
    else {
        panic!("expected Forward");
    };
    assert!(
        get_rules.is_empty(),
        "GET must short-circuit All([MethodIn([POST]), body]) to false"
    );

    // Not(rule_b): when x-require-b is present, body WITHOUT bad_b is denied; body WITH bad_b is allowed.
    let snap_not = SnapshotCompiler::compile(
        SnapshotCompileInput {
            applications: vec![app],
            routes: vec![route],
            upstreams: vec![up],
            policies: vec![(not_pol.clone(), not_ver)],
            ..Default::default()
        },
        1,
        ts(100),
    )
    .unwrap();
    let EvaluationDecision::Forward {
        body_inspection_rules: not_rules,
        ..
    } = evaluate(
        &snap_not,
        &EvaluationRequest {
            host: "api.example.com",
            path: &path,
            query: None,
            method: &HttpMethod::Post,
            headers: &[("x-require-b", b"1")],
            now: ts(150),
        },
    )
    else {
        panic!("expected Forward");
    };
    assert!(matches!(
        evaluate_body_inspection_policies(&not_rules, b"missing marker"),
        BodyInspectionOutcome::Deny { policy_id, .. } if policy_id == not_pol.id
    ));
    assert!(matches!(
        evaluate_body_inspection_policies(&not_rules, b"contains bad_b"),
        BodyInspectionOutcome::Allow { .. }
    ));
}
