//! Deterministic O(N), ReDoS-free request metadata and bounded body-prefix inspection.

use ossyra_domain::{
    AdvisoryAction, InspectionMatcher, InspectionRule, InspectionTarget, MAX_BODY_INSPECT_BYTES,
    MAX_INSPECTION_PATTERN_BYTES, PolicyScope, PolicySpecError, PolicyVersionId, SecurityPolicyId,
};

/// Validated, pre-normalized inspection rule (zero regex, zero hot-path allocations).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompiledInspectionRule {
    rule: InspectionRule,
    /// Pre-lowercased ASCII needle + KMP failure table for `ContainsAsciiCaseInsensitive`.
    kmp_lower: Option<(Vec<u8>, Vec<usize>)>,
}

impl CompiledInspectionRule {
    /// Validates and compiles an [`InspectionRule`].
    pub fn compile(rule: InspectionRule) -> Result<Self, PolicySpecError> {
        rule.validate()?;
        let kmp_lower = match &rule.matcher {
            InspectionMatcher::ContainsAsciiCaseInsensitive(pattern) => {
                let lower: Vec<u8> = pattern
                    .as_bytes()
                    .iter()
                    .map(u8::to_ascii_lowercase)
                    .collect();
                let lps = build_kmp_table(&lower);
                Some((lower, lps))
            }
            InspectionMatcher::StartsWith(_) | InspectionMatcher::MaxLengthExceeded(_) => None,
        };
        Ok(Self { rule, kmp_lower })
    }

    /// Returns the underlying declarative [`InspectionRule`].
    #[must_use]
    pub fn rule(&self) -> &InspectionRule {
        &self.rule
    }

    /// Returns the bounded body-prefix byte limit if this rule targets `BoundedBodyPrefix`.
    #[must_use]
    pub fn body_inspect_bytes(&self) -> Option<usize> {
        self.rule.body_inspect_bytes()
    }
}

/// Builds the Knuth-Morris-Pratt longest-proper-prefix-suffix (LPS) table in O(M).
fn build_kmp_table(needle: &[u8]) -> Vec<usize> {
    let mut lps = vec![0usize; needle.len()];
    let mut len = 0usize;
    let mut i = 1usize;
    while i < needle.len() {
        if needle[i] == needle[len] {
            len += 1;
            lps[i] = len;
            i += 1;
        } else if len != 0 {
            len = lps[len - 1];
        } else {
            lps[i] = 0;
            i += 1;
        }
    }
    lps
}

/// Strict O(N) ASCII case-insensitive substring search using precomputed KMP table.
fn kmp_contains_ascii_ci(haystack: &[u8], lower_needle: &[u8], lps: &[usize]) -> bool {
    if lower_needle.is_empty() {
        return false;
    }
    let mut j = 0usize;
    for &b in haystack {
        let lower_b = b.to_ascii_lowercase();
        while j > 0 && lower_b != lower_needle[j] {
            j = lps[j - 1];
        }
        if lower_b == lower_needle[j] {
            j += 1;
            if j == lower_needle.len() {
                return true;
            }
        }
    }
    false
}

/// Evaluates a compiled rule's matcher against raw bytes in strict O(N) time.
fn match_bytes(rule: &CompiledInspectionRule, haystack: &[u8]) -> bool {
    match &rule.rule.matcher {
        InspectionMatcher::ContainsAsciiCaseInsensitive(_) => {
            if let Some((lower_needle, lps)) = &rule.kmp_lower {
                kmp_contains_ascii_ci(haystack, lower_needle, lps)
            } else {
                false
            }
        }
        InspectionMatcher::StartsWith(prefix) => haystack.starts_with(prefix.as_bytes()),
        InspectionMatcher::MaxLengthExceeded(max_bytes) => haystack.len() > *max_bytes,
    }
}

/// Decodes `%XX` once, and `+` as space where the input is form encoded. Malformed escapes are
/// kept literally.
fn percent_decode(raw: &[u8], plus_is_space: bool) -> Vec<u8> {
    let hex = |b: Option<&u8>| b.and_then(|&b| char::from(b).to_digit(16));
    let mut decoded = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        match (raw[i], hex(raw.get(i + 1)), hex(raw.get(i + 2))) {
            (b'%', Some(hi), Some(lo)) => {
                decoded.push(u8::try_from(hi * 16 + lo).unwrap_or(b'%'));
                i += 3;
                continue;
            }
            (b'+', _, _) if plus_is_space => decoded.push(b' '),
            (byte, _, _) => decoded.push(byte),
        }
        i += 1;
    }
    decoded
}

/// Tests input as sent and as an application would decode it, so encoding alone cannot dodge a
/// rule.
fn raw_or_decoded(input: &str, plus_is_space: bool, matches: impl Fn(&[u8]) -> bool) -> bool {
    let raw = input.as_bytes();
    matches(raw)
        || (raw
            .iter()
            .any(|&b| b == b'%' || (plus_is_space && b == b'+'))
            && matches(&percent_decode(raw, plus_is_space)))
}

/// Evaluates a metadata [`CompiledInspectionRule`] (`HeaderValue`, `QueryString`, or `Path`)
/// in deterministic linear time. Accepts raw header value bytes (`obs-text` safe).
#[must_use]
pub fn inspect_request_metadata(
    rule: &CompiledInspectionRule,
    path: &str,
    query: Option<&str>,
    headers: &[(&str, &[u8])],
) -> bool {
    match &rule.rule.target {
        InspectionTarget::HeaderValue { name } => headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case(name) && match_bytes(rule, v)),
        InspectionTarget::QueryString => {
            query.is_some_and(|q| raw_or_decoded(q, true, |b| match_bytes(rule, b)))
        }
        InspectionTarget::Path => raw_or_decoded(path, false, |b| match_bytes(rule, b)),
        InspectionTarget::BoundedBodyPrefix { .. } => false,
    }
}

/// Zero-allocation, strict O(N) metadata evaluation directly from an already-validated [`InspectionRule`].
#[must_use]
pub(crate) fn inspect_request_metadata_raw(
    rule: &InspectionRule,
    path: &str,
    query: Option<&str>,
    headers: &[(&str, &[u8])],
) -> bool {
    match &rule.target {
        InspectionTarget::HeaderValue { name } => headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case(name) && match_bytes_raw(&rule.matcher, v)),
        InspectionTarget::QueryString => {
            query.is_some_and(|q| raw_or_decoded(q, true, |b| match_bytes_raw(&rule.matcher, b)))
        }
        InspectionTarget::Path => {
            raw_or_decoded(path, false, |b| match_bytes_raw(&rule.matcher, b))
        }
        InspectionTarget::BoundedBodyPrefix { .. } => false,
    }
}

fn match_bytes_raw(matcher: &InspectionMatcher, haystack: &[u8]) -> bool {
    match matcher {
        InspectionMatcher::ContainsAsciiCaseInsensitive(pattern) => {
            let pat = pattern.as_bytes();
            if pat.is_empty() || pat.len() > MAX_INSPECTION_PATTERN_BYTES {
                return false;
            }
            let mut lower = [0u8; MAX_INSPECTION_PATTERN_BYTES];
            let mut lps = [0u16; MAX_INSPECTION_PATTERN_BYTES];
            let m = pat.len();
            for i in 0..m {
                lower[i] = pat[i].to_ascii_lowercase();
            }
            let mut len = 0usize;
            let mut i = 1usize;
            while i < m {
                if lower[i] == lower[len] {
                    len += 1;
                    lps[i] = len as u16;
                    i += 1;
                } else if len != 0 {
                    len = usize::from(lps[len - 1]);
                } else {
                    lps[i] = 0;
                    i += 1;
                }
            }
            let mut j = 0usize;
            for &b in haystack {
                let lb = b.to_ascii_lowercase();
                while j > 0 && lb != lower[j] {
                    j = usize::from(lps[j - 1]);
                }
                if lb == lower[j] {
                    j += 1;
                    if j == m {
                        return true;
                    }
                }
            }
            false
        }
        InspectionMatcher::StartsWith(prefix) => haystack.starts_with(prefix.as_bytes()),
        InspectionMatcher::MaxLengthExceeded(max_bytes) => haystack.len() > *max_bytes,
    }
}

/// Evaluates a `BoundedBodyPrefix` [`CompiledInspectionRule`] against a peeked body prefix
/// in deterministic linear time (capped to `rule.max_inspect_bytes` and `MAX_BODY_INSPECT_BYTES`).
#[must_use]
pub fn inspect_body_prefix(rule: &CompiledInspectionRule, prefix: &[u8]) -> bool {
    let InspectionTarget::BoundedBodyPrefix { max_inspect_bytes } = rule.rule.target else {
        return false;
    };
    let cap = max_inspect_bytes.min(MAX_BODY_INSPECT_BYTES);
    let bounded = &prefix[..prefix.len().min(cap)];
    match_bytes(rule, bounded)
}

/// Compiled boolean predicate tree for deferred bounded body-prefix evaluation.
///
/// Produced by partially evaluating non-body metadata leaves during [`crate::evaluate`] while
/// preserving `All`, `Any`, and `Not` boolean combinators intact.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CompiledBodyCondition {
    /// A single `BoundedBodyPrefix` inspection leaf.
    Rule(CompiledInspectionRule),
    /// Conjunction: all child conditions must evaluate to `true`.
    All(Vec<CompiledBodyCondition>),
    /// Disjunction: at least one child condition must evaluate to `true`.
    Any(Vec<CompiledBodyCondition>),
    /// Negation: inverts the child condition result.
    Not(Box<CompiledBodyCondition>),
}

impl CompiledBodyCondition {
    /// Evaluates this boolean predicate tree against the peeked body `prefix`.
    #[must_use]
    pub fn evaluate(&self, prefix: &[u8]) -> bool {
        self.evaluate_views(&[prefix])
    }

    /// Evaluates the tree where each leaf matches if it matches any spelling of the body, so
    /// `Not` negates "the body contains this" and not one spelling of it.
    fn evaluate_views(&self, views: &[&[u8]]) -> bool {
        match self {
            Self::Rule(rule) => views.iter().any(|v| inspect_body_prefix(rule, v)),
            Self::All(children) => children.iter().all(|c| c.evaluate_views(views)),
            Self::Any(children) => children.iter().any(|c| c.evaluate_views(views)),
            Self::Not(inner) => !inner.evaluate_views(views),
        }
    }

    /// Returns the maximum bounded body-prefix window required by any leaf in this tree,
    /// capped at [`MAX_BODY_INSPECT_BYTES`].
    #[must_use]
    pub fn max_inspect_bytes(&self) -> usize {
        let raw = match self {
            Self::Rule(rule) => rule.body_inspect_bytes().unwrap_or(0),
            Self::All(children) | Self::Any(children) => children
                .iter()
                .map(Self::max_inspect_bytes)
                .max()
                .unwrap_or(0),
            Self::Not(inner) => inner.max_inspect_bytes(),
        };
        raw.min(MAX_BODY_INSPECT_BYTES)
    }
}

/// Action carried by a deferred [`BodyInspectionPolicy`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BodyInspectionAction {
    Deny {
        status_code: u16,
        reason_code: String,
        pinned_emergency: bool,
    },
    TemporaryRestriction {
        duration_secs: u64,
        reason_code: String,
        pinned_emergency: bool,
    },
    Advisory(AdvisoryAction),
}

/// Policy whose metadata conditions partially evaluated to a deferred bounded body-prefix AST.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BodyInspectionPolicy {
    pub policy_id: SecurityPolicyId,
    pub version_id: PolicyVersionId,
    pub scope: PolicyScope,
    pub priority: i32,
    pub body_condition: CompiledBodyCondition,
    pub action: BodyInspectionAction,
}

/// Outcome of evaluating all deferred [`BodyInspectionPolicy`] rules against a peeked body prefix.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BodyInspectionOutcome {
    Allow {
        advisories: Vec<(
            SecurityPolicyId,
            PolicyVersionId,
            PolicyScope,
            AdvisoryAction,
        )>,
    },
    Deny {
        status_code: u16,
        reason_code: String,
        policy_id: SecurityPolicyId,
        version_id: PolicyVersionId,
        pinned_emergency: bool,
        advisories: Vec<(
            SecurityPolicyId,
            PolicyVersionId,
            PolicyScope,
            AdvisoryAction,
        )>,
    },
    TemporaryRestriction {
        duration_secs: u64,
        reason_code: String,
        policy_id: SecurityPolicyId,
        version_id: PolicyVersionId,
        pinned_emergency: bool,
        advisories: Vec<(
            SecurityPolicyId,
            PolicyVersionId,
            PolicyScope,
            AdvisoryAction,
        )>,
    },
}

/// Evaluates all deferred [`BodyInspectionPolicy`] entries in deterministic order against `prefix`.
///
/// Precedence matches ADR-0003 §2.1:
/// 1. All matching `Advisory` rules are collected regardless of enforcement outcome.
/// 2. The first matching enforced `Deny` or `TemporaryRestriction` (in the pre-sorted
///    `pinned_emergency Global -> Route -> Application -> non-pinned Global`, `priority DESC`
///    order produced by [`crate::evaluate`]) terminates with a block outcome.
#[must_use]
pub fn evaluate_body_inspection_policies(
    policies: &[BodyInspectionPolicy],
    prefix: &[u8],
) -> BodyInspectionOutcome {
    evaluate_body_views(policies, &[prefix])
}

/// As [`evaluate_body_inspection_policies`] for an `application/x-www-form-urlencoded` body: a
/// rule matches if it matches the bytes as sent or as the application would decode them.
#[must_use]
pub fn evaluate_form_body_inspection_policies(
    policies: &[BodyInspectionPolicy],
    prefix: &[u8],
) -> BodyInspectionOutcome {
    evaluate_body_views(policies, &[prefix, &percent_decode(prefix, true)])
}

fn evaluate_body_views(
    policies: &[BodyInspectionPolicy],
    views: &[&[u8]],
) -> BodyInspectionOutcome {
    let mut advisories = Vec::new();
    let mut winning_enforcement: Option<&BodyInspectionPolicy> = None;

    for policy in policies {
        if !policy.body_condition.evaluate_views(views) {
            continue;
        }
        match &policy.action {
            BodyInspectionAction::Advisory(action) => {
                advisories.push((
                    policy.policy_id,
                    policy.version_id,
                    policy.scope.clone(),
                    action.clone(),
                ));
            }
            BodyInspectionAction::Deny { .. }
            | BodyInspectionAction::TemporaryRestriction { .. } => {
                if winning_enforcement.is_none() {
                    winning_enforcement = Some(policy);
                }
            }
        }
    }

    if let Some(winner) = winning_enforcement {
        match &winner.action {
            BodyInspectionAction::Deny {
                status_code,
                reason_code,
                pinned_emergency,
            } => BodyInspectionOutcome::Deny {
                status_code: *status_code,
                reason_code: reason_code.clone(),
                policy_id: winner.policy_id,
                version_id: winner.version_id,
                pinned_emergency: *pinned_emergency,
                advisories,
            },
            BodyInspectionAction::TemporaryRestriction {
                duration_secs,
                reason_code,
                pinned_emergency,
            } => BodyInspectionOutcome::TemporaryRestriction {
                duration_secs: *duration_secs,
                reason_code: reason_code.clone(),
                policy_id: winner.policy_id,
                version_id: winner.version_id,
                pinned_emergency: *pinned_emergency,
                advisories,
            },
            BodyInspectionAction::Advisory(_) => BodyInspectionOutcome::Allow { advisories },
        }
    } else {
        BodyInspectionOutcome::Allow { advisories }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ossyra_domain::{SecurityEventCategory, Severity};

    #[test]
    fn kmp_ascii_case_insensitive_header_query_and_path_matching_including_obs_text() {
        let header_rule = CompiledInspectionRule::compile(InspectionRule {
            target: InspectionTarget::HeaderValue {
                name: "x-forwarded-host".to_owned(),
            },
            matcher: InspectionMatcher::ContainsAsciiCaseInsensitive("evil.example".to_owned()),
        })
        .unwrap();
        assert!(inspect_request_metadata(
            &header_rule,
            "/api",
            None,
            &[("X-Forwarded-Host", b"sub.EvIl.ExAmPlE:443")],
        ));
        // Non-UTF8 obs-text byte (0x80) in header value MUST still be inspected & matched.
        assert!(inspect_request_metadata(
            &header_rule,
            "/api",
            None,
            &[("X-Forwarded-Host", b"sub.evil.example\x80")],
        ));
        assert!(!inspect_request_metadata(
            &header_rule,
            "/api",
            None,
            &[("X-Other", b"evil.example")],
        ));

        let query_rule = CompiledInspectionRule::compile(InspectionRule {
            target: InspectionTarget::QueryString,
            matcher: InspectionMatcher::ContainsAsciiCaseInsensitive("union+select".to_owned()),
        })
        .unwrap();
        assert!(inspect_request_metadata(
            &query_rule,
            "/search",
            Some("q=1+UnIoN+SeLeCt+1"),
            &[],
        ));
        assert!(!inspect_request_metadata(&query_rule, "/search", None, &[]));

        let path_rule = CompiledInspectionRule::compile(InspectionRule {
            target: InspectionTarget::Path,
            matcher: InspectionMatcher::StartsWith("/.env".to_owned()),
        })
        .unwrap();
        assert!(inspect_request_metadata(
            &path_rule,
            "/.env.local",
            None,
            &[]
        ));
        assert!(!inspect_request_metadata(
            &path_rule,
            "/api/.env",
            None,
            &[]
        ));

        let max_len_rule = CompiledInspectionRule::compile(InspectionRule {
            target: InspectionTarget::QueryString,
            matcher: InspectionMatcher::MaxLengthExceeded(8),
        })
        .unwrap();
        assert!(!inspect_request_metadata(
            &max_len_rule,
            "/",
            Some("12345678"),
            &[]
        ));
        assert!(inspect_request_metadata(
            &max_len_rule,
            "/",
            Some("123456789"),
            &[]
        ));
    }

    #[test]
    fn bounded_body_prefix_caps_inspection_window_and_evaluates_boolean_ast() {
        let rule_a = CompiledInspectionRule::compile(InspectionRule {
            target: InspectionTarget::BoundedBodyPrefix {
                max_inspect_bytes: 16,
            },
            matcher: InspectionMatcher::ContainsAsciiCaseInsensitive("drop table".to_owned()),
        })
        .unwrap();
        let rule_b = CompiledInspectionRule::compile(InspectionRule {
            target: InspectionTarget::BoundedBodyPrefix {
                max_inspect_bytes: 32,
            },
            matcher: InspectionMatcher::ContainsAsciiCaseInsensitive("xp_cmdshell".to_owned()),
        })
        .unwrap();

        // Payload within first 16 bytes -> matches; past byte 16 -> not inspected.
        assert!(inspect_body_prefix(&rule_a, b"0123DrOp TaBlE99"));
        assert!(!inspect_body_prefix(
            &rule_a,
            b"0123456789abcdefDROP TABLE users"
        ));

        // Any([rule_a, rule_b]) matches if EITHER matches (NOT flattened to AND).
        let any_ast = CompiledBodyCondition::Any(vec![
            CompiledBodyCondition::Rule(rule_a.clone()),
            CompiledBodyCondition::Rule(rule_b.clone()),
        ]);
        assert_eq!(any_ast.max_inspect_bytes(), 32);
        assert!(any_ast.evaluate(b"exec xp_cmdshell"));
        assert!(any_ast.evaluate(b"DROP TABLE t"));
        assert!(!any_ast.evaluate(b"benign payload"));

        // Not(rule_a) negates cleanly.
        let not_ast =
            CompiledBodyCondition::Not(Box::new(CompiledBodyCondition::Rule(rule_a.clone())));
        assert!(!not_ast.evaluate(b"DROP TABLE t"));
        assert!(not_ast.evaluate(b"benign payload"));

        let adv_policy = BodyInspectionPolicy {
            policy_id: SecurityPolicyId::new(),
            version_id: PolicyVersionId::new(),
            scope: PolicyScope::Global,
            priority: 10,
            body_condition: CompiledBodyCondition::Rule(rule_a.clone()),
            action: BodyInspectionAction::Advisory(AdvisoryAction::EmitSecurityEvent {
                category: SecurityEventCategory::PolicyViolation,
                severity: Severity::Medium,
            }),
        };
        let deny_policy = BodyInspectionPolicy {
            policy_id: SecurityPolicyId::new(),
            version_id: PolicyVersionId::new(),
            scope: PolicyScope::Global,
            priority: 20,
            body_condition: any_ast,
            action: BodyInspectionAction::Deny {
                status_code: 403,
                reason_code: "body-sqli".to_owned(),
                pinned_emergency: false,
            },
        };

        let outcome = evaluate_body_inspection_policies(
            &[deny_policy.clone(), adv_policy.clone()],
            b"x=DROP TABLE y",
        );
        match outcome {
            BodyInspectionOutcome::Deny {
                status_code,
                reason_code,
                policy_id,
                advisories,
                ..
            } => {
                assert_eq!(status_code, 403);
                assert_eq!(reason_code, "body-sqli");
                assert_eq!(policy_id, deny_policy.policy_id);
                assert_eq!(advisories.len(), 1);
                assert_eq!(advisories[0].0, adv_policy.policy_id);
            }
            other => panic!("expected Deny, got {other:?}"),
        }
    }

    #[test]
    fn a_negated_form_rule_accepts_the_encoded_spelling_of_the_required_text() {
        let rule = CompiledInspectionRule::compile(InspectionRule {
            target: InspectionTarget::BoundedBodyPrefix {
                max_inspect_bytes: 1024,
            },
            matcher: InspectionMatcher::ContainsAsciiCaseInsensitive("a b".to_owned()),
        })
        .unwrap();
        let unless_present = BodyInspectionPolicy {
            policy_id: SecurityPolicyId::new(),
            version_id: PolicyVersionId::new(),
            scope: PolicyScope::Global,
            priority: 1,
            body_condition: CompiledBodyCondition::Not(Box::new(CompiledBodyCondition::Rule(rule))),
            action: BodyInspectionAction::Deny {
                status_code: 403,
                reason_code: "missing".to_owned(),
                pinned_emergency: false,
            },
        };
        assert!(matches!(
            evaluate_form_body_inspection_policies(&[unless_present], b"q=a+b"),
            BodyInspectionOutcome::Allow { .. }
        ));
    }
}
