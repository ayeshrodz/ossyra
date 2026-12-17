//! Deterministic virtual-host isolated router and per-listener trusted proxy IP extractor.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ossyra_domain::{
    Application, ApplicationId, ForwardedHeaderPolicy, ForwardedHeaderStrategy, HeaderPolicy,
    HostPattern, HttpError, HttpMethod, IpCidr, ListenerId, ListenerRuntimePolicy, NormalizedPath,
    PathMatcher, PathRewrite, ResourceSensitivity, RetryPolicy, Route, RouteId, TrustedProxy,
    TrustedProxyId, UpstreamId, UpstreamTimeouts, canonicalize_ip,
};
use thiserror::Error;

use crate::lifecycle::{canonical_prefix, path_matches_prefix};

/// Error returned when compiling a [`CompiledRouter`] fails.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum RouterCompileError {
    #[error("route {route_id} must declare at least one allowed HTTP method")]
    EmptyMethods { route_id: RouteId },
    #[error("route {route_id} has no hosts and its application defines no hosts")]
    NoHosts { route_id: RouteId },
    #[error("route {route_id} references unknown application {application_id}")]
    UnknownApplication {
        route_id: RouteId,
        application_id: ApplicationId,
    },
    #[error("route {route_id} references unknown upstream {upstream_id}")]
    UnknownUpstream {
        route_id: RouteId,
        upstream_id: UpstreamId,
    },
    #[error(
        "duplicate route tuple ({host}, {path_matcher:?}, {method}) between {existing_route_id} and {duplicate_route_id}"
    )]
    DuplicateRoute {
        host: HostPattern,
        path_matcher: PathMatcher,
        method: HttpMethod,
        existing_route_id: RouteId,
        duplicate_route_id: RouteId,
    },
    #[error(transparent)]
    InvalidHost(#[from] HttpError),
}

/// Matched route metadata returned by [`CompiledRouter::match_request`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompiledRouteMatch {
    pub route_id: RouteId,
    pub application_id: ApplicationId,
    pub upstream_id: UpstreamId,
    pub matched_host: HostPattern,
    pub path_matcher: PathMatcher,
    pub path_rewrite: Option<PathRewrite>,
    pub allow_encoded_slashes: bool,
    pub header_policy: HeaderPolicy,
    pub timeouts: Option<UpstreamTimeouts>,
    pub retry_policy: RetryPolicy,
    pub sensitivity: ResourceSensitivity,
}

/// Deterministic lookup outcome from [`CompiledRouter::match_request`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RouteLookupResult {
    Matched(Box<CompiledRouteMatch>),
    MethodNotAllowed { allowed_methods: Vec<HttpMethod> },
    NotFound,
}

#[derive(Clone, Debug)]
struct CompiledRouteEntry {
    route_id: RouteId,
    application_id: ApplicationId,
    upstream_id: UpstreamId,
    matched_host: HostPattern,
    path_matcher: PathMatcher,
    methods: BTreeSet<HttpMethod>,
    path_rewrite: Option<PathRewrite>,
    allow_encoded_slashes: bool,
    header_policy: HeaderPolicy,
    timeouts: Option<UpstreamTimeouts>,
    retry_policy: RetryPolicy,
    sensitivity: ResourceSensitivity,
}

impl CompiledRouteEntry {
    fn to_match(&self) -> CompiledRouteMatch {
        CompiledRouteMatch {
            route_id: self.route_id,
            application_id: self.application_id,
            upstream_id: self.upstream_id,
            matched_host: self.matched_host.clone(),
            path_matcher: self.path_matcher.clone(),
            path_rewrite: self.path_rewrite.clone(),
            allow_encoded_slashes: self.allow_encoded_slashes,
            header_policy: self.header_policy.clone(),
            timeouts: self.timeouts,
            retry_policy: self.retry_policy,
            sensitivity: self.sensitivity,
        }
    }
}

#[derive(Clone, Debug, Default)]
struct VHostTable {
    exact_paths: BTreeMap<String, Vec<CompiledRouteEntry>>,
    /// Sorted by prefix length descending (longest prefix first), then lexicographically.
    prefix_paths: Vec<CompiledRouteEntry>,
}

impl VHostTable {
    fn match_path(&self, path: &NormalizedPath, method: &HttpMethod) -> RouteLookupResult {
        let path_str = path.as_str();

        // 1. Exact path match has strict priority over prefix paths.
        if let Some(entries) = self.exact_paths.get(path_str) {
            for entry in entries {
                if entry.methods.contains(method) {
                    return RouteLookupResult::Matched(Box::new(entry.to_match()));
                }
            }
            let allowed: BTreeSet<HttpMethod> = entries
                .iter()
                .flat_map(|e| e.methods.iter().cloned())
                .collect();
            return RouteLookupResult::MethodNotAllowed {
                allowed_methods: allowed.into_iter().collect(),
            };
        }

        // 2. Longest prefix match.
        let mut longest_prefix_len: Option<usize> = None;
        let mut allowed_for_longest: BTreeSet<HttpMethod> = BTreeSet::new();

        for entry in &self.prefix_paths {
            let PathMatcher::Prefix(prefix) = &entry.path_matcher else {
                continue;
            };
            let p_str = prefix.as_str();
            if !path_matches_prefix(path_str, p_str) {
                continue;
            }
            let prefix_len = canonical_prefix(p_str).len();
            match longest_prefix_len {
                None => {
                    longest_prefix_len = Some(prefix_len);
                }
                Some(best) if prefix_len < best => {
                    // Entries are sorted by length DESC, so no further entry can match at `best`.
                    break;
                }
                Some(_) => {}
            }
            if entry.methods.contains(method) {
                return RouteLookupResult::Matched(Box::new(entry.to_match()));
            }
            allowed_for_longest.extend(entry.methods.iter().cloned());
        }

        if longest_prefix_len.is_some() {
            RouteLookupResult::MethodNotAllowed {
                allowed_methods: allowed_for_longest.into_iter().collect(),
            }
        } else {
            RouteLookupResult::NotFound
        }
    }
}

#[derive(Clone, Debug)]
struct WildcardVHost {
    /// Suffix without leading `*.` (e.g., `"api.example.com"` for `*.api.example.com`).
    suffix: String,
    label_count: usize,
    table: VHostTable,
}

/// Compiled router enforcing strict virtual-host isolation:
/// **Exact Host > Most-Specific Wildcard Host > Exact Path > Longest Prefix Path**.
#[derive(Clone, Debug, Default)]
pub struct CompiledRouter {
    exact_hosts: BTreeMap<String, VHostTable>,
    /// Sorted by specificity: label count DESC, suffix byte length DESC, suffix ASC.
    wildcard_hosts: Vec<WildcardVHost>,
}

impl CompiledRouter {
    /// Compiles applications and routes against allowlisted upstream IDs.
    pub fn compile(
        applications: &[Application],
        routes: &[Route],
        known_upstreams: &BTreeSet<UpstreamId>,
    ) -> Result<Self, RouterCompileError> {
        let app_map: BTreeMap<ApplicationId, &Application> =
            applications.iter().map(|a| (a.id, a)).collect();

        let mut exact_hosts: BTreeMap<String, VHostTable> = BTreeMap::new();
        let mut wildcard_map: BTreeMap<String, VHostTable> = BTreeMap::new();
        let mut seen: HashMap<(HostPattern, CanonicalPathKey, HttpMethod), RouteId> =
            HashMap::new();

        for route in routes {
            if !route.enabled {
                continue;
            }
            let app = app_map.get(&route.application_id).ok_or(
                RouterCompileError::UnknownApplication {
                    route_id: route.id,
                    application_id: route.application_id,
                },
            )?;
            if !known_upstreams.contains(&route.upstream_id) {
                return Err(RouterCompileError::UnknownUpstream {
                    route_id: route.id,
                    upstream_id: route.upstream_id,
                });
            }
            if route.methods.is_empty() {
                return Err(RouterCompileError::EmptyMethods { route_id: route.id });
            }

            let effective_hosts = if route.hosts.is_empty() {
                &app.hosts
            } else {
                &route.hosts
            };
            if effective_hosts.is_empty() {
                return Err(RouterCompileError::NoHosts { route_id: route.id });
            }

            for host in effective_hosts {
                let canonical_path_key = CanonicalPathKey::from_matcher(&route.path_matcher);
                for method in &route.methods {
                    let key = (host.clone(), canonical_path_key.clone(), method.clone());
                    if let Some(&existing_route_id) = seen.get(&key) {
                        return Err(RouterCompileError::DuplicateRoute {
                            host: key.0,
                            path_matcher: route.path_matcher.clone(),
                            method: key.2,
                            existing_route_id,
                            duplicate_route_id: route.id,
                        });
                    }
                    seen.insert(key, route.id);
                }

                let entry = CompiledRouteEntry {
                    route_id: route.id,
                    application_id: route.application_id,
                    upstream_id: route.upstream_id,
                    matched_host: host.clone(),
                    path_matcher: route.path_matcher.clone(),
                    methods: route.methods.clone(),
                    path_rewrite: route.path_rewrite.clone(),
                    allow_encoded_slashes: route.allow_encoded_slashes,
                    header_policy: route.header_policy.clone(),
                    timeouts: route.timeouts,
                    retry_policy: route.retry_policy,
                    sensitivity: route.sensitivity,
                };

                let table = if let Some(suffix) = host.as_str().strip_prefix("*.") {
                    wildcard_map.entry(suffix.to_owned()).or_default()
                } else {
                    exact_hosts.entry(host.as_str().to_owned()).or_default()
                };

                match &entry.path_matcher {
                    PathMatcher::Exact(p) => {
                        table
                            .exact_paths
                            .entry(p.as_str().to_owned())
                            .or_default()
                            .push(entry);
                    }
                    PathMatcher::Prefix(_) => {
                        table.prefix_paths.push(entry);
                    }
                }
            }
        }

        for table in exact_hosts.values_mut() {
            sort_prefix_paths(&mut table.prefix_paths);
        }

        let mut wildcard_hosts: Vec<WildcardVHost> = wildcard_map
            .into_iter()
            .map(|(suffix, mut table)| {
                sort_prefix_paths(&mut table.prefix_paths);
                let label_count = suffix.split('.').count();
                WildcardVHost {
                    suffix,
                    label_count,
                    table,
                }
            })
            .collect();

        wildcard_hosts.sort_by(|a, b| {
            b.label_count
                .cmp(&a.label_count)
                .then_with(|| b.suffix.len().cmp(&a.suffix.len()))
                .then_with(|| a.suffix.cmp(&b.suffix))
        });

        Ok(Self {
            exact_hosts,
            wildcard_hosts,
        })
    }

    /// Matches `(host, path, method)` with strict virtual-host isolation.
    #[must_use]
    pub fn match_request(
        &self,
        host: &str,
        path: &NormalizedPath,
        method: &HttpMethod,
    ) -> RouteLookupResult {
        let Ok(parsed_host) = HostPattern::parse(host) else {
            return RouteLookupResult::NotFound;
        };
        if parsed_host.is_wildcard() {
            return RouteLookupResult::NotFound;
        }
        let host_lower = parsed_host.as_str();

        // 1. Exact virtual host match — NEVER falls back to wildcard host if path misses.
        if let Some(table) = self.exact_hosts.get(host_lower) {
            return table.match_path(path, method);
        }

        // 2. Most-specific wildcard virtual host match — NEVER falls back to broader wildcard.
        for wild in &self.wildcard_hosts {
            if host_lower.len() > wild.suffix.len() + 1
                && host_lower.ends_with(&wild.suffix)
                && host_lower.as_bytes()[host_lower.len() - wild.suffix.len() - 1] == b'.'
            {
                return wild.table.match_path(path, method);
            }
        }

        RouteLookupResult::NotFound
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
enum CanonicalPathKey {
    Exact(String),
    Prefix(String),
}

impl CanonicalPathKey {
    fn from_matcher(matcher: &PathMatcher) -> Self {
        match matcher {
            PathMatcher::Exact(p) => Self::Exact(p.as_str().to_owned()),
            PathMatcher::Prefix(p) => Self::Prefix(canonical_prefix(p.as_str()).to_owned()),
        }
    }
}

fn sort_prefix_paths(entries: &mut [CompiledRouteEntry]) {
    entries.sort_by(|a, b| {
        let la = match &a.path_matcher {
            PathMatcher::Prefix(p) => canonical_prefix(p.as_str()).len(),
            PathMatcher::Exact(p) => p.as_str().len(),
        };
        let lb = match &b.path_matcher {
            PathMatcher::Prefix(p) => canonical_prefix(p.as_str()).len(),
            PathMatcher::Exact(p) => p.as_str().len(),
        };
        lb.cmp(&la).then_with(|| a.route_id.cmp(&b.route_id))
    });
}

/// Resolved client IP and forwarded-header stripping directive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClientIpResolution {
    pub client_ip: IpAddr,
    pub trusted_proxy_matched: bool,
    pub strip_forwarded_headers: bool,
}

#[derive(Clone, Debug)]
struct CompiledListenerTrust {
    policy: ForwardedHeaderPolicy,
    trusted_cidrs: Vec<IpCidr>,
}

/// Error returned when compiling a [`CompiledTrustedProxyMap`] fails.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum TrustedProxyCompileError {
    #[error("trusted proxy {proxy_id} must declare at least one CIDR")]
    EmptyCidrs { proxy_id: TrustedProxyId },
    #[error("trusted proxy {proxy_id} contains overly broad CIDR {cidr} (prefix_len must be >= 2)")]
    OverlyBroadCidr {
        proxy_id: TrustedProxyId,
        cidr: IpCidr,
    },
    #[error("listener {listener_id} references unknown trusted proxy {proxy_id}")]
    UnknownTrustedProxy {
        listener_id: ListenerId,
        proxy_id: TrustedProxyId,
    },
    #[error("duplicate trusted proxy id {proxy_id}")]
    DuplicateTrustedProxy { proxy_id: TrustedProxyId },
}

/// Per-listener compiled trusted proxy CIDR map and forwarded-header policy.
#[derive(Clone, Debug, Default)]
pub struct CompiledTrustedProxyMap {
    by_listener: BTreeMap<ListenerId, CompiledListenerTrust>,
}

impl CompiledTrustedProxyMap {
    /// Compiles and validates listener runtime policies and static trusted proxy definitions.
    ///
    /// Rejects empty CIDR lists, overly broad CIDRs (`prefix_len <= 1`, e.g. `0.0.0.0/0`, `::/0`),
    /// duplicate proxy IDs, and dangling `trusted_proxy_ids` referenced by a listener.
    pub fn compile(
        listeners: &[ListenerRuntimePolicy],
        trusted_proxies: &[TrustedProxy],
    ) -> Result<Self, TrustedProxyCompileError> {
        let mut proxy_map: BTreeMap<TrustedProxyId, &[IpCidr]> = BTreeMap::new();
        for proxy in trusted_proxies {
            if proxy.cidrs.is_empty() {
                return Err(TrustedProxyCompileError::EmptyCidrs { proxy_id: proxy.id });
            }
            for &cidr in &proxy.cidrs {
                if cidr.prefix_len() <= 1 {
                    return Err(TrustedProxyCompileError::OverlyBroadCidr {
                        proxy_id: proxy.id,
                        cidr,
                    });
                }
            }
            if proxy_map.insert(proxy.id, proxy.cidrs.as_slice()).is_some() {
                return Err(TrustedProxyCompileError::DuplicateTrustedProxy { proxy_id: proxy.id });
            }
        }

        let mut by_listener = BTreeMap::new();
        for listener in listeners {
            let mut cidrs = Vec::new();
            for &proxy_id in &listener.trusted_proxy_ids {
                let proxy_cidrs = proxy_map.get(&proxy_id).ok_or(
                    TrustedProxyCompileError::UnknownTrustedProxy {
                        listener_id: listener.listener_id,
                        proxy_id,
                    },
                )?;
                cidrs.extend_from_slice(proxy_cidrs);
            }
            by_listener.insert(
                listener.listener_id,
                CompiledListenerTrust {
                    policy: listener.forwarded_header_policy,
                    trusted_cidrs: cidrs,
                },
            );
        }

        Ok(Self { by_listener })
    }

    /// Returns the configured [`ForwardedHeaderPolicy`] for `listener_id`, if registered.
    #[must_use]
    pub fn policy_for(&self, listener_id: ListenerId) -> Option<ForwardedHeaderPolicy> {
        self.by_listener.get(&listener_id).map(|e| e.policy)
    }

    /// Resolves the effective client IP for `listener_id` given the peer IP and raw forwarded headers.
    #[must_use]
    pub fn extract_client_ip(
        &self,
        listener_id: ListenerId,
        peer_ip: IpAddr,
        forwarded_headers: &[&str],
    ) -> ClientIpResolution {
        let canonical_peer = canonicalize_ip(peer_ip);
        let Some(entry) = self.by_listener.get(&listener_id) else {
            return ClientIpResolution {
                client_ip: canonical_peer,
                trusted_proxy_matched: false,
                strip_forwarded_headers: true,
            };
        };

        let is_trusted_peer = entry
            .trusted_cidrs
            .iter()
            .any(|cidr| cidr.contains(canonical_peer));

        if !is_trusted_peer {
            return ClientIpResolution {
                client_ip: canonical_peer,
                trusted_proxy_matched: false,
                strip_forwarded_headers: entry.policy.strip_untrusted_forwarded_headers,
            };
        }

        let hops = parse_forwarded_ips(entry.policy.header_strategy, forwarded_headers);
        if hops.is_empty() || entry.policy.max_hops == 0 {
            return ClientIpResolution {
                client_ip: canonical_peer,
                trusted_proxy_matched: true,
                strip_forwarded_headers: false,
            };
        }

        // Walk right-to-left up to `max_hops`, halting immediately on any invalid/unknown hop
        // (`None`) so malformed hops fail closed to the last valid selected IP (`canonical_peer`
        // if the rightmost hop is invalid).
        let max_hops = usize::from(entry.policy.max_hops);
        let mut selected = canonical_peer;
        for hop in hops.into_iter().rev().take(max_hops) {
            let Some(ip) = hop else {
                break;
            };
            let canon_hop = canonicalize_ip(ip);
            selected = canon_hop;
            if !entry
                .trusted_cidrs
                .iter()
                .any(|cidr| cidr.contains(canon_hop))
            {
                break;
            }
        }

        ClientIpResolution {
            client_ip: selected,
            trusted_proxy_matched: true,
            strip_forwarded_headers: false,
        }
    }
}

fn parse_forwarded_ips(strategy: ForwardedHeaderStrategy, headers: &[&str]) -> Vec<Option<IpAddr>> {
    let mut out = Vec::new();
    match strategy {
        ForwardedHeaderStrategy::XForwardedFor => {
            for hdr in headers {
                for part in hdr.split(',') {
                    out.push(part.trim().parse::<IpAddr>().ok());
                }
            }
        }
        ForwardedHeaderStrategy::Rfc7239Forwarded => {
            for hdr in headers {
                for element in hdr.split(',') {
                    let mut parsed_for: Option<Option<IpAddr>> = None;
                    for param in element.split(';') {
                        let Some((k, v)) = param.trim().split_once('=') else {
                            continue;
                        };
                        if !k.trim().eq_ignore_ascii_case("for") {
                            continue;
                        }
                        if parsed_for.is_some() {
                            // Duplicate `for=` in the same forwarded element -> fail closed.
                            parsed_for = Some(None);
                            break;
                        }
                        parsed_for = Some(parse_rfc7239_for_value(v.trim()));
                    }
                    out.push(parsed_for.flatten());
                }
            }
        }
    }
    out
}

fn parse_rfc7239_for_value(raw: &str) -> Option<IpAddr> {
    let unquoted = if raw.starts_with('"') || raw.ends_with('"') {
        raw.strip_prefix('"')?.strip_suffix('"')?
    } else {
        raw
    };
    if let Some(rest) = unquoted.strip_prefix('[') {
        let end = rest.find(']')?;
        let v6: Ipv6Addr = rest[..end].parse().ok()?;
        let trailing = &rest[end + 1..];
        if trailing.is_empty() {
            return Some(IpAddr::V6(v6));
        }
        let port_str = trailing.strip_prefix(':')?;
        let _port: u16 = port_str.parse().ok()?;
        return Some(IpAddr::V6(v6));
    }
    if let Ok(v4) = unquoted.parse::<Ipv4Addr>() {
        return Some(IpAddr::V4(v4));
    }
    // IPv4 with explicit port, e.g. 203.0.113.5:44321
    let (host, port_str) = unquoted.rsplit_once(':')?;
    let v4: Ipv4Addr = host.parse().ok()?;
    let _port: u16 = port_str.parse().ok()?;
    Some(IpAddr::V4(v4))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7239_forwarded_extracts_ipv4_and_bracketed_ipv6_and_rejects_malformed() {
        let ips = parse_forwarded_ips(
            ForwardedHeaderStrategy::Rfc7239Forwarded,
            &[
                "for=203.0.113.5:1234, for=\"[2001:db8::1]:443\";proto=https, for=unknown, for=\"[1.2.3.4]\", for=\"[2001:db8::1]garbage\", for=203.0.113.5:99999",
            ],
        );
        assert_eq!(
            ips,
            vec![
                Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))),
                Some(IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap())),
                None,
                None,
                None,
                None,
            ]
        );
    }
}
