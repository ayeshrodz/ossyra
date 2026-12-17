//! Ratified Decision D-01 SSRF policy, pure-Rust CIDR matching, and injectable `DnsResolver`.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;

use thiserror::Error;

/// Injectable asynchronous DNS resolver seam for DNS-pinned connectors and deterministic tests.
pub trait DnsResolver: Send + Sync + 'static {
    fn resolve(
        &self,
        host: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, std::io::Error>> + Send + '_>>;
}

/// System DNS resolver backed by `tokio::net::lookup_host`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemDnsResolver;

impl DnsResolver for SystemDnsResolver {
    fn resolve(
        &self,
        host: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, std::io::Error>> + Send + '_>> {
        let host = host.to_owned();
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((host.as_str(), 0)).await?;
            Ok(addrs.map(|sa| sa.ip()).collect())
        })
    }
}

/// Pure-Rust IPv4/IPv6 CIDR network matcher.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IpCidr {
    V4 { network: u32, prefix_len: u8 },
    V6 { network: u128, prefix_len: u8 },
}

impl IpCidr {
    /// Constructs an IPv4 CIDR block.
    pub fn v4(addr: Ipv4Addr, prefix_len: u8) -> Result<Self, SsrfError> {
        if prefix_len > 32 {
            return Err(SsrfError::InvalidCidr("IPv4 prefix length exceeds 32"));
        }
        let mask = if prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - prefix_len)
        };
        Ok(Self::V4 {
            network: u32::from(addr) & mask,
            prefix_len,
        })
    }

    /// Constructs an IPv6 CIDR block.
    pub fn v6(addr: Ipv6Addr, prefix_len: u8) -> Result<Self, SsrfError> {
        if prefix_len > 128 {
            return Err(SsrfError::InvalidCidr("IPv6 prefix length exceeds 128"));
        }
        let mask = if prefix_len == 0 {
            0
        } else {
            u128::MAX << (128 - prefix_len)
        };
        Ok(Self::V6 {
            network: u128::from(addr) & mask,
            prefix_len,
        })
    }

    /// Returns `true` if `ip` (after canonicalizing IPv4-mapped IPv6) falls within this CIDR.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let canon = canonicalize_ip(ip);
        match (*self, canon) {
            (
                Self::V4 {
                    network,
                    prefix_len,
                },
                IpAddr::V4(v4),
            ) => {
                if prefix_len == 0 {
                    true
                } else {
                    let mask = u32::MAX << (32 - prefix_len);
                    (u32::from(v4) & mask) == network
                }
            }
            (
                Self::V6 {
                    network,
                    prefix_len,
                },
                IpAddr::V6(v6),
            ) => {
                if prefix_len == 0 {
                    true
                } else {
                    let mask = u128::MAX << (128 - prefix_len);
                    (u128::from(v6) & mask) == network
                }
            }
            _ => false,
        }
    }
}

/// Origin of a literal-IP upstream configuration (Decision D-01).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigOrigin {
    StaticFile,
    DynamicApi,
}

/// Errors returned by SSRF and DNS-pinning validation.
#[derive(Debug, Error)]
pub enum SsrfError {
    #[error("invalid CIDR: {0}")]
    InvalidCidr(&'static str),
    #[error("DNS resolution returned no IP addresses for {host}")]
    EmptyResolution { host: String },
    #[error("DNS resolution failed for {host}: {source}")]
    ResolutionFailed {
        host: String,
        #[source]
        source: std::io::Error,
    },
    #[error("upstream IP {ip} blocked by SSRF policy: {reason}")]
    BlockedIp { ip: IpAddr, reason: &'static str },
}

/// Ratified Decision D-01 SSRF policy controlling DNS-resolved and literal upstream targets.
#[derive(Clone, Debug, Default)]
pub struct SsrfPolicy {
    pub self_listeners: Vec<SocketAddr>,
    pub local_interface_ips: Vec<IpAddr>,
    pub allow_private_dns_targets: bool,
    pub bootstrap_allowed_private_dns_cidrs: Vec<IpCidr>,
    pub bootstrap_allowed_link_local_cidrs: Vec<IpCidr>,
    /// Explicit bootstrap/test-only loopback allowlist for DNS-resolved targets;
    /// `allow_private_dns_targets` alone NEVER permits loopback.
    pub bootstrap_allowed_loopback_cidrs: Vec<IpCidr>,
    pub allow_dynamic_loopback_upstreams: bool,
    pub allowed_dynamic_private_cidrs: Vec<IpCidr>,
}

/// Canonicalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to `IpAddr::V4`.
#[must_use]
pub fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

/// Validates ALL DNS-resolved IP addresses for `(host, port)` before opening any TCP socket.
pub fn validate_dns_resolved_ips(
    host: &str,
    ips: &[IpAddr],
    port: u16,
    policy: &SsrfPolicy,
) -> Result<Vec<IpAddr>, SsrfError> {
    if ips.is_empty() {
        return Err(SsrfError::EmptyResolution {
            host: host.to_owned(),
        });
    }

    let mut validated = Vec::with_capacity(ips.len());
    for &raw_ip in ips {
        let ip = canonicalize_ip(raw_ip);
        if let Some(reason) = unconditional_block_reason(ip, port, policy) {
            return Err(SsrfError::BlockedIp { ip, reason });
        }

        if is_link_local(ip) {
            if !matches_any_cidr(&policy.bootstrap_allowed_link_local_cidrs, ip) {
                return Err(SsrfError::BlockedIp {
                    ip,
                    reason: "link-local address blocked for DNS-resolved target",
                });
            }
        } else if is_loopback(ip) {
            // `allow_private_dns_targets` NEVER overrides loopback for DNS-resolved targets.
            if !matches_any_cidr(&policy.bootstrap_allowed_loopback_cidrs, ip) {
                return Err(SsrfError::BlockedIp {
                    ip,
                    reason: "loopback address blocked for DNS-resolved target",
                });
            }
        } else if is_private_or_cgnat(ip)
            && !(policy.allow_private_dns_targets
                && matches_any_cidr(&policy.bootstrap_allowed_private_dns_cidrs, ip))
        {
            return Err(SsrfError::BlockedIp {
                ip,
                reason: "private/CGNAT address blocked by DNS SSRF policy",
            });
        }

        validated.push(ip);
    }

    Ok(validated)
}

/// Validates a literal IP upstream target under Decision D-01 (`StaticFile` vs `DynamicApi`).
pub fn validate_literal_target(
    addr: SocketAddr,
    origin: ConfigOrigin,
    policy: &SsrfPolicy,
) -> Result<SocketAddr, SsrfError> {
    let ip = canonicalize_ip(addr.ip());
    let port = addr.port();
    if let Some(reason) = unconditional_block_reason(ip, port, policy) {
        return Err(SsrfError::BlockedIp { ip, reason });
    }

    if is_link_local(ip) && !matches_any_cidr(&policy.bootstrap_allowed_link_local_cidrs, ip) {
        return Err(SsrfError::BlockedIp {
            ip,
            reason: "link-local address blocked",
        });
    }

    match origin {
        ConfigOrigin::StaticFile => Ok(SocketAddr::new(ip, port)),
        ConfigOrigin::DynamicApi => {
            if is_loopback(ip) && !policy.allow_dynamic_loopback_upstreams {
                return Err(SsrfError::BlockedIp {
                    ip,
                    reason: "loopback address blocked for dynamic API upstream",
                });
            }
            if is_private_or_cgnat(ip)
                && !matches_any_cidr(&policy.allowed_dynamic_private_cidrs, ip)
            {
                return Err(SsrfError::BlockedIp {
                    ip,
                    reason: "private/CGNAT address blocked for dynamic API upstream",
                });
            }
            Ok(SocketAddr::new(ip, port))
        }
    }
}

fn unconditional_block_reason(ip: IpAddr, port: u16, policy: &SsrfPolicy) -> Option<&'static str> {
    if ip == IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)) {
        return Some("cloud metadata IP (169.254.169.254) unconditionally blocked");
    }

    match ip {
        IpAddr::V4(v4) => {
            if v4.octets()[0] == 0 {
                return Some("unspecified IPv4 range (0.0.0.0/8) unconditionally blocked");
            }
            if v4.is_broadcast() {
                return Some("broadcast IPv4 address unconditionally blocked");
            }
            if v4.is_multicast() {
                return Some("multicast IPv4 range unconditionally blocked");
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() {
                return Some("unspecified IPv6 address (::) unconditionally blocked");
            }
            if v6.is_multicast() {
                return Some("multicast IPv6 range unconditionally blocked");
            }
        }
    }

    for listener in &policy.self_listeners {
        if listener.port() != port {
            continue;
        }
        let listener_ip = canonicalize_ip(listener.ip());
        if listener_ip == ip {
            return Some("self-SSRF target matches configured listener");
        }
        if listener_ip.is_unspecified()
            && (is_loopback(ip)
                || policy
                    .local_interface_ips
                    .iter()
                    .any(|&iface| canonicalize_ip(iface) == ip))
        {
            return Some("self-SSRF target matches wildcard listener");
        }
    }

    None
}

fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

fn is_private_or_cgnat(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_private() || (a == 100 && (b & 0xc0) == 64)
        }
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

fn matches_any_cidr(cidrs: &[IpCidr], ip: IpAddr) -> bool {
    cidrs.iter().any(|cidr| cidr.contains(ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("valid IP")
    }

    fn sa(s: &str) -> SocketAddr {
        s.parse().expect("valid SocketAddr")
    }

    #[test]
    fn canonicalizes_ipv4_mapped_ipv6_addresses() {
        assert_eq!(canonicalize_ip(ip("::ffff:127.0.0.1")), ip("127.0.0.1"));
        assert_eq!(
            canonicalize_ip(ip("::ffff:169.254.169.254")),
            ip("169.254.169.254")
        );
        assert_eq!(canonicalize_ip(ip("::ffff:10.0.0.1")), ip("10.0.0.1"));
        assert_eq!(canonicalize_ip(ip("fe80::1")), ip("fe80::1"));
    }

    #[test]
    fn cidr_matching_handles_ipv4_ipv6_and_ipv4_mapped_ipv6() {
        let rfc1918 = IpCidr::v4(Ipv4Addr::new(10, 0, 0, 0), 8).expect("valid cidr");
        assert!(rfc1918.contains(ip("10.20.30.40")));
        assert!(rfc1918.contains(ip("::ffff:10.20.30.40")));
        assert!(!rfc1918.contains(ip("11.0.0.1")));

        let ula = IpCidr::v6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7).expect("valid cidr");
        assert!(ula.contains(ip("fd00::1")));
        assert!(!ula.contains(ip("2001:db8::1")));
    }

    #[test]
    fn dns_unconditional_blocks_cannot_be_overridden() {
        let wide_v4 = IpCidr::v4(Ipv4Addr::UNSPECIFIED, 0).expect("0.0.0.0/0");
        let wide_v6 = IpCidr::v6(Ipv6Addr::UNSPECIFIED, 0).expect("::/0");
        let policy = SsrfPolicy {
            self_listeners: vec![
                sa("198.51.100.10:8443"),
                sa("0.0.0.0:9000"),
                sa("[::]:9001"),
            ],
            local_interface_ips: vec![ip("198.51.100.55")],
            allow_private_dns_targets: true,
            bootstrap_allowed_private_dns_cidrs: vec![wide_v4, wide_v6],
            bootstrap_allowed_link_local_cidrs: vec![wide_v4, wide_v6],
            bootstrap_allowed_loopback_cidrs: vec![wide_v4, wide_v6],
            ..Default::default()
        };

        for (target_ip, port) in [
            ("169.254.169.254", 80),
            ("::ffff:169.254.169.254", 80),
            ("0.0.0.0", 443),
            ("0.1.2.3", 443),
            ("::", 443),
            ("224.0.0.1", 443),
            ("ff02::1", 443),
            ("255.255.255.255", 443),
            ("198.51.100.10", 8443),
            ("127.0.0.1", 9000),
            ("::ffff:127.0.0.1", 9000),
            ("::1", 9001),
            ("198.51.100.55", 9000),
        ] {
            let err = validate_dns_resolved_ips("target.test", &[ip(target_ip)], port, &policy)
                .expect_err(&format!(
                    "{target_ip}:{port} must be unconditionally blocked"
                ));
            assert!(matches!(err, SsrfError::BlockedIp { .. }));
        }
    }

    #[test]
    fn dns_loopback_and_link_local_never_overridden_by_allow_private_dns_targets() {
        let wide_v4 = IpCidr::v4(Ipv4Addr::UNSPECIFIED, 0).expect("0.0.0.0/0");
        let wide_v6 = IpCidr::v6(Ipv6Addr::UNSPECIFIED, 0).expect("::/0");
        let policy = SsrfPolicy {
            allow_private_dns_targets: true,
            bootstrap_allowed_private_dns_cidrs: vec![wide_v4, wide_v6],
            ..Default::default()
        };

        for addr in [
            "127.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "169.254.1.1",
            "fe80::1",
        ] {
            assert!(
                validate_dns_resolved_ips("target.test", &[ip(addr)], 443, &policy).is_err(),
                "{addr} must stay blocked even when allow_private_dns_targets=true"
            );
        }
    }

    #[test]
    fn dns_private_ranges_require_flag_and_bootstrap_cidr() {
        let allowed_10 = IpCidr::v4(Ipv4Addr::new(10, 10, 0, 0), 16).expect("cidr");
        let allowed_ula = IpCidr::v6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0), 16).expect("cidr");
        let allowed_cgnat = IpCidr::v4(Ipv4Addr::new(100, 64, 0, 0), 16).expect("cidr");

        let default_policy = SsrfPolicy::default();
        for addr in [
            "10.10.0.5",
            "172.16.0.5",
            "192.168.1.5",
            "fd00::1",
            "100.64.0.1",
        ] {
            assert!(
                validate_dns_resolved_ips("priv.test", &[ip(addr)], 443, &default_policy).is_err(),
                "{addr} must be blocked by default"
            );
        }

        let scoped_policy = SsrfPolicy {
            allow_private_dns_targets: true,
            bootstrap_allowed_private_dns_cidrs: vec![allowed_10, allowed_ula, allowed_cgnat],
            ..Default::default()
        };
        assert!(
            validate_dns_resolved_ips("priv.test", &[ip("10.10.1.5")], 443, &scoped_policy).is_ok()
        );
        assert!(
            validate_dns_resolved_ips("priv.test", &[ip("fd00::1")], 443, &scoped_policy).is_ok()
        );
        assert!(
            validate_dns_resolved_ips("priv.test", &[ip("100.64.0.1")], 443, &scoped_policy)
                .is_ok()
        );
        assert!(
            validate_dns_resolved_ips("priv.test", &[ip("10.20.1.5")], 443, &scoped_policy)
                .is_err()
        );
        assert!(
            validate_dns_resolved_ips("priv.test", &[ip("172.16.0.5")], 443, &scoped_policy)
                .is_err()
        );
        assert!(
            validate_dns_resolved_ips("priv.test", &[ip("192.168.1.5")], 443, &scoped_policy)
                .is_err()
        );
    }

    #[test]
    fn dns_multi_record_rejects_entire_dial_if_any_ip_is_blocked() {
        let policy = SsrfPolicy::default();
        assert!(
            validate_dns_resolved_ips(
                "multi.test",
                &[ip("93.184.216.34"), ip("169.254.169.254")],
                443,
                &policy
            )
            .is_err()
        );
        assert!(
            validate_dns_resolved_ips(
                "multi.test",
                &[ip("93.184.216.34"), ip("127.0.0.1")],
                443,
                &policy
            )
            .is_err()
        );
        assert!(
            validate_dns_resolved_ips("multi.test", &[ip("93.184.216.34")], 443, &policy).is_ok()
        );
    }

    #[test]
    fn literal_target_static_file_vs_dynamic_api_matrix() {
        let mut policy = SsrfPolicy::default();
        policy.self_listeners.push(sa("127.0.0.1:8080"));

        // Unconditional blocks apply even to StaticFile.
        assert!(
            validate_literal_target(sa("169.254.169.254:80"), ConfigOrigin::StaticFile, &policy)
                .is_err()
        );
        assert!(
            validate_literal_target(sa("127.0.0.1:8080"), ConfigOrigin::StaticFile, &policy)
                .is_err()
        );

        // StaticFile allows literal loopback and RFC1918/ULA/CGNAT.
        assert!(
            validate_literal_target(sa("127.0.0.1:9090"), ConfigOrigin::StaticFile, &policy)
                .is_ok()
        );
        assert!(
            validate_literal_target(sa("10.0.0.5:8080"), ConfigOrigin::StaticFile, &policy).is_ok()
        );
        assert!(
            validate_literal_target(sa("100.64.0.5:8080"), ConfigOrigin::StaticFile, &policy)
                .is_ok()
        );

        // DynamicApi blocks literal loopback and private ranges by default.
        assert!(
            validate_literal_target(sa("127.0.0.1:9090"), ConfigOrigin::DynamicApi, &policy)
                .is_err()
        );
        assert!(
            validate_literal_target(sa("10.0.0.5:8080"), ConfigOrigin::DynamicApi, &policy)
                .is_err()
        );

        // DynamicApi permits when explicitly opted in.
        policy.allow_dynamic_loopback_upstreams = true;
        policy
            .allowed_dynamic_private_cidrs
            .push(IpCidr::v4(Ipv4Addr::new(10, 0, 0, 0), 8).expect("cidr"));
        assert!(
            validate_literal_target(sa("127.0.0.1:9090"), ConfigOrigin::DynamicApi, &policy)
                .is_ok()
        );
        assert!(
            validate_literal_target(sa("10.0.0.5:8080"), ConfigOrigin::DynamicApi, &policy).is_ok()
        );
        assert!(
            validate_literal_target(sa("192.168.1.5:8080"), ConfigOrigin::DynamicApi, &policy)
                .is_err()
        );
    }
}
