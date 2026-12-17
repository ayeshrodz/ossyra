//! Pure-Rust CIDR matching and ratified Decision D-01 SSRF policy (with Phase 1 hardening
//! against IPv4-mapped IPv6 CIDRs, NAT64 `64:ff9b::/96`, IPv4-translated `::ffff:0:0:0/96`,
//! deprecated `::/96`, and AWS IPv6 IMDS `fd00:ec2::254`).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

use crate::provenance::ConfigOrigin;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum IpCidrInner {
    V4 { network: u32, prefix_len: u8 },
    V6 { network: u128, prefix_len: u8 },
}

/// Pure-Rust IPv4/IPv6 CIDR network matcher with private validated internals.
///
/// IPv4-mapped IPv6 CIDRs (`::ffff:0:0/96` with `prefix_len >= 96`) are normalized to IPv4 on
/// construction and deserialization so allowlists always match canonicalized IPv4 targets.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct IpCidr(IpCidrInner);

impl IpCidr {
    /// Constructs an IPv4 CIDR block, masking host bits.
    pub fn v4(addr: Ipv4Addr, prefix_len: u8) -> Result<Self, SsrfError> {
        if prefix_len > 32 {
            return Err(SsrfError::InvalidCidr("IPv4 prefix length exceeds 32"));
        }
        let mask = if prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - prefix_len)
        };
        Ok(Self(IpCidrInner::V4 {
            network: u32::from(addr) & mask,
            prefix_len,
        }))
    }

    /// Constructs an IPv6 CIDR block, masking host bits and normalizing IPv4-mapped IPv6 CIDRs
    /// (`prefix_len >= 96`) to their canonical IPv4 equivalent.
    pub fn v6(addr: Ipv6Addr, prefix_len: u8) -> Result<Self, SsrfError> {
        if prefix_len > 128 {
            return Err(SsrfError::InvalidCidr("IPv6 prefix length exceeds 128"));
        }
        if prefix_len >= 96
            && let Some(v4) = addr.to_ipv4_mapped()
        {
            return Self::v4(v4, prefix_len - 96);
        }
        let mask = if prefix_len == 0 {
            0
        } else {
            u128::MAX << (128 - prefix_len)
        };
        Ok(Self(IpCidrInner::V6 {
            network: u128::from(addr) & mask,
            prefix_len,
        }))
    }

    /// Returns the masked network IP address.
    #[must_use]
    pub const fn network_ip(&self) -> IpAddr {
        match self.0 {
            IpCidrInner::V4 { network, .. } => IpAddr::V4(Ipv4Addr::from_bits(network)),
            IpCidrInner::V6 { network, .. } => IpAddr::V6(Ipv6Addr::from_bits(network)),
        }
    }

    /// Returns the prefix length.
    #[must_use]
    pub const fn prefix_len(&self) -> u8 {
        match self.0 {
            IpCidrInner::V4 { prefix_len, .. } | IpCidrInner::V6 { prefix_len, .. } => prefix_len,
        }
    }

    /// Returns `true` if this is an IPv4 CIDR.
    #[must_use]
    pub const fn is_v4(&self) -> bool {
        matches!(self.0, IpCidrInner::V4 { .. })
    }

    /// Returns `true` if this is an IPv6 CIDR.
    #[must_use]
    pub const fn is_v6(&self) -> bool {
        matches!(self.0, IpCidrInner::V6 { .. })
    }

    /// Returns `true` if `ip` (after canonicalizing IPv4-mapped IPv6) falls within this CIDR.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let canon = canonicalize_ip(ip);
        match (self.0, canon) {
            (
                IpCidrInner::V4 {
                    network,
                    prefix_len,
                },
                IpAddr::V4(v4),
            ) => {
                if prefix_len > 32 {
                    return false;
                }
                if prefix_len == 0 {
                    true
                } else {
                    let mask = u32::MAX << (32 - prefix_len);
                    (u32::from(v4) & mask) == network
                }
            }
            (
                IpCidrInner::V6 {
                    network,
                    prefix_len,
                },
                IpAddr::V6(v6),
            ) => {
                if prefix_len > 128 {
                    return false;
                }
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

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network_ip(), self.prefix_len())
    }
}

impl FromStr for IpCidr {
    type Err = SsrfError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (ip_str, prefix_str) = s
            .split_once('/')
            .ok_or(SsrfError::InvalidCidr("expected '<ip>/<prefix>' format"))?;
        if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(SsrfError::InvalidCidr("prefix length must be ASCII digits"));
        }
        let prefix_len: u8 = prefix_str
            .parse()
            .map_err(|_| SsrfError::InvalidCidr("prefix length out of range"))?;
        let ip: IpAddr = ip_str
            .parse()
            .map_err(|_| SsrfError::InvalidCidr("invalid IP address in CIDR"))?;
        match ip {
            IpAddr::V4(v4) => Self::v4(v4, prefix_len),
            IpAddr::V6(v6) => Self::v6(v6, prefix_len),
        }
    }
}

impl Serialize for IpCidr {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for IpCidr {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

/// Errors returned by SSRF validation.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum SsrfError {
    #[error("invalid CIDR: {0}")]
    InvalidCidr(&'static str),
    #[error("DNS resolution returned no IP addresses for {host}")]
    EmptyResolution { host: String },
    #[error("upstream IP {ip} blocked by SSRF policy: {reason}")]
    BlockedIp { ip: IpAddr, reason: &'static str },
}

/// Ratified Decision D-01 SSRF policy controlling DNS-resolved and literal upstream targets.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SsrfPolicy {
    pub self_listeners: Vec<SocketAddr>,
    pub local_interface_ips: Vec<IpAddr>,
    pub allow_private_dns_targets: bool,
    pub bootstrap_allowed_private_dns_cidrs: Vec<IpCidr>,
    pub bootstrap_allowed_link_local_cidrs: Vec<IpCidr>,
    #[cfg(any(test, feature = "test-support"))]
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
            #[cfg(any(test, feature = "test-support"))]
            let allowed_loopback = matches_any_cidr(&policy.bootstrap_allowed_loopback_cidrs, ip);
            #[cfg(not(any(test, feature = "test-support")))]
            let allowed_loopback = false;

            if !allowed_loopback {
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
    origin: &ConfigOrigin,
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
        ConfigOrigin::StaticFile { .. } => Ok(SocketAddr::new(ip, port)),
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
    // Cloud metadata endpoints (IPv4 IMDS + AWS IPv6 IMDS).
    if ip == IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))
        || ip == IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254))
    {
        return Some("cloud metadata IP unconditionally blocked");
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
            let segs = v6.segments();
            if v6.is_unspecified() {
                return Some("unspecified IPv6 address (::) unconditionally blocked");
            }
            if v6.is_multicast() {
                return Some("multicast IPv6 range unconditionally blocked");
            }
            // NAT64 well-known prefix (64:ff9b::/96) and local-use (64:ff9b:1::/48).
            if (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0])
                || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001)
            {
                return Some("NAT64 IPv6 translation range unconditionally blocked");
            }
            // IPv4-translated addresses (::ffff:0:0:0/96, RFC 2765).
            if segs[0..6] == [0, 0, 0, 0, 0xffff, 0] {
                return Some("IPv4-translated IPv6 range unconditionally blocked");
            }
            // Deprecated IPv4-compatible IPv6 (::/96, excluding ::1 loopback).
            if segs[0..6] == [0, 0, 0, 0, 0, 0] && !v6.is_loopback() {
                return Some(
                    "deprecated IPv4-compatible IPv6 range (::/96) unconditionally blocked",
                );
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
    fn canonicalizes_ipv4_mapped_ipv6_and_normalizes_v4_mapped_cidrs() {
        assert_eq!(canonicalize_ip(ip("::ffff:127.0.0.1")), ip("127.0.0.1"));
        assert_eq!(
            canonicalize_ip(ip("::ffff:169.254.169.254")),
            ip("169.254.169.254")
        );

        let mapped_cidr =
            IpCidr::v6("::ffff:10.10.0.0".parse().unwrap(), 112).expect("mapped cidr");
        assert!(mapped_cidr.is_v4());
        assert_eq!(mapped_cidr.prefix_len(), 16);
        assert_eq!(mapped_cidr.to_string(), "10.10.0.0/16");
        assert!(mapped_cidr.contains(ip("10.10.1.5")));
        assert!(mapped_cidr.contains(ip("::ffff:10.10.1.5")));
    }

    #[test]
    fn ip_cidr_serde_validates_masks_normalizes_and_rejects_invalid() {
        let masked: IpCidr = serde_json::from_str("\"10.1.2.3/8\"").expect("valid v4 cidr");
        assert_eq!(masked.to_string(), "10.0.0.0/8");
        assert_eq!(serde_json::to_string(&masked).unwrap(), "\"10.0.0.0/8\"");

        let mapped: IpCidr =
            serde_json::from_str("\"::ffff:10.10.1.2/112\"").expect("valid mapped cidr");
        assert_eq!(mapped.to_string(), "10.10.0.0/16");

        for bad in [
            "\"10.0.0.0/33\"",
            "\"::1/129\"",
            "\"10.0.0.0\"",
            "\"10.0.0.0/-1\"",
            "\"not-an-ip/24\"",
            "{\"V4\":{\"network\":0,\"prefix_len\":99}}",
        ] {
            assert!(
                serde_json::from_str::<IpCidr>(bad).is_err(),
                "invalid IpCidr JSON {bad} must fail deserialization"
            );
        }
    }

    #[test]
    fn unconditional_blocks_cover_metadata_nat64_v4_translated_deprecated_and_self_ssrf() {
        let wide_v4 = IpCidr::v4(Ipv4Addr::UNSPECIFIED, 0).unwrap();
        let wide_v6 = IpCidr::v6(Ipv6Addr::UNSPECIFIED, 0).unwrap();
        let policy = SsrfPolicy {
            self_listeners: vec![sa("198.51.100.10:8443"), sa("0.0.0.0:9000")],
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
            ("fd00:ec2::254", 80),
            ("64:ff9b::169.254.169.254", 80),
            ("64:ff9b::10.0.0.1", 443),
            ("::ffff:0:127.0.0.1", 443),
            ("::127.0.0.1", 443),
            ("0.0.0.0", 443),
            ("::", 443),
            ("224.0.0.1", 443),
            ("ff02::1", 443),
            ("255.255.255.255", 443),
            ("198.51.100.10", 8443),
            ("127.0.0.1", 9000),
            ("198.51.100.55", 9000),
        ] {
            assert!(
                validate_dns_resolved_ips("target.test", &[ip(target_ip)], port, &policy).is_err(),
                "{target_ip}:{port} must be unconditionally blocked"
            );
        }
    }

    #[test]
    fn literal_and_dns_d01_rules_enforced() {
        let mut policy = SsrfPolicy::default();
        assert!(
            validate_literal_target(
                sa("127.0.0.1:8080"),
                &ConfigOrigin::StaticFile {
                    source_path: "/etc/ossyra/config.toml".to_owned(),
                },
                &policy
            )
            .is_ok()
        );
        assert!(
            validate_literal_target(sa("127.0.0.1:8080"), &ConfigOrigin::DynamicApi, &policy)
                .is_err()
        );
        assert!(
            validate_literal_target(
                sa("[fd00:ec2::254]:80"),
                &ConfigOrigin::StaticFile {
                    source_path: "/etc/ossyra/config.toml".to_owned(),
                },
                &policy
            )
            .is_err()
        );

        policy.allow_private_dns_targets = true;
        policy
            .bootstrap_allowed_private_dns_cidrs
            .push(IpCidr::v4(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap());
        assert!(validate_dns_resolved_ips("ok.internal", &[ip("10.1.2.3")], 443, &policy).is_ok());
        assert!(
            validate_dns_resolved_ips(
                "bad.internal",
                &[ip("10.1.2.3"), ip("127.0.0.1")],
                443,
                &policy
            )
            .is_err()
        );
    }

    #[test]
    fn ssrf_policy_rejects_unknown_fields() {
        let json = r#"{"self_listeners":[],"local_interface_ips":[],"allow_private_dns_targets":false,"bootstrap_allowed_private_dns_cidrs":[],"bootstrap_allowed_link_local_cidrs":[],"bootstrap_allowed_loopback_cidrs":[],"allow_dynamic_loopback_upstreams":false,"allowed_dynamic_private_cidrs":[],"unexpected_field":true}"#;
        assert!(serde_json::from_str::<SsrfPolicy>(json).is_err());
    }
}
