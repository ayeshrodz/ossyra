//! In-memory test PKI built with `rcgen` and cached via `OnceLock`.

use std::sync::{Arc, OnceLock};

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use time::{Duration, OffsetDateTime};

/// DER-encoded certificate chain and matching private key.
#[derive(Debug)]
pub struct CertBundle {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivatePkcs8KeyDer<'static>,
    pub leaf_pem: String,
    pub key_pem: String,
}

impl Clone for CertBundle {
    fn clone(&self) -> Self {
        Self {
            chain: self.chain.clone(),
            key: self.key.clone_key(),
            leaf_pem: self.leaf_pem.clone(),
            key_pem: self.key_pem.clone(),
        }
    }
}

impl CertBundle {
    /// Returns a cloned `PrivateKeyDer` suitable for `rustls`.
    #[must_use]
    pub fn private_key_der(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(self.key.clone_key())
    }

    /// Builds a `rustls::ServerConfig` advertising the provided ALPN protocols.
    pub fn server_config(&self, alpn: &[&[u8]]) -> Result<Arc<ServerConfig>, rustls::Error> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(self.chain.clone(), self.private_key_der())?;
        cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        Ok(Arc::new(cfg))
    }
}

/// Shared in-memory PKI fixtures for TLS termination, rotation, and negative tests.
#[derive(Clone, Debug)]
pub struct TestTlsPki {
    pub ca_der: CertificateDer<'static>,
    pub ca_pem: String,
    pub leaf_a: CertBundle,
    pub leaf_b: CertBundle,
    pub expired: CertBundle,
    pub wrong_san: CertBundle,
    pub untrusted: CertBundle,
}

static SHARED_PKI: OnceLock<TestTlsPki> = OnceLock::new();

impl TestTlsPki {
    /// Returns the process-wide cached `TestTlsPki` instance.
    #[must_use]
    pub fn shared() -> &'static Self {
        SHARED_PKI.get_or_init(Self::generate)
    }

    /// Builds a `RootCertStore` trusting only this fixture's valid CA.
    #[must_use]
    pub fn root_store(&self) -> RootCertStore {
        let mut store = RootCertStore::empty();
        store
            .add(self.ca_der.clone())
            .expect("in-memory test CA must be valid DER");
        store
    }

    /// Builds a `rustls::ClientConfig` trusting this fixture's valid CA with optional ALPN.
    pub fn client_config(&self, alpn: &[&[u8]]) -> Result<Arc<ClientConfig>, rustls::Error> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(self.root_store())
            .with_no_client_auth();
        cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        Ok(Arc::new(cfg))
    }

    fn generate() -> Self {
        let now = OffsetDateTime::now_utc();
        let valid_from = now - Duration::hours(1);
        let valid_until = now + Duration::days(30);

        let (ca_cert, ca_key) = generate_ca("Ossyra Test Root CA", valid_from, valid_until);
        let ca_der = ca_cert.der().clone();
        let ca_pem = ca_cert.pem();

        let valid_sans = vec![
            SanType::DnsName("localhost".try_into().expect("valid DNS name")),
            SanType::DnsName("*.ossyra.test".try_into().expect("valid wildcard DNS")),
            SanType::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            SanType::IpAddress(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)),
        ];

        let leaf_a = generate_leaf(
            "ossyra-leaf-a",
            valid_sans.clone(),
            valid_from,
            valid_until,
            &ca_cert,
            &ca_key,
        );
        let leaf_b = generate_leaf(
            "ossyra-leaf-b",
            valid_sans.clone(),
            valid_from,
            valid_until,
            &ca_cert,
            &ca_key,
        );

        let expired = generate_leaf(
            "ossyra-leaf-expired",
            valid_sans,
            now - Duration::days(10),
            now - Duration::days(1),
            &ca_cert,
            &ca_key,
        );

        let wrong_san = generate_leaf(
            "ossyra-leaf-wrong-san",
            vec![SanType::DnsName(
                "other.invalid".try_into().expect("valid DNS name"),
            )],
            valid_from,
            valid_until,
            &ca_cert,
            &ca_key,
        );

        let (untrusted_ca, untrusted_ca_key) =
            generate_ca("Ossyra Untrusted Root CA", valid_from, valid_until);
        let untrusted = generate_leaf(
            "ossyra-leaf-untrusted",
            vec![
                SanType::DnsName("localhost".try_into().expect("valid DNS name")),
                SanType::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            ],
            valid_from,
            valid_until,
            &untrusted_ca,
            &untrusted_ca_key,
        );

        Self {
            ca_der,
            ca_pem,
            leaf_a,
            leaf_b,
            expired,
            wrong_san,
            untrusted,
        }
    }
}

fn generate_ca(
    common_name: &str,
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
) -> (Certificate, KeyPair) {
    let key = KeyPair::generate().expect("generate CA keypair");
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.not_before = not_before;
    params.not_after = not_after;
    let cert = params.self_signed(&key).expect("self-sign test CA");
    (cert, key)
}

fn generate_leaf(
    common_name: &str,
    sans: Vec<SanType>,
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
    ca_cert: &Certificate,
    ca_key: &KeyPair,
) -> CertBundle {
    let key = KeyPair::generate().expect("generate leaf keypair");
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    params.distinguished_name = dn;
    params.is_ca = IsCa::NoCa;
    params.subject_alt_names = sans;
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.not_before = not_before;
    params.not_after = not_after;

    let cert = params
        .signed_by(&key, ca_cert, ca_key)
        .expect("sign leaf cert with test CA");
    let key_der = PrivatePkcs8KeyDer::from(key.serialize_der());
    CertBundle {
        chain: vec![cert.der().clone(), ca_cert.der().clone()],
        key: key_der,
        leaf_pem: cert.pem(),
        key_pem: key.serialize_pem(),
    }
}
