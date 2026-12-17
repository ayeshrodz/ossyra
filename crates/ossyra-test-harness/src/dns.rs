//! Deterministic in-memory DNS resolver double for SSRF and DNS-pinning tests.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

/// Deterministic DNS resolver double mapping hostnames to ordered IP addresses.
#[derive(Clone, Debug, Default)]
pub struct MockDnsResolver {
    records: Arc<Mutex<HashMap<String, Vec<IpAddr>>>>,
    lookups: Arc<Mutex<Vec<String>>>,
}

impl MockDnsResolver {
    /// Creates an empty resolver.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an ordered list of IPs for `host` (matched case-insensitively).
    pub fn insert(&self, host: impl Into<String>, ips: Vec<IpAddr>) {
        let key = host.into().to_ascii_lowercase();
        let mut guard = self.records.lock().expect("mock dns lock");
        guard.insert(key, ips);
    }

    /// Resolves `host` and records the lookup.
    pub fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, std::io::Error> {
        let key = host.to_ascii_lowercase();
        {
            let mut lookups = self.lookups.lock().expect("mock dns lookups lock");
            lookups.push(key.clone());
        }
        let guard = self.records.lock().expect("mock dns lock");
        guard.get(&key).cloned().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("no mock DNS record for {host}"),
            )
        })
    }

    /// Returns all hostnames looked up so far in order.
    #[must_use]
    pub fn recorded_lookups(&self) -> Vec<String> {
        self.lookups.lock().expect("mock dns lookups lock").clone()
    }
}
