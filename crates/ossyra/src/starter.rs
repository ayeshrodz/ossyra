//! Ready-to-run setup: starter configuration, admin token, TLS loading, and a sample backend.

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use ossyra_admin::AdminTransport;
use ossyra_controlplane::{StaticProxyConfig, load_bootstrap_file, load_static_config_file};
use ossyra_dataplane::TlsCertStore;
use ossyra_domain::{
    Application, ApplicationId, BootstrapConfig, CircuitBreakerConfig, ConfigOrigin,
    ConnectionPoolLimits, ForwardedHeaderPolicy, HeaderPolicy, HealthCheckConfig, HostPattern,
    HttpMethod, ListenerBootstrapConfig, ListenerConfig, ListenerId, ListenerLimits,
    ListenerProtocols, ListenerRuntimePolicy, ListenerTimeouts, LoadBalancingStrategy,
    NormalizedPath, PathMatcher, Provenance, ResourceSensitivity, RetryPolicy, Route, RouteId,
    SecretReader, SecretRef, SecretScope, Timestamp, Upstream, UpstreamHost, UpstreamId,
    UpstreamResponseLimits, UpstreamScheme, UpstreamTarget, UpstreamTimeouts,
};
use ossyra_storage::{ScopePolicy, ScopedSecretReader, SecretStoreConfig};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;

use crate::runtime::{ListenerTlsInit, RuntimeConfig};

/// File names inside a setup directory.
pub const BOOTSTRAP_FILE: &str = "bootstrap.toml";
pub const CONFIG_FILE: &str = "ossyra.toml";
pub const TOKEN_FILE: &str = "admin.token";
pub const DB_FILE: &str = "ossyra.db";
pub const CERT_DIR: &str = "certs";

/// Writes a working setup into `dir`: everything on `listen` is proxied to `upstream`.
/// Never overwrites an existing file.
pub fn write_starter_setup(dir: &Path, listen: SocketAddr, upstream: SocketAddr) -> io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let bootstrap =
        toml::to_string_pretty(&BootstrapConfig::default()).map_err(io::Error::other)?;
    let config =
        toml::to_string_pretty(&starter_config(listen, upstream)?).map_err(io::Error::other)?;
    write_private(&dir.join(BOOTSTRAP_FILE), bootstrap.as_bytes())?;
    write_private(&dir.join(CONFIG_FILE), config.as_bytes())?;
    write_private(&dir.join(TOKEN_FILE), random_token()?.as_bytes())
}

fn write_private(path: &Path, contents: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
    file.write_all(contents)?;
    file.sync_all()
}

fn random_token() -> io::Result<String> {
    let mut raw = [0u8; 32];
    fs::File::open("/dev/urandom")?.read_exact(&mut raw)?;
    Ok(raw.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    }))
}

fn starter_config(listen: SocketAddr, upstream: SocketAddr) -> io::Result<StaticProxyConfig> {
    let now = Timestamp::from_epoch_nanos(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX)),
    );
    let origin = ConfigOrigin::StaticFile {
        source_path: CONFIG_FILE.to_owned(),
    };
    let listener_id = ListenerId::new();
    let upstream_id = UpstreamId::new();
    let application_id = ApplicationId::new();
    let hosts = ["localhost", "127.0.0.1"]
        .into_iter()
        .map(HostPattern::parse)
        .collect::<Result<Vec<_>, _>>()
        .map_err(io::Error::other)?;

    Ok(StaticProxyConfig {
        listeners: vec![ListenerConfig {
            bootstrap: ListenerBootstrapConfig {
                id: listener_id,
                name: "web".to_owned(),
                bind_addr: listen,
                protocols: ListenerProtocols::Http1Only,
            },
            runtime: ListenerRuntimePolicy {
                listener_id,
                tls: None,
                limits: ListenerLimits::default(),
                timeouts: ListenerTimeouts::default(),
                forwarded_header_policy: ForwardedHeaderPolicy::default(),
                trusted_proxy_ids: Vec::new(),
            },
        }],
        applications: vec![Application {
            id: application_id,
            slug: "my-app".to_owned(),
            display_name: "My application".to_owned(),
            description: None,
            hosts,
            default_upstream_id: Some(upstream_id),
            metadata: BTreeMap::new(),
            origin: origin.clone(),
            provenance: Provenance::Declared,
            created_at: now,
            updated_at: now,
        }],
        routes: vec![Route {
            id: RouteId::new(),
            application_id,
            name: "everything".to_owned(),
            hosts: Vec::new(),
            path_matcher: PathMatcher::Prefix(
                NormalizedPath::parse("/").map_err(io::Error::other)?,
            ),
            methods: BTreeSet::from([
                HttpMethod::Get,
                HttpMethod::Head,
                HttpMethod::Post,
                HttpMethod::Put,
                HttpMethod::Patch,
                HttpMethod::Delete,
                HttpMethod::Options,
            ]),
            upstream_id,
            path_rewrite: None,
            allow_encoded_slashes: false,
            header_policy: HeaderPolicy::default(),
            timeouts: None,
            retry_policy: RetryPolicy::default(),
            sensitivity: ResourceSensitivity::Standard,
            origin: origin.clone(),
            provenance: Provenance::Declared,
            enabled: true,
        }],
        upstreams: vec![Upstream {
            id: upstream_id,
            name: "backend".to_owned(),
            targets: vec![UpstreamTarget {
                host: UpstreamHost::LiteralIp(upstream.ip()),
                port: upstream.port(),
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
            origin,
            provenance: Provenance::Declared,
        }],
        ..StaticProxyConfig::default()
    })
}

/// TLS state loaded for the listeners that terminate HTTPS.
pub type ListenerTls = (
    Option<Arc<dyn SecretReader>>,
    BTreeMap<ListenerId, ListenerTlsInit>,
);

/// Loads certificates for every TLS listener. `file://` references must live inside `cert_dir`
/// and be readable only by their owner.
pub fn load_listener_tls(
    config: &StaticProxyConfig,
    cert_dir: &Path,
) -> Result<ListenerTls, String> {
    let mut initial = BTreeMap::new();
    if config.listeners.iter().all(|l| l.runtime.tls.is_none()) {
        return Ok((None, initial));
    }

    let mut store = SecretStoreConfig::default();
    store.scopes.insert(
        SecretScope::TlsKey,
        ScopePolicy {
            allowed_dirs: vec![cert_dir.to_path_buf()],
            ..ScopePolicy::default()
        },
    );
    let reader = Arc::new(ScopedSecretReader::new(SecretScope::TlsKey, store));

    for listener in &config.listeners {
        let Some(tls) = &listener.runtime.tls else {
            continue;
        };
        let name = &listener.bootstrap.name;
        let read = |secret: &SecretRef| {
            reader
                .read_secret(secret)
                .map_err(|e| format!("listener '{name}': cannot read {}: {e}", secret.as_str()))
        };
        let chain = CertificateDer::pem_slice_iter(read(&tls.cert_ref)?.expose_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("listener '{name}': invalid certificate: {e}"))?;
        let key = PrivateKeyDer::from_pem_slice(read(&tls.key_ref)?.expose_bytes())
            .map_err(|e| format!("listener '{name}': invalid private key: {e}"))?;
        let alpn: &[&[u8]] = match listener.bootstrap.protocols {
            ListenerProtocols::Http1Only => &[b"http/1.1"],
            ListenerProtocols::Http1AndHttp2 => &[b"h2", b"http/1.1"],
        };
        let certs = Arc::new(
            TlsCertStore::from_der(chain, key).map_err(|e| format!("listener '{name}': {e}"))?,
        );
        let server = certs
            .server_config(alpn)
            .map_err(|e| format!("listener '{name}': {e}"))?;
        initial.insert(
            listener.bootstrap.id,
            (
                certs,
                Arc::new(ArcSwap::from(server)),
                alpn.iter().map(|p| p.to_vec()).collect(),
            ),
        );
    }
    Ok((Some(reader as Arc<dyn SecretReader>), initial))
}

/// Builds the runtime configuration for a setup directory, with the console on `admin_addr`.
pub fn runtime_config(dir: &Path, admin_addr: SocketAddr) -> Result<RuntimeConfig, String> {
    let dir = fs::canonicalize(dir).map_err(|e| {
        format!(
            "cannot open setup directory {} ({e}); run `ossyra init` first",
            dir.display()
        )
    })?;
    let bootstrap = load_bootstrap_file(&dir.join(BOOTSTRAP_FILE)).map_err(|e| e.to_string())?;
    let config_path = dir.join(CONFIG_FILE);
    let static_config = load_static_config_file(&config_path).map_err(|e| e.to_string())?;
    let (tls_secrets, initial_tls) = load_listener_tls(&static_config, &dir.join(CERT_DIR))?;

    let token_ref = SecretRef::parse(&format!("file://{}", dir.join(TOKEN_FILE).display()))
        .map_err(|e| e.to_string())?;
    let mut store = SecretStoreConfig::default();
    store.scopes.insert(
        SecretScope::AdminToken,
        ScopePolicy {
            allowed_dirs: vec![dir.clone()],
            ..ScopePolicy::default()
        },
    );
    let secret_reader = Arc::new(ScopedSecretReader::new(SecretScope::AdminToken, store));
    // Fail at startup, not on the first sign-in, if the token cannot be read.
    secret_reader
        .read_secret(&token_ref)
        .map_err(|e| format!("cannot read admin token: {e}"))?;

    Ok(RuntimeConfig {
        bootstrap,
        static_config,
        db_path: Some(dir.join(DB_FILE)),
        admin_transport: AdminTransport::LoopbackHttp {
            bind_addr: admin_addr,
            token_ref,
            secret_reader,
        },
        static_config_path: Some(config_path),
        tls_secrets,
        initial_tls,
        dns_resolver: None,
        upstream_tls_override: None,
        ssrf_policy_override: None,
        shutdown_drain_timeout: Duration::from_secs(10),
    })
}

/// Serves a tiny echo application so a new setup has something to protect.
pub async fn serve_sample_backend(listener: TcpListener) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        tokio::spawn(async move {
            let service = service_fn(|req: Request<Incoming>| async move {
                let body = format!(
                    "Hello from the Ossyra sample backend.\nYou sent: {} {}\n",
                    req.method(),
                    req.uri()
                );
                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(body))))
            });
            let _ = http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}
