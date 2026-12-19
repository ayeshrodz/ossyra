//! Full-stack Ossyra composition root wiring storage, control plane, data plane, admin API,
//! telemetry consumer, and graceful shutdown.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use ossyra_admin::{
    AdminConfig, AdminError, AdminHandle, AdminServer, AdminTransport, DEFAULT_ADMIN_MAX_BODY_BYTES,
};
use ossyra_controlplane::{
    ControlPlaneError, ControlPlaneService, StaticProxyConfig, TelemetryConsumerHandle,
};
use ossyra_dataplane::{
    DataPlaneConfig, DataPlaneHandle, DataPlaneServer, DataPlaneTlsReloader, DnsResolver,
    ListenerTlsMode, ShutdownOutcome, TlsCertStore,
};
use ossyra_domain::{BootstrapConfig, ListenerId, SecretReader, SsrfPolicy, TlsReloader};
use ossyra_storage::{SqliteStorage, StorageError};
use ossyra_telemetry::{
    DataPlaneHealthView, RedactionRules, TelemetryConfig, TelemetryDropCounters, TelemetryError,
    TelemetryMetrics, telemetry_channel_with_counters,
};
use rustls::{ClientConfig, ServerConfig};
use thiserror::Error;

/// Pre-loaded TLS store, lock-free server config, and ALPN protocols for a listener.
pub type ListenerTlsInit = (Arc<TlsCertStore>, Arc<ArcSwap<ServerConfig>>, Vec<Vec<u8>>);

/// Configuration bundle for booting [`OssyraRuntime`].
pub struct RuntimeConfig {
    pub bootstrap: BootstrapConfig,
    pub static_config: StaticProxyConfig,
    pub db_path: Option<PathBuf>,
    pub admin_transport: AdminTransport,
    pub static_config_path: Option<PathBuf>,
    pub tls_secrets: Option<Arc<dyn SecretReader>>,
    pub initial_tls: BTreeMap<ListenerId, ListenerTlsInit>,
    pub dns_resolver: Option<Arc<dyn DnsResolver>>,
    pub upstream_tls_override: Option<Arc<ClientConfig>>,
    pub ssrf_policy_override: Option<SsrfPolicy>,
    pub shutdown_drain_timeout: Duration,
}

/// Errors returned by [`OssyraRuntime::start`].
#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("control-plane error: {0}")]
    ControlPlane(#[from] ControlPlaneError),
    #[error("telemetry error: {0}")]
    Telemetry(#[from] TelemetryError),
    #[error("admin server error: {0}")]
    Admin(#[from] AdminError),
    #[error("listener {0} requires TLS but no initialized TLS bundle was provided")]
    MissingTlsBundle(ListenerId),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Running full-stack Ossyra instance.
pub struct OssyraRuntime {
    control_plane: Arc<ControlPlaneService>,
    admin: AdminHandle,
    dataplanes: Vec<(ListenerId, DataPlaneHandle)>,
    telemetry_consumer: TelemetryConsumerHandle,
}

impl OssyraRuntime {
    /// Boots the complete Ossyra modular monolith: SQLite storage, telemetry lanes & metrics,
    /// control-plane service, local Management API (UDS or loopback HTTP), data-plane listeners
    /// with auto-pinned `self_listeners` SSRF protection, and background telemetry consumer.
    pub async fn start(config: RuntimeConfig) -> Result<Self, RuntimeError> {
        let storage = match &config.db_path {
            Some(path) => SqliteStorage::open(path)?,
            None => SqliteStorage::open_in_memory()?,
        };

        let drops = Arc::new(TelemetryDropCounters::new());
        let (emitter, consumer) =
            telemetry_channel_with_counters(TelemetryConfig::default(), Arc::clone(&drops))?;
        let metrics = Arc::new(TelemetryMetrics::new(drops));
        let health_view = DataPlaneHealthView::new(Arc::clone(&metrics));

        let tls_reloader: Option<Arc<dyn TlsReloader>> = config.tls_secrets.map(|secrets| {
            let reloader = Arc::new(DataPlaneTlsReloader::new(secrets));
            for (&lid, (store, cfg, alpn)) in &config.initial_tls {
                reloader.register_listener(lid, Arc::clone(store), Arc::clone(cfg), alpn.clone());
            }
            reloader as Arc<dyn TlsReloader>
        });

        let listeners = config.static_config.listeners.clone();
        let bootstrap = config.bootstrap.clone();

        let control_plane = Arc::new(ControlPlaneService::bootstrap(
            config.bootstrap,
            config.static_config,
            storage,
            tls_reloader,
            health_view.clone(),
        )?);
        let telemetry_consumer = control_plane.spawn_telemetry_consumer(consumer);

        let admin = AdminServer::start(
            AdminConfig {
                transport: config.admin_transport,
                static_config_path: config.static_config_path,
                max_body_bytes: DEFAULT_ADMIN_MAX_BODY_BYTES,
            },
            Arc::clone(&control_plane),
            Arc::clone(&metrics),
        )
        .await?;

        // Auto-pin bound admin HTTP listener and configured proxy listeners into SSRF `self_listeners`.
        let mut self_listeners = Vec::new();
        if let Some(admin_addr) = admin.http_addr() {
            self_listeners.push(admin_addr);
        }
        for listener in &listeners {
            if listener.bootstrap.bind_addr.port() != 0 {
                self_listeners.push(listener.bootstrap.bind_addr);
            }
        }
        let mut policy = config.ssrf_policy_override.unwrap_or_else(|| SsrfPolicy {
            allow_private_dns_targets: bootstrap.allow_private_dns_targets_ceiling,
            bootstrap_allowed_private_dns_cidrs: bootstrap.bootstrap_allowed_private_dns_cidrs,
            bootstrap_allowed_link_local_cidrs: bootstrap.bootstrap_allowed_link_local_cidrs,
            ..SsrfPolicy::default()
        });
        policy.self_listeners.extend(self_listeners);
        let ssrf_policy = Arc::new(policy);

        let shared_health = Arc::new(health_view);
        let mut dataplanes: Vec<(ListenerId, DataPlaneHandle)> =
            Vec::with_capacity(listeners.len());

        let start_res: Result<(), RuntimeError> = async {
            for listener in listeners {
                let lid = listener.bootstrap.id;
                let tls_mode = if let Some((_, cfg, _)) = config.initial_tls.get(&lid) {
                    let require_sni = listener.runtime.tls.as_ref().is_none_or(|t| t.require_sni);
                    ListenerTlsMode::TlsAlpn {
                        server_config: Arc::clone(cfg),
                        require_sni,
                    }
                } else if listener.runtime.tls.is_some() {
                    return Err(RuntimeError::MissingTlsBundle(lid));
                } else {
                    ListenerTlsMode::PlaintextHttp1
                };

                let handle = DataPlaneServer::start(
                    DataPlaneConfig {
                        listener_id: lid,
                        bind_addr: listener.bootstrap.bind_addr,
                        tls: tls_mode,
                        limits: listener.runtime.limits,
                        timeouts: listener.runtime.timeouts,
                        ssrf_policy: Arc::clone(&ssrf_policy),
                        shutdown_drain_timeout: config.shutdown_drain_timeout,
                        redaction_rules: RedactionRules::default(),
                        dns_resolver: config.dns_resolver.clone(),
                        upstream_tls_override: config.upstream_tls_override.clone(),
                    },
                    control_plane.snapshot_reader(),
                    emitter.clone(),
                    Arc::clone(&metrics),
                    Arc::clone(&shared_health),
                )
                .await?;

                dataplanes.push((lid, handle));
            }
            Ok(())
        }
        .await;

        if let Err(err) = start_res {
            for (_, dp) in dataplanes {
                dp.shutdown().await;
            }
            admin.shutdown().await;
            telemetry_consumer.shutdown().await;
            return Err(err);
        }

        Ok(Self {
            control_plane,
            admin,
            dataplanes,
            telemetry_consumer,
        })
    }

    /// Returns `(ListenerId, bound SocketAddr)` for every active data-plane listener.
    #[must_use]
    pub fn proxy_addrs(&self) -> Vec<(ListenerId, SocketAddr)> {
        self.dataplanes
            .iter()
            .map(|(lid, h)| (*lid, h.addr()))
            .collect()
    }

    /// Returns the bound admin Unix Domain Socket path, if running in UDS mode.
    #[must_use]
    pub fn admin_uds_path(&self) -> Option<&Path> {
        self.admin.uds_path()
    }

    /// Returns the bound admin loopback HTTP address, if running in HTTP mode.
    #[must_use]
    pub fn admin_http_addr(&self) -> Option<SocketAddr> {
        self.admin.http_addr()
    }

    /// Returns a reference to the running [`ControlPlaneService`].
    #[must_use]
    pub fn control_plane(&self) -> &Arc<ControlPlaneService> {
        &self.control_plane
    }

    /// Gracefully drains all proxy listeners, shuts down the admin server, and flushes telemetry.
    pub async fn shutdown_graceful(self, drain_timeout: Duration) -> Vec<ShutdownOutcome> {
        let mut outcomes = Vec::with_capacity(self.dataplanes.len());
        for (_, dp) in self.dataplanes {
            outcomes.push(dp.shutdown_graceful(drain_timeout).await);
        }
        self.admin.shutdown().await;
        self.telemetry_consumer.shutdown().await;
        outcomes
    }
}
