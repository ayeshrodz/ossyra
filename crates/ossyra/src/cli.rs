//! Pure-Rust CLI parser and subcommand executor (`init`, `validate`, `start`, `status`, `backup`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use ossyra_admin::{AdminTransport, validate_loopback_host};
use ossyra_controlplane::{
    ControlPlaneService, StaticProxyConfig, load_bootstrap_file, load_static_config_file,
};
use ossyra_domain::{BootstrapConfig, SecretRef, SecretScope};
use ossyra_storage::{ScopePolicy, ScopedSecretReader, SecretStoreConfig, SqliteStorage};
use ossyra_telemetry::{DataPlaneHealthView, TelemetryMetrics};
use thiserror::Error;
use tokio::net::{TcpStream, UnixStream};

use crate::runtime::{OssyraRuntime, RuntimeConfig};

/// Parsed CLI subcommand.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CliCommand {
    Init {
        dir: PathBuf,
    },
    Validate {
        bootstrap: PathBuf,
        config: PathBuf,
    },
    Start {
        bootstrap: PathBuf,
        config: PathBuf,
        db: PathBuf,
        socket: Option<PathBuf>,
        admin_http: Option<SocketAddr>,
        admin_token_env: Option<String>,
    },
    Status {
        socket: Option<PathBuf>,
        admin_url: Option<String>,
        token_env: Option<String>,
    },
    Backup {
        db: PathBuf,
        out: PathBuf,
    },
}

/// Errors returned by CLI argument parsing or execution.
#[derive(Debug, Error)]
pub enum CliError {
    #[error("invalid arguments: {0}")]
    InvalidArgs(String),
    #[error("command failed: {0}")]
    Execution(String),
}

/// Parses command-line arguments (including `argv[0]`) into a [`CliCommand`].
pub fn parse_args<I, S>(args: I) -> Result<CliCommand, CliError>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut iter = args.into_iter().map(Into::into);
    let _bin = iter.next();
    let sub = iter.next().ok_or_else(|| {
        CliError::InvalidArgs(
            "expected subcommand: init | validate | start | status | backup".to_owned(),
        )
    })?;

    let rest: Vec<String> = iter.collect();
    match sub.as_str() {
        "init" => {
            let mut dir = PathBuf::from(".");
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--dir" => {
                        i += 1;
                        dir = PathBuf::from(require_value(&rest, i, "--dir")?);
                    }
                    other => return Err(CliError::InvalidArgs(format!("unknown flag '{other}'"))),
                }
                i += 1;
            }
            Ok(CliCommand::Init { dir })
        }
        "validate" => {
            let mut bootstrap = None;
            let mut config = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--bootstrap" => {
                        i += 1;
                        bootstrap = Some(PathBuf::from(require_value(&rest, i, "--bootstrap")?));
                    }
                    "--config" => {
                        i += 1;
                        config = Some(PathBuf::from(require_value(&rest, i, "--config")?));
                    }
                    other => return Err(CliError::InvalidArgs(format!("unknown flag '{other}'"))),
                }
                i += 1;
            }
            Ok(CliCommand::Validate {
                bootstrap: bootstrap.ok_or_else(|| {
                    CliError::InvalidArgs("missing --bootstrap <path>".to_owned())
                })?,
                config: config
                    .ok_or_else(|| CliError::InvalidArgs("missing --config <path>".to_owned()))?,
            })
        }
        "start" => {
            let mut bootstrap = None;
            let mut config = None;
            let mut db = PathBuf::from("ossyra.db");
            let mut socket = None;
            let mut admin_http = None;
            let mut admin_token_env = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--bootstrap" => {
                        i += 1;
                        bootstrap = Some(PathBuf::from(require_value(&rest, i, "--bootstrap")?));
                    }
                    "--config" => {
                        i += 1;
                        config = Some(PathBuf::from(require_value(&rest, i, "--config")?));
                    }
                    "--db" => {
                        i += 1;
                        db = PathBuf::from(require_value(&rest, i, "--db")?);
                    }
                    "--socket" => {
                        i += 1;
                        socket = Some(PathBuf::from(require_value(&rest, i, "--socket")?));
                    }
                    "--admin-http" => {
                        i += 1;
                        let raw = require_value(&rest, i, "--admin-http")?;
                        let addr: SocketAddr = raw.parse().map_err(|e| {
                            CliError::InvalidArgs(format!("invalid --admin-http '{raw}': {e}"))
                        })?;
                        admin_http = Some(addr);
                    }
                    "--admin-token-env" => {
                        i += 1;
                        admin_token_env =
                            Some(require_value(&rest, i, "--admin-token-env")?.to_owned());
                    }
                    other => return Err(CliError::InvalidArgs(format!("unknown flag '{other}'"))),
                }
                i += 1;
            }
            Ok(CliCommand::Start {
                bootstrap: bootstrap.ok_or_else(|| {
                    CliError::InvalidArgs("missing --bootstrap <path>".to_owned())
                })?,
                config: config
                    .ok_or_else(|| CliError::InvalidArgs("missing --config <path>".to_owned()))?,
                db,
                socket,
                admin_http,
                admin_token_env,
            })
        }
        "status" => {
            let mut socket = None;
            let mut admin_url = None;
            let mut token_env = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--socket" => {
                        i += 1;
                        socket = Some(PathBuf::from(require_value(&rest, i, "--socket")?));
                    }
                    "--admin-url" => {
                        i += 1;
                        admin_url = Some(require_value(&rest, i, "--admin-url")?.to_owned());
                    }
                    "--token-env" => {
                        i += 1;
                        token_env = Some(require_value(&rest, i, "--token-env")?.to_owned());
                    }
                    other => return Err(CliError::InvalidArgs(format!("unknown flag '{other}'"))),
                }
                i += 1;
            }
            if socket.is_none() && admin_url.is_none() {
                return Err(CliError::InvalidArgs(
                    "status requires --socket <uds> or --admin-url <url>".to_owned(),
                ));
            }
            Ok(CliCommand::Status {
                socket,
                admin_url,
                token_env,
            })
        }
        "backup" => {
            let mut db = None;
            let mut out = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--db" => {
                        i += 1;
                        db = Some(PathBuf::from(require_value(&rest, i, "--db")?));
                    }
                    "--out" => {
                        i += 1;
                        out = Some(PathBuf::from(require_value(&rest, i, "--out")?));
                    }
                    other => return Err(CliError::InvalidArgs(format!("unknown flag '{other}'"))),
                }
                i += 1;
            }
            Ok(CliCommand::Backup {
                db: db.ok_or_else(|| CliError::InvalidArgs("missing --db <path>".to_owned()))?,
                out: out.ok_or_else(|| CliError::InvalidArgs("missing --out <path>".to_owned()))?,
            })
        }
        other => Err(CliError::InvalidArgs(format!(
            "unknown subcommand '{other}'; expected init | validate | start | status | backup"
        ))),
    }
}

fn require_value<'a>(args: &'a [String], idx: usize, flag: &str) -> Result<&'a str, CliError> {
    args.get(idx)
        .map(String::as_str)
        .ok_or_else(|| CliError::InvalidArgs(format!("missing value for {flag}")))
}

/// Executes a parsed [`CliCommand`], returning user-facing stdout text on success.
pub async fn execute_command(cmd: CliCommand) -> Result<String, CliError> {
    match cmd {
        CliCommand::Init { dir } => {
            std::fs::create_dir_all(&dir)
                .map_err(|e| CliError::Execution(format!("failed to create dir: {e}")))?;
            let bootstrap_path = dir.join("bootstrap.toml");
            let config_path = dir.join("ossyra.toml");

            let bootstrap_toml = toml::to_string_pretty(&BootstrapConfig::default())
                .map_err(|e| CliError::Execution(e.to_string()))?;
            let static_toml = toml::to_string_pretty(&StaticProxyConfig::default())
                .map_err(|e| CliError::Execution(e.to_string()))?;

            write_create_new(&bootstrap_path, bootstrap_toml.as_bytes()).map_err(|e| {
                CliError::Execution(format!(
                    "failed to create {}: {e}",
                    bootstrap_path.display()
                ))
            })?;
            write_create_new(&config_path, static_toml.as_bytes()).map_err(|e| {
                CliError::Execution(format!("failed to create {}: {e}", config_path.display()))
            })?;

            Ok(format!(
                "Initialized safe defaults in {}\n  - {}\n  - {}",
                dir.display(),
                bootstrap_path.display(),
                config_path.display()
            ))
        }
        CliCommand::Validate { bootstrap, config } => {
            let boot = load_bootstrap_file(&bootstrap)
                .map_err(|e| CliError::Execution(format!("bootstrap validation failed: {e}")))?;
            let static_cfg = load_static_config_file(&config).map_err(|e| {
                CliError::Execution(format!("static config validation failed: {e}"))
            })?;

            let storage = SqliteStorage::open_in_memory()
                .map_err(|e| CliError::Execution(format!("storage init failed: {e}")))?;
            let metrics = Arc::new(TelemetryMetrics::default());
            let health = DataPlaneHealthView::new(metrics);
            let svc = ControlPlaneService::bootstrap(boot, static_cfg, storage, None, health)
                .map_err(|e| {
                    CliError::Execution(format!("policy/snapshot validation failed: {e}"))
                })?;
            let status = svc
                .status()
                .map_err(|e| CliError::Execution(e.to_string()))?;
            Ok(format!(
                "Configuration valid (generation={}, applications={}, routes={}, upstreams={})",
                status.snapshot_generation,
                status.inventory.applications,
                status.inventory.routes,
                status.inventory.upstreams
            ))
        }
        CliCommand::Start {
            bootstrap,
            config,
            db,
            socket,
            admin_http,
            admin_token_env,
        } => {
            let boot =
                load_bootstrap_file(&bootstrap).map_err(|e| CliError::Execution(e.to_string()))?;
            let static_cfg =
                load_static_config_file(&config).map_err(|e| CliError::Execution(e.to_string()))?;

            let admin_transport = if let Some(bind_addr) = admin_http {
                let var = admin_token_env.ok_or_else(|| {
                    CliError::InvalidArgs(
                        "--admin-http requires --admin-token-env <VAR>".to_owned(),
                    )
                })?;
                let token_ref = SecretRef::parse(&format!("env://{var}"))
                    .map_err(|e| CliError::InvalidArgs(e.to_string()))?;
                let mut store_cfg = SecretStoreConfig::default();
                store_cfg.scopes.insert(
                    SecretScope::AdminToken,
                    ScopePolicy {
                        allowed_env_vars: BTreeSet::from([var]),
                        ..ScopePolicy::default()
                    },
                );
                let reader = Arc::new(ScopedSecretReader::new(SecretScope::AdminToken, store_cfg));
                AdminTransport::LoopbackHttp {
                    bind_addr,
                    token_ref,
                    secret_reader: reader,
                }
            } else {
                AdminTransport::UnixSocket {
                    path: socket.unwrap_or_else(|| PathBuf::from("ossyra-admin.sock")),
                    allowed_uid: None,
                }
            };

            let runtime = OssyraRuntime::start(RuntimeConfig {
                bootstrap: boot,
                static_config: static_cfg,
                db_path: Some(db),
                admin_transport,
                static_config_path: Some(config),
                tls_secrets: None,
                initial_tls: BTreeMap::new(),
                dns_resolver: None,
                upstream_tls_override: None,
                ssrf_policy_override: None,
                shutdown_drain_timeout: Duration::from_secs(10),
            })
            .await
            .map_err(|e| CliError::Execution(e.to_string()))?;

            // Wait for shutdown notification.
            wait_for_shutdown_signal().await;
            let _ = runtime.shutdown_graceful(Duration::from_secs(10)).await;
            Ok("Ossyra shut down cleanly".to_owned())
        }
        CliCommand::Status {
            socket,
            admin_url,
            token_env,
        } => {
            const STATUS_TIMEOUT: Duration = Duration::from_secs(5);
            const MAX_STATUS_BYTES: usize = 1024 * 1024;

            if let Some(uds_path) = socket {
                tokio::time::timeout(STATUS_TIMEOUT, async move {
                    let stream = UnixStream::connect(&uds_path)
                        .await
                        .map_err(|e| CliError::Execution(format!("UDS connect failed: {e}")))?;
                    let (mut sender, conn) = http1::handshake(TokioIo::new(stream))
                        .await
                        .map_err(|e| CliError::Execution(e.to_string()))?;
                    let task = tokio::spawn(async move {
                        let _ = conn.await;
                    });
                    let req = Request::builder()
                        .method(Method::GET)
                        .uri("/api/v1/status")
                        .header("host", "localhost")
                        .body(Full::new(Bytes::new()))
                        .map_err(|e| CliError::Execution(e.to_string()))?;
                    let resp = sender
                        .send_request(req)
                        .await
                        .map_err(|e| CliError::Execution(e.to_string()))?;
                    let status = resp.status();
                    let bytes = Limited::new(resp.into_body(), MAX_STATUS_BYTES)
                        .collect()
                        .await
                        .map_err(|e| CliError::Execution(format!("status response failed: {e}")))?
                        .to_bytes();
                    task.abort();
                    if !status.is_success() {
                        return Err(CliError::Execution(format!(
                            "admin returned HTTP {status}: {}",
                            String::from_utf8_lossy(&bytes)
                        )));
                    }
                    Ok(String::from_utf8_lossy(&bytes).into_owned())
                })
                .await
                .map_err(|_| CliError::Execution("status request timed out".to_owned()))?
            } else if let Some(url) = admin_url {
                let authority = url
                    .strip_prefix("http://")
                    .ok_or_else(|| {
                        CliError::InvalidArgs(
                            "--admin-url must start with http:// and target loopback".to_owned(),
                        )
                    })?
                    .trim_end_matches('/');
                validate_loopback_host(Some(authority)).map_err(|_| {
                    CliError::InvalidArgs(format!(
                        "--admin-url '{url}' must target loopback (localhost, 127.0.0.1, or [::1])"
                    ))
                })?;
                let authority = authority.to_owned();
                tokio::time::timeout(STATUS_TIMEOUT, async move {
                    let stream = TcpStream::connect(&authority)
                        .await
                        .map_err(|e| CliError::Execution(format!("HTTP connect failed: {e}")))?;
                    let (mut sender, conn) = http1::handshake(TokioIo::new(stream))
                        .await
                        .map_err(|e| CliError::Execution(e.to_string()))?;
                    let task = tokio::spawn(async move {
                        let _ = conn.await;
                    });
                    let mut builder = Request::builder()
                        .method(Method::GET)
                        .uri("/api/v1/status")
                        .header("host", &authority);
                    if let Some(var) = token_env {
                        let tok = std::env::var(&var).map_err(|_| {
                            CliError::Execution(format!("token env var '{var}' is not set"))
                        })?;
                        builder = builder.header("authorization", format!("Bearer {tok}"));
                    }
                    let req = builder
                        .body(Full::new(Bytes::new()))
                        .map_err(|e| CliError::Execution(e.to_string()))?;
                    let resp = sender
                        .send_request(req)
                        .await
                        .map_err(|e| CliError::Execution(e.to_string()))?;
                    let status = resp.status();
                    let bytes = Limited::new(resp.into_body(), MAX_STATUS_BYTES)
                        .collect()
                        .await
                        .map_err(|e| CliError::Execution(format!("status response failed: {e}")))?
                        .to_bytes();
                    task.abort();
                    if !status.is_success() {
                        return Err(CliError::Execution(format!(
                            "admin returned HTTP {status}: {}",
                            String::from_utf8_lossy(&bytes)
                        )));
                    }
                    Ok(String::from_utf8_lossy(&bytes).into_owned())
                })
                .await
                .map_err(|_| CliError::Execution("status request timed out".to_owned()))?
            } else {
                Err(CliError::InvalidArgs(
                    "status requires --socket or --admin-url".to_owned(),
                ))
            }
        }
        CliCommand::Backup { db, out } => {
            let storage = SqliteStorage::open(&db)
                .map_err(|e| CliError::Execution(format!("failed to open DB: {e}")))?;
            storage
                .backup_to(&out)
                .map_err(|e| CliError::Execution(format!("backup failed: {e}")))?;
            Ok(format!("Backup written to {}", out.display()))
        }
    }
}

fn write_create_new(path: &std::path::Path, contents: &[u8]) -> std::io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(contents)?;
    file.sync_all()
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = match signal(SignalKind::terminate()) {
            Ok(s) => s,
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
                return;
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
