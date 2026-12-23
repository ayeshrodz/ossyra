//! Pure-Rust CLI parser and subcommand executor (`init`, `validate`, `start`, `status`, `backup`).

use ossyra_domain::UpstreamHost;
use std::collections::{BTreeMap, BTreeSet};
use std::io::IsTerminal as _;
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
use ossyra_controlplane::{ControlPlaneService, load_bootstrap_file, load_static_config_file};
use ossyra_domain::{SecretRef, SecretScope};
use ossyra_storage::{ScopePolicy, ScopedSecretReader, SecretStoreConfig, SqliteStorage};
use ossyra_telemetry::{DataPlaneHealthView, TelemetryMetrics};
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream, UnixStream};

use crate::runtime::{OssyraRuntime, RuntimeConfig};
use crate::starter;

/// Parsed CLI subcommand.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CliCommand {
    Init {
        dir: PathBuf,
        listen: SocketAddr,
        upstream: SocketAddr,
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
        tls_dir: Option<PathBuf>,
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
    VerifyAudit {
        db: PathBuf,
    },
    Run {
        dir: PathBuf,
        admin_http: SocketAddr,
    },
    Demo {
        dir: PathBuf,
        listen: Option<SocketAddr>,
        upstream: Option<SocketAddr>,
        admin_http: SocketAddr,
    },
    Console {
        dir: PathBuf,
        admin_http: SocketAddr,
    },
    Help,
    Version,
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
    let Some(sub) = iter.next() else {
        return Ok(CliCommand::Help);
    };

    let rest: Vec<String> = iter.collect();
    match sub.as_str() {
        "help" | "--help" | "-h" => Ok(CliCommand::Help),
        "version" | "--version" | "-V" => Ok(CliCommand::Version),
        "init" => {
            let flags = parse_flags(&rest, &["--dir", "--listen", "--upstream"])?;
            Ok(CliCommand::Init {
                dir: flags
                    .get("--dir")
                    .map_or_else(|| PathBuf::from("."), PathBuf::from),
                listen: addr_flag(&flags, "--listen", DEFAULT_LISTEN)?,
                upstream: addr_flag(&flags, "--upstream", DEFAULT_UPSTREAM)?,
            })
        }
        "run" => {
            let flags = parse_flags(&rest, &["--dir", "--admin-http"])?;
            Ok(CliCommand::Run {
                dir: flags.get("--dir").map_or_else(default_dir, PathBuf::from),
                admin_http: addr_flag(&flags, "--admin-http", DEFAULT_ADMIN)?,
            })
        }
        "console" => {
            let flags = parse_flags(&rest, &["--dir", "--admin-http"])?;
            Ok(CliCommand::Console {
                dir: flags.get("--dir").map_or_else(default_dir, PathBuf::from),
                admin_http: addr_flag(&flags, "--admin-http", DEFAULT_ADMIN)?,
            })
        }
        "demo" => {
            let flags = parse_flags(&rest, &["--dir", "--listen", "--upstream", "--admin-http"])?;
            Ok(CliCommand::Demo {
                dir: flags.get("--dir").map_or_else(
                    || default_dir().with_file_name("ossyra-demo"),
                    PathBuf::from,
                ),
                listen: optional_addr(&flags, "--listen", DEFAULT_LISTEN)?,
                upstream: optional_addr(&flags, "--upstream", DEFAULT_UPSTREAM)?,
                admin_http: addr_flag(&flags, "--admin-http", DEFAULT_ADMIN)?,
            })
        }
        "verify-audit" => {
            let flags = parse_flags(&rest, &["--db"])?;
            Ok(CliCommand::VerifyAudit {
                db: flags
                    .get("--db")
                    .map(PathBuf::from)
                    .ok_or_else(|| CliError::InvalidArgs("missing --db <path>".to_owned()))?,
            })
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
            let mut tls_dir = None;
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
                    "--tls-dir" => {
                        i += 1;
                        tls_dir = Some(PathBuf::from(require_value(&rest, i, "--tls-dir")?));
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
                tls_dir,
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
            "unknown subcommand '{other}'; run `ossyra help`"
        ))),
    }
}

const DEFAULT_LISTEN: &str = "127.0.0.1:8080";
const DEFAULT_UPSTREAM: &str = "127.0.0.1:3000";
const DEFAULT_ADMIN: &str = "127.0.0.1:9180";

const HELP: &str = "Ossyra: self-hosted application-edge proxy

Try it:
  ossyra demo                 proxy + sample app + web console, one command

Set it up for your app:
  ossyra init --dir DIR [--listen ADDR] [--upstream ADDR]
  ossyra run  --dir DIR [--admin-http ADDR]
  ossyra console --dir DIR    print the web console sign-in link

Advanced:
  ossyra validate --bootstrap FILE --config FILE
  ossyra start --bootstrap FILE --config FILE [--db FILE] [--socket PATH]
               [--admin-http ADDR --admin-token-env VAR] [--tls-dir DIR]
  ossyra status --socket PATH | --admin-url URL [--token-env VAR]
  ossyra backup --db FILE --out FILE
  ossyra verify-audit --db FILE

Defaults: proxy 127.0.0.1:8080, upstream 127.0.0.1:3000, console 127.0.0.1:9180.";

/// `$XDG_CONFIG_HOME/ossyra`, else `~/.config/ossyra`, else `./ossyra-setup`.
fn default_dir() -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .map_or_else(|| PathBuf::from("ossyra-setup"), |base| base.join("ossyra"))
}

fn parse_flags<'a>(
    args: &'a [String],
    allowed: &[&str],
) -> Result<BTreeMap<&'a str, &'a str>, CliError> {
    let mut out = BTreeMap::new();
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        if !allowed.contains(&flag) {
            return Err(CliError::InvalidArgs(format!("unknown flag '{flag}'")));
        }
        out.insert(flag, require_value(args, i + 1, flag)?);
        i += 2;
    }
    Ok(out)
}

fn addr_flag(
    flags: &BTreeMap<&str, &str>,
    name: &str,
    default: &str,
) -> Result<SocketAddr, CliError> {
    let raw = flags.get(name).copied().unwrap_or(default);
    raw.parse()
        .map_err(|e| CliError::InvalidArgs(format!("invalid {name} '{raw}': {e}")))
}

/// An address flag, or `None` when the user did not pass it.
fn optional_addr(
    flags: &std::collections::BTreeMap<&str, &str>,
    name: &str,
    default: &str,
) -> Result<Option<SocketAddr>, CliError> {
    flags
        .get(name)
        .map(|_| addr_flag(flags, name, default))
        .transpose()
}

/// The addresses `demo` must use. An existing setup wins over the defaults, and flags that
/// disagree with it are an error rather than silently ignored.
fn demo_addresses(
    dir: &std::path::Path,
    listen: Option<SocketAddr>,
    upstream: Option<SocketAddr>,
) -> Result<(SocketAddr, SocketAddr), String> {
    let config_path = dir.join(starter::CONFIG_FILE);
    if !config_path.exists() {
        let parse = |s: &str| s.parse::<SocketAddr>().map_err(|e| e.to_string());
        return Ok((
            listen.map_or_else(|| parse(DEFAULT_LISTEN), Ok)?,
            upstream.map_or_else(|| parse(DEFAULT_UPSTREAM), Ok)?,
        ));
    }

    let config = load_static_config_file(&config_path).map_err(|e| e.to_string())?;
    let existing_listen = config.listeners.first().map(|l| l.bootstrap.bind_addr);
    let existing_upstream = config
        .upstreams
        .first()
        .and_then(|u| u.targets.first())
        .and_then(|t| match t.host {
            UpstreamHost::LiteralIp(ip) => Some(SocketAddr::new(ip, t.port)),
            UpstreamHost::Hostname(_) => None,
        });
    let (Some(existing_listen), Some(existing_upstream)) = (existing_listen, existing_upstream)
    else {
        return Err(format!(
            "{} is not a demo setup; use `ossyra run` or another --dir",
            config_path.display()
        ));
    };
    if listen.is_some_and(|a| a != existing_listen)
        || upstream.is_some_and(|a| a != existing_upstream)
    {
        return Err(format!(
            "{} already forwards {existing_listen} to {existing_upstream}; delete it to change addresses",
            dir.display()
        ));
    }
    Ok((existing_listen, existing_upstream))
}

fn require_existing_db(db: &std::path::Path) -> Result<(), CliError> {
    if db.is_file() {
        Ok(())
    } else {
        Err(CliError::Execution(format!(
            "database {} does not exist",
            db.display()
        )))
    }
}

fn console_url(dir: &std::path::Path, admin: SocketAddr) -> Result<String, CliError> {
    let path = dir.join(starter::TOKEN_FILE);
    let token = std::fs::read_to_string(&path)
        .map_err(|e| CliError::Execution(format!("cannot read {}: {e}", path.display())))?;
    Ok(format!("http://{admin}/#token={}", token.trim()))
}

/// Runs a setup directory until SIGINT or SIGTERM.
async fn serve_setup(dir: &std::path::Path, admin_http: SocketAddr) -> Result<String, CliError> {
    let config = starter::runtime_config(dir, admin_http).map_err(CliError::Execution)?;
    let runtime = OssyraRuntime::start(config)
        .await
        .map_err(|e| CliError::Execution(e.to_string()))?;
    for (_, addr) in runtime.proxy_addrs() {
        println!("Proxy listening on {addr}");
    }
    if let Some(admin) = runtime.admin_http_addr() {
        // The sign-in link carries the token, so it is never written to a service log.
        if std::io::stdout().is_terminal() {
            println!("Web console: {}", console_url(dir, admin)?);
        } else {
            println!(
                "Web console: http://{admin}/ (sign-in link: ossyra console --dir {})",
                dir.display()
            );
        }
    }
    println!("Press Ctrl+C to stop.");
    wait_for_shutdown_signal().await;
    let _ = runtime.shutdown_graceful(Duration::from_secs(10)).await;
    Ok("Ossyra shut down cleanly".to_owned())
}

fn require_value<'a>(args: &'a [String], idx: usize, flag: &str) -> Result<&'a str, CliError> {
    args.get(idx)
        .map(String::as_str)
        .ok_or_else(|| CliError::InvalidArgs(format!("missing value for {flag}")))
}

/// Executes a parsed [`CliCommand`], returning user-facing stdout text on success.
pub async fn execute_command(cmd: CliCommand) -> Result<String, CliError> {
    match cmd {
        CliCommand::Help => Ok(HELP.to_owned()),
        CliCommand::Version => Ok(format!("ossyra {}", env!("CARGO_PKG_VERSION"))),
        CliCommand::Init {
            dir,
            listen,
            upstream,
        } => {
            starter::write_starter_setup(&dir, listen, upstream)
                .map_err(|e| CliError::Execution(format!("init failed: {e}")))?;
            Ok(format!(
                "Created a setup in {dir}: requests to {listen} are forwarded to {upstream}.\nNext: ossyra run --dir {dir}",
                dir = dir.display()
            ))
        }
        CliCommand::Run { dir, admin_http } => serve_setup(&dir, admin_http).await,
        CliCommand::Console { dir, admin_http } => console_url(&dir, admin_http),
        CliCommand::Demo {
            dir,
            listen,
            upstream,
            admin_http,
        } => {
            let (listen, upstream) =
                demo_addresses(&dir, listen, upstream).map_err(CliError::Execution)?;
            let backend = TcpListener::bind(upstream).await.map_err(|e| {
                CliError::Execution(format!(
                    "cannot start the sample app on {upstream}: {e} (choose another with --upstream)"
                ))
            })?;
            let upstream = backend
                .local_addr()
                .map_err(|e| CliError::Execution(e.to_string()))?;
            if !dir.join(starter::CONFIG_FILE).exists() {
                starter::write_starter_setup(&dir, listen, upstream)
                    .map_err(|e| CliError::Execution(format!("init failed: {e}")))?;
            }
            println!("Demo setup: {} (delete it to start over)", dir.display());
            println!("Try:  curl 'http://{listen}/hello?q=shoes'\n");
            tokio::spawn(starter::serve_sample_backend(backend));
            serve_setup(&dir, admin_http).await
        }
        CliCommand::VerifyAudit { db } => {
            require_existing_db(&db)?;
            let storage = SqliteStorage::open(&db)
                .map_err(|e| CliError::Execution(format!("failed to open DB: {e}")))?;
            let chain = storage
                .verify_audit_chain()
                .map_err(|e| CliError::Execution(format!("audit chain INVALID: {e}")))?;
            Ok(format!(
                "Audit chain verified: {} records, head {}",
                chain.record_count,
                chain
                    .head_hash
                    .map_or_else(|| "none".to_owned(), |h| h.to_string())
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
            tls_dir,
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

            let tls_dir = tls_dir.unwrap_or_else(|| {
                config
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| std::path::Path::new("."))
                    .join(starter::CERT_DIR)
            });
            let (tls_secrets, initial_tls) =
                starter::load_listener_tls(&static_cfg, &tls_dir).map_err(CliError::Execution)?;

            let runtime = OssyraRuntime::start(RuntimeConfig {
                bootstrap: boot,
                static_config: static_cfg,
                db_path: Some(db),
                admin_transport,
                static_config_path: Some(config),
                tls_secrets,
                initial_tls,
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
            require_existing_db(&db)?;
            let storage = SqliteStorage::open(&db)
                .map_err(|e| CliError::Execution(format!("failed to open DB: {e}")))?;
            storage
                .backup_to(&out)
                .map_err(|e| CliError::Execution(format!("backup failed: {e}")))?;
            Ok(format!("Backup written to {}", out.display()))
        }
    }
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

#[cfg(test)]
mod demo_tests {
    use super::*;

    #[test]
    fn a_second_demo_run_keeps_the_existing_addresses_and_rejects_different_flags() {
        let dir = std::env::temp_dir().join(format!("ossyra-demo-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let listen: SocketAddr = "127.0.0.1:31080".parse().unwrap();
        let upstream: SocketAddr = "127.0.0.1:31300".parse().unwrap();
        starter::write_starter_setup(&dir, listen, upstream).unwrap();

        assert_eq!(demo_addresses(&dir, None, None), Ok((listen, upstream)));
        assert_eq!(
            demo_addresses(&dir, Some(listen), None),
            Ok((listen, upstream))
        );
        let other = "127.0.0.1:31081".parse().unwrap();
        assert!(demo_addresses(&dir, Some(other), None).is_err());
        assert!(demo_addresses(&dir, None, Some(other)).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
