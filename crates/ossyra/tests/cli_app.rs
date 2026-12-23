//! Commands an operator uses to install and try Ossyra.

use std::process::Command;

use ossyra::{CliCommand, execute_command, parse_args, starter};

fn temp(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("ossyra-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn run(args: &[&str]) -> Result<String, String> {
    let cmd = parse_args(std::iter::once("ossyra").chain(args.iter().copied()))
        .map_err(|e| e.to_string())?;
    execute_command(cmd).await.map_err(|e| e.to_string())
}

#[tokio::test]
async fn init_writes_a_setup_with_a_private_token_and_never_overwrites() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp("init").join("setup");
    let dir_s = dir.to_str().unwrap();
    run(&[
        "init",
        "--dir",
        dir_s,
        "--listen",
        "127.0.0.1:18080",
        "--upstream",
        "127.0.0.1:13000",
    ])
    .await
    .unwrap();
    let token = dir.join(starter::TOKEN_FILE);
    assert_eq!(
        std::fs::metadata(&token).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(std::fs::read_to_string(&token).unwrap().len(), 64);
    let out = run(&[
        "validate",
        "--bootstrap",
        dir.join("bootstrap.toml").to_str().unwrap(),
        "--config",
        dir.join("ossyra.toml").to_str().unwrap(),
    ])
    .await
    .unwrap();
    assert!(out.contains("routes=1"), "{out}");
    assert!(run(&["init", "--dir", dir_s]).await.is_err());

    let url = run(&["console", "--dir", dir_s]).await.unwrap();
    assert!(url.starts_with("http://127.0.0.1:9180/#token="), "{url}");
}

#[tokio::test]
async fn backup_and_verify_audit_refuse_a_database_that_does_not_exist() {
    let dir = temp("missing");
    let missing = dir.join("nope.db");
    let out = dir.join("copy.db");
    for args in [
        vec!["verify-audit", "--db", missing.to_str().unwrap()],
        vec![
            "backup",
            "--db",
            missing.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ],
    ] {
        assert!(run(&args).await.is_err(), "{args:?}");
    }
    assert!(!missing.exists() && !out.exists());
}

#[test]
fn help_and_version_are_available() {
    assert!(matches!(
        parse_args(["ossyra", "--help"]),
        Ok(CliCommand::Help)
    ));
    assert!(matches!(parse_args(["ossyra"]), Ok(CliCommand::Help)));
    assert!(matches!(
        parse_args(["ossyra", "--version"]),
        Ok(CliCommand::Version)
    ));
}

#[tokio::test]
async fn https_listener_starts_from_certificate_files() {
    let dir = temp("tls").join("setup");
    let any = "127.0.0.1:0".parse().unwrap();
    starter::write_starter_setup(&dir, any, "127.0.0.1:13001".parse().unwrap()).unwrap();
    let certs = dir.join(starter::CERT_DIR);
    std::fs::create_dir(&certs).unwrap();
    let status = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
        ])
        .args(["-addext", "subjectAltName=DNS:localhost"])
        .arg("-keyout")
        .arg(certs.join("key.pem"))
        .arg("-out")
        .arg(certs.join("cert.pem"))
        .output()
        .expect("openssl")
        .status;
    assert!(status.success());
    use std::os::unix::fs::PermissionsExt;
    for file in ["key.pem", "cert.pem"] {
        std::fs::set_permissions(certs.join(file), std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let real = std::fs::canonicalize(&certs).unwrap();
    let config = dir.join(starter::CONFIG_FILE);
    let toml = std::fs::read_to_string(&config).unwrap().replace(
        "[listeners.runtime.limits]",
        &format!(
            "[listeners.runtime.tls]\ncert_ref = \"file://{0}/cert.pem\"\nkey_ref = \"file://{0}/key.pem\"\nrequire_sni = true\n\n[listeners.runtime.limits]",
            real.display()
        ),
    );
    std::fs::write(&config, toml).unwrap();

    let runtime = ossyra::OssyraRuntime::start(starter::runtime_config(&dir, any).unwrap())
        .await
        .unwrap();
    assert_eq!(runtime.proxy_addrs().len(), 1);
    runtime
        .shutdown_graceful(std::time::Duration::from_secs(1))
        .await;
}

#[test]
fn empty_xdg_config_home_falls_back_to_the_home_directory() {
    let home = temp("xdg");
    let out = Command::new(env!("CARGO_BIN_EXE_ossyra"))
        .arg("console")
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", "")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    let expected = home.join(".config/ossyra/admin.token");
    assert!(err.contains(expected.to_str().unwrap()), "{err}");
}
