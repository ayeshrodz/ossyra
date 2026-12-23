//! Operator-facing behaviour: starter setup, web console, and blocking rules end to end.

use std::net::SocketAddr;

use ossyra::{OssyraRuntime, starter};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct Running {
    runtime: OssyraRuntime,
    proxy: SocketAddr,
    admin: SocketAddr,
    token: String,
    dir: std::path::PathBuf,
}

async fn boot(name: &str) -> Running {
    let dir = std::env::temp_dir().join(format!("ossyra-console-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend.local_addr().unwrap();
    tokio::spawn(starter::serve_sample_backend(backend));

    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    starter::write_starter_setup(&dir, any, backend_addr).unwrap();
    let config = starter::runtime_config(&dir, any).unwrap();
    let runtime = OssyraRuntime::start(config).await.unwrap();
    let proxy = runtime.proxy_addrs()[0].1;
    let admin = runtime.admin_http_addr().unwrap();
    let token = std::fs::read_to_string(dir.join("admin.token")).unwrap();
    Running {
        runtime,
        proxy,
        admin,
        token,
        dir,
    }
}

async fn send(addr: SocketAddr, request: String) -> (u16, String) {
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(request.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tcp.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text.split_whitespace().nth(1).unwrap().parse().unwrap();
    (status, text)
}

async fn proxy_get(run: &Running, target: &str) -> (u16, String) {
    send(
        run.proxy,
        format!("GET {target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
    )
    .await
}

async fn admin(run: &Running, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
    let body = body.map(|v| v.to_string()).unwrap_or_default();
    let content_type = if body.is_empty() {
        ""
    } else {
        "Content-Type: application/json\r\n"
    };
    let (status, text) = send(
        run.admin,
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nAuthorization: Bearer {token}\r\n{content_type}Content-Length: {len}\r\nConnection: close\r\n\r\n{body}",
            addr = run.admin,
            token = run.token,
            len = body.len(),
        ),
    )
    .await;
    let json = text
        .split_once("\r\n\r\n")
        .and_then(|(_, b)| serde_json::from_str(b).ok())
        .unwrap_or(Value::Null);
    (status, json)
}

async fn activate_rule(run: &Running, rule: Value) -> String {
    let (status, created) = admin(run, "POST", "/api/v1/rules", Some(rule)).await;
    assert_eq!(status, 201, "{created}");
    let policy = created["policy_id"].as_str().unwrap().to_owned();
    let version = created["policy_version_id"].as_str().unwrap().to_owned();
    for (step, body) in [
        ("validate", json!({"version_id": version})),
        (
            "approve",
            json!({"version_id": version, "rationale": "test"}),
        ),
        (
            "activate",
            json!({"version_id": version, "confirm_direct": true}),
        ),
    ] {
        let path = format!("/api/v1/policies/{policy}/{step}");
        let (status, body) = admin(run, "POST", &path, Some(body)).await;
        assert_eq!(status, 200, "{step}: {body}");
    }
    policy
}

#[tokio::test]
async fn starter_setup_proxies_to_the_backend_out_of_the_box() {
    let run = boot("proxy").await;
    let (status, body) = proxy_get(&run, "/hello").await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("sample backend"), "{body}");
    run.runtime
        .shutdown_graceful(std::time::Duration::from_secs(1))
        .await;
    let _ = std::fs::remove_dir_all(&run.dir);
}

#[tokio::test]
async fn blocking_rule_is_created_activated_reported_and_rolled_back() {
    let run = boot("rules").await;
    assert_eq!(proxy_get(&run, "/s?q=union+select").await.0, 200);

    let policy = activate_rule(
        &run,
        json!({"name": "no sqli", "target": "query", "pattern": "union+select"}),
    )
    .await;
    assert_eq!(proxy_get(&run, "/s?q=UNION+SELECT").await.0, 403);
    assert_eq!(proxy_get(&run, "/s?q=shoes").await.0, 200);

    let mut events = Value::Null;
    for _ in 0..100 {
        let (status, body) = admin(&run, "GET", "/api/v1/events?limit=10", None).await;
        assert_eq!(status, 200, "{body}");
        events = body;
        if events.as_array().is_some_and(|a| !a.is_empty()) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(!events.as_array().unwrap().is_empty(), "no events recorded");
    assert!(
        !events.to_string().contains("UNION"),
        "query must be redacted"
    );

    let path = format!("/api/v1/policies/{policy}/rollback");
    let (status, body) = admin(&run, "POST", &path, Some(json!({}))).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(proxy_get(&run, "/s?q=union+select").await.0, 200);

    run.runtime
        .shutdown_graceful(std::time::Duration::from_secs(1))
        .await;
    let _ = std::fs::remove_dir_all(&run.dir);
}

#[tokio::test]
async fn console_page_is_public_but_data_and_other_origins_are_not() {
    let run = boot("console").await;
    let addr = run.admin;

    let (status, page) = send(
        addr,
        format!("GET / HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 200);
    let lower = page.to_ascii_lowercase();
    assert!(lower.contains("content-security-policy: default-src 'none'"));
    assert!(!page.contains(&run.token));
    for asset in ["/app.js", "/app.css"] {
        let (status, _) = send(
            addr,
            format!("GET {asset} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert_eq!(status, 200, "{asset}");
    }

    let (status, _) = send(
        addr,
        format!("GET /api/v1/status HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 401);

    // Another page on the same machine (different port) is a different origin.
    for origin in ["http://127.0.0.1:1", "https://evil.test", "null"] {
        let (status, _) = send(
            addr,
            format!(
                "GET /api/v1/status HTTP/1.1\r\nHost: {addr}\r\nOrigin: {origin}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
                run.token
            ),
        )
        .await;
        assert_eq!(status, 403, "{origin}");
    }

    run.runtime
        .shutdown_graceful(std::time::Duration::from_secs(1))
        .await;
    let _ = std::fs::remove_dir_all(&run.dir);
}

#[tokio::test]
async fn query_rules_cannot_be_dodged_with_percent_encoding() {
    let run = boot("encoding").await;
    activate_rule(
        &run,
        json!({"name": "sqli", "target": "query", "pattern": "union select"}),
    )
    .await;
    for target in [
        "/s?q=union%20select",
        "/s?q=union+select",
        "/s?q=%75nion%20%53elect",
        "/s?q=%zz+union+select",
    ] {
        assert_eq!(proxy_get(&run, target).await.0, 403, "{target}");
    }
    assert_eq!(proxy_get(&run, "/s?q=union%2Bselect%25").await.0, 200);
    run.runtime
        .shutdown_graceful(std::time::Duration::from_secs(1))
        .await;
    let _ = std::fs::remove_dir_all(&run.dir);
}

#[tokio::test]
async fn header_and_body_rules_block_and_survive_a_restart() {
    let run = boot("restart").await;
    activate_rule(
        &run,
        json!({"name": "scanner", "target": "header", "header": "User-Agent", "pattern": "sqlmap"}),
    )
    .await;
    activate_rule(
        &run,
        json!({"name": "script", "target": "body", "pattern": "<script"}),
    )
    .await;

    let agent =
        "GET / HTTP/1.1\r\nHost: localhost\r\nUser-Agent: SQLMap/1\r\nConnection: close\r\n\r\n";
    let body = "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 8\r\nConnection: close\r\n\r\n<SCRIPT>";
    assert_eq!(send(run.proxy, agent.to_owned()).await.0, 403);
    assert_eq!(send(run.proxy, body.to_owned()).await.0, 403);

    let dir = run.dir.clone();
    run.runtime
        .shutdown_graceful(std::time::Duration::from_secs(1))
        .await;
    let any = "127.0.0.1:0".parse().unwrap();
    let again = OssyraRuntime::start(starter::runtime_config(&dir, any).unwrap())
        .await
        .unwrap();
    let proxy = again.proxy_addrs()[0].1;
    assert_eq!(send(proxy, agent.to_owned()).await.0, 403);
    assert_eq!(send(proxy, body.to_owned()).await.0, 403);
    again
        .shutdown_graceful(std::time::Duration::from_secs(1))
        .await;
    let _ = std::fs::remove_dir_all(&dir);
}
