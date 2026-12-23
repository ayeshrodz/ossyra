//! Active health checks observed through the admin status API.

use std::net::SocketAddr;
use std::time::Duration;

use ossyra::{OssyraRuntime, starter};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn send(addr: SocketAddr, request: String) -> (u16, String) {
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(request.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tcp.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text.split_whitespace().nth(1).unwrap().parse().unwrap();
    (status, text)
}

/// Polls `/api/v1/status` until the single upstream reports `healthy` healthy targets.
async fn wait_for_healthy(admin: SocketAddr, token: &str, healthy: u64) {
    let mut last = Value::Null;
    for _ in 0..200 {
        let (_, text) = send(
            admin,
            format!(
                "GET /api/v1/status HTTP/1.1\r\nHost: {admin}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        last = serde_json::from_str(text.split_once("\r\n\r\n").unwrap().1).unwrap();
        if last["upstream_health"][0]["healthy_targets"] == healthy {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("upstream never reported {healthy} healthy targets: {last}");
}

#[tokio::test]
async fn probes_mark_a_dead_upstream_down_and_bring_it_back() {
    let dir = std::env::temp_dir().join(format!("ossyra-health-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    // Reserve a port with nothing listening on it.
    let reserved = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = reserved.local_addr().unwrap();
    drop(reserved);

    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    starter::write_starter_setup(&dir, any, backend_addr).unwrap();
    let path = dir.join("ossyra.toml");
    let config = std::fs::read_to_string(&path)
        .unwrap()
        .replace("interval_ms = 10000", "interval_ms = 100");
    std::fs::write(&path, config).unwrap();

    let runtime = OssyraRuntime::start(starter::runtime_config(&dir, any).unwrap())
        .await
        .unwrap();
    let proxy = runtime.proxy_addrs()[0].1;
    let admin = runtime.admin_http_addr().unwrap();
    let token = std::fs::read_to_string(dir.join("admin.token")).unwrap();

    // No client traffic: only probes can notice.
    wait_for_healthy(admin, &token, 0).await;

    let backend = TcpListener::bind(backend_addr).await.unwrap();
    tokio::spawn(starter::serve_sample_backend(backend));
    wait_for_healthy(admin, &token, 1).await;

    let (status, _) = send(
        proxy,
        "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_owned(),
    )
    .await;
    assert_eq!(status, 200);

    runtime.shutdown_graceful(Duration::from_secs(1)).await;
    let _ = std::fs::remove_dir_all(&dir);
}
