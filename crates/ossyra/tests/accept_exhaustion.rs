//! Running out of file descriptors must not stop a listener for good.
#![cfg(target_os = "linux")]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_addr() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

fn status_line(addr: SocketAddr, path: &str) -> Option<String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(1)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut response = String::new();
    stream.read_to_string(&mut response).ok()?;
    response.lines().next().map(str::to_owned)
}

fn answers(addr: SocketAddr) -> bool {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if status_line(addr, "/").is_some() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

#[test]
fn proxy_and_admin_listeners_survive_running_out_of_descriptors() {
    let dir = std::env::temp_dir().join(format!("ossyra-fd-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (proxy, admin) = (free_addr(), free_addr());
    let binary = env!("CARGO_BIN_EXE_ossyra");
    assert!(
        Command::new(binary)
            .args(["init", "--listen", &proxy.to_string(), "--dir"])
            .arg(&dir)
            .stdout(Stdio::null())
            .status()
            .unwrap()
            .success()
    );
    let _server = Server(
        Command::new("sh")
            .args(["-c", "ulimit -n 64 && exec \"$0\" \"$@\"", binary, "run"])
            .args(["--admin-http", &admin.to_string(), "--dir"])
            .arg(&dir)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    assert!(answers(proxy) && answers(admin), "server did not start");

    for target in [proxy, admin] {
        let held: Vec<TcpStream> = (0..100)
            .filter_map(|_| TcpStream::connect_timeout(&target, Duration::from_millis(500)).ok())
            .collect();
        std::thread::sleep(Duration::from_millis(500));
        drop(held);
        assert!(answers(target), "{target} stopped accepting for good");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
