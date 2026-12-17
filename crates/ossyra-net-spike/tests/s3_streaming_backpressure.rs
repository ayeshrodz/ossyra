//! ADR-0001 Spike S3 contract tests: incremental streaming without full buffering,
//! 64 MiB PR streaming RSS bound (< 16 MiB delta), and 256 MiB slow-client soak test (< 32 MiB delta).

use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use hyper::client::conn::http1 as h1_client;
use hyper_util::rt::TokioIo;
use ossyra_net_spike::{ListenerMode, ProxyConfig, SpikeProxy, UpstreamTarget};
use ossyra_test_harness::{AsyncGate, Protocol, StreamMode, TestUpstream, TestUpstreamConfig};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Reads Linux `VmRSS` in bytes from `/proc/self/status`.
fn current_rss_bytes() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb: u64 = rest
                .split_whitespace()
                .next()
                .expect("VmRSS value")
                .parse()
                .expect("parse VmRSS kB");
            return kb * 1024;
        }
    }
    panic!("VmRSS not found in /proc/self/status");
}

#[tokio::test]
async fn s3_gated_chunked_streaming_delivers_chunk1_before_chunk2_released() {
    let gate = AsyncGate::new();
    let chunk1 = Bytes::from_static(b"ossyra-stream-chunk-one-");
    let chunk2 = Bytes::from_static(b"ossyra-stream-chunk-two!");

    let upstream = TestUpstream::start(TestUpstreamConfig {
        protocol: Protocol::Http1Only,
        stream_mode: StreamMode::Chunked {
            chunks: vec![chunk1.clone(), chunk2.clone()],
            gate: gate.clone(),
        },
        ..Default::default()
    })
    .await
    .expect("start upstream");

    let proxy = SpikeProxy::start(ProxyConfig::new(
        ListenerMode::PlaintextHttp1,
        UpstreamTarget::Http1(upstream.addr()),
    ))
    .await
    .expect("start proxy");

    // Stream a chunked request body and verify chunk 1 of the response arrives BEFORE
    // `gate.release()` unlocks chunk 2 at the upstream.
    let mut stream = TcpStream::connect(proxy.addr()).await.expect("connect");
    let req_wire = concat!(
        "POST /gated-stream HTTP/1.1\r\n",
        "Host: stream.ossyra.test\r\n",
        "Transfer-Encoding: chunked\r\n",
        "Connection: close\r\n\r\n",
        "4\r\nping\r\n0\r\n\r\n",
    );
    stream.write_all(req_wire.as_bytes()).await.expect("write");

    let mut received = Vec::new();
    let mut buf = [0u8; 512];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !received.windows(chunk1.len()).any(|w| w == chunk1.as_ref()) {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for chunk 1 before gate release"
        );
        let n = tokio::time::timeout(remaining, stream.read(&mut buf))
            .await
            .expect("chunk1 read timeout")
            .expect("chunk1 read");
        assert!(n > 0, "unexpected EOF before chunk 1");
        received.extend_from_slice(&buf[..n]);
    }

    assert!(
        !received.windows(chunk2.len()).any(|w| w == chunk2.as_ref()),
        "chunk 2 must not arrive before gate release"
    );

    // Release chunk 2 and read the remainder to EOF.
    gate.release();
    tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut received))
        .await
        .expect("chunk2 read timeout")
        .expect("chunk2 read");

    assert!(
        received.windows(chunk2.len()).any(|w| w == chunk2.as_ref()),
        "chunk 2 must arrive after gate release"
    );

    proxy.shutdown().await;
    upstream.shutdown().await;
}

async fn run_streaming_transfer(
    total_bytes: usize,
    chunk_size: usize,
    throttle_every_chunks: Option<(usize, Duration)>,
) -> ([u8; 32], [u8; 32], i64) {
    let upstream = TestUpstream::start(TestUpstreamConfig {
        protocol: Protocol::Http1Only,
        stream_mode: StreamMode::FixedStream {
            total_bytes,
            chunk_size,
        },
        ..Default::default()
    })
    .await
    .expect("start upstream");

    let mut cfg = ProxyConfig::new(
        ListenerMode::PlaintextHttp1,
        UpstreamTarget::Http1(upstream.addr()),
    );
    cfg.body_idle_timeout = Duration::from_secs(10);
    let proxy = SpikeProxy::start(cfg).await.expect("start proxy");

    // Expected SHA-256 of `total_bytes` of `b'x'` generated in chunks (matching FixedStream).
    let mut expected_hasher = Sha256::new();
    let template = vec![b'x'; chunk_size];
    let mut rem = total_bytes;
    while rem > 0 {
        let take = rem.min(chunk_size);
        expected_hasher.update(&template[..take]);
        rem -= take;
    }
    let expected_sha: [u8; 32] = expected_hasher.finalize().into();

    let rss_before = current_rss_bytes();

    let tcp = TcpStream::connect(proxy.addr()).await.expect("connect");
    let io = TokioIo::new(tcp);
    let (mut sender, conn) = h1_client::handshake(io).await.expect("h1 handshake");
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method(Method::GET)
        .uri("/large-stream")
        .header("host", "stream.ossyra.test")
        .body(http_body_util::Empty::<Bytes>::new())
        .expect("valid request");
    let resp = sender.send_request(req).await.expect("send request");
    assert_eq!(resp.status(), StatusCode::OK);

    let mut body = resp.into_body();
    let mut actual_hasher = Sha256::new();
    let mut actual_len = 0usize;
    let mut chunks_seen = 0usize;
    let mut peak_rss = rss_before;

    while let Some(frame) = body.frame().await {
        let frame = frame.expect("stream frame");
        if let Some(data) = frame.data_ref() {
            actual_hasher.update(data);
            actual_len += data.len();
            chunks_seen += 1;
            if chunks_seen.is_multiple_of(128) {
                peak_rss = peak_rss.max(current_rss_bytes());
            }
            if let Some((every, delay)) = throttle_every_chunks
                && chunks_seen.is_multiple_of(every)
            {
                tokio::time::sleep(delay).await;
            }
        }
    }

    let rss_after = current_rss_bytes();
    peak_rss = peak_rss.max(rss_after);
    let rss_delta_bytes = i64::try_from(peak_rss).unwrap() - i64::try_from(rss_before).unwrap();

    assert_eq!(actual_len, total_bytes, "streamed byte count mismatch");
    let actual_sha: [u8; 32] = actual_hasher.finalize().into();

    drop(sender);
    let _ = conn_task.await;
    proxy.shutdown().await;
    upstream.shutdown().await;

    (expected_sha, actual_sha, rss_delta_bytes)
}

#[tokio::test]
async fn s3_64mib_streaming_preserves_sha256_and_bounded_rss() {
    let total = 64 * 1024 * 1024;
    let (expected, actual, rss_delta) = run_streaming_transfer(total, 64 * 1024, None).await;
    assert_eq!(actual, expected, "64 MiB SHA-256 parity mismatch");
    let max_delta = 16 * 1024 * 1024_i64;
    println!(
        "S3 64 MiB streaming: SHA-256 verified, peak RSS delta = {:.2} MiB ({} bytes)",
        rss_delta as f64 / (1024.0 * 1024.0),
        rss_delta
    );
    assert!(
        rss_delta < max_delta,
        "64 MiB streaming RSS delta {} bytes exceeded 16 MiB bound",
        rss_delta
    );
}

#[tokio::test]
#[ignore = "256 MiB throttled local soak test; run explicitly with -- --ignored --nocapture"]
async fn s3_256mib_throttled_slow_reader_soak_preserves_sha256_and_bounded_rss() {
    let total = 256 * 1024 * 1024;
    let (expected, actual, rss_delta) =
        run_streaming_transfer(total, 64 * 1024, Some((256, Duration::from_millis(2)))).await;
    assert_eq!(actual, expected, "256 MiB SHA-256 parity mismatch");
    let max_delta = 32 * 1024 * 1024_i64;
    println!(
        "S3 256 MiB soak: SHA-256 verified, peak RSS delta = {:.2} MiB ({} bytes)",
        rss_delta as f64 / (1024.0 * 1024.0),
        rss_delta
    );
    assert!(
        rss_delta < max_delta,
        "256 MiB soak RSS delta {} bytes exceeded 32 MiB bound",
        rss_delta
    );
}
