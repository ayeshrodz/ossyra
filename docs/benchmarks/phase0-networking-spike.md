# Phase 0 Networking Technical Spike Report (ADR-0001: S1–S6)

- **Tracking Issue:** `#3`
- **ADR Reference:** [ADR-0001: Networking Foundation Selection](../adr/0001-networking-foundation.md) *(remains `Proposed` pending maintainer sign-off)*
- **Stack Evaluated:** `tokio` + `hyper` 1.x + `hyper-util` (`client::legacy`, `server::graceful`) + `rustls` / `tokio-rustls` / `hyper-rustls` (`aws-lc-rs`) + `arc-swap`
- **Memory Safety & Crypto Policy:** `#![forbid(unsafe_code)]` workspace-wide; single crypto provider `aws-lc-rs v1.20.0` (`openssl-sys` absent; `ring` not compiled/linked)

---

## 1. Test Environment

| Property | Value |
|---|---|
| OS / Kernel | Linux `7.0.0-44-generic` (`x86_64`) |
| CPU | 11th Gen Intel(R) Core(TM) i5-1135G7 @ 2.40GHz (8 logical cores) |
| RAM | 15,564,416 kB (~14.84 GiB) |
| Rust Toolchain | `rustc 1.100.1 (20ddd0171 2026-11-25)` (pinned in `rust-toolchain.toml`) |
| External Bench Tools | `nginx`, `oha`, and `h2load` are **not installed** on this host; see Section 5 for exact comparison command templates. |

---

## 2. Spike Verification Matrix Summary (S1–S6)

| Spike | Verification Area | Test Suite / Artifact | Status | Key Empirical Result |
|---|---|---|---|---|
| **S1** | HTTP/1.1 & HTTP/2 Forwarding + RFC Hygiene | `crates/ossyra-net-spike/tests/s1_forwarding_hygiene.rs` + unit tests (`19` unit + `18` integration) | **PASS** | H1→H1, H2→H1, H2→H2 (with trailers) preserve status, headers, and SHA-256. Pre-hyper framing-aware `StrictH1Io` rejects keep-alive/pipelined Request #2+ smuggling, leading `\r\n`, `CL+TE`, duplicate identical/differing `CL`, obfuscated `TE`, bare LF, lone CR, NUL, obs-fold, chunk-extension/trailer injection, `h2c`, and oversized headers with `400`/`405`/`431` and 0 upstream hits. |
| **S2** | TLS 1.2/1.3 Termination, SNI-vs-Host `421`, Live `ArcSwap` Rotation, HTTPS Upstream | `crates/ossyra-net-spike/tests/s2_tls_lifecycle.rs` + unit tests (`3` unit + `4` integration) | **PASS** | `ConnectionContext` enforces SNI-vs-`Host`/`:authority` `421` (`400` on malformed bracket/port `Host`). `TlsCertStore` pre-validates DER chains & `keys_match()` before swap; `rotate_server_config` invalidates pre-rotation TLS 1.3 session tickets without interrupting active connections. Expired, wrong-SAN, and untrusted-CA upstreams fail closed (`502`, 0 upstream hits). |
| **S3** | Streaming Large Bodies & Slow-Client Backpressure | `crates/ossyra-net-spike/tests/s3_streaming_backpressure.rs` (`2` CI tests + `1` `--ignored` 256 MiB soak) | **PASS** | Gated chunked proof delivers Chunk 1 before Chunk 2 is released. **64 MiB PR test:** exact SHA-256 parity, peak RSS delta **`1.56 MiB`** (limit `< 16 MiB`). **256 MiB throttled soak:** exact SHA-256 parity, peak RSS delta **`3.44 MiB`** (limit `< 32 MiB`). |
| **S4** | Upstream Faults, Layered Timeouts & Graceful Shutdown | `crates/ossyra-net-spike/tests/s4_faults_timeouts_shutdown.rs` (`6` integration tests) | **PASS** | TCP refused & pre-header RST → `502`; connect timeout, upstream TLS handshake stall, and response-header stall → `504`; mid-body premature EOF and `body_idle_timeout` stall (both upstream response and downstream Slow-POST request bodies) abort cleanly (never silent `200 OK` truncation); `GracefulShutdown` drains in-flight requests cleanly (`DrainedCleanly`) and enforces drain deadlines deterministically (`DrainDeadlineExceeded`). |
| **S5** | Reproducible Loopback Micro-Baseline | `crates/ossyra-net-spike/examples/loopback_bench.rs` | **PASS** | See Section 3 below: `89,899 RPS` (`0.558 ms` p99) H1→H1 and `64,350 RPS` (`0.813 ms` p99) H2→H1 over TLS 1.3 with flat `17.91`–`22.11 MiB` peak RSS and `0` errors. |
| **S6** | DNS-Pinned Validating Connector + Ratified D-01 SSRF | `crates/ossyra-net-spike/tests/s6_dns_pinned_ssrf.rs` + unit tests (`7` unit + `4` integration) | **PASS** | Single `DnsResolver` lookup per dial; IPv4-mapped IPv6 canonicalization; all-record validation rejects multi-record poisoned DNS before TCP connect; non-overridable blocks for `169.254.169.254`, self-SSRF (exact + wildcard), unspecified, multicast, broadcast; TLS SNI/SAN verified strictly against `tls_server_name`. |

---

## 3. S5 Loopback Micro-Baseline Results

### Exact Command Executed

```bash
cargo run --release --locked -p ossyra-net-spike --example loopback_bench
```

Parameters: `BENCH_WORKERS=4`, `BENCH_CONCURRENCY=32`, `BENCH_DURATION_SECS=3` (after `500 ms` warmup), `BENCH_PAYLOAD_BYTES=1024`, loopback `127.0.0.1` over TLS 1.3 (`rustls` + `aws-lc-rs`, `TCP_NODELAY` enabled).

### Measured Results

| Scenario | Requests | Errors | Elapsed (s) | RPS | Throughput (MiB/s) | p50 (ms) | p95 (ms) | p99 (ms) | Steady RSS (MiB) | Peak RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Direct TLS 1.3 (HTTP/1.1) | 656,640 | 0 | 3.01 | 217,792 | 212.69 | 0.143 | 0.212 | 0.250 | 11.89 | 19.90 |
| `ossyra-net-spike` TLS 1.3 (H1→H1) | 271,042 | 0 | 3.01 | 89,899 | 87.79 | 0.348 | 0.474 | 0.558 | 14.76 | 17.91 |
| Direct TLS 1.3 (HTTP/2) | 285,121 | 0 | 3.02 | 94,567 | 92.35 | 0.302 | 0.538 | 0.624 | 20.14 | 21.42 |
| `ossyra-net-spike` TLS 1.3 (H2→H1) | 194,016 | 0 | 3.02 | 64,350 | 62.84 | 0.490 | 0.700 | 0.813 | 21.59 | 22.11 |

### Proxy-Added Overhead Summary

- **HTTP/1.1 over TLS 1.3:** `+0.205 ms` p50, `+0.262 ms` p95, `+0.308 ms` p99.
- **HTTP/2 over TLS 1.3:** `+0.188 ms` p50, `+0.162 ms` p95, `+0.189 ms` p99.
- **Memory stability:** Process RSS remained flat (`14.76`–`22.11 MiB` total including client, proxy, and backend tasks in one process) across `1,406,819` total requests with `0` errors.
- **Key finding during S5:** Enabling `TCP_NODELAY` on accepted sockets in `SpikeProxy` eliminated Linux loopback Nagle + Delayed-ACK `40 ms` stalls on multiplexed HTTP/2 streams, reducing H2→H1 p99 from `41.79 ms` to `0.813 ms` and increasing H2→H1 throughput from `7,922 RPS` to `64,350 RPS`.

---

## 4. S3 Streaming Soak Commands & Measured RSS Deltas

```bash
# 64 MiB PR streaming test (runs in default CI suite)
cargo test -p ossyra-net-spike --test s3_streaming_backpressure --locked --offline -- --nocapture

# 256 MiB throttled slow-reader local soak test
cargo test -p ossyra-net-spike --test s3_streaming_backpressure --locked --offline -- --ignored --nocapture
```

- **64 MiB streaming:** SHA-256 verified, peak RSS delta = **`1.56 MiB`** (`1,638,400` bytes; bound `< 16 MiB`).
- **256 MiB throttled soak:** SHA-256 verified, peak RSS delta = **`3.44 MiB`** (`3,608,576` bytes; bound `< 32 MiB`).

---

## 5. External Comparison Command Templates (`oha` / `h2load` / `nginx`)

`nginx`, `oha`, and `h2load` were not installed on the local spike host, so no external NGINX comparison numbers are fabricated here. On a host with those tools installed, use equivalent pinned CPU cores (`taskset`), TLS 1.3, and worker counts:

```bash
# HTTP/1.1 over TLS 1.3 (32 concurrent connections, 10s)
taskset -c 0-3 oha -z 10s -c 32 --insecure https://127.0.0.1:8443/bench

# HTTP/2 over TLS 1.3 (32 concurrent streams, 4 threads, 10s)
taskset -c 0-3 h2load -D 10 -c 32 -m 16 -t 4 https://127.0.0.1:8443/bench
```

---

## 6. Spike Exit Assessment

All six ADR-0001 technical spike gates (**S1–S6**) passed with zero reversal criteria triggered:
- No upstream HTTP/2 multiplexing or connection-pool defects observed under S1, S4, or S5.
- Clean single-lookup DNS-pinned dialing with intact TLS SNI/SAN verification verified in S6.
- Strictly flat, bounded RSS verified under 64 MiB (`+1.56 MiB`) and 256 MiB (`+3.44 MiB`) streaming transfers in S3.
- Sub-millisecond proxy-added p99 latency (`+0.189 ms` H2, `+0.308 ms` H1) verified in S5.
