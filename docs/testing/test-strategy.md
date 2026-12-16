# Ossyra — Test Strategy, Verification Harness & Benchmark Plan (Phase 0 – Phase 2+)

This document defines the verification architecture, local upstream test harness, security and failure-injection test matrix, repeatable proxy benchmark methodology, and CI pipeline for Ossyra. It aligns with the Ossyra product specification Sections 5, 8, 10, 11, 12, 13, 14, and 15.

---

## 1. Test Pyramid & Determinism Rules

### 1.1 Verification Layers & Phased Introduction

Avoid introducing heavy test frameworks or infrastructure prematurely. Each verification layer enters the codebase only when a concrete engineering or security risk justifies its maintenance cost.

| Layer | Scope & Purpose | Primary Tooling | Execution Trigger | Phase Introduced |
|---|---|---|---|---|
| **1. Unit Tests** | Pure domain logic: configuration/policy schema validation, route compilation & precedence, path/host normalisation, CIDR/IP matching, right-to-left `Forwarded`/`XFF` extraction, token-bucket accounting, secret redaction, snapshot diffing. | Built-in `#[test]`, `tokio::test` (virtual time), `FakeClock`, mock `DnsResolver` | Every PR (`cargo test --lib`) | **Phase 0** (mandatory for all behaviour changes) |
| **2. Integration Tests** | In-process Ossyra data plane + control-plane snapshot store wired against `ossyra-test-harness` over loopback (`127.0.0.1:0` / `[::1]:0`): HTTP/1.1, HTTP/2, TLS termination, HTTPS upstreams, streaming, LB, health checks, graceful shutdown, hot reload, management API. | `ossyra-test-harness` (`rcgen`, `socket2`, `tempfile`, lightweight HTTP/1 & H2 server) | Every PR (`cargo test --tests`) | **Phase 0** (networking spike); expanded in **Phase 1+** |
| **3. Protocol & Security Contract Tests** | Raw TCP/TLS wire-level tests bypassing sanitising HTTP client libraries: CL/TE smuggling, duplicate `Host`, malformed headers/paths, hop-by-hop stripping, open-proxy/SSRF refusal, header/body bounds. | `RawHttpClient` inside `ossyra-test-harness` | Every PR (`cargo test --tests`) | **Phase 1** (HTTP proxy); expanded in **Phase 2** (access controls & policy) |
| **4. Property-Based Tests** | Invariant checking across large input spaces: normalisation idempotence, route precedence total ordering, CIDR trie vs. linear oracle, `XFF` parser soundness, policy AST serde round-trip & deterministic evaluation. | `proptest` (bounded cases in PR CI, checked-in `proptest-regressions/`) | Every PR (bounded, e.g., 256 cases) + Nightly (4096 cases) | **Phase 1** (normaliser, router, IP/XFF); **Phase 2** (policy engine) |
| **5. Concurrency, Overload & Failure-Injection** | Multi-threaded barrier-synchronised tests: atomic snapshot swap under live traffic, bounded telemetry channel saturation, rate-limit cardinality flood, upstream RST/EOF/stall storms, slow-client cancellation. | `tokio::test(flavor = "multi_thread")`, `Barrier`, `Notify`, `AsyncGate` | Core deterministic cases on every PR; extended soak tests (`#[ignore]`) nightly | **Phase 1** (timeouts, streaming, shutdown); **Phase 2** (atomic swap, rate limits, telemetry saturation) |
| **6. Fuzz Testing** | Coverage-guided fuzzing at untrusted byte-parsing boundaries: request-target/path normaliser, `Forwarded`/`XFF` parser, custom header filter parser, config/policy parser, OpenAPI importer (Phase 3). | `cargo-fuzz` / libFuzzer + committed `fuzz/corpus/` regression tests | Corpus replay on PR; time-boxed fuzz runs (60–300s/target) nightly | **Late Phase 1 / Phase 2** (once untrusted parsers exist) |
| **7. Miri (Undefined Behaviour Check)** | Memory-safety and aliasing verification for any isolated `unsafe` code. Workspace defaults to `#![forbid(unsafe_code)]`; Miri is dormant while zero `unsafe` exists and becomes mandatory for any crate introducing justified `unsafe`. | `cargo +nightly miri test` | Every PR touching an `unsafe`-containing crate + nightly | **Only if/when justified `unsafe` is introduced** |
| **8. Performance Benchmarks** | Microbenchmarks for hot-path primitives (only when profiling warrants it) and repeatable macro proxy benchmarks against mature baselines (Section 10). | Macro: `oha`, `h2load`, dedicated Rust slow-client driver; Micro: `criterion` or `divan` (deferred until hot-path tuning) | Phase 0 spike, milestone releases (Phase 1, 2, 3), and dedicated benchmark runners (never flaky PR wall-clock gates) | **Phase 0** (macro baseline spike); **Phase 1+** (milestone regression tracking) |

### 1.2 Mandatory TDD & Determinism Rules

1. **Red → Green → Refactor Discipline**: Every behavioural requirement, parser rule, routing precedence rule, security control, and policy evaluator begins with a failing test specifying the exact contract (including failure mode and status code) before production code is written.
2. **Zero External Network Dependencies**: Unit, integration, protocol, and property tests must run completely offline. No public DNS resolution, no outbound network sockets, no external CAs, and no remote service calls.
   - All sockets bind exclusively to ephemeral loopback ports (`127.0.0.1:0` or `[::1]:0`).
   - Hostname resolution is abstracted behind a `DnsResolver` trait with a deterministic in-memory test double (enabling offline SSRF and DNS-rebinding tests).
3. **Zero Wall-Clock Flakiness**:
   - Never use `std::thread::sleep` or arbitrary `tokio::time::sleep` to wait for asynchronous state transitions.
   - All time-dependent logic (rate-limit token refill, temporary restriction expiry, health-check windows, circuit-breaker cooldowns, telemetry bucket flush) consumes an injected `Clock` trait (`FakeClock` in unit tests; `tokio::time::pause()` / `advance()` for async timer unit tests).
   - Integration tests synchronise concurrent tasks using `tokio::sync::Barrier`, `tokio::sync::Notify`, channels, and explicit readiness probes.
   - Where real OS socket timeout semantics must be verified against a stalled local socket, configure tight deterministic timeouts (e.g., 50–150 ms) triggered only after the mock upstream signals `accepted` via a channel, with a generous outer test ceiling (e.g., 2–3 s) to avoid CI scheduling flakes.
4. **Test Isolation**:
   - Every test spawns its own proxy and upstream instances on OS-assigned ephemeral ports.
   - Any filesystem persistence (config files, TLS fixtures, SQLite databases) uses `tempfile::TempDir`.
   - No mutation of process-global environment variables or shared static state across parallel tests.
   - Background tasks spawned by fixtures are cancelled and awaited via a structured shutdown guard (`Drop` + explicit `shutdown().await`) so tests never leak sockets or tasks.
5. **Property & Fuzz Determinism**:
   - Failing `proptest` seeds are persisted in `proptest-regressions/` and replayed deterministically on every `cargo test`.
   - Minimised crash/edge inputs from `cargo-fuzz` are promoted into deterministic unit/contract test fixtures.

---

## 2. Controlled Local Upstream Test Harness Design

Create a workspace-internal dev-only crate, `crates/ossyra-test-harness` (referenced only under `[dev-dependencies]` so it is never linked into the `ossyra` release binary).

### 2.1 Component Architecture

```text
+-----------------------------------------------------------------------+
|                       ossyra-test-harness (dev-only)                  |
+-----------------------------------------------------------------------+
| 1. TestUpstream (Builder + Handle)                                    |
|    - Ephemeral bind: 127.0.0.1:0 / [::1]:0                            |
|    - Modes: HTTP/1.1, HTTP/2 (h2c & ALPN), Dual, Raw TCP Fault Mode  |
|    - TLS: In-memory rcgen CA + leaf certs (valid, expired, wrong SAN, |
|           untrusted CA, optional mTLS client verification)            |
|    - Behaviours: Echo/Inspector, Gated Chunked/H2 Streamer,           |
|                  Slow-Drip/Stall, TCP RST/EOF, Malformed Raw Wire,    |
|                  AsyncGate Latency, Toggleable /healthz State         |
+-----------------------------------------------------------------------+
| 2. RawHttpClient (Adversarial Wire Driver)                            |
|    - Plain TcpStream / TlsStream sending verbatim &[u8] frames        |
|    - Chunk-by-chunk / slow-drip / pipelined smuggling sender          |
|    - Raw response status/header/body/EOF/RST observer                 |
+-----------------------------------------------------------------------+
| 3. TestProxy (In-Process Ossyra Runner)                               |
|    - Spawns Ossyra listener(s) on 127.0.0.1:0                         |
|    - Injects FakeClock / SystemClock, MockDnsResolver, TLS configs    |
|    - Exposes atomic SnapshotHandle (apply / rollback / inspect)       |
|    - Exposes controllable TelemetrySink (normal / paused / saturated) |
|    - Exposes Prometheus/metrics snapshot reader & structured log sink |
+-----------------------------------------------------------------------+
```

### 2.2 `TestUpstream` Capabilities

Each `TestUpstream` instance binds to `127.0.0.1:0` (or `[::1]:0`), returns a `TestUpstreamHandle` containing `addr: SocketAddr`, `authority: String`, `captured_requests()`, `health_control()`, and a `shutdown().await` method.

1. **Protocol Modes**:
   - `Protocol::Http1Only`: Strict HTTP/1.1 server (verifies keep-alive reuse, connection pooling, chunked framing, `100-continue` or `Connection: close`).
   - `Protocol::Http2PriorKnowledge` (`h2c`) and `Protocol::TlsAlpn { alpn: Vec<&'static [u8]> }` (`b"h2"`, `b"http/1.1"`): Verifies HTTP/2 multiplexing, `:authority` handling, header casing, trailers, and protocol fallback.
   - `Protocol::RawTcp`: Bypasses HTTP framing completely to inject wire-level faults (malformed status lines, conflicting headers, abrupt RST/EOF).
2. **Self-Signed TLS Fixtures (`TestTlsPki`)**:
   - Generated purely in memory via `rcgen` (cached once per test binary with `std::sync::OnceLock` for millisecond test startup).
   - Provides pre-built cert/key pairs and `rustls::RootCertStore` bundles:
     - **Valid CA + Server Cert**: Matching SANs (`localhost`, `127.0.0.1`, `::1`, `*.ossyra.test`).
     - **Expired Cert**: `not_after` in the past.
     - **Wrong-Host Cert**: Valid CA signature, SAN mismatched (`other.invalid`).
     - **Untrusted Cert**: Signed by a separate unknown CA not in Ossyra's trust store.
     - **Client Auth (mTLS) Pair**: Optional client cert/key for upstream mutual TLS tests.
3. **Request Echo & Out-of-Band Inspection**:
   - Records every received request into a thread-safe `CapturedRequest` ring/log (HTTP version, method, raw URI/path, ordered header name/value pairs preserving duplicates, client peer `SocketAddr`, body byte count, body SHA-256).
   - Returns a deterministic JSON/text echo response by default, allowing tests to assert both what the client received and what the upstream actually observed.
4. **Streaming & Backpressure Modes**:
   - `StreamMode::Chunked { chunk_size, chunk_count, gate }`: Emits `chunk_count` chunks (`Transfer-Encoding: chunked` on H1, `DATA` frames on H2). An optional `mpsc::Receiver<()>` gate lets the test release chunk `k+1` only after verifying the client has already received chunk `k` — proving true streaming without full-body buffering.
   - `StreamMode::FixedStream { total_bytes, chunk_size }`: Streams deterministic repeating byte patterns (e.g., 32–64 MB) with known SHA-256 to test streaming memory caps without allocating the payload in memory.
5. **Slow-Drip & Stall Modes**:
   - `Fault::StallAfterAccept { on_accept: Notify }`: Accepts TCP connection, notifies the test, and never responds (exercises upstream header timeout).
   - `Fault::StallMidHeaders`: Writes `"HTTP/1.1 200 OK\r\nX-Partial: "` then holds open indefinitely.
   - `Fault::StallMidBody { first_chunk, release: Notify }`: Sends `200 OK` + first chunk, then pauses until released or client disconnects (exercises idle/stream timeout and client-disconnect cancellation propagation to upstream).
   - `Fault::SlowDrip { bytes_per_chunk, interval }`: Emits response bytes at a controlled interval.
   - `Fault::BlackholeConnect` / `Fault::RefusedPort`: Provides deterministic connect-timeout (unaccepted listener backlog / paused accept) and immediate `ECONNREFUSED` targets.
6. **Abrupt TCP RST, Premature EOF & Malformed Response Injection**:
   - `Fault::TcpRst { stage: PreHeaders | MidHeaders | MidBody }`: Uses `socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO))` and drops the socket at the requested stage, forcing a real kernel `TCP RST`.
   - `Fault::PrematureEof { declared_length, sent_bytes }`: Sends `HTTP/1.1 200 OK\r\nContent-Length: 1024\r\n\r\n` followed by `128` bytes and an immediate `FIN` (or truncated chunked body missing `0\r\n\r\n`).
   - `Fault::MalformedResponse(Vec<u8>)`: Sends raw corrupted bytes (e.g., invalid status line, duplicate differing `Content-Length`, upstream CL+TE conflict, oversized response header, CTL chars in header values).
7. **Deterministic Latency & Concurrency Gate**:
   - `AsyncGate`: Pauses upstream request processing on a `Notify`/`Barrier` so tests can deterministically hold `N` requests in flight while triggering graceful shutdown, least-connections routing checks, or atomic configuration swaps.
8. **Health-Check State Controller (`HealthControl`)**:
   - Exposes `set_healthy(bool)`, `set_status(u16)`, `set_stall(bool)`, `probe_count() -> usize`, and `wait_for_probe().await` on a configurable probe path (e.g., `/healthz`). Enables instant, flake-free verification of active health checks, ejection, and recovery.

### 2.3 `RawHttpClient` Design

Standard HTTP clients reject invalid syntax before sending bytes. `RawHttpClient` opens a raw `TcpStream` (or `TlsStream`) to `TestProxy`, writes verbatim `&[u8]` buffers (optionally split across TCP segments with controlled pauses), and returns the raw status line, headers, body bytes, and socket closure semantics (`FIN` vs. `RST`).

---

## 3. Protocol, Security & Failure-Injection Test Matrix (Phase 1 – Phase 2)

Every row below corresponds to one or more automated TDD tests in the workspace suite.

| ID | Category | Phase | Setup / Preconditions | Adversarial / Fault Input | Deterministic Expected Outcome | Layer |
|---|---|---|---|---|---|---|
| **RT-01** | Route Precedence Determinism | P1 | Host `api.test` with exact `/v1/users`, prefix `/v1/`, wildcard host `*.test`, method-scoped `POST /v1/users`. Config loaded in multiple shuffled orders. | Requests for `GET /v1/users`, `POST /v1/users`, `GET /v1/users/42`, `GET /other`. | Exact > longest-prefix > method-specific > host exact > wildcard. Identical routing outcome across all config input permutations; upstream capture confirms exact target. | Unit + Integration + Proptest |
| **RT-02** | Ambiguous Route Rejection | P1 | Candidate config with two identical `(host, method, path)` routes pointing to different upstreams. | Load/validate candidate snapshot. | Validation fails deterministically with structured conflict error; active snapshot remains unchanged. | Unit |
| **PR-01** | Hop-by-Hop Header Stripping | P1 | Proxy forwarding HTTP/1.1 request and response with `Connection: keep-alive, X-Custom-Hop`, `Keep-Alive`, `Proxy-Authorization`, `Upgrade`, `X-Custom-Hop: secret`, `X-Pass: ok`. | Client sends headers; upstream also echoes hop-by-hop response headers. | All RFC 9110 hop-by-hop headers and `X-Custom-Hop` are stripped in both directions; `X-Pass` is preserved; `TE: trailers` handled correctly on HTTP/2. | Contract (Raw Wire) + Integration |
| **SM-01** | CL + TE Smuggling Rejection | P1 | Standard HTTP/1.1 listener with echo upstream. | Raw wire request containing both `Content-Length: 4` and `Transfer-Encoding: chunked` with a pipelined smuggled `GET /admin` payload. | Proxy immediately returns `400 Bad Request`, closes client connection, and `upstream.captured_requests()` is **0**. | Contract (Raw Wire) |
| **SM-02** | Duplicate / Obfuscated CL & TE Rejection | P1 | Standard HTTP/1.1 listener. | Raw wire variants: (a) `Content-Length: 5` + `Content-Length: 10`; (b) `Transfer-Encoding: chunked` + `Transfer-Encoding: identity`; (c) `Transfer-Encoding : chunked` (space before colon); (d) obs-fold header continuation. | Every variant rejected with `400 Bad Request`, connection closed, **0** requests forwarded to upstream. | Contract (Raw Wire) |
| **HS-01** | Missing / Duplicate / Mismatched `Host` | P1 | Virtual host `app.test` configured. | (a) HTTP/1.1 without `Host`; (b) two `Host` headers (same or different values); (c) HTTP/2 `:authority` != `Host` header; (d) absolute-URI host != `Host` header; (e) unknown `Host: evil.test`. | (a–d) rejected with `400 Bad Request`; (e) rejected with `404`/`421` per documented policy; **0** requests reach any upstream. | Contract (Raw Wire) + Integration |
| **PN-01** | Path Normalisation & Differential Prevention | P1–P2 | Route `/public/` allowed; `/admin/` denied or routed elsewhere. | Requests for `/public/../admin`, `/public/%2e%2e/admin`, `//admin`, `/public/./../admin`, `/admin%00`, `/public/%GG`, `/public\..\admin`. | Canonical path used identically for routing, policy evaluation, and upstream forwarding. Dot-segments collapse before matching (cannot reach `/admin` via `/public/` policy); null bytes and invalid `%` encoding rejected with `400 Bad Request`. | Unit + Contract + Proptest |
| **TP-01** | Trusted-Proxy Right-to-Left IP Extraction & Spoofing | P2 | `trusted_proxies = [10.0.0.0/8]`; IP blocklist denies `203.0.113.5` and allowlist permits `198.51.100.10`. | (a) Untrusted peer `203.0.113.5` sends `X-Forwarded-For: 198.51.100.10`; (b) Trusted peer `10.0.0.1` sends `X-Forwarded-For: 198.51.100.10, 203.0.113.5, 10.0.0.2`; (c) IPv4-mapped IPv6 `::ffff:203.0.113.5`. | (a) Spoofed header ignored; client IP resolved as `203.0.113.5` → denied (`403`). (b) Right-to-left scan skips trusted `10.0.0.2`, stops at first untrusted hop `203.0.113.5` → denied (`403`). (c) Canonicalised to IPv4 `203.0.113.5` → denied (`403`). | Unit + Integration + Proptest |
| **OP-01** | Open-Proxy & SSRF / DNS-Rebinding Refusal | P1–P2 | Single configured upstream `127.0.0.1:<app_port>`. `MockDnsResolver` configured for host `rebind.test`. | (a) `GET http://169.254.169.254/latest/meta-data/ HTTP/1.1`; (b) `CONNECT example.com:443 HTTP/1.1`; (c) Upstream DNS resolves to `169.254.169.254` or rebinds from public IP to `127.0.0.1` when private egress is disallowed. | (a–b) Refused (`400`/`403`/`405`) with zero outbound socket dials. (c) Blocked at resolved-IP connect validation before TCP connect; explicit SSRF error metric/log recorded. | Contract (Raw Wire) + Integration |
| **LM-01** | Header & Body Size Limits + Method Restrictions | P1–P2 | `max_header_bytes = 4096`, `max_header_count = 32`, `max_body_bytes = 65536`, allowed methods `[GET, POST]`. | (a) Header block of 8 KB or 64 headers; (b) `Content-Length: 100000`; (c) Chunked stream sending 100 KB without `Content-Length`; (d) `TRACE /` or `DELETE /`. | (a) `431 Request Header Fields Too Large` + close; (b–c) `413 Payload Too Large` triggered immediately upon crossing 64 KB without buffering excess payload; (d) `405 Method Not Allowed`. Upstream receives **0** bytes for (a, b, d). | Contract (Raw Wire) + Integration |
| **ST-01** | Streaming Memory Cap (Large Body > Buffer Cap) | P1 | Proxy per-stream buffer cap = 64 KB. `TestUpstream` streams a 32–64 MB response (and echoes SHA-256 of a 32 MB chunked request) using `StreamMode::Chunked` with gate. | Client starts reading chunk 1 while upstream holds chunk 2; full 32–64 MB body then transferred. | (a) Client receives chunk 1 before upstream releases chunk 2 (proves non-buffering streaming); (b) end-to-end SHA-256 matches; (c) process RSS delta remains strictly bounded (e.g., `< 8 MB` for a 64 MB body). | Integration + Overload |
| **UF-01** | Upstream RST, Premature EOF, Timeout & Bad TLS | P1 | Upstreams configured with `Fault::TcpRst`, `Fault::PrematureEof`, `Fault::StallAfterAccept`, expired/wrong-SAN TLS certs. Retries enabled only for idempotent `GET`. | (a) RST pre-headers on `GET` vs `POST`; (b) RST mid-body; (c) Premature EOF (128/1024 bytes); (d) Stall > header timeout (100 ms); (e) Upstream with expired/untrusted cert. | (a) `GET` retries once onto healthy peer; `POST` does **not** retry and returns `502`; (b–c) client receives stream error/reset, never silent `200 OK` truncation; (d) `504 Gateway Timeout` within deterministic ceiling; (e) TLS fails closed (`502`). | Integration |
| **HC-01** | Active/Passive Health Checks & Circuit Breaking | P1 | 2 upstreams behind round-robin LB; `HealthControl` on upstream B. | Toggle upstream B `/healthz` to `503` (active) or trigger `N` consecutive `502`/timeouts (passive); then restore healthy. | Upstream B ejected deterministically after threshold; 100% traffic shifts to A; once restored and recovery probes succeed, B rejoins pool; health metrics reflect exact transitions. | Integration |
| **GS-01** | Graceful Shutdown Drain | P1 | Proxy running with `shutdown_drain_timeout = 500ms`. Two requests held in flight via `AsyncGate`. | Trigger shutdown signal: Case A releases gate after 50 ms; Case B holds gate past 500 ms. | Listener immediately stops accepting new connections. Case A: both in-flight requests complete with `200 OK`, then proxy exits cleanly. Case B: proxy terminates deterministically at drain deadline without hanging. | Integration + Concurrency |
| **AS-01** | Atomic Snapshot Swap & Rollback Under Load | P2 | 16 concurrent client tasks issuing continuous requests across routes while control plane cycles valid snapshots `V1 → V2 → V3`, injects invalid `V_bad`, and triggers rollback `V3 → V2`. | Live concurrent traffic during rapid swaps + invalid snapshot submission. | Zero torn reads (route target + injected version header + policy rule always belong to the same snapshot `V_k`); zero 5xx errors on valid swaps; `V_bad` rejected while active traffic stays on `V_k`; rollback restores `V2` atomically with audit event. | Concurrency + Integration |
| **TM-01** | Bounded Telemetry Channel Saturation | P2–P3 | Telemetry channel capacity = `16`. Telemetry consumer paused via `Barrier`. | Send `500` concurrent requests through proxy; then unpause consumer and send `10` more requests. | All `500` requests return `200 OK` without blocking or elevated tail latency; exactly `16` events buffered and `484` recorded in `ossyra_telemetry_events_dropped_total`; after unpause, subsequent `10` events are delivered normally. | Concurrency + Overload |
| **RL-01** | Rate Limiting & Bounded Key Cardinality | P2 | Token bucket (`rate = 10/s`, `burst = 5`), `max_tracked_keys = 1024`, `FakeClock`. | (a) 6 immediate requests, advance `FakeClock` by 100 ms, send 1 more; (b) Cardinality flood with `50,000` distinct client IPs. | (a) First 5 succeed (`200`), 6th returns `429` + `Retry-After`, 7th succeeds after clock advance; (b) Key table never exceeds `1024` entries, memory stays flat, eviction/overflow metric increments deterministically. | Unit + Concurrency |
| **SR-01** | Default Secret Redaction | P1–P3 | Structured log sink and telemetry sink attached to `TestProxy`. | Request containing `Authorization: Bearer tok_secret`, `Cookie: sid=xyz`, `X-Api-Key: k123`, response with `Set-Cookie: sid=abc`. | Upstream and client receive functional headers as configured, while **zero** secret values appear in structured logs, telemetry events, or error reports (replaced by `[REDACTED]`). | Unit + Integration |

---

## 4. Repeatable Proxy Benchmark Methodology (Section 10)

Performance is measured empirically against mature baselines under identical conditions rather than invented targets.

### 4.1 Environment & Isolation Protocol

1. **Host & Build Pinning**:
   - Execute on a dedicated Linux machine (or pinned single-host containerised profile) with CPU frequency governor fixed (`performance`) and no competing workloads.
   - Build Ossyra with `cargo build --release --locked` and record: git SHA, `rustc --version`, OS kernel, CPU model, RAM, and proxy/baseline versions.
2. **Disjoint CPU Pinning (`taskset`)**:
   - Assign non-overlapping physical CPU cores to prevent self-interference:
     - **Load generator**: e.g., cores `0–3`
     - **Proxy under test** (Ossyra, NGINX, or Caddy): e.g., cores `4–5` (fixed worker count = 2 across all proxies)
     - **Loopback backend**: e.g., cores `6–7`
   - Optional portable container profile: identical Docker bridge/host network namespace with `--cpuset-cpus` and `--memory` caps applied identically to every proxy.
3. **Configuration Parity**:
   - Identical OS limits (`ulimit -n 65536`, `net.core.somaxconn >= 4096`).
   - Identical keep-alive pool sizes, timeouts, TLS 1.3 cipher suite (`TLS_AES_128_GCM_SHA256`), and access-logging level (off for raw proxy baseline, then explicitly measured in the telemetry scenario).
   - Every scenario runs a **10 s warmup** (discarded) followed by a **30–60 s measurement window**, repeated **3 times**, reporting median and min/max spread.

### 4.2 Baseline Stack & Load Generators

| Role | Selection | Rationale |
|---|---|---|
| **Direct Backend Baseline** | Lightweight compiled Rust loopback HTTP/1.1 + HTTP/2 echo/stream server | Establishes backend ceiling (>200k RPS) and direct latency so **proxy-added latency** (`proxy - direct`) is isolated cleanly. |
| **Primary Mature Proxy Baseline** | **NGINX** (pinned worker count matching Ossyra) | Industry-standard low-overhead event-driven C reverse proxy baseline. |
| **Secondary Modern Baseline** | **Caddy** (optional, same pinned cores) | Modern memory-safe, TLS-first Go reverse proxy baseline for HTTP/2 and TLS comparison. |
| **Phase 0 Foundation Spike** | **Pingora prototype vs. Hyper prototype** | Run on this identical harness before finalising the networking foundation ADR (Section 8). |
| **HTTP/1.1 & Fixed-Rate Generator** | **`oha`** (with `--latency-correction -q <RPS>` for open-loop latency, plus saturated RPS runs) or **`wrk2`** | Eliminates coordinated omission when measuring p95/p99 latency; emits machine-readable JSON histograms. |
| **HTTP/2 Multiplexed Generator** | **`h2load`** (`nghttp2`) | Accurate control over HTTP/2 concurrent connections (`-c`) and max concurrent streams per connection (`-m`). |
| **Slow-Client & Fault Driver** | Small Rust benchmark driver reusing `ossyra-test-harness` primitives | Standard generators cannot cleanly mix slow-drip clients with fast clients or orchestrate deterministic upstream RST/timeout ratios. |

### 4.3 Benchmark Scenarios

| Scenario | Protocol & Workload | Purpose |
|---|---|---|
| **B1 — Small JSON Echo (Max Throughput & Fixed-Rate Latency)** | 256 B JSON response; HTTP/1.1 keep-alive (`64` conns) & HTTP/2 (`16` conns × `32` streams); both plaintext and TLS 1.3. Run at max saturation and at 50% / 80% fixed RPS. | Measures peak RPS, throughput, CPU/RSS efficiency, and unskewed proxy-added p50/p95/p99 latency. |
| **B2 — Connection Establishment** | Short-lived connections (`Connection: close`), 1 request per TCP+TLS 1.3 connection (session resumption off and on). | Measures TCP + TLS handshake latency (p50/p95/p99) and accept-loop overhead. |
| **B3 — Large Streaming Response (10 MB)** | 32–64 concurrent clients downloading a 10 MB chunked/streamed response. | Measures sustained throughput (MB/s), streaming CPU cost, and peak RSS (verifying bounded non-buffering memory). |
| **B4 — Slow-Client Mix** | 90% fast clients (fixed rate) + 10% slow-reading clients draining at 1 KB/s concurrently. | Verifies fast-client p99 latency isolation, connection-slot resilience, and bounded memory under slow peers. |
| **B5 — Upstream Failure & Timeout Storm** | 10% of upstream requests returning immediate TCP RST, `503`, or stalling past a 200 ms timeout while 90% succeed. | Measures error-path latency, health-check ejection accuracy, circuit-breaker behaviour, and recovery stability. |
| **B6 — Security Policy & Rate-Limit Overhead** *(Phase 2+)* | Scenario B1 repeated with IP/CIDR rules + token-bucket rate limiter + header/method filters active. | Quantifies exact RPS and p50/p99 latency delta introduced by deterministic security policy evaluation. |
| **B7 — Telemetry Pipeline Enabled & Saturated** *(Phase 2–3+)* | Scenario B1 repeated with bounded telemetry pipeline enabled: (a) normal consumer, (b) artificially slowed consumer triggering queue saturation. | Measures telemetry CPU/RSS overhead, verifies zero proxy latency regression under saturation, and records dropped-event rate. |

### 4.4 Required Recorded Metrics Table (Section 10)

Every benchmark report (stored as machine-readable JSON + Markdown table per release/milestone) must record all metrics below for Direct Baseline, Ossyra, and the Mature Proxy Baseline:

| Section 10 Metric | Unit | Collection Method |
|---|---|---|
| **Requests per second (RPS)** | req/s | `oha` / `h2load` completed requests ÷ measurement duration |
| **Throughput** | MB/s | Total response + header bytes transferred ÷ duration |
| **Proxy-added latency (p50, p95, p99)** | ms (or µs) | Fixed-rate open-loop `oha`/`wrk2` (`proxy_pXX - direct_backend_pXX`) |
| **Connection establishment latency (p50, p95, p99)** | ms | Scenario B2 short-lived TCP + TLS handshake histogram |
| **CPU utilisation** | % total (user/sys) & CPU-ms / 1k req | `pidstat` / `/proc/<pid>/stat` sampled at 1 s intervals |
| **Memory utilisation** | MB (steady RSS, peak RSS) | `/proc/<pid>/status` (`VmRSS`, `VmHWM`) sampled during run |
| **Concurrent connections** | count | Peak active established client + upstream sockets (`ss` / proxy metric) |
| **Slow-client behaviour** | fast-client p99 delta (ms), RSS delta (MB) | Scenario B4 comparison against B1 fast-only baseline |
| **Large streaming behaviour (10 MB)** | MB/s, peak RSS delta (MB) | Scenario B3 sustained transfer rate & memory ceiling |
| **Upstream failure behaviour** | 502/504 rate (%), error p99 (ms), recovery time (s) | Scenario B5 error metrics + health-transition timestamps |
| **Security policy evaluation cost** | RPS delta (%), p50/p99 delta (µs) | Scenario B6 minus Scenario B1 |
| **Telemetry overhead & dropped-event rate** | CPU/latency delta, `dropped / total` (%) | Scenario B7 proxy metrics (`ossyra_telemetry_events_dropped_total`) |

---

## 5. CI Pipeline & Required Status Checks Design

### 5.1 Policy & Hardening Rules

- **Least-Privilege Permissions**: Top-level `permissions: contents: read` on all PR CI workflows (no `write` scopes).
- **SHA-Pinned Actions**: Every external GitHub Action is pinned to an immutable 40-character commit SHA with an inline human-readable version comment (e.g., `actions/checkout@<40-char-sha> # v4.x.x`). Floating major/branch refs are forbidden.
- **Toolchain & Dependency Determinism**:
  - Pin Rust stable version in `rust-toolchain.toml` (matching `1.100.1` with `rustfmt` and `clippy` components).
  - Run all cargo commands with `--locked` once `Cargo.lock` is committed.
  - Tests run with zero external network access; Cargo registry fetch is separated from test execution.
- **Stable Required Status Check Names**: Branch protection on `main` requires the exact job names below so check names never drift as crates are added.

### 5.2 Required PR Status Checks

| Check Name | Command | Purpose | Branch Protection |
|---|---|---|---|
| `fmt` | `cargo fmt --all -- --check` | Enforces consistent formatting with zero diff. | **Required** |
| `clippy` | `cargo clippy --workspace --all-targets --locked -- -D warnings` | Enforces lint hygiene across libs, bins, tests, and benches. | **Required** |
| `test` | `cargo test --workspace --lib --tests --locked` | Executes all unit, integration, protocol/contract, concurrency, and `proptest` regression suites offline. | **Required** |
| `doc-test` | `cargo test --workspace --doc --locked` | Verifies documentation examples compile and pass. | **Required** |
| `build-release` | `cargo build --workspace --release --locked` | Verifies release profile builds cleanly (optimisations, LTO, feature flags). | **Required** |
| `audit` | `cargo audit --deny warnings` | Checks `Cargo.lock` against RustSec advisories (gated when `Cargo.lock` exists; also runs on daily cron). | **Required** (once `Cargo.lock` exists) |
| `deny` | `cargo deny check advisories licenses bans sources` | Enforces licence allowlist, duplicate dependency hygiene, and source restrictions (Section 8). | **Optional / Recommended** (enable once `Cargo.lock` & `deny.toml` exist) |

### 5.3 Extended Scheduled / Nightly Workflows (Non-Blocking for PRs)

- **`nightly-stress`**: Runs `PROPTEST_CASES=4096 cargo test --workspace --locked` and long-running soak/overload tests (`cargo test --workspace --locked -- --ignored`).
- **`nightly-fuzz`** *(introduced late Phase 1 / Phase 2)*: Runs each `cargo-fuzz` target for a bounded 60–300 s budget and verifies full replay of committed regression corpora.
- **`miri`** *(activated only if any crate introduces `unsafe`)*: Runs `cargo +nightly miri test -p <unsafe-crate>` on PRs touching that crate and nightly.
- **`daily-audit`**: Runs `cargo audit --deny warnings` daily on `main` to catch newly disclosed RustSec advisories without waiting for a PR.

### 5.4 Reference GitHub Actions Workflow (`.github/workflows/ci.yml`)

The active workflow in `.github/workflows/ci.yml` pins every action to an immutable commit SHA:

```yaml
name: CI

on:
  pull_request:
    branches: [main]
  push:
    branches: [main]

permissions:
  contents: read

concurrency:
  group: ci-${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true

env:
  CARGO_TERM_COLOR: always
  RUST_BACKTRACE: "1"

jobs:
  fmt:
    name: fmt
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - uses: dtolnay/rust-toolchain@e3de266d830a87de7ef0d2a8fd0427848d6e58f1 # reads rust-toolchain.toml
      - run: cargo fmt --all -- --check

  clippy:
    name: clippy
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - uses: dtolnay/rust-toolchain@e3de266d830a87de7ef0d2a8fd0427848d6e58f1
      - uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2
      - run: cargo clippy --workspace --all-targets --locked -- -D warnings

  test:
    name: test
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - uses: dtolnay/rust-toolchain@e3de266d830a87de7ef0d2a8fd0427848d6e58f1
      - uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2
      - run: cargo test --workspace --lib --tests --locked

  doc-test:
    name: doc-test
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - uses: dtolnay/rust-toolchain@e3de266d830a87de7ef0d2a8fd0427848d6e58f1
      - uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2
      - run: cargo test --workspace --doc --locked

  build-release:
    name: build-release
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - uses: dtolnay/rust-toolchain@e3de266d830a87de7ef0d2a8fd0427848d6e58f1
      - uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2
      - run: cargo build --workspace --release --locked

  audit:
    name: audit
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - name: Check Cargo.lock presence
        id: lockfile
        run: |
          if [ -f Cargo.lock ]; then echo "exists=true" >> "$GITHUB_OUTPUT"; else echo "exists=false" >> "$GITHUB_OUTPUT"; fi
      - name: Run cargo-audit
        if: steps.lockfile.outputs.exists == 'true'
        uses: rustsec/audit-check@69366f33c96575abad1ee0dba8212993eecbe998 # v2
        with:
          token: ${{ secrets.GITHUB_TOKEN }}

  # Optional job: enable once Cargo.lock and deny.toml are committed to the repository.
  deny:
    name: deny
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - name: Check Cargo.lock and deny.toml presence
        id: deny_cfg
        run: |
          if [ -f Cargo.lock ] && [ -f deny.toml ]; then echo "enabled=true" >> "$GITHUB_OUTPUT"; else echo "enabled=false" >> "$GITHUB_OUTPUT"; fi
      - name: Run cargo-deny
        if: steps.deny_cfg.outputs.enabled == 'true'
        uses: EmbarkStudios/cargo-deny-action@bb119f768ea239e765aeaef5769558d4f21213aa # v2
```
