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

Create a workspace-internal dev-only crate, `crates/ossyra-test-harness` (referenced only under `[dev-dependencies]` so it is never linked into the `ossyra` release binary). To keep crate boundaries acyclic and prevent `ossyra-dataplane` from depending on control-plane or storage crates, `crates/ossyra-test-harness` holds only pure wire-level fixtures (`TestUpstream`, `TestTlsPki`, `RawHttpClient`, `FakeClock`, `MockDnsResolver`), while full-stack `TestProxy` integration helpers live in top-level `crates/ossyra/tests/`.

### 2.1 Component Architecture

```text
+-----------------------------------------------------------------------+
|              crates/ossyra-test-harness (dev-only, pure wire)         |
+-----------------------------------------------------------------------+
| 1. TestUpstream (Builder + Handle)                                    |
|    - Ephemeral bind: 127.0.0.1:0 / [::1]:0                            |
|    - Modes: HTTP/1.1, HTTP/2 (h2c & ALPN), Dual, Raw TCP Fault Mode  |
|    - TLS: In-memory rcgen CA + leaf certs (valid, rotated, expired,   |
|           wrong SAN, untrusted CA, optional mTLS client verification) |
|    - Behaviours: Echo/Inspector, Gated Chunked/H2 Streamer,           |
|                  Slow-Drip/Stall, TCP RST/EOF, Malformed Raw Wire,    |
|                  AsyncGate Latency, Toggleable /healthz State         |
+-----------------------------------------------------------------------+
| 2. RawHttpClient (Adversarial Wire Driver) & Test Doubles             |
|    - Plain TcpStream / TlsStream sending verbatim &[u8] frames        |
|    - FakeClock & MockDnsResolver (offline SSRF/rebinding control)     |
+-----------------------------------------------------------------------+
+-----------------------------------------------------------------------+
|           crates/ossyra/tests/ — TestProxy (full-stack helper)        |
+-----------------------------------------------------------------------+
|    - Spawns in-process Ossyra DP + CP + Admin on ephemeral loopback   |
|    - Exposes SnapshotPublisher, TlsReloader, controllable telemetry   |
|      sink (normal / paused / saturated), and Prometheus registry      |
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
| **RT-01** | Route Precedence Determinism & Strict Vhost Isolation | P1 | Host `api.test` with exact `/v1/users` and prefix `/v1/`; wildcard host `*.test` with exact `/v1/users` and prefix `/`. Config loaded in multiple shuffled orders. | Requests for `GET /v1/users` (`Host: api.test`), `GET /v1/users/42` (`Host: api.test`), `GET /unmatched` (`Host: api.test`), `GET /v1/users` (`Host: other.test`). | Canonical order: **Exact Host > Most-Specific Wildcard Host > Exact Path > Longest Prefix Path** with strict vhost isolation (`*.test` exact path never hijacks `api.test`; unmatched path on `api.test` returns `404` without falling back to `*.test`). Identical outcome across all config permutations. | Unit + Integration + Proptest |
| **RT-02** | Ambiguous Route Rejection | P1 | Candidate config with two identical `(host_pattern, path_matcher, method)` routes pointing to different upstreams. | Load/validate candidate snapshot. | Validation fails deterministically with structured conflict error; active snapshot remains unchanged. | Unit |
| **PR-01** | Hop-by-Hop Header Stripping & `Connection` Abuse | P1 | Proxy forwarding HTTP/1.1 request and response with `Connection: keep-alive, X-Custom-Hop, X-Forwarded-For, X-Forwarded-Proto`, `Keep-Alive`, `Proxy-Authorization`, `Upgrade`, `X-Custom-Hop: secret`, `X-Pass: ok`. | Client attempts to strip proxy-inserted `X-Forwarded-*` via `Connection`; upstream also echoes hop-by-hop response headers. | All RFC 9110 hop-by-hop headers and `X-Custom-Hop` are stripped in both directions **before** canonical `X-Forwarded-*` headers are appended (protected headers cannot be stripped by client `Connection`); `X-Pass` is preserved; `TE: trailers` handled on HTTP/2. | Contract (Raw Wire) + Integration |
| **SM-01** | CL + TE Smuggling Rejection | P1 | Standard HTTP/1.1 listener with echo upstream. | Raw wire request containing both `Content-Length: 4` and `Transfer-Encoding: chunked` with a pipelined smuggled `GET /admin` payload. | Proxy immediately returns `400 Bad Request`, closes client connection, and `upstream.captured_requests()` is **0**. | Contract (Raw Wire) |
| **SM-02** | Duplicate (Identical & Differing) CL, Obfuscated TE & Framing | P1 | Standard HTTP/1.1 listener. | Raw wire variants: (a) duplicate identical `Content-Length: 5` + `Content-Length: 5`; (b) differing `Content-Length: 5` + `Content-Length: 10`; (c) `Transfer-Encoding: chunked, identity`; (d) `Transfer-Encoding : chunked`; (e) `obs-fold`, bare LF, NUL byte, malformed chunk extension. | Every variant rejected with `400 Bad Request`, connection closed, **0** requests forwarded to upstream. | Contract (Raw Wire) |
| **H2-01** | H2→H1 Downgrade Smuggling & Plaintext `h2c` Rejection | P1 | TLS ALPN H2 listener forwarding to HTTP/1.1 upstream; plus plaintext listener (`tls: None`). | (a) H2 request with CRLF in header/path, forbidden `connection`/`transfer-encoding` header, or `DATA` length != `content-length`; (b) HTTP/2 prior-knowledge preface (`PRI * HTTP/2.0`) sent to plaintext listener. | (a) Rejected (`400`/stream reset), **0** requests forwarded to HTTP/1.1 upstream; (b) plaintext `h2c` rejected fail-closed by default. | Contract (Raw Wire) + Integration |
| **HS-01** | Missing / Duplicate `Host`, SNI-vs-`Host` (`421`) & Unknown Host (`404`) | P1 | TLS virtual host `app.test` and `admin.test` configured. | (a) HTTP/1.1 without `Host`; (b) duplicate `Host`; (c) H2 `:authority` != `Host`; (d) `absolute-form` HTTP/1.1 URI; (e) TLS SNI `app.test` with HTTP `Host: admin.test`; (f) unknown `Host: evil.test`. | (a–d) `400 Bad Request`; (e) `421 Misdirected Request`; (f) `404 Not Found`; **0** requests reach any upstream. | Contract (Raw Wire) + Integration |
| **PN-01** | Path Normalisation & `path_rewrite` Safety | P1–P2 | Route `/public/` allowed (with optional `path_rewrite`); `/admin/` denied. | Requests for `/public/../admin`, `/public/%2e%2e/admin`, `/admin%00`, `/public/%2fadmin`, `/public\..\admin`, and crafted `path_rewrite` input attempting traversal/CRLF/query injection. | Canonical path used identically for routing, policy, and forwarding. Dot-segments collapse before matching; `%00`, `\`, invalid `%`, and default `%2f`/`%5c` rejected (`400`); post-rewrite path re-validated against traversal/NUL/CRLF. | Unit + Contract + Proptest |
| **TP-01** | Per-Listener `TrustedProxy` IP Extraction, Dual-Stack & Spoofing | P2 | Listener A (`trusted_proxy_ids = [10.0.0.0/8]`, `XFF`) and Listener B (`trusted_proxy_ids = []`). Blocklist denies `203.0.113.5`, allowlist permits `198.51.100.10`. | (a) Direct peer `203.0.113.5` on Listener B sends `XFF: 198.51.100.10`; (b) Trusted peer `::ffff:10.0.0.1` on Listener A sends `XFF: 198.51.100.10, 203.0.113.5, 10.0.0.2`; (c) Config validation with `[0.0.0.0/1, 128.0.0.0/1]`. | (a) Spoofed header stripped and ignored (`403`); (b) IPv4-mapped IPv6 canonicalised, right-to-left scan stops at `203.0.113.5` (`403`); (c) split full-space CIDR rejected at validation. | Unit + Integration + Proptest |
| **OP-01** | Open-Proxy, DNS-Rebinding SSRF, Link-Local & Dynamic Private/Self-SSRF | P1–P2 | Configured upstream with `MockDnsResolver` + HTTPS SNI `backend.ossyra.test`; proxy listener bound on `0.0.0.0:<port>`. | (a) `GET http://169.254.169.254/latest/meta-data/` & `CONNECT example.com:443`; (b) DNS returns `169.254.169.254`, `169.254.1.1`/`fe80::1`, `::ffff:127.0.0.1`, multicast, or unspecified — **even when `allow_private_dns_targets = true`** — or multi-record DNS with any disallowed IP; (c) Dynamic API registers literal `127.0.0.1`, RFC1918/ULA/CGNAT outside Bootstrap `allowed_dynamic_private_cidrs`, `169.254.169.254`, or Ossyra's own admin/`127.0.0.1:<wildcard_proxy_port>`. | (a) Refused (`400`/`405`), **0** dials; (b) blocked before TCP connect via single-lookup pinned connector (while valid RFC1918 with `allow_private_dns_targets = true` inside Bootstrap CIDR completes TLS with hostname SAN check); (c) rejected at config validation (`169.254.169.254` and self-SSRF unconditionally blocked). | Contract (Raw Wire) + Integration |
| **PP-01** | Policy Precedence & Non-Bypass Across Scopes | P2 | Configured pinned `Global` `Deny`, non-pinned `Global` `Allow`/`Deny` + `RateLimit`, `Application` `Allow` + `RateLimit`, and `Route` `Deny`/`Allow` + `RateLimit`. | (a) Request matching pinned `Global` `Deny` + `Route` `Allow`; (b) Request matching `Global` `Allow` + `Route` `Deny` / `RateLimit`; (c) Request matching `Application` `Allow` + `Route` `Deny` / `RateLimit`; (d) Request matching non-pinned `Global` `Deny` + `Route` `Allow`; (e) Candidate `Global` `RerouteToPool` policy. | (a) Denied (`403`, pinned Global always wins); (b–c) Denied (`403`) or rate-limited (`429`, broad `Allow` NEVER bypasses narrower `Deny` or any `RateLimit`); (d) Allowed by `Route` `Allow` while all applicable `RateLimit` tiers still execute; (e) Rejected at `VALIDATING`. | Unit + Integration |
| **DOS-01** | Slowloris, H2 Rapid-Reset & Hostile Upstream Responses | P1 | Tight header-read timeout (100 ms), H2 stream/reset limits, `max_response_header_bytes = 4096`. | (a) Client drips HTTP/1.1 headers at 1 byte/50ms; (b) H2 client floods rapid `HEADERS`+`RST_STREAM`; (c) Upstream sends `Fault::MalformedResponse` or 16 KB response headers. | (a–b) Connection closed deterministically with zero leaked tasks/FDs; (c) client receives sanitised `502`, upstream socket closed and never pooled. | Contract (Raw Wire) + Concurrency |
| **ADM-01** | Management API AuthN/AuthZ, CSRF/DNS-Rebinding & `/metrics` Isolation | P1 | Loopback HTTP/UDS `ossyra-admin` with scoped tokens + public proxy listener. | (a) Unauthenticated or wrong-scope `/api/v1/*` call; (b) Remote `0.0.0.0` admin bind without TLS+auth; (c) `Host: evil.example` and CORS preflight on loopback admin; (d) `GET /metrics` on public proxy listener. | (a) `401` / `403` + `AuditRecord`; (b) startup refused fail-closed; (c) rejected; (d) `404` (never exposed on public listener). | Integration |
| **LM-01** | Header & Body Size Limits + Method Restrictions | P1–P2 | `max_header_bytes = 4096`, `max_header_count = 32`, `max_body_bytes = 65536`, allowed methods `[GET, POST]`. | (a) Header block of 8 KB or 64 headers; (b) `Content-Length: 100000`; (c) Chunked stream sending 100 KB without `Content-Length`; (d) `TRACE /` or `DELETE /`. | (a) `431 Request Header Fields Too Large` + close; (b–c) `413 Payload Too Large` triggered immediately upon crossing 64 KB without buffering excess payload; (d) `405 Method Not Allowed`. Upstream receives **0** bytes for (a, b, d). | Contract (Raw Wire) + Integration |
| **ST-01** | Streaming Memory Cap (Large Body > Buffer Cap) | P1 | Proxy per-stream buffer cap = 64 KB. `TestUpstream` streams a 64 MiB response (and echoes SHA-256 of a 64 MiB chunked request) using `StreamMode::Chunked` with gate. | Client starts reading chunk 1 while upstream holds chunk 2; full 64 MiB body then transferred. | (a) Client receives chunk 1 before upstream releases chunk 2 (proves non-buffering streaming); (b) end-to-end SHA-256 matches; (c) process RSS delta remains strictly bounded (`< 16 MiB`). | Integration + Overload |
| **UF-01** | Upstream RST, Premature EOF, Timeout, Bad TLS & Pool Rotation | P1 | Upstreams configured with `Fault::TcpRst`, `Fault::PrematureEof`, `Fault::StallAfterAccept`, expired/wrong-SAN TLS certs. Retries enabled only for idempotent `GET`. | (a) RST pre-headers on `GET` vs `POST`; (b) RST mid-body; (c) Premature EOF (128/1024 bytes); (d) Stall > `response_header_ms` (100 ms); (e) Expired/untrusted cert; (f) Hot-reload upstream CA bundle. | (a) `GET` retries once onto healthy peer; `POST` returns `502` without retry; (b–c) downstream stream aborted/reset, never silent `200 OK`; (d) `504`; (e) fails closed (`502`); (f) pool digest rotates and old pooled sockets stop being reused immediately. | Integration |
| **HC-01** | Active/Passive Health Checks & Circuit Breaking | P1 | 2 upstreams behind round-robin LB; `HealthControl` on upstream B. | Toggle upstream B `/healthz` to `503` (active) or trigger `N` consecutive `502`/timeouts (passive); then restore healthy. | Upstream B ejected deterministically after threshold; 100% traffic shifts to A; once restored and recovery probes succeed, B rejoins pool; health metrics reflect exact transitions. | Integration |
| **GS-01** | Graceful Shutdown Drain & Readiness `503` | P1 | Proxy running with `shutdown_drain_timeout = 500ms`. Two requests held in flight via `AsyncGate`. | Trigger shutdown signal; probe readiness endpoint during drain. Case A releases gate at 50 ms; Case B holds gate past 500 ms. | Public listener stops accepting immediately while admin readiness endpoint stays up returning `503` throughout drain. Case A: in-flight requests complete `200 OK`, then clean exit. Case B: deterministic exit at drain deadline. | Integration + Concurrency |
| **AS-01** | Atomic Snapshot Swap, Targeted Rollback, Serialized TLS & Degraded Storage | P2 | 16 concurrent clients while Control Plane cycles `V1 → V2`, activates Canary A, adds pinned emergency block B mid-canary, rotates TLS cert, injects invalid `V_bad` (with staged TLS cert), and triggers Canary A rollback. | Concurrent traffic during rapid swaps, invalid reload, canary rollback under SQLite failure / `ENOSPC`, and startup with corrupt/mispermissioned `rollback-overrides.json`. | Strictly monotonic `generation`; zero torn reads; `V_bad` drops/zeroizes staged TLS bundle and leaves active state untouched; rolling back Canary A **preserves emergency block B and rotated TLS cert**; degraded-SQLite auto-rollback writes durable audit fallback + `rollback-overrides.json` (or proceeds in-memory with `CRITICAL` alert + metric on `ENOSPC`); corrupt `rollback-overrides.json` fails closed on startup. | Concurrency + Integration |
| **TM-01** | Two-Lane Bounded Telemetry Channel Saturation | P2–P3 | `traffic_lane` cap = `16`, `security_lane` cap = `16`. Consumer paused via `Barrier`. | Send `500` normal requests + `10` policy-denied security requests concurrently; then unpause consumer. | All `500` traffic requests return `200 OK` without blocking; `484` dropped recorded in `ossyra_telemetry_dropped_total{lane="traffic",reason="full"}`; **all 10 `security_lane` events delivered with zero drops** despite `traffic_lane` saturation. | Concurrency + Overload |
| **RL-01** | Rate Limiting, Bounded Cardinality & Eviction-Bypass Prevention | P2 | Token bucket (`rate = 10/s`, `burst = 5`), `max_tracked_keys = 1024`, `FakeClock`. | (a) Deplete client A's bucket (6th req → `429`), then flood `50,000` distinct client IPs and retry client A before refill; (b) Advance `FakeClock` by 100 ms and retry client A. | (a) Client A's depleted bucket is **never evicted** by the flood (still receives `429`); key table stays `<= 1024` with flat memory and overflow bucket returns `429`; (b) Client A succeeds after refill. | Unit + Concurrency |
| **SR-01** | End-to-End Secret & Query-String Redaction | P1–P3 | Structured log sink, telemetry sink, `/metrics`, and SQLite attached to `TestProxy`. | Request with distinct canary values in `Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `X-Auth-Token`, `?custom_secret=canary`, and request body; plus unit tests on `ZeroizingSecret` `Debug`/`Serialize`. | Functional headers reach upstream/client as configured; **zero** canary values (including query strings by default) appear in logs, telemetry, `/metrics`, SQLite DB file, HTTP error bodies, or `Debug` output. | Unit + Integration |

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
| **Issue #1 Foundation Spike** | **Hyper 1.x spike (`ossyra-net-spike`) vs. NGINX** | Benchmarks ADR-0001's selected Hyper 1.x foundation directly against NGINX under identical conditions before transitioning ADR-0001 to `Accepted` (Pingora prototype waived on architectural grounds per ADR-0001 §3). |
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
| **Telemetry overhead & dropped-event rate** | CPU/latency delta, `dropped / total` (%) | Scenario B7 proxy metrics (`ossyra_telemetry_dropped_total{lane,reason}`) |

---

## 5. CI Pipeline & Required Status Checks Design

### 5.1 Policy & Hardening Rules

- **Least-Privilege Permissions**: Top-level `permissions: contents: read` on all PR CI workflows (no `write` scopes).
- **SHA-Pinned Actions**: Every external GitHub Action is pinned to an immutable 40-character commit SHA with an inline human-readable version comment (e.g., `actions/checkout@<40-char-sha> # v4.x.x`). Floating major/branch refs are forbidden.
- **Toolchain & Dependency Determinism**:
  - Pin the Rust stable toolchain version in `rust-toolchain.toml` (committed in Issue #1 alongside root `Cargo.toml` and `Cargo.lock` with `rustfmt` and `clippy` components). CI parses `channel` directly from `rust-toolchain.toml` and fails closed if `Cargo.toml` exists without `rust-toolchain.toml`.
  - Run all cargo commands with `--locked` once `Cargo.lock` is committed.
  - Every `actions/checkout` step sets `persist-credentials: false` so `GITHUB_TOKEN` is never exposed to third-party `build.rs` scripts or C compilers (`aws-lc-rs`, bundled `rusqlite`).
  - Tests run completely offline (`cargo fetch --locked` followed by `cargo test --locked --offline`).
  - Once `Cargo.lock` exists, `deny` fails closed if `deny.toml` is missing (never silently skips).
  - The Issue #1 spike initializes root `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, and `deny.toml` directly so all CI checks enforce immediately (never hidden in an unindexed subdirectory).
- **Stable Required Status Check Names**: Branch protection on `main` requires the exact job names below so check names never drift as crates are added.

### 5.2 Required PR Status Checks

| Check Name | Command | Purpose | Branch Protection |
|---|---|---|---|
| `fmt` | `cargo fmt --all -- --check` | Enforces consistent formatting with zero diff. | **Required** |
| `clippy` | `cargo clippy --workspace --all-targets --locked -- -D warnings` | Enforces lint hygiene across libs, bins, tests, and benches. | **Required** |
| `test` | `cargo fetch --locked && cargo test --workspace --lib --tests --locked --offline` | Executes all unit, integration, protocol/contract, concurrency, and `proptest` regression suites offline. | **Required** |
| `doc-test` | `cargo fetch --locked && cargo test --workspace --doc --locked --offline` | Verifies documentation examples compile and pass offline. | **Required** |
| `build-release` | `cargo build --workspace --release --locked` | Verifies release profile builds cleanly (optimisations, LTO, feature flags). | **Required** |
| `audit` | `cargo audit --deny warnings` (installed via SHA-pinned `taiki-e/install-action`; daily `schedule` + PR) | Checks `Cargo.lock` against RustSec advisories and denies warnings. | **Required** |
| `deny` | `EmbarkStudios/cargo-deny-action` (fail-closed if `Cargo.lock` exists without `deny.toml`) | Enforces licence allowlist, bans `openssl-sys` / duplicate `ring`+`aws-lc-rs`, and restricts sources. | **Required** |

### 5.3 Extended Scheduled / Nightly Workflows (Non-Blocking for PRs)

- **`nightly-stress`**: Runs `PROPTEST_CASES=4096 cargo test --workspace --locked --offline` and long-running soak/overload tests (`cargo test --workspace --locked --offline -- --ignored`).
- **`nightly-fuzz`** *(introduced late Phase 1 / Phase 2)*: Runs each `cargo-fuzz` target for a bounded 60–300 s budget and verifies full replay of committed regression corpora.
- **`miri`** *(activated only if any crate introduces `unsafe`)*: Runs `cargo +nightly miri test -p <unsafe-crate>` on PRs touching that crate and nightly.
- **`daily-audit`**: Built into `.github/workflows/ci.yml` via `schedule: cron: "0 6 * * *"` to catch newly disclosed RustSec advisories on `main`.

### 5.4 Active GitHub Actions Workflow (`.github/workflows/ci.yml`)

`.github/workflows/ci.yml` pins every action to an immutable 40-character commit SHA, enforces `permissions: contents: read` and `persist-credentials: false`, cancels only stale PR runs (`cancel-in-progress: ${{ github.event_name == 'pull_request' }}`), parses the pinned toolchain directly from `rust-toolchain.toml` (fail-closed if missing once `Cargo.toml` exists), separates `cargo fetch --locked` from `cargo test --locked --offline`, runs `cargo audit --deny warnings` directly, enforces `deny` fail-closed once `Cargo.lock` exists, and runs a daily `schedule` audit. Refer directly to `.github/workflows/ci.yml` as the canonical workflow definition.
