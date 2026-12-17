# ADR-0001: Networking Foundation Selection

- **Status:** Accepted (Verified by S1–S6 Technical Spike in Issue #3 / PRs #4–#6; empirical results archived in `docs/benchmarks/phase0-networking-spike.md`)
- **Date:** 2026-12-16
- **Deciders:** Ossyra Architecture & Core Engineering
- **Supersedes:** None

---

## 1. Context

Ossyra is a self-hosted, high-performance application-edge proxy and application-defence system built in Rust as a single executable modular monolith. The architecture requires:

1. **Strict data-plane and control-plane separation within one process:** The data plane must handle live HTTP/1.1 and HTTP/2 traffic over TCP/TLS deterministically, asynchronously, and with bounded resources, continuing to enforce its last known-good policy snapshot even if control-plane tasks or external intelligence providers are unavailable.
2. **Atomic, validated configuration, policy, and TLS reloads:** Routing tables, access controls, rate limits, and versioned security policies must be validated as complete snapshots, activated atomically without dropping live traffic, and rolled back cleanly on failure — while TLS certificate/key rotations remain decoupled from policy rollback history so rotated/revoked keys are never retained or inadvertently reverted.
3. **Strong security and RFC-strictness posture:** As an application-edge security proxy, Ossyra must enforce strict HTTP parsing, fail closed on ambiguous framing (including duplicate identical `Content-Length`) to defend against request smuggling, forbid cleartext `h2c` by default, enforce SNI-vs-`Host`/`:authority` consistency (`421 Misdirected Request`), enforce explicit trusted-proxy boundaries for forwarded headers, prevent open-proxy and SSRF/DNS-rebinding behaviour, and minimize memory-unsafe attack surface on network-facing parsers.
4. **First-class TLS termination and HTTPS upstream support:** Modern TLS 1.2/1.3 defaults, dynamic certificate and SNI reload without process restarts, DNS-pinned upstream dialing that preserves hostname SNI/SAN verification, and strict C-dependency governance.
5. **High testability and operational ergonomics:** A single CLI-driven binary (`init`, `validate`, `start`, `status`) with a loopback/UDS management API, graceful shutdown, and fast, deterministic, parallel in-process automated tests covering protocol edge cases, streaming, and upstream failures.

Two Rust networking foundations were evaluated before committing to an implementation: **Pingora** (Candidate A) and the **Hyper 1.x stack** (Candidate B). Building a custom HTTP parser/protocol stack from scratch was explicitly excluded.

---

## 2. Side-by-Side Evaluation: Pingora vs. Hyper 1.x Stack

| Evaluation Dimension | Candidate A: Pingora (`pingora` / `pingora-proxy` 0.9.x) | Candidate B: Hyper 1.x Stack (`hyper` 1.x, `hyper-util` 0.1.x, `tokio` 1.x, `tokio-rustls` 0.26, `hyper-rustls` 0.27, `rustls` 0.23, `arc-swap`) |
|---|---|---|
| **Protocol Coverage (H1 / H2 / Downgrade / Streaming)** | Built-in HTTP/1.1 (`httparse` + custom transport), HTTP/2 (`h2`), cleartext `h2c`, and upstream HTTP/2 pooling (`HttpPeer`). Native streaming body filter hooks without full-body buffering. H2→H1 downgrade handled internally, though default H2 flow-control windows require tuning and `h2c` upgrade paths require careful auditing. | `hyper` 1.x supports HTTP/1.1 (`httparse`) and HTTP/2 (`h2`). Plaintext listeners use `http1::Builder` (forbidding cleartext `h2c` by default); TLS listeners negotiate `["h2", "http/1.1"]` via ALPN using `auto::Builder`. True streaming via `http_body::Body` with backpressure and zero default buffering. **Gap to own:** Ossyra owns reverse-proxy H1/H2 translation hygiene, hop-by-hop stripping, and upstream pool wrapping. |
| **TLS (`rustls` Maturity, Dynamic Reload, Upstream TLS)** | Tier-1 TLS backends are C libraries (`openssl` / `boringssl`). The `rustls` feature remains secondary/experimental with parity gaps around dynamic SNI/certificate callbacks and custom upstream verification callbacks. | `rustls` 0.23 is first-class for both downstream (`tokio-rustls` 0.26) and upstream (`hyper-rustls` 0.27). Lock-free dynamic cert/SNI reload via custom `ResolvesServerCert` backed by a dedicated `ArcSwap<TlsCertStore>` (decoupled from policy snapshots). Full programmatic control over ALPN, TLS 1.2/1.3 defaults, `RootCertStore`, and SNI capture. |
| **Dynamic Hot Configuration & Policy Snapshot Swap** | Strong process-level zero-downtime binary upgrade (FD passing + fork/exec). Sub-second route/policy updates still require custom `ArcSwap` inside `ProxyHttp`; listener/TLS topology changes under `rustls` are rigid. | First-class fit for atomic `ArcSwap<CompiledRuntimeSnapshot>` (routes, upstreams, policies, per-listener trusted proxies) paired with a decoupled `ArcSwap<TlsCertStore>`. Failed validations leave active state untouched. Graceful draining via `hyper_util::server::graceful::GracefulShutdown`. |
| **Modular Monolith & Control-Plane Integration** | **Framework-owned process model.** `pingora::server::Server` owns thread pools, global OS signals, and invokes `std::process::exit()`. Embedding `axum` admin API, SQLite workers, and CLI subcommands requires working around framework lifecycle ownership. | **Library-owned process model.** Ossyra owns `main()`, CLI subcommands, Tokio runtime, signal handling, and structured shutdown. Data-plane listeners and the `axum` management API share the exact same `hyper` 1.x + `http` 1.x stack with zero duplicated HTTP engines. |
| **RFC Strictness & Request-Smuggling Posture** | Historically tuned for CDN edge compatibility with lenient parsing paths, requiring multiple standalone smuggling/upgrade advisories (e.g., CVE-2025-4366, CVE-2026-2833) through v0.8.0+. | `hyper` 1.x + `httparse` + `h2` fail closed on malformed framing by default. Ossyra layers explicit proxy-level smuggling defenses (duplicate identical `Content-Length` rejection, hop-by-hop ordering, SNI-vs-Host `421`, H2→H1 hygiene, DNS-pinned dialing), keeping security-critical proxy logic small and directly auditable. |
| **Unsafe / C-Dependency Footprint** | Tier-1 TLS (`boringssl` / `openssl`) pulls large C/C++ TLS state machines, X.509 parsers, and native build toolchains (`cmake`, `perl`, `bindgen`). | HTTP/1, HTTP/2, TLS state machine (`rustls`), and X.509 validation (`rustls-webpki`) are pure Rust. C/assembly footprint is isolated strictly to `aws-lc-rs` (crypto primitives; requires C compiler + `cmake` at build time) and bundled `rusqlite` (control-plane SQLite). Workspace crates enforce `#![forbid(unsafe_code)]`. |
| **Maintenance, Licence & Supply-Chain Risk** | Apache-2.0, actively maintained by Cloudflare (v0.9.x), still pre-`1.0` with breaking minor churn driven primarily by CDN edge priorities. | MIT / Apache-2.0 / ISC. `hyper` 1.x, `http` 1.x, and `tokio` 1.x have strong stability guarantees. `hyper-util` (`0.1.x` `client::legacy`) is pre-1.0 and encapsulated behind an internal `UpstreamTransport` trait. |
| **Testability (In-Process TDD)** | High friction: `Server::run_forever()` blocks, captures global signals, and exits the process, complicating parallel `#[tokio::test]` suites. | Exceptional TDD ergonomics: HTTP stages unit-test directly on `http::Request`/`Response`; end-to-end TCP/TLS/H1/H2, smuggling, streaming, and fault tests run cleanly in parallel `#[tokio::test]` suites on `127.0.0.1:0`. |
| **Implementation Complexity (Phase 1–2)** | Lower initial proxy boilerplate (`ProxyHttp`, pooling, LB, ZDU), higher long-term integration friction for modular monolith, dynamic `rustls`, and testing. | Higher initial reverse-proxy plumbing (header hygiene, timeouts, LB, health checks, circuit breakers, DNS-pinned dialer), lower long-term complexity for atomic policy snapshots, control-plane cohesion, and Phase 3–7 intelligence/counterfactual pipelines. |

---

## 3. Decision

**Adopt Option B: the Hyper 1.x stack (`hyper` 1.x, `hyper-util`, `http-body-util`, `tokio`, `tokio-rustls`, `hyper-rustls`, `rustls` 0.23, `arc-swap`)**, subject to passing the bounded Technical Spike Verification Plan (Section 6, S1–S6) as Issue #1 prior to full Phase 1 workspace scaffolding.

A throwaway Pingora prototype is intentionally waived because Pingora's disqualifying constraints for Ossyra are structural rather than benchmark-dependent (framework-owned exiting process lifecycle incompatible with a single-binary modular monolith and in-process TDD, plus secondary `rustls` parity vs. C-based OpenSSL/BoringSSL). Empirical validation therefore benchmarks the Hyper 1.x spike directly against a mature proxy baseline (NGINX) under identical conditions.

### Mandatory Architectural & Security Guardrails

1. **Encapsulated `UpstreamTransport` with DNS-Pinned TLS Dialer & Pool Isolation:**
   - Isolate `hyper_util::client::legacy::Client` behind an internal `UpstreamTransport` trait inside `ossyra-dataplane`.
   - Layer a custom DNS-pinned validating TCP connector (`tower::Service<Uri>`) **underneath** `hyper-rustls`:
     1. Resolve upstream hostname once (via injectable `DnsResolver`), canonicalizing every returned IP (including unwrapping IPv4-mapped IPv6 `::ffff:0:0/96`).
     2. Validate the resolved IP against configured SSRF/CIDR deny policies and Ossyra's own listener/admin bind addresses (rejecting violations before opening a socket).
     3. Dial the exact validated `SocketAddr` directly (eliminating TOCTOU DNS rebinding).
     4. Pass the connected `TcpStream` upward to `hyper-rustls` / `tokio_rustls::TlsConnector` so TLS SNI and X.509 SAN verification validate strictly against the operator-configured `tls_server_name` (never the resolved IP or client `Host` header).
   - Instantiate isolated connection pools keyed by **`(UpstreamId, target_tls_ssrf_config_digest)`** so security-relevant hot reloads (CA bundle rotation, `verify_cert` toggle, target address or SSRF policy change) immediately drain old pooled connections rather than reusing stale sockets.
2. **Fail-Closed HTTP/1.1 & HTTP/2 Proxy Hygiene (Exact Ordering):**
   - **Plaintext `h2c` disabled by default:** Plaintext listeners (`tls: None`) use `hyper::server::conn::http1::Builder`. HTTP/2 is enabled only over TLS ALPN (`["h2", "http/1.1"]`) unless an explicit per-listener cleartext `h2c` opt-in is configured.
   - **Per-connection TLS context propagation:** Capture `ConnectionContext { peer_addr, tls_sni, tls_version }` at `tokio-rustls` accept and inject it into Hyper's `service_fn`. On TLS listeners, return `421 Misdirected Request` when HTTP `Host` / `:authority` does not match the negotiated TLS SNI virtual host; return `404 Not Found` for unregistered virtual hosts.
   - **Strict framing validation (before any forwarding):** Reject `Content-Length` + `Transfer-Encoding` combinations, **duplicate `Content-Length` headers even when values match** (`headers.get_all(CONTENT_LENGTH).iter().count() > 1`), obfuscated `Transfer-Encoding`, bare LF / `obs-fold` / NUL bytes, missing or duplicate `Host`, H2 `:authority` != `Host`, forbidden H2 connection-specific headers, unsolicited `CONNECT`/`Upgrade`, and `absolute-form` HTTP/1.1 URIs by default (`400`/`405`/`431` + close connection, zero bytes forwarded upstream).
   - **Strict request-header transformation order:**
     1. Validate framing, limits, and SNI-vs-Host consistency; canonicalize path.
     2. Strip RFC 9110 hop-by-hop headers (`Connection`, headers nominated in `Connection`, `Keep-Alive`, `Proxy-*`, `TE` except `trailers` on H2, `Transfer-Encoding`, `Upgrade`) while enforcing a **non-strippable protected header set** (`Host`, `Content-Length`, `Authorization`, and Ossyra-managed forwarding/context headers) so clients cannot abuse `Connection: X-Forwarded-For` to strip proxy-inserted headers.
     3. Apply per-listener `ForwardedHeaderPolicy` / `TrustedProxy` extraction and append canonical `X-Forwarded-For`, `X-Forwarded-Proto`, and `X-Forwarded-Host` headers.
3. **Decoupled Atomic TLS Reload (`TlsCertStore`):**
   - TLS certificates and private keys are managed by a dedicated `TlsCertStore` (`ArcSwap<CompiledTlsRegistry>`) owned inside `ossyra-dataplane` and exposed via a `ResolvesServerCert` implementation (`load_full()`, never holding guards across `.await`).
   - TLS reload is intentionally **decoupled from `CompiledRuntimeSnapshot` and its policy LKG rollback history** (see ADR-0002 & Threat Model T-05/T-08) so policy rollbacks never revert rotated TLS certificates and revoked private keys are immediately dropped and zeroized.
4. **Layered, Streaming-Safe Timeouts & Bounds:**
   - Enforce explicit timeouts across every phase: TCP connect, upstream TLS handshake, downstream TLS handshake, downstream header read, upstream response header, body idle/stall (distinct from total request duration so large streaming transfers succeed), keep-alive idle, and graceful shutdown drain.
   - Stream request and response bodies incrementally by default; enforce bounded header size/count on both downstream requests and upstream responses.
5. **Memory Safety & C-Dependency Governance (Decision D-07):**
   - Enforce `#![forbid(unsafe_code)]` across all workspace crates (explicitly without claiming that transitive dependencies contain zero `unsafe` code).
   - Select `aws-lc-rs` as the `rustls` cryptographic provider and bundled `rusqlite` for control-plane persistence under Class C review and `cargo audit --deny warnings`. Validate the actual resolved Cargo dependency graph (`cargo tree`) before enforcing `cargo-deny` bans on `openssl-sys` or `ring`. Document the C compiler and `cmake` build prerequisites clearly.

---

## 4. Consequences

### Positive

- Single cohesive Tokio + `http` 1.x runtime shared cleanly across data plane, management API (`axum`), CLI, and background workers.
- Pure-Rust HTTP/1, HTTP/2, and TLS state-machine stack with lock-free atomic policy swaps and decoupled atomic TLS certificate rotation.
- Deterministic, parallel in-process TDD suite supporting raw-wire smuggling, DNS-rebinding, streaming, and fault-injection contract tests without process restarts.
- Full control over every request/response pipeline stage needed for Phase 2–7 features (bounded inspection, passive discovery, shadow evaluation, canary enforcement, Application Intent Firewall).

### Negative

- Higher Phase 1 implementation effort for reverse-proxy plumbing (header hygiene, DNS-pinned connector, timeouts, load balancing, health checks, circuit breaking) compared to Pingora's `ProxyHttp`.
- Responsibility to track `hyper-util` `0.1.x` evolution behind the internal `UpstreamTransport` boundary.
- `aws-lc-rs` requires a C compiler and `cmake` at build time.
- Binary upgrades rely on graceful draining (`GracefulShutdown`) in Phase 1 rather than built-in FD-passing process upgrades.

---

## 5. Reversal Criteria

Return this ADR to `Proposed` / `Rejected` for reconsideration if the Issue #1 Technical Spike fails any of its pass criteria in a way not resolvable by bounded engineering effort:
- Unresolved upstream HTTP/2 multiplexing or connection-pool defects under failure injection;
- Failure to achieve clean DNS-pinned dialing with intact TLS SNI/SAN verification;
- Unbounded memory growth under slow-client or large-body streaming tests; or
- Reproducible baseline latency/throughput materially worse than expected relative to NGINX under equivalent hardware and workload conditions.

---

## 6. Bounded Technical Spike Verification Plan (Issue #1 Gate)

**Execution Gate:** Executed as **Issue #1** (initializing root `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, permanent dev-only `crates/ossyra-test-harness`, and isolated `crates/ossyra-net-spike`) before creating any full Phase 1 product crates (`ossyra-domain`, `ossyra-dataplane`, etc.).

| # | Verification Area | Concrete Scenario | Pass Criteria |
|---|---|---|---|
| **S1** | **HTTP/1.1 & HTTP/2 Forwarding + RFC Hygiene** | Forward H1→H1, H2 (TLS ALPN)→H1, and H2→H2. Test bidirectional hop-by-hop stripping, `Connection: X-Forwarded-For` abuse protection, plaintext `h2c` rejection, conflicting `CL`+`TE`, duplicate identical and differing `CL`, obfuscated `TE`, missing/duplicate `Host`, H2 `:authority` != `Host`, unsolicited `CONNECT`/`Upgrade`, and oversized headers. | Valid requests preserve status, headers, trailers, and body integrity. Hop-by-hop headers are stripped before canonical forwarding headers are appended. All smuggling/invalid payloads are rejected fail-closed (`400`/`405`/`431` + close) with **0** requests reaching upstream. |
| **S2** | **TLS Termination, SNI-vs-Host, Dynamic Cert Reload & HTTPS Upstream** | Terminate TLS 1.2/1.3 via `tokio-rustls` + `TlsCertStore` with ALPN `["h2", "http/1.1"]`. Verify SNI-vs-`Host`/`:authority` mismatch (`421`). Swap server leaf cert mid-flight while an active connection is held open. Forward to HTTPS upstreams with valid, expired, wrong-SAN, and untrusted-CA certs. | Existing connection finishes cleanly; new handshakes immediately present rotated cert; SNI mismatch returns `421`; upstream TLS fails closed (`502`) on invalid certs and succeeds against configured `RootCertStore`. |
| **S3** | **Streaming Large Bodies & Slow-Client Backpressure** | Gated chunked streaming test (chunk 1 delivered to client before chunk 2 released) plus 64 MiB PR test and 256 MiB throttled slow-reader/slow-writer local soak test. | Exact byte-for-byte SHA-256 parity; process RSS stays flat and strictly bounded (`< 16 MiB` delta on 64 MiB PR test; `< 32 MiB` delta on 256 MiB soak test). |
| **S4** | **Upstream Failure, Layered Timeouts & Graceful Shutdown** | Inject TCP refused, connect timeout, pre-header RST, response-header stall, mid-body RST, premature EOF, and shutdown signal with active in-flight requests (both completing within drain timeout and held past drain deadline). | Deterministic `502`/`504` mapping, explicit downstream stream abort on mid-body RST/EOF (never silent `200 OK` truncation), zero leaked tasks/FDs, and deterministic graceful drain + deadline exit. |
| **S5** | **Reproducible Micro-Baseline** | Run repeatable loopback benchmark (`oha` / `h2load`, TLS 1.3 + H1/H2, pinned CPU cores and worker count) comparing Direct backend, `ossyra-net-spike`, and NGINX. Record RPS, throughput, proxy-added p50/p95/p99 latency, CPU, and steady/peak RSS. | Baseline documented in `docs/benchmarks/phase0-networking-spike.md` with exact commands and machine specs; no anomalous p99 spikes, pool exhaustion, or memory growth. |
| **S6** | **DNS-Pinned Dialer & SSRF Verification** | Wire `MockDnsResolver` beneath `hyper-rustls` returning: (a) allowed target matching configured `tls_server_name` SAN; (b) `169.254.169.254`, other link-local (`169.254.1.1`/`fe80::1`), loopback (`::ffff:127.0.0.1`), multicast, or unspecified IPs **even when `allow_private_dns_targets = true`**; (c) RFC1918 target with `allow_private_dns_targets = false` vs `true` within Bootstrap CIDR bounds; (d) multi-record DNS containing one allowed + one blocked IP. | Single DNS lookup per dial; `169.254.169.254`, link-local, loopback, multicast, unspecified, and self-SSRF are **always** blocked before TCP connect (never overridden by `allow_private_dns_targets`); multi-record DNS validates every returned IP; valid target completes HTTPS handshake with full hostname SNI + SAN verification. |

### Spike Exit Deliverable

Archive results in `docs/benchmarks/phase0-networking-spike.md` and update this ADR from `Proposed` to `Accepted` (upon maintainer sign-off) or `Rejected` (if Section 5 criteria trigger).

---

## 7. Recommended Supporting Core Crates

Strictly **one primary library per concern**. Exact patch versions are locked in `Cargo.lock` and verified via `cargo audit --deny warnings` and `cargo deny`.

| Concern | Recommended Crate(s) | Target Line | Licence | Rationale | Key Risks & Mitigations |
|---|---|---|---|---|---|
| **Async Runtime & Cancellation** | `tokio`, `tokio-util` | `1.x` / `0.7.x` | `MIT` | Standard async runtime + `CancellationToken` / `TaskTracker` for structured shutdown. | Enable minimal feature flags only (avoid `full` in production crates). |
| **HTTP Core & Proxy Transport** | `http`, `hyper`, `hyper-util`, `http-body`, `http-body-util`, `bytes` | `1.x` / `1.x` / `0.1.x` / `1.x` / `0.1.x` / `1.x` | `MIT` / `MIT OR Apache-2.0` | Shared HTTP stack across data plane and management API with zero engine duplication. | Encapsulate `hyper-util` (`0.1.x` `client::legacy`) behind `UpstreamTransport`. |
| **TLS, PKI & Crypto Provider** | `rustls`, `tokio-rustls`, `hyper-rustls`, `rustls-pki-types`, `rustls-native-certs`, `aws-lc-rs` | `0.23` / `0.26` / `0.27` / `1.x` | `Apache-2.0` / `ISC` / `MIT` | Pure-Rust TLS state machine & X.509 validation, dynamic `ResolvesServerCert`, built-in PEM loading (`PemObject`). | Single crypto provider (`aws-lc-rs`) selected at workspace root; `cargo-deny` bans `openssl-sys` and duplicate `ring`. |
| **Atomic Lock-Free Snapshots** | `arc-swap` | `1.x` | `MIT OR Apache-2.0` | Wait-free `Arc` reads for `CompiledRuntimeSnapshot` and `TlsCertStore`. | Always use `load_full()` for request/handshake-scoped `Arc`; never hold guards across `.await`. |
| **Secret Zeroisation & Digesting** | `zeroize`, `sha2`, `subtle` | `1.x` / `0.10.x` / `2.x` | `MIT OR Apache-2.0` / `BSD-3-Clause` | Memory zeroisation for secret wrappers, SHA-256 canonical digests/audit chaining, and constant-time admin token comparison. | Wrap all keys/tokens in non-`Serialize`, redacted-`Debug` newtypes. |
| **Serialization & Typed Config** | `serde`, `serde_json`, `toml` | `1.x` | `MIT OR Apache-2.0` | Typed config/policy representation with `#[serde(deny_unknown_fields)]`. | Defer YAML parser until Phase 3 OpenAPI YAML import explicitly requires it. |
| **Local Persistence (Control Plane)** | `rusqlite` (`features = ["bundled"]`) | `0.34.x`–`0.35.x` | `MIT` | Zero external DB for standalone binary; static SQLite in WAL mode behind dedicated writer task. | C dependency tracked under Class C review and `cargo-audit`; isolated strictly inside `ossyra-storage`. |
| **Management API (Control Plane)** | `axum` | `0.8.x` | `MIT` | Shares `hyper` 1.x + `http` 1.x stack; supports both UDS and loopback HTTP listeners. | Keep domain types decoupled via versioned `v1` transport DTOs. |
| **CLI** | `clap` (`features = ["derive"]`) | `4.x` | `MIT OR Apache-2.0` | Standard argument parsing for `ossyra init / validate / start / status / backup`. | Keep CLI thin; delegate validation and control to core crates. |
| **Structured Logging & Tracing** | `tracing`, `tracing-subscriber` | `0.1.x` / `0.3.x` | `MIT` | Structured JSON logging with span context and runtime filter directives. | Strip/redact secrets and query strings by default before emission. |
| **Prometheus Metrics** | `prometheus-client` | `0.26.x` | `MIT OR Apache-2.0` | Explicit non-global `Registry` (parallel-test friendly) and strongly typed bounded label sets. | Never place raw client IP, arbitrary path, or untrusted header values in metric labels. |
| **Network ACL, Time & Errors** | `ipnet`, `time`, `uuid`, `thiserror` | `2.x` / `0.3.x` / `1.x` / `2.x` | `MIT OR Apache-2.0` | Pure-Rust CIDR parsing, UTC timestamps, UUIDv7 IDs, and typed library error enums. | Canonicalize IPv4-mapped IPv6 before CIDR evaluation; never leak internal errors to external HTTP responses. |
