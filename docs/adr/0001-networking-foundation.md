# Ossyra Phase 0 — Networking Foundation Evaluation & ADR-0001 Draft

This report evaluates Candidate A (**Pingora**) and Candidate B (**Hyper 1.x stack**) against the requirements in the Ossyra product specification (Sections 1, 3, 4, 5.1–5.7, 8, 9, 10, 11, and 12), recommends a networking foundation, provides a publication-ready **ADR-0001**, and defines the supporting core crate set.

---

## 1. Side-by-Side Evaluation Matrix: Pingora vs. Hyper 1.x Stack

| Evaluation Dimension | Candidate A: Pingora (`pingora` / `pingora-proxy` 0.9.x) | Candidate B: Hyper 1.x Stack (`hyper` 1.x, `hyper-util` 0.1.x, `tokio` 1.x, `tokio-rustls` 0.26, `hyper-rustls` 0.27, `rustls` 0.23, `arc-swap`) |
|---|---|---|
| **Protocol Coverage (H1 / H2 / H2→H1 Downgrade / Streaming)** | Built-in HTTP/1.1 (`httparse` + custom transport), HTTP/2 (`h2`), cleartext `h2c`, and upstream HTTP/2 pooling (`HttpPeer`). Native streaming body filter hooks (`request_body_filter`, `response_body_filter`) without full-body buffering. H2→H1 downgrade is handled internally, though default H2 flow-control windows (~64 KB) require tuning (`H2Options`) for large high-RTT uploads, and `h2c` upgrade paths require careful auditing to prevent filter bypass. | `hyper` 1.x + `hyper_util::server::conn::auto::Builder` supports HTTP/1.1 (`httparse`) and HTTP/2 (`h2`) over TLS/ALPN and cleartext. True zero-copy-style streaming via `http_body::Body` (`Incoming` → `BoxBody`) with backpressure and no default buffering. **Gap to own:** Ossyra must explicitly implement reverse-proxy H1/H2 translation hygiene (hop-by-hop header stripping per RFC 9110, `Host`/`:authority` reconciliation, `Cookie` header joining/splitting, and rejecting `Transfer-Encoding` on H2) and upstream connection pooling configuration. |
| **TLS (`rustls` Maturity, Dynamic Cert Reload, Upstream TLS)** | Tier-1 TLS backends are C libraries (`openssl` / `boringssl`). The `rustls` feature flag is compile-time mutually exclusive and remains secondary/experimental with historical and ongoing parity gaps around programmatic dynamic SNI/certificate callbacks (`TlsAcceptCallbacks`) and custom upstream verification callbacks (`upstream_tls_verify_callback`). | `rustls` 0.23 is a first-class, idiomatic TLS layer for both downstream (`tokio-rustls` 0.26) and upstream (`hyper-rustls` 0.27). Zero-downtime dynamic certificate and multi-SNI hot reload is straightforward via a custom `rustls::server::ResolvesServerCert` backed by `ArcSwap`. Full programmatic control over ALPN (`h2`, `http/1.1`), TLS 1.2/1.3 defaults, custom CA stores (`RootCertStore`), mTLS, and custom `ServerCertVerifier` hooks. PEM parsing uses `rustls-pki-types` (`PemObject`), avoiding the deprecated `rustls-pemfile` crate. |
| **Dynamic Hot Configuration & Policy Snapshot Swap** | Strong support for NGINX-style **process-level** zero-downtime binary upgrade (ZDU via Unix socket FD passing + fork/exec). However, dynamic sub-second route/policy/rate-limit updates and atomic rollbacks still require custom `ArcSwap` state inside `ProxyHttp` hooks; listener/TLS topology changes under `rustls` are less ergonomic without restarts. | First-class fit for Ossyra's atomic snapshot model (§4.3). A single `ArcSwap<RuntimeSnapshot>` is loaded lock-free once per request (and per TLS handshake for certificates), guaranteeing cross-field consistency across routing, access control, rate limits, upstream pools, and shadow/canary policy evaluation. Failed validations leave the active `Arc` untouched. Does not provide process-level FD-passing ZDU out of the box (graceful connection draining is provided via `hyper_util::server::graceful::GracefulShutdown`). |
| **Modular Monolith & Control-Plane Integration** | **Framework-owned process model.** `pingora::server::Server` owns bootstrap, custom non-work-stealing Tokio worker pools (`pingora-runtime`), OS signal trapping, and process exit (`run_forever()` invokes `std::process::exit()`). Embedding an Axum loopback management API, SQLite persistence workers, and background analyzers requires wrapping them inside `BackgroundService` traits and pre-binding sockets for fallible startup. Introduces a second HTTP server stack if Axum is used for management. | **Library-owned process model.** Ossyra owns `main()`, CLI subcommands (`init`, `validate`, `start`, `status`), Tokio runtime configuration, signal handling, and structured shutdown (`CancellationToken` + `GracefulShutdown`). Data-plane listeners, the loopback `axum` 0.8 management API (sharing the exact same `hyper` 1.x + `http` 1.x stack), bounded telemetry channels, active health-check tasks, and control-plane workers run cleanly in one process with strict module boundaries and zero duplicated HTTP dependencies. |
| **RFC Strictness & Request-Smuggling Posture** | Historically tuned for Cloudflare CDN edge compatibility with lenient parsing paths, resulting in several notable standalone smuggling/protocol-upgrade advisories (e.g., CVE-2025-4366, CVE-2026-2833 involving `TE`/`CL` edge cases, HTTP/1.0 close-delimited bodies, and `h2c` upgrade tunnels). Hardened significantly in v0.8.0+, but proxy-layer transport logic is large and opaque to audit. | `hyper` 1.x + `httparse` + `h2` enforce a strict, fail-closed RFC 9110/9112/9113 posture by default—rejecting conflicting `Content-Length`/`Transfer-Encoding` headers, illegal header characters, and malformed framing immediately. **Shared responsibility:** Because `hyper` is not a full reverse proxy, Ossyra owns the proxy-layer smuggling defenses (strict hop-by-hop stripping, rejecting unsolicited `CONNECT`/`Upgrade`, trusted-proxy `Forwarded`/`X-Forwarded-For` parsing, path normalization, and SSRF-safe DNS/IP dialing), keeping that security-critical code small, explicit, and directly auditable. |
| **Unsafe / C-Dependency Footprint** | Tier-1 TLS (`boringssl` / `openssl`) pulls large C/C++ TLS state machines, X.509 parsers, and build toolchains (`cmake`, `perl`, `libclang`/bindgen or system OpenSSL). Even with `rustls`, Pingora's broader workspace carries more OS-level FFI (`libc`, Unix FD passing, daemonization). | HTTP/1, HTTP/2, TLS state machine (`rustls`), and X.509 validation (`rustls-webpki`) are pure Rust. **Nuance:** `rustls` cryptographic providers (`aws-lc-rs` default, or `ring`) still compile audited C/assembly cryptographic primitives (`aws-lc-rs` requires a C compiler and `cmake` at build time), and SQLite (`rusqlite` bundled) is C. Still substantially smaller C attack surface on the network-facing parser/TLS-handshake boundary than OpenSSL/BoringSSL. |
| **Maintenance, Licence & Supply-Chain Risk** | **Apache-2.0** (permissive). Actively maintained by Cloudflare (v0.9.x as of 2026), still pre-`1.0` with breaking API churn across minor releases (`0.4` → `0.9`). Driven primarily by Cloudflare's internal CDN priorities rather than standalone self-hosted monolith needs. | **MIT** (`hyper`, `hyper-util`, `tokio`, `axum`) and **Apache-2.0 / ISC / MIT** (`rustls`, `hyper-rustls`, `arc-swap`). `hyper` 1.x, `tokio` 1.x, and `http` 1.x have strong stability guarantees and broad multi-organization stewardship. **Risk to watch:** `hyper-util` is `0.1.x` and its pooled client resides under `client::legacy::Client` pending a next-generation client API; wrapping it behind an Ossyra `UpstreamTransport` trait isolates future migrations. |
| **Testability (In-Process TDD)** | High friction for in-process integration tests. `Server::run_forever()` blocks, captures global signals, and calls `std::process::exit()`, making parallel `#[tokio::test]` suites with ephemeral ports, deterministic shutdown, and fault injection awkward or reliant on subprocess spawning. | Exceptional TDD ergonomics. Request normalization, routing, access control, rate limiting, and policy engines are unit-testable directly on `http::Request`/`http::Response` without sockets. Full end-to-end TCP/TLS/H1/H2, slow-client, streaming, and fault-injection suites run cleanly in parallel `#[tokio::test]` functions bound to `127.0.0.1:0` with deterministic teardown. |
| **Implementation Complexity (Phase 1–2)** | **Lower initial proxy boilerplate:** Built-in `ProxyHttp` hooks, upstream connection pooling, basic load balancing, active health checks, and ZDU. **Higher integration complexity** for modular-monolith lifecycle, dynamic `rustls` cert reload, and custom security/control-plane architecture. | **Higher initial proxy plumbing:** Ossyra must explicitly implement and test reverse-proxy forwarding (hop-by-hop stripping, H2↔H1 hygiene, timeouts across connect/handshake/headers/idle/body, upstream pool wrapper, load-balancing strategies, active/passive health checks, circuit breaking, and SSRF-safe dialer). **Lower long-term complexity** for atomic policy snapshots, control-plane cohesion, testing, and Phase 3–7 intelligence/shadow/canary pipelines. |

---

## 2. Recommendation, Trade-Offs & Reversal Conditions

### Recommendation: **Select Candidate B — Hyper 1.x Stack (`hyper` 1.x + `hyper-util` + `tokio` + `rustls` 0.23 + `arc-swap`)**

For Ossyra's product identity—a **single-binary, self-hosted, security-focused application edge** with strict data-plane/control-plane separation, atomic policy snapshot swaps, deterministic RFC-strict parsing, first-class `rustls` dynamic certificate reload, and high-confidence automated testing—**Candidate B is the stronger architectural foundation**.

Pingora is an outstanding CDN-scale proxy framework, but adopting it would invert Ossyra's architecture: Ossyra's control plane, CLI, management API, and test suite would become subordinate to Pingora's process lifecycle, while Pingora's Tier-1 TLS path pushes toward C-based OpenSSL/BoringSSL and its primary operational strength (process-level FD-passing ZDU) does not replace Ossyra's requirement for sub-second in-process atomic policy snapshots and rollbacks.

### Explicit Trade-Offs Accepted

1. **Reverse-proxy plumbing ownership:** Ossyra takes direct engineering ownership of hop-by-hop header sanitization, H2↔H1 translation rules, timeout layering (connect, TLS handshake, header read, idle, stream/request), load balancing (round robin, weighted round robin, least connections), active/passive health checking, circuit breaking, and SSRF/DNS-rebinding-safe upstream dialing.
2. **Upstream pool abstraction requirement:** `hyper_util::client::legacy::Client` is production-proven but pre-1.0 (`0.1.x`). Ossyra must isolate it behind an internal `UpstreamTransport` trait so pool tuning or replacement never leaks into routing or policy modules.
3. **No built-in process-level FD-passing ZDU in Phase 1:** Configuration, route, policy, and TLS certificate reloads happen live and atomically in-process with zero downtime. Binary upgrades rely on graceful connection draining (`GracefulShutdown`) in Phase 1; systemd socket activation or `SO_REUSEPORT` can be evaluated later if needed.
4. **No thread-per-core non-work-stealing runtime by default:** Standard multi-threaded Tokio work-stealing trades a small theoretical peak-RPS margin at extreme multi-hundred-Gbps scale for dramatically simpler cross-subsystem integration, shared connection/control-plane ergonomics, and predictable latency under mixed workloads.

### Conditions That Would Reverse This Decision

Revisit and consider switching to Pingora (or an alternative transport) if **any** of the following occur during the Phase 0/1 Technical Spike or before Phase 1 freezes:

1. **Performance or stability failure in the spike:** Under reproducible benchmark conditions against a mature reference proxy (e.g., NGINX or Envoy), the Hyper 1.x spike exhibits unacceptable p99 proxy-added latency, uncontrolled memory growth under slow clients / large streaming payloads, or unresolved `hyper-util` upstream HTTP/2 multiplexing/pooling stalls under upstream failure.
2. **Pingora architectural convergence:** Pingora reaches a stable `1.0` release with first-class, feature-complete `rustls` dynamic SNI/verification parity **and** a non-exiting, embeddable library runtime API (allowing Ossyra to own startup, signals, and parallel in-process test lifecycles).
3. **Product scope pivot:** Ossyra pivots away from an application-edge security monolith toward a high-volume edge-caching / CDN appliance where Pingora's `pingora-cache`, thread-per-core runtime, and binary ZDU become primary product requirements.

---

## 3. ADR-0001: Networking Foundation Selection

### ADR-0001 Record

#### ADR-0001: Networking Foundation Selection

- **Status:** Proposed
- **Date:** 2026-12-16
- **Deciders:** Ossyra Architecture & Core Engineering
- **Supersedes:** None
- **Verification Gate:** Phase 0/1 Bounded Technical Spike (Section 6)

---

## 1. Context

Ossyra is a self-hosted, high-performance application-edge proxy and application-defence system built in Rust as a single executable modular monolith. The architecture requires:

1. **Strict data-plane and control-plane separation within one process:** The data plane must handle live HTTP/1.1 and HTTP/2 traffic over TCP/TLS deterministically, asynchronously, and with bounded resources, continuing to enforce its last known-good policy snapshot even if control-plane tasks or external intelligence providers are unavailable.
2. **Atomic, validated configuration and policy swaps:** Routing tables, TLS certificates, access controls, rate limits, and versioned security policies must be validated as complete snapshots, activated atomically without dropping live traffic, and rolled back cleanly on failure.
3. **Strong security and RFC-strictness posture:** As an application-edge security proxy, Ossyra must enforce strict HTTP parsing, fail closed on ambiguous framing to defend against request smuggling, enforce explicit trusted-proxy boundaries for forwarded headers, prevent open-proxy and SSRF/DNS-rebinding behaviour, and minimize memory-unsafe attack surface on network-facing parsers.
4. **First-class TLS termination and HTTPS upstream support:** Modern TLS 1.2/1.3 defaults, dynamic certificate and SNI reload without process restarts, configurable upstream CA verification, and clear crypto-provider posture.
5. **High testability and operational ergonomics:** A single CLI-driven binary (`init`, `validate`, `start`, `status`) with a loopback management API, graceful shutdown, and fast, deterministic, parallel in-process automated tests covering protocol edge cases, streaming, and upstream failures.

Per the product specification (Section 8), two Rust networking foundations were evaluated before committing to an implementation: **Pingora** (Candidate A) and the **Hyper 1.x stack** (Candidate B). Building a custom HTTP parser/protocol stack from scratch was explicitly excluded.

---

## 2. Options Considered

### Option A: Pingora (`pingora` / `pingora-proxy` 0.9.x)

Cloudflare's Apache-2.0 Rust proxy framework built over Tokio, `httparse`, and `h2`.

- **Strengths:**
  - Provides reverse-proxy lifecycle hooks (`ProxyHttp`), upstream connection pooling, load balancing, health checking, and HTTP/1.1 + HTTP/2 + `h2c` proxying out of the box.
  - Supports process-level zero-downtime binary upgrades via Unix socket descriptor passing.
  - Custom thread-per-core non-work-stealing runtime (`pingora-runtime`) proven at CDN scale.
- **Weaknesses for Ossyra:**
  - **Inverted lifecycle ownership:** `Server::run_forever()` owns thread pools, global OS signal handlers, and invokes `std::process::exit()`, complicating single-binary control-plane integration, CLI lifecycle, and parallel in-process integration testing.
  - **Secondary `rustls` support:** Tier-1 TLS backends are C libraries (`openssl` / `boringssl`); the `rustls` backend remains secondary with feature-parity gaps around programmatic dynamic SNI/certificate callbacks and custom upstream verification hooks.
  - **Pre-1.0 churn & parser history:** Currently `0.9.x` with breaking minor updates; custom HTTP/1 proxy transport historically leaned toward CDN compatibility and required multiple request-smuggling hardening fixes through v0.8.0+.

### Option B: Hyper 1.x Stack (`hyper` 1.x, `hyper-util`, `tokio`, `tokio-rustls`, `hyper-rustls`, `rustls` 0.23, `arc-swap`)

The standard modular Rust asynchronous HTTP and TLS library stack.

- **Strengths:**
  - **Library-owned modular monolith:** Ossyra controls `main()`, Tokio runtime topology, graceful shutdown (`GracefulShutdown` + `CancellationToken`), and clean module boundaries. The loopback management API (`axum` 0.8) shares the exact same `hyper` 1.x and `http` 1.x types with zero duplicated HTTP stacks.
  - **First-class `rustls` 0.23 TLS:** Pure-Rust TLS state machine and X.509 validation (`rustls-webpki`), native `ResolvesServerCert` + `ArcSwap` for lock-free dynamic certificate/SNI hot reload, and direct `hyper-rustls` upstream TLS integration.
  - **Atomic snapshot alignment:** Per-request lock-free `ArcSwap<RuntimeSnapshot>` gives complete, deterministic control over route matching, access control, rate limiting, shadow evaluation, canary routing, and bounded streaming inspection.
  - **Fail-closed RFC strictness & testability:** `hyper` 1.x rejects ambiguous framing fail-closed by default, and every proxy stage and end-to-end TCP/TLS flow is directly testable inside parallel `#[tokio::test]` harnesses on ephemeral ports.
  - **Stable governance & licensing:** `hyper` 1.x, `http` 1.x, and `tokio` 1.x carry strong stability guarantees and permissive MIT / Apache-2.0 licensing.
- **Weaknesses for Ossyra:**
  - **Explicit reverse-proxy plumbing required:** Ossyra must implement and thoroughly test hop-by-hop header stripping, H2↔H1 translation hygiene, layered timeouts, load balancing, active/passive health checks, circuit breaking, and SSRF-safe upstream dialing.
  - **Pre-1.0 pool wrapper:** `hyper_util::client::legacy::Client` (`0.1.x`) must be encapsulated behind an Ossyra `UpstreamTransport` trait to shield the codebase from future client-API evolution.
  - **No built-in FD-passing binary ZDU:** Live config/policy/cert reloads are zero-downtime in-process; binary upgrades rely on graceful draining in Phase 1.

---

## 3. Decision

**Adopt Option B: the Hyper 1.x stack (`hyper` 1.x, `hyper-util`, `http-body-util`, `tokio`, `tokio-rustls`, `hyper-rustls`, `rustls` 0.23, `arc-swap`)**, subject to passing the bounded Phase 0/1 Technical Spike Verification Plan below.

### Key Architectural Guardrails

1. **Encapsulate upstream transport:** Place `hyper_util::client::legacy::Client` and custom DNS/TCP/TLS dialing behind an internal `UpstreamTransport` trait in the data-plane crate so connection pooling can be tuned or replaced without impacting routing, policy, or control-plane code.
2. **Explicit proxy-layer RFC hygiene:** Implement a dedicated, heavily unit- and fuzz-tested HTTP normalization module enforcing RFC 9110 hop-by-hop header removal, H2↔H1 downgrade safety (`Host`/`:authority` validation, `Transfer-Encoding` rejection on H2, safe `Cookie` handling), rejection of unsolicited `CONNECT`/`Upgrade` requests by default, and explicit `TrustedProxy`-gated `Forwarded` / `X-Forwarded-For` handling.
3. **SSRF- and DNS-rebinding-safe dialer:** Resolve upstream hostnames explicitly (never allowing arbitrary client-supplied destinations), validate resolved IP addresses against explicit upstream allowlists/policies before connecting, and dial the validated `SocketAddr` directly without a second DNS lookup.
4. **Layered, mandatory timeouts and bounds:** Explicitly enforce TCP connect timeout, TLS handshake timeout, downstream header-read timeout, idle keep-alive timeout, upstream response-header timeout, max header size/count, and bounded per-connection concurrency/memory limits.
5. **Lock-free immutable snapshots:** Serve live traffic from `ArcSwap<RuntimeSnapshot>` (routing, policies, upstreams) and `ArcSwap<CertStore>` (TLS certificates). Never acquire blocking locks or perform storage/control-plane I/O on the request hot path.

---

## 4. Consequences

### Positive

- Single cohesive Tokio + `http` 1.x runtime shared cleanly across data plane, loopback management API, CLI, and background tasks.
- Pure-Rust HTTP/1, HTTP/2, and TLS state-machine stack with lock-free dynamic certificate reload and atomic policy snapshot swaps.
- Fast, deterministic, parallel in-process test suite enabling rigorous TDD for security controls and parser-differential / smuggling tests.
- Complete visibility and control over the exact request/response pipeline required for Phase 2–7 features (bounded body inspection, passive discovery, shadow evaluation, canary enforcement, and Application Intent Firewall).

### Negative

- Higher Phase 1 implementation effort for reverse-proxy plumbing (header hygiene, timeouts, load balancing, health checks, circuit breaking, and upstream pool tuning) compared to Pingora's out-of-the-box `ProxyHttp`.
- Ongoing responsibility to track `hyper-util` `0.1.x` releases and eventually migrate off `client::legacy` when a successor pooled client stabilizes.
- `rustls`'s default `aws-lc-rs` crypto provider introduces a C compiler + `cmake` build-time dependency (though runtime memory-unsafe surface remains limited to audited cryptographic primitives rather than a full C TLS/X.509 stack).

---

## 5. Reversal Criteria

This ADR returns to `Proposed` for reconsideration if the Phase 0/1 Technical Spike fails any of its pass criteria in a way not resolvable by bounded engineering effort, specifically:
- Unresolved upstream HTTP/2 multiplexing or connection-pool defects under failure injection;
- Unbounded memory growth under slow-client or large-body streaming tests; or
- Reproducible baseline latency/throughput results materially worse than expected relative to a reference proxy under equivalent hardware and workload conditions.

---

## 6. Bounded Phase 0/1 Technical Spike Verification Plan

**Timebox:** 3–5 engineering days in an isolated spike crate/binary before committing to full Phase 1 scaffolding.  
**Goal:** Empirically validate the four highest-risk networking mechanics and establish a reproducible baseline.

### Spike Scope & Test Matrix

| # | Verification Area | Concrete Scenario | Pass Criteria |
|---|---|---|---|
| **S1** | **HTTP/1.1 & HTTP/2 Forwarding + RFC Hygiene** | Forward HTTP/1.1 → HTTP/1.1, HTTP/2 (over TLS ALPN) → HTTP/1.1, and HTTP/2 → HTTP/2 against local test backends. Send hop-by-hop headers (`Connection`, `Keep-Alive`, `Upgrade`, `Proxy-*`), conflicting `CL`/`TE` payloads, and oversized headers. | Valid requests preserve status, headers, trailers, and body integrity across H1/H2 combinations. Hop-by-hop headers are stripped before forwarding. Ambiguous framing (`CL`+`TE`, duplicate conflicting `CL`, malformed header chars) is rejected fail-closed with `400`/`431` without forwarding to upstream. |
| **S2** | **TLS Termination, Dynamic Cert Reload & HTTPS Upstream** | Terminate TLS 1.2/1.3 using `tokio-rustls` + `ArcSwap<ResolvesServerCert>` with ALPN `["h2", "http/1.1"]`. Forward to an HTTPS upstream validated against a custom local CA bundle (`RootCertStore`). Swap the server leaf certificate mid-test while connections are active. | Existing connections complete without interruption; new handshakes immediately serve the rotated certificate. Upstream connections fail closed on untrusted/expired/hostname-mismatched certificates and succeed against the configured CA. |
| **S3** | **Streaming Large Bodies & Slow-Client Backpressure** | Stream a 256 MB upload and a 256 MB download through the proxy with a throttled downstream reader and throttled upstream reader, enforcing a strict memory ceiling. | End-to-end SHA-256 checksum matches byte-for-byte. Process RSS stays bounded (flat plateau well below payload size, e.g., < 32 MB delta above idle baseline) proving zero full-body buffering and working TCP/H2 backpressure. |
| **S4** | **Upstream Failure, Timeouts & Graceful Shutdown** | Inject: (a) TCP connection refused, (b) TCP blackhole / connect timeout, (c) upstream accepts connection then stalls before response headers (response-header timeout), (d) upstream resets TCP/H2 stream mid-body, (e) proxy receives shutdown signal while an active request is in flight. | Deterministic status mapping (`502 Bad Gateway` on connect/reset before headers, `504 Gateway Timeout` on connect/header timeout, clean stream abort if reset mid-body). No hung tasks or leaked file descriptors across repeated fault runs. Graceful shutdown stops accepting new sockets, drains in-flight requests up to configured drain deadline, and exits cleanly with code `0`. |
| **S5** | **Reproducible Micro-Baseline** | Run a repeatable local benchmark (e.g., `oha` or `wrk2` over loopback with TLS + H1/H2, fixed concurrency) comparing the spike against NGINX configured equivalently (same worker count, TLS, keep-alive). Record RPS, p50/p95/p99 proxy-added latency, CPU, and RSS. | Baseline numbers are documented in the repository with exact commands and machine specs; no anomalous p99 spikes, connection-pool exhaustion, or memory leaks under sustained load. |

### Spike Exit Deliverable

A short verification report recording pass/fail results for S1–S5, measured baseline metrics, any discovered `hyper-util` / `rustls` edge cases, and a formal update transitioning ADR-0001 from `Proposed` to `Accepted` (or `Rejected`).

---

## 4. Recommended Supporting Core Crates

Strictly **one primary library per concern** to prevent dependency sprawl, binary bloat, and conflicting abstractions. Exact patch versions should be locked via `Cargo.lock` when initializing the Cargo workspace and audited with `cargo audit` / `cargo deny`.

| Concern | Recommended Crate(s) | Typical Line | Licence | Rationale | Key Risks & Mitigations |
|---|---|---|---|---|---|
| **Async Runtime & Cancellation** | `tokio` + `tokio-util` | `1.x` / `0.7.x` | `MIT` | De facto Rust async runtime; first-class integration with `hyper` 1.x, `tokio-rustls`, and `axum`. `tokio-util` provides `CancellationToken` and `TaskTracker` for structured shutdown. | Enable only required feature flags (avoid `full` in production crates) to reduce compile time and attack surface. |
| **HTTP Core & Proxy Transport** | `http`, `hyper`, `hyper-util`, `http-body`, `http-body-util`, `bytes` | `1.x` / `1.x` / `0.1.x` / `1.x` / `0.1.x` / `1.x` | `MIT` or `MIT OR Apache-2.0` | Shared zero-duplication HTTP stack across data plane and management API. `hyper-util` provides `auto::Builder` (H1/H2), `GracefulShutdown`, and pooled `client::legacy::Client`. | `hyper-util` is `0.1.x` (`client::legacy` may be superseded). Encapsulate behind an internal `UpstreamTransport` trait. |
| **TLS, PKI & Crypto Provider** | `rustls`, `tokio-rustls`, `hyper-rustls`, `rustls-pki-types`, `rustls-native-certs` (or `webpki-roots`), `aws-lc-rs` | `0.23` / `0.26` / `0.27` / `1.x` | `Apache-2.0 / ISC / MIT` (`aws-lc-rs`: `ISC` / `Apache-2.0 WITH LLVM-exception`) | Pure-Rust TLS state machine and X.509 verification (`rustls-webpki`), native lock-free dynamic cert reload (`ResolvesServerCert`), built-in PEM parsing via `rustls-pki-types::PemObject` (replaces deprecated `rustls-pemfile`). `aws-lc-rs` is `rustls` 0.23's default provider with FIPS and post-quantum key-exchange support. | `aws-lc-rs` requires a C compiler and `cmake` at build time; disable default crypto features on sub-crates and select a single provider at the workspace root to avoid compiling both `aws-lc-rs` and `ring`. |
| **Atomic Hot-Reload Snapshots** | `arc-swap` | `1.x` (`1.9.x`) | `MIT OR Apache-2.0` | Lock-free RCU-style `Arc` replacement for `RuntimeSnapshot` (routes, upstreams, policies) and `CertStore` with zero read-path contention. | Keep swapped snapshots immutable and avoid holding `Guard` references across `.await` points (use `load_full()` for request-scoped `Arc<RuntimeSnapshot>`). |
| **Serialization & Typed Config** | `serde`, `serde_json`, `toml` | `1.0.x` / `1.0.x` / `1.x` | `MIT OR Apache-2.0` | Typed config/policy representation (§4.3). `toml` for concise, comment-friendly standalone bootstrap/static config; `serde_json` for management API, structured audit records, and OpenAPI JSON. | Defer adding a YAML parser until Phase 3 OpenAPI YAML import explicitly requires it; reject unknown config fields (`#[serde(deny_unknown_fields)]`) to uphold §4.3 strictness. |
| **Local Persistence (Control Plane)** | `rusqlite` (`features = ["bundled"]`) | `0.34.x`–`0.35.x` | `MIT` | Zero external DB setup for single-binary standalone deployment (§7.1); bundled SQLite compiled statically in WAL mode. Cleaner compile-time footprint and simpler transaction control than `sqlx` (0.9.x) for embedded SQLite. Pair with explicit versioned SQL migration files embedded via `include_str!`. | SQLite calls are synchronous/blocking: isolate behind a `ControlPlaneStore` trait backed by a dedicated writer/blocking task (`spawn_blocking`), never called from the data-plane request path. Keeps a clean migration path to PostgreSQL in Phase 8 without pulling `sqlx` early. |
| **Management API (Control Plane)** | `axum` | `0.8.x` | `MIT` | Built directly on `tokio`, `hyper` 1.x, `http` 1.x, and `tower`; zero duplicate HTTP engine; strong typed extractors for versioned `/api/v1/*` endpoints bound to loopback by default (§9.4). | Keep domain types independent of `axum` extractors/response types (§6) via explicit DTO mapping at the API boundary. |
| **CLI** | `clap` (`features = ["derive"]`) | `4.x` (`4.6.x`) | `MIT OR Apache-2.0` | Standard Rust CLI framework for `ossyra init / validate / start / status` with strong argument validation and shell completion support. | Keep CLI thin; delegate config validation and runtime control to core library crates. |
| **Structured Logging & Tracing** | `tracing` + `tracing-subscriber` | `0.1.x` / `0.3.x` | `MIT` | Structured, span-aware async logging across Tokio tasks with JSON output and runtime filter directives (`EnvFilter`); supports structured redaction of secrets (§5.9, §11). | Never log raw headers, cookies, tokens, or request bodies by default; enforce explicit redaction wrappers on sensitive fields. |
| **Prometheus Metrics** | `prometheus-client` | `0.26.x` | `MIT OR Apache-2.0` | Official Prometheus-maintained Rust client, OpenMetrics 1.0 compliant, strongly typed explicit `Registry` (no hidden global mutable recorder). Prevents metric-name/label collisions across parallel tests and helps enforce bounded label cardinality (§5.6, §10). *(Chosen over `metrics` + `metrics-exporter-prometheus` to avoid duplicate metrics libraries and global-registry test friction.)* | Enforce strict static/bounded label enums (never put raw client IP, arbitrary path, or untrusted header values in metric labels) to prevent memory exhaustion. |
| **Network ACL & Error Primitives** | `ipnet` + `thiserror` | `2.x` / `2.x` | `MIT OR Apache-2.0` | `ipnet` provides battle-tested IPv4/IPv6 CIDR parsing and containment checks (§5.5); `thiserror` provides clean, typed library/domain error enums without stringly-typed errors. | Validate CIDR ranges during snapshot validation; map internal errors explicitly at HTTP/API boundaries so internal details are never leaked to clients. |
