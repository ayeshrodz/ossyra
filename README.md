# Ossyra

Ossyra is a lightweight, self-hosted, high-performance application-edge proxy in Rust that protects, observes, understands, and progressively adapts to the behaviour of applications behind it.

## Status

Architecture validation (Phase 0). Product implementation has not yet started.

## Architecture Overview

- **Single binary, modular monolith:** Strict logical separation between a deterministic, lock-free data plane and an asynchronous local control plane.
- **Local-first reliability:** Live request forwarding and policy enforcement operate locally from immutable compiled snapshots without depending on external providers or synchronous database calls.
- **Versioned, auditable security policy:** Configuration and security policies are typed, validated before activation, applied atomically, and support rollback to last-known-good snapshots.

## Phase 0 Architecture Documentation

- [ADR-0001: Networking Foundation Selection](docs/adr/0001-networking-foundation.md) *(Proposed)*
- [ADR-0002: Modular Monolith & Data-Plane / Control-Plane Boundary](docs/adr/0002-modular-monolith-and-plane-boundaries.md) *(Proposed)*
- [ADR-0003: Configuration Domains, Policy Lifecycle & Persistence Boundaries](docs/adr/0003-configuration-policy-and-persistence.md) *(Proposed)*
- [Initial Domain Model](docs/architecture/domain-model.md)
- [Initial Threat Model & Failure-Mode Matrix](docs/security/threat-model.md)
- [Test Strategy, Verification Harness & Benchmark Plan](docs/testing/test-strategy.md)

## Licensing

Ossyra is dual-licensed under either of the following, at your option (`MIT OR Apache-2.0`):

- MIT License ([LICENSE-MIT](LICENSE-MIT))
- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this work by you, as defined in the Apache-2.0 license (Section 5), shall be dual-licensed as above, without any additional terms or conditions.
