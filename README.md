# Ossyra

Ossyra is a lightweight, self-hosted, high-performance application-edge proxy in Rust that protects, observes, understands, and progressively adapts to the behaviour of applications behind it.

## Status

Architecture validation (Phase 0). Product implementation has not yet started.

## Architecture Overview

- **Single binary, modular monolith:** Strict logical separation between a deterministic, lock-free data plane and an asynchronous local control plane.
- **Local-first reliability:** Live request forwarding and policy enforcement operate locally from immutable compiled snapshots without depending on external providers or synchronous database calls.
- **Versioned, auditable security policy:** Configuration and security policies are typed, validated before activation, applied atomically, and support rollback to last-known-good snapshots.

## Licensing

Licence selection is pending maintainer decision. All rights reserved until a licence is explicitly added.
