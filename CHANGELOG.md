# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions follow
[Semantic Versioning](https://semver.org); see [docs/releasing.md](docs/releasing.md).

## [Unreleased]

### Added

- Active upstream health checks over TCP, reported in status, the console and metrics. They are on
  by default, every 10 seconds; a backend that refuses connections is taken out of rotation. Set
  `interval_ms = 0` to turn them off.

## [0.1.0-rc.1] - 2026-12-23

First release candidate.

### Added

- HTTP/1.1 and HTTP/2 reverse proxy with TLS termination, load balancing, passive health tracking
  and circuit breaking.
- Policy lifecycle (draft, validate, approve, activate, roll back) with a hash-chained audit trail.
- Blocking rules on path, query string, headers and a bounded body prefix; rate limiting;
  request-smuggling and server-side request forgery protection.
- Web console, admin API, and the `demo`, `init`, `run`, `console`, `verify-audit` and `backup`
  commands.
- `install.sh` with an optional systemd user service, and Linux release archives.
- Contributor, governance, security and release documentation.

### Changed

- Ossyra is licensed under MIT only.

### Security

- Encoded paths, query strings and form bodies cannot dodge block rules, and compressed bodies are
  refused where a rule blocks on the body.

### Fixed

- Running out of file descriptors no longer stops the proxy or admin listeners until restart.
