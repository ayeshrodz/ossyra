# Ossyra

A lightweight, self-hosted application-edge proxy written in Rust. It sits in front of your web
application, forwards requests to it, blocks what you tell it to block, and keeps an audit trail.

## Try it

Needs Linux, [Rust](https://rustup.rs) and a C compiler.

```bash
cargo run --release -p ossyra -- demo
```

This starts a sample application, the proxy on `127.0.0.1:8080` and a web console, and prints a
sign-in link for the console. Send a request, add a rule in the console, and send it again:

```bash
curl -i 'http://127.0.0.1:8080/search?q=union+select'
```

## Install

```bash
./install.sh --upstream 127.0.0.1:3000    # the address of your application
ossyra run
```

Add `--service` to keep it running as a systemd user service, and use `ossyra console` to get the
sign-in link. `./install.sh --uninstall` removes it and keeps your data.

The setup lives in `~/.config/ossyra/`:

| File | Purpose |
|---|---|
| `ossyra.toml` | listeners, applications, routes and upstreams |
| `bootstrap.toml` | hard limits that need a restart to change |
| `admin.token` | console sign-in token (keep it private) |
| `ossyra.db` | rules, events and the audit trail |
| `certs/` | TLS certificates and keys (optional) |

Visitors must use a host name listed under `hosts` in `ossyra.toml`. The starter setup allows
`localhost` and `127.0.0.1`; add your domain there.

### HTTPS

Put the PEM files in `~/.config/ossyra/certs/`, make both readable only by you (`chmod 600`), and
add this to the listener in `ossyra.toml`, using absolute paths:

```toml
[listeners.runtime.tls]
cert_ref = "file:///home/you/.config/ossyra/certs/cert.pem"
key_ref = "file:///home/you/.config/ossyra/certs/key.pem"
require_sni = true
```

The starter listener speaks HTTP/1.1. To also offer HTTP/2 over TLS, set
`protocols = "Http1AndHttp2"` in the listener's `bootstrap` table.

## What works

- HTTP/1.1 and HTTP/2 reverse proxying, TLS termination, round-robin and weighted load balancing,
  active (TCP connect) and passive health checks, and circuit breaking.
- Blocking rules on path, query string, headers or the first 64 KiB of the body, applied without a
  restart and removable at any time.
- Rate limiting, protection against request smuggling and server-side request forgery.
- A hash-chained audit trail (`ossyra verify-audit`), online backup and Prometheus metrics.

## Not there yet

- No cap on concurrent connections, and idle HTTP/2 connections are not timed out, so a client
  that keeps opening connections can deny service while it does.
- Health checks only open a TCP connection; they do not request an HTTP path.
- No automatic canary rollback or incident grouping.
- OpenAPI import and drift detection exist as a library, not yet in the console or API.
- While a rule blocks on the body, compressed request bodies are refused (HTTP 415) on the routes
  it covers, because they cannot be inspected.
- Rules match literal text, not patterns. Body rules decode form encoding but not JSON escapes, so treat
  them as a safety net, not as your application's input validation.
- The console only listens on the local machine. To reach it from elsewhere, use an SSH tunnel.

## Design

One binary with a data plane that serves traffic from an immutable in-memory snapshot and a control
plane that validates and publishes changes. See the decision records:
[networking](docs/adr/0001-networking-foundation.md),
[architecture](docs/adr/0002-modular-monolith-and-plane-boundaries.md),
[configuration and policy](docs/adr/0003-configuration-policy-and-persistence.md), and the
[threat model](docs/security/threat-model.md).

## Contributing

Contributions are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md); [VISION.md](VISION.md)
says what the project is for and [ROADMAP.md](ROADMAP.md) what comes next.

## License

[MIT](LICENSE)
