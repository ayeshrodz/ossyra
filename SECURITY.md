# Security policy

## Reporting a vulnerability

Use [private vulnerability reporting](https://github.com/ayeshrodz/ossyra/security/advisories/new).
Please do not open a public issue, pull request or discussion for it.

Include the version or commit, your configuration (without secrets), steps to reproduce, and what
an attacker gains. You can expect a first reply within seven days. We will agree a disclosure date
with you and credit you unless you prefer otherwise.

## Supported versions

Ossyra is before 1.0. Only the latest release receives security fixes.

## Scope

In scope: the proxy, inspection rules, admin API, web console, CLI, installer and release
artefacts. Volumetric network denial of service is out of scope. The
[threat model](docs/security/threat-model.md) describes the trust boundaries.
