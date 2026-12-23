# Vision

Ossyra is a self-hosted application edge for people who run their own services. It should take
minutes to put in front of an application, say clearly what it blocked and why, and keep the
operator in charge.

## Principles

- **Safe by default.** Security controls fail closed and every input is bounded.
- **One binary.** No external database or cluster to run a single node.
- **People decide enforcement.** Automation may observe and propose; it never silently blocks more
  or less than someone approved.
- **Explainable.** Every decision can be traced to a rule, a version and an audit record.

## What we are not building

Volumetric DDoS protection, application authentication, or a hosted service.

## Current focus

See [ROADMAP.md](ROADMAP.md). Correctness and bypass resistance come before new features.
