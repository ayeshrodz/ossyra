# Contributing to Ossyra

Thank you for helping. Ossyra sits in front of other people's applications, so correctness and
safe failure matter more than speed of change.

## Where things go

| You have | Use |
| --- | --- |
| A bug or crash | [Bug report](https://github.com/ayeshrodz/ossyra/issues/new?template=bug_report.yml) |
| A feature or design idea | [Feature request](https://github.com/ayeshrodz/ossyra/issues/new?template=feature_request.yml), before writing code |
| A docs problem | [Docs report](https://github.com/ayeshrodz/ossyra/issues/new?template=docs_report.yml), or a PR |
| A question | [Discussions](https://github.com/ayeshrodz/ossyra/discussions) |
| A security vulnerability | [SECURITY.md](SECURITY.md). Never a public issue |

Small fixes can go straight to a pull request. For anything larger, agree the approach on an
issue first. Issues labelled
[`good first issue`](https://github.com/ayeshrodz/ossyra/labels/good%20first%20issue) and
[`help wanted`](https://github.com/ayeshrodz/ossyra/labels/help%20wanted) are good places to start.

## Set up

You need Linux, [rustup](https://rustup.rs) (the toolchain is pinned in `rust-toolchain.toml`), a
C compiler and, for the TLS tests, `openssl`.

```bash
git clone https://github.com/<you>/ossyra && cd ossyra
cargo test --workspace --locked
```

## Before you open a pull request

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check        # if you changed dependencies
cargo audit             # if you changed dependencies
```

- Branch from `main`, and keep one concern per pull request.
- A bug fix comes with a test that fails without it. A security control comes with bypass tests.
- Update the docs and the `Unreleased` section of [CHANGELOG.md](CHANGELOG.md) when behaviour
  changes.
- Title commits and pull requests as `type(scope): what changes`, using `feat`, `fix`, `docs`,
  `refactor`, `test` or `chore`.
- You may use whatever tools you like to write code. You are responsible for all of it: read it,
  test it, and be able to explain it.

## Ground rules for the code

- `unsafe` is forbidden.
- Every new dependency needs a reason in the pull request.
- Anything fed by a client is bounded in size, time and count.
- Security controls fail closed. Secrets never reach logs or error messages.
- Architectural changes need an [ADR](docs/adr/).

## Review

Every change to `main` goes through a pull request with all CI checks passing and review threads
resolved. Changes to security or availability behaviour also need a maintainer's explicit
approval. See [GOVERNANCE.md](GOVERNANCE.md).

## Licensing

Ossyra is `MIT OR Apache-2.0`. By submitting a contribution you agree that it is licensed the same
way, without additional terms. There is no contributor licence agreement.

Participation is covered by the [Code of Conduct](CODE_OF_CONDUCT.md).
