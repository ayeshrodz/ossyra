# Contributing to Ossyra

Thank you for helping. Ossyra sits in front of other people's applications, so correctness and
safe failure matter more than speed of change.

## Quick links

[Vision](VISION.md) · [Roadmap](ROADMAP.md) · [Issues](https://github.com/ayeshrodz/ossyra/issues) ·
[Discussions](https://github.com/ayeshrodz/ossyra/discussions) · [Maintainers](MAINTAINERS.md) ·
[Security](SECURITY.md)

## How to contribute

1. **Bugs and small fixes**: open a pull request, if the bug fails in real use or a maintainer has
   accepted its issue.
2. **New features and architecture changes**: open an issue first and agree the approach.
3. **Refactor-only or CI-only changes**: only when a maintainer asks for them.
4. **Questions and setup help**: use Discussions, not issues.

Issues labelled
[`good first issue`](https://github.com/ayeshrodz/ossyra/labels/good%20first%20issue) and
[`help wanted`](https://github.com/ayeshrodz/ossyra/labels/help%20wanted) are good places to start.
Leave a comment so others know you are on one.

## Where things go

| Situation | Use | Include |
| --- | --- | --- |
| Bug, crash or wrong behaviour | [Bug report](https://github.com/ayeshrodz/ossyra/issues/new?template=bug_report.yml) | Steps, expected and actual result, version, OS, logs |
| Missing or wrong documentation | [Docs report](https://github.com/ayeshrodz/ossyra/issues/new?template=docs_report.yml) | Page, what it says, what it should say |
| Feature or design idea | [Feature request](https://github.com/ayeshrodz/ossyra/issues/new?template=feature_request.yml) | Problem, proposal, alternatives |
| Question or setup help | [Discussions](https://github.com/ayeshrodz/ossyra/discussions) | What you tried |
| Security vulnerability | [SECURITY.md](SECURITY.md). Never a public issue | See that page |

### Fix problems people actually hit

A bug-fix pull request needs either a real failure (your own or a reporter's, with version, steps
and output) or an issue a maintainer has accepted. For problems found by reading code, open the
issue first. How you found a bug does not matter; whether it happens does.

## Pull request limit

Please keep at most 10 pull requests open at once. Talk to a maintainer first if a larger set of
changes belongs together.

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
- Fill in the [pull request template](.github/pull_request_template.md). Lead with the problem and
  its effect on people, then the evidence. Keep the description current as the change evolves.
- Leave **Allow edits by maintainers** enabled on pull requests from a fork.
- Attach before and after screenshots for console changes.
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

Review conversations are yours to drive: answer each one, and say what you changed or why not.

## Becoming a maintainer

Sustained, careful contributions are the way in. If you want to help triage and review, start a
thread in Discussions with links to your pull requests and the areas you care about.

## License

Ossyra is [MIT licensed](LICENSE). By submitting a contribution you agree that it is licensed the
same way. There is no contributor licence agreement.

Participation is covered by the [Code of Conduct](CODE_OF_CONDUCT.md).
