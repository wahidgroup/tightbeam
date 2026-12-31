# Contributing

The key words "MUST", "MUST NOT", "SHOULD", "SHOULD NOT", and "MAY" in this document are interpreted as described in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119).

## Getting Started

Contributors MUST have the Rust toolchain that `rust-toolchain.toml` pins (install it with [rustup](https://rustup.rs)), Git, Make, and Python 3.

```bash
make setup
make lint
make ci
```

Use `make help` for the full command list. Apply fixes with `make lint fix=1`.

Git hooks live in `.husky/`. [husky-rs](https://crates.io/crates/husky-rs) installs them and sets `core.hooksPath` the first time `cargo test` builds the dev-dependencies. Set `NO_HUSKY_HOOKS=1` to skip the installation, as CI does.

- `commit-msg` enforces the commit header format (see [Title](#title))
- `pre-push` runs `make lint` (rustfmt, clippy, the rustdoc build, and the spellcheck) and verifies commit signatures. CI runs the same `make lint`. Contributors MUST sign each commit before a push.

### Code Style

Contributors MUST:

- Use hard tabs everywhere except YAML (2 spaces), as EditorConfig enforces
- Pass `make lint` (and preferably `make ci`) before they open a PR
- Rust: keep `unwrap`, `expect`, and `panic` out of production code, use enum error types in place of string-based errors, and prefer `From`, `TryFrom`, and `?`
- Keep test-support Rust code behind the `testing` cargo feature. Test-support code MUST NOT compile into a default build

### Useful targets

```bash
make test                              # cargo test
make test-all                          # feature-matrix script
make test-all PART=unit                # one part: checks, unit, integration, or models
make build features="std,tcp,tokio"    # feature-gated build
make test no-default=1 features="testing"
make fuzz-test                         # short AFL smoke run
make doc                               # cargo doc --all-features
make bench                             # record, frame, and replay-guard benches
make coverage                          # line coverage report in target/coverage/html
make miri                              # decode and zeroize tests under Miri (nightly)
make loom                              # loom models of the multiplexer atomics
make proofs                            # Kani code proofs
make check-semver baseline=master      # public API against a git ref
make release version=v0.9.1            # see make help
```

## Verification

Beside its tests, the crate checks its own code three ways. [docs/testing.md](docs/testing.md) covers the framework for your own specs.

| Check                                                                                                                                                                   | Where it lives                                  | Run                                    |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------- | -------------------------------------- |
| [Kani](https://model-checking.github.io/kani/) proofs of the deciders                                                                                                   | A `#[cfg(kani)] mod proofs` beside each decider | `make proofs`                          |
| [Tamarin](https://tamarin-prover.com/) and [ProVerif](https://bblanche.gitlabpages.inria.fr/proverif/) models of the handshake, the rekey, and the security of a bundle | `tightbeam/tests/tamarin/`                      | `tightbeam/tests/tamarin/prove.sh all` |
| State models                                                                                                                                                            | `tightbeam/tests/models/`                       | `make test`                            |

- The header of `prove.sh` lists its commands. The header of each protocol model names its claims and what it leaves out, and the module doc of each state model names its steps and its properties.
- A change to the handshake or to bundle security updates the header of each protocol model that maps its labels or message fields, or the `tamarin` suite fails. A reviewer compares the rules of the model with the code.
- A decider that builds the crate error is too large for Kani, so a proved decider returns a refusal type of its own.
- A proved decider that reads a certificate or a name reads it through a private trait, which the proof implements with small drawn values.
- `make setup` installs the pinned `kani-verifier`, whose first run downloads its toolchain from GitHub with no checksum that this repository holds.

## Pull Requests

All pull requests MUST conform to the title, body, and metadata specifications below. The `PR Checks` workflow (`Title`, `Body`, `Metadata` jobs) blocks the merge of a PR that does not conform.

### Title

PR titles and commit headers MUST follow [Conventional Commits 1.0.0](https://www.conventionalcommits.org/en/v1.0.0/):

```
<type>[optional scope][!]: <description>
```

#### Type

The type MUST be lowercase and one of:

| Type       | Purpose                                                 | Semver |
| ---------- | ------------------------------------------------------- | ------ |
| `feat`     | New feature                                             | MINOR  |
| `fix`      | Bug fix                                                 | PATCH  |
| `docs`     | Documentation only                                      | -      |
| `style`    | Formatting, whitespace, no logic change                 | -      |
| `refactor` | Code change that neither fixes a bug nor adds a feature | -      |
| `perf`     | Performance improvement                                 | PATCH  |
| `test`     | New or corrected tests                                  | -      |
| `build`    | Build system or dependency changes                      | -      |
| `ci`       | CI configuration changes                                | -      |
| `chore`    | Maintenance, no production code change                  | -      |
| `revert`   | Revert a previous commit                                | -      |

#### Scope

The scope is OPTIONAL, MUST be lowercase (`[a-z0-9/-]+`), and identifies the affected area. The recommended scopes are:

- Crate: `tightbeam`, `tightbeam-derive`
- Layer: `transport`, `crypto`, `colony`, `builder`, `asn1`, `docs`
- Cross-cutting: `deps`, `ci`, `scripts`

#### Description

The description MUST:

- Use imperative mood ("add", not "added" or "adds")
- Start with a lowercase letter or digit (not Sentence case)
- NOT end with a period
- Keep the full header under 100 characters

#### Breaking Changes

Append `!` after the type or scope to indicate a breaking change:

```
feat!: drop support for the legacy handshake
refactor(transport)!: rename handshake processor trait
```

### Body

The PR body MUST contain these five sections, each with non-empty content:

| Section               | Purpose                                                                 |
| --------------------- | ----------------------------------------------------------------------- |
| `## Summary`          | WHY this change exists and WHAT it accomplishes                         |
| `## Related Issues`   | Issue links (`Fixes #N`, `Closes #N`, `Refs #N`, or `None`)             |
| `## Changes Made`     | A bullet list of the changes that a user or a system can see            |
| `## Testing`          | How a reviewer verifies the change (commands, steps, expected outcomes) |
| `## Breaking Changes` | Migration path for consumers, or `None`                                 |

The PR template at `.github/PULL_REQUEST_TEMPLATE.md` auto-populates these sections. Release PRs (head branch `process/v*`) are exempt from body validation.

The `## Testing` section SHOULD cite `make ci` (or the relevant `make` targets) when behavior changes.

### Metadata

Each PR MUST have:

- At least one **assignee** (the person responsible for landing the PR)
- At least one **label** (for categorization and triage)

## Types of Contributions

### Bug Reports

A bug report MUST include:

- A clear description of the issue
- The steps to reproduce it
- The expected behavior and the actual behavior
- The environment (OS, Rust version, and the features in use)
- A minimal test case, when possible

### Feature Requests

For new features, contributors MUST:

1. Check whether the feature needs a TIP (tightbeam improvement proposal)
2. Discuss the feature in an issue first
3. Consider backwards compatibility
4. Provide use cases and rationale
5. Use RustCrypto crates for cryptographic implementations

### Documentation

Contributors MUST:

- Update the documentation that a change affects
- Make sure that every example compiles and runs
- Update ASN.1 specifications for protocol changes

### Security

For security-related contributions, contributors MUST follow [SECURITY.md](SECURITY.md) (private advisory disclosure).

## Releasing

The workspace takes its version from `[workspace.package]` in `Cargo.toml`. Maintainers release with:

```bash
make release version=vX.Y.Z
```

Use `dry-run=1`, `allow-staged=1`, or `yank=1` as `make help` documents.

A release bumps the workspace version, opens a release pull request, and on merge creates a signed `releases/v*` tag that publishes to crates.io (the release publishes `tightbeam-derive` first when its version is ahead of crates.io). Bump `tightbeam-derive`'s own package version in the same PR when the derive crate itself changes. The release workflow runs the deploy guard `check-yanked.sh`, which refuses yanked versions.

To publish or yank `tightbeam-derive` without a workspace release, bump its version in a normal PR and run `make release-derive version=vX.Y.Z` (with `yank=1` or `dry-run=1` as needed). This pushes a signed `releases/derive/v*` tag that the release workflow verifies and publishes.

## tightbeam Improvement Proposals (TIPs)

For significant changes, contributors MUST follow the TIP process:

1. Read [TIP-1](tips/tip-0001.md) for guidelines
2. Draft your TIP in the `tips/` directory
3. Submit it as a pull request for discussion
4. Build consensus through community feedback

## License

By contributing, you agree that your contributions will be licensed under the same dual MIT/Apache-2.0 license as the project.
