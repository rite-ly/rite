# Contributing

Rite is early-stage and the design is still evolving. 
Pull requests are welcome, but opening an issue to discuss the change first is strongly preferred, it avoids wasted effort on both sides.

Contributor documentation is in `docs/development/`:

- `docs-style.md`: how the user documentation is written;
- `cli-conventions.md`: CLI behavior conventions;
- `runtime-and-frontend.md`: runtime and frontend architecture;
- `crate-layout.md`: the crates and what each holds;
- `cryptographic-dependencies.md`: the crypto stack;
- `testing.md`: the testing strategy;
- `entropy-and-verification.md`: entropy, verifiable randomness and `rite-kdf/v1`;
- `hardware-backends.md`: the PIV and YubiKey backends;
- `docker.md`: the Docker builds;
- `schemas.md`: regenerating the JSON Schemas;
- `img.md`: Rite Live, the bootable ceremony system.

User documentation is the rest of `docs/`, published at <https://docs.ritely.io/> from `main`.
A change users can see updates its page in the same PR, written as `docs/development/docs-style.md`
says. Preview it with `mdbook serve docs`; the sidebar is `docs/SUMMARY.md`.

## AI-assisted contributions

Contributions assisted by AI tools, including LLMs and coding agents, are not forbidden and are
not held to a different bar than any other contribution. The same rule applies either way: it
must follow every guideline in this document and in `docs/development/`, and a human must
carefully read, understand, and stand behind the change before opening an issue or PR.

Mentioning that AI tooling helped in the PR or issue description is welcome, as an additional
datapoint for any contribution, not as a compliance step.

## Development setup

Requires Rust 1.89+ and OpenSSL 3.5+ headers (`libssl-dev`). On a distribution with an older
OpenSSL, `--features openssl-vendored` bundles a current one.

Wrapping to an ML-KEM key needs OpenSSL **3.6**. Built against 3.5, ML-KEM generation and
wrapping are refused, and their tests and the post-quantum example are skipped; see
`docs/development/cryptographic-dependencies.md`.

```sh
cargo build -p rite --features openssl-vendored
cargo run -p rite -- check examples/showcase/demo.rite.yaml
cargo run -p rite -- run examples/showcase/demo.rite.yaml
```

## Local checks

Run these before pushing.

**Format check**:
```sh
cargo fmt --all -- --check
```

**Auto-fix formatting**:
```sh
cargo fmt --all
```

**Clippy**:
```sh
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p rite-stdlib --features piv,yubikey,pkcs11 --all-targets -- -D warnings
cargo clippy -p rite --features piv,yubikey,pkcs11 --all-targets -- -D warnings
cargo clippy -p rite-pkcs11 --all-targets -- -D warnings
```

The PIV, YubiKey and PKCS#11 backends compile into `rite` only with their features, so the
workspace command does not check them. On Linux they need `libpcsclite-dev`.

**Tests**:
```sh
cargo test --workspace
cargo test -p rite-stdlib -p rite --features piv,yubikey,pkcs11
```

**Dependencies**, when a change touches a `Cargo.toml` or `Cargo.lock`
(`cargo install cargo-deny --locked`):
```sh
cargo deny check
```

It checks advisories, licences and sources against `deny.toml`. A new dependency's licence must
be on its `allow` list.

**All at once**, the same commands as the CI lint and test jobs:
```sh
cargo fmt --all -- --check \
  && cargo clippy --workspace --all-targets -- -D warnings \
  && cargo clippy -p rite-stdlib --features piv,yubikey,pkcs11 --all-targets -- -D warnings \
  && cargo clippy -p rite --features piv,yubikey,pkcs11 --all-targets -- -D warnings \
  && cargo clippy -p rite-pkcs11 --all-targets -- -D warnings \
  && cargo test --workspace \
  && cargo test -p rite-stdlib -p rite --features piv,yubikey,pkcs11
```

## Testing

A test earns its place by proving a property we care about, not by mirroring the shape of the
code or the fixtures. A test that only restates what the compiler already guarantees, or that
breaks on every benign edit, is a liability. This reflects the project itself: evidence over
execution.

What to test, at which level, and where it goes in the tree is set out in
`docs/development/testing.md`. Follow it when adding tests; reviewers hold PRs to it.
