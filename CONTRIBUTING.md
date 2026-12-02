# Contributing to TreeVault

Thanks for helping. TreeVault values minimalism, safety and reliability over features.

## Ground rules
- Read `CLAUDE.md`: it lists the safety rules every change must respect (read-only Git, never read file contents,
  never follow links, never silently ignore errors).
- Keep dependencies minimal; justify any new crate in the PR.
- No telemetry, accounts or network access.
- Don't implement roadmap items (v0.2+) unless a maintainer has agreed to it in an issue.
- Don't claim benchmarks or adoption numbers without evidence.

## Development
Requires stable Rust and Git.

```
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all
cargo build --release
```

## Tests
- Use disposable temporary repositories (see `tests/scan.rs`). Never test against a real repository.
- Integration tests must isolate Git config and set `GIT_CEILING_DIRECTORIES`.
- Add a test for every bug fix and every new classification rule (`src/classify.rs`).

## Pull requests
Small, focused changes with a clear description, updated docs, and an entry in `CHANGELOG.md`.
By contributing you agree your work is licensed under the MIT license.
