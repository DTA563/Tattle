# Contributing to Tattle

Thanks for your interest in contributing to Tattle.

## Local Setup

Tattle is a Rust workspace (`edition = "2021"`, MSRV `1.75`) with one main CLI crate and three companion `cdylib` crates:
- `.`: `tattle` CLI and cross-platform tracing core
- `crates/tattle-win-hook`: Windows PE IAT hook DLL
- `crates/tattle-macos-preload`: macOS `__DATA,__interpose` dylib (with a macOS-only C shim for ARM64 variadic `open`/`openat`)
- `crates/tattle-linux-env-preload`: Linux `LD_PRELOAD` `getenv`/`secure_getenv` shim

## Running Checks

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo build --workspace
cargo test --workspace
```

On Windows, macOS, and Linux, `cargo build --workspace` must run before `cargo test --workspace` so each platform's companion library is present for live integration tests.

## Pull Request Guidelines

- Keep PRs focused and use semantic commit prefixes (`feat(...)`, `fix(...)`, `docs(...)`, `test(...)`, `chore(...)`).
- Add unit or integration tests for new tracer decoding, DNS parsing, policy rules, or exporters.
- Never include real credentials or destructive payloads in `tests/fixtures/`.
- Ensure formatting, Clippy (`-D warnings`), and cross-platform CI pass.

## Security Issues

Do not open public issues for security vulnerabilities. Follow [SECURITY.md](SECURITY.md) instead.
