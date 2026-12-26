# Tattle

Run `npm install`, `pip install`, or any untrusted script under a microscope. Tattle is a lightweight, zero-daemon CLI wrapper that traces child processes at the OS level and flags sensitive file reads, writes outside the workspace, and unexpected outbound network connections.

## Quick Start

```bash
# Observe an npm install and print a summary report
tattle run -- npm install

# Strict mode: exit with code 1 if any secret or unexpected host is touched
tattle run --policy .tattle.toml --strict -- pip install -r requirements.txt
```

## Example Output

```text
Tattle v0.1.0 | Tracing: `npm install` (PID 48210, 14 child processes)
───────────────────────────────────────────────────────────────────────────────
SENSITIVE FILE READS (Outside Policy)
  • /home/dave/.aws/credentials  (read by: node [postinstall: sketchy-pkg])  [FLAGGED]

OUTBOUND NETWORK CONNECTIONS
  • 104.16.25.34:443  (registry.npmjs.org (tcp))  [ALLOWED]
  • 185.220.101.4:80  (unknown host (tcp))  [FLAGGED]

FILES WRITTEN OUTSIDE WORKSPACE
  • /home/dave/.bashrc  (written by: node [postinstall: sketchy-pkg])  [FLAGGED]

───────────────────────────────────────────────────────────────────────────────
Verdict: 3 FLAGGED EVENTS | Exit Code: 1 (strict mode)
```

## Platform Support

| Platform | Backend | Status |
| :--- | :--- | :--- |
| Linux (x86_64) | `ptrace` (no root required) | Supported (v0.1 MVP) |
| Windows | Unprivileged hook DLL / optional ETW | Planned (Phase 3) |
| macOS | Interpose dylib / optional `fs_usage` | Planned (Phase 3) |

## Configuration

Copy `.tattle.toml.example` to `.tattle.toml` and pass `--policy .tattle.toml` to customize allowed hosts, workspace write rules, and denied secret paths.

## Building & Testing

```bash
cargo test
cargo clippy --all-targets -- -D warnings
```

On Linux (including WSL2, Docker, and GitHub Actions `ubuntu-latest`), `cargo test` also runs live `ptrace` integration tests against safe fixtures in `tests/fixtures/`.

## License

MIT. See [LICENSE](LICENSE).
