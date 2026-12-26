# Tattle

Run `npm install`, `pip install`, or any untrusted script under a microscope. Tattle is a lightweight, zero-daemon CLI wrapper that traces child processes at the OS level and flags sensitive file reads, writes outside the workspace, and unexpected outbound network connections.

## Quick Start

```bash
# Observe an npm install and print a summary report
tattle run -- npm install

# Strict mode: exit with code 1 if any secret or unexpected host is touched
tattle run --policy .tattle.toml --strict -- pip install -r requirements.txt

# Export raw trace as JSON and findings as SARIF v2.1.0 for GitHub Actions
tattle run --json-out trace.json --sarif-out results.sarif -- ./setup.sh
```

## Features (v0.2.0)

- **Linux `ptrace` tracing (no root required):** Follows `fork`, `vfork`, `clone`, and `execve` across multi-threaded child processes with strict signal forwarding (`SIGCHLD`, `SIGPIPE`, etc.).
- **DNS-to-IP hostname correlation:** Parses RFC 1035 DNS wire responses (`A`, `AAAA`, and `CNAME` chains) on port 53 plus `/etc/hosts` so outbound IPs map back to domain names.
- **Policy engine (`.tattle.toml`):** Auto-discovers `./.tattle.toml` or loads `--policy <path>` with workspace write rules, `deny_read` / `allow_read` glob overrides, exact and wildcard hosts (`*.npmjs.org`), CIDR allowlists, and process ignores.
- **Structured CI exports:** Versioned JSON trace export (`--json-out`) and SARIF v2.1.0 output (`--sarif-out`) with stable rule IDs (`TATTLE001` through `TATTLE005`).

## Example Output

```text
Tattle v0.2.0 | Tracing: `npm install` (PID 48210, 14 child processes)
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
| Linux (x86_64) | `ptrace` (no root required) | Supported (v0.2.0) |
| Windows | Unprivileged hook DLL / optional ETW | Planned (Phase 3) |
| macOS | Interpose dylib / optional `fs_usage` | Planned (Phase 3) |

## Configuration

Copy `.tattle.toml.example` to `.tattle.toml` in your project root (auto-discovered automatically) or pass `--policy .tattle.toml`.

## Building & Testing

```bash
cargo test
cargo clippy --all-targets -- -D warnings
```

On Linux (including WSL2, Docker, and GitHub Actions `ubuntu-latest`), `cargo test` also runs live `ptrace` integration tests covering sensitive reads, external writes, socket detection, multi-thread/SIGPIPE stress, and DNS hostname correlation.

## License

MIT. See [LICENSE](LICENSE).
