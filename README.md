# Tattle

Run `npm install`, `pip install`, or any untrusted script under a microscope. Tattle is a lightweight, zero-daemon CLI wrapper that traces child processes at the OS level and flags sensitive file reads, writes outside the workspace, secret environment access, and unexpected outbound network connections.

## Quick Start

```bash
# Observe an npm install and print a summary report
tattle run -- npm install

# Strict mode: exit with code 1 if any secret or unexpected host is touched
tattle run --policy .tattle.toml --strict -- pip install -r requirements.txt

# Export raw trace as JSON and findings as SARIF v2.1.0 for GitHub Actions
tattle run --json-out trace.json --sarif-out results.sarif -- ./setup.sh

# Audit sensitive environment variable exposure and runtime reads
tattle run --audit-env -- npm install

# Scrub sensitive environment variables before running an untrusted script
tattle run --scrub-env -- ./setup.sh

# Interactive gating: allow once, allow for session, persist to .tattle.toml, block, or quit
tattle run --interactive -- ./setup.sh
```

## Features (v0.3.0)

- **Cross-platform tracing without daemons:**
  - **Linux (x86_64):** `ptrace` tracer (no root required) following `fork`, `vfork`, `clone`, and `execve` across multi-threaded child processes with strict signal forwarding (`SIGCHLD`, `SIGPIPE`, etc.) and active syscall blocking (`EACCES` / `ECONNREFUSED`).
  - **Windows (x64):** Unprivileged PE IAT hooking DLL (`tattle_win_hook.dll`) over a multi-instance duplex named pipe with child propagation, Job Object cleanup, and optional elevated `--backend etw`.
  - **macOS (Apple Silicon / Intel):** Non-root Mach-O `__DATA,__interpose` dylib (`libtattle_macos_preload.dylib`) with ARM64-safe variadic `open`/`openat` shims, SIP warnings for system binaries, and optional root `--backend fs-usage`.
- **DNS-to-IP hostname correlation:** Parses RFC 1035 DNS wire responses (`A`, `AAAA`, and `CNAME` chains) on port 53 plus system hosts files so outbound IPs map back to domain names.
- **Environment variable auditing and scrubbing:** Flags sensitive key exposure (`execve` / root env) and runtime reads (`LD_PRELOAD` `getenv`/`secure_getenv` on Linux, hook shims on Windows/macOS) with optional `--scrub-env`.
- **Interactive enforcement (`--interactive`):** Synchronous allow/deny gating that blocks denied file opens and network connects in real time and can persist approvals directly to `.tattle.toml`.
- **Policy engine (`.tattle.toml`):** Auto-discovers `./.tattle.toml` or loads `--policy <path>` with workspace write rules, `deny_read` / `allow_read` glob overrides, exact and wildcard hosts (`*.npmjs.org`), CIDR allowlists, process ignores, and `[env]` rules.
- **Structured CI exports:** Versioned JSON trace export (`--json-out`) and SARIF v2.1.0 output (`--sarif-out`) with stable rule IDs (`TATTLE001` through `TATTLE005`).

## Example Output

```text
Tattle v0.3.0 | Tracing: `npm install` (PID 48210, 14 child processes)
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

| Platform | Default Backend | Optional Backend | Status |
| :--- | :--- | :--- | :--- |
| Linux (x86_64) | `ptrace` (no root) | `--audit-env` (`LD_PRELOAD` shim) | Supported (v0.3.0) |
| Windows (x64) | `win-shim` (IAT hook DLL, no admin) | `--backend etw` (admin) | Supported (v0.3.0) |
| macOS (arm64 / x64) | `macos-shim` (`__DATA,__interpose`, no root) | `--backend fs-usage` (root) | Supported (v0.3.0) |

## Note on macOS System Integrity Protection (SIP)

macOS SIP strips `DYLD_INSERT_LIBRARIES` from Apple system binaries under `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, and `/System`. Tattle warns when a SIP-protected executable is invoked and works seamlessly with non-SIP binaries (such as Homebrew `node`, `python3`, `cargo`, and compiled binaries). Use `sudo tattle run --backend fs-usage -- <cmd>` when elevated visibility is required.

## Configuration

Copy `.tattle.toml.example` to `.tattle.toml` in your project root (auto-discovered automatically) or pass `--policy .tattle.toml`.

## Building & Testing

```bash
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

GitHub Actions CI verifies live tracing integration tests on `ubuntu-latest`, `macos-latest`, and `windows-latest`.

## License

MIT. See [LICENSE](LICENSE).
