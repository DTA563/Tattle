# Tattle

[![CI](https://github.com/DTA563/Tattle/actions/workflows/ci.yml/badge.svg)](https://github.com/DTA563/Tattle/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/DTA563/Tattle)](https://github.com/DTA563/Tattle/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Run `npm install`, `pip install`, or any untrusted script under a microscope. Tattle is a lightweight, zero-daemon CLI wrapper that traces child processes at the OS level and flags sensitive file reads, writes outside the workspace, secret environment access, and unexpected outbound network connections.

## Quick Start

```bash
# Observe an npm install and print a summary report
tattle run -- npm install

# Detect ecosystem manifests and scaffold a starter .tattle.toml
tattle init

# Layer a built-in ecosystem preset (npm, pip, cargo, uv, go) without a config file
tattle run --preset npm --strict -- npm install

# Snapshot known-good behavior and only fail CI on new unexpected findings
tattle run --save-baseline .tattle-baseline.json -- npm install
tattle run --baseline .tattle-baseline.json --strict -- npm install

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

## Installation

### Prebuilt Binaries (Recommended)

Download the archive for your platform from [GitHub Releases](https://github.com/DTA563/Tattle/releases), verify it against `SHA256SUMS.txt`, and extract `tattle` together with its companion tracing library into the same directory.

### cargo-binstall

```bash
cargo binstall tattle
```

### Homebrew (macOS & Linux)

```bash
brew tap DTA563/tap
brew install tattle
```

### Scoop (Windows)

```powershell
scoop bucket add dta563 https://github.com/DTA563/scoop-bucket
scoop install dta563/tattle
```

### From Source

```bash
cargo build --release --workspace
```

Keep `tattle` alongside its platform library (`libtattle_linux_env_preload.so`, `libtattle_macos_preload.dylib`, or `tattle_win_hook.dll`).

## GitHub Actions Usage

```yaml
- name: Trace npm install with Tattle
  uses: DTA563/Tattle@v0.5.0
  with:
    command: "npm install"
    policy: ".tattle.toml"
    preset: "npm"
    strict: "true"
    sarif-out: "tattle-results.sarif"
```

## Features (v0.5.0)

- **Cross-platform tracing without daemons:**
  - **Linux (x86_64 & aarch64):** `ptrace` tracer (no root required) with a classic BPF `SECCOMP_RET_TRACE` fast-path (opt out with `TATTLE_NO_SECCOMP=1`), following `fork`, `vfork`, `clone`, and `execve` across multi-threaded child processes with strict signal forwarding (`SIGCHLD`, `SIGPIPE`, etc.) and active syscall blocking (`EACCES` / `ECONNREFUSED`).
  - **Windows (x64):** Unprivileged PE IAT hooking DLL (`tattle_win_hook.dll`) over a multi-instance duplex named pipe with child propagation, Job Object cleanup, and optional elevated `--backend etw`.
  - **macOS (arm64):** Non-root Mach-O `__DATA,__interpose` dylib (`libtattle_macos_preload.dylib`) with ARM64-safe variadic `open`/`openat` shims, constructor readiness gating, SIP warnings for system binaries, and optional root `--backend fs-usage`.
- **Ecosystem policy presets & `tattle init`:** Run `tattle init` to auto-detect project manifests (`package.json`, `pnpm-lock.yaml`, `pyproject.toml`, `requirements.txt`, `uv.lock`, `Cargo.toml`, `go.mod`) and scaffold `.tattle.toml`, or pass `--preset npm|pip|cargo|uv|go` on `tattle run`.
- **DNS & TLS ClientHello SNI correlation:** Parses RFC 1035 DNS wire responses (`A`, `AAAA`, and `CNAME` chains) on port 53, `systemd-resolved` varlink JSON over `AF_UNIX` (`/run/systemd/resolve/io.systemd.Resolve`), system hosts files, and TLS ClientHello SNI extensions on outbound TCP sockets (Linux `sendto`/`sendmsg`/`write` and Windows `send`/`WSASend`).
- **Process ancestry & package attribution:** Displays root-to-child process chains (`npm -> sh -> node [postinstall: pkg]`) across terminal and SARIF output, reading npm, Cargo (`build.rs`), and pip build metadata.
- **Portable behavior baselines:** Save known-good findings with `--save-baseline <path>` and suppress them on future runs with `--baseline <path>`. Paths normalize relative to CWD and home (`./`, `~/`) and network entries key by hostname and port so CDN IP rotation does not break CI.
- **Environment variable auditing and scrubbing:** Flags sensitive key exposure (`execve` / root env) and runtime reads (`LD_PRELOAD` `getenv`/`secure_getenv` on Linux, hook shims on Windows/macOS) with optional `--scrub-env`.
- **Interactive enforcement (`--interactive`):** Synchronous allow/deny gating that blocks denied file opens and network connects in real time and can persist approvals directly to `.tattle.toml`.
- **Policy engine (`.tattle.toml`):** Auto-discovers `./.tattle.toml` or loads `--policy <path>` with workspace write rules, `deny_read` / `allow_read` glob overrides, exact and wildcard hosts (`*.npmjs.org`, `pypi.org`, `crates.io`), CIDR allowlists, process ignores, and `[env]` rules.
- **Structured CI exports:** Versioned JSON trace export (`--json-out`) and SARIF v2.1.0 output (`--sarif-out`) with stable rule IDs (`TATTLE001` through `TATTLE005`).
- **Release distribution automation:** Tagged releases publish archives for all 4 targets plus `SHA256SUMS.txt`, and optionally sync `DTA563/homebrew-tap` and `DTA563/scoop-bucket` when `TAP_GITHUB_TOKEN` is set in repository secrets.

## Example Output

```text
Tattle v0.4.0 | Tracing: `npm install` (PID 48210, 14 child processes)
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
| Linux (x86_64 & aarch64) | `ptrace` + `seccomp-bpf` (no root) | `--audit-env` (`LD_PRELOAD` shim) | Supported (v0.5.0) |
| Windows (x64) | `win-shim` (IAT hook DLL, no admin) | `--backend etw` (admin) | Supported (v0.5.0) |
| macOS (arm64) | `macos-shim` (`__DATA,__interpose`, no root) | `--backend fs-usage` (root) | Supported (v0.5.0) |

## Note on macOS System Integrity Protection (SIP)

macOS SIP strips `DYLD_INSERT_LIBRARIES` from Apple system binaries under `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, and `/System`. Tattle warns when a SIP-protected executable is invoked and works seamlessly with non-SIP binaries (such as Homebrew `node`, `python3`, `cargo`, and compiled binaries). Use `sudo tattle run --backend fs-usage -- <cmd>` when elevated visibility is required.

## Configuration

Copy `.tattle.toml.example` to `.tattle.toml` in your project root (auto-discovered automatically) or pass `--policy .tattle.toml`.

## Contributing & License

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Licensed under MIT ([LICENSE](LICENSE)).
