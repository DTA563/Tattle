# Tattle

[![CI](https://github.com/DTA563/Tattle/actions/workflows/ci.yml/badge.svg)](https://github.com/DTA563/Tattle/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/DTA563/Tattle)](https://github.com/DTA563/Tattle/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Run `npm install`, `pip install`, or any untrusted script under a microscope. Tattle is a lightweight, zero-daemon CLI wrapper that traces child processes at the OS level and flags sensitive file reads, writes outside the workspace, secret environment access, and unexpected outbound network connections.

![Tattle terminal demo catching secret read, unknown host, and external write](assets/demo.svg)

## Quick Start

```bash
# Observe an npm install and print a summary report
tattle run -- npm install

# Detect ecosystem manifests and scaffold a starter .tattle.toml
tattle init

# Layer a built-in ecosystem preset (npm, pip, cargo, uv, go) without a config file
tattle run --preset npm --strict -- npm install

# Emit structured JSON directly to stdout (ideal for AI agents and scripts)
tattle run --format json --preset npm --strict -- npm install

# Snapshot known-good behavior and only fail CI on new unexpected findings
tattle run --save-baseline .tattle-baseline.json -- npm install
tattle run --baseline .tattle-baseline.json --strict -- npm install

# Audit or scrub sensitive environment variable access
tattle run --audit-env --scrub-env -- ./setup.sh

# Interactive gating: allow once, allow for session, persist to .tattle.toml, block, or quit
tattle run --interactive -- ./setup.sh
```

## Installation

### Verified One-Line Installers (Checksum Checked)

```bash
# macOS (arm64) & Linux (x86_64, aarch64)
curl -fsSL https://raw.githubusercontent.com/DTA563/Tattle/main/scripts/install.sh | sh
```

```powershell
# Windows (x64)
irm https://raw.githubusercontent.com/DTA563/Tattle/main/scripts/install.ps1 | iex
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

### cargo-binstall

```bash
cargo binstall tattle
```

### Prebuilt Binaries & From Source

Download the archive for your platform from [GitHub Releases](https://github.com/DTA563/Tattle/releases), verify it against `SHA256SUMS.txt` (or `gh attestation verify`), and keep `tattle` alongside its companion library (`libtattle_linux_env_preload.so`, `libtattle_macos_preload.dylib`, or `tattle_win_hook.dll`).

To build from source:

```bash
cargo build --release --workspace
```

## Daily Shell Aliases

Wrap package installs by default with zero friction:

```bash
# bash / zsh (~/.bashrc or ~/.zshrc)
alias tnpm='tattle run --preset npm -- npm'
alias tpip='tattle run --preset pip -- pip'
alias tuv='tattle run --preset uv -- uv'
alias tcargo='tattle run --preset cargo -- cargo'
```

```powershell
# PowerShell ($PROFILE)
function tnpm { tattle run --preset npm -- npm @args }
function tpip { tattle run --preset pip -- pip @args }
function tcargo { tattle run --preset cargo -- cargo @args }
```

## For AI Agents (Antigravity, Claude Code, Codex, Cursor)

Tattle ships first-class agent instructions so coding agents know when to run it, how to install it, and how to parse results:

- **Agent Skill:** [skills/tattle/SKILL.md](skills/tattle/SKILL.md) (install across compatible agents with `npx skills add DTA563/Tattle`, or load the repo's [plugin.json](plugin.json) in Antigravity).
- **Compact docs:** [llms.txt](llms.txt) documents every CLI flag, `.tattle.toml` field, preset, baseline format, exit code, and platform caveat in one token-efficient file.
- **Stdout JSON / SARIF:** Use `tattle run --format json --preset npm --strict -- <cmd>` (or `--format sarif`) to pipe structured findings without temp files, or `--quiet --json-out trace.json` when writing artifacts to disk.

## GitHub Actions + Code Scanning (PR Annotations)

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@v4

  - name: Trace npm install with Tattle
    uses: DTA563/Tattle@v0.6.0
    id: tattle
    continue-on-error: true
    with:
      command: "npm install"
      preset: "npm"
      strict: "true"
      sarif-out: "tattle-results.sarif"

  - name: Upload SARIF to GitHub Code Scanning
    if: always()
    uses: github/codeql-action/upload-sarif@v3
    with:
      sarif_file: tattle-results.sarif
```

## Trust, Verification & Overhead Benchmarks

Because Tattle uses OS-level tracing (`ptrace`, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, and Windows PE IAT hooks), every trust claim is verifiable:

- **Zero telemetry and zero HTTP client dependencies:** [deny.toml](deny.toml) bans `reqwest`, `hyper`, `ureq`, `tokio-tungstenite`, `curl`, `isahc`, `attohttpc`, `surf`, `awc`, `hreq`, and `minreq`, and enforces RustSec advisories and approved OSI licenses in CI (`Supply-chain audit (cargo-deny)`).
- **SLSA build provenance & SBOM:** Every release ships `tattle-sbom.cdx.json`, `SHA256SUMS.txt`, and GitHub Actions build attestations:
  ```bash
  gh attestation verify tattle-v0.6.0-x86_64-unknown-linux-gnu.tar.gz --repo DTA563/Tattle
  ```
- **Code signing & OS warnings:** Release binaries are not yet Authenticode- or Apple Developer-signed. On macOS, if Gatekeeper quarantines a manually downloaded archive, verify the SHA-256/attestation first and clear the attribute with `xattr -d com.apple.quarantine ./tattle ./libtattle_macos_preload.dylib`. On Windows, SmartScreen may warn on first run until Authenticode signing is configured.
- **Overhead benchmark (Linux `ubuntu-latest`, release build):**

| Mode | Baseline | Traced | Overhead | Ratio |
| :--- | :--- | :--- | :--- | :--- |
| `seccomp-bpf` fast-path (default) | `253.9 ms` | `344.5 ms` | `+90.6 ms` | `1.36x` |
| Classic `ptrace` (`TATTLE_NO_SECCOMP=1`) | `249.3 ms` | `674.6 ms` | `+425.3 ms` | `2.71x` |

## Features (v0.6.0)

- **Cross-platform tracing without daemons:**
  - **Linux (x86_64 & aarch64):** `ptrace` tracer (no root required) with a classic BPF `SECCOMP_RET_TRACE` fast-path (`4.7x` lower overhead than classic `ptrace`; opt out with `TATTLE_NO_SECCOMP=1`), following `fork`, `vfork`, `clone`, and `execve` across multi-threaded child processes with strict signal forwarding and active syscall blocking (`EACCES` / `ECONNREFUSED`).
  - **Windows (x64):** Unprivileged PE IAT hooking DLL (`tattle_win_hook.dll`) over a multi-instance duplex named pipe with child propagation, Job Object cleanup, and optional elevated `--backend etw`.
  - **macOS (arm64):** Non-root Mach-O `__DATA,__interpose` dylib (`libtattle_macos_preload.dylib`) with ARM64-safe variadic `open`/`openat` shims, constructor readiness gating, SIP warnings for system binaries, and optional root `--backend fs-usage`.
- **Agent-friendly CLI:** `--format json`, `--format sarif`, `--quiet`, plus [skills/tattle/SKILL.md](skills/tattle/SKILL.md), [llms.txt](llms.txt), and [plugin.json](plugin.json).
- **Ecosystem policy presets & `tattle init`:** Auto-detect manifests (`package.json`, `pnpm-lock.yaml`, `pyproject.toml`, `requirements.txt`, `uv.lock`, `Cargo.toml`, `go.mod`) and scaffold `.tattle.toml`, or pass `--preset npm|pip|cargo|uv|go` on `tattle run`.
- **DNS & TLS ClientHello SNI correlation:** Parses RFC 1035 DNS wire responses (`A`, `AAAA`, `CNAME` chains) on port 53, `systemd-resolved` varlink JSON over `AF_UNIX`, system hosts files, and TLS ClientHello SNI extensions on outbound TCP sockets (Linux `sendto`/`sendmsg`/`write` and Windows `send`/`WSASend`).
- **Process ancestry & package attribution:** Displays root-to-child process chains (`npm -> sh -> node [postinstall: pkg]`) across terminal, JSON, and SARIF output, reading npm, Cargo (`build.rs`), and pip build metadata.
- **Portable behavior baselines:** Save known-good findings with `--save-baseline <path>` and suppress them on future runs with `--baseline <path>`. Paths normalize relative to CWD and home (`./`, `~/`) and network entries key by `hostname:port` so CDN IP rotation does not break CI.
- **Environment variable auditing and scrubbing:** Flags sensitive key exposure (`execve` / root env) and runtime reads (`LD_PRELOAD` `getenv`/`secure_getenv` on Linux, hook shims on Windows/macOS) with optional `--scrub-env`.
- **Interactive enforcement (`--interactive`):** Synchronous allow/deny gating that blocks denied file opens and network connects in real time and can persist approvals directly to `.tattle.toml`.
- **Structured CI exports:** Versioned JSON trace export (`--json-out` / `--format json`) and SARIF v2.1.0 output (`--sarif-out` / `--format sarif`) with stable rule IDs (`TATTLE001` through `TATTLE005`).

## Platform Support

| Platform | Default Backend | Optional Backend | Status |
| :--- | :--- | :--- | :--- |
| Linux (x86_64 & aarch64) | `ptrace` + `seccomp-bpf` (no root) | `--audit-env` (`LD_PRELOAD` shim) | Supported (v0.6.0) |
| Windows (x64) | `win-shim` (IAT hook DLL, no admin) | `--backend etw` (admin) | Supported (v0.6.0) |
| macOS (arm64) | `macos-shim` (`__DATA,__interpose`, no root) | `--backend fs-usage` (root) | Supported (v0.6.0) |

## Note on macOS System Integrity Protection (SIP)

macOS SIP strips `DYLD_INSERT_LIBRARIES` from Apple system binaries under `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, and `/System`. Tattle warns when a SIP-protected executable is invoked and works seamlessly with non-SIP binaries (such as Homebrew `node`, `python3`, `cargo`, and compiled binaries). Use `sudo tattle run --backend fs-usage -- <cmd>` when elevated visibility is required.

## Configuration

Run `tattle init` or copy `.tattle.toml.example` to `.tattle.toml` in your project root (auto-discovered automatically), or pass `--policy .tattle.toml`.

## Contributing & License

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Licensed under MIT ([LICENSE](LICENSE)).
