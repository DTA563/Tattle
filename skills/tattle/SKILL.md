---
name: tattle
description: Audit and trace untrusted package installs (npm install, pnpm install, pip install, uv sync, cargo build) and third-party setup scripts with Tattle to catch secret file reads, external writes, environment variable leaks, and unexpected outbound connections. Use before executing unfamiliar install scripts or when asked to sandbox, monitor, or baseline a command's OS behavior.
---

# Tattle

Tattle is a zero-daemon CLI that wraps any command (`tattle run -- <cmd>`) and traces OS-level file reads/writes/deletes, outbound network connections (with DNS and TLS ClientHello SNI correlation), process ancestry chains, and sensitive environment variable access.

## When to Use

- Before running an unfamiliar `npm install`, `pnpm install`, `pip install`, `uv sync`, `cargo build`, or third-party shell/Python setup script.
- When the user asks to check whether a package install touches `.env`, `~/.ssh`, `~/.aws`, writes outside the workspace, reads secret env vars, or phones home to unexpected hosts.
- When scaffolding a `.tattle.toml` policy (`tattle init`) or saving/comparing a behavior baseline (`--save-baseline` / `--baseline`).

Do not use Tattle as a sole malware sandbox for known-hostile executables. Pair it with isolated containers or VMs for adversarial binaries.

## Check & Install

First check if `tattle` is already installed:

```bash
tattle --version
```

If missing, install from the user's preferred channel (all release archives verify SHA-256 checksums):

- **macOS / Linux (Homebrew):** `brew tap DTA563/tap && brew install tattle`
- **Windows (Scoop):** `scoop bucket add dta563 https://github.com/DTA563/scoop-bucket; scoop install dta563/tattle`
- **macOS / Linux (verified installer):** `curl -fsSL https://raw.githubusercontent.com/DTA563/Tattle/main/scripts/install.sh | sh`
- **Windows (verified installer):** `irm https://raw.githubusercontent.com/DTA563/Tattle/main/scripts/install.ps1 | iex`
- **Cargo binstall:** `cargo binstall tattle`

## Recommended Agent Invocation

Always prefer `--format json` for silent commands, or `--quiet --json-out trace.json` when the traced command itself prints to stdout so child output never mixes into the JSON stream:

```bash
tattle run --format json --preset npm --strict -- npm install
```

Replace `--preset npm` with the matching ecosystem (`npm`, `pip`, `cargo`, `uv`, or `go`; repeatable for polyglot repos).

Useful flags:

- `--audit-env`: record sensitive env var exposure (`execve` envp and runtime `getenv` / `GetEnvironmentVariable` calls).
- `--scrub-env`: strip sensitive env vars matching policy before launching the child process.
- `--policy <path>`: load an explicit `.tattle.toml` (auto-discovers `./.tattle.toml` if present).
- `--save-baseline <path>`: record current flagged findings as a portable baseline (`./`, `~/`, and hostname:port keys).
- `--baseline <path>`: suppress known-good baselined findings and only fail on new ones.
- `--sarif-out <path>` / `--json-out <path>`: write artifacts to disk (`--quiet` suppresses text stdout when writing files).
- `--format sarif`: emit SARIF v2.1.0 directly to stdout.

## Reading Exit Codes & JSON Output

Exit codes:

- `0`: traced command exited `0` and either no violations occurred or `--strict` was not set.
- `1`: `--strict` found at least one flagged event (or the traced command exited `1`).
- `2`: Tattle CLI, policy parsing, or tracer setup error.

Key fields in `--format json` stdout (`schema_version: "1.0"`):

- `flagged_count`: integer count of `disposition == "flagged"` findings.
- `exit_code`: final exit code.
- `findings[]`: array of deduplicated findings with `kind` (`sensitive_file_read`, `outbound_network`, `external_file_write`, `external_file_delete`, `sensitive_env_access`), `disposition` (`allowed` | `flagged`), `target`, `detail` (hostname/protocol or env source), `process_label`, `ancestry` (root-to-child chain), `count`, and `rule` (`"baseline"` when suppressed by baseline).
- `processes`: map of PID to process metadata (`ppid`, `comm`, `argv`, `context_label`).
- `events`: raw chronological trace events.

When presenting results, always highlight flagged items first with the exact `target`, `ancestry` chain, and `detail`, and report any newly introduced findings separately from baselined entries.

## Scaffolding Policies & Baselines

```bash
# Auto-detect manifests (package.json, pyproject.toml, uv.lock, Cargo.toml, go.mod)
tattle init

# Capture known-good behavior once, then gate future runs
tattle run --preset npm --save-baseline .tattle-baseline.json -- npm install
tattle run --format json --preset npm --baseline .tattle-baseline.json --strict -- npm install
```

## Platform Caveats

- **macOS SIP:** Apple system binaries under `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, and `/System` strip `DYLD_INSERT_LIBRARIES`. Non-SIP binaries (Homebrew `node`, `python3`, `cargo`, compiled binaries) are traced normally. Use `sudo tattle run --backend fs-usage -- <cmd>` when elevated visibility is required.
- **Linux seccomp-bpf fast-path:** Enabled by default (`1.36x` overhead vs `2.71x` classic `ptrace`). Set `TATTLE_NO_SECCOMP=1` to fall back to classic `ptrace` (also inspects TLS SNI on plain `write` syscalls).
- **Windows:** Uses an unprivileged PE IAT hook DLL (`tattle_win_hook.dll`) kept alongside `tattle.exe`. Optional elevated `--backend etw` requires Admin.
- **Trust verification:** Tattle ships zero HTTP/telemetry crates (enforced in CI via `deny.toml`). Release archives include `SHA256SUMS.txt`, `tattle-sbom.cdx.json`, and GitHub SLSA build provenance (`gh attestation verify <archive> --repo DTA563/Tattle`).
