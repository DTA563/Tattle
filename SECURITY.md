# Security Policy

## Reporting a Vulnerability

If you discover a security issue in Tattle (such as a tracing bypass, path normalization bug, memory safety issue, or policy evaluation flaw), please open a private security advisory through GitHub Security Advisories for this repository instead of filing a public issue.

Include:
- Tattle version and OS/architecture
- Minimal reproduction command or fixture
- Expected vs. actual behavior

## Supply-Chain & Trust Guarantees

Because Tattle uses OS tracing mechanisms (`ptrace`, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, and Windows PE IAT hooking), trust is designed to be verifiable rather than assumed:

- **Zero telemetry and zero network client crates:** Tattle never phones home or sends analytics. [deny.toml](deny.toml) bans HTTP and network client crates (`reqwest`, `hyper`, `ureq`, `tokio-tungstenite`, `curl`, `isahc`, `attohttpc`, `surf`, `awc`, `hreq`, `minreq`) and enforces RustSec advisories and approved OSI licenses on every pull request and push to `main` in the `Supply-chain audit (cargo-deny)` CI job.
- **Verifiable SLSA build provenance:** Starting with `v0.6.0`, every release archive and SBOM is attested by GitHub Actions using `actions/attest-build-provenance`. Verify downloads with:
  ```bash
  gh attestation verify tattle-v0.6.0-<target>.tar.gz --repo DTA563/Tattle
  ```
- **CycloneDX SBOM & SHA-256 checksums:** Every release ships `tattle-sbom.cdx.json` and `SHA256SUMS.txt`. Both `scripts/install.sh` and `scripts/install.ps1` verify SHA-256 checksums before extracting binaries.
- **Code signing status:** Release binaries are not yet Authenticode- or Apple Developer-signed. Checksums and SLSA provenance let you verify integrity against this repository until code signing is enabled.

## Safety Notice

Tattle monitors file access, process spawns, environment variable access, and outbound network connections during package installs and script execution, and supports real-time denial via `--interactive` (`EACCES` / `ECONNREFUSED`). It is a lightweight runtime behavior monitor, not a hard kernel sandbox for known-malicious executables. Always run adversarial or untrusted binaries inside isolated containers or VMs.
