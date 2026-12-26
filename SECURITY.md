# Security Policy

## Reporting a Vulnerability

If you discover a security issue in Tattle (such as a tracing bypass, path normalization bug, memory safety issue, or policy evaluation flaw), please open a private security advisory through GitHub Security Advisories for this repository instead of filing a public issue.

Include:
- Tattle version and OS/architecture
- Minimal reproduction command or fixture
- Expected vs. actual behavior

## Safety Notice

Tattle helps surface suspicious behavior during package installs and script execution, but v0.1 operates in observe-and-report mode. Do not rely on Tattle alone as a hard security sandbox for known-malicious code; run untrusted workloads inside isolated containers or VMs.
