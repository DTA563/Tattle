use std::fmt;
use std::path::Path;

use anyhow::{Context, Result};
use clap::ValueEnum;

use crate::policy::PolicyConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, ValueEnum)]
pub enum PolicyPreset {
    Npm,
    Pip,
    Cargo,
    Uv,
    Go,
}

impl PolicyPreset {
    pub fn as_str(&self) -> &'static str {
        match self {
            PolicyPreset::Npm => "npm",
            PolicyPreset::Pip => "pip",
            PolicyPreset::Cargo => "cargo",
            PolicyPreset::Uv => "uv",
            PolicyPreset::Go => "go",
        }
    }

    pub fn apply_to(&self, cfg: &mut PolicyConfig) {
        let (hosts, write_paths, deny_read): (&[&str], &[&str], &[&str]) = match self {
            PolicyPreset::Npm => (
                &[
                    "registry.npmjs.org",
                    "*.npmjs.org",
                    "registry.yarnpkg.com",
                    "github.com",
                    "*.githubusercontent.com",
                ],
                &[
                    "~/.npm/**",
                    "~/.cache/npm/**",
                    "~/.pnpm-store/**",
                    "~/.local/share/pnpm/**",
                    "~/AppData/Local/npm-cache/**",
                    "~/AppData/Local/pnpm/**",
                    "~/AppData/Roaming/npm-cache/**",
                ],
                &["~/.npmrc", "~/.yarnrc.yml"],
            ),
            PolicyPreset::Pip => (
                &[
                    "pypi.org",
                    "files.pythonhosted.org",
                    "github.com",
                    "*.githubusercontent.com",
                ],
                &[
                    "~/.cache/pip/**",
                    "~/AppData/Local/pip/**",
                    "~/Library/Caches/pip/**",
                ],
                &["~/.pypirc", "~/.netrc"],
            ),
            PolicyPreset::Uv => (
                &[
                    "pypi.org",
                    "files.pythonhosted.org",
                    "github.com",
                    "*.githubusercontent.com",
                    "astral.sh",
                    "*.astral.sh",
                ],
                &[
                    "~/.cache/uv/**",
                    "~/.local/share/uv/**",
                    "~/AppData/Local/uv/**",
                    "~/Library/Caches/uv/**",
                ],
                &["~/.pypirc", "~/.netrc"],
            ),
            PolicyPreset::Cargo => (
                &[
                    "crates.io",
                    "static.crates.io",
                    "index.crates.io",
                    "github.com",
                    "*.githubusercontent.com",
                ],
                &[
                    "~/.cargo/registry/**",
                    "~/.cargo/git/**",
                    "~/.cargo/.package-cache",
                    "~/.rustup/tmp/**",
                ],
                &["~/.cargo/credentials", "~/.cargo/credentials.toml"],
            ),
            PolicyPreset::Go => (
                &[
                    "proxy.golang.org",
                    "sum.golang.org",
                    "storage.googleapis.com",
                    "github.com",
                    "*.githubusercontent.com",
                ],
                &[
                    "~/go/pkg/mod/**",
                    "~/.cache/go-build/**",
                    "~/AppData/Local/go-build/**",
                    "~/Library/Caches/go-build/**",
                ],
                &["~/.netrc"],
            ),
        };

        for host in hosts {
            push_unique(&mut cfg.network.allowed_hosts, host);
        }
        for path in write_paths {
            push_unique(&mut cfg.workspace.allowed_write_paths, path);
        }
        for path in deny_read {
            push_unique(&mut cfg.sensitive_paths.deny_read, path);
        }
    }
}

impl fmt::Display for PolicyPreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn push_unique(target: &mut Vec<String>, item: &str) {
    if !target.iter().any(|existing| existing == item) {
        target.push(item.to_string());
    }
}

/// Inspect `dir` for ecosystem lockfiles and manifests and return matching presets
/// in deterministic order without duplicates.
pub fn detect_presets(dir: &Path) -> Vec<PolicyPreset> {
    let mut presets = Vec::new();
    let has_any = |names: &[&str]| names.iter().any(|name| dir.join(name).is_file());

    if has_any(&[
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
    ]) {
        presets.push(PolicyPreset::Npm);
    }
    if has_any(&["uv.lock"]) {
        presets.push(PolicyPreset::Uv);
    }
    if has_any(&["pyproject.toml", "requirements.txt", "Pipfile"]) {
        presets.push(PolicyPreset::Pip);
    }
    if has_any(&["Cargo.toml"]) {
        presets.push(PolicyPreset::Cargo);
    }
    if has_any(&["go.mod"]) {
        presets.push(PolicyPreset::Go);
    }

    presets
}

pub fn build_policy_config_with_presets(
    mut base: PolicyConfig,
    presets: &[PolicyPreset],
) -> PolicyConfig {
    for preset in presets {
        preset.apply_to(&mut base);
    }
    base
}

pub fn render_init_toml(presets: &[PolicyPreset]) -> Result<String> {
    let cfg = build_policy_config_with_presets(PolicyConfig::default(), presets);
    let body = toml::to_string_pretty(&cfg).context("failed to serialize .tattle.toml")?;
    let header = if presets.is_empty() {
        "# Generated by `tattle init` (default policy)\n\n".to_string()
    } else {
        let names: Vec<&str> = presets.iter().map(PolicyPreset::as_str).collect();
        format!(
            "# Generated by `tattle init` (presets: {})\n\n",
            names.join(", ")
        )
    };
    Ok(format!("{header}{body}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Policy;

    #[test]
    fn detects_multiple_ecosystems_in_deterministic_order() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        std::fs::write(dir.path().join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();
        std::fs::write(dir.path().join("package.json"), "{}").unwrap();
        std::fs::write(dir.path().join("pnpm-lock.yaml"), "").unwrap();
        std::fs::write(dir.path().join("uv.lock"), "").unwrap();
        std::fs::write(dir.path().join("pyproject.toml"), "").unwrap();
        std::fs::write(dir.path().join("go.mod"), "module example.com/x\n").unwrap();

        let detected = detect_presets(dir.path());
        assert_eq!(
            detected,
            vec![
                PolicyPreset::Npm,
                PolicyPreset::Uv,
                PolicyPreset::Pip,
                PolicyPreset::Cargo,
                PolicyPreset::Go,
            ]
        );
    }

    #[test]
    fn applies_presets_without_duplicates_and_round_trips_toml() {
        let toml_str = render_init_toml(&[PolicyPreset::Npm, PolicyPreset::Npm, PolicyPreset::Go])
            .expect("render init toml");
        assert!(toml_str.contains("presets: npm, npm, go"));

        let parsed: PolicyConfig = toml::from_str(&toml_str).expect("parse rendered toml");
        let npm_count = parsed
            .network
            .allowed_hosts
            .iter()
            .filter(|h| h.as_str() == "registry.npmjs.org")
            .count();
        assert_eq!(npm_count, 1);
        assert!(parsed
            .network
            .allowed_hosts
            .contains(&"proxy.golang.org".to_string()));
        assert!(parsed
            .workspace
            .allowed_write_paths
            .contains(&"~/.npm/**".to_string()));
        assert!(parsed
            .sensitive_paths
            .deny_read
            .contains(&"~/.yarnrc.yml".to_string()));

        Policy::from_config(parsed).expect("rendered config must compile into Policy");
    }

    #[test]
    fn render_init_toml_handles_empty_preset_list() {
        let toml_str = render_init_toml(&[]).expect("render default init toml");
        assert!(toml_str.contains("default policy"));
        let parsed: PolicyConfig = toml::from_str(&toml_str).expect("parse rendered toml");
        Policy::from_config(parsed).expect("default config compiles");
    }
}
