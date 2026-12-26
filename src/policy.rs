use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};

use crate::events::{Disposition, EvaluatedFinding, FindingKind, TraceEvent, TraceSummary};
use crate::normalizer::{
    deduplicate_findings, is_system_noise_read, normalize_lexical_path, path_to_slash_string,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WorkspacePolicy {
    pub allow_write_inside_cwd: bool,
    pub allow_temp_dir: bool,
}

impl Default for WorkspacePolicy {
    fn default() -> Self {
        Self {
            allow_write_inside_cwd: true,
            allow_temp_dir: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SensitivePathsPolicy {
    pub deny_read: Vec<String>,
}

impl Default for SensitivePathsPolicy {
    fn default() -> Self {
        Self {
            deny_read: vec![
                "**/.env".to_string(),
                "**/.env.*".to_string(),
                "~/.ssh/**".to_string(),
                "~/.aws/**".to_string(),
                "~/.npmrc".to_string(),
                "~/.pypirc".to_string(),
                "~/.netrc".to_string(),
            ],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkPolicy {
    pub allowed_hosts: Vec<String>,
    pub allow_loopback: bool,
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            allowed_hosts: vec![
                "registry.npmjs.org".to_string(),
                "pypi.org".to_string(),
                "files.pythonhosted.org".to_string(),
                "github.com".to_string(),
            ],
            allow_loopback: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct PolicyConfig {
    pub workspace: WorkspacePolicy,
    pub sensitive_paths: SensitivePathsPolicy,
    pub network: NetworkPolicy,
}

#[derive(Debug, Clone)]
pub struct Policy {
    pub config: PolicyConfig,
    deny_read_set: GlobSet,
    deny_read_patterns: Vec<String>,
    home_dir: Option<PathBuf>,
}

impl Policy {
    pub fn default_policy() -> Result<Self> {
        Self::from_config(PolicyConfig::default())
    }

    pub fn from_config(config: PolicyConfig) -> Result<Self> {
        let home_dir = dirs::home_dir();
        let mut builder = GlobSetBuilder::new();
        let mut expanded_patterns = Vec::with_capacity(config.sensitive_paths.deny_read.len());

        for pattern in &config.sensitive_paths.deny_read {
            let expanded = expand_tilde(pattern, home_dir.as_deref());
            let glob = Glob::new(&expanded)
                .with_context(|| format!("invalid sensitive_paths.deny_read glob: {pattern}"))?;
            builder.add(glob);
            expanded_patterns.push(pattern.clone());
        }

        let deny_read_set = builder
            .build()
            .context("failed to compile sensitive path glob set")?;

        Ok(Self {
            config,
            deny_read_set,
            deny_read_patterns: expanded_patterns,
            home_dir,
        })
    }

    pub fn load_from_path(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read policy file {}", path.display()))?;
        let config: PolicyConfig = toml::from_str(&raw)
            .with_context(|| format!("failed to parse TOML policy file {}", path.display()))?;
        Self::from_config(config)
    }

    pub fn match_deny_read(&self, normalized_slash: &str) -> Option<&str> {
        let matches = self.deny_read_set.matches(normalized_slash);
        matches
            .first()
            .and_then(|&idx| self.deny_read_patterns.get(idx).map(String::as_str))
    }

    fn is_inside_dir(path: &str, dir: &Path) -> bool {
        let dir_slash = path_to_slash_string(dir);
        if path == dir_slash {
            return true;
        }
        let prefix = if dir_slash.ends_with('/') {
            dir_slash
        } else {
            format!("{dir_slash}/")
        };
        path.starts_with(&prefix)
    }

    fn is_allowed_write(&self, normalized_slash: &str, cwd: &Path) -> bool {
        if self.config.workspace.allow_write_inside_cwd
            && Self::is_inside_dir(normalized_slash, cwd)
        {
            return true;
        }

        if self.config.workspace.allow_temp_dir {
            let sys_tmp = normalize_lexical_path(cwd, &std::env::temp_dir());
            if Self::is_inside_dir(normalized_slash, &sys_tmp) {
                return true;
            }
            if normalized_slash == "/tmp"
                || normalized_slash.starts_with("/tmp/")
                || normalized_slash == "/var/tmp"
                || normalized_slash.starts_with("/var/tmp/")
            {
                return true;
            }
        }

        false
    }

    fn is_allowed_host(&self, ip: IpAddr, hostname: Option<&str>) -> bool {
        if self.config.network.allow_loopback && ip.is_loopback() {
            return true;
        }

        if let Some(host) = hostname {
            let host_lc = host.trim_end_matches('.').to_ascii_lowercase();
            for allowed in &self.config.network.allowed_hosts {
                let pat = allowed.trim_end_matches('.').to_ascii_lowercase();
                if host_lc == pat {
                    return true;
                }
            }
        }

        false
    }

    pub fn home_dir(&self) -> Option<&Path> {
        self.home_dir.as_deref()
    }

    /// Evaluate all events in a `TraceSummary` and return deduplicated findings.
    pub fn evaluate(&self, summary: &TraceSummary, cwd: &Path) -> Vec<EvaluatedFinding> {
        let cwd_norm = normalize_lexical_path(Path::new("."), cwd);
        let mut findings = Vec::new();

        for recorded in &summary.events {
            let pid = recorded.event.pid();
            let process_label = summary
                .processes
                .get(&pid)
                .map(|p| p.display_label())
                .unwrap_or_else(|| format!("pid:{pid}"));

            match &recorded.event {
                TraceEvent::FileRead {
                    path, succeeded, ..
                } => {
                    let norm = normalize_lexical_path(&cwd_norm, path);
                    let slash = path_to_slash_string(&norm);

                    // Always check deny_read BEFORE system noise filters and even on ENOENT/EACCES.
                    if let Some(rule) = self.match_deny_read(&slash) {
                        let detail = if *succeeded {
                            None
                        } else {
                            Some("attempted read".to_string())
                        };
                        findings.push(EvaluatedFinding {
                            kind: FindingKind::SensitiveFileRead,
                            disposition: Disposition::Flagged,
                            target: slash,
                            detail,
                            process_label,
                            pid,
                            count: 1,
                            rule: Some(rule.to_string()),
                        });
                    } else if !*succeeded || is_system_noise_read(&norm) {
                        continue;
                    }
                }
                TraceEvent::FileWrite {
                    path,
                    succeeded: true,
                    ..
                } => {
                    let norm = normalize_lexical_path(&cwd_norm, path);
                    let slash = path_to_slash_string(&norm);
                    if !self.is_allowed_write(&slash, &cwd_norm) {
                        findings.push(EvaluatedFinding {
                            kind: FindingKind::ExternalFileWrite,
                            disposition: Disposition::Flagged,
                            target: slash,
                            detail: None,
                            process_label,
                            pid,
                            count: 1,
                            rule: Some("workspace.allow_write_inside_cwd".to_string()),
                        });
                    }
                }
                TraceEvent::FileDelete {
                    path,
                    succeeded: true,
                    ..
                } => {
                    let norm = normalize_lexical_path(&cwd_norm, path);
                    let slash = path_to_slash_string(&norm);
                    if !self.is_allowed_write(&slash, &cwd_norm) {
                        findings.push(EvaluatedFinding {
                            kind: FindingKind::ExternalFileDelete,
                            disposition: Disposition::Flagged,
                            target: slash,
                            detail: None,
                            process_label,
                            pid,
                            count: 1,
                            rule: Some("workspace.allow_write_inside_cwd".to_string()),
                        });
                    }
                }
                TraceEvent::NetConnect {
                    ip,
                    port,
                    proto,
                    hostname,
                    ..
                } => {
                    let allowed = self.is_allowed_host(*ip, hostname.as_deref());
                    let detail = match hostname {
                        Some(h) => format!("{h} ({proto})"),
                        None => format!("unknown host ({proto})"),
                    };
                    findings.push(EvaluatedFinding {
                        kind: FindingKind::OutboundNetwork,
                        disposition: if allowed {
                            Disposition::Allowed
                        } else {
                            Disposition::Flagged
                        },
                        target: format!("{ip}:{port}"),
                        detail: Some(detail),
                        process_label,
                        pid,
                        count: 1,
                        rule: if allowed {
                            Some("network.allowed_hosts".to_string())
                        } else {
                            None
                        },
                    });
                }
                TraceEvent::EnvAccess { key, source, .. } => {
                    findings.push(EvaluatedFinding {
                        kind: FindingKind::SensitiveEnvAccess,
                        disposition: Disposition::Flagged,
                        target: key.clone(),
                        detail: Some(format!("{source:?}")),
                        process_label,
                        pid,
                        count: 1,
                        rule: None,
                    });
                }
                _ => {}
            }
        }

        deduplicate_findings(findings)
    }
}

fn expand_tilde(pattern: &str, home_dir: Option<&Path>) -> String {
    let normalized = pattern.replace('\\', "/");
    if let Some(rest) = normalized.strip_prefix("~/") {
        if let Some(home) = home_dir {
            let home_slash = path_to_slash_string(home);
            return format!("{home_slash}/{rest}");
        }
    }
    normalized
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_matches_env_and_ssh() {
        let policy = Policy::default_policy().unwrap();
        assert!(policy.match_deny_read("/home/dave/app/.env").is_some());
        assert!(policy.match_deny_read("/home/dave/app/.env.test").is_some());
        assert!(policy
            .match_deny_read("/home/dave/app/.env.production")
            .is_some());
        if let Some(home) = policy.home_dir() {
            let ssh = format!("{}/.ssh/id_rsa", path_to_slash_string(home));
            assert!(policy.match_deny_read(&ssh).is_some());
        }
    }
}
