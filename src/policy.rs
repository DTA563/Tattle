use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::events::{Disposition, EvaluatedFinding, FindingKind, TraceEvent, TraceSummary};
use crate::normalizer::{
    deduplicate_findings, is_benign_device_write, is_system_noise_read, normalize_lexical_path,
    path_to_slash_string,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WorkspacePolicy {
    pub allow_write_inside_cwd: bool,
    pub allow_temp_dir: bool,
    pub allowed_write_paths: Vec<String>,
}

impl Default for WorkspacePolicy {
    fn default() -> Self {
        Self {
            allow_write_inside_cwd: true,
            allow_temp_dir: true,
            allowed_write_paths: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SensitivePathsPolicy {
    pub deny_read: Vec<String>,
    pub allow_read: Vec<String>,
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
            allow_read: vec![
                "**/.env.example".to_string(),
                "**/.env.sample".to_string(),
                "**/.env.template".to_string(),
            ],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkPolicy {
    pub allowed_hosts: Vec<String>,
    pub allowed_cidrs: Vec<String>,
    pub allow_loopback: bool,
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            allowed_hosts: vec![
                "registry.npmjs.org".to_string(),
                "*.npmjs.org".to_string(),
                "pypi.org".to_string(),
                "files.pythonhosted.org".to_string(),
                "crates.io".to_string(),
                "static.crates.io".to_string(),
                "index.crates.io".to_string(),
                "github.com".to_string(),
            ],
            allowed_cidrs: Vec::new(),
            allow_loopback: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ProcessesPolicy {
    pub ignore_executables: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct EnvPolicy {
    pub sensitive_keys: Vec<String>,
    pub allow_inherit: Vec<String>,
}

impl Default for EnvPolicy {
    fn default() -> Self {
        Self {
            sensitive_keys: vec![
                "*_SECRET*".to_string(),
                "*_TOKEN*".to_string(),
                "*_API_KEY*".to_string(),
                "AWS_*".to_string(),
                "NPM_TOKEN".to_string(),
                "GITHUB_TOKEN".to_string(),
            ],
            allow_inherit: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct PolicyConfig {
    pub workspace: WorkspacePolicy,
    pub sensitive_paths: SensitivePathsPolicy,
    pub network: NetworkPolicy,
    pub processes: ProcessesPolicy,
    pub env: EnvPolicy,
}

#[derive(Debug, Clone)]
pub struct Policy {
    pub config: PolicyConfig,
    deny_read_set: GlobSet,
    deny_read_patterns: Vec<String>,
    allow_read_set: GlobSet,
    allowed_write_set: GlobSet,
    ignore_exec_set: GlobSet,
    env_sensitive_set: GlobSet,
    env_allow_inherit_set: GlobSet,
    allowed_cidrs: Vec<IpNet>,
    home_dir: Option<PathBuf>,
}

impl Policy {
    pub fn default_policy() -> Result<Self> {
        Self::from_config(PolicyConfig::default())
    }

    pub fn from_config(config: PolicyConfig) -> Result<Self> {
        Self::from_config_with_cwd(config, None)
    }

    pub fn from_config_with_cwd(config: PolicyConfig, cwd: Option<&Path>) -> Result<Self> {
        let home_dir = dirs::home_dir();

        let (deny_read_set, deny_read_patterns) = build_globset(
            &config.sensitive_paths.deny_read,
            home_dir.as_deref(),
            cwd,
            "sensitive_paths.deny_read",
        )?;
        let (allow_read_set, _) = build_globset(
            &config.sensitive_paths.allow_read,
            home_dir.as_deref(),
            cwd,
            "sensitive_paths.allow_read",
        )?;
        let (allowed_write_set, _) = build_globset(
            &config.workspace.allowed_write_paths,
            home_dir.as_deref(),
            cwd,
            "workspace.allowed_write_paths",
        )?;
        let (ignore_exec_set, _) = build_globset(
            &config.processes.ignore_executables,
            home_dir.as_deref(),
            cwd,
            "processes.ignore_executables",
        )?;
        let env_sensitive_set =
            build_case_insensitive_globset(&config.env.sensitive_keys, "env.sensitive_keys")?;
        let env_allow_inherit_set =
            build_case_insensitive_globset(&config.env.allow_inherit, "env.allow_inherit")?;

        let mut allowed_cidrs = Vec::with_capacity(config.network.allowed_cidrs.len());
        for raw in &config.network.allowed_cidrs {
            let parsed: IpNet = raw
                .parse()
                .with_context(|| format!("invalid network.allowed_cidrs entry: {raw}"))?;
            allowed_cidrs.push(parsed);
        }

        Ok(Self {
            config,
            deny_read_set,
            deny_read_patterns,
            allow_read_set,
            allowed_write_set,
            ignore_exec_set,
            env_sensitive_set,
            env_allow_inherit_set,
            allowed_cidrs,
            home_dir,
        })
    }

    pub fn load_from_path(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read policy file {}", path.display()))?;
        let config: PolicyConfig = toml::from_str(&raw)
            .with_context(|| format!("failed to parse TOML policy file {}", path.display()))?;
        let base_dir = path.parent().filter(|p| !p.as_os_str().is_empty());
        Self::from_config_with_cwd(config, base_dir)
    }

    /// Load an explicit policy path, auto-discover `<cwd>/.tattle.toml`, or fall back to defaults.
    pub fn load_or_default(explicit: Option<&Path>, cwd: &Path) -> Result<Self> {
        Self::load_with_presets(explicit, cwd, &[])
    }

    /// Load policy from explicit path, `<cwd>/.tattle.toml`, or defaults, then layer presets.
    pub fn load_with_presets(
        explicit: Option<&Path>,
        cwd: &Path,
        presets: &[crate::presets::PolicyPreset],
    ) -> Result<Self> {
        let (mut config, base_dir) = if let Some(path) = explicit {
            let raw = std::fs::read_to_string(path)
                .with_context(|| format!("failed to read policy file {}", path.display()))?;
            let cfg: PolicyConfig = toml::from_str(&raw)
                .with_context(|| format!("failed to parse TOML policy file {}", path.display()))?;
            let base = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(Path::to_path_buf);
            (cfg, base)
        } else {
            let discovered = cwd.join(".tattle.toml");
            if discovered.is_file() {
                let raw = std::fs::read_to_string(&discovered).with_context(|| {
                    format!("failed to read policy file {}", discovered.display())
                })?;
                let cfg: PolicyConfig = toml::from_str(&raw).with_context(|| {
                    format!("failed to parse TOML policy file {}", discovered.display())
                })?;
                let base = discovered
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(Path::to_path_buf);
                (cfg, base)
            } else {
                (PolicyConfig::default(), None)
            }
        };

        if !presets.is_empty() {
            config = crate::presets::build_policy_config_with_presets(config, presets);
        }

        Self::from_config_with_cwd(config, base_dir.as_deref())
    }

    pub fn match_deny_read(&self, normalized_slash: &str) -> Option<&str> {
        // Explicit allow_read exceptions always take precedence over deny_read.
        if self.allow_read_set.is_match(normalized_slash) {
            return None;
        }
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

        self.allowed_write_set.is_match(normalized_slash)
    }

    fn is_allowed_host(&self, ip: IpAddr, hostname: Option<&str>) -> bool {
        if self.config.network.allow_loopback && ip.is_loopback() {
            return true;
        }

        if self.allowed_cidrs.iter().any(|cidr| cidr.contains(&ip)) {
            return true;
        }

        if let Some(host) = hostname {
            let host_lc = host.trim_end_matches('.').to_ascii_lowercase();
            for allowed in &self.config.network.allowed_hosts {
                if host_matches_pattern(&host_lc, allowed) {
                    return true;
                }
            }
        }

        false
    }

    fn is_ignored_process(&self, comm: &str, argv0: Option<&str>) -> bool {
        if self.ignore_exec_set.is_empty() {
            return false;
        }
        if self.ignore_exec_set.is_match(comm) {
            return true;
        }
        if let Some(arg) = argv0 {
            let slash = arg.replace('\\', "/");
            if self.ignore_exec_set.is_match(&slash) {
                return true;
            }
        }
        false
    }

    pub fn is_sensitive_env_key(&self, key: &str) -> bool {
        if crate::env_audit::is_internal_tattle_key(key) {
            return false;
        }
        if self.env_allow_inherit_set.is_match(key) {
            return false;
        }
        self.env_sensitive_set.is_match(key)
    }

    pub fn home_dir(&self) -> Option<&Path> {
        self.home_dir.as_deref()
    }

    /// Synchronously evaluate a single live event against policy rules.
    pub fn evaluate_single_event(
        &self,
        event: &TraceEvent,
        cwd: &Path,
    ) -> Option<EvaluatedFinding> {
        let cwd_norm = normalize_lexical_path(Path::new("."), cwd);
        let process_label = format!("pid:{}", event.pid());
        self.evaluate_event_with_label(event, &cwd_norm, process_label)
    }

    fn evaluate_event_with_label(
        &self,
        event: &TraceEvent,
        cwd_norm: &Path,
        process_label: String,
    ) -> Option<EvaluatedFinding> {
        let pid = event.pid();
        match event {
            TraceEvent::FileRead {
                path, succeeded, ..
            } => {
                let norm = normalize_lexical_path(cwd_norm, path);
                let slash = path_to_slash_string(&norm);

                // Always check deny_read (with allow_read override) BEFORE noise filters
                // and even when the syscall failed with ENOENT/EACCES.
                if let Some(rule) = self.match_deny_read(&slash) {
                    let detail = if *succeeded {
                        None
                    } else {
                        Some("attempted read".to_string())
                    };
                    Some(EvaluatedFinding {
                        kind: FindingKind::SensitiveFileRead,
                        disposition: Disposition::Flagged,
                        target: slash,
                        detail,
                        process_label,
                        pid,
                        count: 1,
                        rule: Some(rule.to_string()),
                        ancestry: Vec::new(),
                    })
                } else {
                    let _ = is_system_noise_read(&norm);
                    None
                }
            }
            TraceEvent::FileWrite {
                path,
                succeeded: true,
                ..
            } => {
                let norm = normalize_lexical_path(cwd_norm, path);
                if is_benign_device_write(&norm) {
                    return None;
                }
                let slash = path_to_slash_string(&norm);
                if !self.is_allowed_write(&slash, cwd_norm) {
                    Some(EvaluatedFinding {
                        kind: FindingKind::ExternalFileWrite,
                        disposition: Disposition::Flagged,
                        target: slash,
                        detail: None,
                        process_label,
                        pid,
                        count: 1,
                        rule: Some("workspace.allow_write_inside_cwd".to_string()),
                        ancestry: Vec::new(),
                    })
                } else {
                    None
                }
            }
            TraceEvent::FileDelete {
                path,
                succeeded: true,
                ..
            } => {
                let norm = normalize_lexical_path(cwd_norm, path);
                let slash = path_to_slash_string(&norm);
                if !self.is_allowed_write(&slash, cwd_norm) {
                    Some(EvaluatedFinding {
                        kind: FindingKind::ExternalFileDelete,
                        disposition: Disposition::Flagged,
                        target: slash,
                        detail: None,
                        process_label,
                        pid,
                        count: 1,
                        rule: Some("workspace.allow_write_inside_cwd".to_string()),
                        ancestry: Vec::new(),
                    })
                } else {
                    None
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
                Some(EvaluatedFinding {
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
                    ancestry: Vec::new(),
                })
            }
            TraceEvent::EnvAccess { key, source, .. } => {
                if !self.is_sensitive_env_key(key) {
                    return None;
                }
                Some(EvaluatedFinding {
                    kind: FindingKind::SensitiveEnvAccess,
                    disposition: Disposition::Flagged,
                    target: key.clone(),
                    detail: Some(format!("{source:?}")),
                    process_label,
                    pid,
                    count: 1,
                    rule: Some("env.sensitive_keys".to_string()),
                    ancestry: Vec::new(),
                })
            }
            _ => None,
        }
    }

    /// Evaluate all events in a `TraceSummary` and return deduplicated findings.
    pub fn evaluate(&self, summary: &TraceSummary, cwd: &Path) -> Vec<EvaluatedFinding> {
        let cwd_norm = normalize_lexical_path(Path::new("."), cwd);
        let mut findings = Vec::new();

        for recorded in &summary.events {
            let pid = recorded.event.pid();
            let proc_info = summary.processes.get(&pid);
            if let Some(info) = proc_info {
                if self.is_ignored_process(&info.comm, info.argv.first().map(String::as_str)) {
                    continue;
                }
            }
            let process_label = proc_info
                .map(|p| p.display_label())
                .unwrap_or_else(|| format!("pid:{pid}"));

            if let Some(mut finding) =
                self.evaluate_event_with_label(&recorded.event, &cwd_norm, process_label)
            {
                finding.ancestry = summary.process_ancestry(pid);
                findings.push(finding);
            }
        }

        deduplicate_findings(findings)
    }
}

fn build_case_insensitive_globset(patterns: &[String], field_name: &str) -> Result<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let glob = GlobBuilder::new(pattern)
            .case_insensitive(true)
            .build()
            .with_context(|| format!("invalid {field_name} glob: {pattern}"))?;
        builder.add(glob);
    }
    builder
        .build()
        .with_context(|| format!("failed to compile {field_name} glob set"))
}

fn build_globset(
    patterns: &[String],
    home_dir: Option<&Path>,
    cwd: Option<&Path>,
    field_name: &str,
) -> Result<(GlobSet, Vec<String>)> {
    let mut builder = GlobSetBuilder::new();
    let mut originals = Vec::with_capacity(patterns.len());
    for pattern in patterns {
        let expanded = expand_pattern(pattern, home_dir, cwd);
        let glob = Glob::new(&expanded)
            .with_context(|| format!("invalid {field_name} glob: {pattern}"))?;
        builder.add(glob);
        originals.push(pattern.clone());
    }
    let set = builder
        .build()
        .with_context(|| format!("failed to compile {field_name} glob set"))?;
    Ok((set, originals))
}

fn expand_pattern(pattern: &str, home_dir: Option<&Path>, cwd: Option<&Path>) -> String {
    let normalized = pattern.replace('\\', "/");
    if let Some(rest) = normalized.strip_prefix("~/") {
        if let Some(home) = home_dir {
            let home_slash = path_to_slash_string(home);
            return format!("{home_slash}/{rest}");
        }
    }
    if let Some(rest) = normalized.strip_prefix("./") {
        if let Some(dir) = cwd {
            let dir_slash = path_to_slash_string(dir);
            return format!("{dir_slash}/{rest}");
        }
    }
    normalized
}

/// Match an already-lowercased hostname against an exact host or `*.domain` wildcard.
pub fn host_matches_pattern(host_lc: &str, pattern: &str) -> bool {
    let pat = pattern.trim_end_matches('.').to_ascii_lowercase();
    if let Some(suffix) = pat.strip_prefix("*.") {
        host_lc.len() > suffix.len()
            && host_lc.ends_with(suffix)
            && host_lc.as_bytes()[host_lc.len() - suffix.len() - 1] == b'.'
    } else {
        host_lc == pat
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn default_policy_matches_env_and_ssh_and_allows_env_example() {
        let policy = Policy::default_policy().unwrap();
        assert!(policy.match_deny_read("/home/dave/app/.env").is_some());
        assert!(policy.match_deny_read("/home/dave/app/.env.test").is_some());
        assert!(policy
            .match_deny_read("/home/dave/app/.env.production")
            .is_some());
        assert!(policy
            .match_deny_read("/home/dave/app/.env.example")
            .is_none());
        assert!(policy
            .match_deny_read("/home/dave/app/.env.sample")
            .is_none());
        if let Some(home) = policy.home_dir() {
            let ssh = format!("{}/.ssh/id_rsa", path_to_slash_string(home));
            assert!(policy.match_deny_read(&ssh).is_some());
        }
    }

    #[test]
    fn wildcard_host_matching_rejects_suffix_spoofing() {
        assert!(host_matches_pattern("registry.npmjs.org", "*.npmjs.org"));
        assert!(host_matches_pattern("a.b.npmjs.org", "*.npmjs.org"));
        assert!(!host_matches_pattern("npmjs.org", "*.npmjs.org"));
        assert!(!host_matches_pattern("evilnpmjs.org", "*.npmjs.org"));
        assert!(host_matches_pattern("github.com", "github.com"));
    }

    #[test]
    fn loads_full_toml_policy_with_cidrs_and_process_ignores() {
        let dir = tempfile::TempDir::new().unwrap();
        let policy_path = dir.path().join(".tattle.toml");
        std::fs::write(
            &policy_path,
            r#"
[workspace]
allow_write_inside_cwd = true
allow_temp_dir = false
allowed_write_paths = ["/opt/cache/**"]

[sensitive_paths]
deny_read = ["**/*.pem"]
allow_read = ["**/public.pem"]

[network]
allowed_hosts = ["*.npmjs.org", "github.com"]
allowed_cidrs = ["10.0.0.0/8"]
allow_loopback = false

[processes]
ignore_executables = ["trusted-helper"]

[env]
sensitive_keys = ["MY_SECRET_*"]
"#,
        )
        .unwrap();

        let policy = Policy::load_or_default(None, dir.path()).unwrap();
        assert!(policy.match_deny_read("/app/private.pem").is_some());
        assert!(policy.match_deny_read("/app/public.pem").is_none());
        assert!(policy.is_allowed_write("/opt/cache/item.bin", dir.path()));
        assert!(!policy.is_allowed_write("/etc/hosts", dir.path()));
        assert!(policy.is_allowed_host(IpAddr::V4(Ipv4Addr::new(10, 42, 0, 9)), None));
        assert!(!policy.is_allowed_host(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), None));
        assert!(policy.is_allowed_host(
            IpAddr::V4(Ipv4Addr::new(104, 16, 25, 34)),
            Some("registry.npmjs.org")
        ));
        assert!(policy.is_ignored_process("trusted-helper", None));
    }

    #[test]
    fn rejects_invalid_cidr_in_policy() {
        let mut cfg = PolicyConfig::default();
        cfg.network.allowed_cidrs.push("not-a-cidr".to_string());
        assert!(Policy::from_config(cfg).is_err());
    }

    #[test]
    fn env_key_matching_is_case_insensitive_and_respects_allow_inherit_and_internal_keys() {
        let mut cfg = PolicyConfig::default();
        cfg.env.allow_inherit.push("aws_region".to_string());
        cfg.env.allow_inherit.push("PUBLIC_*_TOKEN".to_string());
        let policy = Policy::from_config(cfg).unwrap();

        assert!(policy.is_sensitive_env_key("AWS_SECRET_ACCESS_KEY"));
        assert!(policy.is_sensitive_env_key("aws_secret_access_key"));
        assert!(policy.is_sensitive_env_key("my_api_key"));
        assert!(policy.is_sensitive_env_key("GITHUB_TOKEN"));
        assert!(!policy.is_sensitive_env_key("AWS_REGION"));
        assert!(!policy.is_sensitive_env_key("public_demo_token"));
        assert!(!policy.is_sensitive_env_key("TATTLE_SECRET_TOKEN"));
        assert!(!policy.is_sensitive_env_key("TATTLE_ENV_PIPE_FD"));
        assert!(!policy.is_sensitive_env_key("HOME"));
    }

    #[test]
    fn evaluate_and_evaluate_single_event_filter_env_access() {
        use crate::events::{EnvAccessSource, RecordedEvent};
        use std::collections::BTreeMap;

        let policy = Policy::default_policy().unwrap();
        let cwd = Path::new("/tmp/proj");

        let benign_env = TraceEvent::EnvAccess {
            pid: 42,
            key: "PATH".to_string(),
            source: EnvAccessSource::GetenvCall,
        };
        let sensitive_env = TraceEvent::EnvAccess {
            pid: 42,
            key: "AWS_SECRET_ACCESS_KEY".to_string(),
            source: EnvAccessSource::ExecEnv,
        };

        assert!(policy.evaluate_single_event(&benign_env, cwd).is_none());
        let single = policy
            .evaluate_single_event(&sensitive_env, cwd)
            .expect("expected finding for sensitive env key");
        assert_eq!(single.kind, FindingKind::SensitiveEnvAccess);
        assert_eq!(single.disposition, Disposition::Flagged);
        assert_eq!(single.target, "AWS_SECRET_ACCESS_KEY");
        assert_eq!(single.rule.as_deref(), Some("env.sensitive_keys"));

        let summary = TraceSummary {
            root_pid: 42,
            command: vec!["python3".to_string()],
            child_process_count: 0,
            exit_code: 0,
            events: vec![
                RecordedEvent {
                    seq: 0,
                    timestamp_ms: 0,
                    event: benign_env,
                },
                RecordedEvent {
                    seq: 1,
                    timestamp_ms: 1,
                    event: sensitive_env,
                },
            ],
            processes: BTreeMap::new(),
        };
        let findings = policy.evaluate(&summary, cwd);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].target, "AWS_SECRET_ACCESS_KEY");
        assert_eq!(findings[0].rule.as_deref(), Some("env.sensitive_keys"));
    }
}
