//! Interactive terminal gating for flagged operations.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};

use crate::events::{Disposition, EvaluatedFinding, FindingKind, TraceEvent};
use crate::policy::{Policy, PolicyConfig};
use crate::tracer::{DecisionHook, TraceAction};

const DEFAULT_ENV_VAR: &str = "TATTLE_INTERACTIVE_DEFAULT";

#[derive(Debug, PartialEq, Eq)]
enum NetworkAllowEntry {
    Host(String),
    Cidr(String),
}

/// Interactive prompt gate implementing `DecisionHook` for active tracers.
pub struct InteractiveGate {
    policy: Policy,
    policy_save_path: PathBuf,
    cwd: PathBuf,
    decisions: Mutex<HashMap<(FindingKind, String), TraceAction>>,
}

impl InteractiveGate {
    pub fn new(policy: Policy, policy_save_path: Option<PathBuf>, cwd: PathBuf) -> Self {
        let save_path = policy_save_path.unwrap_or_else(|| cwd.join(".tattle.toml"));
        Self {
            policy,
            policy_save_path: save_path,
            cwd,
            decisions: Mutex::new(HashMap::new()),
        }
    }

    pub fn into_decision_hook(self) -> DecisionHook {
        let gate = Arc::new(self);
        Arc::new(move |event: &TraceEvent| gate.decide(event))
    }

    pub fn decide(&self, event: &TraceEvent) -> TraceAction {
        let Some(finding) = self.policy.evaluate_single_event(event, &self.cwd) else {
            return TraceAction::Allow;
        };
        if finding.disposition == Disposition::Allowed {
            return TraceAction::Allow;
        }

        let cache_key = (finding.kind, finding.target.clone());
        let mut cache = self.decisions.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&cached) = cache.get(&cache_key) {
            return cached;
        }

        if let Some(default_action) = env_default_action() {
            return default_action;
        }

        let (action, cache_it, persist) = prompt_user(&finding);
        if persist {
            if let Err(err) = persist_finding_to_toml(&self.policy_save_path, &finding) {
                eprintln!(
                    "tattle: warning: failed to persist allow rule to {}: {err:#}",
                    self.policy_save_path.display()
                );
            }
        }
        if cache_it {
            cache.insert(cache_key, action);
        }
        action
    }
}

fn env_default_action() -> Option<TraceAction> {
    let raw = std::env::var(DEFAULT_ENV_VAR).ok()?;
    parse_default_action(&raw)
}

fn parse_default_action(raw: &str) -> Option<TraceAction> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "deny" | "block" => Some(TraceAction::Deny),
        "allow" => Some(TraceAction::Allow),
        _ => None,
    }
}

fn format_finding_label(kind: FindingKind) -> &'static str {
    match kind {
        FindingKind::SensitiveFileRead => "Sensitive file read",
        FindingKind::OutboundNetwork => "Outbound network connection",
        FindingKind::ExternalFileWrite => "External file write",
        FindingKind::ExternalFileDelete => "External file delete",
        FindingKind::SensitiveEnvAccess => "Sensitive environment variable access",
    }
}

/// Returns `(action, cache_for_session, persist_to_toml)`.
fn prompt_user(finding: &EvaluatedFinding) -> (TraceAction, bool, bool) {
    let detail_suffix = finding
        .detail
        .as_deref()
        .map(|d| format!(" ({d})"))
        .unwrap_or_default();

    let mut tty_file = open_tty();
    let stdin = std::io::stdin();
    let mut stdin_lock = stdin.lock();
    let mut line = String::new();

    loop {
        let _ = writeln!(
            std::io::stderr(),
            "\n[TATTLE] {}: {}{}",
            format_finding_label(finding.kind),
            finding.target,
            detail_suffix
        );
        let _ = write!(
            std::io::stderr(),
            "[A]llow once / [S]ession allow / [P]ersist to .tattle.toml / [B]lock / [Q]uit (kill): "
        );
        let _ = std::io::stderr().flush();

        line.clear();
        let read_res = match tty_file.as_mut() {
            Some(reader) => reader.read_line(&mut line),
            None => stdin_lock.read_line(&mut line),
        };

        match read_res {
            Ok(0) | Err(_) => return (TraceAction::Deny, false, false),
            Ok(_) => {}
        }

        match line.trim().to_ascii_lowercase().as_str() {
            "a" | "allow" | "once" => return (TraceAction::Allow, false, false),
            "s" | "session" => return (TraceAction::Allow, true, false),
            "p" | "persist" => return (TraceAction::Allow, true, true),
            "b" | "block" | "d" | "deny" => return (TraceAction::Deny, true, false),
            "q" | "quit" | "kill" => {
                let _ = writeln!(std::io::stderr(), "tattle: aborted by user.");
                std::process::exit(130);
            }
            _ => {
                let _ = writeln!(
                    std::io::stderr(),
                    "tattle: invalid choice; enter A, S, P, B, or Q."
                );
            }
        }
    }
}

#[cfg(unix)]
fn open_tty() -> Option<BufReader<std::fs::File>> {
    std::fs::OpenOptions::new()
        .read(true)
        .open("/dev/tty")
        .ok()
        .map(BufReader::new)
}

#[cfg(not(unix))]
fn open_tty() -> Option<BufReader<std::fs::File>> {
    None
}

fn push_unique(vec: &mut Vec<String>, entry: String) {
    if !vec.iter().any(|existing| existing == &entry) {
        vec.push(entry);
    }
}

fn extract_network_allow_entry(target: &str, detail: Option<&str>) -> Option<NetworkAllowEntry> {
    if let Some(d) = detail {
        let host_part = d
            .split_once(" (")
            .map(|(h, _)| h)
            .unwrap_or(d)
            .trim()
            .trim_end_matches('.');
        if !host_part.is_empty() && !host_part.eq_ignore_ascii_case("unknown host") {
            return Some(NetworkAllowEntry::Host(host_part.to_ascii_lowercase()));
        }
    }

    let ip = parse_ip_from_target(target)?;
    let cidr = match ip {
        IpAddr::V4(v4) => format!("{v4}/32"),
        IpAddr::V6(v6) => format!("{v6}/128"),
    };
    Some(NetworkAllowEntry::Cidr(cidr))
}

fn parse_ip_from_target(target: &str) -> Option<IpAddr> {
    if let Ok(sock) = target.parse::<SocketAddr>() {
        return Some(sock.ip());
    }
    if let Some((host, port)) = target.rsplit_once(':') {
        if port.parse::<u16>().is_ok() {
            let trimmed = host
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(host);
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                return Some(ip);
            }
        }
    }
    target.parse::<IpAddr>().ok()
}

/// Append an approved finding's allow entry to `policy_path` (creating it if needed).
pub fn persist_finding_to_toml(policy_path: &Path, finding: &EvaluatedFinding) -> Result<()> {
    let mut config = if policy_path.is_file() {
        let raw = std::fs::read_to_string(policy_path)
            .with_context(|| format!("failed to read {}", policy_path.display()))?;
        toml::from_str::<PolicyConfig>(&raw)
            .with_context(|| format!("failed to parse {}", policy_path.display()))?
    } else {
        PolicyConfig::default()
    };

    match finding.kind {
        FindingKind::SensitiveFileRead => {
            push_unique(
                &mut config.sensitive_paths.allow_read,
                finding.target.clone(),
            );
        }
        FindingKind::ExternalFileWrite | FindingKind::ExternalFileDelete => {
            push_unique(
                &mut config.workspace.allowed_write_paths,
                finding.target.clone(),
            );
        }
        FindingKind::OutboundNetwork => {
            if let Some(entry) =
                extract_network_allow_entry(&finding.target, finding.detail.as_deref())
            {
                match entry {
                    NetworkAllowEntry::Host(host) => {
                        push_unique(&mut config.network.allowed_hosts, host);
                    }
                    NetworkAllowEntry::Cidr(cidr) => {
                        push_unique(&mut config.network.allowed_cidrs, cidr);
                    }
                }
            }
        }
        FindingKind::SensitiveEnvAccess => {
            push_unique(&mut config.env.allow_inherit, finding.target.clone());
        }
    }

    if let Some(parent) = policy_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory {}", parent.display()))?;
    }

    let rendered = toml::to_string_pretty(&config).context("failed to serialize policy TOML")?;
    std::fs::write(policy_path, rendered)
        .with_context(|| format!("failed to write {}", policy_path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{EnvAccessSource, NetProto};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use tempfile::TempDir;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn env_default_deny_and_allow_are_deterministic() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = TempDir::new().unwrap();
        let secret_event = TraceEvent::FileRead {
            pid: 1,
            path: dir.path().join(".env"),
            succeeded: true,
        };
        let allowed_event = TraceEvent::FileRead {
            pid: 1,
            path: dir.path().join("README.md"),
            succeeded: true,
        };

        std::env::set_var(DEFAULT_ENV_VAR, "deny");
        let deny_hook = InteractiveGate::new(
            Policy::default_policy().unwrap(),
            None,
            dir.path().to_path_buf(),
        )
        .into_decision_hook();
        assert_eq!(deny_hook(&secret_event), TraceAction::Deny);
        assert_eq!(deny_hook(&allowed_event), TraceAction::Allow);

        std::env::set_var(DEFAULT_ENV_VAR, "allow");
        let allow_hook = InteractiveGate::new(
            Policy::default_policy().unwrap(),
            None,
            dir.path().to_path_buf(),
        )
        .into_decision_hook();
        assert_eq!(allow_hook(&secret_event), TraceAction::Allow);

        std::env::remove_var(DEFAULT_ENV_VAR);
    }

    #[test]
    fn persists_allow_rules_to_tattle_toml_and_round_trips() {
        use crate::normalizer::{normalize_lexical_path, path_to_slash_string};

        let dir = TempDir::new().unwrap();
        let policy_path = dir.path().join(".tattle.toml");
        let env_local_path = dir.path().join(".env.local");
        let env_local_target =
            path_to_slash_string(&normalize_lexical_path(dir.path(), &env_local_path));
        let report_path = dir.path().join("out").join("report.txt");
        let report_target = path_to_slash_string(&normalize_lexical_path(dir.path(), &report_path));

        let findings = vec![
            EvaluatedFinding {
                kind: FindingKind::SensitiveFileRead,
                disposition: Disposition::Flagged,
                target: env_local_target.clone(),
                detail: None,
                process_label: "pid:1".to_string(),
                pid: 1,
                count: 1,
                rule: Some("**/.env.*".to_string()),
                ancestry: Vec::new(),
            },
            EvaluatedFinding {
                kind: FindingKind::ExternalFileWrite,
                disposition: Disposition::Flagged,
                target: report_target.clone(),
                detail: None,
                process_label: "pid:1".to_string(),
                pid: 1,
                count: 1,
                rule: None,
                ancestry: Vec::new(),
            },
            EvaluatedFinding {
                kind: FindingKind::OutboundNetwork,
                disposition: Disposition::Flagged,
                target: "93.184.216.34:443".to_string(),
                detail: Some("example.com (tcp)".to_string()),
                process_label: "pid:1".to_string(),
                pid: 1,
                count: 1,
                rule: None,
                ancestry: Vec::new(),
            },
            EvaluatedFinding {
                kind: FindingKind::OutboundNetwork,
                disposition: Disposition::Flagged,
                target: "185.220.101.4:80".to_string(),
                detail: Some("unknown host (tcp)".to_string()),
                process_label: "pid:1".to_string(),
                pid: 1,
                count: 1,
                rule: None,
                ancestry: Vec::new(),
            },
            EvaluatedFinding {
                kind: FindingKind::OutboundNetwork,
                disposition: Disposition::Flagged,
                target: "2001:db8::1:443".to_string(),
                detail: Some("unknown host (tcp)".to_string()),
                process_label: "pid:1".to_string(),
                pid: 1,
                count: 1,
                rule: None,
                ancestry: Vec::new(),
            },
            EvaluatedFinding {
                kind: FindingKind::SensitiveEnvAccess,
                disposition: Disposition::Flagged,
                target: "MY_SERVICE_TOKEN".to_string(),
                detail: Some("GetenvCall".to_string()),
                process_label: "pid:1".to_string(),
                pid: 1,
                count: 1,
                rule: Some("env.sensitive_keys".to_string()),
                ancestry: Vec::new(),
            },
        ];

        for finding in &findings {
            persist_finding_to_toml(&policy_path, finding).unwrap();
        }
        // Duplicate persist should not duplicate entries.
        persist_finding_to_toml(&policy_path, &findings[0]).unwrap();

        let reloaded = Policy::load_from_path(&policy_path).unwrap();
        assert_eq!(
            reloaded
                .config
                .sensitive_paths
                .allow_read
                .iter()
                .filter(|p| p.as_str() == env_local_target)
                .count(),
            1
        );
        assert!(reloaded
            .config
            .workspace
            .allowed_write_paths
            .contains(&report_target));
        assert!(reloaded
            .config
            .network
            .allowed_hosts
            .contains(&"example.com".to_string()));
        assert!(reloaded
            .config
            .network
            .allowed_cidrs
            .contains(&"185.220.101.4/32".to_string()));
        assert!(reloaded
            .config
            .network
            .allowed_cidrs
            .contains(&"2001:db8::1/128".to_string()));
        assert!(reloaded
            .config
            .env
            .allow_inherit
            .contains(&"MY_SERVICE_TOKEN".to_string()));

        // Verify reloaded policy now permits those exact events.
        assert!(reloaded
            .evaluate_single_event(
                &TraceEvent::FileRead {
                    pid: 1,
                    path: env_local_path,
                    succeeded: true,
                },
                dir.path(),
            )
            .is_none());
        assert!(reloaded
            .evaluate_single_event(
                &TraceEvent::FileWrite {
                    pid: 1,
                    path: report_path,
                    created: true,
                    succeeded: true,
                },
                dir.path(),
            )
            .is_none());
        assert_eq!(
            reloaded
                .evaluate_single_event(
                    &TraceEvent::NetConnect {
                        pid: 1,
                        ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                        port: 443,
                        proto: NetProto::Tcp,
                        hostname: Some("example.com".to_string()),
                    },
                    dir.path(),
                )
                .unwrap()
                .disposition,
            Disposition::Allowed
        );
        assert_eq!(
            reloaded
                .evaluate_single_event(
                    &TraceEvent::NetConnect {
                        pid: 1,
                        ip: IpAddr::V4(Ipv4Addr::new(185, 220, 101, 4)),
                        port: 80,
                        proto: NetProto::Tcp,
                        hostname: None,
                    },
                    dir.path(),
                )
                .unwrap()
                .disposition,
            Disposition::Allowed
        );
        assert_eq!(
            reloaded
                .evaluate_single_event(
                    &TraceEvent::NetConnect {
                        pid: 1,
                        ip: IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap()),
                        port: 443,
                        proto: NetProto::Tcp,
                        hostname: None,
                    },
                    dir.path(),
                )
                .unwrap()
                .disposition,
            Disposition::Allowed
        );
        assert!(reloaded
            .evaluate_single_event(
                &TraceEvent::EnvAccess {
                    pid: 1,
                    key: "MY_SERVICE_TOKEN".to_string(),
                    source: EnvAccessSource::GetenvCall,
                },
                dir.path(),
            )
            .is_none());
    }
}
