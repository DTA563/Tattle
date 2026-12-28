use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::events::{Disposition, EvaluatedFinding, FindingKind};
use crate::normalizer::{normalize_lexical_path, path_to_slash_string};

const BASELINE_SCHEMA_VERSION: &str = "1.0";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct BaselineEntry {
    pub kind: FindingKind,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Baseline {
    pub schema_version: String,
    pub entries: BTreeSet<BaselineEntry>,
}

impl Baseline {
    pub fn from_findings(findings: &[EvaluatedFinding], cwd: &Path, home: Option<&Path>) -> Self {
        let entries = findings
            .iter()
            .filter(|f| f.disposition == Disposition::Flagged)
            .map(|f| normalize_baseline_entry(f, cwd, home))
            .collect();
        Self {
            schema_version: BASELINE_SCHEMA_VERSION.to_string(),
            entries,
        }
    }

    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read baseline file {}", path.display()))?;
        let baseline: Self = serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse baseline JSON {}", path.display()))?;
        Ok(baseline)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("failed to create directory {}", parent.display()))?;
            }
        }
        let body =
            serde_json::to_string_pretty(self).context("failed to serialize baseline JSON")?;
        std::fs::write(path, body)
            .with_context(|| format!("failed to write baseline file {}", path.display()))
    }

    /// Suppress any `Disposition::Flagged` finding whose normalized entry is in this baseline.
    /// Returns the updated findings list and the count of baselined findings.
    pub fn apply(
        &self,
        findings: Vec<EvaluatedFinding>,
        cwd: &Path,
        home: Option<&Path>,
    ) -> (Vec<EvaluatedFinding>, usize) {
        let mut baselined_count = 0usize;
        let updated = findings
            .into_iter()
            .map(|mut f| {
                if f.disposition == Disposition::Flagged {
                    let entry = normalize_baseline_entry(&f, cwd, home);
                    if self.entries.contains(&entry) {
                        f.disposition = Disposition::Allowed;
                        f.rule = Some("baseline".to_string());
                        baselined_count += 1;
                    }
                }
                f
            })
            .collect();
        (updated, baselined_count)
    }
}

pub fn normalize_baseline_entry(
    finding: &EvaluatedFinding,
    cwd: &Path,
    home: Option<&Path>,
) -> BaselineEntry {
    match finding.kind {
        FindingKind::OutboundNetwork => {
            let host = finding
                .detail
                .as_deref()
                .and_then(|d| d.split(" (").next())
                .map(str::trim)
                .filter(|h| !h.is_empty() && !h.eq_ignore_ascii_case("unknown host"))
                .map(|h| h.trim_end_matches('.').to_ascii_lowercase());

            let target = match &host {
                Some(h) => {
                    let port = finding
                        .target
                        .rsplit_once(':')
                        .map(|(_, p)| p)
                        .unwrap_or("");
                    if port.is_empty() {
                        h.clone()
                    } else {
                        format!("{h}:{port}")
                    }
                }
                None => finding.target.clone(),
            };

            BaselineEntry {
                kind: finding.kind,
                target,
                host,
            }
        }
        FindingKind::SensitiveFileRead
        | FindingKind::ExternalFileWrite
        | FindingKind::ExternalFileDelete => BaselineEntry {
            kind: finding.kind,
            target: relativize_path(&finding.target, cwd, home),
            host: None,
        },
        FindingKind::SensitiveEnvAccess => BaselineEntry {
            kind: finding.kind,
            target: finding.target.clone(),
            host: None,
        },
    }
}

fn relativize_path(target: &str, cwd: &Path, home: Option<&Path>) -> String {
    let norm_target = path_to_slash_string(&normalize_lexical_path(cwd, Path::new(target)));
    let norm_cwd = path_to_slash_string(&normalize_lexical_path(Path::new("."), cwd));

    if let Some(rel) = strip_dir_prefix(&norm_target, &norm_cwd) {
        return if rel.is_empty() {
            ".".to_string()
        } else {
            format!("./{rel}")
        };
    }

    if let Some(home_dir) = home {
        let norm_home = path_to_slash_string(&normalize_lexical_path(Path::new("."), home_dir));
        if let Some(rel) = strip_dir_prefix(&norm_target, &norm_home) {
            return if rel.is_empty() {
                "~".to_string()
            } else {
                format!("~/{rel}")
            };
        }
    }

    norm_target
}

fn strip_dir_prefix<'a>(path: &'a str, dir: &str) -> Option<&'a str> {
    if dir.is_empty() {
        return None;
    }
    if path == dir {
        return Some("");
    }
    let clean_dir = dir.trim_end_matches('/');
    path.strip_prefix(clean_dir)
        .and_then(|rest| rest.strip_prefix('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_finding(
        kind: FindingKind,
        disposition: Disposition,
        target: &str,
        detail: Option<&str>,
    ) -> EvaluatedFinding {
        EvaluatedFinding {
            kind,
            disposition,
            target: target.to_string(),
            detail: detail.map(str::to_string),
            process_label: "node".to_string(),
            pid: 1,
            count: 1,
            rule: None,
            ancestry: Vec::new(),
        }
    }

    #[test]
    fn baseline_normalizes_paths_and_survives_cdn_ip_rotation() {
        let cwd1 = Path::new("/home/alice/app");
        let home1 = Path::new("/home/alice");
        let cwd2 = Path::new("/runner/work/app");
        let home2 = Path::new("/runner");

        let run1 = vec![
            mk_finding(
                FindingKind::SensitiveFileRead,
                Disposition::Flagged,
                "/home/alice/app/.env.local",
                None,
            ),
            mk_finding(
                FindingKind::ExternalFileWrite,
                Disposition::Flagged,
                "/home/alice/.cache/tool/data.bin",
                None,
            ),
            mk_finding(
                FindingKind::OutboundNetwork,
                Disposition::Flagged,
                "104.16.25.34:443",
                Some("cdn.example.com (tcp)"),
            ),
            mk_finding(
                FindingKind::OutboundNetwork,
                Disposition::Flagged,
                "185.220.101.4:80",
                Some("unknown host (tcp)"),
            ),
            mk_finding(
                FindingKind::SensitiveEnvAccess,
                Disposition::Flagged,
                "MY_API_KEY",
                Some("GetenvCall"),
            ),
        ];

        let dir = tempfile::TempDir::new().expect("tempdir");
        let path = dir.path().join("baseline.json");
        let baseline = Baseline::from_findings(&run1, cwd1, Some(home1));
        baseline.save(&path).expect("save baseline");
        let loaded = Baseline::load(&path).expect("load baseline");

        // Second run on a different machine/home/cwd with rotated CDN IP plus one brand new finding.
        let run2 = vec![
            mk_finding(
                FindingKind::SensitiveFileRead,
                Disposition::Flagged,
                "/runner/work/app/.env.local",
                None,
            ),
            mk_finding(
                FindingKind::ExternalFileWrite,
                Disposition::Flagged,
                "/runner/.cache/tool/data.bin",
                None,
            ),
            mk_finding(
                FindingKind::OutboundNetwork,
                Disposition::Flagged,
                "172.64.155.1:443",
                Some("cdn.example.com (tcp)"),
            ),
            mk_finding(
                FindingKind::OutboundNetwork,
                Disposition::Flagged,
                "198.51.100.9:443",
                Some("evil.example.net (tcp)"),
            ),
        ];

        let (evaluated, baselined_count) = loaded.apply(run2, cwd2, Some(home2));
        assert_eq!(baselined_count, 3);
        assert_eq!(evaluated[0].disposition, Disposition::Allowed);
        assert_eq!(evaluated[0].rule.as_deref(), Some("baseline"));
        assert_eq!(evaluated[1].disposition, Disposition::Allowed);
        assert_eq!(evaluated[2].disposition, Disposition::Allowed);
        assert_eq!(evaluated[3].disposition, Disposition::Flagged);
        assert_eq!(evaluated[3].target, "198.51.100.9:443");
    }
}
