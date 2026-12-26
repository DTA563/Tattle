use std::path::Path;

use anyhow::{Context, Result};
use serde::Serialize;

use crate::events::{Disposition, EvaluatedFinding, FindingKind};

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";

#[derive(Debug, Serialize)]
struct SarifLog {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<SarifRun>,
}

#[derive(Debug, Serialize)]
struct SarifRun {
    tool: SarifTool,
    results: Vec<SarifResult>,
}

#[derive(Debug, Serialize)]
struct SarifTool {
    driver: SarifDriver,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifDriver {
    name: &'static str,
    version: &'static str,
    information_uri: &'static str,
    rules: Vec<SarifRule>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRule {
    id: &'static str,
    name: &'static str,
    short_description: SarifMessage,
    default_configuration: SarifConfig,
}

#[derive(Debug, Serialize)]
struct SarifConfig {
    level: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult {
    rule_id: &'static str,
    level: &'static str,
    message: SarifMessage,
    locations: Vec<SarifLocation>,
}

#[derive(Debug, Serialize)]
struct SarifMessage {
    text: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLocation {
    #[serde(skip_serializing_if = "Option::is_none")]
    physical_location: Option<SarifPhysicalLocation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    logical_locations: Option<Vec<SarifLogicalLocation>>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifPhysicalLocation {
    artifact_location: SarifArtifactLocation,
}

#[derive(Debug, Serialize)]
struct SarifArtifactLocation {
    uri: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLogicalLocation {
    name: String,
    kind: &'static str,
}

fn rule_id_for_kind(kind: FindingKind) -> &'static str {
    match kind {
        FindingKind::SensitiveFileRead => "TATTLE001",
        FindingKind::OutboundNetwork => "TATTLE002",
        FindingKind::ExternalFileWrite => "TATTLE003",
        FindingKind::ExternalFileDelete => "TATTLE004",
        FindingKind::SensitiveEnvAccess => "TATTLE005",
    }
}

fn default_rules() -> Vec<SarifRule> {
    vec![
        SarifRule {
            id: "TATTLE001",
            name: "SensitiveFileRead",
            short_description: SarifMessage {
                text: "Sensitive file read matched deny_read policy.".to_string(),
            },
            default_configuration: SarifConfig { level: "error" },
        },
        SarifRule {
            id: "TATTLE002",
            name: "OutboundNetwork",
            short_description: SarifMessage {
                text: "Outbound network connection to an unapproved host or IP.".to_string(),
            },
            default_configuration: SarifConfig { level: "error" },
        },
        SarifRule {
            id: "TATTLE003",
            name: "ExternalFileWrite",
            short_description: SarifMessage {
                text: "File written outside the permitted workspace directories.".to_string(),
            },
            default_configuration: SarifConfig { level: "error" },
        },
        SarifRule {
            id: "TATTLE004",
            name: "ExternalFileDelete",
            short_description: SarifMessage {
                text: "File deleted outside the permitted workspace directories.".to_string(),
            },
            default_configuration: SarifConfig { level: "error" },
        },
        SarifRule {
            id: "TATTLE005",
            name: "SensitiveEnvAccess",
            short_description: SarifMessage {
                text: "Sensitive environment variable accessed by a traced process.".to_string(),
            },
            default_configuration: SarifConfig { level: "error" },
        },
    ]
}

fn build_message(finding: &EvaluatedFinding) -> String {
    let base = match finding.kind {
        FindingKind::SensitiveFileRead => {
            format!(
                "Sensitive file read `{}` by `{}`",
                finding.target, finding.process_label
            )
        }
        FindingKind::OutboundNetwork => {
            let host = finding.detail.as_deref().unwrap_or("unknown host");
            format!(
                "Unexpected outbound connection to `{}` ({host}) by `{}`",
                finding.target, finding.process_label
            )
        }
        FindingKind::ExternalFileWrite => {
            format!(
                "File written outside workspace `{}` by `{}`",
                finding.target, finding.process_label
            )
        }
        FindingKind::ExternalFileDelete => {
            format!(
                "File deleted outside workspace `{}` by `{}`",
                finding.target, finding.process_label
            )
        }
        FindingKind::SensitiveEnvAccess => {
            format!(
                "Sensitive environment variable `{}` accessed by `{}`",
                finding.target, finding.process_label
            )
        }
    };

    if finding.count > 1 {
        format!("{base} (x{})", finding.count)
    } else {
        base
    }
}

fn build_location(finding: &EvaluatedFinding) -> SarifLocation {
    match finding.kind {
        FindingKind::SensitiveFileRead
        | FindingKind::ExternalFileWrite
        | FindingKind::ExternalFileDelete => SarifLocation {
            physical_location: Some(SarifPhysicalLocation {
                artifact_location: SarifArtifactLocation {
                    uri: finding.target.clone(),
                },
            }),
            logical_locations: None,
        },
        FindingKind::OutboundNetwork => SarifLocation {
            physical_location: None,
            logical_locations: Some(vec![SarifLogicalLocation {
                name: finding.target.clone(),
                kind: "networkEndpoint",
            }]),
        },
        FindingKind::SensitiveEnvAccess => SarifLocation {
            physical_location: None,
            logical_locations: Some(vec![SarifLogicalLocation {
                name: finding.target.clone(),
                kind: "environmentVariable",
            }]),
        },
    }
}

pub fn render_sarif_report(findings: &[EvaluatedFinding]) -> Result<String> {
    let results = findings
        .iter()
        .filter(|f| f.disposition == Disposition::Flagged)
        .map(|f| SarifResult {
            rule_id: rule_id_for_kind(f.kind),
            level: "error",
            message: SarifMessage {
                text: build_message(f),
            },
            locations: vec![build_location(f)],
        })
        .collect();

    let log = SarifLog {
        schema: SARIF_SCHEMA,
        version: "2.1.0",
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "Tattle",
                    version: env!("CARGO_PKG_VERSION"),
                    information_uri: "https://github.com/DTA563/Tattle",
                    rules: default_rules(),
                },
            },
            results,
        }],
    };

    serde_json::to_string_pretty(&log).context("failed to serialize SARIF report")
}

pub fn write_sarif_report(path: &Path, findings: &[EvaluatedFinding]) -> Result<()> {
    let body = render_sarif_report(findings)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create directory {}", parent.display()))?;
        }
    }
    std::fs::write(path, body)
        .with_context(|| format!("failed to write SARIF report to {}", path.display()))
}
