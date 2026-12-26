use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};
use serde::Serialize;

use crate::events::{EvaluatedFinding, ProcessInfo, RecordedEvent, TraceSummary};

#[derive(Debug, Serialize)]
pub struct JsonTraceReport<'a> {
    pub schema_version: &'static str,
    pub tattle_version: &'static str,
    pub command: &'a [String],
    pub cwd: String,
    pub root_pid: u32,
    pub child_process_count: usize,
    pub exit_code: i32,
    pub strict_mode: bool,
    pub flagged_count: usize,
    pub findings: &'a [EvaluatedFinding],
    pub processes: &'a BTreeMap<u32, ProcessInfo>,
    pub events: &'a [RecordedEvent],
}

pub fn render_json_report(
    summary: &TraceSummary,
    findings: &[EvaluatedFinding],
    cwd: &Path,
    strict_mode: bool,
    flagged_count: usize,
    exit_code: i32,
) -> Result<String> {
    let report = JsonTraceReport {
        schema_version: "1.0",
        tattle_version: env!("CARGO_PKG_VERSION"),
        command: &summary.command,
        cwd: cwd.to_string_lossy().into_owned(),
        root_pid: summary.root_pid,
        child_process_count: summary.child_process_count,
        exit_code,
        strict_mode,
        flagged_count,
        findings,
        processes: &summary.processes,
        events: &summary.events,
    };

    serde_json::to_string_pretty(&report).context("failed to serialize JSON trace report")
}

pub fn write_json_report(
    path: &Path,
    summary: &TraceSummary,
    findings: &[EvaluatedFinding],
    cwd: &Path,
    strict_mode: bool,
    flagged_count: usize,
    exit_code: i32,
) -> Result<()> {
    let body = render_json_report(
        summary,
        findings,
        cwd,
        strict_mode,
        flagged_count,
        exit_code,
    )?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create directory {}", parent.display()))?;
        }
    }
    std::fs::write(path, body)
        .with_context(|| format!("failed to write JSON report to {}", path.display()))
}
