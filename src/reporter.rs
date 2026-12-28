use std::io::IsTerminal;

use owo_colors::OwoColorize;

use crate::events::{
    format_process_chain, Disposition, EvaluatedFinding, FindingKind, TraceSummary,
};

const DIVIDER: &str =
    "───────────────────────────────────────────────────────────────────────────────";

pub struct ReportOptions {
    pub strict: bool,
    pub exit_code: i32,
    pub use_color: bool,
    pub baselined_count: usize,
}

impl ReportOptions {
    pub fn for_terminal(strict: bool, exit_code: i32) -> Self {
        let no_color = std::env::var_os("NO_COLOR").is_some();
        let use_color = !no_color && std::io::stdout().is_terminal();
        Self {
            strict,
            exit_code,
            use_color,
            baselined_count: 0,
        }
    }

    pub fn with_baselined(mut self, count: usize) -> Self {
        self.baselined_count = count;
        self
    }
}

pub fn count_flagged(findings: &[EvaluatedFinding]) -> usize {
    findings
        .iter()
        .filter(|f| f.disposition == Disposition::Flagged)
        .count()
}

pub fn render_terminal_report(
    summary: &TraceSummary,
    findings: &[EvaluatedFinding],
    opts: &ReportOptions,
) -> String {
    let mut out = String::new();
    let version = env!("CARGO_PKG_VERSION");
    let cmd_str = summary.command.join(" ");
    let child_word = if summary.child_process_count == 1 {
        "child process"
    } else {
        "child processes"
    };

    let header = format!(
        "Tattle v{version} | Tracing: `{cmd_str}` (PID {}, {} {child_word})",
        summary.root_pid, summary.child_process_count
    );
    if opts.use_color {
        out.push_str(&format!("{}\n{DIVIDER}\n", header.bold()));
    } else {
        out.push_str(&format!("{header}\n{DIVIDER}\n"));
    }

    let sensitive_reads: Vec<&EvaluatedFinding> = findings
        .iter()
        .filter(|f| f.kind == FindingKind::SensitiveFileRead)
        .collect();
    let network: Vec<&EvaluatedFinding> = findings
        .iter()
        .filter(|f| f.kind == FindingKind::OutboundNetwork)
        .collect();
    let writes: Vec<&EvaluatedFinding> = findings
        .iter()
        .filter(|f| f.kind == FindingKind::ExternalFileWrite)
        .collect();
    let deletes: Vec<&EvaluatedFinding> = findings
        .iter()
        .filter(|f| f.kind == FindingKind::ExternalFileDelete)
        .collect();
    let env_access: Vec<&EvaluatedFinding> = findings
        .iter()
        .filter(|f| f.kind == FindingKind::SensitiveEnvAccess)
        .collect();

    if !sensitive_reads.is_empty() {
        out.push_str(&section_title(
            "SENSITIVE FILE READS (Outside Policy)",
            opts.use_color,
        ));
        for f in sensitive_reads {
            let count_suffix = count_suffix(f.count);
            let detail = f
                .detail
                .as_deref()
                .map(|d| format!(", {d}"))
                .unwrap_or_default();
            let actor = format_process_chain(&f.process_label, &f.ancestry);
            let line = format!(
                "  • {}{}  (read by: {actor}{detail})",
                f.target, count_suffix
            );
            let tag = finding_tag_label(f, opts.use_color);
            out.push_str(&format!("{line}  {tag}\n"));
        }
        out.push('\n');
    }

    if !network.is_empty() {
        out.push_str(&section_title(
            "OUTBOUND NETWORK CONNECTIONS",
            opts.use_color,
        ));
        for f in &network {
            let count_suffix = count_suffix(f.count);
            let detail = f
                .detail
                .as_deref()
                .map(|d| format!("  ({d})"))
                .unwrap_or_default();
            let by_suffix = if f.disposition == Disposition::Flagged
                && (f.ancestry.len() > 1 || f.process_label.contains('['))
            {
                let actor = format_process_chain(&f.process_label, &f.ancestry);
                format!("  (by: {actor})")
            } else {
                String::new()
            };
            let tag = finding_tag_label(f, opts.use_color);
            out.push_str(&format!(
                "  • {}{}{detail}{by_suffix}  {tag}\n",
                f.target, count_suffix
            ));
        }
        out.push('\n');
    }

    if !writes.is_empty() {
        out.push_str(&section_title(
            "FILES WRITTEN OUTSIDE WORKSPACE",
            opts.use_color,
        ));
        for f in writes {
            let count_suffix = count_suffix(f.count);
            let actor = format_process_chain(&f.process_label, &f.ancestry);
            let tag = finding_tag_label(f, opts.use_color);
            out.push_str(&format!(
                "  • {}{}  (written by: {actor})  {tag}\n",
                f.target, count_suffix
            ));
        }
        out.push('\n');
    }

    if !deletes.is_empty() {
        out.push_str(&section_title(
            "FILES DELETED OUTSIDE WORKSPACE",
            opts.use_color,
        ));
        for f in deletes {
            let count_suffix = count_suffix(f.count);
            let actor = format_process_chain(&f.process_label, &f.ancestry);
            let tag = finding_tag_label(f, opts.use_color);
            out.push_str(&format!(
                "  • {}{}  (deleted by: {actor})  {tag}\n",
                f.target, count_suffix
            ));
        }
        out.push('\n');
    }

    if !env_access.is_empty() {
        out.push_str(&section_title(
            "SENSITIVE ENVIRONMENT ACCESS",
            opts.use_color,
        ));
        for f in env_access {
            let count_suffix = count_suffix(f.count);
            let actor = format_process_chain(&f.process_label, &f.ancestry);
            let tag = finding_tag_label(f, opts.use_color);
            out.push_str(&format!(
                "  • {}{}  (accessed by: {actor})  {tag}\n",
                f.target, count_suffix
            ));
        }
        out.push('\n');
    }

    let flagged = count_flagged(findings);
    if flagged == 0 && network.is_empty() {
        out.push_str("  No suspicious file or network activity detected.\n\n");
    }

    out.push_str(&format!("{DIVIDER}\n"));
    let event_word = if flagged == 1 {
        "FLAGGED EVENT"
    } else {
        "FLAGGED EVENTS"
    };
    let mode_suffix = if opts.strict { " (strict mode)" } else { "" };
    let baselined_suffix = if opts.baselined_count > 0 {
        format!(" ({} baselined)", opts.baselined_count)
    } else {
        String::new()
    };
    let verdict = format!(
        "Verdict: {flagged} {event_word}{baselined_suffix} | Exit Code: {}{mode_suffix}",
        opts.exit_code
    );
    if opts.use_color {
        if flagged > 0 {
            out.push_str(&format!("{}\n", verdict.red().bold()));
        } else {
            out.push_str(&format!("{}\n", verdict.green().bold()));
        }
    } else {
        out.push_str(&format!("{verdict}\n"));
    }

    out
}

fn section_title(title: &str, use_color: bool) -> String {
    if use_color {
        format!("{}\n", title.yellow().bold())
    } else {
        format!("{title}\n")
    }
}

fn finding_tag_label(finding: &EvaluatedFinding, use_color: bool) -> String {
    if finding.disposition == Disposition::Allowed && finding.rule.as_deref() == Some("baseline") {
        return if use_color {
            "[BASELINED]".cyan().to_string()
        } else {
            "[BASELINED]".to_string()
        };
    }
    tag_label(finding.disposition, use_color)
}

fn tag_label(disposition: Disposition, use_color: bool) -> String {
    match disposition {
        Disposition::Allowed => {
            if use_color {
                "[ALLOWED]".green().to_string()
            } else {
                "[ALLOWED]".to_string()
            }
        }
        Disposition::Flagged => {
            if use_color {
                "[FLAGGED]".red().bold().to_string()
            } else {
                "[FLAGGED]".to_string()
            }
        }
    }
}

fn count_suffix(count: usize) -> String {
    if count > 1 {
        format!(" (x{count})")
    } else {
        String::new()
    }
}
