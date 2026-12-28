use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::presets::PolicyPreset;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Text,
    Json,
    Sarif,
}

#[derive(Parser, Debug, PartialEq, Eq)]
#[command(
    name = "tattle",
    version,
    about = "Trace package installs and scripts for secret reads, external writes, and outbound connections."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub enum Commands {
    /// Execute a command under behavior tracing and report suspicious activity.
    Run(RunArgs),
    /// Inspect the current directory and generate a starter .tattle.toml policy file.
    Init(InitArgs),
}

#[derive(Args, Debug, PartialEq, Eq)]
pub struct InitArgs {
    /// Ecosystem presets to include (repeatable: npm, pip, cargo, uv, go).
    #[arg(long = "preset", value_enum)]
    pub presets: Vec<PolicyPreset>,

    /// Output path for the generated policy file.
    #[arg(long, default_value = ".tattle.toml")]
    pub output: PathBuf,

    /// Overwrite the output file if it already exists.
    #[arg(long)]
    pub force: bool,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub struct RunArgs {
    /// Path to a .tattle.toml policy file.
    #[arg(long)]
    pub policy: Option<PathBuf>,

    /// Apply built-in ecosystem policy presets (repeatable: npm, pip, cargo, uv, go).
    #[arg(long = "preset", value_enum)]
    pub presets: Vec<PolicyPreset>,

    /// Path to a behavior baseline JSON file to suppress known-good flagged findings.
    #[arg(long)]
    pub baseline: Option<PathBuf>,

    /// Save current flagged findings as a portable behavior baseline JSON file.
    #[arg(long)]
    pub save_baseline: Option<PathBuf>,

    /// Output format written to stdout (text, json, sarif).
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,

    /// Suppress text report output on stdout (useful with --json-out or --sarif-out).
    #[arg(long, short = 'q')]
    pub quiet: bool,

    /// Exit with status code 1 if any flagged event is detected.
    #[arg(long)]
    pub strict: bool,

    /// Write the trace report and raw events as JSON to this path.
    #[arg(long)]
    pub json_out: Option<PathBuf>,

    /// Write flagged findings as SARIF v2.1.0 to this path.
    #[arg(long)]
    pub sarif_out: Option<PathBuf>,

    /// Prompt interactively before allowing flagged operations.
    #[arg(long)]
    pub interactive: bool,

    /// Audit environment variable exposure and reads (execve envp + LD_PRELOAD/hooks).
    #[arg(long)]
    pub audit_env: bool,

    /// Scrub sensitive environment variables matching policy before executing the child.
    #[arg(long)]
    pub scrub_env: bool,

    /// Select a tracing backend override (e.g. ptrace, win-shim, etw, macos-shim, fs-usage).
    #[arg(long)]
    pub backend: Option<String>,

    /// Command and arguments to trace, after `--`.
    #[arg(required = true, last = true)]
    pub cmd: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_run_command_with_flags() {
        let cli = Cli::try_parse_from([
            "tattle",
            "run",
            "--policy",
            ".tattle.toml",
            "--preset",
            "npm",
            "--baseline",
            "base.json",
            "--save-baseline",
            "new-base.json",
            "--format",
            "json",
            "--quiet",
            "--strict",
            "--json-out",
            "trace.json",
            "--sarif-out",
            "results.sarif",
            "--",
            "npm",
            "install",
        ])
        .expect("parse should succeed");

        let Commands::Run(args) = cli.command else {
            panic!("expected run subcommand");
        };
        assert_eq!(args.policy, Some(PathBuf::from(".tattle.toml")));
        assert_eq!(args.presets, vec![PolicyPreset::Npm]);
        assert_eq!(args.baseline, Some(PathBuf::from("base.json")));
        assert_eq!(args.save_baseline, Some(PathBuf::from("new-base.json")));
        assert_eq!(args.format, OutputFormat::Json);
        assert!(args.quiet);
        assert!(args.strict);
        assert_eq!(args.json_out, Some(PathBuf::from("trace.json")));
        assert_eq!(args.sarif_out, Some(PathBuf::from("results.sarif")));
        assert_eq!(args.cmd, vec!["npm", "install"]);
    }

    #[test]
    fn parses_init_command_with_presets() {
        let cli = Cli::try_parse_from([
            "tattle",
            "init",
            "--preset",
            "npm",
            "--preset",
            "cargo",
            "--output",
            "custom.toml",
            "--force",
        ])
        .expect("parse init should succeed");

        let Commands::Init(args) = cli.command else {
            panic!("expected init subcommand");
        };
        assert_eq!(args.presets, vec![PolicyPreset::Npm, PolicyPreset::Cargo]);
        assert_eq!(args.output, PathBuf::from("custom.toml"));
        assert!(args.force);
    }
}
