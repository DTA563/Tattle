use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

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
}

#[derive(Args, Debug, PartialEq, Eq)]
pub struct RunArgs {
    /// Path to a .tattle.toml policy file.
    #[arg(long)]
    pub policy: Option<PathBuf>,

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

        let Commands::Run(args) = cli.command;
        assert_eq!(args.policy, Some(PathBuf::from(".tattle.toml")));
        assert!(args.strict);
        assert_eq!(args.json_out, Some(PathBuf::from("trace.json")));
        assert_eq!(args.sarif_out, Some(PathBuf::from("results.sarif")));
        assert_eq!(args.cmd, vec!["npm", "install"]);
    }
}
