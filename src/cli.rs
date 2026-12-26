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

    /// Prompt interactively before allowing flagged operations (Phase 3).
    #[arg(long)]
    pub interactive: bool,

    /// Select a tracing backend override (e.g. ptrace, etw, fs-usage).
    #[arg(long)]
    pub backend: Option<String>,

    /// Command and arguments to trace, after `--`.
    #[arg(required = true, last = true)]
    pub cmd: Vec<String>,
}
