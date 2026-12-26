use std::process::ExitCode;

use anyhow::Result;
use clap::Parser;
use tattle::cli::{Cli, Commands, RunArgs};
use tattle::policy::Policy;
use tattle::reporter::{count_flagged, render_terminal_report, ReportOptions};
use tattle::tracer::{default_tracer, TracerConfig};

fn main() -> ExitCode {
    match try_main() {
        Ok(code) => ExitCode::from(code.clamp(0, 255) as u8),
        Err(err) => {
            eprintln!("tattle: error: {err:#}");
            ExitCode::from(2)
        }
    }
}

fn try_main() -> Result<i32> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Run(args) => run_command(args),
    }
}

fn run_command(args: RunArgs) -> Result<i32> {
    if args.interactive {
        eprintln!(
            "tattle: note: --interactive mode is planned for Phase 3; running in observe mode."
        );
    }

    let cwd = std::env::current_dir()?;
    let policy = match &args.policy {
        Some(path) => Policy::load_from_path(path)?,
        None => Policy::default_policy()?,
    };

    let mut config = TracerConfig::new(args.cmd.clone(), cwd.clone());
    config.backend = args.backend.clone();

    let mut tracer = default_tracer(args.backend.as_deref())?;
    let summary = tracer.run(&config)?;
    let findings = policy.evaluate(&summary, &cwd);
    let flagged = count_flagged(&findings);

    let final_exit = if args.strict && flagged > 0 {
        1
    } else {
        summary.exit_code
    };

    let report = render_terminal_report(
        &summary,
        &findings,
        &ReportOptions::for_terminal(args.strict, final_exit),
    );
    print!("{report}");

    Ok(final_exit)
}
