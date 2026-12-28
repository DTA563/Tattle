use std::process::ExitCode;

use anyhow::{bail, Result};
use clap::Parser;
use tattle::baseline::Baseline;
use tattle::cli::{Cli, Commands, InitArgs, OutputFormat, RunArgs};
use tattle::export::{
    json::{render_json_report, write_json_report},
    sarif::{render_sarif_report, write_sarif_report},
};
use tattle::interactive::InteractiveGate;
use tattle::policy::Policy;
use tattle::presets::{detect_presets, render_init_toml};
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
        Commands::Init(args) => init_command(args),
    }
}

fn init_command(args: InitArgs) -> Result<i32> {
    let cwd = std::env::current_dir()?;
    let output = if args.output.is_absolute() {
        args.output
    } else {
        cwd.join(&args.output)
    };

    if output.exists() && !args.force {
        bail!(
            "{} already exists (re-run with --force to overwrite)",
            output.display()
        );
    }

    let presets = if args.presets.is_empty() {
        detect_presets(&cwd)
    } else {
        args.presets
    };

    let content = render_init_toml(&presets)?;
    if let Some(parent) = output.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(&output, content)?;

    if presets.is_empty() {
        println!(
            "Created {} with the default Tattle policy.",
            output.display()
        );
    } else {
        let names: Vec<&str> = presets.iter().map(|p| p.as_str()).collect();
        println!(
            "Created {} with presets: {}",
            output.display(),
            names.join(", ")
        );
    }
    Ok(0)
}

fn run_command(args: RunArgs) -> Result<i32> {
    let cwd = std::env::current_dir()?;
    let policy = Policy::load_with_presets(args.policy.as_deref(), &cwd, &args.presets)?;

    let mut config = TracerConfig::new(args.cmd.clone(), cwd.clone());
    config.backend = args.backend.clone();
    config.capture_env = args.audit_env;
    config.scrub_env = args.scrub_env;

    if args.interactive {
        let gate = InteractiveGate::new(policy.clone(), args.policy.clone(), cwd.clone());
        config.decision_hook = Some(gate.into_decision_hook());
    }

    let mut tracer = default_tracer(args.backend.as_deref())?;
    let summary = tracer.run(&config)?;
    let mut findings = policy.evaluate(&summary, &cwd);

    if let Some(save_path) = &args.save_baseline {
        let baseline = Baseline::from_findings(&findings, &cwd, policy.home_dir());
        baseline.save(save_path)?;
        eprintln!(
            "tattle: saved baseline ({} entries) to {}",
            baseline.entries.len(),
            save_path.display()
        );
    }

    let mut baselined_count = 0usize;
    if let Some(baseline_path) = &args.baseline {
        let baseline = Baseline::load(baseline_path)?;
        let (updated, count) = baseline.apply(findings, &cwd, policy.home_dir());
        findings = updated;
        baselined_count = count;
    }

    let flagged = count_flagged(&findings);

    let final_exit = if args.strict && flagged > 0 {
        1
    } else {
        summary.exit_code
    };

    match args.format {
        OutputFormat::Text => {
            if !args.quiet {
                let report = render_terminal_report(
                    &summary,
                    &findings,
                    &ReportOptions::for_terminal(args.strict, final_exit)
                        .with_baselined(baselined_count),
                );
                print!("{report}");
            }
        }
        OutputFormat::Json => {
            let json =
                render_json_report(&summary, &findings, &cwd, args.strict, flagged, final_exit)?;
            println!("{json}");
        }
        OutputFormat::Sarif => {
            let sarif = render_sarif_report(&findings)?;
            println!("{sarif}");
        }
    }

    if let Some(json_path) = &args.json_out {
        write_json_report(
            json_path,
            &summary,
            &findings,
            &cwd,
            args.strict,
            flagged,
            final_exit,
        )?;
    }

    if let Some(sarif_path) = &args.sarif_out {
        write_sarif_report(sarif_path, &findings)?;
    }

    Ok(final_exit)
}
