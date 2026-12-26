use std::path::PathBuf;
use std::sync::Arc;

use thiserror::Error;

use crate::events::{TraceEvent, TraceSummary};

#[cfg(target_os = "linux")]
pub mod linux_ptrace;
pub mod mock;

/// Decision returned by an optional interactive policy hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraceAction {
    Allow,
    Deny,
    Warn,
}

/// Callback invoked synchronously by tracers that support active gating (Phase 3).
pub type DecisionHook = Arc<dyn Fn(&TraceEvent) -> TraceAction + Send + Sync>;

#[derive(Clone)]
pub struct TracerConfig {
    pub command: Vec<String>,
    pub cwd: PathBuf,
    pub follow_forks: bool,
    pub capture_dns: bool,
    pub capture_env: bool,
    pub backend: Option<String>,
    pub decision_hook: Option<DecisionHook>,
}

impl TracerConfig {
    pub fn new(command: Vec<String>, cwd: PathBuf) -> Self {
        Self {
            command,
            cwd,
            follow_forks: true,
            capture_dns: true,
            capture_env: false,
            backend: None,
            decision_hook: None,
        }
    }
}

#[derive(Debug, Error)]
pub enum TracerError {
    #[error("no command provided to trace")]
    EmptyCommand,

    #[error("failed to spawn traced process: {0}")]
    SpawnFailed(String),

    #[error("tracing failed: {0}")]
    TracingFailed(String),

    #[error("unsupported platform or backend: {0}")]
    UnsupportedPlatform(&'static str),
}

pub trait Tracer {
    fn name(&self) -> &'static str;
    fn run(&mut self, config: &TracerConfig) -> Result<TraceSummary, TracerError>;
}

/// Construct the default OS tracing backend for the current platform.
pub fn default_tracer(backend: Option<&str>) -> Result<Box<dyn Tracer>, TracerError> {
    if let Some(requested) = backend {
        return match requested {
            #[cfg(target_os = "linux")]
            "ptrace" => Ok(Box::new(linux_ptrace::LinuxPtraceTracer::new())),
            #[cfg(not(target_os = "linux"))]
            "ptrace" => Err(TracerError::UnsupportedPlatform(
                "ptrace backend is only available on Linux",
            )),
            "etw" => Err(TracerError::UnsupportedPlatform(
                "Windows ETW backend is planned for Phase 3",
            )),
            "fs-usage" => Err(TracerError::UnsupportedPlatform(
                "macOS fs_usage backend is planned for Phase 3",
            )),
            _ => Err(TracerError::UnsupportedPlatform(
                "unknown tracing backend requested",
            )),
        };
    }

    #[cfg(target_os = "linux")]
    {
        Ok(Box::new(linux_ptrace::LinuxPtraceTracer::new()))
    }

    #[cfg(not(target_os = "linux"))]
    {
        Err(TracerError::UnsupportedPlatform(
            "native tracing on Windows/macOS lands in Phase 3; run on Linux (or WSL2/CI) for live ptrace tracing",
        ))
    }
}
