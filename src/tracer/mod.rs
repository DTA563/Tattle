use std::path::PathBuf;
use std::sync::Arc;

use thiserror::Error;

use crate::events::{TraceEvent, TraceSummary};

#[cfg(target_os = "linux")]
pub mod linux_ptrace;
#[cfg(target_os = "macos")]
pub mod macos_fs_usage;
#[cfg(target_os = "macos")]
pub mod macos_shim;
pub mod mock;
#[cfg(target_os = "windows")]
pub mod windows_etw;
#[cfg(target_os = "windows")]
pub mod windows_shim;

/// Decision returned by an optional interactive policy hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraceAction {
    Allow,
    Deny,
    Warn,
}

/// Callback invoked synchronously by tracers that support active gating.
pub type DecisionHook = Arc<dyn Fn(&TraceEvent) -> TraceAction + Send + Sync>;

#[derive(Clone)]
pub struct TracerConfig {
    pub command: Vec<String>,
    pub cwd: PathBuf,
    pub follow_forks: bool,
    pub capture_dns: bool,
    pub capture_env: bool,
    pub scrub_env: bool,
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
            scrub_env: false,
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
            #[cfg(target_os = "windows")]
            "win-shim" => Ok(Box::new(windows_shim::WindowsShimTracer::new())),
            #[cfg(not(target_os = "windows"))]
            "win-shim" => Err(TracerError::UnsupportedPlatform(
                "win-shim backend is only available on Windows",
            )),
            #[cfg(target_os = "windows")]
            "etw" => Ok(Box::new(windows_etw::WindowsEtwTracer::new())),
            #[cfg(not(target_os = "windows"))]
            "etw" => Err(TracerError::UnsupportedPlatform(
                "etw backend is only available on Windows",
            )),
            #[cfg(target_os = "macos")]
            "macos-shim" => Ok(Box::new(macos_shim::MacOsShimTracer::new())),
            #[cfg(not(target_os = "macos"))]
            "macos-shim" => Err(TracerError::UnsupportedPlatform(
                "macos-shim backend is only available on macOS",
            )),
            #[cfg(target_os = "macos")]
            "fs-usage" => Ok(Box::new(macos_fs_usage::MacOsFsUsageTracer::new())),
            #[cfg(not(target_os = "macos"))]
            "fs-usage" => Err(TracerError::UnsupportedPlatform(
                "fs-usage backend is only available on macOS",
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

    #[cfg(target_os = "windows")]
    {
        Ok(Box::new(windows_shim::WindowsShimTracer::new()))
    }

    #[cfg(target_os = "macos")]
    {
        Ok(Box::new(macos_shim::MacOsShimTracer::new()))
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        Err(TracerError::UnsupportedPlatform(
            "no tracing backend is available for this platform",
        ))
    }
}
