use std::path::{Path, PathBuf};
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

/// Locate a companion cdylib (hook DLL / preload `.so` or `.dylib`).
///
/// Checks, in order:
/// 1. Explicit path from `env_var` (if set and exists as a file).
/// 2. Ancestors of `current_exe()` up to 7 levels (covering `target/<profile>/`,
///    `target/<profile>/deps/`, and Cargo 1.101 `target/<profile>/build/<pkg>/<hash>/out/`).
/// 3. `target/debug/<file_name>` and `target/release/<file_name>` relative to CWD
///    and `CARGO_MANIFEST_DIR` (if set at runtime).
pub(crate) fn locate_companion_lib(env_var: &str, file_name: &str) -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os(env_var) {
        let path = PathBuf::from(explicit);
        if path.is_file() {
            return Some(path);
        }
    }

    if let Ok(exe) = std::env::current_exe() {
        if let Some(found) = locate_companion_lib_from(&exe, file_name) {
            return Some(found);
        }
        if let Ok(canon) = std::fs::canonicalize(&exe) {
            if canon != exe {
                if let Some(found) = locate_companion_lib_from(&canon, file_name) {
                    return Some(found);
                }
            }
        }
    }

    for base in [
        Some(PathBuf::from(".")),
        std::env::var_os("CARGO_MANIFEST_DIR").map(PathBuf::from),
    ]
    .into_iter()
    .flatten()
    {
        for profile in ["debug", "release"] {
            let candidate = base.join("target").join(profile).join(file_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    None
}

fn locate_companion_lib_from(exe_path: &Path, file_name: &str) -> Option<PathBuf> {
    for dir in exe_path.ancestors().skip(1).take(7) {
        let direct = dir.join(file_name);
        if direct.is_file() {
            return Some(direct);
        }
        let in_deps = dir.join("deps").join(file_name);
        if in_deps.is_file() {
            return Some(in_deps);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locates_companion_lib_across_cargo_1101_build_dir_layout() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let profile_dir = tmp.path().join("target").join("debug");
        let lib_path = profile_dir.join("libtattle_test.so");
        let nested_out = profile_dir
            .join("build")
            .join("tattle")
            .join("abc123def456")
            .join("out");
        std::fs::create_dir_all(&nested_out).expect("create nested out dir");
        std::fs::write(&lib_path, b"stub").expect("write stub lib");

        let fake_exe = nested_out.join("integration_test");
        let found = locate_companion_lib_from(&fake_exe, "libtattle_test.so");
        assert_eq!(found.as_deref(), Some(lib_path.as_path()));
    }

    #[cfg(unix)]
    #[test]
    fn locates_companion_lib_through_canonicalized_symlink() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let libexec = tmp.path().join("libexec");
        let bin = tmp.path().join("bin");
        std::fs::create_dir_all(&libexec).expect("libexec");
        std::fs::create_dir_all(&bin).expect("bin");
        let real_exe = libexec.join("tattle");
        let real_lib = libexec.join("libtattle_test.so");
        std::fs::write(&real_exe, b"bin").expect("exe");
        std::fs::write(&real_lib, b"lib").expect("lib");
        let link = bin.join("tattle");
        std::os::unix::fs::symlink(&real_exe, &link).expect("symlink");

        assert!(locate_companion_lib_from(&link, "libtattle_test.so").is_none());
        let canon = std::fs::canonicalize(&link).expect("canonicalize");
        let expected_lib = std::fs::canonicalize(&real_lib).expect("canonicalize lib");
        assert_eq!(
            locate_companion_lib_from(&canon, "libtattle_test.so").as_deref(),
            Some(expected_lib.as_path())
        );
    }
}
