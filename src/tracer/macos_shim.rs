use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{BufRead, BufReader, Write};
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::Deserialize;

use crate::dns::DnsCache;
use crate::events::{
    EnvAccessSource, NetProto, ProcessInfo, RecordedEvent, TraceEvent, TraceSummary,
};
use crate::policy::Policy;
use crate::tracer::{DecisionHook, TraceAction, Tracer, TracerConfig, TracerError};

const DYLIB_NAME: &str = "libtattle_macos_preload.dylib";
const SIP_PREFIXES: &[&str] = &["/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/System/"];

static SOCKET_NONCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Deserialize)]
struct WireMessage {
    #[serde(default)]
    gate: bool,
    event: WireEvent,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum WireEvent {
    ProcessSpawn {
        pid: u32,
        ppid: u32,
        executable: String,
        #[serde(default)]
        argv: Vec<String>,
    },
    FileRead {
        pid: u32,
        path: String,
        succeeded: bool,
    },
    FileWrite {
        pid: u32,
        path: String,
        created: bool,
        succeeded: bool,
    },
    FileDelete {
        pid: u32,
        path: String,
        succeeded: bool,
    },
    NetConnect {
        pid: u32,
        ip: String,
        port: u16,
        #[serde(default = "default_proto")]
        proto: String,
    },
    DnsLookup {
        pid: u32,
        hostname: String,
        #[serde(default)]
        resolved_ips: Vec<String>,
    },
    EnvAccess {
        pid: u32,
        key: String,
        #[serde(default)]
        source: String,
    },
}

fn default_proto() -> String {
    "tcp".to_string()
}

struct SocketDir {
    dir: PathBuf,
    sock_path: PathBuf,
}

impl SocketDir {
    fn create() -> Result<Self, TracerError> {
        let pid = std::process::id();
        for _ in 0..32 {
            let nonce = SOCKET_NONCE.fetch_add(1, Ordering::Relaxed);
            // Keep the socket path short on macOS where sockaddr_un.sun_path is limited to 104 bytes.
            let dir = PathBuf::from(format!("/tmp/tattle-{pid}-{nonce}"));
            match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => {
                    let sock_path = dir.join("s.sock");
                    return Ok(Self { dir, sock_path });
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(TracerError::TracingFailed(format!(
                        "failed to create IPC socket directory {}: {err}",
                        dir.display()
                    )));
                }
            }
        }
        Err(TracerError::TracingFailed(
            "failed to allocate unique IPC socket directory under /tmp".to_string(),
        ))
    }
}

impl Drop for SocketDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct Recorder {
    start: Instant,
    next_seq: u64,
    events: Vec<RecordedEvent>,
    processes: BTreeMap<u32, ProcessInfo>,
    dns_cache: DnsCache,
}

impl Recorder {
    fn new(capture_dns: bool) -> Self {
        Self {
            start: Instant::now(),
            next_seq: 1,
            events: Vec::new(),
            processes: BTreeMap::new(),
            dns_cache: if capture_dns {
                DnsCache::from_system_hosts()
            } else {
                DnsCache::new()
            },
        }
    }

    fn record(&mut self, event: TraceEvent) {
        match &event {
            TraceEvent::ProcessSpawn {
                pid,
                ppid,
                executable,
                argv,
                context_label,
            } => {
                let comm = executable
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(String::from)
                    .unwrap_or_else(|| executable.to_string_lossy().into_owned());
                self.processes.entry(*pid).or_insert_with(|| ProcessInfo {
                    pid: *pid,
                    ppid: Some(*ppid),
                    comm,
                    argv: argv.clone(),
                    context_label: context_label.clone(),
                });
            }
            TraceEvent::DnsLookup {
                hostname,
                resolved_ips,
                ..
            } => {
                for ip in resolved_ips {
                    self.dns_cache.insert(*ip, hostname.clone());
                }
            }
            _ => {}
        }

        let seq = self.next_seq;
        self.next_seq += 1;
        let timestamp_ms = self.start.elapsed().as_millis() as u64;
        self.events.push(RecordedEvent {
            seq,
            timestamp_ms,
            event,
        });
    }

    fn convert_wire(&self, wire: WireEvent) -> Option<TraceEvent> {
        match wire {
            WireEvent::ProcessSpawn {
                pid,
                ppid,
                executable,
                argv,
            } => Some(TraceEvent::ProcessSpawn {
                pid,
                ppid,
                executable: PathBuf::from(executable),
                argv,
                context_label: None,
            }),
            WireEvent::FileRead {
                pid,
                path,
                succeeded,
            } => Some(TraceEvent::FileRead {
                pid,
                path: PathBuf::from(path),
                succeeded,
            }),
            WireEvent::FileWrite {
                pid,
                path,
                created,
                succeeded,
            } => Some(TraceEvent::FileWrite {
                pid,
                path: PathBuf::from(path),
                created,
                succeeded,
            }),
            WireEvent::FileDelete {
                pid,
                path,
                succeeded,
            } => Some(TraceEvent::FileDelete {
                pid,
                path: PathBuf::from(path),
                succeeded,
            }),
            WireEvent::NetConnect {
                pid,
                ip,
                port,
                proto,
            } => {
                let parsed_ip: IpAddr = ip.parse().ok()?;
                let normalized_ip = match parsed_ip {
                    IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(parsed_ip),
                    other => other,
                };
                let net_proto = match proto.as_str() {
                    "udp" => NetProto::Udp,
                    "tcp" => NetProto::Tcp,
                    _ => NetProto::Tcp,
                };
                let hostname = self.dns_cache.lookup(&normalized_ip).map(String::from);
                Some(TraceEvent::NetConnect {
                    pid,
                    ip: normalized_ip,
                    port,
                    proto: net_proto,
                    hostname,
                })
            }
            WireEvent::DnsLookup {
                pid,
                hostname,
                resolved_ips,
            } => {
                let ips: Vec<IpAddr> = resolved_ips
                    .into_iter()
                    .filter_map(|s| s.parse::<IpAddr>().ok())
                    .map(|ip| match ip {
                        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
                        other => other,
                    })
                    .collect();
                Some(TraceEvent::DnsLookup {
                    pid,
                    hostname,
                    resolved_ips: ips,
                })
            }
            WireEvent::EnvAccess { pid, key, source } => {
                if key.starts_with("TATTLE_") {
                    return None;
                }
                let src = match source.as_str() {
                    "exec_env" => EnvAccessSource::ExecEnv,
                    _ => EnvAccessSource::GetenvCall,
                };
                Some(TraceEvent::EnvAccess {
                    pid,
                    key,
                    source: src,
                })
            }
        }
    }
}

pub struct MacOsShimTracer;

impl MacOsShimTracer {
    pub fn new() -> Self {
        Self
    }
}

impl Default for MacOsShimTracer {
    fn default() -> Self {
        Self::new()
    }
}

fn locate_preload_dylib() -> Result<PathBuf, TracerError> {
    if let Ok(explicit) = std::env::var("TATTLE_MACOS_PRELOAD") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Ok(p);
        }
    }

    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            let direct = exe_dir.join(DYLIB_NAME);
            if direct.is_file() {
                return Ok(direct);
            }
            // Integration tests run from target/<profile>/deps/.
            if let Some(parent) = exe_dir.parent() {
                let up = parent.join(DYLIB_NAME);
                if up.is_file() {
                    return Ok(up);
                }
            }
        }
    }

    Err(TracerError::TracingFailed(format!(
        "could not locate {DYLIB_NAME}; set TATTLE_MACOS_PRELOAD or build tattle-macos-preload"
    )))
}

fn resolve_executable(cmd0: &str, cwd: &Path) -> Option<PathBuf> {
    let candidate = Path::new(cmd0);
    if cmd0.contains('/') {
        let joined = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            cwd.join(candidate)
        };
        return joined.is_file().then_some(joined);
    }

    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let full = dir.join(candidate);
        if let Ok(meta) = std::fs::metadata(&full) {
            if meta.is_file() && (meta.permissions().mode() & 0o111) != 0 {
                return Some(full);
            }
        }
    }
    None
}

fn is_sip_protected(path: &Path) -> bool {
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let s = resolved.to_string_lossy();
    SIP_PREFIXES.iter().any(|prefix| s.starts_with(prefix))
}

struct EnvScrubber {
    sensitive: GlobSet,
    allow: GlobSet,
}

impl EnvScrubber {
    fn from_cwd(cwd: &Path) -> Self {
        let policy = Policy::load_or_default(None, cwd)
            .or_else(|_| Policy::default_policy())
            .ok();

        let (sensitive, allow) = match policy {
            Some(p) => (
                compile_ci_globs(&p.config.env.sensitive_keys),
                compile_ci_globs(&p.config.env.allow_inherit),
            ),
            None => (GlobSet::empty(), GlobSet::empty()),
        };

        Self { sensitive, allow }
    }

    fn should_scrub(&self, key: &str) -> bool {
        if key.starts_with("TATTLE_") {
            return false;
        }
        if self.allow.is_match(key) {
            return false;
        }
        self.sensitive.is_match(key)
    }
}

fn compile_ci_globs(patterns: &[String]) -> GlobSet {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        if let Ok(glob) = GlobBuilder::new(pat).case_insensitive(true).build() {
            builder.add(glob);
        }
    }
    builder.build().unwrap_or_else(|_| GlobSet::empty())
}

fn handle_client(
    stream: UnixStream,
    recorder: Arc<Mutex<Recorder>>,
    decision_hook: Option<DecisionHook>,
) {
    let mut writer = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut reader = BufReader::new(stream);
    let mut line = String::new();

    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let Ok(msg) = serde_json::from_str::<WireMessage>(trimmed) else {
            continue;
        };

        let event = {
            let rec = match recorder.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            rec.convert_wire(msg.event)
        };

        let Some(trace_event) = event else {
            if msg.gate {
                let _ = writer.write_all(b"A");
            }
            continue;
        };

        if msg.gate {
            let action = match &decision_hook {
                Some(hook) => hook(&trace_event),
                None => TraceAction::Allow,
            };

            let reply = if action == TraceAction::Deny {
                // On deny, record the blocked event now since the shim will not make the real syscall.
                let mut rec = match recorder.lock() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                rec.record(trace_event);
                b"D"
            } else {
                b"A"
            };

            if writer.write_all(reply).is_err() {
                break;
            }
        } else {
            let mut rec = match recorder.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            rec.record(trace_event);
        }
    }
}

impl Tracer for MacOsShimTracer {
    fn name(&self) -> &'static str {
        "macos-shim"
    }

    fn run(&mut self, config: &TracerConfig) -> Result<TraceSummary, TracerError> {
        if config.command.is_empty() {
            return Err(TracerError::EmptyCommand);
        }

        if let Some(resolved) = resolve_executable(&config.command[0], &config.cwd) {
            if is_sip_protected(&resolved) {
                eprintln!(
                    "tattle: warning: '{}' is under a macOS SIP-protected path; System Integrity Protection strips DYLD_INSERT_LIBRARIES from Apple system binaries (use a non-SIP binary or sudo --backend fs-usage)",
                    resolved.display()
                );
            }
        }

        let dylib_path = locate_preload_dylib()?;
        let socket_dir = SocketDir::create()?;
        let listener = UnixListener::bind(&socket_dir.sock_path).map_err(|err| {
            TracerError::TracingFailed(format!(
                "failed to bind Unix socket {}: {err}",
                socket_dir.sock_path.display()
            ))
        })?;

        let recorder = Arc::new(Mutex::new(Recorder::new(config.capture_dns)));
        let stop = Arc::new(AtomicBool::new(false));
        let hook = config.decision_hook.clone();

        let accept_recorder = Arc::clone(&recorder);
        let accept_stop = Arc::clone(&stop);
        let accept_hook = hook.clone();
        let accept_thread = thread::spawn(move || {
            let mut clients = Vec::new();
            for incoming in listener.incoming() {
                if accept_stop.load(Ordering::Acquire) {
                    break;
                }
                match incoming {
                    Ok(stream) => {
                        let client_rec = Arc::clone(&accept_recorder);
                        let client_hook = accept_hook.clone();
                        clients.push(thread::spawn(move || {
                            handle_client(stream, client_rec, client_hook);
                        }));
                    }
                    Err(_) => {
                        if accept_stop.load(Ordering::Acquire) {
                            break;
                        }
                    }
                }
            }
            for client in clients {
                let _ = client.join();
            }
        });

        let scrubber = if config.scrub_env {
            Some(EnvScrubber::from_cwd(&config.cwd))
        } else {
            None
        };

        let mut child_env: Vec<(OsString, OsString)> = Vec::new();
        let mut initial_env_keys: Vec<String> = Vec::new();
        let mut existing_dyld: Option<OsString> = None;

        for (k, v) in std::env::vars_os() {
            let key_str = k.to_string_lossy();
            if key_str == "DYLD_INSERT_LIBRARIES" {
                existing_dyld = Some(v);
                continue;
            }
            if matches!(
                key_str.as_ref(),
                "TATTLE_IPC_SOCK" | "TATTLE_CAPTURE_ENV" | "TATTLE_INTERACTIVE"
            ) {
                continue;
            }
            if let Some(ref sc) = scrubber {
                if sc.should_scrub(&key_str) {
                    continue;
                }
            }
            if config.capture_env && !key_str.starts_with("TATTLE_") {
                initial_env_keys.push(key_str.into_owned());
            }
            child_env.push((k, v));
        }

        let dyld_value = match existing_dyld {
            Some(prev) if !prev.is_empty() => {
                let mut combined = prev;
                combined.push(":");
                combined.push(dylib_path.as_os_str());
                combined
            }
            _ => dylib_path.as_os_str().to_os_string(),
        };

        child_env.push((OsString::from("DYLD_INSERT_LIBRARIES"), dyld_value));
        child_env.push((
            OsString::from("TATTLE_IPC_SOCK"),
            socket_dir.sock_path.as_os_str().to_os_string(),
        ));
        child_env.push((
            OsString::from("TATTLE_CAPTURE_ENV"),
            OsString::from(if config.capture_env { "1" } else { "0" }),
        ));
        child_env.push((
            OsString::from("TATTLE_INTERACTIVE"),
            OsString::from(if config.decision_hook.is_some() {
                "1"
            } else {
                "0"
            }),
        ));

        let mut cmd = Command::new(&config.command[0]);
        cmd.args(&config.command[1..])
            .current_dir(&config.cwd)
            .env_clear()
            .envs(child_env);

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) => {
                stop.store(true, Ordering::Release);
                let _ = UnixStream::connect(&socket_dir.sock_path);
                let _ = accept_thread.join();
                return Err(TracerError::SpawnFailed(err.to_string()));
            }
        };

        let root_pid = child.id();
        {
            let mut rec = match recorder.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            let exe = PathBuf::from(&config.command[0]);
            rec.record(TraceEvent::ProcessSpawn {
                pid: root_pid,
                ppid: std::process::id(),
                executable: exe,
                argv: config.command.clone(),
                context_label: None,
            });
            for key in initial_env_keys {
                rec.record(TraceEvent::EnvAccess {
                    pid: root_pid,
                    key,
                    source: EnvAccessSource::ExecEnv,
                });
            }
        }

        let status = match child.wait() {
            Ok(s) => s,
            Err(err) => {
                stop.store(true, Ordering::Release);
                let _ = UnixStream::connect(&socket_dir.sock_path);
                let _ = accept_thread.join();
                return Err(TracerError::TracingFailed(format!(
                    "failed waiting for child process: {err}"
                )));
            }
        };

        let exit_code = status.code().unwrap_or(1);

        stop.store(true, Ordering::Release);
        let _ = UnixStream::connect(&socket_dir.sock_path);
        let _ = accept_thread.join();

        let rec = match recorder.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let child_process_count = rec.processes.len().saturating_sub(1);

        Ok(TraceSummary {
            root_pid,
            command: config.command.clone(),
            child_process_count,
            exit_code,
            events: rec.events.clone(),
            processes: rec.processes.clone(),
        })
    }
}
