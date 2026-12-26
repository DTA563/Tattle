use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

use crate::events::{NetProto, ProcessInfo, RecordedEvent, TraceEvent, TraceSummary};
use crate::tracer::{Tracer, TracerConfig, TracerError};

pub struct MacOsFsUsageTracer;

impl MacOsFsUsageTracer {
    pub fn new() -> Self {
        Self
    }
}

impl Default for MacOsFsUsageTracer {
    fn default() -> Self {
        Self::new()
    }
}

fn parse_proc_pid(tokens: &[&str], default_pid: u32) -> u32 {
    if let Some(last) = tokens.last() {
        if let Some((_, pid_str)) = last.rsplit_once('.') {
            if let Ok(pid) = pid_str.parse::<u32>() {
                return pid;
            }
        }
    }
    default_pid
}

fn parse_endpoint(token: &str) -> Option<(IpAddr, u16)> {
    // Handle IPv6 `[::1]:8080` or IPv4 `127.0.0.1:8080`.
    if let Some(rest) = token.strip_prefix('[') {
        let (addr_str, port_str) = rest.split_once("]:")?;
        let ip = addr_str.parse::<IpAddr>().ok()?;
        let port = port_str.parse::<u16>().ok()?;
        return (port != 0).then_some((ip, port));
    }
    let (addr_str, port_str) = token.rsplit_once(':')?;
    let ip = addr_str.parse::<IpAddr>().ok()?;
    let port = port_str.parse::<u16>().ok()?;
    (port != 0).then_some((ip, port))
}

fn has_fs_usage_errno(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] == b' ' {
                j += 1;
            }
            let digit_start = j;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > digit_start && j < bytes.len() && bytes[j] == b']' {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Parse a single `fs_usage -w -f filesys,network <pid>` output line into a `TraceEvent`.
pub fn parse_fs_usage_line(line: &str, default_pid: u32) -> Option<TraceEvent> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 3 {
        return None;
    }

    let op = tokens[1];
    let pid = parse_proc_pid(&tokens, default_pid);
    let succeeded = !has_fs_usage_errno(line);

    match op {
        "open" | "openat" | "open_nocancel" => {
            let path = tokens
                .iter()
                .skip(2)
                .find(|t| t.starts_with('/'))
                .map(|s| PathBuf::from(*s))?;

            let flags = tokens
                .iter()
                .skip(2)
                .find(|t| t.starts_with('(') && t.ends_with(')'))
                .copied()
                .unwrap_or("");

            if flags.contains('W') || flags.contains('C') || flags.contains('T') {
                Some(TraceEvent::FileWrite {
                    pid,
                    path,
                    created: flags.contains('C'),
                    succeeded,
                })
            } else {
                Some(TraceEvent::FileRead {
                    pid,
                    path,
                    succeeded,
                })
            }
        }
        "unlink" | "unlinkat" => {
            let path = tokens
                .iter()
                .skip(2)
                .find(|t| t.starts_with('/'))
                .map(|s| PathBuf::from(*s))?;
            Some(TraceEvent::FileDelete {
                pid,
                path,
                succeeded,
            })
        }
        "connect" => {
            let (ip, port) = tokens.iter().skip(2).find_map(|t| parse_endpoint(t))?;
            let normalized = match ip {
                IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
                other => other,
            };
            Some(TraceEvent::NetConnect {
                pid,
                ip: normalized,
                port,
                proto: NetProto::Tcp,
                hostname: None,
            })
        }
        _ => None,
    }
}

impl Tracer for MacOsFsUsageTracer {
    fn name(&self) -> &'static str {
        "fs-usage"
    }

    fn run(&mut self, config: &TracerConfig) -> Result<TraceSummary, TracerError> {
        if config.command.is_empty() {
            return Err(TracerError::EmptyCommand);
        }

        if unsafe { libc::geteuid() } != 0 {
            return Err(TracerError::TracingFailed(
                "macOS fs_usage backend requires root privileges (sudo); omit --backend fs-usage to use the default interpose tracer".to_string(),
            ));
        }

        let start = Instant::now();
        let mut child = Command::new(&config.command[0])
            .args(&config.command[1..])
            .current_dir(&config.cwd)
            .spawn()
            .map_err(|err| TracerError::SpawnFailed(err.to_string()))?;

        let root_pid = child.id();

        let mut fs_usage = Command::new("/usr/bin/fs_usage")
            .args(["-w", "-f", "filesys,network", &root_pid.to_string()])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| {
                let _ = child.kill();
                let _ = child.wait();
                TracerError::TracingFailed(format!("failed to spawn /usr/bin/fs_usage: {err}"))
            })?;

        let events: Arc<Mutex<Vec<RecordedEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let reader_events = Arc::clone(&events);
        let stdout = fs_usage.stdout.take();

        let reader_thread = thread::spawn(move || {
            let Some(out) = stdout else {
                return;
            };
            let reader = BufReader::new(out);
            let mut next_seq = 2u64;
            for line in reader.lines() {
                let Ok(text) = line else {
                    break;
                };
                if let Some(event) = parse_fs_usage_line(&text, root_pid) {
                    let mut list = match reader_events.lock() {
                        Ok(g) => g,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    list.push(RecordedEvent {
                        seq: next_seq,
                        timestamp_ms: start.elapsed().as_millis() as u64,
                        event,
                    });
                    next_seq += 1;
                }
            }
        });

        let status = child.wait().map_err(|err| {
            let _ = fs_usage.kill();
            let _ = fs_usage.wait();
            TracerError::TracingFailed(format!("failed waiting for child process: {err}"))
        })?;

        let _ = fs_usage.kill();
        let _ = fs_usage.wait();
        let _ = reader_thread.join();

        let mut processes = BTreeMap::new();
        let exe = PathBuf::from(&config.command[0]);
        let comm = exe
            .file_name()
            .and_then(|n| n.to_str())
            .map(String::from)
            .unwrap_or_else(|| config.command[0].clone());
        processes.insert(
            root_pid,
            ProcessInfo {
                pid: root_pid,
                ppid: Some(std::process::id()),
                comm,
                argv: config.command.clone(),
                context_label: None,
            },
        );

        let mut recorded = vec![RecordedEvent {
            seq: 1,
            timestamp_ms: 0,
            event: TraceEvent::ProcessSpawn {
                pid: root_pid,
                ppid: std::process::id(),
                executable: exe,
                argv: config.command.clone(),
                context_label: None,
            },
        }];

        let parsed_events = match events.lock() {
            Ok(g) => g.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        recorded.extend(parsed_events);

        Ok(TraceSummary {
            root_pid,
            command: config.command.clone(),
            child_process_count: processes.len().saturating_sub(1),
            exit_code: status.code().unwrap_or(1),
            events: recorded,
            processes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn parses_fs_usage_open_unlink_and_connect_lines() {
        let open_r = "12:34:56.789012  open              F=3        (R_____)  /tmp/.env.test      0.000012   node.4321";
        assert_eq!(
            parse_fs_usage_line(open_r, 1),
            Some(TraceEvent::FileRead {
                pid: 4321,
                path: PathBuf::from("/tmp/.env.test"),
                succeeded: true,
            })
        );

        let open_w = "12:34:56.789012  open              F=4        (WC____)  /tmp/out.txt        0.000015   node.4321";
        assert_eq!(
            parse_fs_usage_line(open_w, 1),
            Some(TraceEvent::FileWrite {
                pid: 4321,
                path: PathBuf::from("/tmp/out.txt"),
                created: true,
                succeeded: true,
            })
        );

        let unlink = "12:34:56.789012  unlink                                 /tmp/old.txt        0.000020   node.4321";
        assert_eq!(
            parse_fs_usage_line(unlink, 1),
            Some(TraceEvent::FileDelete {
                pid: 4321,
                path: PathBuf::from("/tmp/old.txt"),
                succeeded: true,
            })
        );

        let connect = "12:34:56.789012  connect           S=5        127.0.0.1:8080             0.000030   python.99";
        assert_eq!(
            parse_fs_usage_line(connect, 1),
            Some(TraceEvent::NetConnect {
                pid: 99,
                ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                port: 8080,
                proto: NetProto::Tcp,
                hostname: None,
            })
        );

        let denied = "12:34:56.789012  open              [ 13]      (R_____)  /tmp/.env.secret    0.000008   node.4321";
        assert_eq!(
            parse_fs_usage_line(denied, 1),
            Some(TraceEvent::FileRead {
                pid: 4321,
                path: PathBuf::from("/tmp/.env.secret"),
                succeeded: false,
            })
        );
    }
}
