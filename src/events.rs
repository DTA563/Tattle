use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum NetProto {
    Tcp,
    Udp,
    Other(u16),
}

impl fmt::Display for NetProto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NetProto::Tcp => write!(f, "tcp"),
            NetProto::Udp => write!(f, "udp"),
            NetProto::Other(n) => write!(f, "proto-{n}"),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum EnvAccessSource {
    ExecEnv,
    GetenvCall,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub comm: String,
    pub argv: Vec<String>,
    pub context_label: Option<String>,
}

impl ProcessInfo {
    pub fn display_label(&self) -> String {
        match &self.context_label {
            Some(ctx) if !ctx.is_empty() => format!("{} [{}]", self.comm, ctx),
            _ => self.comm.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TraceEvent {
    ProcessSpawn {
        pid: u32,
        ppid: u32,
        executable: PathBuf,
        argv: Vec<String>,
        context_label: Option<String>,
    },
    ProcessExit {
        pid: u32,
        exit_code: Option<i32>,
        signal: Option<i32>,
    },
    FileRead {
        pid: u32,
        path: PathBuf,
        succeeded: bool,
    },
    FileWrite {
        pid: u32,
        path: PathBuf,
        created: bool,
        succeeded: bool,
    },
    FileDelete {
        pid: u32,
        path: PathBuf,
        succeeded: bool,
    },
    NetConnect {
        pid: u32,
        ip: IpAddr,
        port: u16,
        proto: NetProto,
        hostname: Option<String>,
    },
    DnsLookup {
        pid: u32,
        hostname: String,
        resolved_ips: Vec<IpAddr>,
    },
    EnvAccess {
        pid: u32,
        key: String,
        source: EnvAccessSource,
    },
}

impl TraceEvent {
    pub fn pid(&self) -> u32 {
        match self {
            TraceEvent::ProcessSpawn { pid, .. }
            | TraceEvent::ProcessExit { pid, .. }
            | TraceEvent::FileRead { pid, .. }
            | TraceEvent::FileWrite { pid, .. }
            | TraceEvent::FileDelete { pid, .. }
            | TraceEvent::NetConnect { pid, .. }
            | TraceEvent::DnsLookup { pid, .. }
            | TraceEvent::EnvAccess { pid, .. } => *pid,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecordedEvent {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub event: TraceEvent,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceSummary {
    pub root_pid: u32,
    pub command: Vec<String>,
    pub child_process_count: usize,
    pub exit_code: i32,
    pub events: Vec<RecordedEvent>,
    pub processes: BTreeMap<u32, ProcessInfo>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    SensitiveFileRead,
    OutboundNetwork,
    ExternalFileWrite,
    ExternalFileDelete,
    SensitiveEnvAccess,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    Allowed,
    Flagged,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvaluatedFinding {
    pub kind: FindingKind,
    pub disposition: Disposition,
    pub target: String,
    pub detail: Option<String>,
    pub process_label: String,
    pub pid: u32,
    pub count: usize,
    pub rule: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn process_display_label_formats_context() {
        let info = ProcessInfo {
            pid: 42,
            ppid: Some(1),
            comm: "node".to_string(),
            argv: vec!["node".to_string(), "install.js".to_string()],
            context_label: Some("postinstall: sketchy-pkg".to_string()),
        };
        assert_eq!(info.display_label(), "node [postinstall: sketchy-pkg]");

        let plain = ProcessInfo {
            context_label: None,
            ..info
        };
        assert_eq!(plain.display_label(), "node");
    }

    #[test]
    fn trace_event_round_trips_json() {
        let event = TraceEvent::NetConnect {
            pid: 100,
            ip: IpAddr::V4(Ipv4Addr::new(104, 16, 25, 34)),
            port: 443,
            proto: NetProto::Tcp,
            hostname: Some("registry.npmjs.org".to_string()),
        };
        let encoded = serde_json::to_string(&event).expect("serialize");
        assert!(encoded.contains("\"type\":\"net_connect\""));
        let decoded: TraceEvent = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(decoded, event);
    }

    #[test]
    fn env_access_and_dns_lookup_round_trip() {
        let dns = TraceEvent::DnsLookup {
            pid: 10,
            hostname: "pypi.org".to_string(),
            resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(151, 101, 0, 223))],
        };
        let env = TraceEvent::EnvAccess {
            pid: 10,
            key: "AWS_SECRET_ACCESS_KEY".to_string(),
            source: EnvAccessSource::ExecEnv,
        };
        assert_eq!(
            serde_json::from_str::<TraceEvent>(&serde_json::to_string(&dns).unwrap()).unwrap(),
            dns
        );
        assert_eq!(
            serde_json::from_str::<TraceEvent>(&serde_json::to_string(&env).unwrap()).unwrap(),
            env
        );
    }
}
