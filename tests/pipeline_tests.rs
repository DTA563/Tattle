use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use tattle::events::{Disposition, FindingKind, NetProto, ProcessInfo, TraceEvent};
use tattle::export::{json::render_json_report, sarif::render_sarif_report};
use tattle::policy::Policy;
use tattle::reporter::{count_flagged, render_terminal_report, ReportOptions};
use tattle::tracer::mock::MockTracer;
use tattle::tracer::{Tracer, TracerConfig};

fn sample_processes() -> BTreeMap<u32, ProcessInfo> {
    let mut map = BTreeMap::new();
    map.insert(
        1000,
        ProcessInfo {
            pid: 1000,
            ppid: None,
            comm: "npm".to_string(),
            argv: vec!["npm".to_string(), "install".to_string()],
            context_label: None,
        },
    );
    map.insert(
        1001,
        ProcessInfo {
            pid: 1001,
            ppid: Some(1000),
            comm: "node".to_string(),
            argv: vec!["node".to_string(), "postinstall.js".to_string()],
            context_label: Some("postinstall: sketchy-pkg".to_string()),
        },
    );
    map
}

#[test]
fn end_to_end_pipeline_flags_secret_read_external_write_and_unknown_host() {
    let cwd = PathBuf::from("/home/dave/app");
    let events = vec![
        // Traversal attempt that does not exist on disk must still be flagged.
        TraceEvent::FileRead {
            pid: 1001,
            path: PathBuf::from("./src/../../.env.production"),
            succeeded: false,
        },
        // Duplicate secret read from same process should deduplicate to x2.
        TraceEvent::FileRead {
            pid: 1001,
            path: PathBuf::from("/home/dave/.env.production"),
            succeeded: true,
        },
        // OS library noise should be ignored.
        TraceEvent::FileRead {
            pid: 1001,
            path: PathBuf::from("/usr/lib/x86_64-linux-gnu/libc.so.6"),
            succeeded: true,
        },
        // Write inside cwd should be ignored.
        TraceEvent::FileWrite {
            pid: 1000,
            path: PathBuf::from("/home/dave/app/node_modules/pkg/index.js"),
            created: true,
            succeeded: true,
        },
        // Write outside cwd and temp dir must be flagged.
        TraceEvent::FileWrite {
            pid: 1001,
            path: PathBuf::from("/home/dave/.bashrc"),
            created: false,
            succeeded: true,
        },
        // Delete outside cwd must be flagged.
        TraceEvent::FileDelete {
            pid: 1001,
            path: PathBuf::from("/home/dave/important.txt"),
            succeeded: true,
        },
        // Allowed registry connection should appear as [ALLOWED].
        TraceEvent::NetConnect {
            pid: 1000,
            ip: IpAddr::V4(Ipv4Addr::new(104, 16, 25, 34)),
            port: 443,
            proto: NetProto::Tcp,
            hostname: Some("registry.npmjs.org".to_string()),
        },
        // Unknown host must appear as [FLAGGED].
        TraceEvent::NetConnect {
            pid: 1001,
            ip: IpAddr::V4(Ipv4Addr::new(185, 220, 101, 4)),
            port: 80,
            proto: NetProto::Tcp,
            hostname: None,
        },
    ];

    let mut tracer = MockTracer::from_events(
        vec!["npm".to_string(), "install".to_string()],
        1000,
        0,
        sample_processes(),
        events,
    );
    let summary = tracer
        .run(&TracerConfig::new(
            vec!["npm".to_string(), "install".to_string()],
            cwd.clone(),
        ))
        .expect("mock tracer should succeed");

    let policy = Policy::default_policy().expect("default policy");
    let findings = policy.evaluate(&summary, &cwd);

    // 1 deduped sensitive read + 1 external write + 1 external delete + 1 allowed net + 1 flagged net
    assert_eq!(findings.len(), 5);
    assert_eq!(count_flagged(&findings), 4);

    let env_read = findings
        .iter()
        .find(|f| f.kind == FindingKind::SensitiveFileRead)
        .expect("env read finding");
    assert_eq!(env_read.target, "/home/dave/.env.production");
    assert_eq!(env_read.count, 2);
    assert_eq!(env_read.process_label, "node [postinstall: sketchy-pkg]");

    let allowed_net = findings
        .iter()
        .find(|f| f.kind == FindingKind::OutboundNetwork && f.disposition == Disposition::Allowed)
        .expect("allowed network finding");
    assert_eq!(allowed_net.target, "104.16.25.34:443");

    let report = render_terminal_report(
        &summary,
        &findings,
        &ReportOptions {
            strict: true,
            exit_code: 1,
            use_color: false,
            baselined_count: 0,
        },
    );
    assert!(report.contains("SENSITIVE FILE READS"));
    assert!(report.contains("OUTBOUND NETWORK CONNECTIONS"));
    assert!(report.contains("FILES WRITTEN OUTSIDE WORKSPACE"));
    assert!(report.contains("FILES DELETED OUTSIDE WORKSPACE"));
    assert!(report.contains("[ALLOWED]"));
    assert!(report.contains("[FLAGGED]"));
    assert!(report.contains("npm -> node [postinstall: sketchy-pkg]"));
    assert!(report.contains("Verdict: 4 FLAGGED EVENTS | Exit Code: 1 (strict mode)"));
}

#[test]
fn clean_trace_reports_zero_flagged_events() {
    let cwd = PathBuf::from("/home/dave/clean");
    let events = vec![TraceEvent::FileWrite {
        pid: 1000,
        path: PathBuf::from("/home/dave/clean/build.log"),
        created: true,
        succeeded: true,
    }];

    let mut tracer = MockTracer::from_events(
        vec!["echo".to_string(), "ok".to_string()],
        1000,
        0,
        sample_processes(),
        events,
    );
    let summary = tracer
        .run(&TracerConfig::new(
            vec!["echo".to_string(), "ok".to_string()],
            cwd.clone(),
        ))
        .unwrap();

    let policy = Policy::default_policy().unwrap();
    let findings = policy.evaluate(&summary, &cwd);
    assert_eq!(count_flagged(&findings), 0);

    let report = render_terminal_report(
        &summary,
        &findings,
        &ReportOptions {
            strict: true,
            exit_code: 0,
            use_color: false,
            baselined_count: 0,
        },
    );
    assert!(report.contains("No suspicious file or network activity detected."));
    assert!(report.contains("Verdict: 0 FLAGGED EVENTS | Exit Code: 0 (strict mode)"));
}

#[test]
fn exports_valid_json_and_sarif_v210_reports() {
    let cwd = PathBuf::from("/home/dave/app");
    let events = vec![
        TraceEvent::FileRead {
            pid: 1001,
            path: PathBuf::from("/home/dave/app/.env"),
            succeeded: true,
        },
        TraceEvent::FileWrite {
            pid: 1001,
            path: PathBuf::from("/home/dave/.bashrc"),
            created: false,
            succeeded: true,
        },
        TraceEvent::NetConnect {
            pid: 1000,
            ip: IpAddr::V4(Ipv4Addr::new(104, 16, 25, 34)),
            port: 443,
            proto: NetProto::Tcp,
            hostname: Some("registry.npmjs.org".to_string()),
        },
        TraceEvent::NetConnect {
            pid: 1001,
            ip: IpAddr::V4(Ipv4Addr::new(185, 220, 101, 4)),
            port: 80,
            proto: NetProto::Tcp,
            hostname: None,
        },
    ];

    let mut tracer = MockTracer::from_events(
        vec!["npm".to_string(), "install".to_string()],
        1000,
        0,
        sample_processes(),
        events,
    );
    let summary = tracer
        .run(&TracerConfig::new(
            vec!["npm".to_string(), "install".to_string()],
            cwd.clone(),
        ))
        .unwrap();
    let policy = Policy::default_policy().unwrap();
    let findings = policy.evaluate(&summary, &cwd);
    let flagged = count_flagged(&findings);

    let json_str = render_json_report(&summary, &findings, &cwd, true, flagged, 1).unwrap();
    let json_val: serde_json::Value = serde_json::from_str(&json_str).expect("valid JSON");
    assert_eq!(json_val["schema_version"], "1.0");
    assert_eq!(json_val["strict_mode"], true);
    assert_eq!(json_val["flagged_count"], 3);
    assert_eq!(json_val["exit_code"], 1);
    assert!(json_val["events"].as_array().unwrap().len() == 4);

    let sarif_str = render_sarif_report(&findings).unwrap();
    let sarif_val: serde_json::Value = serde_json::from_str(&sarif_str).expect("valid SARIF");
    assert_eq!(sarif_val["version"], "2.1.0");
    assert_eq!(
        sarif_val["$schema"],
        "https://json.schemastore.org/sarif-2.1.0.json"
    );
    let driver = &sarif_val["runs"][0]["tool"]["driver"];
    assert_eq!(driver["name"], "Tattle");
    assert_eq!(driver["rules"].as_array().unwrap().len(), 5);
    let results = sarif_val["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);
    let rule_ids: Vec<&str> = results
        .iter()
        .map(|r| r["ruleId"].as_str().unwrap())
        .collect();
    assert!(rule_ids.contains(&"TATTLE001"));
    assert!(rule_ids.contains(&"TATTLE002"));
    assert!(rule_ids.contains(&"TATTLE003"));
}

#[test]
fn baseline_suppresses_known_findings_and_flags_new_ones() {
    use tattle::baseline::Baseline;

    let cwd = PathBuf::from("/home/dave/app");
    let baseline_events = vec![TraceEvent::NetConnect {
        pid: 1000,
        ip: IpAddr::V4(Ipv4Addr::new(104, 16, 25, 34)),
        port: 443,
        proto: NetProto::Tcp,
        hostname: Some("telemetry.vendor.example".to_string()),
    }];
    let mut t1 = MockTracer::from_events(
        vec!["npm".to_string(), "install".to_string()],
        1000,
        0,
        sample_processes(),
        baseline_events,
    );
    let s1 = t1
        .run(&TracerConfig::new(
            vec!["npm".to_string(), "install".to_string()],
            cwd.clone(),
        ))
        .unwrap();
    let policy = Policy::default_policy().unwrap();
    let f1 = policy.evaluate(&s1, &cwd);
    assert_eq!(count_flagged(&f1), 1);

    let dir = tempfile::TempDir::new().unwrap();
    let baseline_path = dir.path().join("tattle-baseline.json");
    Baseline::from_findings(&f1, &cwd, None)
        .save(&baseline_path)
        .unwrap();

    // Second run has same hostname on a rotated IP plus one new unexpected connection.
    let run2_events = vec![
        TraceEvent::NetConnect {
            pid: 1000,
            ip: IpAddr::V4(Ipv4Addr::new(172, 67, 1, 2)),
            port: 443,
            proto: NetProto::Tcp,
            hostname: Some("telemetry.vendor.example".to_string()),
        },
        TraceEvent::NetConnect {
            pid: 1001,
            ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)),
            port: 443,
            proto: NetProto::Tcp,
            hostname: None,
        },
    ];
    let mut t2 = MockTracer::from_events(
        vec!["npm".to_string(), "install".to_string()],
        1000,
        0,
        sample_processes(),
        run2_events,
    );
    let s2 = t2
        .run(&TracerConfig::new(
            vec!["npm".to_string(), "install".to_string()],
            cwd.clone(),
        ))
        .unwrap();
    let f2 = policy.evaluate(&s2, &cwd);
    let loaded = Baseline::load(&baseline_path).unwrap();
    let (after, baselined) = loaded.apply(f2, &cwd, None);

    assert_eq!(baselined, 1);
    assert_eq!(count_flagged(&after), 1);

    let report = render_terminal_report(
        &s2,
        &after,
        &ReportOptions {
            strict: true,
            exit_code: 1,
            use_color: false,
            baselined_count: baselined,
        },
    );
    assert!(report.contains("[BASELINED]"));
    assert!(report.contains("(1 baselined)"));
    assert!(report.contains("198.51.100.99:443"));
}
