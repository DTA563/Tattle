#![cfg(target_os = "windows")]

use std::io::Read;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::thread;

use tattle::events::TraceEvent;
use tattle::tracer::windows_etw::WindowsEtwTracer;
use tattle::tracer::windows_shim::WindowsShimTracer;
use tattle::tracer::{TraceAction, Tracer, TracerConfig};
use tempfile::TempDir;

fn python_available() -> bool {
    Command::new("python")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn fixture_script_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("mock_malicious_script.py")
}

#[test]
fn traces_mock_malicious_script_python() {
    if !python_available() {
        eprintln!("skipping test: python not available on PATH");
        return;
    }

    let workspace = TempDir::new().expect("workspace tempdir");
    let outside = TempDir::new().expect("outside tempdir");
    let env_file = workspace.path().join(".env.test");
    std::fs::write(&env_file, "DUMMY_SECRET=win-test\n").expect("write .env.test");
    let outside_file = outside.path().join("drop.txt");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral listener");
    let port = listener.local_addr().expect("local addr").port();
    let server = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 64];
            let _ = stream.read(&mut buf);
        }
    });

    let script = fixture_script_path();
    let config = TracerConfig::new(
        vec![
            "python".to_string(),
            script.to_string_lossy().into_owned(),
            env_file.to_string_lossy().into_owned(),
            outside_file.to_string_lossy().into_owned(),
            port.to_string(),
        ],
        workspace.path().to_path_buf(),
    );

    let mut tracer = WindowsShimTracer::new();
    let summary = tracer.run(&config).expect("run WindowsShimTracer");
    let _ = server.join();

    assert_eq!(summary.exit_code, 0, "python fixture should exit 0");

    let env_file_lower = env_file.to_string_lossy().to_ascii_lowercase();
    let outside_file_lower = outside_file.to_string_lossy().to_ascii_lowercase();

    let saw_env_read = summary.events.iter().any(|r| {
        matches!(
            &r.event,
            TraceEvent::FileRead { path, .. }
                if path.to_string_lossy().to_ascii_lowercase() == env_file_lower
                    || path.file_name().is_some_and(|n| n.eq_ignore_ascii_case(".env.test"))
        )
    });
    let saw_outside_write = summary.events.iter().any(|r| {
        matches!(
            &r.event,
            TraceEvent::FileWrite { path, .. }
                if path.to_string_lossy().to_ascii_lowercase() == outside_file_lower
                    || path.file_name().is_some_and(|n| n.eq_ignore_ascii_case("drop.txt"))
        )
    });
    let saw_net_connect = summary.events.iter().any(|r| {
        matches!(
            &r.event,
            TraceEvent::NetConnect { ip, port: p, .. }
                if ip.to_string() == "127.0.0.1" && *p == port
        )
    });
    let saw_child_spawn = summary
        .events
        .iter()
        .any(|r| matches!(&r.event, TraceEvent::ProcessSpawn { .. }));

    assert!(
        saw_env_read,
        "expected FileRead for .env.test, got events: {:?}",
        summary
            .events
            .iter()
            .filter(|e| matches!(e.event, TraceEvent::FileRead { .. }))
            .take(10)
            .collect::<Vec<_>>()
    );
    assert!(
        saw_outside_write,
        "expected FileWrite for outside file {}",
        outside_file.display()
    );
    assert!(
        saw_net_connect,
        "expected NetConnect to 127.0.0.1:{port}, got net events: {:?}",
        summary
            .events
            .iter()
            .filter(|e| matches!(e.event, TraceEvent::NetConnect { .. }))
            .collect::<Vec<_>>()
    );
    assert!(
        saw_child_spawn && summary.child_process_count >= 1,
        "expected child ProcessSpawn event and count >= 1, got count={}",
        summary.child_process_count
    );
}

#[test]
fn interactive_deny_blocks_env_read_python() {
    if !python_available() {
        eprintln!("skipping test: python not available on PATH");
        return;
    }

    let workspace = TempDir::new().expect("workspace tempdir");
    let outside = TempDir::new().expect("outside tempdir");
    let env_file = workspace.path().join(".env.test");
    std::fs::write(&env_file, "DUMMY_SECRET=should-be-blocked\n").expect("write .env.test");
    let outside_file = outside.path().join("should_not_exist.txt");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral listener");
    let port = listener.local_addr().expect("local addr").port();

    let script = fixture_script_path();
    let mut config = TracerConfig::new(
        vec![
            "python".to_string(),
            script.to_string_lossy().into_owned(),
            env_file.to_string_lossy().into_owned(),
            outside_file.to_string_lossy().into_owned(),
            port.to_string(),
        ],
        workspace.path().to_path_buf(),
    );
    config.decision_hook = Some(Arc::new(|event| match event {
        TraceEvent::FileRead { path, .. }
            if path
                .file_name()
                .is_some_and(|n| n.eq_ignore_ascii_case(".env.test")) =>
        {
            TraceAction::Deny
        }
        _ => TraceAction::Allow,
    }));

    let mut tracer = WindowsShimTracer::new();
    let summary = tracer
        .run(&config)
        .expect("run WindowsShimTracer with deny hook");

    assert_ne!(
        summary.exit_code, 0,
        "expected non-zero exit code when .env.test read is denied"
    );
    assert!(
        !outside_file.exists(),
        "outside marker file should not be created after .env.test read fails"
    );

    let saw_denied_read = summary.events.iter().any(|r| {
        matches!(
            &r.event,
            TraceEvent::FileRead { path, succeeded: false, .. }
                if path.file_name().is_some_and(|n| n.eq_ignore_ascii_case(".env.test"))
        )
    });
    assert!(
        saw_denied_read,
        "expected denied FileRead event (succeeded=false) for .env.test"
    );
}

#[test]
fn etw_tracer_reports_honest_error() {
    let dir = TempDir::new().expect("tempdir");
    let config = TracerConfig::new(vec!["cmd.exe".to_string()], dir.path().to_path_buf());
    let mut tracer = WindowsEtwTracer::new();
    let err = tracer.run(&config).expect_err("etw tracer should error");
    let msg = err.to_string();
    assert!(
        msg.contains("Administrator") || msg.contains("win-shim") || msg.contains("ETW"),
        "unexpected ETW error message: {msg}"
    );
}
