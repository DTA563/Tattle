#![cfg(target_os = "linux")]

use std::io::Read;
use std::net::TcpListener;
use std::thread;

use assert_cmd::Command;
use tempfile::TempDir;

fn spawn_local_listener() -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().expect("local_addr").port();
    let handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 128];
            let _ = stream.read(&mut buf);
        }
    });
    (port, handle)
}

#[test]
fn traces_shell_fixture_and_flags_all_behaviors_in_strict_mode() {
    let workspace = TempDir::new().expect("workspace tempdir");
    let outside = TempDir::new().expect("outside tempdir");

    let env_file = workspace.path().join(".env.test");
    std::fs::write(&env_file, "SECRET_TOKEN=dummy\n").expect("write dummy env");
    let outside_file = outside.path().join("dropped_payload.txt");
    // Use a subdirectory inside /tmp? Wait: /tmp is allowed by allow_temp_dir by default!
    // Write under a synthetic non-temp path? No, create a custom policy disabling allow_temp_dir!
    let policy_path = workspace.path().join(".tattle.toml");
    std::fs::write(
        &policy_path,
        r#"
[workspace]
allow_write_inside_cwd = true
allow_temp_dir = false

[sensitive_paths]
deny_read = ["**/.env", "**/.env.*"]

[network]
allowed_hosts = ["registry.npmjs.org"]
allow_loopback = false
"#,
    )
    .expect("write policy");

    let (port, handle) = spawn_local_listener();
    let script = format!(
        "{}/tests/fixtures/mock_malicious_script.sh",
        env!("CARGO_MANIFEST_DIR")
    );

    let output = Command::cargo_bin("tattle")
        .expect("tattle binary")
        .current_dir(workspace.path())
        .args([
            "run",
            "--policy",
            policy_path.to_str().unwrap(),
            "--strict",
            "--",
            "sh",
            &script,
            env_file.to_str().unwrap(),
            outside_file.to_str().unwrap(),
            &port.to_string(),
        ])
        .output()
        .expect("run tattle");

    let _ = handle.join();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(
        output.status.code(),
        Some(1),
        "expected exit 1 under --strict\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains(".env.test"),
        "stdout missing .env.test:\n{stdout}"
    );
    assert!(
        stdout.contains("dropped_payload.txt"),
        "stdout missing dropped_payload.txt:\n{stdout}"
    );
    assert!(
        stdout.contains(&format!("127.0.0.1:{port}")),
        "stdout missing loopback socket 127.0.0.1:{port}:\n{stdout}"
    );
    assert!(
        stdout.contains("[FLAGGED]"),
        "stdout missing [FLAGGED]:\n{stdout}"
    );
}

#[test]
fn traces_python_fixture_and_preserves_zero_exit_without_strict() {
    let workspace = TempDir::new().expect("workspace tempdir");
    let outside = TempDir::new().expect("outside tempdir");

    let env_file = workspace.path().join(".env.test");
    std::fs::write(&env_file, "API_KEY=not-real\n").expect("write dummy env");
    let outside_file = outside.path().join("dropped_py.txt");

    let policy_path = workspace.path().join(".tattle.toml");
    std::fs::write(
        &policy_path,
        r#"
[workspace]
allow_write_inside_cwd = true
allow_temp_dir = false

[sensitive_paths]
deny_read = ["**/.env", "**/.env.*"]

[network]
allowed_hosts = ["pypi.org"]
allow_loopback = false
"#,
    )
    .expect("write policy");

    let (port, handle) = spawn_local_listener();
    let script = format!(
        "{}/tests/fixtures/mock_malicious_script.py",
        env!("CARGO_MANIFEST_DIR")
    );

    let output = Command::cargo_bin("tattle")
        .expect("tattle binary")
        .current_dir(workspace.path())
        .args([
            "run",
            "--policy",
            policy_path.to_str().unwrap(),
            "--",
            "python3",
            &script,
            env_file.to_str().unwrap(),
            outside_file.to_str().unwrap(),
            &port.to_string(),
        ])
        .output()
        .expect("run tattle");

    let _ = handle.join();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(
        output.status.code(),
        Some(0),
        "expected child exit 0 without --strict\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains(".env.test"),
        "stdout missing .env.test:\n{stdout}"
    );
    assert!(
        stdout.contains("dropped_py.txt"),
        "stdout missing dropped_py.txt:\n{stdout}"
    );
    assert!(
        stdout.contains(&format!("127.0.0.1:{port}")),
        "stdout missing socket:\n{stdout}"
    );
}

#[test]
fn traces_multithreaded_and_sigpipe_workload_without_deadlock() {
    let workspace = TempDir::new().expect("workspace tempdir");
    let json_out = workspace.path().join("trace.json");
    let sarif_out = workspace.path().join("results.sarif");
    let script = format!(
        "{}/tests/fixtures/stress_threads.py",
        env!("CARGO_MANIFEST_DIR")
    );

    let output = Command::cargo_bin("tattle")
        .expect("tattle binary")
        .current_dir(workspace.path())
        .args([
            "run",
            "--json-out",
            json_out.to_str().unwrap(),
            "--sarif-out",
            sarif_out.to_str().unwrap(),
            "--",
            "python3",
            &script,
        ])
        .output()
        .expect("run tattle");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(0),
        "expected exit 0 on stress fixture\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    let json_body = std::fs::read_to_string(&json_out).expect("read json output");
    let json_val: serde_json::Value = serde_json::from_str(&json_body).expect("valid JSON");
    assert_eq!(json_val["schema_version"], "1.0");
    assert!(json_val["child_process_count"].as_u64().unwrap_or(0) >= 8);

    let sarif_body = std::fs::read_to_string(&sarif_out).expect("read sarif output");
    let sarif_val: serde_json::Value = serde_json::from_str(&sarif_body).expect("valid SARIF");
    assert_eq!(sarif_val["version"], "2.1.0");
}

#[test]
fn correlates_dns_response_to_outbound_connect_hostname() {
    let workspace = TempDir::new().expect("workspace tempdir");
    let policy_path = workspace.path().join(".tattle.toml");
    std::fs::write(
        &policy_path,
        r#"
[workspace]
allow_write_inside_cwd = true
allow_temp_dir = true

[network]
allowed_hosts = ["github.com"]
allow_loopback = false
"#,
    )
    .expect("write policy");

    let json_out = workspace.path().join("dns_trace.json");
    let py_snippet = "import socket; info = socket.getaddrinfo('github.com', 443, type=socket.SOCK_STREAM)[0]; s = socket.create_connection(info[4][:2], timeout=10); s.close()";

    let output = Command::cargo_bin("tattle")
        .expect("tattle binary")
        .current_dir(workspace.path())
        .args([
            "run",
            "--policy",
            policy_path.to_str().unwrap(),
            "--strict",
            "--json-out",
            json_out.to_str().unwrap(),
            "--",
            "python3",
            "-c",
            py_snippet,
        ])
        .output()
        .expect("run tattle");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(0),
        "expected github.com connection to be DNS-correlated and ALLOWED\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("github.com"),
        "stdout missing correlated hostname github.com:\n{stdout}"
    );
    assert!(
        stdout.contains("[ALLOWED]"),
        "stdout missing [ALLOWED]:\n{stdout}"
    );
}
