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
