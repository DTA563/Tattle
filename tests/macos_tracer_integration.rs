#![cfg(target_os = "macos")]

use std::ffi::CString;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::sync::{Arc, Mutex};
use std::thread;

use tattle::events::{EnvAccessSource, TraceEvent};
use tattle::tracer::macos_shim::MacOsShimTracer;
use tattle::tracer::{TraceAction, Tracer, TracerConfig};
use tempfile::TempDir;

// Serialize env-mutating parent tests so parallel test threads never clobber each other.
static ENV_TEST_LOCK: Mutex<()> = Mutex::new(());

struct EnvRestore {
    keys: &'static [&'static str],
}

impl Drop for EnvRestore {
    fn drop(&mut self) {
        for key in self.keys {
            std::env::remove_var(key);
        }
    }
}

const TEST_ENV_KEYS: &[&str] = &[
    "TATTLE_MACOS_TEST_CHILD",
    "TATTLE_TEST_ENV_FILE",
    "TATTLE_TEST_OUTSIDE_FILE",
    "TATTLE_TEST_PORT",
    "TATTLE_TEST_EXPECT_DENY",
    "AWS_SECRET_ACCESS_KEY",
];

fn spawn_local_listener() -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().expect("local_addr").port();
    let handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 64];
            let _ = stream.read(&mut buf);
        }
    });
    (port, handle)
}

/// Self-re-exec helper test: runs only when `TATTLE_MACOS_TEST_CHILD=1`.
/// Using our own test binary avoids macOS SIP stripping DYLD_INSERT_LIBRARIES.
#[test]
#[ignore = "helper test executed only as a child process by macos integration tests"]
fn macos_child_helper() {
    if std::env::var("TATTLE_MACOS_TEST_CHILD").as_deref() != Ok("1") {
        return;
    }

    let env_file = std::env::var("TATTLE_TEST_ENV_FILE").expect("TATTLE_TEST_ENV_FILE");
    let outside_file = std::env::var("TATTLE_TEST_OUTSIDE_FILE").expect("TATTLE_TEST_OUTSIDE_FILE");
    let port: u16 = std::env::var("TATTLE_TEST_PORT")
        .expect("TATTLE_TEST_PORT")
        .parse()
        .expect("parse port");
    let expect_deny = std::env::var("TATTLE_TEST_EXPECT_DENY").as_deref() == Ok("1");

    let env_cstr = CString::new(env_file).unwrap();
    let outside_cstr = CString::new(outside_file).unwrap();

    unsafe {
        // 1. Read .env.test via libc::open
        let fd = libc::open(env_cstr.as_ptr(), libc::O_RDONLY);
        if expect_deny {
            let err = *libc::__error();
            assert_eq!(fd, -1, "expected .env.test open to be denied");
            assert_eq!(
                err,
                libc::EACCES,
                "expected EACCES on denied .env.test open, got errno {err}"
            );
        } else {
            assert!(fd >= 0, "expected .env.test open to succeed");
            libc::close(fd);
        }

        // 2. Write outside-workspace marker file via libc::open (with O_CREAT mode_t)
        let wfd = libc::open(
            outside_cstr.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC,
            0o644 as libc::c_int,
        );
        assert!(wfd >= 0, "expected outside marker open to succeed");
        let msg = b"tattle-macos-marker";
        let written = libc::write(wfd, msg.as_ptr().cast(), msg.len());
        assert_eq!(written as usize, msg.len());
        libc::close(wfd);

        // 3. Read AWS_SECRET_ACCESS_KEY via libc::getenv
        let secret = libc::getenv(b"AWS_SECRET_ACCESS_KEY\0".as_ptr().cast());
        assert!(
            !secret.is_null(),
            "expected AWS_SECRET_ACCESS_KEY to be set"
        );

        // 4. TCP connect to ephemeral 127.0.0.1:<port> via libc::connect
        let sock = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        assert!(sock >= 0, "socket() failed");

        let mut addr: libc::sockaddr_in = std::mem::zeroed();
        addr.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
        addr.sin_family = libc::AF_INET as libc::sa_family_t;
        addr.sin_port = port.to_be();
        addr.sin_addr = libc::in_addr {
            s_addr: u32::from_ne_bytes([127, 0, 0, 1]),
        };

        let rc = libc::connect(
            sock,
            (&addr as *const libc::sockaddr_in).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        );
        if expect_deny {
            let err = *libc::__error();
            assert_eq!(rc, -1, "expected TCP connect to be denied");
            assert_eq!(
                err,
                libc::ECONNREFUSED,
                "expected ECONNREFUSED on denied connect, got errno {err}"
            );
        } else {
            assert_eq!(
                rc,
                0,
                "expected TCP connect to succeed, got errno {}",
                *libc::__error()
            );
        }
        libc::close(sock);
    }
}

#[test]
fn captures_file_env_and_network_events_from_non_sip_child() {
    let _lock = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _restore = EnvRestore {
        keys: TEST_ENV_KEYS,
    };

    let workspace = TempDir::new().expect("workspace tempdir");
    let outside = TempDir::new().expect("outside tempdir");

    let env_file = workspace.path().join(".env.test");
    std::fs::write(&env_file, "TOKEN=dummy\n").expect("write .env.test");
    let outside_file = outside.path().join("outside_marker.txt");

    let (port, handle) = spawn_local_listener();
    let self_exe = std::env::current_exe().expect("current_exe");

    std::env::set_var("TATTLE_MACOS_TEST_CHILD", "1");
    std::env::set_var("TATTLE_TEST_ENV_FILE", &env_file);
    std::env::set_var("TATTLE_TEST_OUTSIDE_FILE", &outside_file);
    std::env::set_var("TATTLE_TEST_PORT", port.to_string());
    std::env::set_var("TATTLE_TEST_EXPECT_DENY", "0");
    std::env::set_var("AWS_SECRET_ACCESS_KEY", "dummy-macos-secret");

    let mut cfg = TracerConfig::new(
        vec![
            self_exe.to_string_lossy().into_owned(),
            "--ignored".to_string(),
            "--exact".to_string(),
            "macos_child_helper".to_string(),
            "--nocapture".to_string(),
        ],
        workspace.path().to_path_buf(),
    );
    cfg.capture_env = true;

    let mut tracer = MacOsShimTracer::new();
    let summary = tracer.run(&cfg).expect("MacOsShimTracer run failed");

    let _ = handle.join();
    assert_eq!(summary.exit_code, 0, "child exited non-zero");

    let saw_env_read = summary.events.iter().any(|r| {
        matches!(
            &r.event,
            TraceEvent::FileRead { path, succeeded: true, .. }
                if path.to_string_lossy().contains(".env.test")
        )
    });
    let saw_outside_write = summary.events.iter().any(|r| {
        matches!(
            &r.event,
            TraceEvent::FileWrite { path, succeeded: true, .. }
                if path.to_string_lossy().contains("outside_marker.txt")
        )
    });
    let saw_getenv = summary.events.iter().any(|r| {
        matches!(
            &r.event,
            TraceEvent::EnvAccess { key, source: EnvAccessSource::GetenvCall, .. }
                if key == "AWS_SECRET_ACCESS_KEY"
        )
    });
    let saw_connect = summary.events.iter().any(|r| {
        matches!(
            &r.event,
            TraceEvent::NetConnect { ip, port: p, .. }
                if *ip == IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)) && *p == port
        )
    });

    assert!(
        saw_env_read,
        "missing FileRead for .env.test: {:?}",
        summary.events
    );
    assert!(
        saw_outside_write,
        "missing FileWrite for outside_marker.txt: {:?}",
        summary.events
    );
    assert!(
        saw_getenv,
        "missing EnvAccess (GetenvCall) for AWS_SECRET_ACCESS_KEY: {:?}",
        summary.events
    );
    assert!(
        saw_connect,
        "missing NetConnect for 127.0.0.1:{port}: {:?}",
        summary.events
    );
}

#[test]
fn interactive_deny_blocks_env_read_and_tcp_connect() {
    let _lock = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _restore = EnvRestore {
        keys: TEST_ENV_KEYS,
    };

    let workspace = TempDir::new().expect("workspace tempdir");
    let outside = TempDir::new().expect("outside tempdir");

    let env_file = workspace.path().join(".env.test");
    std::fs::write(&env_file, "TOKEN=dummy\n").expect("write .env.test");
    let outside_file = outside.path().join("outside_marker_deny.txt");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().expect("local_addr").port();
    let self_exe = std::env::current_exe().expect("current_exe");

    std::env::set_var("TATTLE_MACOS_TEST_CHILD", "1");
    std::env::set_var("TATTLE_TEST_ENV_FILE", &env_file);
    std::env::set_var("TATTLE_TEST_OUTSIDE_FILE", &outside_file);
    std::env::set_var("TATTLE_TEST_PORT", port.to_string());
    std::env::set_var("TATTLE_TEST_EXPECT_DENY", "1");
    std::env::set_var("AWS_SECRET_ACCESS_KEY", "dummy-macos-secret");

    let mut cfg = TracerConfig::new(
        vec![
            self_exe.to_string_lossy().into_owned(),
            "--ignored".to_string(),
            "--exact".to_string(),
            "macos_child_helper".to_string(),
            "--nocapture".to_string(),
        ],
        workspace.path().to_path_buf(),
    );
    cfg.capture_env = true;
    cfg.decision_hook = Some(Arc::new(move |ev: &TraceEvent| match ev {
        TraceEvent::FileRead { path, .. } if path.to_string_lossy().contains(".env.test") => {
            TraceAction::Deny
        }
        TraceEvent::NetConnect { ip, port: p, .. }
            if *ip == IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)) && *p == port =>
        {
            TraceAction::Deny
        }
        _ => TraceAction::Allow,
    }));

    let mut tracer = MacOsShimTracer::new();
    let summary = tracer.run(&cfg).expect("MacOsShimTracer deny run failed");
    drop(listener);

    assert_eq!(
        summary.exit_code, 0,
        "child did not observe expected EACCES/ECONNREFUSED"
    );

    let saw_denied_read = summary.events.iter().any(|r| {
        matches!(
            &r.event,
            TraceEvent::FileRead { path, succeeded: false, .. }
                if path.to_string_lossy().contains(".env.test")
        )
    });
    let saw_denied_connect = summary.events.iter().any(|r| {
        matches!(
            &r.event,
            TraceEvent::NetConnect { ip, port: p, .. }
                if *ip == IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)) && *p == port
        )
    });

    assert!(
        saw_denied_read,
        "missing denied FileRead for .env.test: {:?}",
        summary.events
    );
    assert!(
        saw_denied_connect,
        "missing denied NetConnect for 127.0.0.1:{port}: {:?}",
        summary.events
    );
}
