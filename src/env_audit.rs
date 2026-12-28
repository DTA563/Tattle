//! Environment variable exposure auditing and scrubbing helpers.

use crate::policy::Policy;

/// Returns true for Tattle's own internal IPC/config environment variables (`TATTLE_*`).
pub fn is_internal_tattle_key(key: &str) -> bool {
    key.starts_with("TATTLE_")
}

/// Returns sorted names of current process environment variables matching
/// `[env].sensitive_keys` (and not excluded by `[env].allow_inherit` or `TATTLE_*`).
pub fn scrubbed_env_keys(policy: &Policy) -> Vec<String> {
    let mut keys: Vec<String> = std::env::vars_os()
        .map(|(k, _)| k.to_string_lossy().into_owned())
        .filter(|k| policy.is_sensitive_env_key(k))
        .collect();
    keys.sort();
    keys.dedup();
    keys
}

/// Extract a human-readable package lifecycle context label from process environment variables.
pub fn extract_package_context<'a, I>(vars: I) -> Option<String>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut npm_lifecycle: Option<&'a str> = None;
    let mut npm_pkg: Option<&'a str> = None;
    let mut cargo_pkg: Option<&'a str> = None;
    let mut has_out_dir = false;
    let mut has_cargo = false;
    let mut has_pip_build = false;

    for (key, val) in vars {
        if val.is_empty() {
            continue;
        }
        match key {
            "npm_lifecycle_event" => npm_lifecycle = Some(val),
            "npm_package_name" => npm_pkg = Some(val),
            "CARGO_PKG_NAME" => cargo_pkg = Some(val),
            "OUT_DIR" => has_out_dir = true,
            "CARGO" => has_cargo = true,
            "PIP_BUILD_TRACKER" | "PEP517_BUILD_BACKEND" => has_pip_build = true,
            _ => {}
        }
    }

    match (npm_lifecycle, npm_pkg) {
        (Some(ev), Some(pkg)) => return Some(format!("{ev}: {pkg}")),
        (Some(ev), None) => return Some(ev.to_string()),
        (None, Some(pkg)) => return Some(pkg.to_string()),
        (None, None) => {}
    }
    if let Some(pkg) = cargo_pkg {
        if has_out_dir {
            return Some(format!("build.rs: {pkg}"));
        }
        if has_cargo {
            return Some(format!("cargo: {pkg}"));
        }
    }
    if has_pip_build {
        return Some("pip-build".to_string());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn internal_tattle_keys_are_recognized() {
        assert!(is_internal_tattle_key("TATTLE_ENV_PIPE_FD"));
        assert!(is_internal_tattle_key("TATTLE_INTERACTIVE_DEFAULT"));
        assert!(is_internal_tattle_key("TATTLE_"));
        assert!(!is_internal_tattle_key("tattle_env_pipe_fd"));
        assert!(!is_internal_tattle_key("AWS_SECRET_ACCESS_KEY"));
        assert!(!is_internal_tattle_key("MY_TATTLE_VAR"));
    }

    #[test]
    fn scrubbed_env_keys_matches_sensitive_and_ignores_internal_and_allowed() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let mut cfg = crate::policy::PolicyConfig::default();
        cfg.env.allow_inherit.push("ALLOWED_TEST_TOKEN".to_string());
        let policy = Policy::from_config(cfg).unwrap();

        std::env::set_var("TATTLE_TEST_SECRET_KEY", "internal");
        std::env::set_var("AWS_TATTLE_UNIT_SECRET", "sensitive");
        std::env::set_var("ALLOWED_TEST_TOKEN", "allowed");
        std::env::set_var("TATTLE_UNIT_ORDINARY_VAR", "ordinary");

        let scrubbed = scrubbed_env_keys(&policy);

        std::env::remove_var("TATTLE_TEST_SECRET_KEY");
        std::env::remove_var("AWS_TATTLE_UNIT_SECRET");
        std::env::remove_var("ALLOWED_TEST_TOKEN");
        std::env::remove_var("TATTLE_UNIT_ORDINARY_VAR");

        assert!(scrubbed.iter().any(|k| k == "AWS_TATTLE_UNIT_SECRET"));
        assert!(!scrubbed.iter().any(|k| k == "TATTLE_TEST_SECRET_KEY"));
        assert!(!scrubbed.iter().any(|k| k == "ALLOWED_TEST_TOKEN"));
        assert!(!scrubbed.iter().any(|k| k == "TATTLE_UNIT_ORDINARY_VAR"));
    }

    #[test]
    fn extracts_package_context_for_npm_cargo_and_pip() {
        assert_eq!(
            extract_package_context([
                ("npm_lifecycle_event", "postinstall"),
                ("npm_package_name", "sketchy-pkg"),
            ]),
            Some("postinstall: sketchy-pkg".to_string())
        );
        assert_eq!(
            extract_package_context([("CARGO_PKG_NAME", "openssl-sys"), ("OUT_DIR", "/tmp/out")]),
            Some("build.rs: openssl-sys".to_string())
        );
        assert_eq!(
            extract_package_context([("CARGO_PKG_NAME", "tattle"), ("CARGO", "cargo")]),
            Some("cargo: tattle".to_string())
        );
        assert_eq!(
            extract_package_context([("PIP_BUILD_TRACKER", "/tmp/pip")]),
            Some("pip-build".to_string())
        );
        assert_eq!(extract_package_context([("HOME", "/home/dave")]), None);
    }
}
