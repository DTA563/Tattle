use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

use crate::events::{Disposition, EvaluatedFinding, FindingKind};

/// Normalize a raw path lexically against `base` without requiring it to exist on disk.
///
/// Resolves `.` and `..` components so traversal attempts like `./a/../../.ssh/id_rsa`
/// match sensitive path rules accurately even when the syscall fails with ENOENT/EACCES.
pub fn normalize_lexical_path(base: &Path, raw: &Path) -> PathBuf {
    let joined = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        base.join(raw)
    };

    let mut result = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::Prefix(prefix) => result.push(prefix.as_os_str()),
            Component::RootDir => result.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                // Only pop normal path segments; never pop past root or drive prefix.
                if matches!(result.components().next_back(), Some(Component::Normal(_))) {
                    result.pop();
                }
            }
            Component::Normal(part) => result.push(part),
        }
    }

    if result.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        result
    }
}

/// Convert a path to forward-slash normalized UTF-8 string for cross-platform glob matching.
pub fn path_to_slash_string(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let replaced = raw.replace('\\', "/");
    if replaced.len() > 1 {
        replaced.trim_end_matches('/').to_string()
    } else {
        replaced
    }
}

/// Return true if `path` is a benign character device write sink (e.g. `/dev/null`, `NUL`).
pub fn is_benign_device_write(path: &Path) -> bool {
    let s = path_to_slash_string(path);
    if matches!(s.as_str(), "/dev/null" | "/dev/tty") {
        return true;
    }
    let upper = s.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "NUL" | "//./NUL" | "CONOUT$" | "CONIN$" | "CON"
    )
}

/// Return true if `path` is standard OS/runtime library read noise.
///
/// Policy evaluation must check explicit `deny_read` patterns BEFORE calling this
/// so that an explicit deny rule can never be silenced by the noise filter.
pub fn is_system_noise_read(path: &Path) -> bool {
    let s = path_to_slash_string(path);

    const EXACT: &[&str] = &[
        "/etc/ld.so.cache",
        "/etc/ld.so.preload",
        "/etc/localtime",
        "/etc/nsswitch.conf",
        "/etc/resolv.conf",
        "/etc/host.conf",
        "/etc/gai.conf",
        "/etc/hosts",
        "/etc/services",
        "/etc/protocols",
        "/proc/stat",
        "/proc/meminfo",
        "/proc/cpuinfo",
        "/proc/version",
        "/dev/null",
        "/dev/zero",
        "/dev/urandom",
        "/dev/random",
        "/dev/tty",
    ];
    if EXACT.iter().any(|p| s == *p) {
        return true;
    }

    const PREFIXES: &[&str] = &[
        "/lib/",
        "/lib64/",
        "/usr/lib/",
        "/usr/lib64/",
        "/usr/local/lib/",
        "/usr/share/locale/",
        "/usr/share/zoneinfo/",
        "/usr/share/ca-certificates/",
        "/etc/ssl/certs/",
        "/etc/ca-certificates/",
        "/opt/homebrew/lib/",
        "/opt/homebrew/Cellar/",
        "/proc/self/",
        "/sys/devices/",
    ];
    if PREFIXES.iter().any(|prefix| s.starts_with(prefix)) {
        return true;
    }

    let lower = s.to_ascii_lowercase();
    lower.starts_with("c:/windows/system32/") || lower.starts_with("c:/windows/globalization/")
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DedupKey {
    kind: FindingKind,
    disposition: Disposition,
    target: String,
    process_label: String,
}

/// Deduplicate identical findings while preserving first-seen order and accumulating counts.
pub fn deduplicate_findings(findings: Vec<EvaluatedFinding>) -> Vec<EvaluatedFinding> {
    let mut out: Vec<EvaluatedFinding> = Vec::new();
    let mut index_map: HashMap<DedupKey, usize> = HashMap::new();

    for finding in findings {
        let key = DedupKey {
            kind: finding.kind,
            disposition: finding.disposition,
            target: finding.target.clone(),
            process_label: finding.process_label.clone(),
        };

        if let Some(&idx) = index_map.get(&key) {
            out[idx].count += finding.count.max(1);
            if out[idx].detail.is_none() && finding.detail.is_some() {
                out[idx].detail = finding.detail;
            }
        } else {
            let idx = out.len();
            let mut item = finding;
            item.count = item.count.max(1);
            out.push(item);
            index_map.insert(key, idx);
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_relative_traversal_paths() {
        let base = Path::new("/home/dev/project");
        let got = normalize_lexical_path(base, Path::new("./src/../../.ssh/id_rsa"));
        assert_eq!(path_to_slash_string(&got), "/home/dev/.ssh/id_rsa");
    }

    #[test]
    fn normalizes_root_parent_clamping() {
        let got = normalize_lexical_path(Path::new("/tmp"), Path::new("../../../../etc/passwd"));
        assert_eq!(path_to_slash_string(&got), "/etc/passwd");
    }

    #[test]
    fn identifies_system_noise_reads() {
        assert!(is_system_noise_read(Path::new(
            "/usr/lib/x86_64-linux-gnu/libc.so.6"
        )));
        assert!(is_system_noise_read(Path::new("/etc/ld.so.cache")));
        assert!(is_system_noise_read(Path::new("/dev/urandom")));
        assert!(is_system_noise_read(Path::new(
            "/etc/ssl/certs/ca-certificates.crt"
        )));
        assert!(is_system_noise_read(Path::new("/etc/hosts")));
        assert!(is_system_noise_read(Path::new(
            "C:\\Windows\\System32\\tzres.dll"
        )));
        assert!(!is_system_noise_read(Path::new("/home/dev/.env")));
        assert!(!is_system_noise_read(Path::new("/home/dev/.ssh/id_rsa")));
        assert!(is_benign_device_write(Path::new("/dev/null")));
        assert!(is_benign_device_write(Path::new("NUL")));
        assert!(is_benign_device_write(Path::new("CONOUT$")));
        assert!(!is_benign_device_write(Path::new("/home/dev/.bashrc")));
    }

    #[test]
    fn deduplicates_preserving_order_and_counts() {
        let f1 = EvaluatedFinding {
            kind: FindingKind::SensitiveFileRead,
            disposition: Disposition::Flagged,
            target: "/home/dev/.env".to_string(),
            detail: None,
            process_label: "node".to_string(),
            pid: 10,
            count: 1,
            rule: Some("**/.env".to_string()),
            ancestry: Vec::new(),
        };
        let f2 = EvaluatedFinding {
            pid: 11,
            ..f1.clone()
        };
        let f3 = EvaluatedFinding {
            kind: FindingKind::ExternalFileWrite,
            target: "/home/dev/.bashrc".to_string(),
            ..f1.clone()
        };
        let deduped = deduplicate_findings(vec![f1, f2, f3]);
        assert_eq!(deduped.len(), 2);
        assert_eq!(deduped[0].target, "/home/dev/.env");
        assert_eq!(deduped[0].count, 2);
        assert_eq!(deduped[1].target, "/home/dev/.bashrc");
        assert_eq!(deduped[1].count, 1);
    }
}
