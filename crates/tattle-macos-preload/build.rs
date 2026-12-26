use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=src/c_interpose.c");
    println!("cargo:rerun-if-env-changed=CARGO_CFG_TARGET_OS");
    println!("cargo:rerun-if-env-changed=CARGO_CFG_TARGET_ARCH");

    // Only invoke Apple's C compiler when actually building on macOS for a macOS target.
    // This keeps Windows/Linux builds and cross-target `cargo check` invocations free of C toolchains.
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "macos" || !cfg!(target_os = "macos") {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR must be set"));
    let obj = out_dir.join("c_interpose.o");

    let mut cmd = Command::new("/usr/bin/cc");
    cmd.args(["-c", "-fPIC", "-O2", "-Wall", "-Wextra"]);

    if let Ok(arch) = env::var("CARGO_CFG_TARGET_ARCH") {
        match arch.as_str() {
            "aarch64" => {
                cmd.args(["-arch", "arm64"]);
            }
            "x86_64" => {
                cmd.args(["-arch", "x86_64"]);
            }
            _ => {}
        }
    }

    cmd.arg("src/c_interpose.c").arg("-o").arg(&obj);

    let status = cmd
        .status()
        .expect("failed to invoke /usr/bin/cc to compile src/c_interpose.c");
    assert!(
        status.success(),
        "/usr/bin/cc failed to compile src/c_interpose.c with status {status}"
    );

    // Link the compiled object file directly (not inside a static archive) so Apple ld
    // never dead-strips the __DATA,__interpose section.
    println!("cargo:rustc-link-arg={}", obj.display());
}
