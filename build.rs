use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    println!("cargo:rerun-if-changed=assets/netmonitor.rc");

    #[cfg(target_os = "windows")]
    {
        let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR missing"));
        let res_path = out_dir.join("netmonitor.res");

        let status = Command::new("rc.exe")
            .args([
                "/nologo",
                "/fo",
                res_path.to_str().expect("valid utf8 path"),
                "assets/netmonitor.rc",
            ])
            .status();

        match status {
            Ok(s) if s.success() => {
                println!("cargo:rustc-link-arg-bins={}", res_path.display());
            }
            Ok(s) => {
                println!("cargo:warning=rc.exe exited with {s}; .exe icon skipped");
            }
            Err(e) => {
                println!("cargo:warning=rc.exe not found ({e}); .exe icon skipped");
            }
        }
    }
}
