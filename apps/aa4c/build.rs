use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=AA4C_GIT_COMMIT");
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");

    let target = std::env::var("TARGET").unwrap_or_else(|_| "unknown".to_string());
    println!("cargo:rustc-env=AA4C_BUILD_TARGET={target}");

    let commit = std::env::var("AA4C_GIT_COMMIT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("GITHUB_SHA")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            let output = Command::new("git")
                .args(["rev-parse", "HEAD"])
                .output()
                .ok()?;
            if !output.status.success() {
                return None;
            }
            let text = String::from_utf8(output.stdout).ok()?;
            let trimmed = text.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        })
        .unwrap_or_else(|| "unknown".to_string());

    println!("cargo:rustc-env=AA4C_GIT_COMMIT={commit}");
}
