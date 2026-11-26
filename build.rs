//! # Build script
//!
//! Embedding the commit hash and dirty state into a executable.

use std::process::Command;

fn main() {
    // retrieve commit hash with `git rev-parse HEAD`.
    // if git command were not found or could not access repository,
    // a string `"commit hash not found"` was embedded into executables.
    let commit_hash: String = match Command::new("git").args(["rev-parse", "HEAD"]).output() {
        Ok(ret_commit_hash) if ret_commit_hash.status.success() => {
            String::from_utf8_lossy(&ret_commit_hash.stdout)
                .trim()
                .to_string()
        }
        _ => "commit hash not found".to_string(),
    };

    // dirty state
    let dirty_flag: String = match Command::new("git").args(["status", "--porcelain"]).output() {
        Ok(ret_status) if ret_status.status.success() => {
            match String::from_utf8_lossy(&ret_status.stdout)
                .trim()
                .to_string()
                .is_empty()
            {
                true => {
                    // there is no changes or extras, so the repository status is clean.
                    "false".to_string()
                }
                _ => {
                    // there is something changes or extras that are not committed,
                    // so the repository status is dirty.
                    "true".to_string()
                }
            }
        }
        _ => {
            // failed to execute `git status --porcelain`
            // there is no way to know repository status, `"unknown"` is returned.
            "unknown".to_string()
        }
    };

    // Pass environment variables that only affect while building to Cargo
    println!("cargo::rustc-env=GIT_COMMIT_HASH={}", commit_hash);
    println!("cargo::rustc-env=WORKSPACE_DIRTY_FLAG={}", dirty_flag);
}
