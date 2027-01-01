//! Resolves build facts at compile time and hands them to the crate as env vars.
//!
//! Each fact prefers its `GRID_*` environment variable so a container build can inject
//! what it knows. `.dockerignore` excludes `.git`, so the command fallbacks below only
//! resolve for a local build: a container build that injects nothing ships `unknown`,
//! which the crate reports rather than hiding.

use std::process::Command;

/// Build facts, as (env var, program, argv, fallback when neither resolves).
const FACTS: [(&str, &str, &[&str], &str); 4] = [
    ("GRID_GIT_COMMIT", "git", &["rev-parse", "HEAD"], "unknown"),
    (
        "GRID_GIT_VERSION",
        "git",
        // No --dirty: the tree state is its own fact, and Display appends it.
        &["describe", "--tags", "--always"],
        env!("CARGO_PKG_VERSION"),
    ),
    ("GRID_BUILD_DATE", "date", &["-u", "+%Y%m%d"], "unknown"),
    ("GRID_RUSTC_VERSION", "", &["--version"], "unknown"),
];

/// Trimmed stdout of `program args`, or `None` when it could not run or exited
/// non-zero.
///
/// `Some("")` is a successful command that printed nothing, which is distinct
/// from failure: `git status --porcelain` says a clean tree that way.
fn run_checked(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// Trimmed stdout of `program args`, or `None` when it cannot run or says nothing.
fn run(program: &str, args: &[&str]) -> Option<String> {
    run_checked(program, args).filter(|value| !value.is_empty())
}

/// `clean` when the work tree has no modifications, `dirty` when it has, else `unknown`.
fn tree_state() -> String {
    if let Some(state) = std::env::var("GRID_GIT_TREE_STATE")
        .ok()
        .filter(|state| !state.trim().is_empty())
    {
        return state;
    }
    // Empty output is a clean tree only when the command succeeded. Reading a
    // failed `git status` as clean would label an unknown tree as clean, which
    // is the one answer that cannot be checked later.
    match run_checked("git", &["--no-optional-locks", "status", "--porcelain"]) {
        Some(status) if status.is_empty() => "clean".to_owned(),
        Some(_) => "dirty".to_owned(),
        None => "unknown".to_owned(),
    }
}

/// The one-line version a CLI prints: describe, suffixed with the state when not clean.
///
/// `Display` in lib.rs composes the same text from the same two facts, and
/// `the_const_and_display_agree` holds them equal.
fn version_line(describe: &str, state: &str) -> String {
    if state == "clean" {
        return describe.to_owned();
    }
    format!("{describe}-{state}")
}

fn main() {
    let mut facts = std::collections::BTreeMap::new();
    for (key, program, args, fallback) in FACTS {
        println!("cargo:rerun-if-env-changed={key}");
        // An empty program means the compiler cargo is already using.
        let program = if program.is_empty() {
            std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned())
        } else {
            program.to_owned()
        };
        let value = std::env::var(key)
            .ok()
            .filter(|value| !value.trim().is_empty())
            .or_else(|| run(&program, args))
            .unwrap_or_else(|| fallback.to_owned());
        println!("cargo:rustc-env={key}={value}");
        facts.insert(key, value);
    }

    println!("cargo:rerun-if-env-changed=GRID_GIT_TREE_STATE");
    let state = tree_state();
    println!("cargo:rustc-env=GRID_GIT_TREE_STATE={state}");
    let describe = facts.get("GRID_GIT_VERSION").map_or("unknown", String::as_str);
    println!("cargo:rustc-env=GRID_VERSION={}", version_line(describe, &state));
    println!(
        "cargo:rustc-env=GRID_TARGET={}",
        std::env::var("TARGET").unwrap_or_else(|_| "unknown".to_owned())
    );

    rerun_on_git_change();
}

/// Git metadata tracks commits, but no fixed set of existing paths can signal
/// a new untracked file. Direct Cargo builds in a checkout must sample Git on
/// every invocation. Make and image builds supply the state explicitly.
fn rerun_on_git_change() {
    println!("cargo:rerun-if-changed=build.rs");
    if run("git", &["rev-parse", "--is-inside-work-tree"]).as_deref() != Some("true") {
        return;
    }
    if std::env::var("GRID_GIT_TREE_STATE")
        .ok()
        .is_none_or(|value| value.trim().is_empty())
    {
        if let Ok(output) = std::env::var("OUT_DIR") {
            // An intentionally absent output requests a fresh status check without
            // recursively watching target, ignored files or the entire checkout.
            println!("cargo:rerun-if-changed={output}/check-local-git-status");
        }
        return;
    }
    for path in ["HEAD", "packed-refs", "refs/heads", "refs/tags"] {
        if let Some(resolved) = run("git", &["rev-parse", "--git-path", path])
            && std::path::Path::new(&resolved).exists()
        {
            println!("cargo:rerun-if-changed={resolved}");
        }
    }
}
