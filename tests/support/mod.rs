//! Helpers shared by the integration tests.
#![allow(dead_code, reason = "each test file uses its own part of this module")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test helper fails its test by panicking"
)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// The repository root.
pub(crate) fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// A fresh, empty directory for one test, under the build's scratch space.
pub(crate) fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create a scratch directory");
    dir
}

/// What one run of a program did.
#[derive(Debug)]
pub(crate) struct Run {
    pub(crate) code: i32,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

impl Run {
    fn from(output: &Output) -> Self {
        Self {
            code: output
                .status
                .code()
                .expect("the program was killed by a signal"),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }

    /// Asserts the exit code, printing everything the program wrote if it differs.
    #[track_caller]
    pub(crate) fn expect_exit(&self, code: i32) -> &Self {
        assert_eq!(
            self.code, code,
            "expected exit {code}\n--- stdout ---\n{}\n--- stderr ---\n{}",
            self.stdout, self.stderr
        );
        self
    }

    /// Asserts that the report (or the error text) contains `needle`.
    #[track_caller]
    pub(crate) fn expect_text(&self, needle: &str) -> &Self {
        assert!(
            self.stdout.contains(needle) || self.stderr.contains(needle),
            "expected to find {needle:?}\n--- stdout ---\n{}\n--- stderr ---\n{}",
            self.stdout,
            self.stderr
        );
        self
    }

    /// Asserts that nothing the program wrote contains `needle`.
    #[track_caller]
    pub(crate) fn expect_no_text(&self, needle: &str) -> &Self {
        assert!(
            !self.stdout.contains(needle) && !self.stderr.contains(needle),
            "did not expect {needle:?}\n--- stdout ---\n{}\n--- stderr ---\n{}",
            self.stdout,
            self.stderr
        );
        self
    }
}

/// Runs the `toolmark` binary of this build from the repository root.
pub(crate) fn gate(args: &[&str]) -> Run {
    gate_with(args, &[])
}

/// As [`gate`], with extra environment variables.
pub(crate) fn gate_with(args: &[&str], env: &[(&str, &str)]) -> Run {
    let mut command = Command::new(env!("CARGO_BIN_EXE_toolmark"));
    command
        .args(args)
        .current_dir(repo())
        .env_remove("TOOLMARK_OBJDUMP");
    for (key, value) in env {
        command.env(key, value);
    }
    Run::from(&command.output().expect("run toolmark"))
}

/// A `cargo` command for building a nested workspace: offline, locked, into
/// `target_dir`, and free of flags meant for the outer build.
pub(crate) fn cargo(target_dir: &Path) -> Command {
    let mut command = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    command
        .current_dir(repo())
        .env("CARGO_TARGET_DIR", target_dir)
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("CARGO_BUILD_TARGET")
        .env_remove("CARGO_BUILD_RUSTFLAGS")
        .args(["--offline", "--locked"]);
    command
}

/// Runs a build command and panics with its output if it fails.
#[track_caller]
pub(crate) fn must_succeed(command: &mut Command, what: &str, hint: &str) {
    let output = command
        .output()
        .unwrap_or_else(|error| panic!("{what}: {error}"));
    assert!(
        output.status.success(),
        "{what} failed. {hint}\n--- stdout ---\n{}\n--- stderr ---\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Writes `text` to `dir/name` and returns the path as a string.
pub(crate) fn write(dir: &Path, name: &str, text: &str) -> String {
    let path = dir.join(name);
    std::fs::write(&path, text).expect("write a test file");
    path.to_str().expect("a UTF-8 path").to_owned()
}

/// Writes an executable shell script to `dir/name` and returns its path.
///
/// `install` writes the copy that runs. Linux does not start a file that is open
/// for writing, and a file this process wrote can still be open in a process
/// another test is starting.
#[cfg(unix)]
pub(crate) fn script(dir: &Path, name: &str, body: &str) -> String {
    let text = write(dir, "script.txt", &format!("#!/bin/sh\n{body}\n"));
    let path = dir.join(name);
    let status = Command::new("install")
        .args(["-m", "755", &text])
        .arg(&path)
        .status();
    assert!(status.expect("run install").success());
    path.to_str().expect("a UTF-8 path").to_owned()
}
