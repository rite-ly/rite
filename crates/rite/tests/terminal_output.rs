//! Checks that terminal output escapes control characters from ceremony files.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::{Command, Output};

/// A ceremony name containing terminal controls and a line feed.
/// YAML reads `\e` in a double-quoted string as ESC.
const HOSTILE: &str = r#"version: "0.3"
name: "Demo\e[1A\e[2K\nValid ceremony: something else"
roles:
  officer:
    name: Ceremony Officer
sections:
  main:
    steps:
      confirm_ready:
        action: confirm
        role: "${role.officer}"
        with:
          message: "Are you ready to begin?"
"#;

fn rite(dir: &std::path::Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rite"))
        .args(args)
        .current_dir(dir)
        .output()
        .expect("spawn rite")
}

fn assert_escaped(output: &[u8], what: &str) {
    let text = String::from_utf8_lossy(output);
    assert!(!output.contains(&0x1b), "{what} wrote a raw ESC: {text}");
    assert!(
        text.contains(r"Demo\u{1b}[1A\u{1b}[2K\u{a}Valid ceremony: something else"),
        "{what} did not show the name escaped on one line: {text}"
    );
}

#[test]
fn check_escapes_the_ceremony_name() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("hostile.rite.yaml"), HOSTILE).unwrap();
    let output = rite(dir.path(), &["check", "hostile.rite.yaml"]);
    assert!(output.status.success(), "{output:?}");
    assert_escaped(&output.stdout, "rite check");
}

#[test]
fn a_headless_dry_run_escapes_the_ceremony_name() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("hostile.rite.yaml"), HOSTILE).unwrap();
    let output = rite(
        dir.path(),
        &[
            "run",
            "hostile.rite.yaml",
            "--dry-run",
            "--frontend",
            "headless",
        ],
    );
    assert!(output.status.success(), "{output:?}");
    assert_escaped(&output.stderr, "the headless frontend");
}

/// A step identifier containing a line feed.
const FORGED_STEP: &str = r#"version: "0.3"
name: Demo
roles:
  officer:
    name: Ceremony Officer
sections:
  main:
    steps:
      "s\nValid ceremony: forged":
        action: confirm
        role: "${role.nobody}"
        with:
          message: "Ready?"
"#;

#[test]
fn run_keeps_each_validation_error_on_one_line() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("forged.rite.yaml"), FORGED_STEP).unwrap();
    let output = rite(dir.path(), &["run", "forged.rite.yaml", "--dry-run"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(r"'s\u{a}Valid ceremony: forged'"),
        "the step was not shown escaped: {stderr}"
    );
    assert!(
        !stderr.lines().any(|l| l.starts_with("Valid ceremony")),
        "a validation error added a line: {stderr}"
    );
}
