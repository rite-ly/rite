//! Checks that control characters in a ceremony file never reach the
//! terminal: the definition is refused, and what is printed about it is
//! escaped.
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

/// The refusal names the character and writes none of the name, so the
/// terminal sees no control and no forged line.
fn assert_refused(output: &Output, what: &str) {
    assert_eq!(output.status.code(), Some(1), "{what}: {output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("U+001B"),
        "{what} did not name ESC: {stderr}"
    );
    for stream in [&output.stdout, &output.stderr] {
        let text = String::from_utf8_lossy(stream);
        assert!(!stream.contains(&0x1b), "{what} wrote a raw ESC: {text}");
        assert!(
            !text.lines().any(|l| l.starts_with("Valid ceremony")),
            "{what} wrote a forged line: {text}"
        );
    }
}

#[test]
fn check_refuses_terminal_controls_in_a_definition() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("hostile.rite.yaml"), HOSTILE).unwrap();
    let output = rite(dir.path(), &["check", "hostile.rite.yaml"]);
    assert_refused(&output, "rite check");
}

#[test]
fn run_refuses_terminal_controls_in_a_definition() {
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
    assert_refused(&output, "rite run");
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
