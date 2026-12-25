//! A private key file Rite refuses is not repeated on the screen or in the
//! transcript.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::{Command, Stdio};

const CEREMONY: &str = r#"version: "0.3"
name: "Damaged key"
roles:
  officer:
    person: "Alice"
backends:
  ssl:
    provider: openssl
materials:
  signing_key:
    type: private_key
    path: "key.pem"
sections:
  main:
    role: ${role.officer}
    steps:
      import:
        action: import_key
        backend: ssl
        reads:
          key_material: ${artifact.signing_key}
        with:
          algorithm: ECDSA-P256
        creates: key
"#;

/// Stands in for the key: the file is refused before anything decodes it.
const BODY: &str = "dGhpcyBpcyBub3QgYSBrZXk";

#[test]
fn a_key_with_a_damaged_header_stays_out_of_the_output_and_the_transcript() {
    let tmp = tempfile::tempdir().unwrap();
    let ceremony = tmp.path().join("damaged.rite.yaml");
    std::fs::write(&ceremony, CEREMONY).unwrap();
    // The first line has lost its closing dashes.
    let key = format!("-----BEGIN PRIVATE KEY\n{BODY}\n-----END PRIVATE KEY-----\n");
    std::fs::write(tmp.path().join("key.pem"), key).unwrap();

    let out = tmp.path().join("out");
    let output = Command::new(env!("CARGO_BIN_EXE_rite"))
        .args(["run", "--frontend", "headless", "--no-prompt", "--output"])
        .arg(&out)
        .arg(&ceremony)
        .stdin(Stdio::null())
        .output()
        .expect("spawn rite");
    let run = std::fs::read_dir(&out).unwrap().next().unwrap().unwrap();
    let transcript = std::fs::read_to_string(run.path().join("transcript.jsonl")).unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(transcript.contains("material_load_failed"), "{transcript}");
    for (place, text) in [
        ("stdout", output.stdout.as_slice()),
        ("stderr", &output.stderr),
        ("transcript", transcript.as_bytes()),
    ] {
        let text = String::from_utf8_lossy(text);
        assert!(!text.contains(BODY), "{place}: {text}");
    }
}
