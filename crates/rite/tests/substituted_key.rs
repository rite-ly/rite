//! A check value does not detect a substituted key. The digest of the wrapped
//! key does, compared before the unwrap.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::{Command, Output, Stdio};

/// The KEK of RFC 3394 section 4.6.
const KEK: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

/// An all-zero AES-256 key wrapped under [`KEK`] with AES-256-KW, by `openssl
/// enc -id-aes256-wrap`.
const WRAPPED: &str =
    "565848c0dcb68935f6ea0cdea9342dc7cc1ed00c14db88f72ce085b83ad88d9adbca504912312245";

/// The key `00..00ef4058`, wrapped the same way. Its check value is the
/// all-zero key's, `cmac-aes:921105`; the full CMACs differ.
const SUBSTITUTE: &str =
    "4c59785291418a26fbbc50794174478166a6f69ed3094848b33e22995bca4f392baf29c508fa646a";

const COMPARE_DIGEST: &str = r#"
      check_wrapped_key:
        action: check_value
        with:
          actual: "sha256:${artifact.wrapped_key | sha256 | hex}"
          expected: "sha256:3bc2e6bc7d3d447fe61baf0162a35cccc71c01ecf93d732d34fcfc9b3af1b10d"
"#;

/// Restore the key in `wrapped`, with `first` as the steps before the unwrap.
/// Returns the output of the run and its transcript.
fn restore(wrapped: &str, first: &str) -> (Output, String) {
    let ceremony = format!(
        r#"version: "0.3"
name: "Restore a key"
roles:
  officer:
    person: "Alice"
backends:
  ssl:
    provider: openssl
materials:
  kek_file:
    type: secret
    path: "kek.bin"
  wrapped_key:
    type: wrapped_key
    scheme: AES-256-KW
    path: "wrapped.bin"
sections:
  main:
    role: ${{role.officer}}
    steps:{first}
      import_kek:
        action: import_key
        backend: ssl
        reads:
          key_material: ${{artifact.kek_file}}
        with:
          algorithm: AES-256
        creates: kek
      restore_key:
        action: unwrap_key
        backend: ssl
        reads:
          unwrapping_key: ${{artifact.kek}}
          wrapped_data: ${{artifact.wrapped_key}}
        with:
          algorithm: AES-256
          expect_key: "cmac-aes:921105"
        creates: restored
"#
    );
    let tmp = tempfile::tempdir().unwrap();
    let definition = tmp.path().join("restore.rite.yaml");
    std::fs::write(&definition, ceremony).unwrap();
    for (file, hex) in [("kek.bin", KEK), ("wrapped.bin", wrapped)] {
        let bytes = base16ct::lower::decode_vec(hex).unwrap();
        std::fs::write(tmp.path().join(file), bytes).unwrap();
    }

    let out = tmp.path().join("out");
    let output = Command::new(env!("CARGO_BIN_EXE_rite"))
        .args(["run", "--frontend", "headless", "--no-prompt", "--output"])
        .arg(&out)
        .arg(&definition)
        .stdin(Stdio::null())
        .output()
        .expect("spawn rite");
    let run = std::fs::read_dir(&out).unwrap().next().unwrap().unwrap();
    let transcript = std::fs::read_to_string(run.path().join("transcript.jsonl")).unwrap();
    (output, transcript)
}

/// The limit the documentation of `expect_key` states.
#[test]
fn a_check_value_accepts_another_key_that_shares_it() {
    let (output, transcript) = restore(SUBSTITUTE, "");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(
        transcript.contains(r#""unwrapped_key_check_value":"cmac-aes:921105""#),
        "{transcript}"
    );
}

#[test]
fn a_digest_compared_first_refuses_a_substituted_key() {
    let (output, _) = restore(WRAPPED, COMPARE_DIGEST);
    assert_eq!(output.status.code(), Some(0), "{output:?}");

    let (output, transcript) = restore(SUBSTITUTE, COMPARE_DIGEST);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        !transcript.contains(r#""kind":"unwrap_key""#),
        "nothing is unwrapped after the mismatch: {transcript}"
    );
}
