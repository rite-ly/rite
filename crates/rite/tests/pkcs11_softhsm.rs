//! Ceremonies on a `SoftHSM` token, whose user generates keys and signs.
//!
//! The `rite-pkcs11` tests call the backend directly. These run whole
//! ceremonies: the login through `authenticate`, the capability check when a
//! backend is first bound, what `generate_key` records of the token's key,
//! signing, held keys and deletion. The setup is the one the `rite-pkcs11`
//! tests use:
//!
//! ```sh
//! softhsm2-util --init-token --free --label rite-test --so-pin 1234 --pin 1234
//! RITE_TOKEN_MODULE=/opt/homebrew/lib/softhsm/libsofthsm2.so cargo test -p rite \
//!     --features pkcs11 --test pkcs11_softhsm -- --ignored --test-threads=1
//! ```
//!
//! `RITE_TOKEN_PIN` replaces the user PIN `1234`.
#![allow(clippy::indexing_slicing)]

mod pkcs11;

use openssl::pkey::PKey;
use rite_runtime::Response;

use pkcs11::{
    TOKEN, USER_CLEANUP, assert_custody, assert_recovery, assert_root_ca, assert_token_key,
    custody, fresh, root_ca_example, run, secret, token, verify_off_token,
};

fn pin() -> Response {
    secret(&std::env::var("RITE_TOKEN_PIN").unwrap_or_else(|_| "1234".to_string()))
}

/// The root CA example runs on the token: one login, two keys generated and
/// read back, two certificates and a signature made on the token. OpenSSL
/// accepts the chain and the signature. The keys are deleted at the end.
#[test]
#[ignore = "needs a SoftHSM token; see the module documentation"]
fn the_root_ca_example_runs_on_the_token() {
    let (_turn, module) = token();
    let (example, manifest) = root_ca_example(
        "root_ca_softhsm.rite.yaml",
        "/opt/homebrew/lib/softhsm/libsofthsm2.so",
        &module,
    );

    let run = run(
        &(example + USER_CLEANUP),
        &manifest,
        vec![pin(), Response::Text("attest".to_string())],
    );
    run.completed();

    let bound: Vec<_> = run
        .facts()
        .into_iter()
        .filter(|fact| fact["type"] == "backend_bound" && fact["name"] == "hsm")
        .collect();
    assert_eq!(bound.len(), 1, "{bound:#?}");
    assert!(
        bound[0]["identity"]
            .as_str()
            .unwrap()
            .starts_with(&format!("pkcs11-token={TOKEN}+")),
        "{bound:#?}"
    );
    assert_root_ca(&run, &manifest, true);
}

/// Keys and secrets move through the token: see [`custody`].
#[test]
#[ignore = "needs a SoftHSM token; see the module documentation"]
fn keys_and_secrets_move_through_the_token() {
    let (_turn, module) = token();
    let data = b"custody\n";
    let run = run(&custody(&module, "entered"), data, vec![pin()]);
    run.completed();
    assert_custody(&run, data);
}

/// A backup is restored in a later ceremony: see [`assert_recovery`].
#[test]
#[ignore = "needs a SoftHSM token; see the module documentation"]
fn a_backup_is_restored_in_a_later_ceremony() {
    let (_turn, module) = token();
    assert_recovery(&module, "entered", || vec![pin()]);
}

/// A key generated in one ceremony, with `authentication: per_session`,
/// signs in a later one that names it by its label. The later ceremony
/// binds it before the login, and deletes it at the end.
#[test]
#[ignore = "needs a SoftHSM token; see the module documentation"]
fn a_key_the_token_held_signs_in_a_later_ceremony() {
    let (_turn, module) = token();
    let label = format!("held-{}", fresh());
    let data = b"second ceremony\n";
    let backend = format!(
        r#"backends:
  hsm:
    provider: pkcs11
    module: "{module}"
    token_label: {TOKEN}
credentials:
  pin:
    backend: hsm
    grants: [manage_keys, use_keys]
    source: entered
roles:
  officer:
    name: Officer
"#
    );
    let unlock = r"      unlock:
        action: authenticate
        backend: hsm
        reads:
          credential: ${credential.pin}
";

    let first = format!(
        r#"version: "0.3"
name: Make the key
{backend}sections:
  main:
    role: ${{role.officer}}
    steps:
{unlock}      generate:
        action: generate_key
        backend: hsm
        with:
          algorithm: ECDSA-P256
          label: {label}
          policy:
            authentication: per_session
        creates: key
      export:
        action: export_public
        backend: hsm
        reads: ${{artifact.key}}
        creates: public_key
"#
    );
    let made = run(&first, data, vec![pin()]);
    made.completed();
    let generated = made.operations("generate_key");
    assert_eq!(generated.len(), 1, "{generated:#?}");
    assert_eq!(
        generated[0]["inputs"]["policy"]["authentication"], "per_session",
        "{generated:#?}"
    );
    assert_token_key(&generated[0], true);
    let public = PKey::public_key_from_der(made.bytes("public_key"))
        .or_else(|_| PKey::public_key_from_pem(made.bytes("public_key")))
        .unwrap();
    // The first run's backend finalizes the module when it is dropped,
    // which ends its login.
    drop(made);

    let second = format!(
        r#"version: "0.3"
name: Sign with the held key
{backend}materials:
  key:
    type: backend_key
    backend: hsm
    id: "{label}"
    algorithm: ECDSA-P256
  data:
    type: bytes
    path: data.txt
sections:
  main:
    role: ${{role.officer}}
    steps:
{unlock}      sign:
        action: sign_data
        backend: hsm
        reads:
          key: ${{artifact.key}}
          data: ${{artifact.data}}
        creates: signature
      delete:
        action: delete_key
        backend: hsm
        reads: ${{artifact.key}}
"#
    );
    let signed = run(&second, data, vec![pin()]);
    signed.completed();
    verify_off_token(&public, data, signed.bytes("signature"));
    assert_eq!(signed.operations("delete_key").len(), 1);
}
