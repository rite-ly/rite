//! Ceremonies on a `NetHSM`, whose Administrator generates keys and whose
//! Operator signs. The Administrator logs in as the PKCS#11 security officer,
//! the Operator as the user.
//!
//! ```sh
//! RITE_TOKEN_MODULE=<nethsm-pkcs11 module> P11NETHSM_CONFIG_FILE=<its configuration> \
//! RITE_TOKEN_SO_PIN=<Administrator passphrase> RITE_TOKEN_PIN=<Operator passphrase> \
//!     cargo test -p rite --features pkcs11 --test pkcs11_nethsm -- \
//!     --ignored --test-threads=1
//! ```
//!
//! The configuration names the slot `rite-test` and both users. The `nethsm`
//! job in `.github/workflows/ci.yml` sets up a container this way.
#![allow(clippy::indexing_slicing, clippy::unwrap_used)]

mod pkcs11;

use openssl::pkey::PKey;
use rite_runtime::Response;

use pkcs11::{
    assert_root_ca, fresh, on_token, root_ca_example, run, secret, setting, token,
    verify_oneshot_off_token,
};

/// A section that ends the user's session, then logs the officer in again
/// to delete the keys the `NetHSM` example generated.
const OFFICER_CLEANUP: &str = r"
  cleanup:
    name: Cleanup
    role: ${role.administrator}
    steps:
      operator_logout:
        action: end_session
        backend: hsm
        reads:
          credential: ${credential.hsm_operator}
      admin_login_again:
        action: authenticate
        backend: hsm
        reads:
          credential: ${credential.hsm_admin}
      delete_root_key:
        action: delete_key
        backend: hsm
        reads: ${artifact.root_ca_key}
      delete_sub_key:
        action: delete_key
        backend: hsm
        reads: ${artifact.sub_ca_key}
      admin_logout_again:
        action: end_session
        backend: hsm
        reads:
          credential: ${credential.hsm_admin}
";

/// The `NetHSM` example runs: the Administrator generates both keys and ends
/// its session, then the Operator signs the certificates and the manifest.
/// The Administrator logs in again to delete the keys.
#[test]
#[ignore = "needs a NetHSM; see the module documentation"]
fn the_officer_and_user_example_runs_on_the_token() {
    let (_turn, module) = token();
    let officer = setting("RITE_TOKEN_SO_PIN");
    let user = setting("RITE_TOKEN_PIN");
    let (example, manifest) = root_ca_example(
        "root_ca_nethsm.rite.yaml",
        "/usr/local/lib/nethsm-pkcs11.so",
        &module,
    );

    let run = run(
        &(example + OFFICER_CLEANUP),
        &manifest,
        vec![
            secret(&officer),
            secret(&user),
            Response::Text("attest".to_string()),
            secret(&officer),
        ],
    );
    run.completed();

    let logins = run.operations("authenticate");
    let declared: Vec<_> = logins
        .iter()
        .map(|fact| {
            (
                fact["inputs"]["credential"].as_str().unwrap(),
                fact["inputs"]["login"].as_str(),
                fact["inputs"]["principal"].as_str(),
            )
        })
        .collect();
    assert_eq!(
        declared,
        [
            ("hsm_admin", Some("so"), Some("admin")),
            ("hsm_operator", None, Some("operator")),
            ("hsm_admin", Some("so"), Some("admin")),
        ]
    );
    assert_eq!(run.operations("end_session").len(), 3);
    // A NetHSM reports every key as not generated on the token.
    assert_root_ca(&run, &manifest, false);
}

/// What else a `NetHSM` does: the Operator signs with an Ed25519 key, opens
/// a container encrypted to an RSA key, and splits a secret with random bytes
/// from the token.
///
/// The RSA key is declared with `sign` and `decrypt`: the module gives every
/// RSA key both, whatever the request.
#[test]
#[ignore = "needs a NetHSM; see the module documentation"]
fn the_operator_signs_decrypts_and_splits() {
    let (_turn, module) = token();
    let officer = setting("RITE_TOKEN_SO_PIN");
    let user = setting("RITE_TOKEN_PIN");
    let data = b"operator\n";
    let yaml = on_token(include_str!("pkcs11/operator.rite.yaml"), &module, &fresh());
    let run = run(
        &yaml,
        data,
        vec![secret(&officer), secret(&user), secret(&officer)],
    );
    run.completed();

    let public = PKey::public_key_from_der(run.bytes("signer_public")).unwrap();
    verify_oneshot_off_token(&public, data, run.bytes("signature"));
    assert_eq!(run.operations("decrypt_data").len(), 1);
    assert_eq!(run.operations("split_secret").len(), 1);
    assert_eq!(run.operations("delete_key").len(), 2);
}
