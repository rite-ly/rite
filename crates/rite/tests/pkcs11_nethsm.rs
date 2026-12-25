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
#![allow(clippy::indexing_slicing)]

mod pkcs11;

use rite_runtime::Response;

use pkcs11::{assert_root_ca, root_ca_example, run, secret, setting, token};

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
