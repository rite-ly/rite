//! Ceremonies on a PKCS#11 token, step by step through the runtime.
//!
//! The `rite-pkcs11` tests call the backend directly. These run whole
//! ceremonies: the login through `authenticate`, the capability check when a
//! backend is first bound, what `generate_key` records of the token's key,
//! signing, held keys and deletion. They need a token, so every test is
//! `#[ignore]`. The setup is the one the `rite-pkcs11` tests use:
//!
//! ```sh
//! softhsm2-util --init-token --free --label rite-test --so-pin 1234 --pin 1234
//! RITE_TOKEN_MODULE=/opt/homebrew/lib/softhsm/libsofthsm2.so cargo test -p rite \
//!     --features pkcs11 --test hardware_pkcs11 -- --ignored --test-threads=1
//! ```
//!
//! Without `RITE_TOKEN_MODULE`, each test returns without touching anything.
//! `RITE_TOKEN_PIN` replaces the user PIN `1234`. On a token whose security
//! officer generates keys, such as a `NetHSM`, `RITE_TOKEN_SO_PIN` gives the
//! officer's PIN, and the `NetHSM` example runs too.
//! Each run labels its keys with a fresh suffix, and deletes them at the end.
//!
//! Steps run in-process, as in `hardware_yubikey.rs`, so each test can
//! answer the PIN prompt itself. No transcript is written, so `rite verify`
//! is not run here.
#![cfg(all(feature = "pkcs11", feature = "openssl"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};

use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Public};
use openssl::sign::Verifier;
use openssl::x509::X509;
use rite_model::{ArtifactId, MaterialKind};
use rite_runtime::test_support::StepRunner;
use rite_runtime::{ArtifactValue, BackendRegistry, ExecutionError, Response};
use secrecy::SecretString;

/// The token's user PIN: `RITE_TOKEN_PIN`, or the `1234` the setup command
/// above gives `SoftHSM`.
static PIN: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    std::env::var("RITE_TOKEN_PIN").unwrap_or_else(|_| "1234".to_string())
});
/// The label the setup command gives the token.
const TOKEN: &str = "rite-test";
/// The module path the example names, which the tests replace.
const EXAMPLE_MODULE: &str = "/opt/homebrew/lib/softhsm/libsofthsm2.so";

/// One test at a time on the token, with the module to load.
///
/// The module keeps one login for the process, and a backend finalizes the
/// module when it is dropped, so two runs must not overlap.
fn token() -> Option<(MutexGuard<'static, ()>, String)> {
    static TURN: Mutex<()> = Mutex::new(());
    let Ok(module) = std::env::var("RITE_TOKEN_MODULE") else {
        eprintln!("RITE_TOKEN_MODULE is not set: skipping the PKCS#11 tests");
        return None;
    };
    // A test that failed holding the turn poisons it; the token is still
    // usable by the next.
    let turn = TURN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    Some((turn, module))
}

/// Whether the token's user generates keys, as on `SoftHSM`; not when
/// `RITE_TOKEN_SO_PIN` says the security officer does.
fn user_generates() -> bool {
    if std::env::var_os("RITE_TOKEN_SO_PIN").is_some() {
        eprintln!("RITE_TOKEN_SO_PIN is set: skipping a ceremony whose user generates keys");
        return false;
    }
    true
}

/// A suffix no earlier run used, so labels from a failed run left on the
/// token do not collide with this one's.
fn fresh() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{nanos:x}")
}

fn examples_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/pkcs11")
}

/// What a run left: the runner, holding its facts and artifacts, and the
/// step that ended the run early with its error.
struct Run {
    runner: StepRunner,
    stopped: Option<(String, ExecutionError)>,
}

impl Run {
    fn completed(&self) {
        if let Some((step, error)) = &self.stopped {
            panic!("step '{step}' failed: {error}\n{:#?}", self.runner.facts());
        }
    }

    fn facts(&self) -> Vec<serde_json::Value> {
        self.runner
            .facts()
            .iter()
            .map(|fact| serde_json::to_value(fact).unwrap())
            .collect()
    }

    /// The `backend_operation` facts of the steps that ran `kind`.
    fn operations(&self, kind: &str) -> Vec<serde_json::Value> {
        self.facts()
            .into_iter()
            .filter(|fact| fact["type"] == "backend_operation" && fact["kind"] == kind)
            .collect()
    }

    fn bytes(&self, artifact: &str) -> &[u8] {
        self.runner
            .artifact_bytes(&ArtifactId::new(artifact))
            .unwrap_or_else(|| panic!("no artifact '{artifact}'"))
    }
}

/// Run `yaml` step by step, answering prompts from `responses` in order, and
/// stop at the first step that fails. Every file material reads as
/// `material`.
fn run(yaml: &str, material: &[u8], responses: Vec<Response>) -> Run {
    let ceremony = rite_resolver::resolve(yaml, None)
        .into_result()
        .expect("the ceremony resolves");
    let mut backends = BackendRegistry::with_factory(rite_stdlib::stdlib_backend_factory());
    for (name, config) in &ceremony.backends {
        backends.declare(name.clone(), config.clone());
    }
    let mut runner = StepRunner::new(rite_stdlib::default_registry(), backends);
    for (id, declared) in ceremony.materials.iter() {
        let artifact = ArtifactId::new(id.as_str());
        match &declared.kind {
            MaterialKind::BackendKey(key) => runner.add_held_key(artifact, key.clone()),
            _ => runner.add_material(artifact, ArtifactValue::Bytes(material.to_vec())),
        }
    }
    for (_, credential) in ceremony.credentials.iter() {
        runner.add_credential(credential.clone());
    }
    for response in responses {
        runner.enqueue_response(response);
    }
    let mut stopped = None;
    for step in &ceremony.execution_plan {
        if let Err(error) = runner.run(step) {
            stopped = Some((step.id.to_string(), error));
            break;
        }
    }
    Run { runner, stopped }
}

fn pin() -> Response {
    Response::Secret(SecretString::from(PIN.as_str()))
}

/// A certificate artifact, which a step leaves in DER.
fn certificate(run: &Run, artifact: &str) -> X509 {
    X509::from_der(run.bytes(artifact)).unwrap_or_else(|e| panic!("'{artifact}': {e}"))
}

/// Check `signature` over `data` with `key`, through OpenSSL and nothing of
/// Rite's.
fn verify_off_token(key: &PKey<Public>, data: &[u8], signature: &[u8]) {
    let mut verifier = Verifier::new(MessageDigest::sha256(), key).unwrap();
    verifier.update(data).unwrap();
    assert!(
        verifier.verify(signature).unwrap(),
        "OpenSSL rejects the token's signature"
    );
}

/// What the token reported of a key at `generate_key`: whether it was made
/// on the token, never extractable, with a 16-byte `CKA_ID`, and asking for
/// the PIN once per login.
fn assert_token_key(fact: &serde_json::Value) {
    let outputs = &fact["outputs"];
    let attributes = &outputs["token_attributes"];
    // The token's claim, recorded as it is: NetHSM reports every key as not
    // generated on the token.
    assert!(attributes["local"].is_boolean(), "{fact}");
    assert_eq!(attributes["never_extractable"], true, "{fact}");
    assert_eq!(attributes["always_sensitive"], true, "{fact}");
    assert_eq!(
        attributes["object_id"].as_str().map(str::len),
        Some(32),
        "{fact}"
    );
    assert_eq!(outputs["access"]["authentication"], "per_session", "{fact}");
}

/// The root CA example runs on the token: one login, two keys generated and
/// read back, two certificates and a signature made on the token. OpenSSL
/// accepts the chain and the signature. The keys are deleted at the end.
#[test]
#[ignore = "needs a PKCS#11 token; see the module documentation"]
fn the_root_ca_example_runs_on_the_token() {
    let Some((_turn, module)) = token() else {
        return;
    };
    if !user_generates() {
        return;
    }
    let run_id = fresh();
    let root = format!("root-ca-{run_id}");
    let sub = format!("sub-ca-{run_id}");
    let example =
        std::fs::read_to_string(examples_dir().join("root_ca_softhsm.rite.yaml")).unwrap();
    for named in [
        EXAMPLE_MODULE,
        "token_label: rite-root-ca",
        "root-ca-2026",
        "sub-ca-2026",
    ] {
        assert!(
            example.contains(named),
            "the example no longer names {named}"
        );
    }
    let yaml = example
        .replace(EXAMPLE_MODULE, &module)
        .replace(
            "token_label: rite-root-ca",
            &format!("token_label: {TOKEN}"),
        )
        .replace("root-ca-2026", &root)
        .replace("sub-ca-2026", &sub)
        + r"
  cleanup:
    name: Cleanup
    role: ${role.crypto_officer}
    steps:
      delete_root_key:
        action: delete_key
        backend: hsm
        reads: ${artifact.root_ca_key}
      delete_sub_key:
        action: delete_key
        backend: hsm
        reads: ${artifact.sub_ca_key}
";
    let manifest = std::fs::read(examples_dir().join("test_data/manifest.txt")).unwrap();

    let run = run(
        &yaml,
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
    let generated = run.operations("generate_key");
    assert_eq!(generated.len(), 2, "{generated:#?}");
    for fact in &generated {
        assert_token_key(fact);
    }
    let deleted = run.operations("delete_key");
    assert_eq!(deleted.len(), 2, "{deleted:#?}");

    let root_cert = certificate(&run, "root_ca_cert");
    let sub_cert = certificate(&run, "sub_ca_cert");
    let root_key = root_cert.public_key().unwrap();
    assert!(root_cert.verify(&root_key).unwrap(), "root self-signature");
    assert!(sub_cert.verify(&root_key).unwrap(), "sub CA signed by root");
    verify_off_token(
        &sub_cert.public_key().unwrap(),
        &manifest,
        run.bytes("manifest_signature"),
    );
}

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

/// The `NetHSM` example runs on a token whose security officer generates
/// keys and whose user signs: the officer generates both keys and ends its
/// session, then the user signs the certificates and the manifest. The
/// officer logs in again to delete the keys. It runs when
/// `RITE_TOKEN_SO_PIN` gives the officer's PIN, which says the token is of
/// that kind; `SoftHSM`'s officer cannot generate.
#[test]
#[ignore = "needs a PKCS#11 token; see the module documentation"]
fn the_officer_and_user_example_runs_on_the_token() {
    let Some((_turn, module)) = token() else {
        return;
    };
    let Ok(so_pin) = std::env::var("RITE_TOKEN_SO_PIN") else {
        eprintln!("RITE_TOKEN_SO_PIN is not set: skipping the officer and user example");
        return;
    };
    let run_id = fresh();
    let root = format!("root-{run_id}");
    let sub = format!("sub-{run_id}");
    let example = std::fs::read_to_string(examples_dir().join("root_ca_nethsm.rite.yaml")).unwrap();
    let example_module = "/usr/local/lib/nethsm-pkcs11.so";
    for named in [
        example_module,
        "token_label: rite-root-ca",
        "root-ca-2026",
        "sub-ca-2026",
    ] {
        assert!(
            example.contains(named),
            "the example no longer names {named}"
        );
    }
    let yaml = example
        .replace(example_module, &module)
        .replace(
            "token_label: rite-root-ca",
            &format!("token_label: {TOKEN}"),
        )
        .replace("root-ca-2026", &root)
        .replace("sub-ca-2026", &sub)
        + OFFICER_CLEANUP;
    let manifest = std::fs::read(examples_dir().join("test_data/manifest.txt")).unwrap();
    let so = || Response::Secret(SecretString::from(so_pin.as_str()));

    let run = run(
        &yaml,
        &manifest,
        vec![so(), pin(), Response::Text("attest".to_string()), so()],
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
    let generated = run.operations("generate_key");
    assert_eq!(generated.len(), 2, "{generated:#?}");
    for fact in &generated {
        assert_token_key(fact);
    }
    assert_eq!(run.operations("delete_key").len(), 2);

    let root_cert = certificate(&run, "root_ca_cert");
    let sub_cert = certificate(&run, "sub_ca_cert");
    let root_key = root_cert.public_key().unwrap();
    assert!(root_cert.verify(&root_key).unwrap(), "root self-signature");
    assert!(sub_cert.verify(&root_key).unwrap(), "sub CA signed by root");
    verify_off_token(
        &sub_cert.public_key().unwrap(),
        &manifest,
        run.bytes("manifest_signature"),
    );
}

/// A key generated in one ceremony, with `authentication: per_session`,
/// signs in a later one that names it by its label. The later ceremony
/// binds it before the login, and deletes it at the end.
#[test]
#[ignore = "needs a PKCS#11 token; see the module documentation"]
fn a_key_the_token_held_signs_in_a_later_ceremony() {
    let Some((_turn, module)) = token() else {
        return;
    };
    if !user_generates() {
        return;
    }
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
    assert_token_key(&generated[0]);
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
