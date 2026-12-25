//! What the PKCS#11 ceremony tests share: the token, a run and its facts, and
//! the checks made off the token.
//!
//! Each test file runs ceremonies on one kind of token. All of them read
//! `RITE_TOKEN_MODULE`, the token's PKCS#11 module, and expect a token labelled
//! `rite-test`. A missing setting fails the test. Each run labels its keys
//! with a fresh suffix, and deletes them at the end.
//!
//! Steps run in-process, as in `hardware_yubikey.rs`, so each test can
//! answer the PIN prompt itself. No transcript is written, so `rite verify`
//! is not run here.
#![allow(
    // Each test file compiles this module and uses its own part of it.
    dead_code,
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

/// The label of the test token.
pub const TOKEN: &str = "rite-test";

/// A section for the user who generated the root CA example's keys to delete
/// them.
pub const USER_CLEANUP: &str = r"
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

/// The environment variable `name`, which the test cannot run without.
pub fn setting(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// One test at a time on the token, with the module to load.
///
/// The module keeps one login for the process, and a backend finalizes the
/// module when it is dropped, so two runs must not overlap.
pub fn token() -> (MutexGuard<'static, ()>, String) {
    static TURN: Mutex<()> = Mutex::new(());
    let module = setting("RITE_TOKEN_MODULE");
    // A test that failed holding the turn poisons it; the token is still
    // usable by the next.
    let turn = TURN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    (turn, module)
}

/// The answer to a PIN prompt.
pub fn secret(value: &str) -> Response {
    Response::Secret(SecretString::from(value))
}

/// A suffix no earlier run used, so labels from a failed run left on the
/// token do not collide with this one's.
pub fn fresh() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{nanos:x}")
}

fn example_file(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/pkcs11")
        .join(name)
}

/// The root CA example in `file`, moved from the module it names to `module`
/// on the test token, with fresh key labels, and the manifest it signs.
pub fn root_ca_example(file: &str, example_module: &str, module: &str) -> (String, Vec<u8>) {
    let run_id = fresh();
    let mut yaml = std::fs::read_to_string(example_file(file)).unwrap();
    for (named, replacement) in [
        (example_module, module.to_string()),
        ("token_label: rite-root-ca", format!("token_label: {TOKEN}")),
        ("root-ca-2026", format!("root-ca-{run_id}")),
        ("sub-ca-2026", format!("sub-ca-{run_id}")),
    ] {
        assert!(yaml.contains(named), "the example no longer names {named}");
        yaml = yaml.replace(named, &replacement);
    }
    let manifest = std::fs::read(example_file("test_data/manifest.txt")).unwrap();
    (yaml, manifest)
}

/// Check what the root CA example made: two keys generated on the token and
/// deleted, a chain OpenSSL accepts, and the signature over `manifest`.
/// `local` is what the token claims of each key; see [`assert_token_key`].
pub fn assert_root_ca(run: &Run, manifest: &[u8], local: bool) {
    let generated = run.operations("generate_key");
    assert_eq!(generated.len(), 2, "{generated:#?}");
    for fact in &generated {
        assert_token_key(fact, local);
    }
    let deleted = run.operations("delete_key");
    assert_eq!(deleted.len(), 2, "{deleted:#?}");

    let root_cert = certificate(run, "root_ca_cert");
    let sub_cert = certificate(run, "sub_ca_cert");
    let root_key = root_cert.public_key().unwrap();
    assert!(root_cert.verify(&root_key).unwrap(), "root self-signature");
    assert!(sub_cert.verify(&root_key).unwrap(), "sub CA signed by root");
    verify_off_token(
        &sub_cert.public_key().unwrap(),
        manifest,
        run.bytes("manifest_signature"),
    );
}

/// What a run left: the runner, holding its facts and artifacts, and the
/// step that ended the run early with its error.
pub struct Run {
    runner: StepRunner,
    stopped: Option<(String, ExecutionError)>,
}

impl Run {
    pub fn completed(&self) {
        if let Some((step, error)) = &self.stopped {
            panic!("step '{step}' failed: {error}\n{:#?}", self.runner.facts());
        }
    }

    pub fn facts(&self) -> Vec<serde_json::Value> {
        self.runner
            .facts()
            .iter()
            .map(|fact| serde_json::to_value(fact).unwrap())
            .collect()
    }

    /// The `backend_operation` facts of the steps that ran `kind`.
    pub fn operations(&self, kind: &str) -> Vec<serde_json::Value> {
        self.facts()
            .into_iter()
            .filter(|fact| fact["type"] == "backend_operation" && fact["kind"] == kind)
            .collect()
    }

    pub fn bytes(&self, artifact: &str) -> &[u8] {
        self.runner
            .artifact_bytes(&ArtifactId::new(artifact))
            .unwrap_or_else(|| panic!("no artifact '{artifact}'"))
    }
}

/// Run `yaml` step by step, answering prompts from `responses` in order, and
/// stop at the first step that fails. Every file material reads as
/// `material`.
pub fn run(yaml: &str, material: &[u8], responses: Vec<Response>) -> Run {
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

/// A certificate artifact, which a step leaves in DER.
fn certificate(run: &Run, artifact: &str) -> X509 {
    X509::from_der(run.bytes(artifact)).unwrap_or_else(|e| panic!("'{artifact}': {e}"))
}

/// Check `signature` over `data` with `key`, through OpenSSL and nothing of
/// Rite's.
pub fn verify_off_token(key: &PKey<Public>, data: &[u8], signature: &[u8]) {
    let mut verifier = Verifier::new(MessageDigest::sha256(), key).unwrap();
    verifier.update(data).unwrap();
    assert!(
        verifier.verify(signature).unwrap(),
        "OpenSSL rejects the token's signature"
    );
}

/// What the token reported of a key at `generate_key`: never extractable,
/// with a 16-byte `CKA_ID`, asking for the PIN once per login, and `local`,
/// the token's own claim that it made the key.
pub fn assert_token_key(fact: &serde_json::Value, local: bool) {
    let outputs = &fact["outputs"];
    let attributes = &outputs["token_attributes"];
    assert_eq!(attributes["local"], local, "{fact}");
    assert_eq!(attributes["never_extractable"], true, "{fact}");
    assert_eq!(attributes["always_sensitive"], true, "{fact}");
    assert_eq!(
        attributes["object_id"].as_str().map(str::len),
        Some(32),
        "{fact}"
    );
    assert_eq!(outputs["access"]["authentication"], "per_session", "{fact}");
}
