//! The backend against a real token, one test per trait method.
//!
//! `token_questions.rs` talks to `cryptoki` directly, to measure what PKCS#11
//! does. These tests go through [`Pkcs11TokenBackend`], so the crate's own
//! surface is exercised rather than only the binding underneath it.
//!
//! Setup is the same, and the tests are `#[ignore]`d the same way:
//!
//! ```sh
//! softhsm2-util --init-token --slot 0 --label rite-test \
//!     --so-pin 1234 --pin 1234
//! RITE_TOKEN_MODULE=/opt/homebrew/lib/softhsm/libsofthsm2.so \
//!     cargo test -p rite-pkcs11 -- --ignored --test-threads=1
//! ```
#![allow(clippy::expect_used)]

use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, KeyType, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::types::AuthPin;
use rite_pkcs11::{Pkcs11Config, Pkcs11TokenBackend};
use rite_sdk::{
    Backend, BackendError, KeyAlgorithm, KeyDeletion, KeyId, KeyPolicy, KeySpec, KeyStoreBackend,
    KeyUsages, LoginBackend, LoginType, Pkcs11Backend, Pkcs11TokenFlags, Presented, Sha256Digest,
    SignAlgorithm, SignBackend,
};

/// The token's user PIN: `RITE_TOKEN_PIN`, or the `1234` the setup command
/// above gives `SoftHSM`.
static PIN: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    std::env::var("RITE_TOKEN_PIN").unwrap_or_else(|_| "1234".to_string())
});

fn backend() -> Option<Pkcs11TokenBackend> {
    let module = std::env::var("RITE_TOKEN_MODULE").ok()?;
    Some(
        Pkcs11TokenBackend::try_new(
            "softhsm",
            &Pkcs11Config {
                module,
                module_digest: None,
                token_label: None,
                token_serial: None,
            },
        )
        .expect("open a session against the fixture token"),
    )
}

/// Log in, tolerating a session that the application already logged in.
///
/// PKCS#11 login state belongs to the application rather than the session, so
/// a second login is an error rather than a no-op, and test order decides
/// which call gets there first. The backend reports it as
/// [`BackendError::AlreadyLoggedIn`], which a ceremony refuses; a test that
/// only needs the session logged in can accept it.
fn login(backend: &mut Pkcs11TokenBackend) {
    match backend.login(LoginType::User, Presented::Secret(PIN.as_bytes())) {
        Ok(_) | Err(BackendError::AlreadyLoggedIn) => {}
        Err(e) => panic!("log in: {e}"),
    }
}

/// A second session on the token the open backend uses, logged in, to put
/// fixture keys on it.
///
/// Fixture keys are session objects (`CKA_TOKEN` false): they vanish when
/// this session closes, so a run leaves nothing behind for the next one to
/// trip over, and they are visible to the backend's session because both
/// belong to this process. The backend must be open: it initialized the
/// module and finalizes it when dropped, so this context only borrows that
/// initialization.
fn fixture_session(_open: &Pkcs11TokenBackend) -> Session {
    let module = std::env::var("RITE_TOKEN_MODULE").expect("checked by the caller");
    let context = cryptoki::context::Pkcs11::new(module).expect("load module");
    let initialized = context.initialize(cryptoki::context::CInitializeArgs::new(
        cryptoki::context::CInitializeFlags::OS_LOCKING_OK,
    ));
    assert!(
        matches!(
            initialized,
            Err(cryptoki::error::Error::Pkcs11(
                cryptoki::error::RvError::CryptokiAlreadyInitialized,
                _
            ))
        ),
        "the open backend initialized the module: {initialized:?}"
    );
    // The token the backend opened: the only initialized one.
    let slot = context
        .get_slots_with_token()
        .expect("list slots")
        .into_iter()
        .find(|slot| {
            context
                .get_token_info(*slot)
                .is_ok_and(|info| info.token_initialized())
        })
        .expect("a token is present");
    let session = context.open_rw_session(slot).expect("open session");
    // Login state is per application, not per session, so the backend's own
    // login may already cover this one. PKCS#11 reports that as an error.
    if let Err(e) = session.login(UserType::User, Some(&AuthPin::from(PIN.to_string()))) {
        assert!(
            matches!(
                e,
                cryptoki::error::Error::Pkcs11(cryptoki::error::RvError::UserAlreadyLoggedIn, _)
            ),
            "log in: {e}"
        );
    }
    session
}

/// A logged-in backend and a fixture session on its token, or `None` when
/// this machine has no token.
fn logged_in() -> Option<(Pkcs11TokenBackend, Session)> {
    let mut backend = backend()?;
    login(&mut backend);
    let fixture = fixture_session(&backend);
    Some((backend, fixture))
}

/// Put an AES key labelled `label` on the token, sensitive, never
/// extractable, permitted to wrap and unwrap.
fn put_secret_key(session: &Session, label: &str) -> ObjectHandle {
    session
        .generate_key(
            &Mechanism::AesKeyGen,
            &[
                Attribute::Token(false),
                Attribute::Private(true),
                Attribute::KeyType(KeyType::AES),
                Attribute::ValueLen(32.into()),
                Attribute::Label(label.as_bytes().to_vec()),
                Attribute::Sensitive(true),
                Attribute::Extractable(false),
                Attribute::Wrap(true),
                Attribute::Unwrap(true),
            ],
        )
        .expect("generate the fixture key")
}

/// Put a P-256 key pair labelled `label` on the token, both objects under
/// the label, the private one permitted to sign and the public one to
/// verify. Returns the public object.
///
/// Every usage is written: `SoftHSM` grants a usage the template leaves out.
fn put_key_pair(session: &Session, label: &str) -> ObjectHandle {
    put_key_pair_with_id(session, label, &[])
}

/// [`put_key_pair`], with `CKA_ID` `id` on both objects when it is not empty.
fn put_key_pair_with_id(session: &Session, label: &str, id: &[u8]) -> ObjectHandle {
    // The DER of the named curve's OID, 1.2.840.10045.3.1.7.
    let p256 = vec![0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    let label = label.as_bytes().to_vec();
    session
        .generate_key_pair(
            &Mechanism::EccKeyPairGen,
            &[
                Attribute::Token(false),
                Attribute::EcParams(p256),
                Attribute::Label(label.clone()),
                Attribute::Verify(true),
                Attribute::Encrypt(false),
                Attribute::Wrap(false),
                Attribute::Id(id.to_vec()),
            ],
            &[
                Attribute::Token(false),
                Attribute::Private(true),
                Attribute::Label(label),
                Attribute::Sensitive(true),
                Attribute::Extractable(false),
                Attribute::Sign(true),
                Attribute::Decrypt(false),
                Attribute::Unwrap(false),
                Attribute::Derive(false),
                Attribute::Id(id.to_vec()),
            ],
        )
        .expect("generate the fixture key pair")
        .0
}

#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn identifies_itself_and_the_token_it_opened() {
    let Some(backend) = backend() else {
        return;
    };
    assert_eq!(backend.name(), "softhsm");
    assert_eq!(backend.provider(), "pkcs11");

    let info = backend.token_info().expect("read token info");
    assert!(!info.label.is_empty(), "the token names itself: {info:?}");
    assert!(
        info.flags.contains(Pkcs11TokenFlags::TOKEN_INITIALIZED),
        "the fixture token is initialised: {info:?}"
    );

    // The fingerprint identifies the device, so it has to carry what
    // distinguishes one token from another rather than the name Rite gave it.
    let fingerprint = backend.fingerprint();
    assert!(fingerprint.contains(&info.label), "{fingerprint}");
    assert!(fingerprint.contains(&info.serial), "{fingerprint}");
}

#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn lists_the_mechanisms_the_token_offers() {
    let Some(backend) = backend() else {
        return;
    };
    let mechanisms = backend.supported_mechanisms().expect("list mechanisms");
    assert!(!mechanisms.is_empty(), "the token advertised no mechanisms");
    assert!(
        mechanisms
            .iter()
            .all(|m| m.as_str().starts_with("CKM_") || m.as_str().starts_with("0x")),
        "{mechanisms:?}"
    );
    assert!(
        mechanisms.iter().any(|m| m.as_str() == "CKM_ECDSA"),
        "SoftHSM signs with ECDSA: {mechanisms:?}"
    );
}

#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn reads_the_attributes_a_key_was_created_with() {
    let Some((backend, fixture)) = logged_in() else {
        return;
    };
    put_secret_key(&fixture, "rite-backend-test-key");

    let attributes = backend
        .key_security_attributes(&KeyId::new("rite-backend-test-key"))
        .expect("read attributes");
    assert_eq!(attributes.sensitive, Some(true), "{attributes:?}");
    assert_eq!(attributes.extractable, Some(false), "{attributes:?}");
    assert_eq!(attributes.never_extractable, Some(true), "{attributes:?}");
    assert_eq!(
        attributes.local,
        Some(true),
        "the token generated the key: {attributes:?}"
    );
    assert!(
        attributes
            .usages
            .contains(KeyUsages::WRAP | KeyUsages::UNWRAP),
        "the attributes the key was created with reach the SDK vocabulary: {attributes:?}"
    );
    assert!(
        attributes.unreported_usages().is_empty(),
        "a secret key reports every usage: {attributes:?}"
    );
}

/// A key pair's usages come from both objects: `sign` from the private one,
/// `verify` from the public one, each asked only for what its class defines.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn reads_a_key_pairs_usages_from_both_objects() {
    let Some((backend, fixture)) = logged_in() else {
        return;
    };
    put_key_pair(&fixture, "rite-backend-test-pair");

    let attributes = backend
        .key_security_attributes(&KeyId::new("rite-backend-test-pair"))
        .expect("read attributes");
    assert_eq!(
        attributes.usages,
        KeyUsages::SIGN | KeyUsages::VERIFY,
        "{attributes:?}"
    );
    assert_eq!(
        attributes.refused_usages,
        KeyUsages::all().difference(KeyUsages::SIGN | KeyUsages::VERIFY),
        "{attributes:?}"
    );
    assert!(
        attributes.unreported_usages().is_empty(),
        "both objects report their usages: {attributes:?}"
    );
}

/// Without the public object, the public-key usages are unknown rather
/// than refused.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn a_key_pair_without_its_public_object_leaves_public_usages_unreported() {
    let Some((backend, fixture)) = logged_in() else {
        return;
    };
    let public = put_key_pair(&fixture, "rite-backend-test-lone");
    fixture
        .destroy_object(public)
        .expect("remove the public object");

    let attributes = backend
        .key_security_attributes(&KeyId::new("rite-backend-test-lone"))
        .expect("read attributes");
    assert_eq!(
        attributes.unreported_usages(),
        KeyUsages::VERIFY | KeyUsages::ENCRYPT | KeyUsages::WRAP,
        "{attributes:?}"
    );
    assert_eq!(attributes.usages, KeyUsages::SIGN, "{attributes:?}");
}

/// Two keys under one label are refused by name rather than resolved by
/// taking whichever the token lists first.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn two_keys_under_one_label_are_ambiguous() {
    let Some((backend, fixture)) = logged_in() else {
        return;
    };
    put_secret_key(&fixture, "rite-backend-test-twice");
    put_secret_key(&fixture, "rite-backend-test-twice");

    let error = backend
        .key_security_attributes(&KeyId::new("rite-backend-test-twice"))
        .expect_err("two objects carry the label");
    assert!(
        matches!(&error, BackendError::AmbiguousKey(message) if message.contains("2 secret-key")),
        "{error:?}"
    );
}

/// A label on a private key and on a secret key is refused, whichever the
/// lookup would have found first.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn a_label_on_a_private_and_a_secret_key_is_ambiguous() {
    let Some((backend, fixture)) = logged_in() else {
        return;
    };
    put_key_pair(&fixture, "rite-backend-test-both");
    put_secret_key(&fixture, "rite-backend-test-both");

    let error = backend
        .key_security_attributes(&KeyId::new("rite-backend-test-both"))
        .expect_err("two classes carry the label");
    assert!(matches!(error, BackendError::AmbiguousKey(_)), "{error:?}");
}

/// Two public objects under the label leave the public usages unreported,
/// and the private key's record is still read.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn a_duplicate_public_object_leaves_public_usages_unreported() {
    let Some((backend, fixture)) = logged_in() else {
        return;
    };
    put_key_pair(&fixture, "rite-backend-test-pubs");
    let second = put_key_pair(&fixture, "rite-backend-test-other");
    fixture
        .update_attributes(
            second,
            &[Attribute::Label(b"rite-backend-test-pubs".to_vec())],
        )
        .expect("relabel the second public object");

    let attributes = backend
        .key_security_attributes(&KeyId::new("rite-backend-test-pubs"))
        .expect("the private key is unambiguous");
    assert_eq!(attributes.sensitive, Some(true), "{attributes:?}");
    assert_eq!(
        attributes.unreported_usages(),
        KeyUsages::VERIFY | KeyUsages::ENCRYPT | KeyUsages::WRAP,
        "{attributes:?}"
    );
}

/// A key pair's public object is the one with the private key's `CKA_ID`;
/// another public key left under the same label is not read for it.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn a_public_key_under_the_label_with_another_id_is_not_the_pair() {
    let Some((backend, fixture)) = logged_in() else {
        return;
    };
    put_key_pair_with_id(&fixture, "rite-backend-test-ids", &[0x01]);
    let stray = put_key_pair_with_id(&fixture, "rite-backend-test-stray", &[0x02]);
    fixture
        .update_attributes(
            stray,
            &[
                Attribute::Label(b"rite-backend-test-ids".to_vec()),
                Attribute::Encrypt(true),
            ],
        )
        .expect("relabel the stray public object");

    let attributes = backend
        .key_security_attributes(&KeyId::new("rite-backend-test-ids"))
        .expect("the pair is found by its CKA_ID");
    assert_eq!(
        attributes.usages,
        KeyUsages::SIGN | KeyUsages::VERIFY,
        "the stray object's encrypt is not read: {attributes:?}"
    );
}

/// Logging out of a session that is not logged in leaves it where a logout
/// would, and is not reported as a missing PIN.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn logging_out_without_a_login_succeeds() {
    let Some(mut backend) = backend() else {
        return;
    };
    backend.logout().expect("nothing to log out of");
}

/// The token says which PIN lengths it accepts, so a prompt can check a PIN
/// before it costs a try.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn reports_the_pin_lengths_the_token_accepts() {
    let Some(backend) = backend() else {
        return;
    };
    let info = backend.token_info().expect("read token info");
    let bounds = info.pin_length.expect("SoftHSM reports its PIN lengths");
    assert!(bounds.contains(PIN.len()), "{bounds:?}");
}

/// A wrong PIN is refused as such, with no count, since PKCS#11 gives none.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn a_wrong_pin_is_refused_without_a_count() {
    let Some(mut backend) = backend() else {
        return;
    };
    let error = backend
        .login(LoginType::User, Presented::Secret(b"0000"))
        .expect_err("the fixture PIN is not 0000");
    assert!(
        matches!(
            error,
            BackendError::PinFailed(None) | BackendError::AlreadyLoggedIn
        ),
        "{error:?}"
    );
    // The token accepts the right PIN afterwards: one wrong try locks nothing.
    login(&mut backend);
}

/// The token's PIN state comes from its flags, with the lengths it accepts,
/// so a prompt can check a PIN and warn of a last try before it is spent.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn reports_the_state_of_its_user_pin() {
    let Some(mut backend) = backend() else {
        return;
    };
    let state = backend
        .login_state(LoginType::User)
        .expect("an initialized PIN");
    assert!(
        state
            .pin_length
            .is_some_and(|bounds| bounds.contains(PIN.len())),
        "{state:?}"
    );
    assert!(!state.must_change, "{state:?}");
}

/// A second login is refused: the token checked nothing, and a ceremony
/// must not record it as an authentication.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn a_second_login_is_refused_whatever_the_pin() {
    let Some(mut backend) = backend() else {
        return;
    };
    login(&mut backend);
    let error = backend
        .login(LoginType::User, Presented::Secret(b"not the PIN"))
        .expect_err("already logged in");
    assert!(matches!(error, BackendError::AlreadyLoggedIn), "{error:?}");
}

/// A label the token does not hold is reported as `KeyNotFound`, not as a
/// hardware error.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn a_key_the_token_does_not_hold_is_reported_as_missing() {
    let Some(mut backend) = backend() else {
        return;
    };
    login(&mut backend);

    let error = backend
        .key_security_attributes(&KeyId::new("no-such-key"))
        .expect_err("a label nothing carries");
    assert!(matches!(error, BackendError::KeyNotFound(_)), "{error:?}");
}

/// Two backends on one module share its initialization: each opens, the
/// second keeps working after the first is dropped, and the module can be
/// opened again after both are gone.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn backends_on_one_module_share_its_initialization() {
    let Some(first) = backend() else {
        return;
    };
    let second = backend().expect("checked above");
    drop(first);
    second
        .supported_mechanisms()
        .expect("the second backend outlives the first");
    drop(second);
    let again = backend().expect("checked above");
    again
        .supported_mechanisms()
        .expect("the module opens again after both are dropped");
}

/// A token the configuration names but the module does not present is
/// missing, as an unplugged device is, so the reconnect path can wait for it.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn a_named_token_that_is_not_there_is_not_present() {
    let Ok(module) = std::env::var("RITE_TOKEN_MODULE") else {
        return;
    };
    let error = Pkcs11TokenBackend::try_new(
        "absent",
        &Pkcs11Config {
            module,
            module_digest: None,
            token_label: Some("rite-no-such-token".to_string()),
            token_serial: None,
        },
    )
    .expect_err("no token carries that label");
    assert!(matches!(error, BackendError::TokenNotPresent), "{error:?}");
}

/// A module path that names nothing is reported as a configuration problem,
/// not as a PKCS#11 error.
#[test]
fn a_module_that_is_not_there_is_a_configuration_error() {
    let error = Pkcs11TokenBackend::try_new(
        "missing",
        &Pkcs11Config {
            module: "/nonexistent/libsofthsm2.so".to_string(),
            module_digest: None,
            token_label: None,
            token_serial: None,
        },
    )
    .expect_err("no module at that path");
    assert!(matches!(error, BackendError::Configuration(_)), "{error:?}");
}

/// A configuration for `module` with nothing else set.
fn config_for(module: &str) -> Pkcs11Config {
    Pkcs11Config {
        module: module.to_string(),
        module_digest: None,
        token_label: None,
        token_serial: None,
    }
}

/// A library name would be found by the loader's own search, which need not
/// be the file whose digest is recorded.
#[test]
fn a_bare_library_name_is_refused() {
    let error = Pkcs11TokenBackend::try_new("hsm", &config_for("libsofthsm2.so"))
        .expect_err("a name, not a path");
    assert!(
        matches!(&error, BackendError::Configuration(m) if m.contains("file path")),
        "{error:?}"
    );
}

/// A module whose digest is not the pinned one is refused before it is
/// loaded. The file here is not a library at all: had it been loaded, the
/// error would be the loader's.
#[test]
fn a_module_with_another_digest_is_refused_before_it_is_loaded() {
    let not_a_library = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
    let mut config = config_for(not_a_library);
    config.module_digest = Some(Sha256Digest::of(b"another module"));
    let error = Pkcs11TokenBackend::try_new("hsm", &config).expect_err("the digest differs");
    assert!(
        matches!(&error, BackendError::OperationNotPermitted(m) if m.contains("was not loaded")),
        "{error:?}"
    );
}

/// The fingerprint names the module by its digest, never its path, and says
/// that `SoftHSM`'s slot does not claim to be hardware. A pin that matches
/// lets the module load.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn the_fingerprint_names_the_module_by_its_digest() {
    let Ok(module) = std::env::var("RITE_TOKEN_MODULE") else {
        return;
    };
    let digest = Sha256Digest::of(&std::fs::read(&module).expect("read the module"));
    let mut config = config_for(&module);
    config.module_digest = Some(digest.clone());
    let backend = Pkcs11TokenBackend::try_new("hsm", &config).expect("the pin matches");

    let fingerprint = backend.fingerprint();
    assert!(
        fingerprint.ends_with(&format!("+hardware-slot=false+module={digest}")),
        "{fingerprint}"
    );
    assert!(!fingerprint.contains("softhsm"), "no path: {fingerprint}");
}

/// A token is found by its serial, and a serial no token has is a token
/// not present.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn a_token_is_found_by_its_serial() {
    let Some(backend) = backend() else {
        return;
    };
    let serial = backend.token_info().expect("read token info").serial;
    let module = std::env::var("RITE_TOKEN_MODULE").expect("checked by backend()");
    drop(backend);

    let mut config = config_for(&module);
    config.token_serial = Some(serial.clone());
    let found = Pkcs11TokenBackend::try_new("hsm", &config).expect("the serial is present");
    assert_eq!(found.token_info().expect("read token info").serial, serial);
    drop(found);

    config.token_serial = Some("rite-no-such-serial".to_string());
    let error = Pkcs11TokenBackend::try_new("hsm", &config).expect_err("no such serial");
    assert!(matches!(error, BackendError::TokenNotPresent), "{error:?}");
}

/// A spec for a session key pair of `algorithm` labelled `label`, which
/// vanishes when the test's session closes.
fn session_key(algorithm: KeyAlgorithm, label: &str) -> KeySpec {
    KeySpec {
        algorithm,
        label: label.to_string(),
        policy: KeyPolicy {
            persistent: false,
            ..KeyPolicy::default_for(algorithm)
        },
        location_hint: None,
    }
}

/// A label no earlier run left on the token.
fn fresh_label(prefix: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    format!("{prefix}-{nanos}")
}

/// A generated EC pair is what was asked: one `CKA_ID` on both halves, made
/// on the token, never extractable, permitted to sign and verify and
/// nothing else. It signs in DER, and the public half the token reports is
/// the one generation returned.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn generates_an_ec_pair_and_signs_with_it() {
    let Some(mut backend) = backend() else {
        return;
    };
    login(&mut backend);
    let label = fresh_label("gen-p256");
    let metadata = backend
        .generate_key(session_key(KeyAlgorithm::EcdsaP256, &label))
        .expect("generate");
    assert_eq!(metadata.key_id.as_str(), label);
    let public = metadata.public_key.expect("a public key");
    assert_eq!(public.algorithm().unwrap(), KeyAlgorithm::EcdsaP256);
    assert_eq!(backend.export_public_key(&metadata.key_id).unwrap(), public);

    let access = backend.access_policy(&metadata.key_id).unwrap();
    assert_eq!(
        access.and_then(|access| access.authentication),
        Some(rite_sdk::AccessWhen::PerSession)
    );

    let attributes = backend.key_security_attributes(&metadata.key_id).unwrap();
    assert_eq!(attributes.object_id.as_ref().map(String::len), Some(32));
    // The token's claim, recorded as it is: NetHSM reports every key as not
    // generated on the token.
    assert!(attributes.local.is_some(), "{attributes:?}");
    assert_eq!(attributes.never_extractable, Some(true));
    assert_eq!(attributes.usages, KeyUsages::SIGN);
    assert!(attributes.unreported_usages().is_empty(), "{attributes:?}");

    let signature = backend
        .sign(&metadata.key_id, b"manifest", SignAlgorithm::EcdsaSha256)
        .expect("sign");
    assert_eq!(signature.first(), Some(&0x30), "DER: {signature:02x?}");
    let error = backend
        .sign(&metadata.key_id, b"manifest", SignAlgorithm::EcdsaSha384)
        .expect_err("a P-256 key");
    assert!(
        matches!(error, BackendError::UnsupportedAlgorithm(_)),
        "{error:?}"
    );

    let error = backend
        .generate_key(session_key(KeyAlgorithm::EcdsaP256, &label))
        .expect_err("the label is taken");
    assert!(error.to_string().contains("already holds"), "{error}");
}

/// An RSA pair signs PKCS#1 v1.5 and PSS, at the modulus length.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn generates_an_rsa_pair_and_signs_with_it() {
    let Some(mut backend) = backend() else {
        return;
    };
    login(&mut backend);
    let label = fresh_label("gen-rsa");
    let metadata = backend
        .generate_key(session_key(KeyAlgorithm::Rsa2048, &label))
        .expect("generate");
    assert_eq!(
        metadata.public_key.unwrap().algorithm().unwrap(),
        KeyAlgorithm::Rsa2048
    );
    for algorithm in [SignAlgorithm::RsaPkcs1Sha256, SignAlgorithm::RsaPssSha256] {
        let signature = backend
            .sign(&metadata.key_id, b"manifest", algorithm)
            .expect("sign");
        assert_eq!(signature.len(), 256, "{algorithm}");
    }
}

/// A deleted pair is gone from the listing, both halves.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn deletes_both_halves_of_a_pair() {
    let Some(mut backend) = backend() else {
        return;
    };
    login(&mut backend);
    let label = fresh_label("gen-delete");
    let metadata = backend
        .generate_key(session_key(KeyAlgorithm::EcdsaP384, &label))
        .expect("generate");
    assert!(
        backend
            .list_keys()
            .unwrap()
            .iter()
            .any(|key| key.key_id == metadata.key_id && key.public_key.is_some())
    );
    assert_eq!(
        backend.delete_key(&metadata.key_id).unwrap(),
        KeyDeletion::Destroyed
    );
    assert!(
        !backend
            .list_keys()
            .unwrap()
            .iter()
            .any(|key| key.key_id == metadata.key_id)
    );
    let error = backend
        .export_public_key(&metadata.key_id)
        .expect_err("gone");
    assert!(matches!(error, BackendError::KeyNotFound(_)), "{error:?}");
    // The label is free again.
    backend
        .generate_key(session_key(KeyAlgorithm::EcdsaP384, &label))
        .expect("the label is free");
}

/// A held key's public half is read before any login: the token hides its
/// private objects until then, and the public object is found by its label.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn the_public_half_of_a_token_key_is_read_before_a_login() {
    let label = fresh_label("held-before-login");
    let public = {
        let Some(mut backend) = backend() else {
            return;
        };
        login(&mut backend);
        let spec = KeySpec {
            policy: KeyPolicy::default_for(KeyAlgorithm::EcdsaP256),
            ..session_key(KeyAlgorithm::EcdsaP256, &label)
        };
        backend.generate_key(spec).expect("generate").public_key
        // Dropping the only backend finalizes the module, which ends the
        // login.
    };
    let Some(mut backend) = backend() else {
        return;
    };
    let key_id = KeyId::new(&label);
    assert_eq!(backend.export_public_key(&key_id).ok(), public);
    // Not logged in: the private key is out of reach.
    assert!(
        backend
            .sign(&key_id, b"manifest", SignAlgorithm::EcdsaSha256)
            .is_err()
    );
    login(&mut backend);
    backend.delete_key(&key_id).expect("clean up");
}

/// A login on the device needs a token that asks for the PIN itself, which
/// `SoftHSM` does not: the backend refuses before sending the token a null
/// PIN.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn a_login_on_the_device_needs_a_path_of_its_own() {
    let Some(mut backend) = backend() else {
        return;
    };
    if backend
        .token_info()
        .expect("token info")
        .flags
        .contains(Pkcs11TokenFlags::PROTECTED_AUTHENTICATION_PATH)
    {
        eprintln!("the token has a protected authentication path: nothing to refuse");
        return;
    }
    let error = backend
        .login(LoginType::User, Presented::OnDevice)
        .expect_err("no path of its own");
    assert!(
        matches!(error, BackendError::UnsupportedOperation(_)),
        "{error:?}"
    );
}
