//! What every test against a real token shares: opening it and logging in,
//! and a spec for a key that leaves nothing behind.
#![allow(clippy::expect_used, dead_code)]

use rite_pkcs11::{Pkcs11Config, Pkcs11TokenBackend};
use rite_sdk::{
    BackendError, KeyAlgorithm, KeyPolicy, KeySpec, LoginBackend, LoginType, Presented,
};

/// The token's user PIN: `RITE_TOKEN_PIN`, or the `1234` the setup command
/// above gives `SoftHSM`.
pub static PIN: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    std::env::var("RITE_TOKEN_PIN").unwrap_or_else(|_| "1234".to_string())
});

/// The module under test. These tests run only when asked for, so a missing
/// setting fails them.
pub fn module() -> String {
    std::env::var("RITE_TOKEN_MODULE").expect("RITE_TOKEN_MODULE names the token's PKCS#11 module")
}

/// A configuration for `module` with nothing else set.
pub fn config_for(module: &str) -> Pkcs11Config {
    Pkcs11Config {
        module: module.to_string(),
        module_digest: None,
        token_label: None,
        token_serial: None,
    }
}

pub fn backend() -> Pkcs11TokenBackend {
    Pkcs11TokenBackend::try_new("softhsm", &config_for(&module()))
        .expect("open a session against the fixture token")
}

/// Log in, tolerating a session that the application already logged in.
///
/// PKCS#11 login state belongs to the application rather than the session, so
/// a second login is an error rather than a no-op, and test order decides
/// which call gets there first. The backend reports it as
/// [`BackendError::AlreadyLoggedIn`], which a ceremony refuses; a test that
/// only needs the session logged in can accept it.
pub fn login(backend: &mut Pkcs11TokenBackend) {
    match backend.login(LoginType::User, Presented::Secret(PIN.as_bytes())) {
        Ok(_) | Err(BackendError::AlreadyLoggedIn) => {}
        Err(e) => panic!("log in: {e}"),
    }
}

/// A spec for a session key pair of `algorithm` labelled `label`, which
/// vanishes when the test's session closes.
pub fn session_key(algorithm: KeyAlgorithm, label: &str) -> KeySpec {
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
pub fn fresh_label(prefix: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    format!("{prefix}-{nanos}")
}
