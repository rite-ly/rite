//! What a ceremony's backend entry says about a PKCS#11 token.

use rite_sdk::{BackendConfig, BackendError, Sha256Digest};
use serde::Deserialize;

/// Where to find the token, and which one to use.
///
/// In a ceremony, the backend entry carries these keys next to `provider`:
///
/// ```yaml
/// backends:
///   hsm:
///     provider: pkcs11
///     module: /usr/lib/softhsm/libsofthsm2.so   # a default; the run may name another
///     module_digest: sha256:3f2a...             # optional
///     token_label: root-ca                      # optional
///     serial: 6a3f0c2e9b1d4f80                  # optional
/// ```
#[derive(Debug, Clone)]
pub struct Pkcs11Config {
    /// Path to the vendor's PKCS#11 module.
    ///
    /// The point of PKCS#11 is that this is chosen at run time: the module is
    /// the vendor's, and Rite links none of them. The path belongs to the
    /// machine, so the transcript records the module's digest instead.
    pub module: String,
    /// The digest the module must have, checked before it is loaded.
    pub module_digest: Option<Sha256Digest>,
    /// Label of the token to open, as whoever initialized the token set it.
    ///
    /// The token's own name, not the backend's: steps name the backend by its
    /// key in the ceremony, and two backends on one module open two tokens.
    pub token_label: Option<String>,
    /// Serial number of the token to open.
    ///
    /// With neither a label nor a serial, the module must present exactly one
    /// initialized token.
    pub token_serial: Option<String>,
}

/// The keys a PKCS#11 backend entry may hold, next to `provider`.
///
/// Closed: a key read nowhere would be a typo that changes nothing, such as a
/// misspelt `module_digest` that pins nothing.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    module: Option<String>,
    module_digest: Option<Sha256Digest>,
    token_label: Option<String>,
    serial: Option<String>,
}

impl Pkcs11Config {
    /// Read the configuration of the backend `name` from its ceremony entry.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError::Configuration`] when the entry names no module,
    /// holds a key a PKCS#11 backend does not read, or holds a value that is
    /// not a string or, for `module_digest`, not a `sha256:` digest.
    pub fn from_backend(name: &str, config: &BackendConfig) -> Result<Self, BackendError> {
        let entry = if config.extra.is_null() {
            Entry::default()
        } else {
            Entry::deserialize(&config.extra)
                .map_err(|e| BackendError::Configuration(format!("backend '{name}': {e}")))?
        };
        let module = entry.module.ok_or_else(|| {
            BackendError::Configuration(format!(
                "backend '{name}' names no PKCS#11 module: give one with \
                 `--backend-module {name}=PATH`, or a default `module` in the ceremony"
            ))
        })?;
        Ok(Self {
            module,
            module_digest: entry.module_digest,
            token_label: entry.token_label,
            token_serial: entry.serial,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rite_sdk::Provider;
    use serde_json::json;

    fn entry(extra: serde_json::Value) -> BackendConfig {
        BackendConfig {
            provider: Provider::Pkcs11,
            extra,
        }
    }

    #[test]
    fn reads_every_key() {
        let digest = Sha256Digest::of(b"module");
        let config = Pkcs11Config::from_backend(
            "hsm",
            &entry(json!({
                "module": "/usr/lib/softhsm/libsofthsm2.so",
                "module_digest": digest.as_str(),
                "token_label": "root-ca",
                "serial": "6a3f",
            })),
        )
        .unwrap();
        assert_eq!(config.module, "/usr/lib/softhsm/libsofthsm2.so");
        assert_eq!(config.module_digest, Some(digest));
        assert_eq!(config.token_label.as_deref(), Some("root-ca"));
        assert_eq!(config.token_serial.as_deref(), Some("6a3f"));
    }

    /// With no module, the message says both ways to give one.
    #[test]
    fn a_backend_with_no_module_says_how_to_name_one() {
        let error = Pkcs11Config::from_backend("hsm", &entry(json!({}))).unwrap_err();
        let message = error.to_string();
        assert!(message.contains("--backend-module hsm=PATH"), "{message}");
        assert!(message.contains("default `module`"), "{message}");
    }

    /// A misspelt key is refused rather than ignored: a misspelt pin would
    /// otherwise pin nothing.
    #[test]
    fn a_key_it_does_not_read_is_refused() {
        let error = Pkcs11Config::from_backend(
            "hsm",
            &entry(json!({"module": "/m.so", "module_digets": "sha256:00"})),
        )
        .unwrap_err();
        assert!(error.to_string().contains("`module_digets`"), "{error}");
    }

    #[test]
    fn a_pin_that_is_not_a_digest_is_refused() {
        let error = Pkcs11Config::from_backend(
            "hsm",
            &entry(json!({"module": "/m.so", "module_digest": "3f2a"})),
        )
        .unwrap_err();
        assert!(matches!(error, BackendError::Configuration(_)), "{error:?}");
    }
}
