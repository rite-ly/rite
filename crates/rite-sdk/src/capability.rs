//! What a backend can do, as the language names it.

use crate::backend::Backend;
use crate::types::Provider;

/// An operation family a backend offers, one per trait that a backend
/// implements and a [`Backend`] reaches through its `as_*_mut` methods.
///
/// The language reads it where no backend exists yet: an action says which it
/// needs and a provider says which it has, so `rite check` refuses a step its
/// backend cannot run. A backend answers for itself once it is bound, through
/// [`Capability::offered_by`]. Support inside a family (which algorithms, which
/// mechanisms) is a finer question these do not answer.
///
/// A set, not a tree: an HSM signs and transports keys without being a PIV
/// device. The one implication, a YubiKey being a PIV device, is written out
/// in each provider's list rather than derived.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Capability {
    /// Generates, imports and exports keys: [`crate::KeyStoreBackend`].
    KeyStore,
    /// Signs with a key it holds: [`crate::SignBackend`].
    Sign,
    /// Verifies a signature inside its boundary: [`crate::VerifyBackend`].
    Verify,
    /// Signs statements about its own keys: [`crate::AttestationBackend`].
    Attest,
    /// Stores certificates beside its keys: [`crate::CertStoreBackend`].
    CertStore,
    /// Draws random bytes: [`crate::RandomBackend`].
    Random,
    /// Wraps, unwraps and seals keys: [`crate::KeyTransportBackend`].
    KeyTransport,
    /// Agrees a secret with a peer's public key: [`crate::KeyAgreementBackend`].
    KeyAgreement,
    /// Recovers the secret a KEM encapsulated to a public key it holds:
    /// [`crate::KemBackend`].
    KeyDecapsulation,
    /// Decrypts a key encrypted to a public key it holds:
    /// [`crate::KeyDecryptBackend`].
    KeyDecrypt,
    /// Logs a user in with a PIN: [`crate::LoginBackend`].
    Login,
    /// A PIV application with a PIN: [`crate::PivBackend`].
    Piv,
    /// A YubiKey's own management: [`crate::YubikeyBackend`].
    Yubikey,
    /// Reports a PKCS#11 token's identity, mechanisms and key attributes:
    /// [`crate::Pkcs11Backend`].
    Pkcs11,
}

impl Capability {
    /// Every capability, in declaration order.
    pub const ALL: &'static [Capability] = &[
        Capability::KeyStore,
        Capability::Sign,
        Capability::Verify,
        Capability::Attest,
        Capability::CertStore,
        Capability::Random,
        Capability::KeyTransport,
        Capability::KeyAgreement,
        Capability::KeyDecapsulation,
        Capability::KeyDecrypt,
        Capability::Login,
        Capability::Piv,
        Capability::Yubikey,
        Capability::Pkcs11,
    ];

    /// What a backend with it can do, completing "a backend that can ...".
    #[must_use]
    pub const fn describe(self) -> &'static str {
        match self {
            Capability::KeyStore => "generate and store keys",
            Capability::Sign => "sign",
            Capability::Verify => "verify signatures",
            Capability::Attest => "attest its keys",
            Capability::CertStore => "store certificates",
            Capability::Random => "draw random bytes",
            Capability::KeyTransport => "wrap and unwrap keys",
            Capability::KeyAgreement => "agree a key",
            Capability::KeyDecapsulation => "decapsulate a key",
            Capability::KeyDecrypt => "decrypt a key",
            Capability::Login => "log in with a PIN",
            Capability::Piv => "take a PIV PIN",
            Capability::Yubikey => "manage a YubiKey",
            Capability::Pkcs11 => "report a PKCS#11 token's details",
        }
    }

    /// Whether `backend` offers it, asked of the backend itself.
    ///
    /// Takes `&mut` because the `as_*_mut` methods do; nothing is changed.
    pub fn offered_by(self, backend: &mut dyn Backend) -> bool {
        match self {
            Capability::KeyStore => backend.as_keystore_mut().is_some(),
            Capability::Sign => backend.as_sign_mut().is_some(),
            Capability::Verify => backend.as_verify_mut().is_some(),
            Capability::Attest => backend.as_attest_mut().is_some(),
            Capability::CertStore => backend.as_certstore_mut().is_some(),
            Capability::Random => backend.as_random_mut().is_some(),
            Capability::KeyTransport => backend.as_transport_mut().is_some(),
            Capability::KeyAgreement => backend.as_agreement_mut().is_some(),
            Capability::KeyDecapsulation => backend.as_kem_mut().is_some(),
            Capability::KeyDecrypt => backend.as_key_decrypt_mut().is_some(),
            Capability::Login => backend.as_login_mut().is_some(),
            Capability::Piv => backend.as_piv_mut().is_some(),
            Capability::Yubikey => backend.as_yubikey_mut().is_some(),
            Capability::Pkcs11 => backend.as_pkcs11_mut().is_some(),
        }
    }
}

impl Provider {
    /// What every backend of this provider can do, known without a device.
    ///
    /// The mock answers for every provider it stands in for in a rehearsal,
    /// so it has every capability an action needs. No action reads a PKCS#11
    /// token's details, and the mock does not report any. Whether this build carries a capability, as the
    /// mock's key store without OpenSSL, is asked of the backend once bound.
    #[must_use]
    pub const fn capabilities(self) -> &'static [Capability] {
        use Capability::{
            Attest, CertStore, KeyAgreement, KeyDecapsulation, KeyDecrypt, KeyStore, KeyTransport,
            Login, Piv, Pkcs11, Random, Sign, Verify, Yubikey,
        };
        match self {
            Provider::Mock => &[
                KeyStore,
                Sign,
                Verify,
                Attest,
                CertStore,
                Random,
                KeyTransport,
                KeyAgreement,
                KeyDecrypt,
                Login,
                Piv,
                Yubikey,
            ],
            Provider::Openssl => &[
                KeyStore,
                Sign,
                Verify,
                KeyTransport,
                KeyAgreement,
                KeyDecrypt,
                Random,
            ],
            Provider::Piv => &[
                KeyStore,
                Sign,
                KeyAgreement,
                KeyDecrypt,
                CertStore,
                Login,
                Piv,
            ],
            Provider::Yubikey => &[
                KeyStore,
                Sign,
                KeyAgreement,
                KeyDecrypt,
                CertStore,
                Login,
                Piv,
                Attest,
                Yubikey,
            ],
            Provider::Pkcs11 => &[
                KeyStore,
                Sign,
                KeyTransport,
                KeyAgreement,
                KeyDecapsulation,
                KeyDecrypt,
                Random,
                Login,
                Pkcs11,
            ],
        }
    }

    /// Whether every backend of this provider can do `capability`.
    #[must_use]
    pub fn can(self, capability: Capability) -> bool {
        self.capabilities().contains(&capability)
    }
}
