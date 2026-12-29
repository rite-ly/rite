//! Backend trait hierarchy for cryptographic hardware abstraction.
//!
//! ## Design philosophy
//!
//! Backends are **orthogonal to roles and participants**. They represent the
//! execution mechanism (how an action is implemented), not the human assignment
//! (who performs the action).
//!
//! The four layers of abstraction:
//! - **Step**: Unit of execution in the workflow
//! - **Role**: WHO performs the step (human/participant)
//! - **Action**: WHAT semantic operation happens
//! - **Backend**: HOW the action is implemented (software/hardware)
//!
//! ## Trait composition
//!
//! Backends implement only the traits they're capable of. There are no universal
//! requirements: traits are composable based on backend capabilities.
//!
//! Example trait support matrix:
//! - Software: `KeyStore + Sign + KeyTransport + KeyAgreement + KeyDecrypt`
//! - `YubiKey` PIV: `KeyStore + Sign + KeyAgreement + KeyDecrypt + Piv + Yubikey`
//! - PKCS#11 HSM: `KeyStore + Sign + KeyTransport + Pkcs11`
//! - Mock: All traits (for testing)

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};

use zeroize::Zeroizing;

use crate::attestation::Attestation;
use crate::key_material::PublicKeyDer;
use crate::types::{
    AccessPolicy, AgreedSecret, CertRef, DataKey, KeyAlgorithm, KeyDeletion, KeyId, KeyMetadata,
    KeyPolicy, KeyProtection, KeySecurityAttributes, KeySpec, LoginReport, LoginState, LoginType,
    ManagementKey, ManagementSession, PcrValue, PinDefaults, PivDeviceInfo, PivSlot, PivSlotInfo,
    Pkcs11Mechanism, Pkcs11TokenInfo, Presented, SecretKeyValue, SignAlgorithm, TpmInfo,
    WrapScheme, WrappedKey, YubikeySlotMetadata,
};

/// Implement the `as_*_mut` upcasting helpers on a backend struct.
///
/// Each `Backend` implementor must return `Some(self)` for every trait it
/// supports and `None` for those it does not. Without this macro that is four
/// lines of boilerplate per capability. The macro expands to those lines
/// automatically and allows attaching per-capability doc comments.
///
/// # Usage
///
/// ```
/// use rite_sdk::{
///     backend_capabilities, Backend, BackendError, KeyId, RandomBackend, SignAlgorithm,
///     SignBackend,
/// };
///
/// struct MyBackend {
///     name: String,
/// }
///
/// impl Backend for MyBackend {
///     fn name(&self) -> &str { &self.name }
///     fn provider(&self) -> &str { "software" }
///     fn fingerprint(&self) -> String { "sha256:...".to_string() }
///
///     backend_capabilities!(
///         /// Signs with software-held RSA and ECDSA keys.
///         as_sign_mut: SignBackend,
///         /// Draws ceremony randomness from the OS CSPRNG.
///         as_random_mut: RandomBackend,
///     );
/// }
///
/// impl SignBackend for MyBackend {
///     fn sign(&mut self, _key: &KeyId, _msg: &[u8], _alg: SignAlgorithm)
///         -> Result<Vec<u8>, BackendError> { Ok(Vec::new()) }
/// }
///
/// impl RandomBackend for MyBackend {
///     fn generate_random(&mut self, len: usize) -> Result<Vec<u8>, BackendError> {
///         Ok(vec![0u8; len])
///     }
/// }
/// ```
///
/// Capabilities not listed here are not overridden, so they inherit the trait's
/// default doc ("Not supported by this backend.") and return `None`.
///
/// The trait names passed to the macro must be in scope at the call site.
///
/// Note: `#[macro_export]` places this macro at the crate root
/// (`rite_sdk::backend_capabilities!`), not in the `backend` module.
/// This is standard Rust macro scoping.
#[macro_export]
macro_rules! backend_capabilities {
    ($($(#[$attr:meta])* $method:ident : $trait:ident),* $(,)?) => {
        $(
            $(#[$attr])*
            fn $method(&mut self) -> Option<&mut dyn $trait> {
                Some(self)
            }
        )*
    };
}

/// Core trait that all backends must implement.
///
/// Provides identity and fingerprinting for audit trails.
///
/// # Capability downcasting
///
/// Rust does not allow downcasting from `dyn Backend` to `dyn KeyStoreBackend`
/// (or any other subtrait) without explicit support. The `as_*_mut` methods
/// implement this pattern manually: a backend returns `Some(self)` for each
/// capability it supports, and `None` for those it does not.
///
/// Use the [`backend_capabilities!`] macro to generate these methods without
/// boilerplate.
pub trait Backend: Send + Sync {
    /// Backend name (unique identifier within a ceremony).
    fn name(&self) -> &str;

    /// Backend provider name, as the transcript records it (e.g., "openssl",
    /// "yubikey", "pkcs11"). For a backend a ceremony can name, the name of
    /// its [`Provider`](crate::Provider).
    fn provider(&self) -> &str;

    /// Fingerprint for audit evidence.
    ///
    /// It identifies the device, never the machine it runs on: no local path,
    /// such as where a PKCS#11 module was loaded from.
    ///
    /// Format examples:
    /// - Software: `"software-backend=mybackend"`
    /// - `YubiKey`: `"yubikey-serial=12345678+firmware=5.7.1"`
    /// - PKCS#11: `"pkcs11-token=root-ca+serial=6a3f0c2e9b1d4f80+firmware=2.7+hardware-slot=true+module=sha256:3f2a..."`
    fn fingerprint(&self) -> String;

    /// Whether the device wraps its keys itself and never lets them out in the
    /// clear, as [`Provider::wraps_on_device`](crate::Provider::wraps_on_device)
    /// says of its provider. A rehearsal answers as the provider it stands for.
    fn wraps_on_device(&self) -> bool {
        false
    }

    /// Not supported by this backend, always returns `None`.
    fn as_keystore_mut(&mut self) -> Option<&mut dyn KeyStoreBackend> {
        None
    }

    /// Not supported by this backend, always returns `None`.
    fn as_sign_mut(&mut self) -> Option<&mut dyn SignBackend> {
        None
    }

    /// Not supported by this backend, always returns `None`.
    fn as_verify_mut(&mut self) -> Option<&mut dyn VerifyBackend> {
        None
    }

    /// Not supported by this backend, always returns `None`.
    fn as_attest_mut(&mut self) -> Option<&mut dyn AttestationBackend> {
        None
    }

    /// Not supported by this backend, always returns `None`.
    fn as_login_mut(&mut self) -> Option<&mut dyn LoginBackend> {
        None
    }

    /// Not supported by this backend, always returns `None`.
    fn as_piv_mut(&mut self) -> Option<&mut dyn PivBackend> {
        None
    }

    /// Not supported by this backend, always returns `None`.
    fn as_yubikey_mut(&mut self) -> Option<&mut dyn YubikeyBackend> {
        None
    }

    /// Not supported by this backend, always returns `None`.
    fn as_transport_mut(&mut self) -> Option<&mut dyn KeyTransportBackend> {
        None
    }

    /// Not supported by this backend, always returns `None`.
    fn as_agreement_mut(&mut self) -> Option<&mut dyn KeyAgreementBackend> {
        None
    }

    /// Not supported by this backend, always returns `None`.
    fn as_key_decrypt_mut(&mut self) -> Option<&mut dyn KeyDecryptBackend> {
        None
    }

    /// Not supported by this backend, always returns `None`.
    fn as_kem_mut(&mut self) -> Option<&mut dyn KemBackend> {
        None
    }

    /// Not supported by this backend, always returns `None`.
    fn as_certstore_mut(&mut self) -> Option<&mut dyn CertStoreBackend> {
        None
    }

    /// Not supported by this backend, always returns `None`.
    fn as_random_mut(&mut self) -> Option<&mut dyn RandomBackend> {
        None
    }

    /// Not supported by this backend, always returns `None`.
    fn as_pkcs11_mut(&mut self) -> Option<&mut dyn Pkcs11Backend> {
        None
    }

    /// Not supported by this backend, always returns `None`.
    fn as_pkcs11_admin_mut(&mut self) -> Option<&mut dyn Pkcs11AdminBackend> {
        None
    }

    /// Not supported by this backend, always returns `None`.
    fn as_tpm_mut(&mut self) -> Option<&mut dyn TpmBackend> {
        None
    }
}

/// Key generation and storage operations.
///
/// Backends implementing this trait can generate, import, and manage
/// cryptographic keys.
pub trait KeyStoreBackend: Backend {
    /// Generate a new key.
    ///
    /// The backend owns the key and returns metadata including an opaque
    /// `KeyId` reference. For hardware backends, the private key never leaves
    /// the device.
    fn generate_key(&mut self, spec: KeySpec) -> Result<KeyMetadata, BackendError>;

    /// Import an existing key from material the caller holds.
    ///
    /// `spec.algorithm` says how to read `key_bytes`, because nothing in the
    /// bytes distinguishes a 32-byte secret from any other 32 bytes: a symmetric
    /// algorithm takes the raw key, every other one takes a private key, as
    /// PKCS#8 DER or as PEM. The metadata that comes back carries a check value
    /// in the first case and a public key in the second, which is the identity
    /// each kind has.
    ///
    /// `passphrase` opens a private key that is encrypted, in any encoding the
    /// backend reads. Material that needs one and is given none is refused by
    /// name, and so is a passphrase given for material that is not encrypted:
    /// a passphrase the transcript says was used has to have been used.
    ///
    /// Only supported by backends that allow key import (software, some HSMs).
    /// Hardware security modules may reject it for security reasons, and a
    /// device that holds only one kind of key refuses the other by name.
    fn import_key(
        &mut self,
        spec: KeySpec,
        key_bytes: &[u8],
        passphrase: Option<&[u8]>,
    ) -> Result<KeyMetadata, BackendError>;

    /// Export the public key for `key_id`.
    fn export_public_key(&self, key_id: &KeyId) -> Result<PublicKeyDer, BackendError>;

    /// Describe the symmetric key `key_id`, which has no public key to
    /// export. The check value is `None` when the device will not compute it.
    ///
    /// # Errors
    ///
    /// [`BackendError::KeyNotFound`] when the device holds no such symmetric
    /// key, and [`BackendError::UnsupportedOperation`] when it holds none at
    /// all.
    fn symmetric_key(&self, _key_id: &KeyId) -> Result<KeyMetadata, BackendError> {
        Err(BackendError::UnsupportedOperation(
            "this backend holds no symmetric keys".to_string(),
        ))
    }

    /// List all keys managed by this backend.
    fn list_keys(&self) -> Result<Vec<KeyMetadata>, BackendError>;

    /// Delete a key, and say what the device did with it.
    ///
    /// # Errors
    ///
    /// [`BackendError::KeyNotFound`] when the device holds no such key, and
    /// [`BackendError::UnsupportedOperation`] when it cannot delete keys.
    fn delete_key(&mut self, key_id: &KeyId) -> Result<KeyDeletion, BackendError>;

    /// The access policy the device reports for `key_id`, read from the
    /// device rather than from what generation asked for. `None` where the
    /// device reports none, or has no such policy: a software key.
    ///
    /// # Errors
    ///
    /// The device's errors reading the key's metadata.
    fn access_policy(&self, _key_id: &KeyId) -> Result<Option<AccessPolicy>, BackendError> {
        Ok(None)
    }
}

/// Signing operations.
pub trait SignBackend: Backend {
    /// Sign `message` with `key_id` using `algorithm`.
    ///
    /// Returns the signature in the encoding X.509 and CMS carry: DER for
    /// ECDSA, which callers place in a certificate or CSR as they receive it.
    /// A device that writes `r || s`, as PKCS#11 does, converts it with
    /// [`crate::signature::der_from_fixed_width`].
    fn sign(
        &mut self,
        key_id: &KeyId,
        message: &[u8],
        algorithm: SignAlgorithm,
    ) -> Result<Vec<u8>, BackendError>;
}

/// Signature verification operations.
///
/// Separate from [`SignBackend`] because the two need different things. Signing
/// needs a secret, so only the device holding it can do the work; verification
/// needs a public key, so anything can. A card that signs and never verifies
/// implements one trait, and a verification-only backend (a notary, an enclave)
/// implements the other without having to refuse `sign`.
///
/// Most ceremonies verify in software and name no backend. Naming one is for a
/// deployment that requires the check inside a validated boundary, or a
/// verifier that is not local.
pub trait VerifyBackend: Backend {
    /// Verify `signature` over `message` under `key`.
    ///
    /// Takes the key rather than a reference to one the backend holds, because
    /// the evidence a ceremony checks usually comes from outside it: a CSR from
    /// another party, a signature made on a card that is no longer present.
    /// There is no handle to name for those.
    ///
    /// `&mut self` because a verifier may need a session to work in. PKCS#11
    /// creates a public key object, verifies against it, and destroys it.
    fn verify_public_key(
        &mut self,
        key: &PublicKeyDer,
        message: &[u8],
        signature: &[u8],
        algorithm: SignAlgorithm,
    ) -> Result<bool, BackendError>;
}

/// Key attestation.
///
/// A backend whose device signs statements about its own keys, with a key the
/// vendor provisioned, implements this.
pub trait AttestationBackend: Backend {
    /// The device's signed statement about `key_id`, leaf first.
    ///
    /// A device may refuse a key it did not generate: a YubiKey attests only
    /// those, and says so with [`BackendError::OperationNotPermitted`].
    fn attest_key(&mut self, key_id: &KeyId) -> Result<Attestation, BackendError>;
}

/// Certificate storage operations.
///
/// Backends implementing this trait can store, read, and delete X.509
/// certificates by reference. This is a unified interface for certificate
/// management across PIV (slot-based), PKCS#11 (label/ID-based), and
/// software backends.
pub trait CertStoreBackend: Backend {
    /// Store a DER-encoded X.509 certificate.
    fn store_cert(&mut self, cert_ref: &CertRef, cert_der: &[u8]) -> Result<(), BackendError>;

    /// Read a DER-encoded X.509 certificate.
    fn read_cert(&self, cert_ref: &CertRef) -> Result<Vec<u8>, BackendError>;

    /// Delete a certificate.
    fn delete_cert(&mut self, cert_ref: &CertRef) -> Result<(), BackendError>;
}

/// Hardware or software random number generation.
///
/// Backends implementing this trait can generate random bytes. For HSM
/// backends, this uses the device's internal RNG (e.g., PKCS#11 `C_GenerateRandom`).
pub trait RandomBackend: Backend {
    /// Generate `len` random bytes.
    fn generate_random(&mut self, len: usize) -> Result<Vec<u8>, BackendError>;
}

/// Operations that return or move key material across the backend boundary.
///
/// `generate_data_key` and `open_data_key` return a content key for the caller
/// to use. `wrap`, `unwrap`, `wrap_to_public`, and `export_secret_key` move
/// keys held by the backend out of or into it.
///
/// Despite the name, this trait does not open what RFC 5652 calls key
/// transport, a key encrypted to a public key (`KeyTransRecipientInfo`).
/// That opens through [`KeyDecryptBackend::decrypt_key`], which a device that
/// can only decrypt under a private key can implement on its own.
///
/// A wrap returns a [`WrappedKey`] carrying the scheme it was asked for and a
/// [`WrapDescription`](crate::types::WrapDescription) of what it did, so the
/// caller records an observation rather than a request.
pub trait KeyTransportBackend: Backend {
    /// Wrap `key_id` using `wrapping_key_id` under `scheme`.
    fn wrap(
        &mut self,
        key_id: &KeyId,
        wrapping_key_id: &KeyId,
        scheme: WrapScheme,
    ) -> Result<WrappedKey, BackendError>;

    /// Unwrap `wrapped` using `unwrapping_key_id`, importing the result with
    /// `label` under `policy`.
    ///
    /// The policy is the receiving ceremony's, not the origin's: nothing
    /// travels with a wrapped key that says what it may do, so the step that
    /// imports it declares that, exactly as the step that generated it did.
    ///
    /// `expected` is that same declaration one level down, because nothing
    /// travels with a wrapped key saying what it *is* either. Recovered bytes
    /// are a private key or a bare secret depending on what was wrapped, and
    /// the two are told apart by what the receiving ceremony says it is
    /// restoring rather than by what the bytes happen to parse as. `None` is a
    /// ceremony that declared nothing, which an implementation may serve only
    /// where the recovered form is unambiguous. A declaration that disagrees
    /// with what came out is a failure, not something to reconcile.
    fn unwrap(
        &mut self,
        wrapped: &WrappedKey,
        unwrapping_key_id: &KeyId,
        label: &str,
        policy: KeyPolicy,
        expected: Option<KeyAlgorithm>,
    ) -> Result<KeyMetadata, BackendError>;

    /// Produce a fresh content-encryption key protected by `kek`.
    ///
    /// Two copies of one key come back: the plaintext, for the caller to
    /// encrypt content with and then drop, and a copy only `kek` opens, which
    /// the container carries to the recipient.
    ///
    /// Content does not appear here. No key-protection
    /// device Rite talks to is a cipher you hand a file to: a cloud KMS caps a
    /// direct encrypt at a few kilobytes, a TPM takes a kilobyte per call over
    /// a slow bus, and a smart card is slower still. Every one of them offers
    /// this operation instead, so a backend implements what it can actually do
    /// and the content pipeline stays in one place above it.
    ///
    /// `algorithm` must be a symmetric one, since a data key is a secret the
    /// caller encrypts with directly. It is the length request AWS KMS spells
    /// `KeySpec: AES_256 | AES_128`.
    ///
    /// The result carries a [`KeyProtection`] because the caller has to declare
    /// the key-encryption algorithm in the container it assembles, and only the
    /// backend knows which one it used.
    ///
    /// # Not yet a parameter
    ///
    /// An **encryption context**, which AWS calls `EncryptionContext` and Azure
    /// calls `aad`, binds a data key to the purpose it was issued for: the same
    /// value must be supplied to open it again, or the open fails. AWS
    /// recommends it on every call. It is absent here because supplying it would
    /// oblige the ceremony to store it somewhere a later run can read it back,
    /// and CMS has no slot for it that the tag covers except `authAttrs`, which
    /// is deferred. Adding it is the next widening this pair needs, and it wants
    /// the transcript question answered first.
    fn generate_data_key(
        &mut self,
        kek: &KeyId,
        algorithm: KeyAlgorithm,
    ) -> Result<DataKey, BackendError>;

    /// Recover a data key from the protected copy a container carries.
    ///
    /// The counterpart of [`generate_data_key`](Self::generate_data_key): the
    /// data key was protected under a key-encryption key this backend holds,
    /// such as an AES key for AES Key Wrap.
    ///
    /// A data key encrypted to a public key involves no key-encryption key and
    /// opens through [`KeyDecryptBackend::decrypt_key`] instead, which a device
    /// that implements nothing else in this trait can implement.
    ///
    /// `protection` says how `wrapped` was protected, taken from the container
    /// rather than assumed, because the bytes say nothing about themselves and
    /// the backend may implement several. An implementation that was not asked
    /// which one to use could only guess, and a wrong guess on key material is
    /// silent. A backend refuses a protection it does not implement rather than
    /// decrypting under an assumption.
    fn open_data_key(
        &mut self,
        kek: &KeyId,
        wrapped: &[u8],
        protection: KeyProtection,
    ) -> Result<Zeroizing<Vec<u8>>, BackendError>;

    /// Wrap `key_id` to an external recipient's public key.
    ///
    /// A container names the recipient as `recipient` says, so a key given in
    /// a certificate is found by the certificate's holder. A raw scheme names
    /// no one.
    ///
    /// Default implementation returns `UnsupportedOperation`.
    fn wrap_to_public(
        &mut self,
        key_id: &KeyId,
        recipient: &crate::cms::Recipient,
        scheme: WrapScheme,
    ) -> Result<WrappedKey, BackendError> {
        let _ = (key_id, recipient, scheme);
        Err(BackendError::UnsupportedOperation(
            "wrap_to_public not supported".to_string(),
        ))
    }

    /// Return the value of a symmetric key held by the backend.
    ///
    /// A "secret key" in the PKCS#11 (`CKO_SECRET_KEY`) and JCA (`SecretKey`)
    /// sense: a key with no public half. This is the counterpart of
    /// [`KeyStoreBackend::export_public_key`] for a keypair.
    ///
    /// The key's policy must say `sensitive: false` and `extractable: true`.
    /// This lets a caller protect the value itself, as a k-of-n split does.
    /// The check value is computed over the returned bytes so the caller can
    /// compare it with the check value that names the key.
    ///
    /// # Errors
    ///
    /// Returns `OperationNotPermitted` if the key's policy does not allow its
    /// value to leave the backend, `UnsupportedAlgorithm` for a keypair, or
    /// `UnsupportedOperation` if the backend does not implement this method.
    ///
    /// Default implementation returns `UnsupportedOperation`.
    fn export_secret_key(&mut self, key_id: &KeyId) -> Result<SecretKeyValue, BackendError> {
        Err(BackendError::UnsupportedOperation(format!(
            "backend '{}' does not let the value of key '{key_id}' out",
            self.name()
        )))
    }
}

/// Backends implementing this trait run a Diffie-Hellman key agreement with a
/// private key they hold: ECDH on P-256 and P-384.
///
/// The backend returns the agreed secret Z. The caller runs the KDF and uses
/// the derived key. Returning Z rather than an unwrapped key keeps this trait
/// independent of the container format. Z crossing the device boundary
/// exposes nothing the host does not already get: it opens one container,
/// whose content key the host needs in the clear to decrypt the content.
///
/// | Device | Operation | Gated by |
/// |---|---|---|
/// | PIV | GENERAL AUTHENTICATE in slot 9d | PIN, touch policy |
/// | PKCS#11 | `C_DeriveKey` with `CKM_ECDH1_DERIVE` and `CKD_NULL` | `CKA_DERIVE` |
/// | TPM 2.0 | `TPM2_ECDH_ZGen` | the key's `decrypt` attribute |
/// | AWS KMS | `DeriveSharedSecret` | the `KEY_AGREEMENT` key usage |
///
/// The policy usage is [`KeyUsages::DERIVE`](crate::KeyUsages::DERIVE), the
/// PKCS#11 name. For PKCS#11, `C_DeriveKey` produces a key object. The token
/// can return the secret's bytes only if that object is extractable and not
/// sensitive. A token in FIPS mode may refuse those attributes; such a token
/// cannot implement this trait.
///
/// KEM decapsulation is a separate operation, [`KemBackend`]. It takes a
/// ciphertext rather than a peer public key.
///
/// This is a separate trait from [`KeyTransportBackend`] because a device may
/// support key agreement without supporting key transport.
pub trait KeyAgreementBackend: Backend {
    /// Computes the agreed secret for `key_id` and `peer`.
    ///
    /// For ECDH, return the x-coordinate of the agreed point at the full
    /// length of the curve field: 32 bytes for P-256 or 48 for P-384.
    /// Preserve leading zero bytes. Removing them changes the KDF input and
    /// produces the wrong result about once in 256 agreements.
    ///
    /// The peer is untrusted input. Validate that it is on the same curve as
    /// the private key before agreeing. A point off the curve can enable an
    /// invalid-curve attack against the private key.
    ///
    /// # Errors
    ///
    /// A backend refuses:
    /// - a key whose policy does not permit
    ///   [`KeyUsages::DERIVE`](crate::KeyUsages::DERIVE), with
    ///   [`BackendError::OperationNotPermitted`];
    /// - a key that does not support Diffie-Hellman agreement, such as an RSA
    ///   key, with [`BackendError::UnsupportedAlgorithm`];
    /// - a peer that is invalid or on a different curve from the private key,
    ///   with [`BackendError::InvalidData`].
    fn agree(&mut self, key_id: &KeyId, peer: &PublicKeyDer) -> Result<AgreedSecret, BackendError>;
}

/// Backends implementing this trait recover the secret a KEM encapsulated to
/// a public key whose private half they hold.
///
/// This is the device step of opening a CMS KEM recipient (RFC 9629). As for
/// [`KeyAgreementBackend`], the caller runs the KDF and unwraps the content
/// key. Encapsulation uses only the public key, so it is not a backend
/// operation.
///
/// | Device | Operation | Gated by |
/// |---|---|---|
/// | PKCS#11 3.2 | `C_DecapsulateKey` with `CKM_ML_KEM` | `CKA_DECAPSULATE` |
/// | AWS KMS, Google Cloud KMS | decapsulation | the key's purpose |
///
/// The policy usage is [`KeyUsages::DECAPSULATE`](crate::KeyUsages::DECAPSULATE).
pub trait KemBackend: Backend {
    /// Recovers the secret `ciphertext` carries for `key_id`.
    ///
    /// ML-KEM does not detect a ciphertext made for another key, or a damaged
    /// one: it gives a secret that is wrong (FIPS 203, implicit rejection).
    /// The unwrap under the derived key is what fails.
    ///
    /// # Errors
    ///
    /// A backend refuses:
    /// - a key whose policy does not permit
    ///   [`KeyUsages::DECAPSULATE`](crate::KeyUsages::DECAPSULATE), with
    ///   [`BackendError::OperationNotPermitted`];
    /// - a key that is not a KEM key, with
    ///   [`BackendError::UnsupportedAlgorithm`];
    /// - a ciphertext that is not the length the algorithm gives, with
    ///   [`BackendError::InvalidData`].
    fn decapsulate(
        &mut self,
        key_id: &KeyId,
        ciphertext: &[u8],
    ) -> Result<AgreedSecret, BackendError>;
}

/// Backends implementing this trait decrypt a key that was encrypted to a
/// public key whose private half they hold.
///
/// This is the device step of opening a key encrypted directly to a public
/// key, as a CMS key transport recipient carries one. No key-encryption key
/// is involved: the decrypted bytes are the key itself, a content key the
/// caller decrypts the content with.
///
/// The scheme is a [`KeyProtection`], read from the container. Today that is
/// [`KeyProtection::RsaOaepSha256`], the scheme Rite writes:
///
/// | Device | Operation | Encoding removed by |
/// |---|---|---|
/// | OpenSSL | `EVP_PKEY_decrypt` with OAEP | OpenSSL |
/// | PIV | GENERAL AUTHENTICATE, a raw RSA operation in slot 9d | the host |
///
/// A PKCS#11 token that supports `CKM_RSA_PKCS_OAEP` can implement the trait
/// with `C_Decrypt`, removing the encoding on the token.
///
/// The trait is scheme-generic. A future public-key encryption scheme can use
/// this method if decryption returns the key itself. A KEM does not fit:
/// decapsulation returns a shared secret for a KDF, as in
/// [`KeyAgreementBackend::agree`].
///
/// The trait returns the key with the scheme's encoding removed, so a backend
/// whose device implements the whole scheme implements it directly. Many HSMs
/// disable raw RSA (`CKM_RSA_X_509`), and a trait taking the raw result would
/// exclude them. A device that only runs the raw private-key operation
/// removes the encoding on the host, in the backend.
///
/// RFC 5652 calls this operation key transport, but it is separate from
/// [`KeyTransportBackend`], which also requires `wrap`, `unwrap`, and
/// `generate_data_key`. A smart card or a `NetHSM` can decrypt under a private
/// key and do none of those. It is also separate from
/// [`KeyTransportBackend::unwrap`]: `unwrap` keeps the recovered key in the
/// backend, as PKCS#11 `C_UnwrapKey` and a cloud KMS `UnwrapKey` do, while
/// this returns a short-lived content key to the host.
///
/// The policy usage is [`KeyUsages::UNWRAP`](crate::KeyUsages::UNWRAP): for a
/// key that does not use agreement, this is the usage
/// [`KeyUsages::to_open`](crate::KeyUsages::to_open) assigns.
pub trait KeyDecryptBackend: Backend {
    /// Decrypts `encrypted` under `key_id` and returns the key it carries.
    ///
    /// `protection` says how `encrypted` was produced. It is read from the
    /// container rather than assumed, for the reason
    /// [`KeyTransportBackend::open_data_key`] gives.
    ///
    /// When a backend removes the encoding, it must check the encoding in
    /// constant time. Every backend returns the same error for every decoding
    /// failure, and does not pass on a provider's message that names the
    /// check. Distinguishing failures can expose an OAEP oracle, as in
    /// Manger's attack.
    ///
    /// # Errors
    ///
    /// A backend refuses:
    /// - a protection it does not implement, or a key of the wrong
    ///   algorithm for it, with [`BackendError::UnsupportedAlgorithm`];
    /// - a key whose policy does not permit
    ///   [`KeyUsages::UNWRAP`](crate::KeyUsages::UNWRAP), with
    ///   [`BackendError::OperationNotPermitted`];
    /// - input that does not decrypt, with [`BackendError::InvalidData`] and
    ///   one message whatever the cause.
    fn decrypt_key(
        &mut self,
        key_id: &KeyId,
        encrypted: &[u8],
        protection: KeyProtection,
    ) -> Result<Zeroizing<Vec<u8>>, BackendError>;
}

/// Logging in to a device, which opens the session later steps use its
/// keys in, and logging out, which ends it.
///
/// One login for every device with a credential the host presents: a PIV
/// PIN, a PKCS#11 user or security officer PIN. A device that takes the
/// credential on its own path, a PIN pad or a PED, is given
/// [`Presented::OnDevice`], and a device that knows who logged in says so in
/// the [`LoginReport`].
pub trait LoginBackend: Backend {
    /// What the device says of the credential of `login` now: the PIN
    /// lengths it accepts and the tries it has left. Read before the
    /// credential is asked for, so a warning at the last try comes before
    /// that try is spent.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError::PinBlocked`] when the credential is locked,
    /// [`BackendError::UserPinNotInitialized`] when the device has no user
    /// PIN, and [`BackendError::UnsupportedOperation`] for a login type the
    /// device does not have.
    fn login_state(&mut self, login: LoginType) -> Result<LoginState, BackendError>;

    /// Log in as `login`.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError::PinFailed`] for a credential the device
    /// refused, with the tries left where it counts them,
    /// [`BackendError::PinBlocked`] once none are,
    /// [`BackendError::AlreadyLoggedIn`] when the device was logged in
    /// already and checked nothing: PKCS#11 answers so without reading the
    /// PIN, which is not a successful login. Returns
    /// [`BackendError::UnsupportedOperation`] for a login type the device
    /// does not have.
    fn login(
        &mut self,
        login: LoginType,
        presented: Presented<'_>,
    ) -> Result<LoginReport, BackendError>;

    /// End the session a login opened. Not being logged in is success.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError::UnsupportedOperation`] for a device that
    /// cannot end a session without a reset.
    fn logout(&mut self) -> Result<(), BackendError>;
}

/// PKCS#11 token operations.
///
/// Provides access to PKCS#11-specific functionality: token info, key
/// security attributes, mechanism enumeration, and logout.
pub trait Pkcs11Backend: Backend {
    /// Get token information (label, manufacturer, serial, flags, PIN
    /// lengths), read from the token at the call, so the PIN state flags are
    /// current.
    fn token_info(&self) -> Result<Pkcs11TokenInfo, BackendError>;

    /// Read security attributes for `key_id` (`CKA_ALWAYS_SENSITIVE`, etc.).
    fn key_security_attributes(
        &self,
        key_id: &KeyId,
    ) -> Result<KeySecurityAttributes, BackendError>;

    /// List mechanisms supported by this token.
    fn supported_mechanisms(&self) -> Result<Vec<Pkcs11Mechanism>, BackendError>;
}

/// PKCS#11 Security Officer (SO) role operations.
///
/// These operations require SO authentication and are typically performed
/// only during initial token setup.
pub trait Pkcs11AdminBackend: Backend {
    /// Initialize a token (`C_InitToken`).
    fn init_token(&mut self, so_pin: &[u8], label: &str) -> Result<(), BackendError>;

    /// Initialize the user PIN (`C_InitPIN`). Requires SO session.
    fn init_user_pin(&mut self, so_pin: &[u8], user_pin: &[u8]) -> Result<(), BackendError>;
}

/// TPM 2.0 operations.
///
/// Provides TPM-specific functionality: device info, PCR operations, and
/// quote generation.
pub trait TpmBackend: Backend {
    /// Get TPM information (version, manufacturer, firmware).
    fn tpm_info(&mut self) -> Result<TpmInfo, BackendError>;

    /// Read PCR (Platform Configuration Register) values for the given PCR indices.
    ///
    /// Returns a `BTreeMap` keyed by PCR index for deterministic ordering in transcripts.
    fn read_pcrs(&mut self, pcrs: &[u8]) -> Result<BTreeMap<u8, PcrValue>, BackendError>;

    /// Extend a PCR register with new data.
    fn extend_pcr(&mut self, pcr: u8, data: &[u8]) -> Result<(), BackendError>;
}

/// Personal Identity Verification (PIV) smart card operations.
///
/// Models the PIV card application interface defined by FIPS 201-3 and
/// NIST SP 800-73-5. Methods in this trait correspond to PIV card commands
/// and data model operations; their semantics are defined by the standard
/// and should not diverge.
///
/// Backends implementing `PivBackend` should also implement the generic traits
/// (`KeyStoreBackend`, `SignBackend`) for interoperability with non-PIV-aware actions.
///
/// # Standard references
/// - FIPS 201-3: Personal Identity Verification of Federal Employees and Contractors
/// - NIST SP 800-73-5 Part 1: PIV Card Application Data Model
/// - NIST SP 800-73-5 Part 2: PIV Card Application Card Command Interface
/// - NIST SP 800-78-5: Cryptographic Algorithms and Key Sizes for PIV
pub trait PivBackend: Backend {
    /// List populated PIV slots with metadata.
    ///
    /// Enumerates key references defined in SP 800-73-5 Part 1, Table 4b.
    fn list_slots(&self) -> Result<Vec<PivSlotInfo>, BackendError>;

    /// Verify the PIV Card Application PIN.
    ///
    /// Required before private key operations on slots with PIN access rules.
    /// The PIN is typically 6–8 digits (ASCII-encoded).
    /// [SP 800-73-5 Part 2, §3.3: VERIFY command]
    fn verify_pin(&mut self, pin: &[u8]) -> Result<(), BackendError>;

    /// Change the PIV Card Application PIN.
    ///
    /// [SP 800-73-5 Part 2, §3.4: CHANGE REFERENCE DATA command]
    fn change_pin(&mut self, current: &[u8], new: &[u8]) -> Result<(), BackendError>;

    /// Get remaining PIN retry count before lockout.
    fn pin_retries(&mut self) -> Result<u32, BackendError>;

    /// Reset a blocked PIN using the PUK (PIN Unblocking Key).
    ///
    /// [SP 800-73-5 Part 2, §3.4: RESET RETRY COUNTER command]
    fn unblock_pin(&mut self, puk: &[u8], new_pin: &[u8]) -> Result<(), BackendError>;

    /// Return device identity (serial, firmware version, form factor).
    ///
    /// Not all fields are available on every PIV card. Serial number
    /// retrieval is vendor-specific (not standardized by NIST SP 800-73).
    fn device_info(&self) -> Result<PivDeviceInfo, BackendError>;
}

/// `YubiKey`-specific extensions to the PIV interface.
///
/// Operations in this trait are Yubico vendor extensions that go beyond
/// the NIST SP 800-73 standard. They are specific to `YubiKey` hardware
/// and will not work with generic PIV smart cards.
///
/// # Vendor references
/// - Yubico PIV documentation: <https://developers.yubico.com/PIV/>
/// - `YubiKey` attestation: key reference F9 (Yubico-proprietary), through
///   [`AttestationBackend`]
/// - Touch/PIN policy configuration: Yubico-proprietary extensions
///   to the GENERATE ASYMMETRIC KEY PAIR command
pub trait YubikeyBackend: PivBackend {
    /// Authenticate with the management key (3DES or AES), and report what
    /// the card says of it.
    ///
    /// Required before administrative operations: key generation,
    /// certificate import, PIN/PUK retry configuration. The card's own
    /// metadata gives the key's algorithm, so a 24-byte key is read as
    /// AES-192 or 3DES as the card has it. A protected key needs the PIN
    /// verified first; the card refuses to release it otherwise.
    ///
    /// # Errors
    ///
    /// `ManagementKeyRequired` when the card refuses the key, and the
    /// device's errors otherwise.
    fn authenticate_management(
        &mut self,
        key: ManagementKey<'_>,
    ) -> Result<ManagementSession, BackendError>;

    /// Whether the PIN and the PUK are still the factory values, from their
    /// metadata. Each is `None` where the card does not say.
    ///
    /// # Errors
    ///
    /// The device's errors reading the metadata.
    fn pin_defaults(&self) -> Result<PinDefaults, BackendError>;

    /// Change the management key.
    fn change_management_key(&mut self, current: &[u8], new: &[u8]) -> Result<(), BackendError>;

    /// Get `YubiKey`-specific metadata for `slot`.
    ///
    /// Returns touch policy, PIN policy, and key origin: information
    /// not available through standard PIV commands.
    fn slot_metadata(&self, slot: PivSlot) -> Result<YubikeySlotMetadata, BackendError>;

    /// Block PUK permanently (prevents PIN unblock forever).
    ///
    /// High-security operation: once blocked, a forgotten PIN requires
    /// full device reset (destroying all keys). Irreversible.
    fn block_puk(&mut self) -> Result<(), BackendError>;
}

/// Whether an error may be re-executed by retrying the step.
///
/// A `Transient` error means the world wasn't ready and the step's work did not
/// happen, so re-running it is meaningful (token reinserted, cable reseated). A
/// `Fatal` error means re-execution is either meaningless or unsafe: a procedural
/// result, a broken definition, or a terminal device state.
///
/// The classification lives on the error type, not in the ceremony definition: a
/// ceremony author must not be able to mark, say, a signature mismatch retriable.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retriability {
    /// Environmental and recoverable; retrying the step may succeed.
    Transient,
    /// Not retriable; the run must stop or escalate.
    Fatal,
}

impl Retriability {
    /// Convenience predicate for callers that only need a yes/no answer.
    #[must_use]
    pub const fn is_retriable(self) -> bool {
        matches!(self, Retriability::Transient)
    }
}

/// Backend-specific errors.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BackendError {
    /// Authentication required (not logged in).
    #[error("Authentication required")]
    AuthRequired,

    /// PIN required to access backend.
    #[error("PIN required")]
    PinRequired,

    /// The device refused the PIN, with the tries left when the device
    /// says. A PIV card counts them; a PKCS#11 token reports only flags
    /// (count low, final try, locked), so its count is `None`. A PKCS#11
    /// token also refuses a PIN of the wrong length this way, without
    /// spending a try.
    #[error("PIN verification failed{}", retries_left(*.0))]
    PinFailed(Option<u32>),

    /// The session was already logged in, so the device checked nothing.
    ///
    /// PKCS#11 `C_Login` answers `CKR_USER_ALREADY_LOGGED_IN` without reading
    /// the PIN it was given. Treating that as success would record a passing
    /// authentication for a mistyped PIN.
    #[error("Already logged in: the device did not check this PIN")]
    AlreadyLoggedIn,

    /// PIN is blocked (too many failed attempts).
    #[error("PIN blocked")]
    PinBlocked,

    /// The device waited for a person to confirm their presence, a touch,
    /// and none came before it gave up.
    #[error("No touch: the device waited for one and gave up")]
    PresenceNotConfirmed,

    /// The person at the device cancelled the login it asked for, on its PIN
    /// pad or other path of its own.
    #[error("The login was cancelled on the device")]
    LoginCancelled,

    /// User PIN not initialized (PKCS#11: `C_InitPIN` not yet called).
    #[error("User PIN not initialized")]
    UserPinNotInitialized,

    /// Management key authentication required.
    #[error("Management key authentication required")]
    ManagementKeyRequired,

    /// Key not found in backend storage.
    #[error("Key not found: {0}")]
    KeyNotFound(String),

    /// Object not found (PKCS#11: `find_objects` returned empty).
    #[error("Object not found: {0}")]
    ObjectNotFound(String),

    /// More than one object answers to the name of a key, so using either
    /// would be a guess.
    #[error("Ambiguous key: {0}")]
    AmbiguousKey(String),

    /// PIV slot is empty (no key or certificate).
    #[error("Slot empty: {0}")]
    SlotEmpty(String),

    /// Backend storage capacity exceeded.
    #[error("Capacity exceeded")]
    CapacityExceeded,

    /// Operation not permitted (key usage flags don't allow this).
    #[error("Operation not permitted: {0}")]
    OperationNotPermitted(String),

    /// Attribute is read-only (e.g., tried to set `CKA_ALWAYS_SENSITIVE`).
    #[error("Attribute is read-only: {0}")]
    AttributeReadOnly(String),

    /// Algorithm not supported by this backend.
    #[error("Unsupported algorithm: {0}")]
    UnsupportedAlgorithm(String),

    /// Operation not supported by this backend.
    #[error("Unsupported operation: {0}")]
    UnsupportedOperation(String),

    /// Token not present in slot.
    #[error("Token not present")]
    TokenNotPresent,

    /// Hardware failure (device disconnected, I/O error, etc.).
    #[error("Hardware failure: {0}")]
    HardwareFailure(String),

    /// An earlier operation on the device was interrupted, so its state
    /// (verified PIN, authenticated management key, open command) is unknown.
    #[error("Device state unknown: {0}")]
    DeviceStateUnknown(String),

    /// Invalid key format or data.
    #[error("Invalid key format: {0}")]
    InvalidKeyFormat(String),

    /// Invalid data (malformed input, unexpected encoding, etc.).
    #[error("Invalid data: {0}")]
    InvalidData(String),

    /// Backend not found in registry.
    #[error("Backend not found: {0}")]
    NotFound(String),

    /// Configuration error (missing or invalid settings).
    #[error("Configuration error: {0}")]
    Configuration(String),

    /// Generic backend error.
    #[error("Backend error: {0}")]
    Other(String),
}

impl BackendError {
    /// Classify whether a step that failed with this error may be retried.
    ///
    /// The match is exhaustive with no wildcard arm on purpose: adding a new
    /// `BackendError` variant fails to compile until it is deliberately
    /// classified here.
    #[must_use]
    pub fn retriability(&self) -> Retriability {
        match self {
            // Environmental: the world wasn't ready, the work didn't happen.
            // The operator can fix the precondition (log in, enter a PIN,
            // insert the right token, initialize the device) and retry.
            BackendError::AuthRequired
            | BackendError::PinRequired
            | BackendError::PinFailed(_)
            | BackendError::PresenceNotConfirmed
            | BackendError::LoginCancelled
            | BackendError::ManagementKeyRequired
            | BackendError::UserPinNotInitialized
            | BackendError::KeyNotFound(_)
            | BackendError::ObjectNotFound(_)
            | BackendError::AmbiguousKey(_)
            | BackendError::SlotEmpty(_)
            | BackendError::TokenNotPresent
            | BackendError::HardwareFailure(_)
            | BackendError::Configuration(_) => Retriability::Transient,

            // Fatal: re-execution is meaningless or unsafe. A terminal device
            // state (PIN budget exhausted, capacity full, state unknown), a
            // definition that asks for something the backend cannot do, or
            // malformed/unknown input that retrying cannot resolve.
            BackendError::PinBlocked
            | BackendError::AlreadyLoggedIn
            | BackendError::CapacityExceeded
            | BackendError::DeviceStateUnknown(_)
            | BackendError::OperationNotPermitted(_)
            | BackendError::AttributeReadOnly(_)
            | BackendError::UnsupportedAlgorithm(_)
            | BackendError::UnsupportedOperation(_)
            | BackendError::InvalidKeyFormat(_)
            | BackendError::InvalidData(_)
            | BackendError::NotFound(_)
            | BackendError::Other(_) => Retriability::Fatal,
        }
    }
}

/// The tries left after a refused PIN, as a parenthesis for the message.
fn retries_left(retries: Option<u32>) -> String {
    match retries {
        Some(n) => format!(" ({n} retries remaining)"),
        None => String::new(),
    }
}

/// Lock the handle of a device that is not `Sync`.
///
/// `Backend` is `Send + Sync`, and a hardware handle (a PC/SC card, a PKCS#11
/// session) is not, so a hardware backend keeps it behind a `Mutex`. The lock
/// is poisoned when an operation panics while holding it, which leaves the
/// device in an unknown state; the backend then refuses further use rather
/// than carry that state into the next step.
///
/// # Errors
///
/// Returns [`BackendError::DeviceStateUnknown`] if the lock is poisoned.
pub fn lock_device<T>(device: &Mutex<T>) -> Result<MutexGuard<'_, T>, BackendError> {
    device.lock().map_err(|_| {
        BackendError::DeviceStateUnknown(
            "an earlier operation was interrupted; the run cannot continue on this device"
                .to_string(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retriability_is_retriable_predicate() {
        assert!(Retriability::Transient.is_retriable());
        assert!(!Retriability::Fatal.is_retriable());
    }

    #[test]
    fn environmental_errors_are_transient() {
        let transient = [
            BackendError::AuthRequired,
            BackendError::PinRequired,
            BackendError::PinFailed(Some(2)),
            BackendError::PinFailed(None),
            BackendError::PresenceNotConfirmed,
            BackendError::LoginCancelled,
            BackendError::ManagementKeyRequired,
            BackendError::UserPinNotInitialized,
            BackendError::KeyNotFound("k".into()),
            BackendError::ObjectNotFound("o".into()),
            BackendError::AmbiguousKey("k".into()),
            BackendError::SlotEmpty("9a".into()),
            BackendError::TokenNotPresent,
            BackendError::HardwareFailure("cable".into()),
            BackendError::Configuration("missing".into()),
        ];
        for err in transient {
            assert_eq!(
                err.retriability(),
                Retriability::Transient,
                "expected transient: {err:?}"
            );
        }
    }

    #[test]
    fn fatal_errors_are_not_retriable() {
        let fatal = [
            BackendError::PinBlocked,
            BackendError::AlreadyLoggedIn,
            BackendError::CapacityExceeded,
            BackendError::DeviceStateUnknown("interrupted".into()),
            BackendError::OperationNotPermitted("usage".into()),
            BackendError::AttributeReadOnly("attr".into()),
            BackendError::UnsupportedAlgorithm("rsa1".into()),
            BackendError::UnsupportedOperation("wrap".into()),
            BackendError::InvalidKeyFormat("pem".into()),
            BackendError::InvalidData("bytes".into()),
            BackendError::NotFound("backend".into()),
            BackendError::Other("boom".into()),
        ];
        for err in fatal {
            assert_eq!(
                err.retriability(),
                Retriability::Fatal,
                "expected fatal: {err:?}"
            );
        }
    }

    #[test]
    fn pin_failed_retriable_but_pin_blocked_terminal() {
        // The hardware budget: a wrong PIN can be retried; an exhausted one cannot.
        assert!(
            BackendError::PinFailed(Some(1))
                .retriability()
                .is_retriable()
        );
        assert!(!BackendError::PinBlocked.retriability().is_retriable());
    }

    /// A count the device did not give is left out, never shown as zero.
    #[test]
    fn a_refused_pin_names_the_tries_left_only_when_known() {
        assert_eq!(
            BackendError::PinFailed(Some(2)).to_string(),
            "PIN verification failed (2 retries remaining)"
        );
        assert_eq!(
            BackendError::PinFailed(None).to_string(),
            "PIN verification failed"
        );
    }

    #[test]
    fn a_poisoned_device_lock_is_a_fatal_error() {
        let device = Mutex::new(0u8);
        let poisoned = std::thread::scope(|s| {
            s.spawn(|| {
                let _guard = device.lock().unwrap();
                panic!("operation interrupted while holding the device");
            })
            .join()
        });
        assert!(poisoned.is_err(), "the holder must have panicked");

        let err = lock_device(&device).unwrap_err();
        assert!(
            matches!(err, BackendError::DeviceStateUnknown(_)),
            "a poisoned lock must not hand out the device: {err:?}"
        );
        assert_eq!(err.retriability(), Retriability::Fatal);
    }

    #[test]
    fn an_unpoisoned_device_lock_hands_out_the_device() {
        let device = Mutex::new(7u8);
        assert_eq!(*lock_device(&device).unwrap(), 7);
    }
}
