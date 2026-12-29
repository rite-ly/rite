//! Rite SDK: backend abstractions for cryptographic ceremony execution.
//!
//! `rite-sdk` is the stable interface layer between the ceremony runtime and
//! backend implementations. It defines the trait hierarchy, data types, and
//! error taxonomy that all backends must implement.
//!
//! # Implementing a backend
//!
//! Implement [`Backend`] and any combination of capability traits matching
//! your hardware or software capabilities. Use the [`backend_capabilities!`]
//! macro to reduce boilerplate for the upcasting methods.
//!
//! # Trait composition
//!
//! Backends implement only the traits matching their capabilities:
//!
//! | Backend type      | Typical capabilities                          |
//! |-------------------|-----------------------------------------------|
//! | Software          | `KeyStore + Sign + KeyTransport`              |
//! | YubiKey PIV       | `KeyStore + Sign + Piv + Yubikey`             |
//! | PKCS#11 HSM       | `KeyStore + Sign + KeyTransport + Pkcs11`     |
//! | TPM 2.0           | `KeyStore + Sign + Tpm`                       |
//! | Mock (testing)    | All traits                                    |

#![warn(missing_docs)]

mod attestation;
mod backend;
mod capability;
pub mod cms;
mod der;
mod digest;
mod key_material;
mod names;
pub mod signature;
mod types;

pub use attestation::{
    Attestation, AttestationFormat, AttestedClaims, AttestedOrigin, FirmwareVersion, FormFactor,
    StatedAccess, yubico_oid,
};
pub use capability::Capability;
pub use digest::{DigestFormatError, Sha256Digest};
pub use key_material::{
    CertificateDer, EcCurve, EcPoint, PublicKeyDer, csr_from_file, rsa_algorithm_of_modulus,
};

pub use backend::{
    AttestationBackend, Backend, BackendError, CertStoreBackend, KemBackend, KeyAgreementBackend,
    KeyDecryptBackend, KeyStoreBackend, KeyTransportBackend, LoginBackend, PivBackend,
    Pkcs11AdminBackend, Pkcs11Backend, RandomBackend, Retriability, SignBackend, TpmBackend,
    VerifyBackend, YubikeyBackend, lock_device,
};

pub use types::{
    AccessAxis, AccessPolicy, AccessWhen, AgreedSecret, BackendConfig, CertRef,
    CertificateFingerprint, DataKey, DeviceInfo, DeviceSerial, EncryptedData, FromCmsError,
    FromFileError, IncoherentContainer, InvalidSerial, KeyAlgorithm, KeyCheckValue, KeyDeletion,
    KeyFingerprint, KeyId, KeyIdentity, KeyMetadata, KeyPolicy, KeyProtection,
    KeySecurityAttributes, KeySpec, KeyUsages, LoginReport, LoginState, LoginType, ManagementKey,
    ManagementKeyAlgorithm, ManagementSession, Oid, ParseError, PcrValue, PinDefaults,
    PinLengthBounds, PivDeviceInfo, PivKeyOrigin, PivPinPolicy, PivSlot, PivSlotInfo,
    PivTouchPolicy, Pkcs11Mechanism, Pkcs11TokenFlags, Pkcs11TokenInfo, Presented, Provider,
    RecipientInfoKind, Rfc5280KeyId, Rfc7093KeyId, SecretKeyValue, SignAlgorithm, TpmInfo,
    TriesLeft, UnkeptOnPiv, WrapDescription, WrapScheme, WrappedKey, YubikeySlotMetadata, oid,
};
