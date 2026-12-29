//! Data types shared between the runtime and backend implementations.
//!
//! These types form the vocabulary of the backend interface: key specifications,
//! algorithm identifiers, attestation evidence, and hardware-specific metadata.

use serde::{Deserialize, Serialize};
use sha2::Digest as _;
use std::fmt;

use crate::backend::BackendError;
use crate::key_material::PublicKeyDer;
use crate::names::names;

/// Opaque key identifier (backend-specific).
///
/// This is an opaque reference to a key managed by a backend. The internal
/// format is backend-specific (e.g., `"slot_9c"` for `YubiKey` PIV, UUID for
/// software backend).
///
/// Ceremony DSL never interprets the contents of a `KeyId`; it is purely a
/// reference that gets passed back to the backend.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct KeyId(String);

impl KeyId {
    /// Create a new `KeyId` from a string.
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }

    /// Return the `KeyId` as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for KeyId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<String> for KeyId {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl From<&str> for KeyId {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

/// Metadata returned after key generation or import.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyMetadata {
    /// Opaque backend-specific key identifier.
    pub key_id: KeyId,
    /// Key algorithm.
    pub algorithm: KeyAlgorithm,
    /// Human-readable label.
    pub label: String,
    /// Public key, if the backend exports one.
    pub public_key: Option<PublicKeyDer>,
    /// Key check value, for a symmetric key.
    ///
    /// The counterpart of `public_key`: what the key answers to in the
    /// transcript and in the room. `None` for an asymmetric key, which is
    /// named by its public half.
    pub check_value: Option<KeyCheckValue>,
}

/// What a device did when asked to delete a key.
///
/// Devices differ: a token destroys a key at once, a cloud service may only
/// schedule its destruction or disable it. The caller records the variant,
/// so a transcript says what happened rather than "deleted" for all of them.
/// Each variant comes with the first backend that reports it, and every
/// caller has to decide how to word it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyDeletion {
    /// The device reports that it destroyed the key. This covers its own
    /// copy only: a backup made elsewhere is outside what it can report.
    Destroyed,
}

impl KeyDeletion {
    /// The name the transcript records.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Destroyed => "destroyed",
        }
    }
}

/// What a symmetric key answers to, in place of a public key.
///
/// AES-CMAC over a 16-byte zero block under the key, leftmost three bytes, as
/// specified for AES keys in ANSI X9.24-1 Annex A and used by TR-31. It is
/// what an HSM displays and what custodians read back, so a transcript
/// carrying it records the value the room checked rather than a parallel one
/// only Rite can compute.
///
/// Three bytes, not a digest of the key. A full-length hash of a secret is
/// what rite#126 removed from the transcript, and a reader cannot tell by
/// looking whether such a value came from a 256-bit key or a 4-digit PIN. The
/// truncation here is the part that makes it evident.
///
/// A check value detects a mistake, not a substitution. About 2^24 trials find
/// another AES key with the same check value, so a match does not prove which
/// key it is.
///
/// Renders as `cmac-aes:763cbc`. The method is in the string because the
/// older convention of encrypting a zero block in ECB is still in use and
/// gives a different answer for the same key.
///
/// ```
/// use rite_sdk::KeyCheckValue;
///
/// // A backend computes the CMAC; this keeps the leftmost bytes of it.
/// let cmac = [0x76, 0x3c, 0xbc, 0xde, 0x81, 0xdf, 0x91, 0x31];
/// let kcv = KeyCheckValue::from_cmac(&cmac)?;
///
/// assert_eq!(kcv.to_string(), "cmac-aes:763cbc");
/// assert_eq!(kcv.as_bytes(), &[0x76, 0x3c, 0xbc]);
///
/// // It round-trips through the string a transcript records.
/// assert_eq!("cmac-aes:763cbc".parse::<KeyCheckValue>()?, kcv);
/// // Uppercase hex is a different string for the same bytes, so it is not one.
/// assert!("cmac-aes:763CBC".parse::<KeyCheckValue>().is_err());
/// # Ok::<(), rite_sdk::ParseError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub struct KeyCheckValue([u8; Self::LEN]);

impl KeyCheckValue {
    /// Bytes kept from the CMAC output.
    pub const LEN: usize = 3;

    /// The name this construction goes by, and the string's prefix.
    pub const METHOD: &'static str = "cmac-aes";

    /// Keep the leftmost bytes of a CMAC output.
    ///
    /// # Errors
    ///
    /// If `cmac` is shorter than [`Self::LEN`], which no AES-CMAC is.
    pub fn from_cmac(cmac: &[u8]) -> Result<Self, ParseError> {
        cmac.get(..Self::LEN)
            .and_then(|head| head.try_into().ok())
            .map(Self)
            .ok_or_else(|| ParseError(format!("a CMAC of {} bytes", cmac.len())))
    }

    /// The kept bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl fmt::Display for KeyCheckValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}",
            Self::METHOD,
            base16ct::lower::encode_string(&self.0)
        )
    }
}

impl std::str::FromStr for KeyCheckValue {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_prefixed(s, Self::METHOD).map(Self)
    }
}

/// What names a key in a ceremony and in the room: the fingerprint of a key
/// pair's public half, or the check value of a symmetric key.
///
/// The method is in the text, so one field takes either:
///
/// ```
/// use rite_sdk::{KeyAlgorithm, KeyIdentity};
///
/// let aes: KeyIdentity = "cmac-aes:763cbc".parse()?;
/// assert!(aes.names_a(KeyAlgorithm::Aes256));
/// assert!(!aes.names_a(KeyAlgorithm::EcdsaP256));
/// assert_eq!(aes.to_string(), "cmac-aes:763cbc");
/// # Ok::<(), rite_sdk::ParseError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub enum KeyIdentity {
    /// The fingerprint of a key pair's public half.
    Fingerprint(KeyFingerprint),
    /// The check value of a symmetric key.
    CheckValue(KeyCheckValue),
}

impl KeyIdentity {
    /// What names a key, from the two values a backend or a transcript gives.
    /// A key has one or neither.
    #[must_use]
    pub fn of(
        fingerprint: Option<KeyFingerprint>,
        check_value: Option<&KeyCheckValue>,
    ) -> Option<Self> {
        fingerprint
            .map(KeyIdentity::Fingerprint)
            .or_else(|| check_value.cloned().map(KeyIdentity::CheckValue))
    }

    /// Whether a key of `algorithm` is named this way.
    #[must_use]
    pub fn names_a(&self, algorithm: KeyAlgorithm) -> bool {
        match self {
            KeyIdentity::Fingerprint(_) => !algorithm.is_symmetric(),
            KeyIdentity::CheckValue(_) => algorithm.is_symmetric(),
        }
    }
}

impl fmt::Display for KeyIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyIdentity::Fingerprint(fingerprint) => fingerprint.fmt(f),
            KeyIdentity::CheckValue(check_value) => check_value.fmt(f),
        }
    }
}

impl std::str::FromStr for KeyIdentity {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.parse()
            .map(KeyIdentity::Fingerprint)
            .or_else(|_: ParseError| s.parse().map(KeyIdentity::CheckValue))
            .map_err(|_: ParseError| {
                ParseError(format!(
                    "'{s}' names no key: a key pair is '{}:' and 64 lowercase hex digits, an AES \
                     key '{}:' and 6",
                    KeyFingerprint::METHOD,
                    KeyCheckValue::METHOD
                ))
            })
    }
}

impl From<KeyIdentity> for String {
    fn from(value: KeyIdentity) -> String {
        value.to_string()
    }
}

impl TryFrom<String> for KeyIdentity {
    type Error = ParseError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

/// The bytes of `<method>:<hex>`, exactly `N` of them.
///
/// Lowercase only, so the string a value parses from is the string it renders
/// back to, and two records of one key compare as text.
fn parse_prefixed<const N: usize>(s: &str, method: &str) -> Result<[u8; N], ParseError> {
    let mut bytes = [0u8; N];
    // `decode` refuses uppercase, an odd length and more than `N` bytes; fewer
    // come back as a shorter slice.
    let decoded = s
        .strip_prefix(method)
        .and_then(|rest| rest.strip_prefix(':'))
        .and_then(|hex| base16ct::lower::decode(hex, &mut bytes).ok())
        .map(<[u8]>::len);
    match decoded {
        Some(len) if len == N => Ok(bytes),
        _ => Err(ParseError(s.to_owned())),
    }
}

impl From<KeyCheckValue> for String {
    fn from(kcv: KeyCheckValue) -> String {
        kcv.to_string()
    }
}

impl TryFrom<String> for KeyCheckValue {
    type Error = ParseError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

/// The name Rite gives a public key: the SHA-256 of its SPKI DER.
///
/// One value serves three readers. A person compares it, in
/// `expect_recipient:` or on screen. The transcript records it, as
/// `public_key_fingerprint` or in `wrap_recipient_recorded`. And a CMS
/// container Rite writes carries its bytes as the recipient's subject key
/// identifier, so `rite verify` matches a container to a recorded key without
/// holding the key.
///
/// Only [`PublicKeyDer::fingerprint`] computes one, over the encoding
/// [`PublicKeyDer::new`] keeps. Parsing accepts the lowercase form only, so
/// the string a fingerprint parses from is the string it renders, and two
/// records of one key compare as text.
///
/// What it does not do:
///
/// - It names an encoding of a key. `PublicKeyDer` keeps one encoding per
///   key, writing an RSA key's absent parameters as NULL and refusing an EC
///   point that is not uncompressed, so within Rite a key has one
///   fingerprint. Another tool hashing an encoding Rite would not keep gets
///   another value.
/// - It is not the name X.509 tooling uses for a key; that is
///   [`Rfc5280KeyId`].
/// - 32 bytes in a container written elsewhere are not a fingerprint until
///   they match a key. They are a
///   [`RecipientIdentifier`](crate::cms::RecipientIdentifier) until then.
///
/// ```
/// use rite_sdk::KeyFingerprint;
///
/// let text = format!("sha256:{}", "ab".repeat(32));
/// let fingerprint: KeyFingerprint = text.parse()?;
/// assert_eq!(fingerprint.to_string(), text);
/// assert_eq!(fingerprint.as_bytes(), &[0xab; 32]);
///
/// // Uppercase hex is a different string for the same bytes, so it is not one.
/// let upper = format!("sha256:{}", "AB".repeat(32));
/// assert!(upper.parse::<KeyFingerprint>().is_err());
/// # Ok::<(), rite_sdk::ParseError>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub struct KeyFingerprint([u8; Self::LEN]);

impl KeyFingerprint {
    /// Bytes in a SHA-256 digest.
    pub const LEN: usize = 32;

    /// The hash, and the string's prefix.
    pub const METHOD: &'static str = "sha256";

    /// The fingerprint of SPKI DER bytes that [`PublicKeyDer`] has
    /// already put in its canonical form.
    pub(crate) fn of_spki(der: &[u8]) -> Self {
        Self(sha2::Sha256::digest(der).into())
    }

    /// The digest bytes, which is also the subject key identifier a container
    /// Rite writes names a keypair the backend holds by.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

/// The `sha256:<hex>` text form of a SHA-256 newtype: rendering, a `Debug`
/// that shows it, so a failed comparison shows the value a reader would look
/// up in a transcript, parsing, and the string conversions serde goes through.
macro_rules! sha256_text {
    ($name:ident) => {
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    f,
                    "{}:{}",
                    KeyFingerprint::METHOD,
                    base16ct::lower::encode_string(&self.0)
                )
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({self})", stringify!($name))
            }
        }

        impl std::str::FromStr for $name {
            type Err = ParseError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                parse_prefixed(s, KeyFingerprint::METHOD).map(Self)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> String {
                value.to_string()
            }
        }

        impl TryFrom<String> for $name {
            type Error = ParseError;

            fn try_from(s: String) -> Result<Self, Self::Error> {
                s.parse()
            }
        }
    };
}

sha256_text!(KeyFingerprint);
sha256_text!(CertificateFingerprint);

/// The SHA-256 of a certificate's DER: which certificate a step was given.
///
/// Not a [`KeyFingerprint`], which hashes a public key: two certificates for
/// the same key have one key fingerprint and two of these.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub struct CertificateFingerprint([u8; KeyFingerprint::LEN]);

impl CertificateFingerprint {
    /// The fingerprint of certificate DER bytes.
    #[must_use]
    pub fn of_der(der: &[u8]) -> Self {
        Self(sha2::Sha256::digest(der).into())
    }

    /// The digest bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KeyFingerprint::LEN] {
        &self.0
    }
}

/// The name X.509 tooling gives a public key: the SHA-1 of its
/// `subjectPublicKey` bits, RFC 5280 §4.2.1.2 method 1.
///
/// What a certificate's subject key identifier usually holds, and so what
/// `openssl cms -encrypt -keyid` names a recipient by. Rite names a public key
/// given alone this way, so the holder's certificate finds it. It hashes the
/// key without its algorithm identifier, with SHA-1, so it is not a
/// [`KeyFingerprint`].
///
/// Method 1 is a convention, not a rule. RFC 5280 also describes a truncated
/// method 2, and a CA may put any value in a subject key identifier, so a
/// container naming its recipient another way does not match this name.
///
/// Rendered as bare hex. It has no prefix of its own in Rite, because no
/// record holds one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rfc5280KeyId([u8; Self::LEN]);

impl Rfc5280KeyId {
    /// Bytes in a SHA-1 digest.
    pub const LEN: usize = 20;

    /// Keep a method 1 identifier [`PublicKeyDer`] has derived.
    pub(crate) fn new(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    /// The identifier bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl fmt::Display for Rfc5280KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&base16ct::lower::encode_string(&self.0))
    }
}

/// The leftmost 160 bits of the SHA-256 of a key's bits: RFC 7093 method 1.
///
/// The subject key identifier some issuers write in place of RFC 5280's SHA-1,
/// Let's Encrypt among them, and so another name a container sealed to a
/// certificate may give a key. Rendered as bare hex, as [`Rfc5280KeyId`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rfc7093KeyId([u8; Self::LEN]);

impl Rfc7093KeyId {
    /// Bytes kept of the SHA-256 digest.
    pub const LEN: usize = 20;

    /// Keep an identifier [`PublicKeyDer`] has derived.
    pub(crate) fn new(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    /// The identifier bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl fmt::Display for Rfc7093KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&base16ct::lower::encode_string(&self.0))
    }
}

/// Key algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
#[non_exhaustive]
pub enum KeyAlgorithm {
    /// RSA 2048-bit key.
    Rsa2048,
    /// RSA 4096-bit key.
    Rsa4096,
    /// ECDSA with P-256 curve (secp256r1).
    EcdsaP256,
    /// ECDSA with P-384 curve (secp384r1).
    EcdsaP384,
    /// Ed25519 (`EdDSA`).
    Ed25519,
    /// ML-DSA-44, module-lattice signature at NIST security category 2 (FIPS 204).
    MlDsa44,
    /// ML-DSA-65, module-lattice signature at NIST security category 3 (FIPS 204).
    MlDsa65,
    /// ML-DSA-87, module-lattice signature at NIST security category 5 (FIPS 204).
    MlDsa87,
    /// ML-KEM-512, module-lattice KEM at NIST security category 1 (FIPS 203).
    ///
    /// A KEM encapsulates, it does not sign. Such a key can receive a wrap and
    /// nothing else.
    MlKem512,
    /// ML-KEM-768, module-lattice KEM at NIST security category 3 (FIPS 203).
    MlKem768,
    /// ML-KEM-1024, module-lattice KEM at NIST security category 5 (FIPS 203).
    MlKem1024,
    /// AES 128-bit symmetric key.
    Aes128,
    /// AES 256-bit symmetric key.
    Aes256,
}

impl KeyAlgorithm {
    /// The signature algorithm to use with this key unless told otherwise.
    ///
    /// `None` for symmetric keys, which sign nothing.
    ///
    /// A key algorithm does not always determine a signature algorithm: RSA
    /// keys work with both PKCS#1 v1.5 and PSS, and this picks v1.5 for
    /// interoperability. Everywhere else the pairing is forced, either by the
    /// curve's matching digest strength (RFC 5480) or by the scheme naming its
    /// own digest (Ed25519, ML-DSA).
    #[must_use]
    pub fn default_sign_algorithm(self) -> Option<SignAlgorithm> {
        match self {
            KeyAlgorithm::Rsa2048 | KeyAlgorithm::Rsa4096 => Some(SignAlgorithm::RsaPkcs1Sha256),
            KeyAlgorithm::EcdsaP256 => Some(SignAlgorithm::EcdsaSha256),
            KeyAlgorithm::EcdsaP384 => Some(SignAlgorithm::EcdsaSha384),
            KeyAlgorithm::Ed25519 => Some(SignAlgorithm::Ed25519),
            KeyAlgorithm::MlDsa44 => Some(SignAlgorithm::MlDsa44),
            KeyAlgorithm::MlDsa65 => Some(SignAlgorithm::MlDsa65),
            KeyAlgorithm::MlDsa87 => Some(SignAlgorithm::MlDsa87),
            KeyAlgorithm::MlKem512
            | KeyAlgorithm::MlKem768
            | KeyAlgorithm::MlKem1024
            | KeyAlgorithm::Aes128
            | KeyAlgorithm::Aes256 => None,
        }
    }

    /// Whether a key of this algorithm can be the recipient of a wrap.
    ///
    /// A recipient has to be able to receive a content-encryption key, by key
    /// transport, key agreement, or encapsulation. A signature algorithm can
    /// do none of the three, however good a key it otherwise is, and this
    /// answers the question before a ceremony reaches the wrap step.
    #[must_use]
    pub fn can_receive_wrap(self) -> bool {
        match self {
            KeyAlgorithm::Rsa2048
            | KeyAlgorithm::Rsa4096
            | KeyAlgorithm::EcdsaP256
            | KeyAlgorithm::EcdsaP384
            | KeyAlgorithm::MlKem512
            | KeyAlgorithm::MlKem768
            | KeyAlgorithm::MlKem1024 => true,

            // Ed25519 and ML-DSA sign and nothing else. A symmetric key is a
            // pre-shared KEK, which is a different recipient form than the
            // ones Rite produces.
            KeyAlgorithm::Ed25519
            | KeyAlgorithm::MlDsa44
            | KeyAlgorithm::MlDsa65
            | KeyAlgorithm::MlDsa87
            | KeyAlgorithm::Aes128
            | KeyAlgorithm::Aes256 => false,
        }
    }

    /// Whether a key of this algorithm is one secret with no public half.
    ///
    /// ```
    /// use rite_sdk::KeyAlgorithm;
    ///
    /// assert!(KeyAlgorithm::Aes256.is_symmetric());
    /// assert_eq!(KeyAlgorithm::Aes256.key_bytes(), Some(32));
    ///
    /// assert!(!KeyAlgorithm::EcdsaP256.is_symmetric());
    /// assert_eq!(KeyAlgorithm::EcdsaP256.key_bytes(), None);
    /// ```
    ///
    /// This is the discriminator for everything that assumes a keypair: there
    /// is no public key to export, no SPKI to fingerprint, and no certificate
    /// to issue. A backend answers for such a key with a
    /// [`KeyCheckValue`](crate::KeyCheckValue) instead.
    #[must_use]
    pub fn is_symmetric(self) -> bool {
        self.key_bytes().is_some()
    }

    /// The length of the ciphertext that encapsulates a secret, for a key
    /// encapsulation mechanism (FIPS 203, table 3). `None` for any other
    /// algorithm.
    #[must_use]
    pub fn kem_ciphertext_len(self) -> Option<usize> {
        match self {
            KeyAlgorithm::MlKem512 => Some(768),
            KeyAlgorithm::MlKem768 => Some(1088),
            KeyAlgorithm::MlKem1024 => Some(1568),
            KeyAlgorithm::Rsa2048
            | KeyAlgorithm::Rsa4096
            | KeyAlgorithm::EcdsaP256
            | KeyAlgorithm::EcdsaP384
            | KeyAlgorithm::Ed25519
            | KeyAlgorithm::MlDsa44
            | KeyAlgorithm::MlDsa65
            | KeyAlgorithm::MlDsa87
            | KeyAlgorithm::Aes128
            | KeyAlgorithm::Aes256 => None,
        }
    }

    /// Whether this is a key encapsulation mechanism.
    #[must_use]
    pub fn is_kem(self) -> bool {
        self.kem_ciphertext_len().is_some()
    }

    /// The length of the secret, for an algorithm whose key is raw bytes.
    ///
    /// `None` for an asymmetric algorithm, whose key has no single length a
    /// caller could ask for.
    #[must_use]
    pub fn key_bytes(self) -> Option<usize> {
        match self {
            KeyAlgorithm::Aes128 => Some(16),
            KeyAlgorithm::Aes256 => Some(32),
            KeyAlgorithm::Rsa2048
            | KeyAlgorithm::Rsa4096
            | KeyAlgorithm::EcdsaP256
            | KeyAlgorithm::EcdsaP384
            | KeyAlgorithm::Ed25519
            | KeyAlgorithm::MlDsa44
            | KeyAlgorithm::MlDsa65
            | KeyAlgorithm::MlDsa87
            | KeyAlgorithm::MlKem512
            | KeyAlgorithm::MlKem768
            | KeyAlgorithm::MlKem1024 => None,
        }
    }
}

names!(KeyAlgorithm {
    Rsa2048 => "RSA-2048",
    Rsa4096 => "RSA-4096",
    EcdsaP256 => "ECDSA-P256",
    EcdsaP384 => "ECDSA-P384",
    Ed25519 => "Ed25519",
    MlDsa44 => "ML-DSA-44",
    MlDsa65 => "ML-DSA-65",
    MlDsa87 => "ML-DSA-87",
    MlKem512 => "ML-KEM-512",
    MlKem768 => "ML-KEM-768",
    MlKem1024 => "ML-KEM-1024",
    Aes128 => "AES-128",
    Aes256 => "AES-256",
});

/// Error returned when parsing an SDK algorithm identifier from a string fails.
///
/// Shared across all algorithm enums in this crate.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown value: {0:?}")]
pub struct ParseError(pub(crate) String);

bitflags::bitflags! {
    /// Key usage flags. Maps to PKCS#11 `CKA_SIGN`, `CKA_VERIFY`, etc.
    ///
    /// PIV ignores these (slot determines usage). PKCS#11 requires them at creation.
    /// Using bitflags rather than 8 bools: more compact for serialization, makes
    /// set operations natural, and avoids nonsensical bool combinations.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct KeyUsages: u8 {
        /// Key may be used to sign data.
        const SIGN    = 0b0000_0001;
        /// Key may be used to verify signatures.
        const VERIFY  = 0b0000_0010;
        /// Key may be used to encrypt data.
        const ENCRYPT = 0b0000_0100;
        /// Key may be used to decrypt data.
        const DECRYPT = 0b0000_1000;
        /// Key may be used to wrap other keys.
        const WRAP    = 0b0001_0000;
        /// Key may be used to unwrap other keys.
        const UNWRAP  = 0b0010_0000;
        /// Key may be used to derive other keys.
        const DERIVE  = 0b0100_0000;
        /// Key may be used to recover the secret a KEM encapsulated to it.
        const DECAPSULATE = 0b1000_0000;
    }
}

impl KeyUsages {
    /// Every usage, paired with the name a ceremony writes for it.
    ///
    /// The names are PKCS#11 vocabulary. They say what a key is permitted to do
    /// at the token, which is a different question from the `KeyUsage`
    /// extension a certificate carries.
    pub const NAMED: [(&'static str, KeyUsages); 8] = [
        ("sign", KeyUsages::SIGN),
        ("verify", KeyUsages::VERIFY),
        ("encrypt", KeyUsages::ENCRYPT),
        ("decrypt", KeyUsages::DECRYPT),
        ("wrap", KeyUsages::WRAP),
        ("unwrap", KeyUsages::UNWRAP),
        ("derive", KeyUsages::DERIVE),
        ("decapsulate", KeyUsages::DECAPSULATE),
    ];

    /// Look up a single usage by its ceremony name.
    ///
    /// Named to avoid colliding with the bitflags-generated `from_name`,
    /// which matches on the `SCREAMING_CASE` constant names instead.
    #[must_use]
    pub fn usage_named(name: &str) -> Option<Self> {
        Self::NAMED
            .iter()
            .find(|(candidate, _)| *candidate == name)
            .map(|(_, usage)| *usage)
    }

    /// The names of the usages in this set, in declaration order.
    #[must_use]
    pub fn names(self) -> Vec<&'static str> {
        Self::NAMED
            .iter()
            .filter(|(_, usage)| self.contains(*usage))
            .map(|(name, _)| *name)
            .collect()
    }

    /// The usages a key of `algorithm` can be given.
    ///
    /// Only the KEM is told apart: every other combination is left to the
    /// backend, since devices differ.
    #[must_use]
    pub fn possible_for(algorithm: KeyAlgorithm) -> Self {
        if algorithm.is_kem() {
            Self::WRAP | Self::DECAPSULATE
        } else {
            Self::all().difference(Self::DECAPSULATE)
        }
    }

    /// The usage a key of `algorithm` needs to open a protected key.
    ///
    /// P-256 and P-384 keys need [`DERIVE`](Self::DERIVE) for key agreement,
    /// and ML-KEM keys [`DECAPSULATE`](Self::DECAPSULATE).
    /// Every other algorithm maps to [`UNWRAP`](Self::UNWRAP); whether a key of
    /// that algorithm can open a protected key is for the operation to refuse.
    #[must_use]
    pub fn to_open(algorithm: KeyAlgorithm) -> Self {
        match algorithm {
            KeyAlgorithm::EcdsaP256 | KeyAlgorithm::EcdsaP384 => Self::DERIVE,
            KeyAlgorithm::MlKem512 | KeyAlgorithm::MlKem768 | KeyAlgorithm::MlKem1024 => {
                Self::DECAPSULATE
            }
            KeyAlgorithm::Rsa2048
            | KeyAlgorithm::Rsa4096
            | KeyAlgorithm::Ed25519
            | KeyAlgorithm::MlDsa44
            | KeyAlgorithm::MlDsa65
            | KeyAlgorithm::MlDsa87
            | KeyAlgorithm::Aes128
            | KeyAlgorithm::Aes256 => Self::UNWRAP,
        }
    }

    /// Every usage name a ceremony may write, for a message listing what is
    /// available.
    #[must_use]
    pub fn all_names() -> Vec<&'static str> {
        Self::NAMED.iter().map(|(name, _)| *name).collect()
    }

    /// The usages in this set as one phrase, for an error message.
    #[must_use]
    pub fn describe(self) -> String {
        let names = self.names();
        if names.is_empty() {
            "nothing".to_string()
        } else {
            names.join(", ")
        }
    }
}

/// Security and usage policy for a generated or imported key.
///
/// Backends that cannot honour a requested policy MUST return
/// `BackendError::OperationNotPermitted` rather than silently ignoring it.
/// For example, a PIV backend receiving `extractable: true` must reject it
/// because PIV keys are always non-extractable by hardware design.
// Each bool maps directly to a named PKCS#11 boolean attribute (CKA_TOKEN,
// CKA_SENSITIVE, CKA_EXTRACTABLE, CKA_WRAP_WITH_TRUSTED). Converting these
// to two-variant enums would add type noise with no semantic benefit.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyPolicy {
    /// Key persists after session ends. Always `true` for PIV. `CKA_TOKEN` in PKCS#11.
    pub persistent: bool,
    /// Key material never revealed in plaintext. Always `true` for PIV. `CKA_SENSITIVE`.
    pub sensitive: bool,
    /// Key can be wrapped and exported. Always `false` for PIV. `CKA_EXTRACTABLE`.
    pub extractable: bool,
    /// Key can only be wrapped by a `CKA_TRUSTED` wrapping key. PKCS#11 `CKA_WRAP_WITH_TRUSTED`.
    pub wrap_with_trusted_only: bool,
    /// What operations this key is permitted to perform.
    pub usages: KeyUsages,
    /// When the device asks for the key's user and for a person at the
    /// device. Each axis left `None` takes the device's default.
    pub access: AccessPolicy,
}

/// When a device asks again before it lets a key be used.
///
/// One value type for both axes of a key's access policy, authentication
/// and presence. A backend refuses a value it cannot enforce, `never`
/// included.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AccessWhen {
    /// Never: possession of the device is the authorisation.
    Never,
    /// Once, until the device logs out or resets.
    PerSession,
    /// Once for a time window: 15 seconds for a `YubiKey` touch.
    Cached,
    /// Right before each operation.
    PerUse,
}

impl AccessWhen {
    /// The name a ceremony writes.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            AccessWhen::Never => "never",
            AccessWhen::PerSession => "per_session",
            AccessWhen::Cached => "cached",
            AccessWhen::PerUse => "per_use",
        }
    }

    /// The PIV PIN policy that enforces this authentication value, if one
    /// does: a PIV card has no time window.
    #[must_use]
    pub const fn to_pin_policy(self) -> Option<PivPinPolicy> {
        match self {
            AccessWhen::Never => Some(PivPinPolicy::Never),
            AccessWhen::PerSession => Some(PivPinPolicy::Once),
            AccessWhen::PerUse => Some(PivPinPolicy::Always),
            AccessWhen::Cached => None,
        }
    }

    /// The `YubiKey` touch policy that enforces this presence value, if one
    /// does: no touch lasts a session.
    #[must_use]
    pub const fn to_touch_policy(self) -> Option<PivTouchPolicy> {
        match self {
            AccessWhen::Never => Some(PivTouchPolicy::Never),
            AccessWhen::Cached => Some(PivTouchPolicy::Cached),
            AccessWhen::PerUse => Some(PivTouchPolicy::Always),
            AccessWhen::PerSession => None,
        }
    }

    /// The authentication value a PIV PIN policy enforces; `None` for the
    /// slot's default, which is not a value.
    #[must_use]
    pub const fn from_pin_policy(policy: PivPinPolicy) -> Option<Self> {
        match policy {
            PivPinPolicy::Never => Some(AccessWhen::Never),
            PivPinPolicy::Once => Some(AccessWhen::PerSession),
            PivPinPolicy::Always => Some(AccessWhen::PerUse),
            PivPinPolicy::Default => None,
        }
    }

    /// The presence value a `YubiKey` touch policy enforces; `None` for the
    /// slot's default, which is not a value.
    #[must_use]
    pub const fn from_touch_policy(policy: PivTouchPolicy) -> Option<Self> {
        match policy {
            PivTouchPolicy::Never => Some(AccessWhen::Never),
            PivTouchPolicy::Cached => Some(AccessWhen::Cached),
            PivTouchPolicy::Always => Some(AccessWhen::PerUse),
            PivTouchPolicy::Default => None,
        }
    }
}

impl std::fmt::Display for AccessWhen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A key's access policy: when the device asks for its user
/// (authentication) and for a person at the device (presence).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessPolicy {
    /// When the device asks for a PIN, a password or a fingerprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authentication: Option<AccessWhen>,
    /// When the device asks for a touch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub presence: Option<AccessWhen>,
}

impl AccessPolicy {
    /// Whether neither axis is given.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.authentication.is_none() && self.presence.is_none()
    }

    /// Whether the device asks for a person at it, a touch, before it uses
    /// the key, at least for some uses.
    ///
    /// ```
    /// use rite_sdk::{AccessPolicy, AccessWhen};
    ///
    /// let cached = AccessPolicy { authentication: None, presence: Some(AccessWhen::Cached) };
    /// assert!(cached.asks_for_presence());
    /// let never = AccessPolicy { authentication: None, presence: Some(AccessWhen::Never) };
    /// assert!(!never.asks_for_presence());
    /// assert!(!AccessPolicy::default().asks_for_presence());
    /// ```
    #[must_use]
    pub const fn asks_for_presence(&self) -> bool {
        match self.presence {
            None | Some(AccessWhen::Never) => false,
            Some(AccessWhen::PerSession | AccessWhen::Cached | AccessWhen::PerUse) => true,
        }
    }

    /// The value given for `axis`, if any.
    #[must_use]
    pub const fn get(&self, axis: AccessAxis) -> Option<AccessWhen> {
        match axis {
            AccessAxis::Authentication => self.authentication,
            AccessAxis::Presence => self.presence,
        }
    }

    /// The PIV PIN and touch policies that enforce this policy; an axis left
    /// out is the slot's default.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError::OperationNotPermitted`] for a value no PIV key
    /// can have.
    pub fn to_piv(self) -> Result<(PivPinPolicy, PivTouchPolicy), BackendError> {
        for axis in AccessAxis::ALL {
            if let Some(value) = self.get(axis).filter(|value| !axis.piv_enforces(*value)) {
                return Err(BackendError::OperationNotPermitted(format!(
                    "a PIV key cannot have '{axis}: {value}'"
                )));
            }
        }
        Ok((
            self.authentication
                .and_then(AccessWhen::to_pin_policy)
                .unwrap_or(PivPinPolicy::Default),
            self.presence
                .and_then(AccessWhen::to_touch_policy)
                .unwrap_or(PivTouchPolicy::Default),
        ))
    }
}

/// One axis of a key's access policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccessAxis {
    /// When the device asks for the key's user.
    Authentication,
    /// When the device asks for a person at it.
    Presence,
}

impl AccessAxis {
    /// Both axes.
    pub const ALL: [AccessAxis; 2] = [AccessAxis::Authentication, AccessAxis::Presence];

    /// The field a ceremony writes under `policy`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            AccessAxis::Authentication => "authentication",
            AccessAxis::Presence => "presence",
        }
    }

    /// Whether a PIV key can have `value` on this axis: as a PIN policy,
    /// which has no time window, or a `YubiKey` touch policy, which has no
    /// session.
    #[must_use]
    pub const fn piv_enforces(self, value: AccessWhen) -> bool {
        match self {
            AccessAxis::Authentication => value.to_pin_policy().is_some(),
            AccessAxis::Presence => value.to_touch_policy().is_some(),
        }
    }
}

impl std::fmt::Display for AccessAxis {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl KeyPolicy {
    /// Refuse a usage no key of `algorithm` can have. Only an ML-KEM key
    /// decapsulates, and it does nothing else but be wrapped to. Every backend
    /// asks before it makes the key.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError::UnsupportedAlgorithm`] naming the usages.
    pub fn check_usages(&self, algorithm: KeyAlgorithm) -> Result<(), BackendError> {
        let impossible = self.usages.difference(KeyUsages::possible_for(algorithm));
        if impossible.is_empty() {
            return Ok(());
        }
        Err(BackendError::UnsupportedAlgorithm(format!(
            "an {algorithm} key cannot have the usage {}",
            impossible.describe()
        )))
    }

    /// Refuse an operation this policy does not allow.
    ///
    /// The policy is what the ceremony asked for at generation. A token
    /// enforces it itself; a software backend has no token, so it calls this.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError::OperationNotPermitted`] when `usage` is absent
    /// from the policy, naming what the key may do instead.
    pub fn require(&self, usage: KeyUsages, operation: &str) -> Result<(), BackendError> {
        if self.usages.contains(usage) {
            return Ok(());
        }
        Err(BackendError::OperationNotPermitted(format!(
            "this key may not {operation}: that needs {} and its policy allows {}. \
             Declare the usage under `policy:` on the step that generates it.",
            usage.describe(),
            self.usages.describe()
        )))
    }
}

/// A field of a key policy that a PIV key cannot have.
///
/// A PIV slot has none of these attributes: its key never leaves the card,
/// the card never reveals it, and it stays in its slot until replaced. A
/// policy asking otherwise would be recorded as the key's while the card
/// ignores it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnkeptOnPiv {
    /// The field and the value asked for, as written: `extractable: true`.
    pub field: &'static str,
    /// Why the card cannot keep it.
    pub reason: &'static str,
}

impl fmt::Display for UnkeptOnPiv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a PIV key cannot have '{}': {}", self.field, self.reason)
    }
}

impl KeyPolicy {
    /// The first field of this policy a PIV key cannot have, if any.
    ///
    /// `usages` is not among them: a PIV slot decides what its key may do,
    /// and a policy always carries usages, the algorithm's default when the
    /// ceremony declared none. `rite check` refuses a declared one.
    #[must_use]
    pub fn unkept_on_piv(&self) -> Option<UnkeptOnPiv> {
        [
            (
                self.extractable,
                "extractable: true",
                "a PIV key never leaves the card",
            ),
            (
                !self.sensitive,
                "sensitive: false",
                "a PIV card never reveals a key",
            ),
            (
                !self.persistent,
                "persistent: false",
                "a PIV key stays in its slot",
            ),
            (
                self.wrap_with_trusted_only,
                "wrap_with_trusted_only: true",
                "a PIV key is never wrapped",
            ),
        ]
        .into_iter()
        .find(|(asked, _, _)| *asked)
        .map(|(_, field, reason)| UnkeptOnPiv { field, reason })
    }
}

impl KeyPolicy {
    /// What a key of this algorithm may do when the ceremony says nothing.
    ///
    /// A generation step should call this rather than [`Default`], which is
    /// the signing default and gives a symmetric key two usages it can never
    /// have. Rite holds a symmetric key as a key-encryption key and nothing
    /// else, so wrap and unwrap is the whole of what one is for here.
    ///
    /// ```
    /// use rite_sdk::{KeyAlgorithm, KeyPolicy, KeyUsages};
    ///
    /// let signing = KeyPolicy::default_for(KeyAlgorithm::EcdsaP256);
    /// assert_eq!(signing.usages, KeyUsages::SIGN);
    ///
    /// let kek = KeyPolicy::default_for(KeyAlgorithm::Aes256);
    /// assert_eq!(kek.usages, KeyUsages::WRAP | KeyUsages::UNWRAP);
    ///
    /// let kem = KeyPolicy::default_for(KeyAlgorithm::MlKem768);
    /// assert_eq!(kem.usages, KeyUsages::DECAPSULATE);
    ///
    /// // Everything else is the restrictive default either way.
    /// assert!(!kek.extractable);
    /// ```
    #[must_use]
    pub fn default_for(algorithm: KeyAlgorithm) -> Self {
        let usages = if algorithm.is_symmetric() {
            KeyUsages::WRAP | KeyUsages::UNWRAP
        } else if algorithm.is_kem() {
            KeyUsages::DECAPSULATE
        } else {
            return Self::default();
        };
        Self {
            usages,
            ..Self::default()
        }
    }
}

impl Default for KeyPolicy {
    /// Most secure configuration for ceremony signing keys:
    /// persistent=true, sensitive=true, extractable=false, sign only.
    ///
    /// Not `verify`: verifying takes the public key, which anyone holding it
    /// can do, so the usage protects nothing, and a token that keeps no
    /// public-key usages (`NetHSM`) would refuse the key.
    fn default() -> Self {
        Self {
            persistent: true,
            sensitive: true,
            extractable: false,
            wrap_with_trusted_only: false,
            usages: KeyUsages::SIGN,
            access: AccessPolicy::default(),
        }
    }
}

/// Full specification for key generation or import.
///
/// Replaces the `(algorithm, label, slot_hint)` triplet with a structured type
/// that can carry PKCS#11 policy attributes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeySpec {
    /// Key algorithm.
    pub algorithm: KeyAlgorithm,
    /// Human-readable label.
    pub label: String,
    /// Security and usage policy.
    pub policy: KeyPolicy,
    /// Where on the device the key goes. A PIV card requires a slot, such as
    /// `9c`, and never picks one itself. A PKCS#11 token refuses it, and
    /// software ignores it.
    pub location_hint: Option<String>,
}

/// What a PKCS#11 token reports about a key's protection, origin and
/// permitted use.
///
/// Evidence of provenance and policy for the transcript. Each flag maps to
/// one `CKA_*` attribute and is `None` when the token did not return it. An
/// unreported flag is never read as either value: a missing
/// `CKA_EXTRACTABLE` is not evidence that the key cannot leave the token.
///
/// The flags are the token's own claims. A software token such as `SoftHSM`
/// keeps its keys in host files, so the same values say less there than on
/// a hardware token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeySecurityAttributes {
    /// `CKA_ALWAYS_SENSITIVE`: the key has been sensitive since it was
    /// created.
    pub always_sensitive: Option<bool>,
    /// `CKA_NEVER_EXTRACTABLE`: the key has never been extractable.
    pub never_extractable: Option<bool>,
    /// `CKA_SENSITIVE`: the key's value cannot be read in the clear now.
    pub sensitive: Option<bool>,
    /// `CKA_EXTRACTABLE`: the key can be wrapped out of the token now.
    pub extractable: Option<bool>,
    /// `CKA_WRAP_WITH_TRUSTED`: only a key marked `CKA_TRUSTED` can wrap it.
    pub wrap_with_trusted_only: Option<bool>,
    /// `CKA_LOCAL`: the token generated the key, rather than receiving it
    /// by import or unwrap.
    pub local: Option<bool>,
    /// `CKA_ID` in lowercase hex, when the key has a non-empty one. Tools
    /// pair the objects of one key by it: private, public, certificate.
    pub object_id: Option<String>,
    /// The usages the token reports as permitted.
    pub usages: KeyUsages,
    /// The usages the token reports as refused.
    pub refused_usages: KeyUsages,
}

impl KeySecurityAttributes {
    /// The usages the token did not report either way, in neither
    /// [`usages`](Self::usages) nor [`refused_usages`](Self::refused_usages):
    /// an attribute it did not return, or a public-key usage (`verify`,
    /// `encrypt`, `wrap`) of a key pair with no public-key object under the
    /// same label.
    #[must_use]
    pub fn unreported_usages(&self) -> KeyUsages {
        KeyUsages::all().difference(self.usages | self.refused_usages)
    }
}

/// Signature algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
#[non_exhaustive]
pub enum SignAlgorithm {
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    RsaPkcs1Sha256,
    /// RSASSA-PSS with SHA-256.
    RsaPssSha256,
    /// ECDSA with SHA-256.
    EcdsaSha256,
    /// ECDSA with SHA-384.
    EcdsaSha384,
    /// Ed25519 (pure `EdDSA`, no hash function).
    Ed25519,
    /// ML-DSA-44 (pure, no pre-hash). FIPS 204.
    MlDsa44,
    /// ML-DSA-65 (pure, no pre-hash). FIPS 204.
    MlDsa65,
    /// ML-DSA-87 (pure, no pre-hash). FIPS 204.
    MlDsa87,
}

impl SignAlgorithm {
    /// A representative key algorithm for this signature algorithm.
    ///
    /// Used where a signature request must be turned into a concrete key
    /// algorithm: selecting a card algorithm, or minting a stand-in key for a
    /// rehearsal. Keeping that mapping here means those callers cannot drift
    /// apart from each other.
    ///
    /// The mapping is deliberately lossy for RSA: both RSA schemes answer
    /// `Rsa2048`, because a signature algorithm does not name a modulus size.
    /// Use [`accepts_key`](Self::accepts_key) to test whether a key may be used
    /// with this algorithm; the equality `alg.key_algorithm() == key` is not
    /// that test and rejects RSA-4096 keys.
    #[must_use]
    pub fn key_algorithm(self) -> KeyAlgorithm {
        match self {
            SignAlgorithm::RsaPkcs1Sha256 | SignAlgorithm::RsaPssSha256 => KeyAlgorithm::Rsa2048,
            SignAlgorithm::EcdsaSha256 => KeyAlgorithm::EcdsaP256,
            SignAlgorithm::EcdsaSha384 => KeyAlgorithm::EcdsaP384,
            SignAlgorithm::Ed25519 => KeyAlgorithm::Ed25519,
            SignAlgorithm::MlDsa44 => KeyAlgorithm::MlDsa44,
            SignAlgorithm::MlDsa65 => KeyAlgorithm::MlDsa65,
            SignAlgorithm::MlDsa87 => KeyAlgorithm::MlDsa87,
        }
    }

    /// Whether a key of `key_algorithm` may be used with this signature algorithm.
    ///
    /// The compatibility check every signing backend needs, kept in one place.
    /// Curve and parameter set are pinned: ECDSA-SHA256 will not take a P-384
    /// key. Only the RSA schemes span more than one key algorithm, since they
    /// are defined for any modulus size.
    #[must_use]
    pub fn accepts_key(self, key_algorithm: KeyAlgorithm) -> bool {
        match self {
            SignAlgorithm::RsaPkcs1Sha256 | SignAlgorithm::RsaPssSha256 => {
                matches!(key_algorithm, KeyAlgorithm::Rsa2048 | KeyAlgorithm::Rsa4096)
            }
            // Every other scheme pins exactly one key algorithm, already named
            // by `key_algorithm`. Reuse it rather than repeating the pairing.
            SignAlgorithm::EcdsaSha256
            | SignAlgorithm::EcdsaSha384
            | SignAlgorithm::Ed25519
            | SignAlgorithm::MlDsa44
            | SignAlgorithm::MlDsa65
            | SignAlgorithm::MlDsa87 => self.key_algorithm() == key_algorithm,
        }
    }
}

names!(SignAlgorithm {
    RsaPkcs1Sha256 => "RSA-PKCS1-SHA256",
    RsaPssSha256 => "RSA-PSS-SHA256",
    EcdsaSha256 => "ECDSA-SHA256",
    EcdsaSha384 => "ECDSA-SHA384",
    Ed25519 => "Ed25519",
    MlDsa44 => "ML-DSA-44",
    MlDsa65 => "ML-DSA-65",
    MlDsa87 => "ML-DSA-87",
});

/// An ASN.1 object identifier in dotted-decimal form.
///
/// Wrapping evidence is a set of algorithm identifiers read back out of the
/// produced artifact, so the OID is the value that gets recorded. Held as text
/// because that is what a transcript reader compares against a registry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub struct Oid(String);

impl Oid {
    /// Parse a dotted-decimal OID.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError`] unless the value is two or more arcs of decimal
    /// digits separated by dots.
    pub fn new(value: &str) -> Result<Self, ParseError> {
        let arcs: Vec<&str> = value.split('.').collect();
        let well_formed = arcs.len() >= 2
            && arcs
                .iter()
                .all(|arc| !arc.is_empty() && arc.bytes().all(|b| b.is_ascii_digit()));
        if well_formed {
            Ok(Self(value.to_owned()))
        } else {
            Err(ParseError(value.to_owned()))
        }
    }

    /// The dotted-decimal form.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<Oid> for String {
    fn from(oid: Oid) -> String {
        oid.0
    }
}

impl TryFrom<String> for Oid {
    type Error = ParseError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        Oid::new(&s)
    }
}

/// Well-known OIDs the wrapping paths produce or check.
pub mod oid {
    /// `rsaEncryption`, RSAES-PKCS1-v1.5 key transport (RFC 8017).
    pub const RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
    /// `id-RSAES-OAEP` (RFC 8017).
    pub const RSAES_OAEP: &str = "1.2.840.113549.1.1.7";
    /// `id-mgf1`, the mask generation function OAEP parameters name (RFC 8017).
    pub const MGF1: &str = "1.2.840.113549.1.1.8";
    /// `id-sha256` (RFC 5754).
    pub const SHA_256: &str = "2.16.840.1.101.3.4.2.1";
    /// `dhSinglePass-stdDH-sha1kdf-scheme`, one-pass ECDH with the X9.63 KDF
    /// over SHA-1 (RFC 5753).
    pub const DH_SINGLE_PASS_STDDH_SHA1KDF: &str = "1.3.133.16.840.63.0.2";
    /// `dhSinglePass-stdDH-sha256kdf-scheme`, one-pass ECDH with the X9.63 KDF
    /// over SHA-256 (RFC 5753).
    pub const DH_SINGLE_PASS_STDDH_SHA256KDF: &str = "1.3.132.1.11.1";
    /// `dhSinglePass-stdDH-sha384kdf-scheme`, one-pass ECDH with the X9.63 KDF
    /// over SHA-384 (RFC 5753).
    pub const DH_SINGLE_PASS_STDDH_SHA384KDF: &str = "1.3.132.1.11.2";
    /// `id-ecPublicKey`, an elliptic-curve public key (RFC 5480).
    pub const ID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
    /// `secp256r1`, the NIST P-256 curve (RFC 5480).
    pub const SECP256R1: &str = "1.2.840.10045.3.1.7";
    /// `secp384r1`, the NIST P-384 curve (RFC 5480).
    pub const SECP384R1: &str = "1.3.132.0.34";
    /// `id-aes256-GCM` (RFC 5084).
    pub const AES_256_GCM: &str = "2.16.840.1.101.3.4.1.46";
    /// `id-aes256-CBC` (RFC 3565).
    pub const AES_256_CBC: &str = "2.16.840.1.101.3.4.1.42";
    /// `id-aes256-wrap`, AES Key Wrap with a 256-bit KEK (RFC 3394).
    pub const AES_256_WRAP: &str = "2.16.840.1.101.3.4.1.45";
    /// `id-aes128-wrap`, AES Key Wrap with a 128-bit KEK (RFC 3394).
    pub const AES_128_WRAP: &str = "2.16.840.1.101.3.4.1.5";
    /// `id-aes256-wrap-pad`, AES Key Wrap with Padding (RFC 5649).
    pub const AES_256_WRAP_PAD: &str = "2.16.840.1.101.3.4.1.48";
    /// `id-aes128-wrap-pad`, AES Key Wrap with Padding (RFC 5649).
    pub const AES_128_WRAP_PAD: &str = "2.16.840.1.101.3.4.1.8";
}

/// How a CMS structure conveys the content-encryption key to its recipient.
///
/// The variants are the `RecipientInfo` CHOICE of RFC 5652 §6.2, plus the
/// KEM alternative RFC 9629 carries inside `OtherRecipientInfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum RecipientInfoKind {
    /// `KeyTransRecipientInfo`: the CEK is encrypted under the recipient's
    /// public key.
    Ktri,
    /// `KeyAgreeRecipientInfo`: a secret is agreed with the recipient's
    /// key, run through a KDF, and used to wrap the CEK.
    Kari,
    /// `KEKRecipientInfo`: the CEK is wrapped under a previously shared
    /// symmetric key.
    Kekri,
    /// `KEMRecipientInfo` (RFC 9629), carried as `OtherRecipientInfo`.
    Kemri,
    /// `PasswordRecipientInfo`.
    Pwri,
    /// An `OtherRecipientInfo` this build does not recognise.
    Ori,
}

impl fmt::Display for RecipientInfoKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RecipientInfoKind::Ktri => write!(f, "ktri"),
            RecipientInfoKind::Kari => write!(f, "kari"),
            RecipientInfoKind::Kekri => write!(f, "kekri"),
            RecipientInfoKind::Kemri => write!(f, "kemri"),
            RecipientInfoKind::Pwri => write!(f, "pwri"),
            RecipientInfoKind::Ori => write!(f, "ori"),
        }
    }
}

/// What a wrap actually did.
///
/// The scheme a step requests names a family. The algorithms inside it move
/// independently: the recipient's key type selects the encapsulation, the
/// content cipher selects the KEK size, and the KDF digest is a library
/// default rather than a property of any key.
///
/// Where the scheme is self-describing this is an observation, re-derivable
/// from the blob alone, which is what makes it evidence. Where it is not, it
/// is what the backend invoked. [`WrapScheme::is_self_describing`] is the
/// difference, and `rite verify` reports the two differently.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct WrapDescription {
    /// How the CEK reaches the recipient, for a scheme built on CMS.
    ///
    /// Absent for a raw mechanism, whose output carries no `RecipientInfo`
    /// and no other ASN.1 structure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_info: Option<RecipientInfoKind>,
    /// The key-encryption algorithm: key transport for `ktri`, the
    /// key-agreement scheme for `kari`.
    pub key_encryption_oid: Oid,
    /// The KDF, where the encapsulation derives a KEK.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_oid: Option<Oid>,
    /// The algorithm wrapping the CEK under the derived KEK.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kek_wrap_oid: Option<Oid>,
    /// The content cipher, for schemes that encrypt the key as CMS content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_encryption_oid: Option<Oid>,
}

impl WrapDescription {
    /// Describe a CMS wrap by its recipient info and key-encryption algorithm.
    #[must_use]
    pub fn new(recipient_info: RecipientInfoKind, key_encryption_oid: Oid) -> Self {
        Self {
            recipient_info: Some(recipient_info),
            key_encryption_oid,
            kdf_oid: None,
            kek_wrap_oid: None,
            content_encryption_oid: None,
        }
    }

    /// Describe a raw mechanism, which has no CMS structure around it.
    #[must_use]
    pub fn raw(key_encryption_oid: Oid) -> Self {
        Self {
            recipient_info: None,
            key_encryption_oid,
            kdf_oid: None,
            kek_wrap_oid: None,
            content_encryption_oid: None,
        }
    }

    /// Record the KDF the encapsulation ran.
    #[must_use]
    pub fn with_kdf(mut self, oid: Oid) -> Self {
        self.kdf_oid = Some(oid);
        self
    }

    /// Record the algorithm that wrapped the CEK under the derived KEK.
    #[must_use]
    pub fn with_kek_wrap(mut self, oid: Oid) -> Self {
        self.kek_wrap_oid = Some(oid);
        self
    }

    /// Record the content cipher.
    #[must_use]
    pub fn with_content_encryption(mut self, oid: Oid) -> Self {
        self.content_encryption_oid = Some(oid);
        self
    }

    /// Whether the CMS content was encrypted under an authenticated cipher.
    ///
    /// True only for AES-256-GCM, the one authenticated cipher Rite writes, so
    /// a foreign blob under another AEAD reads as unauthenticated here. It asks
    /// about a CMS content cipher and nothing else, so it is `false` for every
    /// raw mechanism, including ones that authenticate by other means.
    #[must_use]
    pub fn content_is_authenticated(&self) -> bool {
        self.content_encryption_oid
            .as_ref()
            .is_some_and(|oid| oid.as_str() == oid::AES_256_GCM)
    }
}

/// The wrapping scheme a step requests, or a backend reports.
///
/// A scheme names a container and the parts of it Rite fixes. What varies
/// with the recipient is recorded in [`WrapDescription`] instead.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
#[non_exhaustive]
pub enum WrapScheme {
    /// CMS `AuthEnvelopedData` (RFC 5083) with AES-256-GCM content
    /// encryption. Output: CMS `ContentInfo` DER.
    ///
    /// The encapsulation follows the recipient key: RSA takes key transport
    /// under RSAES-OAEP with SHA-256, EC takes the RFC 5753 key agreement with
    /// the X9.63 KDF over SHA-256 or SHA-384, and a KEM recipient takes the
    /// RFC 9629 key-encapsulation path.
    ///
    /// `CMS-RSA-CBC`, the `EnvelopedData` variant with AES-256-CBC, was
    /// removed. It carried no integrity protection, so unwrapping imported
    /// whatever decrypted; PCI PIN v3.1 requirement 18-3 bans unauthenticated
    /// key encryption. Restoring it would take an authenticated construction
    /// around it, which is what the deployments that do use CBC (X9 TR-34,
    /// AD CS key archival) wrap it in.
    #[default]
    CmsAes256Gcm,
    /// RSAES-OAEP with SHA-256, as raw ciphertext (RFC 8017).
    ///
    /// Output is exactly the modulus size and describes nothing about itself.
    /// The payload ceiling is `k - 2*hLen - 2`: 190 bytes under RSA-2048, 446
    /// under RSA-4096, which fits a symmetric key or an EC private key and
    /// never fits an RSA one. [`Self::RsaAesKeyWrapSha256`] exists for that.
    RsaOaepSha256,
    /// RSA-AES key wrap with SHA-256 (PKCS#11 `CKM_RSA_AES_KEY_WRAP`).
    ///
    /// An ephemeral AES key under RSAES-OAEP, concatenated with the payload
    /// under AES-KWP (RFC 5649). The OAEP part comes first and is exactly the
    /// modulus size, which is how a recipient splits the two.
    ///
    /// This is the shape cloud KMS import expects, and it carries no size
    /// ceiling. The digest is in the name because it is not recoverable from
    /// the bytes and recipients differ: AWS names both `RSA_AES_KEY_WRAP_SHA_256`
    /// and `RSA_AES_KEY_WRAP_SHA_1`, and Azure BYOK specifies SHA-1.
    RsaAesKeyWrapSha256,
    /// AES Key Wrap under a 128-bit KEK (RFC 3394, PKCS#11
    /// `CKM_AES_KEY_WRAP`).
    ///
    /// The payload must be a multiple of 8 bytes and at least 16, which a
    /// PKCS#8 private key is not, so this carries another symmetric key and
    /// little else. [`Self::Aes128Kwp`] has no such rule.
    Aes128Kw,
    /// AES Key Wrap under a 256-bit KEK (RFC 3394).
    Aes256Kw,
    /// AES Key Wrap with Padding under a 128-bit KEK (RFC 5649, PKCS#11
    /// `CKM_AES_KEY_WRAP_KWP`).
    ///
    /// Carries a payload of any length. This is what Thales recommends over
    /// CBC for wrapping, and what `OpenStack` Barbican moved to in 2024 after
    /// its hardcoded `CKM_AES_CBC_PAD` broke against Luna firmware in FIPS
    /// mode.
    Aes128Kwp,
    /// AES Key Wrap with Padding under a 256-bit KEK (RFC 5649).
    Aes256Kwp,
}

impl WrapScheme {
    /// The description this scheme fixes, where it fixes one.
    ///
    /// `None` for a self-describing scheme: what a CMS wrap did follows the
    /// recipient key, so it is read out of the artifact rather than known in
    /// advance. A raw mechanism has no such freedom, which is the same fact
    /// that makes its description an assertion.
    ///
    /// This is the one place that says what a raw scheme produces. A backend
    /// builds its description from here rather than restating the OIDs, and
    /// [`permits`](Self::permits) compares against it, so the two cannot
    /// disagree.
    #[must_use]
    pub fn fixed_description(self) -> Option<WrapDescription> {
        // Constructed directly rather than through the validating `Oid::new`:
        // these are this module's own constants, so there is no input to
        // reject and no error a caller could act on.
        let known = |value: &str| Oid(value.to_owned());
        match self {
            WrapScheme::CmsAes256Gcm => None,
            WrapScheme::RsaOaepSha256 => Some(WrapDescription::raw(known(oid::RSAES_OAEP))),
            WrapScheme::Aes128Kw => Some(WrapDescription::raw(known(oid::AES_128_WRAP))),
            WrapScheme::Aes256Kw => Some(WrapDescription::raw(known(oid::AES_256_WRAP))),
            WrapScheme::Aes128Kwp => Some(WrapDescription::raw(known(oid::AES_128_WRAP_PAD))),
            WrapScheme::Aes256Kwp => Some(WrapDescription::raw(known(oid::AES_256_WRAP_PAD))),
            WrapScheme::RsaAesKeyWrapSha256 => Some(
                WrapDescription::raw(known(oid::RSAES_OAEP))
                    .with_kek_wrap(known(oid::AES_256_WRAP_PAD)),
            ),
        }
    }

    /// The one key algorithm this scheme wraps under, where it names one.
    ///
    /// ```
    /// use rite_sdk::{KeyAlgorithm, WrapScheme};
    ///
    /// assert_eq!(WrapScheme::Aes256Kwp.required_kek(), Some(KeyAlgorithm::Aes256));
    /// // CMS admits a family, so it names none.
    /// assert_eq!(WrapScheme::CmsAes256Gcm.required_kek(), None);
    /// ```
    ///
    /// `None` where the scheme admits a family rather than a single algorithm.
    /// The AES schemes name a KEK size, because the RFC 3394 and RFC 5649
    /// object identifiers are per-size and [`fixed_description`](Self::fixed_description)
    /// has only the scheme to go on. Naming it is also what makes a ceremony
    /// that expects a 256-bit KEK refuse a 128-bit one instead of wrapping
    /// under it in silence.
    #[must_use]
    pub fn required_kek(self) -> Option<KeyAlgorithm> {
        match self {
            WrapScheme::CmsAes256Gcm
            | WrapScheme::RsaOaepSha256
            | WrapScheme::RsaAesKeyWrapSha256 => None,
            WrapScheme::Aes128Kw | WrapScheme::Aes128Kwp => Some(KeyAlgorithm::Aes128),
            WrapScheme::Aes256Kw | WrapScheme::Aes256Kwp => Some(KeyAlgorithm::Aes256),
        }
    }

    /// Whether a key of this algorithm can receive a wrap under this scheme.
    ///
    /// Narrower than [`KeyAlgorithm::can_receive_wrap`], which answers for CMS,
    /// where the recipient key selects the encapsulation. The RSA mechanisms
    /// accept nothing but RSA, and the AES mechanisms nothing but the KEK size
    /// in their name.
    ///
    /// A symmetric key passes here and still cannot arrive as `recipient:`,
    /// since that path takes a public key and a symmetric key has none. An
    /// AES scheme is reachable only under `wrapping_key:`.
    #[must_use]
    pub fn accepts_recipient(self, algorithm: KeyAlgorithm) -> bool {
        match self {
            WrapScheme::CmsAes256Gcm => algorithm.can_receive_wrap(),
            WrapScheme::RsaOaepSha256 | WrapScheme::RsaAesKeyWrapSha256 => match algorithm {
                KeyAlgorithm::Rsa2048 | KeyAlgorithm::Rsa4096 => true,
                KeyAlgorithm::EcdsaP256
                | KeyAlgorithm::EcdsaP384
                | KeyAlgorithm::Ed25519
                | KeyAlgorithm::MlDsa44
                | KeyAlgorithm::MlDsa65
                | KeyAlgorithm::MlDsa87
                | KeyAlgorithm::MlKem512
                | KeyAlgorithm::MlKem768
                | KeyAlgorithm::MlKem1024
                | KeyAlgorithm::Aes128
                | KeyAlgorithm::Aes256 => false,
            },
            WrapScheme::Aes128Kw
            | WrapScheme::Aes256Kw
            | WrapScheme::Aes128Kwp
            | WrapScheme::Aes256Kwp => self.required_kek() == Some(algorithm),
        }
    }

    /// Whether a key of this algorithm, held by a backend, can unwrap what
    /// this scheme writes.
    ///
    /// Wider than [`accepts_recipient`](Self::accepts_recipient) for CMS: a
    /// container can also name a symmetric key, of 256 bits because its
    /// key-encryption algorithm is `id-aes256-wrap`.
    ///
    /// ```
    /// use rite_sdk::{KeyAlgorithm, WrapScheme};
    ///
    /// assert!(WrapScheme::CmsAes256Gcm.unwraps_under(KeyAlgorithm::Aes256));
    /// assert!(!WrapScheme::CmsAes256Gcm.unwraps_under(KeyAlgorithm::Aes128));
    /// assert!(!WrapScheme::Aes256Kwp.unwraps_under(KeyAlgorithm::Rsa2048));
    /// ```
    #[must_use]
    pub fn unwraps_under(self, algorithm: KeyAlgorithm) -> bool {
        self.accepts_recipient(algorithm)
            || (self == WrapScheme::CmsAes256Gcm && algorithm == KeyAlgorithm::Aes256)
    }

    /// Whether `description` is one this scheme admits.
    ///
    /// The check is what keeps a recorded scheme from contradicting the
    /// artifact it labels. For a self-describing scheme it is a structural
    /// test against what was read out of the bytes; for a raw mechanism the
    /// description is fixed, so equality is the whole test.
    #[must_use]
    pub fn permits(self, description: &WrapDescription) -> bool {
        if let Some(fixed) = self.fixed_description() {
            return *description == fixed;
        }
        // `kekri` joins the three public-key encapsulations: the recipient is
        // a key both sides hold rather than one the wrap reaches by public
        // key, and the container and its guarantees are the same either way.
        let encapsulation_fits = matches!(
            description.recipient_info,
            Some(
                RecipientInfoKind::Ktri
                    | RecipientInfoKind::Kari
                    | RecipientInfoKind::Kemri
                    | RecipientInfoKind::Kekri
            )
        );
        description.content_is_authenticated() && encapsulation_fits
    }

    /// The scheme to use instead of this one for a private key that a device
    /// wraps itself, or `None` when this one carries it.
    ///
    /// RSA-OAEP is too short for most private keys. AES-KW takes whole blocks
    /// of 8 bytes, which the encoding of a private key rarely fills, and a
    /// device may add zeros to it (`SoftHSM`) where it should refuse. The key
    /// that comes out then has bytes that are not its own, and the output does
    /// not show it. A backend that sees the encoding checks its length instead.
    #[must_use]
    pub fn on_device_private_key_alternative(self) -> Option<Self> {
        match self {
            WrapScheme::Aes128Kw => Some(WrapScheme::Aes128Kwp),
            WrapScheme::Aes256Kw => Some(WrapScheme::Aes256Kwp),
            WrapScheme::RsaOaepSha256 => Some(WrapScheme::RsaAesKeyWrapSha256),
            WrapScheme::CmsAes256Gcm
            | WrapScheme::RsaAesKeyWrapSha256
            | WrapScheme::Aes128Kwp
            | WrapScheme::Aes256Kwp => None,
        }
    }

    /// Whether a verifier can re-derive the wrap's algorithms from the bytes.
    ///
    /// This is the line between evidence and assertion. A CMS artifact carries
    /// its own algorithm identifiers, so `rite verify` reads them back and
    /// compares them against the transcript; raw mechanism output carries
    /// nothing, so the recorded algorithms are what the backend reports having
    /// invoked and no offline check can confirm them.
    ///
    /// Matched exhaustively on purpose: a scheme added without answering this
    /// would otherwise default into being treated as evidence.
    #[must_use]
    pub fn is_self_describing(self) -> bool {
        match self {
            WrapScheme::CmsAes256Gcm => true,
            WrapScheme::RsaOaepSha256
            | WrapScheme::RsaAesKeyWrapSha256
            | WrapScheme::Aes128Kw
            | WrapScheme::Aes256Kw
            | WrapScheme::Aes128Kwp
            | WrapScheme::Aes256Kwp => false,
        }
    }

    /// Whether the scheme can write an output of `length` bytes.
    ///
    /// Nothing else can be checked in the output of a raw mechanism before it
    /// is unwrapped. A container is read instead, so any length passes here.
    #[must_use]
    pub fn admits_output_length(self, length: usize) -> bool {
        // RSA-2048 and RSA-4096, the sizes Rite uses.
        const MODULUS: [usize; 2] = [256, 512];
        // RFC 3394 and RFC 5649 write whole blocks, one more than they read.
        let blocks = |length: usize, least: usize| length >= least && length.is_multiple_of(8);
        match self {
            WrapScheme::CmsAes256Gcm => true,
            WrapScheme::RsaOaepSha256 => MODULUS.contains(&length),
            WrapScheme::RsaAesKeyWrapSha256 => MODULUS.iter().any(|modulus| {
                length
                    .checked_sub(*modulus)
                    .is_some_and(|rest| blocks(rest, 16))
            }),
            WrapScheme::Aes128Kw | WrapScheme::Aes256Kw => blocks(length, 24),
            WrapScheme::Aes128Kwp | WrapScheme::Aes256Kwp => blocks(length, 16),
        }
    }

    /// Whether the scheme carries content of any length, as opposed to a key.
    ///
    /// A container encrypts the content under its own key and addresses only
    /// that key to the recipient, so what goes in is arbitrary. A raw mechanism
    /// encrypts the payload directly under the recipient's key, which bounds it
    /// to roughly a key's size.
    ///
    /// A separate question from [`is_self_describing`](Self::is_self_describing),
    /// which draws the same line today. That one asks whether a verifier can
    /// re-derive the algorithms, and this one asks what may be put in. Keeping
    /// them apart is what lets them diverge honestly when a second container
    /// lands.
    ///
    /// Matched exhaustively on purpose: a scheme added without answering this
    /// would otherwise default into accepting a file.
    #[must_use]
    pub fn carries_content(self) -> bool {
        match self {
            WrapScheme::CmsAes256Gcm => true,
            WrapScheme::RsaOaepSha256
            | WrapScheme::RsaAesKeyWrapSha256
            | WrapScheme::Aes128Kw
            | WrapScheme::Aes256Kw
            | WrapScheme::Aes128Kwp
            | WrapScheme::Aes256Kwp => false,
        }
    }
}

names!(WrapScheme {
    CmsAes256Gcm => "CMS-AES-256-GCM",
    RsaOaepSha256 => "RSA-OAEP-SHA256",
    RsaAesKeyWrapSha256 => "RSA-AES-KEY-WRAP-SHA256",
    Aes128Kw => "AES-128-KW",
    Aes256Kw => "AES-256-KW",
    Aes128Kwp => "AES-128-KWP",
    Aes256Kwp => "AES-256-KWP",
});

/// Bytes in a container, the scheme that produced them, and what that
/// operation actually did.
///
/// The three are constructed together and read together: a scheme that does not
/// admit the description would label the bytes with something the bytes
/// contradict.
///
/// Private, because a container on its own says nothing about what is inside
/// it. [`WrappedKey`] and [`EncryptedData`] are the two public forms, and the
/// difference between them is the claim their step made, not the bytes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "ContainerRepr")]
struct Container {
    scheme: WrapScheme,
    description: WrapDescription,
    data: Vec<u8>,
}

/// Deserialization shape for [`Container`], re-checked on the way in.
#[derive(Deserialize)]
struct ContainerRepr {
    scheme: WrapScheme,
    description: WrapDescription,
    data: Vec<u8>,
}

impl TryFrom<ContainerRepr> for Container {
    type Error = IncoherentContainer;

    fn try_from(repr: ContainerRepr) -> Result<Self, Self::Error> {
        Container::new(repr.scheme, repr.description, repr.data)
    }
}

impl Container {
    fn new(
        scheme: WrapScheme,
        description: WrapDescription,
        data: Vec<u8>,
    ) -> Result<Self, IncoherentContainer> {
        if scheme.permits(&description) {
            Ok(Self {
                scheme,
                description,
                data,
            })
        } else {
            Err(IncoherentContainer {
                scheme,
                description,
            })
        }
    }
}

/// A container was labelled with a scheme its own description contradicts.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("scheme {scheme} does not admit this container: {description:?}")]
pub struct IncoherentContainer {
    /// The scheme the bytes were labelled with.
    pub scheme: WrapScheme,
    /// What the artifact says was done.
    pub description: WrapDescription,
}

/// CMS bytes could not be taken as a container.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FromCmsError {
    /// The bytes are not a CMS enveloped structure Rite reads.
    #[error(transparent)]
    Unreadable(#[from] crate::cms::CmsReadError),
    /// The structure names algorithms the CMS scheme does not admit.
    #[error(
        "a CMS container that {} does not admit: it names {}",
        .0.scheme,
        serde_json::to_string(&.0.description)
            .unwrap_or_else(|_| "an unreadable description".to_string())
    )]
    Incoherent(#[from] IncoherentContainer),
}

/// Give a container newtype the three accessors and the checking constructor.
///
/// Both forms answer the same three questions about their bytes. What they do
/// not share is which steps accept them, which is the whole reason there are
/// two types rather than one.
macro_rules! container_newtype {
    ($name:ident, $what:literal) => {
        impl $name {
            #[doc = concat!("Pair ", $what, " with the scheme and the description of what was done.")]
            ///
            /// # Errors
            ///
            /// Returns [`IncoherentContainer`] if the scheme does not admit the
            /// description.
            pub fn new(
                scheme: WrapScheme,
                description: WrapDescription,
                data: Vec<u8>,
            ) -> Result<Self, IncoherentContainer> {
                Container::new(scheme, description, data).map(Self)
            }

            #[doc = concat!("Read ", $what, " from CMS bytes, described from the bytes themselves.")]
            ///
            /// The description is read back from the DER rather than restated by
            /// whoever wrote it, so it cannot disagree with the bytes.
            ///
            /// # Errors
            ///
            /// Returns [`FromCmsError`] if the bytes are not a CMS enveloped
            /// structure, or name algorithms the CMS scheme does not admit.
            pub fn from_cms(data: Vec<u8>) -> Result<Self, FromCmsError> {
                let facts = crate::cms::describe(&data)?;
                Ok(Self::new(WrapScheme::CmsAes256Gcm, facts.description, data)?)
            }

            #[doc = concat!("The scheme ", $what, " went into.")]
            #[must_use]
            pub fn scheme(&self) -> WrapScheme {
                self.0.scheme
            }

            /// What the operation did, read back from the artifact.
            #[must_use]
            pub fn description(&self) -> &WrapDescription {
                &self.0.description
            }

            /// The container's bytes.
            #[must_use]
            pub fn data(&self) -> &[u8] {
                &self.0.data
            }
        }
    };
}

/// A key wrapped for transport.
///
/// Carries a custody claim: this key left a backend under protection. That is
/// what separates it from [`EncryptedData`], which holds the same shape of
/// bytes and claims nothing about custody.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct WrappedKey(Container);

container_newtype!(WrappedKey, "a wrapped key");

impl WrappedKey {
    /// Read a file declared to hold a key wrapped with `scheme`.
    ///
    /// The declaration is checked as far as the bytes allow. A container is
    /// read and describes itself. The output of a raw mechanism has only its
    /// length to check, so a wrong declaration shows at the unwrap.
    ///
    /// # Errors
    ///
    /// Returns [`FromFileError`] if the bytes cannot be what `scheme` writes.
    pub fn from_file(scheme: WrapScheme, data: Vec<u8>) -> Result<Self, FromFileError> {
        let Some(description) = scheme.fixed_description() else {
            return Ok(Self::from_cms(data)?);
        };
        if crate::cms::describe(&data).is_ok() {
            return Err(FromFileError::Container { scheme });
        }
        if !scheme.admits_output_length(data.len()) {
            return Err(FromFileError::Length {
                scheme,
                length: data.len(),
            });
        }
        Ok(Self::new(scheme, description, data).map_err(FromCmsError::from)?)
    }
}

/// A file is not what the scheme declared for it writes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FromFileError {
    /// The scheme writes a CMS container, and the file is not one Rite reads.
    #[error(transparent)]
    Cms(#[from] FromCmsError),
    /// The scheme writes raw bytes, and the file is a container.
    #[error("the file is a CMS container, not the raw output of {scheme}")]
    Container {
        /// The scheme declared.
        scheme: WrapScheme,
    },
    /// The scheme writes no output of this length.
    #[error("{scheme} does not write an output of {length} bytes")]
    Length {
        /// The scheme declared.
        scheme: WrapScheme,
        /// The length of the file.
        length: usize,
    },
}

/// Encrypted content.
///
/// A distinct type from [`WrappedKey`] deliberately. The bytes of a container
/// are the same whether the content was a key or a document; what differs is
/// the claim the ceremony made about it, so a document that reached the
/// artifact store cannot be handed to a step that installs keys.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EncryptedData(Container);

container_newtype!(EncryptedData, "encrypted content");

/// A content-encryption key in the two forms envelope encryption needs.
///
/// The plaintext is for the caller to encrypt with and drop. The wrapped copy
/// is what the container carries, and only the key-encryption key that produced
/// it opens that again.
///
/// This is what every key-protection device offers instead of a cipher: AWS KMS
/// calls it `GenerateDataKey`, PKCS#11 reaches it with `C_GenerateKey` followed
/// by `C_WrapKey`. The content never crosses the boundary, so a device that
/// protects a key it will not export does not also have to be fast enough to
/// encrypt a file.
pub struct DataKey {
    plaintext: zeroize::Zeroizing<Vec<u8>>,
    wrapped: Vec<u8>,
    protection: KeyProtection,
}

/// How a data key was protected, in terms a container can record.
///
/// A container names the key-encryption algorithm in its own structure, so the
/// caller has to know which one the backend used. Asking the backend is the only
/// way: the protected bytes say nothing about themselves, and what a device does
/// to protect a key is a property of that device rather than of the request.
///
/// Every key-protection API in the field takes this as a parameter on the way
/// back: Azure Key Vault's `unwrapKey` requires `alg`, PKCS#11's `C_UnwrapKey`
/// requires a mechanism, and AWS KMS `Decrypt` requires `EncryptionAlgorithm`
/// for an asymmetric key. A pair of methods without it only works where one
/// implementation is both ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum KeyProtection {
    /// RFC 3394 AES Key Wrap under a symmetric KEK.
    ///
    /// What a CMS `KEKRecipientInfo` names as `id-aes128-wrap` or
    /// `id-aes256-wrap`, PKCS#11 as `CKM_AES_KEY_WRAP`, and Azure as `A256KW`.
    AesKeyWrap,
    /// RSAES-OAEP with SHA-256, under a public key.
    ///
    /// Azure `RSA-OAEP-256`, PKCS#11 `CKM_RSA_PKCS_OAEP`, AWS
    /// `RSAES_OAEP_SHA_256`.
    RsaOaepSha256,
    /// The provider's own envelope, which names no algorithm and follows no
    /// published format.
    ///
    /// AWS KMS is the case to design for. `GenerateDataKey` returns a
    /// `CiphertextBlob` of up to 6144 bytes for a 32-byte data key, carrying the
    /// key ARN and the encryption context beside the key, and the response names
    /// no algorithm at all. Only `Decrypt` against the same service opens it.
    ///
    /// A standard container cannot carry one. A CMS `KEKRecipientInfo` has to
    /// declare a key-encryption algorithm, and declaring `id-aes256-wrap` over
    /// a blob that is not an AES key wrap would produce an artifact whose own
    /// structure lies about it, which no reader could open and `rite verify`
    /// would report as checked. A step that assembles a container refuses this
    /// by name instead.
    ProviderDefined,
}

impl fmt::Display for KeyProtection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyProtection::AesKeyWrap => write!(f, "AES-KW"),
            KeyProtection::RsaOaepSha256 => write!(f, "RSA-OAEP-SHA256"),
            KeyProtection::ProviderDefined => write!(f, "a provider-defined envelope"),
        }
    }
}

impl KeyProtection {
    /// Whether a standard container can record this protection and a standard
    /// reader can therefore open the result.
    ///
    /// Matched exhaustively on purpose: a protection added without answering
    /// this would otherwise default into being written into a container that
    /// cannot describe it.
    #[must_use]
    pub fn is_nameable_in_a_container(self) -> bool {
        match self {
            KeyProtection::AesKeyWrap | KeyProtection::RsaOaepSha256 => true,
            KeyProtection::ProviderDefined => false,
        }
    }
}

impl std::fmt::Debug for DataKey {
    /// Names the shape and never the key. A data key is a secret with a short
    /// life, and a debug print is the way such a thing ends up in a log.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DataKey")
            .field("plaintext", &format_args!("{} bytes", self.plaintext.len()))
            .field("wrapped", &format_args!("{} bytes", self.wrapped.len()))
            .field("protection", &self.protection)
            .finish()
    }
}

impl DataKey {
    /// Pair a fresh data key with the copy its protector can open, and with
    /// what protected it.
    #[must_use]
    pub fn new(
        plaintext: zeroize::Zeroizing<Vec<u8>>,
        wrapped: Vec<u8>,
        protection: KeyProtection,
    ) -> Self {
        Self {
            plaintext,
            wrapped,
            protection,
        }
    }

    /// The key itself, to encrypt content with.
    #[must_use]
    pub fn plaintext(&self) -> &[u8] {
        &self.plaintext
    }

    /// The same key, protected. This is what goes into the container.
    #[must_use]
    pub fn wrapped(&self) -> &[u8] {
        &self.wrapped
    }

    /// What protected it, which is what a container has to declare and what
    /// opening it again needs.
    #[must_use]
    pub fn protection(&self) -> KeyProtection {
        self.protection
    }
}

/// The value of a symmetric key returned by a backend, with the check value
/// computed over that value.
///
/// Computing the check value over the returned bytes lets the caller check
/// that they are the key it named before using them.
pub struct SecretKeyValue {
    value: zeroize::Zeroizing<Vec<u8>>,
    check_value: KeyCheckValue,
}

impl SecretKeyValue {
    /// Pair a key's value with its check value.
    #[must_use]
    pub fn new(value: zeroize::Zeroizing<Vec<u8>>, check_value: KeyCheckValue) -> Self {
        Self { value, check_value }
    }

    /// The key's value.
    #[must_use]
    pub fn value(&self) -> &[u8] {
        &self.value
    }

    /// The check value of [`value`](Self::value).
    #[must_use]
    pub fn check_value(&self) -> &KeyCheckValue {
        &self.check_value
    }
}

/// A `Debug` representation that shows the check value but not the key's value.
impl std::fmt::Debug for SecretKeyValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretKeyValue({})", self.check_value)
    }
}

/// The secret a key agreement produces: Z in NIST SP 800-56A, input to a
/// key-derivation function and never a key on its own.
///
/// The bytes are available only through [`kdf_input`](Self::kdf_input), for
/// use as input to the KDF specified by the protocol.
///
/// The secret is wiped when dropped, cannot be cloned, and its `Debug` output
/// shows only its length.
pub struct AgreedSecret(zeroize::Zeroizing<Vec<u8>>);

impl AgreedSecret {
    /// Take the bytes a key agreement produced.
    #[must_use]
    pub fn new(bytes: zeroize::Zeroizing<Vec<u8>>) -> Self {
        Self(bytes)
    }

    /// The bytes, for the KDF the container format names.
    #[must_use]
    pub fn kdf_input(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for AgreedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AgreedSecret({} bytes)", self.0.len())
    }
}

/// Device information for platform attestation.
///
/// Collected from the system running the ceremony. Machine IDs are hashed
/// (SHA-256) for privacy before inclusion in evidence.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceInfo {
    /// System hostname.
    pub hostname: String,
    /// Hashed machine ID (SHA-256, format: "sha256:hexhash").
    /// None if machine ID not available on this platform.
    pub machine_id: Option<String>,
    /// CPU model string.
    pub cpu_model: Option<String>,
    /// Operating system name.
    pub os_name: Option<String>,
    /// Operating system version.
    pub os_version: Option<String>,
    /// Kernel version.
    pub kernel_version: Option<String>,
}

/// PIV key slot identifiers.
///
/// Defined by NIST SP 800-73-5 Part 1, Table 4b ("PIV Card Application Card
/// Command Interface: Key References"). These slot assignments are fixed by
/// the standard and MUST NOT be changed.
///
/// # Standard references
/// - NIST SP 800-73-5 Part 1, §3.1.2: Key References
/// - NIST SP 800-73-5 Part 2, §3.2: GENERAL AUTHENTICATE
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PivSlot {
    /// Slot 9A: PIV Authentication Key.
    /// Used for card/cardholder authentication (e.g. system login).
    /// PIN required once per session.
    /// [NIST SP 800-73-5 Part 1, §3.1.2]
    Authentication,

    /// Slot 9C: Digital Signature Key.
    /// Used for document/code signing. PIN required before EVERY
    /// private key operation ("PIN Always" access rule).
    /// Data to be signed is hashed off-card.
    /// [NIST SP 800-73-5 Part 1, §3.1.2; Part 2, §3.2.4]
    Signature,

    /// Slot 9D: Key Management Key.
    /// Used for key establishment (encryption/decryption).
    /// PIN required once per session.
    /// [NIST SP 800-73-5 Part 1, §3.1.2]
    KeyManagement,

    /// Slot 9E: Card Authentication Key.
    /// Used for physical access (e.g. PIV-enabled door locks).
    /// NO PIN required for private key operations.
    /// [NIST SP 800-73-5 Part 1, §3.1.2]
    CardAuthentication,

    /// Retired Key Management Key slot.
    ///
    /// Holds a previously used Key Management key for decrypting historical
    /// documents. The inner value is an index in `0..=19`, where 0 corresponds
    /// to PIV key reference 0x82 and 19 corresponds to 0x95.
    ///
    /// Construct with [`PivSlot::retired`] to enforce the valid range.
    /// [NIST SP 800-73-5 Part 1, §3.1.2]
    Retired(u8),
}

impl PivSlot {
    /// PIV key reference of retired slot index 0; SP 800-73-5 gives the
    /// retired slots `0x82..=0x95`.
    pub const RETIRED_KEY_REF_MIN: u8 = 0x82;

    /// Read a slot as a key id or a step names it: `9a`, `9c`, `9d`, `9e`, or
    /// a retired slot by its key reference in hex, `82` to `95`, optionally
    /// after `piv:`. `None` for anything else.
    #[must_use]
    pub fn from_hint(hint: &str) -> Option<Self> {
        match hint.strip_prefix("piv:").unwrap_or(hint) {
            "9a" => Some(PivSlot::Authentication),
            "9c" => Some(PivSlot::Signature),
            "9d" => Some(PivSlot::KeyManagement),
            "9e" => Some(PivSlot::CardAuthentication),
            // Two hex digits, as the reference is written: `from_str_radix`
            // alone also reads `082` and `+82`.
            other if other.len() == 2 && other.bytes().all(|b| b.is_ascii_hexdigit()) => {
                let key_ref = u8::from_str_radix(other, 16).ok()?;
                PivSlot::retired(key_ref.checked_sub(Self::RETIRED_KEY_REF_MIN)?)
            }
            _ => None,
        }
    }

    /// The PIN policy SP 800-73 gives the slot, which a card applies unless
    /// the key was provisioned with another.
    #[must_use]
    pub const fn default_pin_policy(self) -> PivPinPolicy {
        match self {
            PivSlot::Signature => PivPinPolicy::Always,
            PivSlot::CardAuthentication => PivPinPolicy::Never,
            PivSlot::Authentication | PivSlot::KeyManagement | PivSlot::Retired(_) => {
                PivPinPolicy::Once
            }
        }
    }

    /// The slot's PIV key reference, the byte a hint names in hex: `0x9c`
    /// for 9C, `0x82` for the first retired slot.
    #[must_use]
    pub const fn key_reference(self) -> u8 {
        match self {
            PivSlot::Authentication => 0x9a,
            PivSlot::Signature => 0x9c,
            PivSlot::KeyManagement => 0x9d,
            PivSlot::CardAuthentication => 0x9e,
            // `retired` keeps the index at 19 or below.
            PivSlot::Retired(index) => Self::RETIRED_KEY_REF_MIN.saturating_add(index),
        }
    }

    /// Create a retired key management slot from an index in `0..=19`.
    ///
    /// Returns `None` if `index` is out of the valid range.
    /// The 20 retired slots correspond to PIV key references 0x82–0x95.
    pub fn retired(index: u8) -> Option<Self> {
        (index <= 19).then_some(Self::Retired(index))
    }
}

/// Unified certificate addressing across backend types.
///
/// PIV addresses certs by slot. PKCS#11 addresses cert objects by `CKA_LABEL` or `CKA_ID`.
/// Both are "find me the cert for this key"; the addressing differs by backend type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum CertRef {
    /// PIV slot identifier (`PivBackend` and `YubikeyBackend`).
    PivSlot(PivSlot),
    /// Human-readable label string (PKCS#11 `CKA_LABEL`, or software backend).
    Label(String),
    /// Raw binary identifier (PKCS#11 `CKA_ID`, typically SHA-1 of public key).
    RawId(Vec<u8>),
}

/// PIN access policy for PIV private key operations.
///
/// Standard PIV defines fixed PIN policies per slot (see `PivSlot` docs).
/// `YubiKey` extends this with per-key configurable policies.
///
/// # Standard references
/// - NIST SP 800-73-5 Part 2, §3.2: access rules per key reference
/// - Yubico PIV documentation: configurable PIN policies (vendor extension)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PivPinPolicy {
    /// Use the slot's default policy per NIST SP 800-73.
    Default,
    /// No PIN required (vendor extension, not standard PIV).
    Never,
    /// PIN verified once per session.
    Once,
    /// PIN verified before every private key operation ("PIN Always").
    Always,
}

/// Physical touch policy for private key operations.
///
/// This is a vendor extension (Yubico), not part of the NIST PIV standard.
/// Standard PIV cards do not have a touch sensor concept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PivTouchPolicy {
    /// Use the slot's default touch policy.
    Default,
    /// No touch required.
    Never,
    /// Touch required for every operation.
    Always,
    /// Touch cached for 15 seconds (Yubico-specific).
    Cached,
}

impl PivPinPolicy {
    /// The byte a `YubiKey` attestation states this policy as: Yubico codes
    /// the slot's default 0, which a device resolves before stating it.
    #[must_use]
    pub const fn attestation_code(self) -> u8 {
        match self {
            Self::Never => 1,
            Self::Once => 2,
            Self::Always => 3,
            Self::Default => 0,
        }
    }

    /// The policy a `YubiKey` attestation states as `code`, if Rite models it.
    #[must_use]
    pub const fn from_attestation_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Never),
            2 => Some(Self::Once),
            3 => Some(Self::Always),
            0 => Some(Self::Default),
            _ => None,
        }
    }
}

impl PivTouchPolicy {
    /// The byte a `YubiKey` attestation states this policy as: Yubico codes
    /// the slot's default 0, which a device resolves before stating it.
    #[must_use]
    pub const fn attestation_code(self) -> u8 {
        match self {
            Self::Never => 1,
            Self::Always => 2,
            Self::Cached => 3,
            Self::Default => 0,
        }
    }

    /// The policy a `YubiKey` attestation states as `code`, if Rite models it.
    #[must_use]
    pub const fn from_attestation_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Never),
            2 => Some(Self::Always),
            3 => Some(Self::Cached),
            0 => Some(Self::Default),
            _ => None,
        }
    }
}

/// Metadata about a populated PIV slot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PivSlotInfo {
    /// The PIV slot identifier.
    pub slot: PivSlot,
    /// Key algorithm in this slot (if known).
    pub algorithm: Option<KeyAlgorithm>,
    /// Whether a certificate is stored in this slot.
    /// PIV associates one X.509 certificate with each key slot.
    /// [NIST SP 800-73-5 Part 1, §3.2]
    pub has_certificate: bool,
    /// Origin of the key in this slot.
    pub origin: PivKeyOrigin,
}

/// Origin of a key in a PIV slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PivKeyOrigin {
    /// Key was generated on the device (GENERATE ASYMMETRIC KEY PAIR command).
    /// [NIST SP 800-73-5 Part 2, §3.1]
    Generated,
    /// Key was imported from external material.
    Imported,
    /// Origin unknown (card doesn't report this information).
    Unknown,
}

/// Device identity information for a PIV-compatible smart card.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PivDeviceInfo {
    /// Device serial number (vendor-specific, not standardized by NIST).
    pub serial: Option<String>,
    /// Firmware version string.
    pub firmware_version: Option<String>,
    /// Form factor description (e.g. "USB-A", "USB-C", "NFC").
    pub form_factor: Option<String>,
}

/// `YubiKey`-specific slot metadata (vendor extension, not NIST PIV).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YubikeySlotMetadata {
    /// PIN policy configured for this slot.
    pub pin_policy: PivPinPolicy,
    /// Touch policy configured for this slot.
    pub touch_policy: PivTouchPolicy,
    /// Origin of the key in this slot.
    pub origin: PivKeyOrigin,
    /// Public key, if the slot reports one.
    pub public_key: Option<PublicKeyDer>,
}

/// Where a `YubiKey`'s management key comes from when a step authenticates
/// with it.
#[derive(Clone, Copy)]
pub enum ManagementKey<'a> {
    /// The vendor's default value, in the algorithm the card reports.
    FactoryDefault,
    /// Stored on the card and released by the PIN, which the session has
    /// verified.
    Protected,
    /// A value held outside the card, in the algorithm the card reports.
    Value(&'a [u8]),
}

/// Never shows a held value.
impl std::fmt::Debug for ManagementKey<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ManagementKey::FactoryDefault => f.write_str("FactoryDefault"),
            ManagementKey::Protected => f.write_str("Protected"),
            ManagementKey::Value(_) => f.write_str("Value(..)"),
        }
    }
}

/// The algorithm of a PIV management key: the four SP 800-78 allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ManagementKeyAlgorithm {
    /// Triple DES, the default before `YubiKey` firmware 5.7.
    #[serde(rename = "3des")]
    TripleDes,
    /// AES-128.
    #[serde(rename = "aes128")]
    Aes128,
    /// AES-192, the default from `YubiKey` firmware 5.7.
    #[serde(rename = "aes192")]
    Aes192,
    /// AES-256.
    #[serde(rename = "aes256")]
    Aes256,
}

impl ManagementKeyAlgorithm {
    /// The length of a key in this algorithm, in bytes.
    #[must_use]
    pub const fn key_length(self) -> usize {
        match self {
            ManagementKeyAlgorithm::Aes128 => 16,
            ManagementKeyAlgorithm::TripleDes | ManagementKeyAlgorithm::Aes192 => 24,
            ManagementKeyAlgorithm::Aes256 => 32,
        }
    }
}

/// Whether a card's PIN and PUK are still the factory values, where the card
/// reports it (`YubiKey` firmware 5.3 and later).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinDefaults {
    /// Whether the PIN is the factory value.
    pub pin: Option<bool>,
    /// Whether the PUK is the factory value.
    pub puk: Option<bool>,
}

/// What a device says of its user credential before one is presented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoginState {
    /// The lengths of PIN the device accepts, or `None` when it reports none.
    pub pin_length: Option<PinLengthBounds>,
    /// How many wrong entries the device still accepts.
    pub tries: TriesLeft,
    /// Whether the device wants the credential changed before it is used
    /// (PKCS#11 `CKF_USER_PIN_TO_BE_CHANGED`).
    pub must_change: bool,
}

impl LoginState {
    /// A PIV card's PIN: 6 to 8 bytes, as SP 800-73 gives it, with the
    /// tries left the card counts.
    #[must_use]
    pub fn piv(retries: u32) -> Self {
        Self {
            pin_length: PinLengthBounds::new(6, 8),
            tries: TriesLeft::Exactly(retries),
            must_change: false,
        }
    }
}

/// How many wrong entries a device still accepts before it locks the
/// credential, as far as the device says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriesLeft {
    /// The device counts them. A PIV card does. A PKCS#11 token's
    /// `CKF_USER_PIN_FINAL_TRY` is one.
    Exactly(u32),
    /// A wrong entry was made since the last login, and the device does not
    /// say how many remain (PKCS#11 `CKF_USER_PIN_COUNT_LOW`).
    Low,
    /// The device says nothing.
    Unknown,
}

/// Which of a device's logins a credential opens, on a device that has more
/// than one: PKCS#11 `CKU_USER` and `CKU_SO`.
///
/// What each login may do is the device's rule. The PKCS#11 specification
/// gives the security officer the token's administration and keeps private
/// objects from it; some HSMs have it generate and delete keys too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub enum LoginType {
    /// The device's user, who uses its keys (`CKU_USER`).
    #[default]
    User,
    /// The security officer (`CKU_SO`).
    SecurityOfficer,
}

names!(LoginType {
    User => "user",
    SecurityOfficer => "so",
});

impl LoginType {
    /// Refuses any login but the user's, for a device that has only that
    /// one, such as a PIV card.
    ///
    /// # Errors
    ///
    /// [`BackendError::UnsupportedOperation`](crate::BackendError::UnsupportedOperation)
    /// for any other login type.
    pub fn only_user(self) -> Result<(), crate::BackendError> {
        match self {
            LoginType::User => Ok(()),
            LoginType::SecurityOfficer => Err(crate::BackendError::UnsupportedOperation(
                "this device has no security officer login".to_string(),
            )),
        }
    }
}

/// How a credential reaches the device.
#[derive(Clone, Copy)]
pub enum Presented<'a> {
    /// A secret the host passes to the device: a PIN, a passphrase.
    Secret(&'a [u8]),
    /// The device takes the credential on its own path, and the host sees
    /// nothing: a PIN pad, a PED key (PKCS#11
    /// `CKF_PROTECTED_AUTHENTICATION_PATH`).
    OnDevice,
}

impl<'a> Presented<'a> {
    /// The secret, for a device that takes its credential only from the
    /// host, such as a PIV card.
    ///
    /// # Errors
    ///
    /// [`BackendError::UnsupportedOperation`](crate::BackendError::UnsupportedOperation)
    /// for a credential presented on the device.
    pub fn secret(self) -> Result<&'a [u8], crate::BackendError> {
        match self {
            Presented::Secret(secret) => Ok(secret),
            Presented::OnDevice => Err(crate::BackendError::UnsupportedOperation(
                "this device takes its credential from the host, not on a PIN pad of its own"
                    .to_string(),
            )),
        }
    }
}

// A PIN never reaches a log.
impl fmt::Debug for Presented<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Presented::Secret(_) => f.write_str("Secret(..)"),
            Presented::OnDevice => f.write_str("OnDevice"),
        }
    }
}

/// What a device reports once a login succeeds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoginReport {
    /// Who the device says is logged in, when it names someone beyond the
    /// credential: a cloud principal. A PIV card and a PKCS#11 token have
    /// one user and name none.
    pub principal: Option<String>,
}

/// What a card reports about its management key once a step authenticated
/// with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementSession {
    /// The key's algorithm.
    pub algorithm: ManagementKeyAlgorithm,
    /// Whether the key is still the factory default, where the card reports
    /// it (`YubiKey` firmware 5.3 and later).
    pub is_default: Option<bool>,
}

bitflags::bitflags! {
    /// PKCS#11 token capability flags. Maps to the `CKF_*` constants in the PKCS#11 standard.
    ///
    /// PKCS#11 reports the state of the user PIN as these flags, not as a
    /// count of tries left.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct Pkcs11TokenFlags: u16 {
        /// Token requires login before cryptographic operations (`CKF_LOGIN_REQUIRED`).
        const LOGIN_REQUIRED      = 0b0000_0000_0001;
        /// User PIN has been initialized: `C_InitPIN` has been called (`CKF_USER_PIN_INITIALIZED`).
        const USER_PIN_INITIALIZED = 0b0000_0000_0010;
        /// Token has been initialized: `C_InitToken` has been called (`CKF_TOKEN_INITIALIZED`).
        const TOKEN_INITIALIZED   = 0b0000_0000_0100;
        /// Token is write-protected (`CKF_WRITE_PROTECTED`).
        const WRITE_PROTECTED     = 0b0000_0000_1000;
        /// A wrong user PIN has been entered since the last successful login
        /// (`CKF_USER_PIN_COUNT_LOW`).
        const USER_PIN_COUNT_LOW  = 0b0000_0001_0000;
        /// One more wrong user PIN locks it (`CKF_USER_PIN_FINAL_TRY`).
        const USER_PIN_FINAL_TRY  = 0b0000_0010_0000;
        /// The user PIN is locked (`CKF_USER_PIN_LOCKED`).
        const USER_PIN_LOCKED     = 0b0000_0100_0000;
        /// The user PIN must be changed before it is used
        /// (`CKF_USER_PIN_TO_BE_CHANGED`).
        const USER_PIN_TO_BE_CHANGED = 0b0000_1000_0000;
        /// A wrong security officer PIN has been entered since the SO's last
        /// successful login (`CKF_SO_PIN_COUNT_LOW`).
        const SO_PIN_COUNT_LOW    = 0b0001_0000_0000;
        /// One more wrong security officer PIN locks it
        /// (`CKF_SO_PIN_FINAL_TRY`).
        const SO_PIN_FINAL_TRY    = 0b0010_0000_0000;
        /// The security officer PIN is locked (`CKF_SO_PIN_LOCKED`).
        const SO_PIN_LOCKED       = 0b0100_0000_0000;
        /// The security officer PIN must be changed before it is used
        /// (`CKF_SO_PIN_TO_BE_CHANGED`).
        const SO_PIN_TO_BE_CHANGED = 0b1000_0000_0000;
        /// The token takes its PIN on its own path, a PIN pad or a PED, and
        /// not from the host (`CKF_PROTECTED_AUTHENTICATION_PATH`).
        const PROTECTED_AUTHENTICATION_PATH = 0b0001_0000_0000_0000;
    }
}

/// The lengths of PIN a device accepts, in bytes, both ends included.
///
/// Checked before a PIN is sent, so a typing slip costs a retype rather than
/// one of the device's tries. A PKCS#11 token reports its own bounds
/// (`ulMinPinLen`, `ulMaxPinLen`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "PinLengthFields", into = "PinLengthFields")]
pub struct PinLengthBounds {
    min: usize,
    max: usize,
}

impl PinLengthBounds {
    /// Bounds from `min` to `max` bytes, or `None` when `min` exceeds `max`
    /// or `max` is zero. Neither is a range a device can mean: a token with
    /// a PIN pad of its own may report zero for both, since no PIN passes
    /// through the host.
    #[must_use]
    pub fn new(min: usize, max: usize) -> Option<Self> {
        (min <= max && max > 0).then_some(Self { min, max })
    }

    /// The shortest PIN accepted, in bytes.
    #[must_use]
    pub fn min(self) -> usize {
        self.min
    }

    /// The longest PIN accepted, in bytes.
    #[must_use]
    pub fn max(self) -> usize {
        self.max
    }

    /// Whether a PIN of `length` bytes is within the bounds.
    #[must_use]
    pub fn contains(self, length: usize) -> bool {
        (self.min..=self.max).contains(&length)
    }
}

/// The serialized form of [`PinLengthBounds`], checked on the way in.
#[derive(Serialize, Deserialize)]
struct PinLengthFields {
    min: usize,
    max: usize,
}

impl TryFrom<PinLengthFields> for PinLengthBounds {
    type Error = String;

    fn try_from(fields: PinLengthFields) -> Result<Self, Self::Error> {
        Self::new(fields.min, fields.max).ok_or_else(|| {
            format!(
                "a PIN length range runs from {} to {} bytes, which is empty or backwards",
                fields.min, fields.max
            )
        })
    }
}

impl From<PinLengthBounds> for PinLengthFields {
    fn from(bounds: PinLengthBounds) -> Self {
        Self {
            min: bounds.min,
            max: bounds.max,
        }
    }
}

/// PKCS#11 token information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pkcs11TokenInfo {
    /// Token label (padded to 32 bytes in PKCS#11, trimmed here).
    pub label: String,
    /// Manufacturer ID.
    pub manufacturer: String,
    /// Token model.
    pub model: String,
    /// Token serial number.
    pub serial: String,
    /// Firmware version string.
    pub firmware_version: String,
    /// Token capability flags, and the state of the user PIN.
    pub flags: Pkcs11TokenFlags,
    /// The user PIN lengths the token accepts, or `None` when it reports
    /// none that make sense.
    pub pin_length: Option<PinLengthBounds>,
}

/// Opaque PKCS#11 mechanism identifier.
///
/// An enum would be incomplete (hundreds of `CKM_*` values, plus vendor extensions).
/// The specification's name, such as `"CKM_RSA_PKCS_KEY_PAIR_GEN"`, or the value
/// in hex for a mechanism it does not name, such as `"0x80000001"` for a vendor's.
/// Used only for capability checking ("does this token support X?"), not dispatch.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Pkcs11Mechanism(String);

impl Pkcs11Mechanism {
    /// Create a new `Pkcs11Mechanism` from a `CKM_*` name string.
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    /// Return the mechanism name as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Pkcs11Mechanism {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// TPM (Trusted Platform Module) information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TpmInfo {
    /// TPM specification version (e.g., "2.0").
    pub version: String,
    /// TPM manufacturer identifier.
    pub manufacturer: String,
    /// Firmware version (if available).
    pub firmware_version: Option<String>,
}

/// PCR (Platform Configuration Register) value.
///
/// The `value` field encodes both the algorithm and the hash in the format
/// `"algorithm:hexhash"` (e.g., `"sha256:abc123..."`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PcrValue {
    /// PCR index (0-23 typically).
    pub index: u8,
    /// PCR value in the format `"algorithm:hexhash"` (e.g., `"sha256:abc123..."`).
    pub value: String,
}

/// The implementation a `backends:` entry names.
///
/// Closed: the language knows every provider a ceremony can name, so a
/// misspelt name is a definition error rather than a failure at the first
/// step that uses the backend. Whether this build carries one is a
/// separate, build-relative question, asked before a run starts.
///
/// Not `non_exhaustive`: the factory that creates backends matches every
/// provider, so a new one fails to compile until it is wired in there.
///
/// ```
/// use rite_sdk::Provider;
///
/// assert_eq!("yubikey".parse::<Provider>(), Ok(Provider::Yubikey));
/// assert!("opensl".parse::<Provider>().is_err());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub enum Provider {
    /// Software keys from a seed, for tests and dry runs.
    Mock,
    /// Software keys held by OpenSSL.
    Openssl,
    /// A smart card's PIV application, over PC/SC.
    Piv,
    /// A YubiKey: its PIV application and the device's own management.
    Yubikey,
    /// A token behind a PKCS#11 module the operator names at run time: an
    /// HSM, a smart card, or a software token such as `SoftHSM`.
    Pkcs11,
}

names!(Provider {
    Mock => "mock",
    Openssl => "openssl",
    Piv => "piv",
    Yubikey => "yubikey",
    Pkcs11 => "pkcs11",
});

impl Provider {
    /// Whether the device behind it locks its keys behind a user PIN: a PIV
    /// card, a PKCS#11 token.
    ///
    /// The mock answers PIN prompts so a rehearsal can walk a PIN step, but
    /// locks nothing.
    #[must_use]
    pub const fn takes_pin(self) -> bool {
        matches!(self, Provider::Piv | Provider::Yubikey | Provider::Pkcs11)
    }

    /// Whether the backend can delete a key it holds.
    ///
    /// Standard PIV has no command for it: a slot is overwritten, or the
    /// whole application reset. YubiKey firmware 5.7 adds one, which the
    /// `yubikey` backend does not use. A PKCS#11 token destroys the key
    /// pair. The mock deletes, so a rehearsal walks the step.
    #[must_use]
    pub const fn deletes_keys(self) -> bool {
        matches!(self, Provider::Openssl | Provider::Pkcs11 | Provider::Mock)
    }

    /// Whether the backend can import a key from its bytes.
    ///
    /// The PIV and YubiKey backends do not implement it. A PKCS#11 token
    /// takes AES keys only: see
    /// [`imports_private_keys`](Self::imports_private_keys). The mock imports,
    /// so a rehearsal walks the step.
    #[must_use]
    pub const fn imports_keys(self) -> bool {
        matches!(self, Provider::Openssl | Provider::Pkcs11 | Provider::Mock)
    }

    /// Whether the backend can import a private key from its bytes, and not
    /// only a symmetric one.
    #[must_use]
    pub const fn imports_private_keys(self) -> bool {
        matches!(self, Provider::Openssl | Provider::Mock)
    }

    /// Whether the backend can hold a symmetric key before the ceremony. A
    /// PIV slot holds key pairs only, and OpenSSL's keys last as long as the
    /// run. The mock stands in for a token's key, so a rehearsal walks the
    /// step.
    #[must_use]
    pub const fn holds_symmetric_keys(self) -> bool {
        matches!(self, Provider::Pkcs11 | Provider::Mock)
    }

    /// Whether the device itself does the wrapping, on a key it never lets
    /// out in the clear.
    ///
    /// Such a device runs a mechanism, not a container format, so the
    /// self-describing schemes are not for it. It is also told what type of
    /// key it unwraps, which the wrapped bytes do not say.
    #[must_use]
    pub const fn wraps_on_device(self) -> bool {
        matches!(self, Provider::Pkcs11)
    }

    /// Whether a key generated on the device goes into a slot the ceremony
    /// picks: a PIV slot, a fixed place whose number decides what the key
    /// may do. The mock takes one, so a rehearsal walks the step.
    #[must_use]
    pub const fn takes_slot(self) -> bool {
        matches!(self, Provider::Piv | Provider::Yubikey | Provider::Mock)
    }

    /// Whether a key generated on the device needs a slot from the ceremony.
    /// A slot decides what its key may do, so the ceremony picks it.
    ///
    /// A `piv` backend does not generate keys, so it asks for none.
    #[must_use]
    pub const fn needs_slot(self) -> bool {
        matches!(self, Provider::Yubikey)
    }

    /// Whether the device keeps a name the ceremony gives a key, and finds
    /// the key by it later: a PKCS#11 token's `CKA_LABEL`. The mock takes
    /// one, so a rehearsal walks the step.
    #[must_use]
    pub const fn takes_label(self) -> bool {
        matches!(self, Provider::Pkcs11 | Provider::Mock)
    }

    /// Whether a key generated on the device needs a name from the
    /// ceremony. A token keeps its labels after the run, so the label is
    /// chosen, never derived from a step.
    #[must_use]
    pub const fn needs_label(self) -> bool {
        matches!(self, Provider::Pkcs11)
    }
}

/// Backend configuration entry from a ceremony file.
///
/// `provider` names the implementation. The remaining YAML keys are
/// flattened into `extra`, which each backend crate reads into its own
/// config struct when the backend is created.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackendConfig {
    /// The implementation this backend runs on.
    pub provider: Provider,
    /// Backend-specific configuration key/value pairs.
    #[serde(flatten)]
    pub extra: serde_json::Value,
}

impl BackendConfig {
    /// The device a hardware backend opens, from its `serial` field.
    ///
    /// `None` when the field is absent: the backend opens the first device it
    /// finds. A ceremony file gives the field as a string, quoted or not; a
    /// configuration built in code may give a number.
    ///
    /// # Errors
    ///
    /// [`InvalidSerial`] when the field holds anything else, so a ceremony
    /// never opens the first device in place of the one it named.
    pub fn serial(&self) -> Result<Option<DeviceSerial>, InvalidSerial> {
        match self.extra.get("serial") {
            None => Ok(None),
            Some(value) => DeviceSerial::from_value(value).map(Some),
        }
    }
}

/// The serial number that selects one hardware device, such as a `YubiKey`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeviceSerial(u32);

impl DeviceSerial {
    /// The serial number.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }

    /// Read a serial number given as a number or as a string of decimal
    /// digits.
    fn from_value(value: &serde_json::Value) -> Result<Self, InvalidSerial> {
        let parsed = match value {
            serde_json::Value::Number(number) => number
                .as_u64()
                .and_then(|serial| u32::try_from(serial).ok()),
            serde_json::Value::String(text)
                if !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()) =>
            {
                text.parse().ok()
            }
            _ => None,
        };
        parsed.map(Self).ok_or_else(|| {
            InvalidSerial(match value {
                serde_json::Value::String(text) => text.clone(),
                other => other.to_string(),
            })
        })
    }
}

impl fmt::Display for DeviceSerial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A `serial` field that is not a device serial number.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("'serial' must be a device serial number, a whole number up to 4294967295, and is '{0}'")]
pub struct InvalidSerial(String);

#[cfg(test)]
mod tests {
    use super::*;

    /// The serial a backend's configuration names: a number or a string of
    /// digits name the same device, anything else is an error rather than a
    /// silent "first device found".
    #[test]
    fn a_serial_reads_from_a_number_or_a_string_of_digits() {
        let config = |extra: serde_json::Value| BackendConfig {
            provider: Provider::Yubikey,
            extra,
        };
        assert_eq!(config(serde_json::json!({})).serial(), Ok(None));
        for serial in [
            serde_json::json!(32_456_360),
            serde_json::json!("32456360"),
            serde_json::json!("0032456360"),
        ] {
            let named = config(serde_json::json!({ "serial": serial })).serial();
            assert_eq!(
                named.map(|s| s.map(DeviceSerial::get)),
                Ok(Some(32_456_360))
            );
        }
        for serial in [
            serde_json::json!("YK-32456360"),
            serde_json::json!(""),
            serde_json::json!("+1"),
            serde_json::json!(" 32456360"),
            serde_json::json!("4294967296"),
            serde_json::json!(-1),
            serde_json::json!(4_294_967_296_u64),
            serde_json::json!(1.0),
            serde_json::json!(true),
            serde_json::json!(null),
        ] {
            let error = config(serde_json::json!({ "serial": serial.clone() })).serial();
            assert!(error.is_err(), "{serial}");
        }
        let error = config(serde_json::json!({ "serial": "YK-1" })).serial();
        assert_eq!(
            error.map_err(|e| e.to_string()),
            Err(
                "'serial' must be a device serial number, a whole number up to 4294967295, \
                 and is 'YK-1'"
                    .to_string()
            )
        );
    }

    /// A PIV key cannot leave the card, be revealed, leave its slot, or be
    /// wrapped; the restrictive default asks for none of that.
    #[test]
    fn a_piv_key_keeps_only_the_restrictive_policy() {
        assert_eq!(KeyPolicy::default().unkept_on_piv(), None);
        let unkept = |policy: KeyPolicy| policy.unkept_on_piv().map(|u| u.field);
        let base = KeyPolicy::default();
        assert_eq!(
            unkept(KeyPolicy {
                extractable: true,
                ..base.clone()
            }),
            Some("extractable: true")
        );
        assert_eq!(
            unkept(KeyPolicy {
                sensitive: false,
                ..base.clone()
            }),
            Some("sensitive: false")
        );
        assert_eq!(
            unkept(KeyPolicy {
                persistent: false,
                ..base.clone()
            }),
            Some("persistent: false")
        );
        assert_eq!(
            unkept(KeyPolicy {
                wrap_with_trusted_only: true,
                ..base
            }),
            Some("wrap_with_trusted_only: true")
        );
    }

    /// A range whose ends cross is refused, on construction and when read
    /// back from a serialized record.
    #[test]
    fn a_pin_length_range_cannot_run_backwards() {
        assert!(PinLengthBounds::new(9, 8).is_none());
        assert!(PinLengthBounds::new(0, 0).is_none());
        let bounds = PinLengthBounds::new(4, 255).unwrap();
        assert!(bounds.contains(4) && bounds.contains(255));
        assert!(!bounds.contains(3) && !bounds.contains(256));

        let json = serde_json::to_string(&bounds).unwrap();
        assert_eq!(json, r#"{"min":4,"max":255}"#);
        assert_eq!(
            serde_json::from_str::<PinLengthBounds>(&json).unwrap(),
            bounds
        );
        assert!(serde_json::from_str::<PinLengthBounds>(r#"{"min":9,"max":8}"#).is_err());
    }

    /// The slot a key id names, and the PIN policy SP 800-73 gives it.
    #[test]
    fn a_slot_reads_from_its_hint_with_its_default_pin_policy() {
        for (hint, slot, policy) in [
            ("piv:9a", PivSlot::Authentication, PivPinPolicy::Once),
            ("9c", PivSlot::Signature, PivPinPolicy::Always),
            ("piv:9d", PivSlot::KeyManagement, PivPinPolicy::Once),
            ("9e", PivSlot::CardAuthentication, PivPinPolicy::Never),
            ("piv:82", PivSlot::Retired(0), PivPinPolicy::Once),
            ("95", PivSlot::Retired(19), PivPinPolicy::Once),
        ] {
            assert_eq!(PivSlot::from_hint(hint), Some(slot), "{hint}");
            assert_eq!(slot.default_pin_policy(), policy, "{hint}");
        }
        for hint in [
            "",
            "9b",
            "81",
            "96",
            "082",
            "+82",
            "piv:",
            "piv:piv:9c",
            "f9",
        ] {
            assert_eq!(PivSlot::from_hint(hint), None, "{hint}");
        }
    }

    /// An agreed secret's bytes stay out of debug output and logs.
    #[test]
    fn an_agreed_secret_debugs_as_its_length_alone() {
        let secret = AgreedSecret::new(zeroize::Zeroizing::new(vec![0x5a; 32]));
        assert_eq!(format!("{secret:?}"), "AgreedSecret(32 bytes)");
        assert_eq!(secret.kdf_input(), [0x5a; 32]);
    }

    #[test]
    fn key_algorithm_serde_roundtrip() {
        // Serde uses Display strings via `serde(into/try_from)`. These are the canonical
        // strings for ceremony YAML `algorithm:` fields and transcripts.
        let cases: &[(KeyAlgorithm, &str)] = &[
            (KeyAlgorithm::Rsa2048, "\"RSA-2048\""),
            (KeyAlgorithm::Rsa4096, "\"RSA-4096\""),
            (KeyAlgorithm::EcdsaP256, "\"ECDSA-P256\""),
            (KeyAlgorithm::EcdsaP384, "\"ECDSA-P384\""),
            (KeyAlgorithm::Ed25519, "\"Ed25519\""),
            (KeyAlgorithm::MlDsa44, "\"ML-DSA-44\""),
            (KeyAlgorithm::MlDsa65, "\"ML-DSA-65\""),
            (KeyAlgorithm::MlDsa87, "\"ML-DSA-87\""),
            (KeyAlgorithm::MlKem512, "\"ML-KEM-512\""),
            (KeyAlgorithm::MlKem768, "\"ML-KEM-768\""),
            (KeyAlgorithm::MlKem1024, "\"ML-KEM-1024\""),
            (KeyAlgorithm::Aes128, "\"AES-128\""),
            (KeyAlgorithm::Aes256, "\"AES-256\""),
        ];
        for &(variant, expected) in cases {
            let serialized = serde_json::to_string(&variant).unwrap();
            assert_eq!(serialized, expected, "serialize {variant:?}");
            let deserialized: KeyAlgorithm = serde_json::from_str(expected).unwrap();
            assert_eq!(deserialized, variant, "deserialize {expected}");
        }
    }

    #[test]
    fn sign_algorithm_serde_roundtrip() {
        // Serde uses Display strings via `serde(into/try_from)`. These are the canonical
        // strings for ceremony YAML `algorithm:` fields and transcripts.
        let cases: &[(SignAlgorithm, &str)] = &[
            (SignAlgorithm::RsaPkcs1Sha256, "\"RSA-PKCS1-SHA256\""),
            (SignAlgorithm::RsaPssSha256, "\"RSA-PSS-SHA256\""),
            (SignAlgorithm::EcdsaSha256, "\"ECDSA-SHA256\""),
            (SignAlgorithm::EcdsaSha384, "\"ECDSA-SHA384\""),
            (SignAlgorithm::Ed25519, "\"Ed25519\""),
            (SignAlgorithm::MlDsa44, "\"ML-DSA-44\""),
            (SignAlgorithm::MlDsa65, "\"ML-DSA-65\""),
            (SignAlgorithm::MlDsa87, "\"ML-DSA-87\""),
        ];
        for &(variant, expected) in cases {
            let serialized = serde_json::to_string(&variant).unwrap();
            assert_eq!(serialized, expected, "serialize {variant:?}");
            let deserialized: SignAlgorithm = serde_json::from_str(expected).unwrap();
            assert_eq!(deserialized, variant, "deserialize {expected}");
        }
    }

    /// `ALL` and the names come from one list, so this holds by
    /// construction; it pins that every name parses back to its value.
    #[test]
    fn every_name_parses_back() {
        for &value in KeyAlgorithm::ALL {
            assert_eq!(value.as_str().parse::<KeyAlgorithm>(), Ok(value));
        }
        for &value in SignAlgorithm::ALL {
            assert_eq!(value.as_str().parse::<SignAlgorithm>(), Ok(value));
        }
        for &value in WrapScheme::ALL {
            assert_eq!(value.as_str().parse::<WrapScheme>(), Ok(value));
        }
    }

    #[cfg(feature = "schemars")]
    #[test]
    fn the_schema_lists_every_name() {
        let schema = schemars::schema_for!(WrapScheme);
        assert_eq!(
            schema.get("enum"),
            Some(&serde_json::json!([
                "CMS-AES-256-GCM",
                "RSA-OAEP-SHA256",
                "RSA-AES-KEY-WRAP-SHA256",
                "AES-128-KW",
                "AES-256-KW",
                "AES-128-KWP",
                "AES-256-KWP"
            ]))
        );
    }

    #[test]
    fn sign_algorithm_from_str_rejects_unknown() {
        assert!("RSA-PKCS1-SHA512".parse::<SignAlgorithm>().is_err());
        assert!("".parse::<SignAlgorithm>().is_err());
        assert!(
            "ecdsa-sha256".parse::<SignAlgorithm>().is_err(),
            "must be case-sensitive"
        );
        assert!(
            "ecdsa_sha256".parse::<SignAlgorithm>().is_err(),
            "the snake_case spelling is not accepted"
        );
    }

    /// The default must be a signature algorithm the key can actually perform,
    /// or actions that derive one would hand backends an impossible request.
    #[test]
    fn every_default_sign_algorithm_accepts_its_own_key() {
        let signing_keys = [
            KeyAlgorithm::Rsa2048,
            KeyAlgorithm::Rsa4096,
            KeyAlgorithm::EcdsaP256,
            KeyAlgorithm::EcdsaP384,
            KeyAlgorithm::Ed25519,
            KeyAlgorithm::MlDsa44,
            KeyAlgorithm::MlDsa65,
            KeyAlgorithm::MlDsa87,
        ];
        for key_algorithm in signing_keys {
            let algorithm = key_algorithm
                .default_sign_algorithm()
                .unwrap_or_else(|| panic!("{key_algorithm} must have a default"));
            assert!(
                algorithm.accepts_key(key_algorithm),
                "{key_algorithm} defaults to {algorithm}, which rejects it"
            );
        }

        // Symmetric keys sign nothing.
        assert!(KeyAlgorithm::Aes128.default_sign_algorithm().is_none());
        assert!(KeyAlgorithm::Aes256.default_sign_algorithm().is_none());
    }

    #[test]
    fn sign_algorithm_accepts_key_spans_rsa_sizes_and_pins_everything_else() {
        // RSA signature schemes are defined for any modulus size, so both key
        // sizes are valid. This is what `key_algorithm()` cannot express.
        for algorithm in [SignAlgorithm::RsaPkcs1Sha256, SignAlgorithm::RsaPssSha256] {
            assert!(algorithm.accepts_key(KeyAlgorithm::Rsa2048));
            assert!(algorithm.accepts_key(KeyAlgorithm::Rsa4096));
            assert!(!algorithm.accepts_key(KeyAlgorithm::EcdsaP256));
        }

        // Curves and ML-DSA parameter sets are pinned: a signature algorithm
        // names exactly one key algorithm and rejects its neighbours.
        assert!(SignAlgorithm::EcdsaSha256.accepts_key(KeyAlgorithm::EcdsaP256));
        assert!(!SignAlgorithm::EcdsaSha256.accepts_key(KeyAlgorithm::EcdsaP384));
        assert!(SignAlgorithm::MlDsa65.accepts_key(KeyAlgorithm::MlDsa65));
        assert!(!SignAlgorithm::MlDsa65.accepts_key(KeyAlgorithm::MlDsa87));

        // A signing algorithm never accepts a symmetric key.
        assert!(!SignAlgorithm::Ed25519.accepts_key(KeyAlgorithm::Aes256));
    }

    #[test]
    fn wrap_scheme_serde_roundtrip() {
        // Serde uses Display strings via `serde(into/try_from)`. These strings
        // appear in transcripts.
        let cases: &[(WrapScheme, &str)] = &[
            (WrapScheme::CmsAes256Gcm, "\"CMS-AES-256-GCM\""),
            (WrapScheme::RsaOaepSha256, "\"RSA-OAEP-SHA256\""),
            (
                WrapScheme::RsaAesKeyWrapSha256,
                "\"RSA-AES-KEY-WRAP-SHA256\"",
            ),
            (WrapScheme::Aes128Kw, "\"AES-128-KW\""),
            (WrapScheme::Aes256Kw, "\"AES-256-KW\""),
            (WrapScheme::Aes128Kwp, "\"AES-128-KWP\""),
            (WrapScheme::Aes256Kwp, "\"AES-256-KWP\""),
        ];
        for &(variant, expected) in cases {
            let serialized = serde_json::to_string(&variant).unwrap();
            assert_eq!(serialized, expected, "serialize {variant:?}");
            let deserialized: WrapScheme = serde_json::from_str(expected).unwrap();
            assert_eq!(deserialized, variant, "deserialize {expected}");
        }
    }

    #[test]
    fn wrap_scheme_from_str_rejects_unknown() {
        assert!("CMS-RSA-XTS".parse::<WrapScheme>().is_err());
        assert!("".parse::<WrapScheme>().is_err());
        assert!(
            "cms-aes-256-gcm".parse::<WrapScheme>().is_err(),
            "must be case-sensitive"
        );
        assert!(
            "CMS-RSA-CBC".parse::<WrapScheme>().is_err(),
            "the unauthenticated CBC scheme is gone, not merely undocumented"
        );
    }

    /// A CMS wrap to an RSA recipient, as OpenSSL 3.6 produces it.
    fn cms_ktri_gcm() -> WrapDescription {
        WrapDescription::new(
            RecipientInfoKind::Ktri,
            Oid::new(oid::RSA_ENCRYPTION).unwrap(),
        )
        .with_content_encryption(Oid::new(oid::AES_256_GCM).unwrap())
    }

    #[test]
    fn oid_rejects_values_that_are_not_dotted_decimal() {
        assert!(Oid::new("2.16.840.1.101.3.4.1.46").is_ok());
        assert!(Oid::new("1.2").is_ok());
        assert!(Oid::new("1").is_err(), "a single arc is not an OID");
        assert!(
            Oid::new("1.2.").is_err(),
            "trailing dot leaves an empty arc"
        );
        assert!(Oid::new("1.2.a").is_err());
        assert!(Oid::new("").is_err());
    }

    #[test]
    fn scheme_admits_only_a_matching_description() {
        assert!(WrapScheme::CmsAes256Gcm.permits(&cms_ktri_gcm()));

        // Same container, CBC content: the scheme fixes GCM, so this is not it.
        let cbc = WrapDescription::new(
            RecipientInfoKind::Ktri,
            Oid::new(oid::RSA_ENCRYPTION).unwrap(),
        )
        .with_content_encryption(Oid::new(oid::AES_256_CBC).unwrap());
        assert!(!WrapScheme::CmsAes256Gcm.permits(&cbc));

        // A symmetric KEK is the KEKRI encapsulation, which this scheme does
        // produce: the recipient is a key both sides hold rather than one
        // reached by public key, and the container is the same.
        let kekri = WrapDescription::new(
            RecipientInfoKind::Kekri,
            Oid::new(oid::AES_256_WRAP).unwrap(),
        )
        .with_content_encryption(Oid::new(oid::AES_256_GCM).unwrap());
        assert!(WrapScheme::CmsAes256Gcm.permits(&kekri));

        // The content cipher still has to be authenticated, whichever
        // encapsulation carried the key to it.
        let kekri_cbc = WrapDescription::new(
            RecipientInfoKind::Kekri,
            Oid::new(oid::AES_256_WRAP).unwrap(),
        )
        .with_content_encryption(Oid::new(oid::AES_256_CBC).unwrap());
        assert!(!WrapScheme::CmsAes256Gcm.permits(&kekri_cbc));

        // A password recipient is not one Rite writes, and admitting it would
        // mean a passphrase had silently stood in for a key.
        let pwri = WrapDescription::new(
            RecipientInfoKind::Pwri,
            Oid::new(oid::AES_256_WRAP).unwrap(),
        )
        .with_content_encryption(Oid::new(oid::AES_256_GCM).unwrap());
        assert!(!WrapScheme::CmsAes256Gcm.permits(&pwri));
    }

    #[test]
    fn a_file_is_what_its_scheme_can_write() {
        for (scheme, fits, refused) in [
            (WrapScheme::Aes256Kw, vec![24, 40], vec![0, 16, 25]),
            (WrapScheme::Aes128Kwp, vec![16, 144], vec![0, 8, 17]),
            (WrapScheme::RsaOaepSha256, vec![256, 512], vec![0, 255, 264]),
            (
                WrapScheme::RsaAesKeyWrapSha256,
                vec![272, 528],
                vec![0, 256, 264, 273],
            ),
        ] {
            for length in fits {
                let wrapped = WrappedKey::from_file(scheme, vec![7; length]).unwrap();
                assert_eq!(wrapped.scheme(), scheme);
                assert_eq!(wrapped.data().len(), length);
            }
            for length in refused {
                assert_eq!(
                    WrappedKey::from_file(scheme, vec![7; length]).unwrap_err(),
                    FromFileError::Length { scheme, length }
                );
            }
        }
        assert!(matches!(
            WrappedKey::from_file(WrapScheme::CmsAes256Gcm, vec![7; 40]),
            Err(FromFileError::Cms(_))
        ));
    }

    #[test]
    fn wrapped_key_rejects_a_scheme_its_description_contradicts() {
        let coherent = WrappedKey::new(WrapScheme::CmsAes256Gcm, cms_ktri_gcm(), vec![1, 2, 3]);
        assert!(coherent.is_ok());

        let unauthenticated = WrapDescription::new(
            RecipientInfoKind::Ktri,
            Oid::new(oid::RSA_ENCRYPTION).unwrap(),
        )
        .with_content_encryption(Oid::new(oid::AES_256_CBC).unwrap());
        let mislabelled = WrappedKey::new(WrapScheme::CmsAes256Gcm, unauthenticated, vec![1, 2, 3]);
        assert!(
            mislabelled.is_err(),
            "bytes must not carry a label they contradict"
        );
    }

    #[test]
    fn wrapped_key_recheck_survives_deserialization() {
        let wrapped =
            WrappedKey::new(WrapScheme::CmsAes256Gcm, cms_ktri_gcm(), vec![9, 9]).unwrap();
        let json = serde_json::to_string(&wrapped).unwrap();
        let back: WrappedKey = serde_json::from_str(&json).unwrap();
        assert_eq!(back.scheme(), WrapScheme::CmsAes256Gcm);
        assert_eq!(back.data(), &[9, 9]);

        // An artifact edited to disagree with itself does not deserialize.
        let tampered = json.replace(oid::AES_256_GCM, oid::AES_256_CBC);
        assert!(serde_json::from_str::<WrappedKey>(&tampered).is_err());
    }

    #[test]
    fn gcm_content_is_the_authenticated_case() {
        assert!(cms_ktri_gcm().content_is_authenticated());
        let cbc = WrapDescription::new(
            RecipientInfoKind::Ktri,
            Oid::new(oid::RSA_ENCRYPTION).unwrap(),
        )
        .with_content_encryption(Oid::new(oid::AES_256_CBC).unwrap());
        assert!(!cbc.content_is_authenticated());
    }

    #[test]
    fn piv_slot_retired_enforces_valid_range() {
        // Indices 0–19 map to PIV key references 0x82–0x95.
        // An out-of-range index would send an invalid reference to PIV hardware.
        assert!(PivSlot::retired(0).is_some(), "index 0 must be valid");
        assert!(
            PivSlot::retired(19).is_some(),
            "index 19 must be valid (last slot 0x95)"
        );
        assert!(
            PivSlot::retired(20).is_none(),
            "index 20 must be rejected (out of range)"
        );
        assert!(
            PivSlot::retired(255).is_none(),
            "index 255 must be rejected"
        );
    }

    #[test]
    fn key_policy_default_is_secure() {
        // The default is documented as the most secure configuration for ceremony signing keys.
        // A regression here (e.g., extractable=true) is a silent security downgrade.
        let policy = KeyPolicy::default();
        assert!(
            policy.persistent,
            "ceremony keys must persist across sessions"
        );
        assert!(policy.sensitive, "ceremony keys must be marked sensitive");
        assert!(
            !policy.extractable,
            "ceremony keys must not be extractable by default"
        );
        assert_eq!(policy.usages, KeyUsages::SIGN);
        assert!(
            !policy.usages.contains(KeyUsages::ENCRYPT),
            "signing-only default must not permit encryption"
        );
        assert!(
            !policy.usages.contains(KeyUsages::WRAP),
            "signing-only default must not permit wrapping"
        );
    }

    /// Each name parses from exactly the string it renders, and from nothing
    /// that differs from it in case, length or prefix.
    #[test]
    fn a_key_name_parses_only_from_the_string_it_renders() {
        fn refuses<T: std::str::FromStr>(text: &str) -> bool {
            text.parse::<T>().is_err()
        }

        let fingerprint = format!("sha256:{}", "0a".repeat(32));
        let parsed: KeyFingerprint = fingerprint.parse().unwrap();
        assert_eq!(parsed.to_string(), fingerprint);
        for bad in [
            format!("sha256:{}", "0A".repeat(32)),
            format!("sha256:{}", "0a".repeat(31)),
            format!("sha256:{}", "0a".repeat(33)),
            format!("sha256:{}0", "0a".repeat(31)),
            format!("sha256{}", "0a".repeat(32)),
            format!("SHA256:{}", "0a".repeat(32)),
            "0a".repeat(32),
        ] {
            assert!(refuses::<KeyFingerprint>(&bad), "{bad}");
        }

        let check_value: KeyCheckValue = "cmac-aes:0a1b2c".parse().unwrap();
        assert_eq!(check_value.to_string(), "cmac-aes:0a1b2c");
        for bad in [
            "cmac-aes:0A1B2C",
            "cmac-aes:0a1b",
            "cmac-aes:0a1b2c3d",
            "cmac-aes:0a1b2",
            "cmac-aes0a1b2c",
            "0a1b2c",
        ] {
            assert!(refuses::<KeyCheckValue>(bad), "{bad}");
        }
    }
}
