//! OpenSSL backend implementation.
//!
//! Uses the `openssl` crate for all cryptographic operations. Keys are stored
//! as OpenSSL `PKey<Private>` objects; OpenSSL manages that key memory and
//! frees it on drop. Key material serialized *out* of OpenSSL (DER buffers
//! for wrapping/unwrapping) lives in ordinary Rust allocations and is wiped
//! explicitly with `Zeroizing` before release.

use openssl::asn1::{Asn1Object, Asn1OctetString, Asn1Time};
use openssl::bn::BigNum;
use openssl::cipher::Cipher as WrapCipher;
use openssl::cipher_ctx::{CipherCtx, CipherCtxFlags};
use openssl::cms::CmsContentInfo;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::md::Md;
use openssl::nid::Nid;
use openssl::pkey::{HasPublic, Id, PKey, PKeyRef, Private};
use openssl::pkey_ctx::PkeyCtx;
use openssl::rsa::{Padding, Rsa};
use openssl::sign::{RsaPssSaltlen, Signer, Verifier};
use openssl::symm::Cipher;
use openssl::x509::{X509Builder, X509Extension, X509NameBuilder};
use rite_sdk::cms;
use rite_sdk::{
    AgreedSecret, Backend, BackendError, DataKey, KeyAgreementBackend, KeyAlgorithm, KeyCheckValue,
    KeyDecryptBackend, KeyDeletion, KeyId, KeyMetadata, KeyPolicy, KeyProtection, KeySpec,
    KeyStoreBackend, KeyTransportBackend, KeyUsages, PublicKeyDer, RandomBackend, SecretKeyValue,
    SignAlgorithm, SignBackend, VerifyBackend, WrapScheme, WrappedKey,
};
use std::collections::HashMap;
use zeroize::Zeroizing;

/// OpenSSL-based cryptographic backend.
///
/// Stores keys in memory as OpenSSL `PKey<Private>` objects. That private key
/// material is managed by OpenSSL and wiped on drop. Plaintext private-key
/// DER produced during wrap/unwrap, however, lives in Rust-side buffers and
/// is zeroized explicitly when dropped.
pub struct OpenSslBackend {
    name: String,
    keys: HashMap<KeyId, StoredKey>,
}

/// A key stored in the OpenSSL backend.
struct StoredKey {
    algorithm: KeyAlgorithm,
    label: String,
    /// The key itself, in whichever of the two forms it has.
    material: KeyMaterial,
    /// What this key was generated to be allowed to do.
    ///
    /// A software backend has no token to enforce this for it, so the checks
    /// live in the operations below. Storing the policy is what makes them
    /// possible at all: without it, a declared policy would be a comment.
    policy: KeyPolicy,
}

/// What the backend holds for a key.
///
/// Two forms rather than one with optional halves, because almost every
/// operation belongs to exactly one of them and the compiler is what should
/// ask which.
enum KeyMaterial {
    /// A keypair. OpenSSL owns the private half and frees it on drop; the
    /// public half is cached in the form every export wants.
    Asymmetric {
        pkey: PKey<Private>,
        public_der: PublicKeyDer,
    },
    /// One secret with no public half. OpenSSL has no `EVP_PKEY` type for AES,
    /// so these bytes are held here and wiped on drop.
    Symmetric {
        secret: Zeroizing<Vec<u8>>,
        /// Cached check value, the counterpart of `public_der` above.
        ///
        /// What names this key wherever it is named: in the transcript, in a
        /// wrap's recipient identifier, and on a token's display. Derived from
        /// the secret, so it is computed where the secret arrives rather than
        /// at each of the places that need it.
        check_value: KeyCheckValue,
    },
}

impl StoredKey {
    /// The keypair, for an operation that needs one.
    fn pkey(&self) -> Result<&PKey<Private>, BackendError> {
        match &self.material {
            KeyMaterial::Asymmetric { pkey, .. } => Ok(pkey),
            KeyMaterial::Symmetric { .. } => Err(BackendError::UnsupportedAlgorithm(format!(
                "'{}' is {}, a symmetric key with no keypair. This operation needs one.",
                self.label, self.algorithm
            ))),
        }
    }

    /// The public half, for an operation that needs one.
    fn public_der(&self) -> Result<&PublicKeyDer, BackendError> {
        match &self.material {
            KeyMaterial::Asymmetric { public_der, .. } => Ok(public_der),
            KeyMaterial::Symmetric { .. } => Err(BackendError::UnsupportedAlgorithm(format!(
                "'{}' is {}, a symmetric key with no public half to export",
                self.label, self.algorithm
            ))),
        }
    }

    /// The secret and what names it, for an operation under a symmetric key.
    fn secret(&self) -> Result<(&[u8], &KeyCheckValue), BackendError> {
        match &self.material {
            KeyMaterial::Symmetric {
                secret,
                check_value,
            } => Ok((secret, check_value)),
            KeyMaterial::Asymmetric { .. } => Err(BackendError::UnsupportedAlgorithm(format!(
                "'{}' is {}, and this scheme wraps under a symmetric key",
                self.label, self.algorithm
            ))),
        }
    }
}

impl OpenSslBackend {
    /// Create a new OpenSSL backend.
    ///
    /// Returns always `Ok`, as no hardware initialization is needed.
    pub fn try_new(name: &str) -> Result<Self, BackendError> {
        Ok(Self {
            name: name.to_string(),
            keys: HashMap::new(),
        })
    }

    /// Find a stored key by ID.
    fn get_key(&self, key_id: &KeyId) -> Result<&StoredKey, BackendError> {
        self.keys
            .get(key_id)
            .ok_or_else(|| BackendError::KeyNotFound(key_id.to_string()))
    }

    /// Store a private key and return its metadata.
    ///
    /// Encodes the public key to DER, assigns a UUID key ID, inserts the key, and returns
    /// the `KeyMetadata`: the common closing sequence of generate, import, and unwrap.
    fn store_key(
        &mut self,
        algorithm: KeyAlgorithm,
        label: String,
        pkey: PKey<Private>,
        policy: KeyPolicy,
    ) -> Result<KeyMetadata, BackendError> {
        let public_der = PublicKeyDer::new(
            pkey.public_key_to_der()
                .map_err(|e| ossl_err("Public key DER encoding", &e))?,
        )?;
        let public_key = public_der.clone();
        let key_id = self.insert(
            algorithm,
            label.clone(),
            KeyMaterial::Asymmetric { pkey, public_der },
            policy,
        )?;
        Ok(KeyMetadata {
            key_id,
            algorithm,
            label,
            public_key: Some(public_key),
            check_value: None,
        })
    }

    /// Store a symmetric key and return its metadata.
    ///
    /// The check value stands where the public key stands for a keypair: it is
    /// what the key answers to in the transcript and what a custodian compares
    /// against the token's own display.
    fn store_secret(
        &mut self,
        algorithm: KeyAlgorithm,
        label: String,
        secret: Zeroizing<Vec<u8>>,
        policy: KeyPolicy,
    ) -> Result<KeyMetadata, BackendError> {
        let check_value = key_check_value(&secret)?;
        let key_id = self.insert(
            algorithm,
            label.clone(),
            KeyMaterial::Symmetric {
                secret,
                check_value: check_value.clone(),
            },
            policy,
        )?;
        Ok(KeyMetadata {
            key_id,
            algorithm,
            label,
            public_key: None,
            check_value: Some(check_value),
        })
    }

    /// Assign an identifier and take ownership of the material.
    fn insert(
        &mut self,
        algorithm: KeyAlgorithm,
        label: String,
        material: KeyMaterial,
        policy: KeyPolicy,
    ) -> Result<KeyId, BackendError> {
        let id_bytes = random_bytes(16)?;
        let key_id = KeyId::new(base16ct::lower::encode_string(&id_bytes));
        self.keys.insert(
            key_id.clone(),
            StoredKey {
                algorithm,
                label,
                material,
                policy,
            },
        );
        Ok(key_id)
    }
}

/// The key check value of a symmetric key.
///
/// AES-CMAC over a 16-byte zero block, truncated by
/// [`KeyCheckValue::from_cmac`]. Specified for AES keys in ANSI X9.24-1 Annex
/// A and used by TR-31.
fn key_check_value(secret: &[u8]) -> Result<KeyCheckValue, BackendError> {
    let cipher = match secret.len() {
        16 => Cipher::aes_128_cbc(),
        24 => Cipher::aes_192_cbc(),
        32 => Cipher::aes_256_cbc(),
        other => {
            return Err(BackendError::InvalidData(format!(
                "a key check value needs a 16, 24 or 32 byte key, not {other}"
            )));
        }
    };
    let pkey = PKey::cmac(&cipher, secret).map_err(|e| ossl_err("CMAC key", &e))?;
    let mut signer = Signer::new_without_digest(&pkey).map_err(|e| ossl_err("CMAC context", &e))?;
    signer
        .update(&[0u8; 16])
        .map_err(|e| ossl_err("CMAC update", &e))?;
    let mac = signer
        .sign_to_vec()
        .map_err(|e| ossl_err("CMAC finalize", &e))?;
    KeyCheckValue::from_cmac(&mac).map_err(|e| BackendError::InvalidData(e.to_string()))
}

impl Backend for OpenSslBackend {
    fn name(&self) -> &str {
        &self.name
    }

    /// Always returns `"openssl"`. Use this value in ceremony files to select this backend.
    fn provider(&self) -> &'static str {
        "openssl"
    }

    /// Returns `"openssl-backend=<name>+openssl=<version>"`.
    ///
    /// The OpenSSL version is the runtime version of the linked library,
    /// which may differ from the version used at compile time.
    fn fingerprint(&self) -> String {
        let version = openssl::version::version()
            .split_whitespace()
            .nth(1)
            .unwrap_or("unknown");
        format!("openssl-backend={}+openssl={}", self.name, version)
    }

    rite_sdk::backend_capabilities!(
        /// Supports RSA-2048, RSA-4096, ECDSA-P256, ECDSA-P384, Ed25519,
        /// AES-128, AES-256, (with OpenSSL 3.5+) ML-DSA-44/65/87 and (with
        /// OpenSSL 3.6+) ML-KEM-512/768/1024 key generation and storage.
        as_keystore_mut: KeyStoreBackend,
        /// Supports RSA-PKCS1-v1.5 (SHA-256), RSA-PSS (SHA-256), ECDSA
        /// (SHA-256/SHA-384), Ed25519, and (with OpenSSL 3.5+) ML-DSA-44/65/87
        /// signing.
        as_sign_mut: SignBackend,
        /// Verifies signatures for every algorithm this build can sign with.
        as_verify_mut: VerifyBackend,
        /// Wraps and unwraps under CMS-AES-256-GCM to an RSA, EC or (with
        /// OpenSSL 3.6+) ML-KEM recipient, under the raw RSA mechanisms to an RSA recipient, and
        /// under AES-KW or AES-KWP to a symmetric key this backend holds.
        /// Every path exports the target key to DER in process memory before
        /// encrypting it, so they suit software keys rather than keys held
        /// inside a hardware boundary.
        as_transport_mut: KeyTransportBackend,
        /// Agrees an ECDH secret under a P-256 or P-384 key, the device half of
        /// opening content sealed to it.
        as_agreement_mut: KeyAgreementBackend,
        /// Decrypts a key encrypted to an RSA key with RSAES-OAEP-SHA256, the
        /// device half of opening content sealed to it.
        as_key_decrypt_mut: KeyDecryptBackend,
        /// Provides cryptographically secure random bytes via the OpenSSL CSPRNG.
        as_random_mut: RandomBackend,
    );
}

/// Map an OpenSSL error to a `BackendError`.
pub(crate) fn ossl_err(context: &str, e: &openssl::error::ErrorStack) -> BackendError {
    BackendError::Other(format!("{context}: {e}"))
}

/// `len` bytes from OpenSSL's random generator, wiped when dropped.
pub(crate) fn random_bytes(len: usize) -> Result<Zeroizing<Vec<u8>>, BackendError> {
    let mut bytes = Zeroizing::new(vec![0u8; len]);
    openssl::rand::rand_bytes(&mut bytes).map_err(|e| ossl_err("Generate random bytes", &e))?;
    Ok(bytes)
}

/// Reject a signature request whose algorithm does not match the stored key.
///
/// Runs once at the top of `sign` and `verify`, so the per-key-type arms below
/// only have to select an OpenSSL primitive. `operation` names the caller for
/// the error message ("Sign" or "Verify").
fn check_key_accepted(
    operation: &str,
    algorithm: SignAlgorithm,
    key_algorithm: KeyAlgorithm,
) -> Result<(), BackendError> {
    if algorithm.accepts_key(key_algorithm) {
        return Ok(());
    }
    Err(BackendError::UnsupportedAlgorithm(format!(
        "{operation} algorithm {algorithm} not supported for {key_algorithm} keys"
    )))
}

/// Recover the `KeyAlgorithm` of a key from the key object itself.
///
/// Needed wherever the algorithm is not carried alongside the key: CMS
/// `EnvelopedData` holds the raw key bytes as opaque content, and a bare SPKI
/// public key arrives with no ceremony metadata attached.
///
/// The key's SPKI is classified by [`PublicKeyDer::algorithm`], the reading
/// every other path uses, so a key Rite has no type for is refused in the same
/// words whichever step meets it.
fn key_algorithm_of<T: HasPublic>(pkey: &PKeyRef<T>) -> Result<KeyAlgorithm, BackendError> {
    let der = pkey
        .public_key_to_der()
        .map_err(|e| ossl_err("Export public key", &e))?;
    PublicKeyDer::new(der)?.algorithm()
}

/// Seed length shared by every ML-DSA parameter set (FIPS 204 xi is 32 bytes).
const ML_DSA_SEED_LEN: usize = 32;

/// The ML-DSA parameter sets, paired with their OpenSSL provider key types.
///
/// Single source of truth for the mapping in both directions: key generation
/// looks up a key type, and CMS unwrap probes each one to recover the algorithm.
const ML_DSA_KEY_TYPES: [(KeyAlgorithm, openssl::pkey::KeyType); 3] = [
    (KeyAlgorithm::MlDsa44, openssl::pkey::KeyType::ML_DSA_44),
    (KeyAlgorithm::MlDsa65, openssl::pkey::KeyType::ML_DSA_65),
    (KeyAlgorithm::MlDsa87, openssl::pkey::KeyType::ML_DSA_87),
];

/// Seed length shared by every ML-KEM parameter set.
///
/// FIPS 203 derives the keypair from `d || z`, 32 bytes each.
const ML_KEM_SEED_LEN: usize = 64;

/// The ML-KEM parameter sets, paired with their OpenSSL provider key types.
const ML_KEM_KEY_TYPES: [(KeyAlgorithm, openssl::pkey::KeyType); 3] = [
    (KeyAlgorithm::MlKem512, openssl::pkey::KeyType::ML_KEM_512),
    (KeyAlgorithm::MlKem768, openssl::pkey::KeyType::ML_KEM_768),
    (KeyAlgorithm::MlKem1024, openssl::pkey::KeyType::ML_KEM_1024),
];

/// Generate an ML-KEM keypair.
///
/// Same route as ML-DSA: the provider expands a seed drawn here from the
/// OpenSSL CSPRNG, which is then wiped.
fn generate_ml_kem(algorithm: KeyAlgorithm) -> Result<PKey<Private>, BackendError> {
    if !crate::ML_KEM_AVAILABLE {
        return Err(unsupported_ml_kem(algorithm));
    }
    let key_type = ML_KEM_KEY_TYPES
        .iter()
        .find(|(candidate, _)| *candidate == algorithm)
        .map(|(_, key_type)| *key_type)
        .ok_or_else(|| {
            BackendError::UnsupportedAlgorithm(format!(
                "{algorithm} is not an ML-KEM parameter set"
            ))
        })?;
    let seed = random_bytes(ML_KEM_SEED_LEN)?;
    PKey::private_key_from_seed(None, key_type, None, &seed)
        .map_err(|e| ossl_err("ML-KEM key generation", &e))
}

/// Error for generating an ML-KEM key, or wrapping to one, on a build linked
/// against OpenSSL below 3.6.
///
/// A KEM key in Rite exists to be wrapped to, and CMS carries an ML-KEM
/// recipient in a `KEMRecipientInfo` (RFC 9629), which OpenSSL implements from
/// 3.6. OpenSSL 3.5 has the keys but not that, so a 3.5 build refuses here
/// rather than fail inside `CMS_encrypt`. It still reads an ML-KEM key, to
/// import it or carry it as a wrapped payload.
fn unsupported_ml_kem(algorithm: KeyAlgorithm) -> BackendError {
    BackendError::UnsupportedAlgorithm(format!(
        "{algorithm} needs a build linked against OpenSSL 3.6 or later, for \
         KEMRecipientInfo (RFC 9629), which this build lacks"
    ))
}

/// Generate an ML-DSA keypair.
///
/// FIPS 204 derives the entire keypair deterministically from a 32-byte seed.
/// `EVP_PKEY_fromdata` with a `seed` parameter is the only generation route the
/// `openssl` crate exposes without raw FFI, so the seed is drawn from the
/// OpenSSL CSPRNG here and wiped once the provider has expanded it.
fn generate_ml_dsa(algorithm: KeyAlgorithm) -> Result<PKey<Private>, BackendError> {
    let key_type = ML_DSA_KEY_TYPES
        .iter()
        .find(|(candidate, _)| *candidate == algorithm)
        .map(|(_, key_type)| *key_type)
        .ok_or_else(|| {
            BackendError::UnsupportedAlgorithm(format!(
                "{algorithm} is not an ML-DSA parameter set"
            ))
        })?;
    let seed = random_bytes(ML_DSA_SEED_LEN)?;
    PKey::private_key_from_seed(None, key_type, None, &seed)
        .map_err(|e| ossl_err("ML-DSA key generation", &e))
}

/// The RSA padding controls `Signer` and `Verifier` both have, which the
/// `openssl` crate does not express through a shared trait.
trait RsaPadding {
    fn padding(&mut self, padding: Padding) -> Result<(), openssl::error::ErrorStack>;
    fn mgf1_md(&mut self, md: MessageDigest) -> Result<(), openssl::error::ErrorStack>;
    /// The PSS salt length, for the side that chooses one.
    fn pss_salt(&mut self) -> Result<(), openssl::error::ErrorStack>;
}

impl RsaPadding for Signer<'_> {
    fn padding(&mut self, padding: Padding) -> Result<(), openssl::error::ErrorStack> {
        self.set_rsa_padding(padding)
    }
    fn mgf1_md(&mut self, md: MessageDigest) -> Result<(), openssl::error::ErrorStack> {
        self.set_rsa_mgf1_md(md)
    }
    /// As long as the digest, the length RFC 8017 recommends and the one
    /// PKCS#11 tokens and X.509 tooling expect. Left unset, the length is the
    /// linked OpenSSL's default, which 3.0 sets to the maximum the key allows.
    fn pss_salt(&mut self) -> Result<(), openssl::error::ErrorStack> {
        self.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
    }
}

impl RsaPadding for Verifier<'_> {
    fn padding(&mut self, padding: Padding) -> Result<(), openssl::error::ErrorStack> {
        self.set_rsa_padding(padding)
    }
    fn mgf1_md(&mut self, md: MessageDigest) -> Result<(), openssl::error::ErrorStack> {
        self.set_rsa_mgf1_md(md)
    }
    /// Left to OpenSSL, which reads the length from the signature, so a
    /// signature another signer made with a longer salt still verifies.
    fn pss_salt(&mut self) -> Result<(), openssl::error::ErrorStack> {
        Ok(())
    }
}

/// Apply the padding scheme an RSA algorithm names. A no-op for everything else.
///
/// PKCS#1 v1.5 is set explicitly rather than left to OpenSSL's default. The
/// wildcard arm is safe because `digest_for` runs first and refuses any
/// algorithm it does not name.
fn apply_rsa_padding<T: RsaPadding>(
    operation: &mut T,
    algorithm: SignAlgorithm,
) -> Result<(), BackendError> {
    match algorithm {
        SignAlgorithm::RsaPkcs1Sha256 => operation
            .padding(Padding::PKCS1)
            .map_err(|e| ossl_err("Set PKCS1 padding", &e)),
        SignAlgorithm::RsaPssSha256 => {
            operation
                .padding(Padding::PKCS1_PSS)
                .map_err(|e| ossl_err("Set PSS padding", &e))?;
            operation
                .mgf1_md(MessageDigest::sha256())
                .map_err(|e| ossl_err("Set MGF1 MD", &e))?;
            operation
                .pss_salt()
                .map_err(|e| ossl_err("Set PSS salt length", &e))
        }
        _ => Ok(()),
    }
}

/// The message digest an algorithm signs over, or `None` for the digest-free
/// schemes that take the message whole (Ed25519, ML-DSA).
///
/// An algorithm this function does not name is refused rather than given a
/// default digest, which would sign over the wrong message and still produce a
/// signature that looks valid. `SignAlgorithm` is `#[non_exhaustive]`, so no
/// compiler error marks this function when a variant is added.
///
/// # Errors
///
/// Returns [`BackendError::UnsupportedAlgorithm`] for an algorithm this
/// function does not name.
fn digest_for(algorithm: SignAlgorithm) -> Result<Option<MessageDigest>, BackendError> {
    match algorithm {
        SignAlgorithm::RsaPkcs1Sha256
        | SignAlgorithm::RsaPssSha256
        | SignAlgorithm::EcdsaSha256 => Ok(Some(MessageDigest::sha256())),
        SignAlgorithm::EcdsaSha384 => Ok(Some(MessageDigest::sha384())),
        SignAlgorithm::Ed25519
        | SignAlgorithm::MlDsa44
        | SignAlgorithm::MlDsa65
        | SignAlgorithm::MlDsa87 => Ok(None),
        _ => Err(BackendError::UnsupportedAlgorithm(format!(
            "{algorithm} has no digest mapping in the OpenSSL backend"
        ))),
    }
}

/// Sign `message` with a private key.
///
/// The caller has already checked that the key and algorithm agree, so this
/// only selects an OpenSSL primitive.
fn sign_with_key(
    pkey: &PKeyRef<Private>,
    message: &[u8],
    algorithm: SignAlgorithm,
) -> Result<Vec<u8>, BackendError> {
    let mut signer = match digest_for(algorithm)? {
        Some(digest) => Signer::new(digest, pkey),
        None => Signer::new_without_digest(pkey),
    }
    .map_err(|e| ossl_err("Create signer", &e))?;
    apply_rsa_padding(&mut signer, algorithm)?;
    signer
        .sign_oneshot_to_vec(message)
        .map_err(|e| ossl_err("Sign operation", &e))
}

/// Verify `signature` over `message` with a public key.
///
/// The caller has already checked that the key and algorithm agree, so this
/// only selects an OpenSSL primitive.
fn verify_with_key<T: HasPublic>(
    pkey: &PKeyRef<T>,
    message: &[u8],
    signature: &[u8],
    algorithm: SignAlgorithm,
) -> Result<bool, BackendError> {
    let mut verifier = match digest_for(algorithm)? {
        Some(digest) => Verifier::new(digest, pkey),
        None => Verifier::new_without_digest(pkey),
    }
    .map_err(|e| ossl_err("Create verifier", &e))?;
    apply_rsa_padding(&mut verifier, algorithm)?;
    verifier
        .verify_oneshot(signature, message)
        .map_err(|e| ossl_err("Verify operation", &e))
}

/// Verify a signature against an SPKI DER public key, without a backend.
///
/// The key is required to match `algorithm`. Without that check, a caller who
/// took the algorithm from an untrusted source (a CSR's `signatureAlgorithm`,
/// say) could hand over an RSA key labelled as ECDSA and have OpenSSL quietly
/// verify it as RSA.
///
/// # Errors
///
/// Returns [`BackendError::UnsupportedAlgorithm`] when the key and algorithm
/// disagree, or when the algorithm is absent from this build (ML-DSA on an
/// OpenSSL older than 3.5), and [`BackendError::Other`] when the public key or
/// signature cannot be parsed.
pub fn verify_signature(
    public_der: &[u8],
    message: &[u8],
    signature: &[u8],
    algorithm: SignAlgorithm,
) -> Result<bool, BackendError> {
    let pkey =
        PKey::public_key_from_der(public_der).map_err(|e| ossl_err("Decode public key", &e))?;
    check_key_accepted("Verify", algorithm, key_algorithm_of(&pkey)?)?;
    verify_with_key(&pkey, message, signature, algorithm)
}

/// Parse imported private key material in either encoding.
///
/// PEM says what it is in its first line, so material that starts with a
/// preamble is read as PEM and everything else as DER. An encrypted key is
/// opened with the passphrase when one is given and refused by name when none
/// is, rather than failing as a parse error. A passphrase given for a key that
/// is not encrypted is refused too: the step records that a passphrase was
/// supplied, and that record has to mean it was used.
///
/// Separate from [`parse_private_key_der`], which unwrapping uses: a wrapped
/// key is always DER, so accepting PEM there would accept material no wrap
/// produces.
fn parse_imported_private_key(
    bytes: &[u8],
    passphrase: Option<&[u8]>,
) -> Result<PKey<Private>, BackendError> {
    let parsed = if bytes.trim_ascii_start().starts_with(b"-----BEGIN") {
        parse_pem_private_key(bytes, passphrase)?
    } else {
        parse_der_private_key(bytes, passphrase)?
    };
    match (parsed, passphrase) {
        (Parsed::Plain(_), Some(_)) => Err(BackendError::InvalidData(
            "a passphrase was supplied, but this private key is not encrypted, so it was \
             not used"
                .to_string(),
        )),
        (Parsed::Plain(key) | Parsed::Opened(key), _) => Ok(key),
    }
}

/// A private key that parsed, and whether a passphrase was needed to do it.
enum Parsed {
    /// Read as it was, with no passphrase asked for.
    Plain(PKey<Private>),
    /// Decrypted with the passphrase.
    Opened(PKey<Private>),
}

/// What the parser says when the material wants a passphrase.
fn refuse_encrypted(encoding: &str, passphrase: Option<&[u8]>) -> BackendError {
    match passphrase {
        Some(_) => BackendError::InvalidData(format!(
            "the passphrase does not open this encrypted {encoding} private key"
        )),
        None => BackendError::InvalidData(format!(
            "this is an encrypted {encoding} private key, and the ceremony supplies no \
             passphrase to open it. Read one with 'enter_secret' and name it as 'passphrase' \
             beside the material."
        )),
    }
}

/// Parse a PEM private key, encrypted or not.
///
/// Always the callback form, never `private_key_from_pem`. That one hands
/// OpenSSL a null callback, and OpenSSL's own default reads a passphrase
/// from the terminal, which in a running ceremony is a prompt written over
/// the frontend. This callback answers from what the ceremony holds, or with
/// nothing, so an encrypted key with no passphrase fails to parse instead of
/// blocking.
///
/// It is also how the encryption is detected. OpenSSL asks for a passphrase
/// exactly when the block is encrypted, in every encoding it knows, which is
/// a stronger test than matching the header strings each encoding happens to
/// use: PKCS#8 says so in the preamble, and the traditional format that
/// `openssl genrsa -traditional -aes256` still writes says so in RFC 1421
/// headers inside an ordinary one.
fn parse_pem_private_key(bytes: &[u8], passphrase: Option<&[u8]>) -> Result<Parsed, BackendError> {
    let asked = std::cell::Cell::new(false);
    let parsed = PKey::private_key_from_pem_callback(bytes, |buf| {
        asked.set(true);
        match passphrase {
            Some(passphrase) if passphrase.len() <= buf.len() => {
                if let Some(slot) = buf.get_mut(..passphrase.len()) {
                    slot.copy_from_slice(passphrase);
                }
                Ok(passphrase.len())
            }
            _ => Ok(0),
        }
    });
    match parsed {
        Ok(key) if asked.get() => Ok(Parsed::Opened(key)),
        Ok(key) => Ok(Parsed::Plain(key)),
        Err(_) if asked.get() => Err(refuse_encrypted("PEM", passphrase)),
        Err(e) => Err(ossl_err("Parse PEM private key", &e)),
    }
}

/// Parse a DER private key, as PKCS#8 `EncryptedPrivateKeyInfo` when the
/// plain encodings refuse it.
///
/// The plain parse runs first whether or not a passphrase was given, so a
/// passphrase supplied for material that never needed one is found rather
/// than swallowed.
fn parse_der_private_key(bytes: &[u8], passphrase: Option<&[u8]>) -> Result<Parsed, BackendError> {
    let plain = match parse_private_key_der(bytes) {
        Ok(key) => return Ok(Parsed::Plain(key)),
        Err(e) => e,
    };
    // Structural test: which DER declares itself encrypted. Without it a
    // plain parse failure of any other kind would be reported as a wrong
    // passphrase.
    if !looks_like_encrypted_pkcs8(bytes) {
        return Err(plain);
    }
    match passphrase {
        Some(passphrase) => PKey::private_key_from_pkcs8_passphrase(bytes, passphrase)
            .map(Parsed::Opened)
            .map_err(|_| refuse_encrypted("DER", Some(passphrase))),
        None => Err(refuse_encrypted("DER", None)),
    }
}

/// Whether DER is a PKCS#8 `EncryptedPrivateKeyInfo`: a SEQUENCE whose first
/// element is an `AlgorithmIdentifier` naming PBES2 or a PKCS#12 PBE scheme.
///
/// A plain `PrivateKeyInfo` starts with an INTEGER version instead, which is
/// the one byte that tells the two apart.
fn looks_like_encrypted_pkcs8(bytes: &[u8]) -> bool {
    // SEQUENCE, a length of one to four bytes, then SEQUENCE (the algorithm
    // identifier) rather than INTEGER (the version of a plain key).
    let Some((&0x30, rest)) = bytes.split_first() else {
        return false;
    };
    let Some((&first, rest)) = rest.split_first() else {
        return false;
    };
    let skip = if first & 0x80 == 0 {
        0
    } else {
        usize::from(first & 0x7f)
    };
    rest.get(skip) == Some(&0x30)
}

/// Parse a private key from DER bytes, trying PKCS#8, traditional PKCS#1 (RSA),
/// and traditional SEC1 (EC) in sequence.
///
/// `private_key_to_der()` emits PKCS#1 for RSA and SEC1 for EC keys. OpenSSL's
/// `d2i_AutoPrivateKey` (called by `PKey::private_key_from_der`) handles PKCS#8
/// and PKCS#1 RSA but not SEC1 EC, which is the gap the third leg covers.
fn parse_private_key_der(bytes: &[u8]) -> Result<PKey<Private>, BackendError> {
    PKey::private_key_from_der(bytes)
        .or_else(|_| Rsa::private_key_from_der(bytes).and_then(PKey::from_rsa))
        .or_else(|_| EcKey::private_key_from_der(bytes).and_then(PKey::from_ec_key))
        .map_err(|e| ossl_err("Parse private key material", &e))
}

/// A software key has no PIN and no touch, so it enforces no access policy,
/// `never` included: an explicit value is a promise.
fn refuse_access_policy(policy: &KeyPolicy) -> Result<(), BackendError> {
    if policy.access.is_empty() {
        Ok(())
    } else {
        Err(BackendError::OperationNotPermitted(
            "a software key has no PIN or touch to enforce an access policy".to_string(),
        ))
    }
}

impl KeyStoreBackend for OpenSslBackend {
    fn generate_key(&mut self, spec: KeySpec) -> Result<KeyMetadata, BackendError> {
        refuse_access_policy(&spec.policy)?;
        spec.policy.check_usages(spec.algorithm)?;
        // Selected by the algorithm's own property rather than by listing the
        // symmetric variants here, so a symmetric algorithm added to the SDK
        // is generated by this backend without an edit.
        if let Some(length) = spec.algorithm.key_bytes() {
            let secret = random_bytes(length)?;
            return self.store_secret(spec.algorithm, spec.label, secret, spec.policy);
        }
        let pkey = match spec.algorithm {
            KeyAlgorithm::Rsa2048 => {
                let rsa = Rsa::generate(2048).map_err(|e| ossl_err("RSA-2048 keygen", &e))?;
                PKey::from_rsa(rsa).map_err(|e| ossl_err("PKey from RSA-2048", &e))?
            }
            KeyAlgorithm::Rsa4096 => {
                let rsa = Rsa::generate(4096).map_err(|e| ossl_err("RSA-4096 keygen", &e))?;
                PKey::from_rsa(rsa).map_err(|e| ossl_err("PKey from RSA-4096", &e))?
            }
            KeyAlgorithm::EcdsaP256 | KeyAlgorithm::EcdsaP384 => {
                let (nid, name) = if spec.algorithm == KeyAlgorithm::EcdsaP384 {
                    (Nid::SECP384R1, "ECDSA-P384")
                } else {
                    (Nid::X9_62_PRIME256V1, "ECDSA-P256")
                };
                let group = EcGroup::from_curve_name(nid)
                    .map_err(|e| ossl_err(&format!("Load {name} group"), &e))?;
                let ec_key =
                    EcKey::generate(&group).map_err(|e| ossl_err(&format!("{name} keygen"), &e))?;
                PKey::from_ec_key(ec_key).map_err(|e| ossl_err(&format!("PKey from {name}"), &e))?
            }
            KeyAlgorithm::Ed25519 => {
                PKey::generate_ed25519().map_err(|e| ossl_err("Ed25519 keygen", &e))?
            }
            KeyAlgorithm::MlDsa44 | KeyAlgorithm::MlDsa65 | KeyAlgorithm::MlDsa87 => {
                generate_ml_dsa(spec.algorithm)?
            }
            KeyAlgorithm::MlKem512 | KeyAlgorithm::MlKem768 | KeyAlgorithm::MlKem1024 => {
                generate_ml_kem(spec.algorithm)?
            }
            other => {
                return Err(BackendError::UnsupportedAlgorithm(format!(
                    "Algorithm {other} not yet implemented for OpenSslBackend"
                )));
            }
        };
        self.store_key(spec.algorithm, spec.label, pkey, spec.policy)
    }

    fn import_key(
        &mut self,
        spec: KeySpec,
        key_bytes: &[u8],
        passphrase: Option<&[u8]>,
    ) -> Result<KeyMetadata, BackendError> {
        refuse_access_policy(&spec.policy)?;
        spec.policy.check_usages(spec.algorithm)?;
        // A symmetric key is its own bytes. Selected by the algorithm because
        // nothing in the bytes distinguishes a 32-byte secret from anything
        // else of that length, so the caller has to say which it means.
        if let Some(length) = spec.algorithm.key_bytes() {
            if passphrase.is_some() {
                return Err(BackendError::InvalidData(format!(
                    "{} is a raw key with nothing to decrypt, so a passphrase cannot apply to it",
                    spec.algorithm
                )));
            }
            if key_bytes.len() != length {
                return Err(BackendError::InvalidData(format!(
                    "{} is a {length}-byte key, and this is {}",
                    spec.algorithm,
                    key_bytes.len()
                )));
            }
            return self.store_secret(
                spec.algorithm,
                spec.label,
                Zeroizing::new(key_bytes.to_vec()),
                spec.policy,
            );
        }
        let pkey = parse_imported_private_key(key_bytes, passphrase)?;
        // Declared and actual must agree, as they must at unwrap. Storing the
        // material under a name the key does not answer to would put that name
        // in the transcript.
        let actual = key_algorithm_of(&pkey)?;
        if actual != spec.algorithm {
            return Err(BackendError::InvalidData(format!(
                "the ceremony declares '{}' is {}, but the material is {actual}",
                spec.label, spec.algorithm
            )));
        }
        self.store_key(spec.algorithm, spec.label, pkey, spec.policy)
    }

    fn export_public_key(&self, key_id: &KeyId) -> Result<PublicKeyDer, BackendError> {
        Ok(self.get_key(key_id)?.public_der()?.clone())
    }

    fn symmetric_key(&self, key_id: &KeyId) -> Result<KeyMetadata, BackendError> {
        let stored = self.get_key(key_id)?;
        if !stored.algorithm.is_symmetric() {
            return Err(BackendError::KeyNotFound(format!(
                "'{key_id}' is {}, not a symmetric key",
                stored.algorithm
            )));
        }
        Ok(describe(key_id, stored))
    }

    fn list_keys(&self) -> Result<Vec<KeyMetadata>, BackendError> {
        Ok(self
            .keys
            .iter()
            .map(|(key_id, stored)| describe(key_id, stored))
            .collect())
    }

    /// The key leaves this process's memory. Nothing else held it.
    fn delete_key(&mut self, key_id: &KeyId) -> Result<KeyDeletion, BackendError> {
        self.keys
            .remove(key_id)
            .ok_or_else(|| BackendError::KeyNotFound(key_id.to_string()))?;
        Ok(KeyDeletion::Destroyed)
    }
}

/// What names a stored key.
fn describe(key_id: &KeyId, stored: &StoredKey) -> KeyMetadata {
    let (public_key, check_value) = match &stored.material {
        KeyMaterial::Asymmetric { public_der, .. } => (Some(public_der.clone()), None),
        KeyMaterial::Symmetric { check_value, .. } => (None, Some(check_value.clone())),
    };
    KeyMetadata {
        key_id: key_id.clone(),
        algorithm: stored.algorithm,
        label: stored.label.clone(),
        public_key,
        check_value,
    }
}

impl SignBackend for OpenSslBackend {
    fn sign(
        &mut self,
        key_id: &KeyId,
        message: &[u8],
        algorithm: SignAlgorithm,
    ) -> Result<Vec<u8>, BackendError> {
        let key = self.get_key(key_id)?;
        key.policy.require(KeyUsages::SIGN, "sign")?;
        check_key_accepted("Sign", algorithm, key.algorithm)?;
        sign_with_key(key.pkey()?, message, algorithm)
    }
}

impl VerifyBackend for OpenSslBackend {
    fn verify_public_key(
        &mut self,
        key: &PublicKeyDer,
        message: &[u8],
        signature: &[u8],
        algorithm: SignAlgorithm,
    ) -> Result<bool, BackendError> {
        verify_signature(key.as_bytes(), message, signature, algorithm)
    }
}

impl RandomBackend for OpenSslBackend {
    fn generate_random(&mut self, len: usize) -> Result<Vec<u8>, BackendError> {
        Ok(random_bytes(len)?.to_vec())
    }
}

impl KeyDecryptBackend for OpenSslBackend {
    fn decrypt_key(
        &mut self,
        key_id: &KeyId,
        encrypted: &[u8],
        protection: KeyProtection,
    ) -> Result<Zeroizing<Vec<u8>>, BackendError> {
        if protection != KeyProtection::RsaOaepSha256 {
            return Err(BackendError::UnsupportedAlgorithm(format!(
                "this backend decrypts a key protected with RSA-OAEP-SHA256, not {protection}"
            )));
        }
        let key = self.get_key(key_id)?;
        key.policy.require(KeyUsages::UNWRAP, "open a data key")?;
        let private = key.pkey()?;
        if private.id() != Id::RSA {
            return Err(BackendError::UnsupportedAlgorithm(format!(
                "a key protected with {protection} decrypts under an RSA key, and '{}' is {}",
                key.label, key.algorithm
            )));
        }
        // OpenSSL's error names the check that failed, which is what the trait
        // says not to reveal: every failure gets one message.
        rsa_oaep_decrypt(private, encrypted).map_err(|_| {
            BackendError::InvalidData(format!(
                "the ciphertext does not decrypt under '{}'",
                key.label
            ))
        })
    }
}

impl KeyAgreementBackend for OpenSslBackend {
    fn agree(&mut self, key_id: &KeyId, peer: &PublicKeyDer) -> Result<AgreedSecret, BackendError> {
        let key = self.get_key(key_id)?;
        let private = key.pkey()?;
        if private.id() != Id::EC {
            return Err(BackendError::UnsupportedAlgorithm(format!(
                "a key agreement runs under an EC key, and '{}' is {}",
                key.label, key.algorithm
            )));
        }
        key.policy.require(KeyUsages::DERIVE, "open a data key")?;
        // Parsing the point checks that it is on its curve.
        let peer = PKey::public_key_from_der(peer.as_bytes()).map_err(|e| {
            BackendError::InvalidData(format!("the peer is not a public key on its curve: {e}"))
        })?;
        // OpenSSL refuses a peer on another curve too, as "different
        // parameters"; this says which curves.
        let peer_algorithm = key_algorithm_of(&peer)?;
        if peer_algorithm != key.algorithm {
            return Err(BackendError::InvalidData(format!(
                "the peer key is {peer_algorithm}, and '{}' is {}: an agreement needs one curve",
                key.label, key.algorithm
            )));
        }
        ecdh(private, &peer)
    }
}

/// `id-ce-subjectKeyIdentifier` (RFC 5280 §4.2.1.2).
const SUBJECT_KEY_IDENTIFIER_OID: &str = "2.5.29.14";

/// Refuse to hand out private key material the policy keeps inside.
///
/// Both wrap paths export the target key to DER before encrypting it, so a key
/// generated as non-extractable cannot be wrapped by this backend at all.
/// `extractable: false` is the default, so a ceremony that wraps a key it
/// generated has to say otherwise.
fn permits_export(key: &StoredKey) -> Result<(), BackendError> {
    if key.policy.extractable {
        return Ok(());
    }
    Err(BackendError::OperationNotPermitted(format!(
        "key '{}' was generated as non-extractable, so it cannot be wrapped. \
         Add `policy: {{ extractable: true }}` to the step that generates it, \
         or leave the key where it is.",
        key.label
    )))
}

/// Refuse to return a key's value unless its policy allows it.
///
/// Returning the value requires both `sensitive: false` and
/// `extractable: true`, as in PKCS#11. A software backend could return the
/// bytes regardless, so the policy check is the only guard.
fn permits_value_export(key: &StoredKey) -> Result<(), BackendError> {
    if !key.policy.sensitive && key.policy.extractable {
        return Ok(());
    }
    Err(BackendError::OperationNotPermitted(format!(
        "the policy of key '{}' keeps its value inside the backend. To let the \
         value leave, give the step that generates, imports or unwraps it \
         `policy: {{ sensitive: false, extractable: true }}`.",
        key.label
    )))
}

/// Create a CMS recipient certificate carrying a public key.
///
/// OpenSSL's CMS encrypt API requires an X.509 certificate rather than a bare
/// public key, and reads only the subject public key from it. The certificate
/// is never stored, and its signature is never validated.
///
/// The signature therefore comes from a throwaway key, never from the
/// recipient's own. Signing with the recipient key would silently require it
/// to be a signing key, which excludes every KEM. An ML-KEM key encapsulates
/// and cannot sign at all.
fn cert_for_public_key(
    recipient_public_key: &PKeyRef<impl openssl::pkey::HasPublic>,
    key_identifier: &cms::RecipientIdentifier,
) -> Result<openssl::x509::X509, BackendError> {
    // Refuse a key that cannot receive a wrap here, where the key type is
    // known and the message can name the problem. Left to OpenSSL, an Ed25519
    // recipient fails as "operation not supported for this keytype", and an
    // X25519 one encrypts and only fails later while serialising the result.
    let algorithm = key_algorithm_of(recipient_public_key)?;
    if !crate::ML_KEM_AVAILABLE && algorithm.is_kem() {
        return Err(unsupported_ml_kem(algorithm));
    }
    if !algorithm.can_receive_wrap() {
        return Err(cannot_receive_wrap(algorithm));
    }

    let signing_key = throwaway_signer()?;
    build_cert(&signing_key, recipient_public_key, key_identifier)
}

/// The refusal for a recipient key that signs and does not encapsulate.
fn cannot_receive_wrap(algorithm: KeyAlgorithm) -> BackendError {
    BackendError::UnsupportedAlgorithm(format!(
        "{algorithm} cannot be a recipient: it only signs. Wrap to an RSA, EC or \
         ML-KEM key instead."
    ))
}

/// A signing key for a certificate nobody verifies.
///
/// P-256 rather than RSA because the signature is never checked and the key is
/// discarded with the certificate: the only property that matters is that
/// producing it is cheap, and RSA-2048 generation is some two hundred times
/// slower.
fn throwaway_signer() -> Result<PKey<Private>, BackendError> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)
        .map_err(|e| ossl_err("Load P-256 group", &e))?;
    let key = EcKey::generate(&group).map_err(|e| ossl_err("Generate throwaway signer", &e))?;
    PKey::from_ec_key(key).map_err(|e| ossl_err("Wrap throwaway signer", &e))
}

/// Build an X.509 cert with the given subject public key, signed by the given signing key.
///
/// The cert carries `key_identifier` as its subject key identifier. CMS uses
/// it to name the recipient, so a blob identifies the key it was wrapped to
/// and unwrapping under the wrong key fails as a missing recipient rather than
/// as a cipher error.
fn build_cert(
    signing_key: &PKeyRef<Private>,
    subject_pub: &PKeyRef<impl openssl::pkey::HasPublic>,
    key_identifier: &cms::RecipientIdentifier,
) -> Result<openssl::x509::X509, BackendError> {
    let mut builder = X509Builder::new().map_err(|e| ossl_err("X509 builder", &e))?;
    builder
        .set_version(2)
        .map_err(|e| ossl_err("X509 set version", &e))?;
    builder
        .set_pubkey(subject_pub)
        .map_err(|e| ossl_err("X509 set pubkey", &e))?;

    let mut name_builder = X509NameBuilder::new().map_err(|e| ossl_err("X509 name builder", &e))?;
    name_builder
        .append_entry_by_text("CN", "rite-keywrap")
        .map_err(|e| ossl_err("X509 set CN", &e))?;
    let name = name_builder.build();

    builder
        .set_issuer_name(&name)
        .map_err(|e| ossl_err("X509 set issuer", &e))?;
    builder
        .set_subject_name(&name)
        .map_err(|e| ossl_err("X509 set subject", &e))?;

    let serial = BigNum::from_u32(1)
        .and_then(|bn| bn.to_asn1_integer())
        .map_err(|e| ossl_err("X509 serial number", &e))?;
    builder
        .set_serial_number(&serial)
        .map_err(|e| ossl_err("X509 set serial", &e))?;

    let not_before =
        Asn1Time::days_from_now(0).map_err(|e| ossl_err("X509 not_before time", &e))?;
    let not_after =
        Asn1Time::days_from_now(365).map_err(|e| ossl_err("X509 not_after time", &e))?;
    builder
        .set_not_before(&not_before)
        .map_err(|e| ossl_err("X509 set not_before", &e))?;
    builder
        .set_not_after(&not_after)
        .map_err(|e| ossl_err("X509 set not_after", &e))?;

    // extnValue for subjectKeyIdentifier is a DER OCTET STRING wrapping the
    // identifier, so the identifier is prefixed with its own tag and length.
    let length = u8::try_from(key_identifier.as_bytes().len())
        .ok()
        .filter(|length| *length < 0x80)
        .ok_or_else(|| BackendError::Other("subject key identifier is too long".to_string()))?;
    let mut extn_value = vec![0x04, length];
    extn_value.extend_from_slice(key_identifier.as_bytes());
    let extn_value = Asn1OctetString::new_from_bytes(&extn_value)
        .map_err(|e| ossl_err("Encode subject key identifier", &e))?;
    let ski_oid = Asn1Object::from_str(SUBJECT_KEY_IDENTIFIER_OID)
        .map_err(|e| ossl_err("Look up subjectKeyIdentifier OID", &e))?;
    let ski = X509Extension::new_from_der(&ski_oid, false, &extn_value)
        .map_err(|e| ossl_err("Build subject key identifier extension", &e))?;
    builder
        .append_extension(ski)
        .map_err(|e| ossl_err("X509 add subject key identifier", &e))?;

    builder
        .sign(signing_key, MessageDigest::sha256())
        .map_err(|e| ossl_err("X509 sign", &e))?;

    Ok(builder.build())
}

/// CMS-encrypt `key_material` to an ML-KEM recipient certificate, and read
/// back what the encryption did.
///
/// OpenSSL writes the RFC 9629 `KEMRecipientInfo`, which Rite has no writer
/// for. `CMS_encrypt` takes a certificate rather than a bare public key, which
/// [`cert_for_public_key`] builds. An RSA or EC recipient is sealed by
/// [`cms_seal_to_public`] instead, because `CMS_encrypt` writes those as
/// PKCS#1 v1.5 and the X9.63 KDF over SHA-1, and rust-openssl has no binding
/// to change either.
///
/// The content cipher is AES-256-GCM, which produces `AuthEnvelopedData`
/// (RFC 5083). `CMS_USE_KEYID` names the recipient by the certificate's
/// subject key identifier rather than by issuer and serial.
fn cms_encrypt(cert: openssl::x509::X509, key_material: &[u8]) -> Result<WrappedKey, BackendError> {
    let mut certs = openssl::stack::Stack::new().map_err(|e| ossl_err("Create cert stack", &e))?;
    certs
        .push(cert)
        .map_err(|e| ossl_err("Push cert to stack", &e))?;

    let cms = CmsContentInfo::encrypt(
        &certs,
        key_material,
        Cipher::aes_256_gcm(),
        openssl::cms::CMSOptions::BINARY | openssl::cms::CMSOptions::USE_KEYID,
    )
    .map_err(|e| ossl_err("CMS encrypt", &e))?;

    let data = cms.to_der().map_err(|e| ossl_err("CMS to DER", &e))?;
    WrappedKey::from_cms(data).map_err(|e| BackendError::InvalidData(e.to_string()))
}

/// Seal `payload` into a CMS `AuthEnvelopedData` addressed to an RSA or EC
/// public key, and read back what was written.
///
/// The recipient info is the one `encrypt_data` writes, from
/// [`recipient_info_for`]: RSAES-OAEP with SHA-256 for RSA, ECDH with the
/// X9.63 KDF over SHA-256 or SHA-384 for P-256 and P-384. The content key and
/// the ephemeral key are drawn from `random`.
fn cms_seal_to_public(
    recipient: &cms::Recipient,
    payload: &[u8],
    random: &mut dyn RandomBackend,
) -> Result<WrappedKey, BackendError> {
    let cek = Zeroizing::new(random.generate_random(32)?);
    let data = seal_envelope(recipient_info_for(recipient, &cek, random)?, &cek, payload)?;
    WrappedKey::from_cms(data).map_err(|e| BackendError::InvalidData(e.to_string()))
}

/// Undo [`cms_seal_to_public`] under the keypair `kek` holds.
///
/// The opening runs the operations `decrypt_data` asks of a backend:
/// RSA-OAEP for a key transport recipient, ECDH and the X9.63 KDF for a key
/// agreement.
///
/// OpenSSL's CMS decrypt opens an ML-KEM recipient, and a container the CMS
/// reader does not read when it names the key by the fingerprint an older Rite
/// wrote. That older Rite wrote
/// forms the reader refuses by name, PKCS#1 v1.5 key transport and the SHA-1
/// KDF, which `CMS_encrypt` chooses when nothing else is set, so those still
/// open here, and the padding check Bleichenbacher's attack queries runs.
/// Refusing them belongs to a ceremony-wide policy level Rite does not have
/// yet. The same forms sealed elsewhere name the key otherwise and are
/// refused with the reader's reason.
///
/// If OpenSSL fails too, the error carries both answers, since the reader's is
/// usually the one that says what is wrong with a container Rite wrote. An
/// ML-KEM container gets OpenSSL's alone: OpenSSL opens more of them than the
/// reader reads, so the reader's refusal need not be why this one failed.
fn cms_open_under_keypair(kek: &StoredKey, der: &[u8]) -> Result<Zeroizing<Vec<u8>>, BackendError> {
    let private = kek.pkey()?;
    let envelope = match cms::read_auth_enveloped(der) {
        Ok(envelope) => envelope,
        Err(read) => {
            // OpenSSL opens what the reader does not, but only an ML-KEM
            // container, or one an older
            // Rite wrote, which names the key by its fingerprint. Another form
            // the reader refuses, sealed elsewhere, stays refused, with the
            // reader's reason.
            let facts = cms::describe(der).ok();
            let kem = facts.as_ref().is_some_and(|facts| {
                facts.description.recipient_info == Some(rite_sdk::RecipientInfoKind::Kemri)
            });
            let fingerprint = kek.public_der()?.fingerprint();
            let older_rite = facts
                .as_ref()
                .and_then(|facts| facts.recipient_key_identifier.as_ref())
                .is_some_and(|named| named.is_fingerprint(&fingerprint));
            if !kem && !older_rite {
                return Err(BackendError::InvalidData(format!(
                    "this container does not open under '{}': {read}",
                    kek.label
                )));
            }
            return openssl_cms_decrypt(private, der).map_err(|decrypt| {
                if kem {
                    return decrypt;
                }
                BackendError::InvalidData(format!(
                    "this container does not open under '{}': as Rite reads CMS, {read}; \
                     through OpenSSL, {decrypt}",
                    kek.label
                ))
            });
        }
    };

    // The `openssl` crate binds no decapsulation, so OpenSSL opens the whole
    // container. It decrypts whatever the identifier is, a certificate's own
    // included.
    if matches!(envelope.recipient, cms::RecipientInfo::Kem(_)) {
        return openssl_cms_decrypt(private, der);
    }

    // Checked before any decrypt, as for a symmetric key: the content tag
    // authenticates the content and nothing around it.
    let public = kek.public_der()?;
    let identifier = envelope.recipient.key_identifier();
    if !identifier.names_key(public) {
        return Err(BackendError::InvalidData(format!(
            "this blob is addressed to the key identified by {identifier}, and '{}' is \
             identified by {}",
            kek.label,
            cms::describe_key_names(public)
        )));
    }

    let cek = match &envelope.recipient {
        cms::RecipientInfo::KeyTransport { encrypted_key, .. } => {
            if private.id() != Id::RSA {
                return Err(BackendError::UnsupportedAlgorithm(format!(
                    "this container's recipient is a {}, which opens under an RSA key, and \
                     '{}' is {}",
                    envelope.recipient.kind(),
                    kek.label,
                    kek.algorithm
                )));
            }
            rsa_oaep_decrypt(private, encrypted_key)?
        }
        cms::RecipientInfo::KeyAgreement(agreed) => {
            let ephemeral = agreed
                .ephemeral_key(public)
                .map_err(|e| BackendError::InvalidData(e.to_string()))?;
            let peer = PKey::public_key_from_der(ephemeral.as_bytes()).map_err(|e| {
                BackendError::InvalidData(format!(
                    "the ephemeral key is not a public key on its curve: {e}"
                ))
            })?;
            open_key_agreement(agreed, &ecdh(private, &peer)?)?
        }
        other => {
            return Err(BackendError::InvalidData(format!(
                "this container's recipient is a {}, which '{}' does not open",
                other.kind(),
                kek.label
            )));
        }
    };
    crate::content::open_content(
        &cek,
        &crate::content::SealedContent {
            nonce: envelope.nonce,
            ciphertext: envelope.ciphertext,
            tag: envelope.tag,
        },
    )
}

/// Open a CMS container with OpenSSL, under the keypair it is addressed to.
fn openssl_cms_decrypt(
    private: &PKeyRef<Private>,
    der: &[u8],
) -> Result<Zeroizing<Vec<u8>>, BackendError> {
    // The caller decided the container may open; the private key alone
    // decides whether it does.
    CmsContentInfo::from_der(der)
        .map_err(|e| ossl_err("Parse CMS DER", &e))?
        .decrypt_without_cert_check(private)
        .map(Zeroizing::new)
        .map_err(|e| ossl_err("CMS decrypt", &e))
}

/// The target key in the encoding a recipient expects.
///
/// PKCS#8 `PrivateKeyInfo` rather than the algorithm-native form: PKCS#11
/// names it the recommended encoding for a wrapped private key, cloud KMS
/// import rejects PKCS#1, and one encoding means an unwrapping implementation
/// needs no per-algorithm branch.
///
/// Zeroizing: this buffer holds the plaintext private key; wipe it on drop
/// rather than leaving it in freed heap memory.
fn wrappable_key_material(target: &StoredKey) -> Result<Zeroizing<Vec<u8>>, BackendError> {
    match &target.material {
        KeyMaterial::Asymmetric { pkey, .. } => Ok(Zeroizing::new(
            pkey.private_key_to_pkcs8()
                .map_err(|e| ossl_err("Export key material for wrapping", &e))?,
        )),
        // A symmetric key travels as its own bytes. That is what PKCS#11 key
        // wrap produces and what a cloud KMS symmetric import accepts; PKCS#8
        // has no settled encoding for one.
        KeyMaterial::Symmetric { secret, .. } => Ok(secret.clone()),
    }
}

/// RSAES-OAEP with SHA-256 over `payload`, as raw ciphertext.
///
/// The output is exactly the modulus size. The payload ceiling is
/// `k - 2*hLen - 2`, and an over-size payload is refused by OpenSSL rather
/// than truncated; the message here names the ceiling and the way past it,
/// because the alternative is an operator reading "data too large for key
/// size" in the middle of a ceremony.
fn rsa_oaep_encrypt(
    recipient: &PKeyRef<impl openssl::pkey::HasPublic>,
    payload: &[u8],
) -> Result<Vec<u8>, BackendError> {
    let capacity = oaep_capacity(recipient)?;
    if payload.len() > capacity {
        return Err(BackendError::InvalidData(format!(
            "this key is {} bytes and RSA-OAEP under this recipient carries at most \
             {capacity}. Wrap it with {} instead, which has no such ceiling.",
            payload.len(),
            WrapScheme::RsaAesKeyWrapSha256
        )));
    }
    let mut ctx = PkeyCtx::new(recipient).map_err(|e| ossl_err("RSA-OAEP context", &e))?;
    ctx.encrypt_init()
        .map_err(|e| ossl_err("RSA-OAEP encrypt init", &e))?;
    configure_oaep(&mut ctx)?;
    let mut out = Vec::new();
    ctx.encrypt_to_vec(payload, &mut out)
        .map_err(|e| ossl_err("RSA-OAEP encrypt", &e))?;
    Ok(out)
}

/// Undo [`rsa_oaep_encrypt`].
fn rsa_oaep_decrypt(
    recipient: &PKeyRef<Private>,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, BackendError> {
    let mut ctx = PkeyCtx::new(recipient).map_err(|e| ossl_err("RSA-OAEP context", &e))?;
    ctx.decrypt_init()
        .map_err(|e| ossl_err("RSA-OAEP decrypt init", &e))?;
    configure_oaep(&mut ctx)?;
    let mut out = Zeroizing::new(Vec::new());
    ctx.decrypt_to_vec(ciphertext, &mut out)
        .map_err(|e| ossl_err("RSA-OAEP decrypt", &e))?;
    Ok(out)
}

/// Protect a content-encryption key for a public-key recipient.
///
/// An RSA-2048 or RSA-4096 recipient uses RSAES-OAEP with SHA-256, opened by
/// [`KeyDecryptBackend::decrypt_key`]. A P-256 or P-384 recipient uses
/// ECDH, the X9.63 KDF, and AES-256 Key Wrap, opened with
/// [`KeyAgreementBackend::agree`] and [`open_key_agreement`]. Both forms name
/// the recipient as `recipient` says.
///
/// For ECDH, the ephemeral private key is drawn from `random`. Whoever knows
/// it can derive the key-encryption key from the recipient's public key. The
/// caller supplies the content-encryption key.
///
/// # Errors
///
/// Returns [`BackendError::UnsupportedAlgorithm`] if the recipient is not
/// RSA-2048, RSA-4096, P-256, or P-384. Returns [`BackendError::Other`] if
/// the public key cannot be parsed or an OpenSSL operation fails. Returns
/// [`BackendError::InvalidData`] if the content key's length cannot be
/// carried by AES Key Wrap. Errors from `random` are returned as they are.
pub fn recipient_info_for(
    recipient: &cms::Recipient,
    cek: &[u8],
    random: &mut dyn RandomBackend,
) -> Result<cms::RecipientInfo, BackendError> {
    let key_identifier = recipient.identifier().clone();
    let public = PKey::public_key_from_der(recipient.public_key().as_bytes())
        .map_err(|e| ossl_err("Parse recipient public key", &e))?;
    // Refuses an RSA size or a curve outside the supported ones by name.
    let algorithm = key_algorithm_of(&public)?;

    if WrapScheme::RsaOaepSha256.accepts_recipient(algorithm) {
        return Ok(cms::RecipientInfo::KeyTransport {
            key_identifier,
            encrypted_key: rsa_oaep_encrypt(&public, cek)?,
        });
    }
    let Some(kdf) = cms::X963Kdf::for_recipient(algorithm) else {
        return Err(BackendError::UnsupportedAlgorithm(format!(
            "content is sealed to an RSA-2048, RSA-4096, P-256 or P-384 public key, and this \
             recipient is {algorithm}"
        )));
    };

    let ephemeral = generate_ephemeral(&public, random)?;
    let secret = ecdh(&ephemeral, &public)?;
    let mut agreed = cms::KeyAgreeRecipient {
        key_identifier,
        ephemeral_point: uncompressed_point(&ephemeral)?,
        ukm: None,
        kdf,
        wrapped_key: Vec::new(),
    };
    let kek = agreed_kek(&agreed, &secret)?;
    agreed.wrapped_key = aes_key_wrap(&kek, cek, KeyWrap::Plain, true)?;
    Ok(cms::RecipientInfo::KeyAgreement(agreed))
}

/// Derive the CMS key-encryption key and unwrap the content key.
///
/// `secret` is the agreed secret returned by
/// [`KeyAgreementBackend::agree`].
///
/// # Errors
///
/// Returns [`BackendError::InvalidData`] if the wrapped key fails its
/// integrity check.
pub fn open_key_agreement(
    agreed: &cms::KeyAgreeRecipient,
    secret: &AgreedSecret,
) -> Result<Zeroizing<Vec<u8>>, BackendError> {
    let kek = agreed_kek(agreed, secret)?;
    aes_key_wrap(&kek, &agreed.wrapped_key, KeyWrap::Plain, false)
        .map(Zeroizing::new)
        .map_err(|e| {
            BackendError::InvalidData(format!(
                "the content key does not unwrap under the agreed secret, which is what a \
                 secret agreed with another key gives: {e}"
            ))
        })
}

/// Recover the content-encryption key a KEM recipient carries, from the secret
/// the recipient's key decapsulated.
///
/// # Errors
///
/// Returns [`BackendError::InvalidData`] if the wrapped key fails its
/// integrity check, which is also what a ciphertext made for another key
/// gives: ML-KEM itself does not detect one.
pub fn open_kem(
    kem: &cms::KemRecipient,
    secret: &AgreedSecret,
) -> Result<Zeroizing<Vec<u8>>, BackendError> {
    let info = kem
        .other_info()
        .map_err(|e| BackendError::InvalidData(e.to_string()))?;
    let kek = hkdf_sha256(secret.kdf_input(), &info)?;
    aes_key_wrap(&kek, &kem.wrapped_key, KeyWrap::Plain, false)
        .map(Zeroizing::new)
        .map_err(|e| {
            BackendError::InvalidData(format!(
                "the content key does not unwrap under the decapsulated secret, which is what a \
                 container damaged or made for another key gives: {e}"
            ))
        })
}

/// A 256-bit key from HKDF with SHA-256 (RFC 5869) and no salt, as RFC 9629
/// derives a key-encryption key.
fn hkdf_sha256(secret: &[u8], info: &[u8]) -> Result<Zeroizing<Vec<u8>>, BackendError> {
    let mut derived = Zeroizing::new(vec![0; cms::AGREED_KEK_LEN]);
    let mut derive = || {
        let mut ctx = PkeyCtx::new_id(Id::HKDF)?;
        ctx.derive_init()?;
        ctx.set_hkdf_md(Md::sha256())?;
        ctx.set_hkdf_key(secret)?;
        ctx.add_hkdf_info(info)?;
        ctx.derive(Some(&mut derived))
    };
    derive().map_err(|e| ossl_err("derive a key with HKDF", &e))?;
    Ok(derived)
}

/// The key-encryption key RFC 5753 derives from an agreed secret.
fn agreed_kek(
    agreed: &cms::KeyAgreeRecipient,
    secret: &AgreedSecret,
) -> Result<Zeroizing<Vec<u8>>, BackendError> {
    let shared_info = agreed
        .shared_info()
        .map_err(|e| BackendError::InvalidData(e.to_string()))?;
    x963_kdf(
        agreed.kdf,
        secret.kdf_input(),
        &shared_info,
        cms::AGREED_KEK_LEN,
    )
}

/// The ANSI X9.63 KDF (SEC 1 §3.6.1): the hash of the secret, a 32-bit
/// big-endian counter from 1, and the shared info, repeated until `len`
/// bytes are out.
///
/// Written here because the `openssl` crate binds no KDF of this name. It is
/// one hash call for every length CMS asks of it.
fn x963_kdf(
    kdf: cms::X963Kdf,
    secret: &[u8],
    shared_info: &[u8],
    len: usize,
) -> Result<Zeroizing<Vec<u8>>, BackendError> {
    let digest = match kdf {
        cms::X963Kdf::Sha256 => MessageDigest::sha256(),
        cms::X963Kdf::Sha384 => MessageDigest::sha384(),
        other => {
            return Err(BackendError::UnsupportedAlgorithm(format!(
                "this backend does not derive with {other}"
            )));
        }
    };
    // Reserved whole up front, so the buffer never reallocates and leaves
    // derived bytes behind in a freed allocation.
    let mut out = Zeroizing::new(Vec::with_capacity(len.next_multiple_of(digest.size())));
    let mut counter: u32 = 1;
    while out.len() < len {
        let mut hasher =
            openssl::hash::Hasher::new(digest).map_err(|e| ossl_err("X9.63 KDF hash", &e))?;
        for part in [secret, &counter.to_be_bytes(), shared_info] {
            hasher
                .update(part)
                .map_err(|e| ossl_err("X9.63 KDF hash", &e))?;
        }
        // The digest is key material, wiped where it lands rather than copied
        // into a wiping buffer first.
        let mut block = hasher
            .finish()
            .map_err(|e| ossl_err("X9.63 KDF hash", &e))?;
        out.extend_from_slice(&block);
        zeroize::Zeroize::zeroize(&mut *block);
        counter = counter
            .checked_add(1)
            .ok_or_else(|| BackendError::InvalidData("X9.63 KDF counter overflow".into()))?;
    }
    out.truncate(len);
    Ok(out)
}

/// A fresh key pair on the curve of `peer`, with its private scalar drawn
/// from `random`.
///
/// `EcKey::generate` draws the scalar from OpenSSL's own generator, so this
/// function builds the scalar directly. It draws bytes the length of the
/// curve order and redraws until the scalar is between 1 and the order minus
/// one. A redraw occurs with probability about 2^-32 for P-256 and far less
/// for P-384.
fn generate_ephemeral(
    peer: &PKeyRef<impl HasPublic>,
    random: &mut dyn RandomBackend,
) -> Result<PKey<Private>, BackendError> {
    const DRAWS: usize = 16;
    let fail = |e: openssl::error::ErrorStack| ossl_err("Generate ephemeral key", &e);
    let peer = peer
        .ec_key()
        .map_err(|e| ossl_err("Read recipient EC key", &e))?;
    let group = peer.group();
    let mut ctx = openssl::bn::BigNumContext::new_secure().map_err(fail)?;
    let mut order = BigNum::new().map_err(fail)?;
    group.order(&mut order, &mut ctx).map_err(fail)?;
    let one = BigNum::from_u32(1).map_err(fail)?;
    let len = usize::try_from(order.num_bytes())
        .map_err(|_| BackendError::Other("EC group order has a negative length".into()))?;

    let mut scalar = SecretNumber(BigNum::new_secure().map_err(fail)?);
    for _ in 0..DRAWS {
        let bytes = Zeroizing::new(random.generate_random(len)?);
        scalar.0.copy_from_slice(&bytes).map_err(fail)?;
        if scalar.0 >= one && scalar.0 < order {
            scalar.0.set_const_time();
            let mut point = openssl::ec::EcPoint::new(group).map_err(fail)?;
            point
                .mul_generator2(group, &scalar.0, &mut ctx)
                .map_err(fail)?;
            let key = EcKey::from_private_components(group, &scalar.0, &point).map_err(fail)?;
            key.check_key().map_err(fail)?;
            return PKey::from_ec_key(key).map_err(fail);
        }
    }
    Err(BackendError::Other(format!(
        "the random source gave no valid EC private key in {DRAWS} draws"
    )))
}

/// A secret number, cleared when dropped. OpenSSL frees a `BigNum` without
/// clearing it, and this one is an ephemeral private key.
struct SecretNumber(BigNum);

impl Drop for SecretNumber {
    fn drop(&mut self) {
        self.0.clear();
    }
}

/// The point of an EC key, uncompressed, as an `originatorKey` carries it.
fn uncompressed_point(key: &PKeyRef<impl HasPublic>) -> Result<Vec<u8>, BackendError> {
    let key = key.ec_key().map_err(|e| ossl_err("Read EC key", &e))?;
    let mut ctx = openssl::bn::BigNumContext::new().map_err(|e| ossl_err("EC point", &e))?;
    key.public_key()
        .to_bytes(
            key.group(),
            openssl::ec::PointConversionForm::UNCOMPRESSED,
            &mut ctx,
        )
        .map_err(|e| ossl_err("Encode EC point", &e))
}

/// ECDH between a private key and a peer's public key: the x-coordinate of
/// the shared point.
fn ecdh(
    private: &PKeyRef<Private>,
    peer: &PKeyRef<impl HasPublic>,
) -> Result<AgreedSecret, BackendError> {
    let mut deriver =
        openssl::derive::Deriver::new(private).map_err(|e| ossl_err("ECDH context", &e))?;
    deriver
        .set_peer(peer)
        .map_err(|e| ossl_err("ECDH peer key", &e))?;
    // OpenSSL writes the x-coordinate at the field's full length.
    let mut secret = Zeroizing::new(Vec::new());
    *secret = deriver.derive_to_vec().map_err(|e| ossl_err("ECDH", &e))?;
    Ok(AgreedSecret::new(secret))
}

/// SHA-256 for both the OAEP digest and MGF1.
///
/// Set on every OAEP context, encrypt and decrypt alike. The digest is not
/// recoverable from the ciphertext, so the two sides have to agree out of
/// band, and the scheme name is where that agreement is written down.
fn configure_oaep<T>(ctx: &mut PkeyCtx<T>) -> Result<(), BackendError> {
    ctx.set_rsa_padding(Padding::PKCS1_OAEP)
        .map_err(|e| ossl_err("Set OAEP padding", &e))?;
    ctx.set_rsa_oaep_md(Md::sha256())
        .map_err(|e| ossl_err("Set OAEP digest", &e))?;
    ctx.set_rsa_mgf1_md(Md::sha256())
        .map_err(|e| ossl_err("Set OAEP MGF1 digest", &e))
}

/// The largest payload RSAES-OAEP with SHA-256 carries under this key.
///
/// RFC 8017 §7.1.1: `k - 2*hLen - 2`, so 190 bytes under RSA-2048 and 446
/// under RSA-4096.
fn oaep_capacity(key: &PKeyRef<impl openssl::pkey::HasPublic>) -> Result<usize, BackendError> {
    const SHA256_LEN: usize = 32;
    let modulus_bytes = key.size();
    modulus_bytes
        .checked_sub(2 * SHA256_LEN + 2)
        .ok_or_else(|| {
            BackendError::UnsupportedAlgorithm(format!(
                "a {modulus_bytes}-byte key is too small to carry an RSA-OAEP payload"
            ))
        })
}

/// Which of the two AES key wrap constructions to run.
#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyWrap {
    /// RFC 3394. The input must be a multiple of 8 bytes and at least 16.
    Plain,
    /// RFC 5649. Any input length.
    Padded,
}

impl KeyWrap {
    /// The name this construction goes by in an error message.
    fn label(self) -> &'static str {
        match self {
            KeyWrap::Plain => "AES-KW",
            KeyWrap::Padded => "AES-KWP",
        }
    }
}

/// AES Key Wrap under a KEK of any AES size.
///
/// `FLAG_WRAP_ALLOW` is set because OpenSSL's legacy path refuses a wrap
/// cipher without it. The provider path in 3.x does not need it, and setting
/// it changes nothing there.
fn aes_key_wrap(
    kek: &[u8],
    input: &[u8],
    kind: KeyWrap,
    encrypting: bool,
) -> Result<Vec<u8>, BackendError> {
    let label = kind.label();
    // RFC 3394 §2.2.1. OpenSSL refuses this too, with "invalid input length",
    // which does not say what the rule is or what to reach for instead.
    if kind == KeyWrap::Plain && encrypting && (input.len() < 16 || !input.len().is_multiple_of(8))
    {
        return Err(BackendError::InvalidData(format!(
            "AES-KW carries a payload that is a multiple of 8 bytes and at least 16, \
             and this one is {}. Wrap it with AES-KWP instead, which has no such rule.",
            input.len()
        )));
    }
    let mut ctx = CipherCtx::new().map_err(|e| ossl_err(&format!("{label} context"), &e))?;
    ctx.set_flags(CipherCtxFlags::FLAG_WRAP_ALLOW);
    let cipher = match (kek.len(), kind) {
        (16, KeyWrap::Plain) => WrapCipher::aes_128_wrap(),
        (24, KeyWrap::Plain) => WrapCipher::aes_192_wrap(),
        (32, KeyWrap::Plain) => WrapCipher::aes_256_wrap(),
        (16, KeyWrap::Padded) => WrapCipher::aes_128_wrap_pad(),
        (24, KeyWrap::Padded) => WrapCipher::aes_192_wrap_pad(),
        (32, KeyWrap::Padded) => WrapCipher::aes_256_wrap_pad(),
        (other, _) => {
            return Err(BackendError::InvalidData(format!(
                "an AES key wrap needs a 16, 24 or 32 byte KEK, not {other}"
            )));
        }
    };
    if encrypting {
        ctx.encrypt_init(Some(cipher), Some(kek), None)
            .map_err(|e| ossl_err(&format!("{label} wrap init"), &e))?;
    } else {
        ctx.decrypt_init(Some(cipher), Some(kek), None)
            .map_err(|e| ossl_err(&format!("{label} unwrap init"), &e))?;
    }
    // Reserved up front. A `Vec` that grows mid-operation leaves the partial
    // output in a freed allocation, and on the unwrap side that output is a key.
    // AES-KW adds one 8-byte block on the way out and removes it on the way
    // back, so the input length plus a block covers both directions.
    let mut out = Vec::with_capacity(input.len().saturating_add(8));
    ctx.cipher_update_vec(input, &mut out)
        .map_err(|e| ossl_err(&format!("{label} update"), &e))?;
    ctx.cipher_final_vec(&mut out)
        .map_err(|e| ossl_err(&format!("{label} final"), &e))?;
    Ok(out)
}

/// Wrap `payload` under a symmetric KEK.
///
/// The scheme names the KEK size, because the RFC 3394 and RFC 5649 object
/// identifiers are per-size and the output carries neither. A KEK of the wrong
/// size is refused here rather than silently producing a wrap the transcript
/// describes wrongly.
fn symmetric_wrap(
    kek: &StoredKey,
    payload: &[u8],
    scheme: WrapScheme,
) -> Result<WrappedKey, BackendError> {
    let Some(required) = scheme.required_kek() else {
        return Err(BackendError::UnsupportedAlgorithm(format!(
            "{scheme} does not wrap under a symmetric key"
        )));
    };
    if kek.algorithm != required {
        return Err(BackendError::UnsupportedAlgorithm(format!(
            "{scheme} wraps under a {required} key, and '{}' is {}",
            kek.label, kek.algorithm
        )));
    }
    let description = scheme.fixed_description().ok_or_else(|| {
        BackendError::UnsupportedAlgorithm(format!(
            "{scheme} is not a raw mechanism this backend produces"
        ))
    })?;
    let (secret, _) = kek.secret()?;
    let data = aes_key_wrap(secret, payload, key_wrap_kind(scheme)?, true)?;
    WrappedKey::new(scheme, description, data).map_err(|e| BackendError::InvalidData(e.to_string()))
}

/// Wrap `payload` into a CMS `AuthEnvelopedData` addressed to a symmetric KEK.
///
/// The same container the public-key path produces, with the
/// `KEKRecipientInfo` of RFC 5652 §6.2.3 in place of a key transport or
/// agreement recipient. So a wrap under a key both sides already hold is
/// evidence on the same terms as any other CMS wrap: the algorithms are in the
/// artifact, and `rite verify` re-derives them rather than trusting the record.
///
/// The recipient identifier is the KEK's check value, which is what the
/// transcript records and what a token displays, so a blob and a transcript
/// compare without either side holding the key.
fn cms_encrypt_kek(kek: &StoredKey, payload: &[u8]) -> Result<WrappedKey, BackendError> {
    let (secret, check_value) = kek.secret()?;
    if secret.len() != 32 {
        return Err(BackendError::UnsupportedAlgorithm(format!(
            "a CMS wrap under a symmetric key needs a 256-bit KEK, and '{}' is {}",
            kek.label, kek.algorithm
        )));
    }
    let data = cms_seal_to_kek(secret, check_value, payload)?;

    // Described by reading the artifact back, not by restating what was just
    // written. A description that disagreed with the bytes is exactly what
    // this path exists to make impossible.
    WrappedKey::from_cms(data).map_err(|e| BackendError::InvalidData(e.to_string()))
}

/// Seal `payload` into a CMS `AuthEnvelopedData` addressed to one symmetric
/// key, returning the DER.
///
/// The payload is bytes. CMS encrypts the content under a fresh
/// content-encryption key and encrypts only that key to the recipient, so
/// nothing here depends on what the content is: the same structure carries a
/// private key, a document, or a bundle. The key-shaped concerns, which key
/// the backend holds and what artifact type comes out, belong to the caller.
fn cms_seal_to_kek(
    secret: &[u8],
    check_value: &KeyCheckValue,
    payload: &[u8],
) -> Result<Vec<u8>, BackendError> {
    // A fresh content-encryption key per message, as RFC 5652 requires: the
    // KEK encrypts this, and this encrypts the content.
    let cek = random_bytes(32)?;
    let recipient = cms::RecipientInfo::Kek {
        key_identifier: check_value.into(),
        wrapped_key: aes_key_wrap(secret, &cek, KeyWrap::Plain, true)?,
    };
    seal_envelope(recipient, &cek, payload)
}

/// Encrypt `payload` under `cek` and write the `AuthEnvelopedData` that
/// carries it with `recipient`, which protects `cek`.
fn seal_envelope(
    recipient: cms::RecipientInfo,
    cek: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, BackendError> {
    let sealed = crate::content::seal_content(cek, payload)?;
    let envelope = cms::Envelope {
        recipient,
        nonce: sealed.nonce,
        ciphertext: sealed.ciphertext,
        tag: sealed.tag,
    };
    cms::write_auth_enveloped(&envelope).map_err(|e| BackendError::InvalidData(e.to_string()))
}

/// Undo [`cms_encrypt_kek`].
fn cms_decrypt_kek(
    kek: &StoredKey,
    wrapped: &WrappedKey,
) -> Result<Zeroizing<Vec<u8>>, BackendError> {
    let (secret, check_value) = kek.secret()?;
    cms_open_from_kek(secret, check_value, wrapped.data()).map_err(|e| match e {
        // Name the key the ceremony gave, which the crypto core cannot.
        BackendError::InvalidData(detail) if detail.starts_with("this blob is addressed") => {
            BackendError::InvalidData(format!("{detail}, and '{}' has {check_value}", kek.label))
        }
        other => other,
    })
}

/// Undo [`cms_seal_to_kek`], returning the content.
///
/// Payload-agnostic in the same way: what comes out is bytes, and whether
/// those bytes are a key is the caller's question.
fn cms_open_from_kek(
    secret: &[u8],
    check_value: &KeyCheckValue,
    der: &[u8],
) -> Result<Zeroizing<Vec<u8>>, BackendError> {
    // The reader admits a symmetric recipient only under `id-aes256-wrap`, and
    // the protection check below refuses every other recipient form. The
    // cipher follows the local secret's length, so without this a blob naming
    // one algorithm could be opened under another and the run would record the
    // name rather than what it did. The seal side refuses the same size.
    if secret.len() != 32 {
        return Err(BackendError::UnsupportedAlgorithm(format!(
            "this container names id-aes256-wrap, which needs a 256-bit key, \
             and the key held here is {} bytes",
            secret.len()
        )));
    }
    let envelope =
        cms::read_auth_enveloped(der).map_err(|e| BackendError::InvalidData(e.to_string()))?;
    // The reader also admits the public-key recipients, whose content key an
    // AES key wrap under this secret must not be run over.
    let cms::RecipientInfo::Kek {
        key_identifier,
        wrapped_key,
    } = &envelope.recipient
    else {
        return Err(BackendError::InvalidData(format!(
            "this container is addressed to a public key, in a {}, and the key held here is a \
             symmetric one",
            envelope.recipient.kind()
        )));
    };

    // Not covered by the content tag, which authenticates the content and
    // nothing around it, so this comparison is what refuses a blob addressed
    // elsewhere. The identifier is shown as the bytes it is: read as a check
    // value, any identifier would look like one.
    if !key_identifier.is_check_value(check_value) {
        return Err(BackendError::InvalidData(format!(
            "this blob is addressed to the key identified by {key_identifier}, and the key held \
             here has check value {check_value}"
        )));
    }

    let cek = Zeroizing::new(aes_key_wrap(secret, wrapped_key, KeyWrap::Plain, false)?);
    crate::content::open_content(
        &cek,
        &crate::content::SealedContent {
            nonce: envelope.nonce,
            ciphertext: envelope.ciphertext,
            tag: envelope.tag,
        },
    )
}

/// AES-256-GCM, returning the ciphertext and the tag.
pub(crate) fn aes_256_gcm_seal(
    cek: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), BackendError> {
    let mut tag = vec![0u8; cms::GCM_ICV_LEN];
    let ciphertext = openssl::symm::encrypt_aead(
        Cipher::aes_256_gcm(),
        cek,
        Some(nonce),
        &[],
        plaintext,
        &mut tag,
    )
    .map_err(|e| ossl_err("AES-256-GCM seal", &e))?;
    Ok((ciphertext, tag))
}

/// Undo [`aes_256_gcm_seal`], refusing a tag that does not authenticate.
pub(crate) fn aes_256_gcm_open(
    cek: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, BackendError> {
    openssl::symm::decrypt_aead(
        Cipher::aes_256_gcm(),
        cek,
        Some(nonce),
        &[],
        ciphertext,
        tag,
    )
    .map(Zeroizing::new)
    .map_err(|e| ossl_err("AES-256-GCM open", &e))
}

/// The construction a symmetric scheme runs.
fn key_wrap_kind(scheme: WrapScheme) -> Result<KeyWrap, BackendError> {
    match scheme {
        WrapScheme::Aes128Kw | WrapScheme::Aes256Kw => Ok(KeyWrap::Plain),
        WrapScheme::Aes128Kwp | WrapScheme::Aes256Kwp => Ok(KeyWrap::Padded),
        // `WrapScheme` is non-exhaustive outside its own crate, so this arm is
        // required. It is also the right answer for a scheme this backend has
        // not been taught.
        _ => Err(BackendError::UnsupportedAlgorithm(format!(
            "{scheme} does not wrap under a symmetric key"
        ))),
    }
}

/// Wrap `payload` under `recipient` with the scheme's raw mechanism.
///
/// Unlike the CMS path, nothing here reads its own output back: raw mechanism
/// bytes carry no algorithm identifiers, so the description is what was
/// invoked. [`WrapScheme::is_self_describing`] is what tells a verifier that.
fn raw_wrap(
    recipient: &PKeyRef<impl openssl::pkey::HasPublic>,
    payload: &[u8],
    scheme: WrapScheme,
) -> Result<WrappedKey, BackendError> {
    let algorithm = key_algorithm_of(recipient)?;
    if !scheme.accepts_recipient(algorithm) {
        return Err(BackendError::UnsupportedAlgorithm(format!(
            "{scheme} needs an RSA recipient, and this one is {algorithm}"
        )));
    }
    let description = scheme.fixed_description().ok_or_else(|| {
        BackendError::UnsupportedAlgorithm(format!(
            "{scheme} is not a raw mechanism this backend produces"
        ))
    })?;

    let data = if scheme == WrapScheme::RsaOaepSha256 {
        rsa_oaep_encrypt(recipient, payload)?
    } else {
        // PKCS#11 §2.1.21: an ephemeral AES key under OAEP, then the
        // payload under AES-KWP, concatenated with the OAEP part first.
        // A recipient splits them by the modulus size, so no framing is
        // written and none may be.
        let ephemeral = random_bytes(32)?;
        let mut data = rsa_oaep_encrypt(recipient, &ephemeral)?;
        data.extend_from_slice(&aes_key_wrap(&ephemeral, payload, KeyWrap::Padded, true)?);
        data
    };

    WrappedKey::new(scheme, description, data).map_err(|e| BackendError::InvalidData(e.to_string()))
}

/// Wrap `material` to `recipient` under `scheme`.
///
/// Matched on the scheme rather than branching on
/// [`WrapScheme::is_self_describing`], so each scheme names the mechanism it
/// means instead of inheriting one from a property.
///
/// [`WrapScheme`] is `#[non_exhaustive]` and defined elsewhere, so a scheme
/// this backend gains reaches the wildcard arm and is refused by name.
fn wrap_under(
    recipient: &cms::Recipient,
    material: &[u8],
    scheme: WrapScheme,
    random: &mut dyn RandomBackend,
) -> Result<WrappedKey, BackendError> {
    let public = PKey::public_key_from_der(recipient.public_key().as_bytes())
        .map_err(|e| ossl_err("Parse recipient public key", &e))?;
    match scheme {
        WrapScheme::CmsAes256Gcm => match key_algorithm_of(&public)? {
            KeyAlgorithm::MlKem512 | KeyAlgorithm::MlKem768 | KeyAlgorithm::MlKem1024 => {
                cms_encrypt(
                    cert_for_public_key(&public, recipient.identifier())?,
                    material,
                )
            }
            algorithm if algorithm.can_receive_wrap() => {
                cms_seal_to_public(recipient, material, random)
            }
            algorithm => Err(cannot_receive_wrap(algorithm)),
        },
        WrapScheme::RsaOaepSha256 | WrapScheme::RsaAesKeyWrapSha256 => {
            raw_wrap(&public, material, scheme)
        }
        other => Err(BackendError::UnsupportedAlgorithm(format!(
            "this backend does not wrap with {other}"
        ))),
    }
}

/// Undo [`raw_wrap`].
fn raw_unwrap(
    recipient: &PKeyRef<Private>,
    wrapped: &WrappedKey,
) -> Result<Zeroizing<Vec<u8>>, BackendError> {
    match wrapped.scheme() {
        WrapScheme::RsaOaepSha256 => rsa_oaep_decrypt(recipient, wrapped.data()),
        WrapScheme::RsaAesKeyWrapSha256 => {
            let modulus_bytes = recipient.size();
            let (encapsulated, wrapped_payload) = wrapped
                .data()
                .split_at_checked(modulus_bytes)
                .ok_or_else(|| {
                    BackendError::InvalidData(format!(
                        "the {} key wrap is shorter than the {modulus_bytes}-byte \
                         encapsulation it should start with",
                        wrapped.scheme()
                    ))
                })?;
            let ephemeral = rsa_oaep_decrypt(recipient, encapsulated)?;
            Ok(Zeroizing::new(aes_key_wrap(
                &ephemeral,
                wrapped_payload,
                KeyWrap::Padded,
                false,
            )?))
        }
        other => Err(BackendError::UnsupportedAlgorithm(format!(
            "{other} is not a raw mechanism this backend unwraps"
        ))),
    }
}

impl KeyTransportBackend for OpenSslBackend {
    fn wrap(
        &mut self,
        key_id: &KeyId,
        wrapping_key_id: &KeyId,
        scheme: WrapScheme,
    ) -> Result<WrappedKey, BackendError> {
        // Scoped so the borrows of both keys end before `self` is the random
        // source below.
        let (key_material, recipient) = {
            let kek = self.get_key(wrapping_key_id)?;
            let target = self.get_key(key_id)?;
            kek.policy.require(KeyUsages::WRAP, "wrap another key")?;
            permits_export(target)?;

            let key_material = wrappable_key_material(target)?;

            if scheme.required_kek().is_some() {
                return symmetric_wrap(kek, &key_material, scheme);
            }
            // A symmetric KEK takes the same container by a different
            // recipient, selected here by what the key is rather than by what
            // the scheme names, because the scheme names a container and both
            // paths produce it.
            if kek.algorithm.is_symmetric() && scheme == WrapScheme::CmsAes256Gcm {
                return cms_encrypt_kek(kek, &key_material);
            }
            // `pkey` first, for its refusal: a public-key scheme under a
            // symmetric key needs a keypair, which is the thing to say.
            kek.pkey()?;
            (
                key_material,
                cms::Recipient::by_fingerprint(kek.public_der()?.clone()),
            )
        };

        wrap_under(&recipient, &key_material, scheme, self)
    }

    fn unwrap(
        &mut self,
        wrapped: &WrappedKey,
        unwrapping_key_id: &KeyId,
        label: &str,
        policy: KeyPolicy,
        expected: Option<KeyAlgorithm>,
    ) -> Result<KeyMetadata, BackendError> {
        refuse_access_policy(&policy)?;
        // Scope the immutable borrow of `kek` so it ends before `store_key` needs `&mut self`.
        // Zeroizing: the decrypted output is the plaintext private key in DER
        // form; wipe it on drop rather than leaving it in freed heap memory.
        let key_material = {
            let kek = self.get_key(unwrapping_key_id)?;
            kek.policy
                .require(KeyUsages::to_open(kek.algorithm), "unwrap a key")?;
            match wrapped.scheme() {
                WrapScheme::CmsAes256Gcm if kek.algorithm.is_symmetric() => {
                    cms_decrypt_kek(kek, wrapped)?
                }
                WrapScheme::CmsAes256Gcm => cms_open_under_keypair(kek, wrapped.data())?,
                scheme if scheme.required_kek().is_some() => {
                    // `aes_key_wrap` picks its cipher from the secret's length,
                    // so without this an AES-256-KWP blob opened under a
                    // 128-bit key would run AES-128-KWP while the scheme, and
                    // the transcript, say otherwise. `symmetric_wrap` refuses
                    // the same mismatch on the way out.
                    let required = scheme.required_kek();
                    if required != Some(kek.algorithm) {
                        return Err(BackendError::UnsupportedAlgorithm(format!(
                            "{scheme} unwraps under {}, and '{}' is {}",
                            required
                                .map_or_else(|| "a symmetric key".to_string(), |a| a.to_string()),
                            kek.label,
                            kek.algorithm
                        )));
                    }
                    let (secret, _) = kek.secret()?;
                    Zeroizing::new(aes_key_wrap(
                        secret,
                        wrapped.data(),
                        key_wrap_kind(scheme)?,
                        false,
                    )?)
                }
                _ => raw_unwrap(kek.pkey()?, wrapped)?,
            }
        };

        // What the bytes are read as follows the ceremony's declaration, not
        // the other way round. A 32-byte secret and a 32-byte anything else are
        // the same bytes, so there is nothing here to discriminate on.
        if let Some(algorithm) = expected.filter(|declared| declared.is_symmetric()) {
            let declared = algorithm.key_bytes().ok_or_else(|| {
                BackendError::UnsupportedAlgorithm(format!(
                    "'{algorithm}' has no key size this backend knows, so it \
                     cannot say whether the recovered bytes are one"
                ))
            })?;
            if key_material.len() != declared {
                return Err(BackendError::InvalidData(format!(
                    "the ceremony declares '{label}' is {algorithm}, which is \
                     {declared} bytes, but {} were recovered. Either the wrong \
                     blob was unwrapped or the declaration names the wrong \
                     algorithm.",
                    key_material.len()
                )));
            }
            policy.check_usages(algorithm)?;
            return self.store_secret(algorithm, label.to_string(), key_material, policy);
        }

        // A symmetric key reaching here has not been declared. Left to OpenSSL
        // the operator reads an ASN.1 dump ending in `Type=EC_PRIVATEKEY`,
        // which names a key type that has nothing to do with what happened, so
        // the refusal names the missing declaration instead.
        let pkey = parse_private_key_der(&key_material).map_err(|_| {
            BackendError::UnsupportedAlgorithm(format!(
                "the {} bytes recovered under '{label}' are not a private key. \
                 If they are a symmetric key, say so with 'algorithm:': nothing \
                 travels with a wrapped key saying what it is, so the receiving \
                 ceremony declares that the way it declares the policy.",
                key_material.len()
            ))
        })?;

        let key_algorithm = key_algorithm_of(&pkey)?;
        // A declaration that disagrees with what came out is the same error as
        // the size mismatch above, caught one branch later because an
        // asymmetric key names itself once it parses.
        if let Some(algorithm) = expected.filter(|declared| *declared != key_algorithm) {
            return Err(BackendError::InvalidData(format!(
                "the ceremony declares '{label}' is {algorithm}, but the \
                 recovered key is {key_algorithm}. Either the wrong blob was \
                 unwrapped or the declaration names the wrong algorithm."
            )));
        }
        // Nothing said before the unwrap that this is a KEM key, so usages the
        // ceremony left out were taken for a signing key's.
        policy.check_usages(key_algorithm).map_err(|e| {
            if expected.is_some() {
                return e;
            }
            BackendError::UnsupportedAlgorithm(format!(
                "'{label}' is an {key_algorithm} key, and the usages of the step do not fit it. \
                 Set 'algorithm: {key_algorithm}' on the step, which gives the key the usages of \
                 one"
            ))
        })?;
        self.store_key(key_algorithm, label.to_string(), pkey, policy)
    }

    fn generate_data_key(
        &mut self,
        kek: &KeyId,
        algorithm: KeyAlgorithm,
    ) -> Result<DataKey, BackendError> {
        let size = algorithm.key_bytes().ok_or_else(|| {
            BackendError::UnsupportedAlgorithm(format!(
                "a data key is a secret the caller encrypts with, and {algorithm} is not a \
                 symmetric algorithm"
            ))
        })?;
        let kek = self.get_key(kek)?;
        kek.policy.require(KeyUsages::WRAP, "protect a data key")?;
        let (secret, _) = kek.secret()?;

        let plaintext = random_bytes(size)?;
        let wrapped = aes_key_wrap(secret, &plaintext, KeyWrap::Plain, true)?;

        Ok(DataKey::new(plaintext, wrapped, KeyProtection::AesKeyWrap))
    }

    fn open_data_key(
        &mut self,
        kek: &KeyId,
        wrapped: &[u8],
        protection: KeyProtection,
    ) -> Result<Zeroizing<Vec<u8>>, BackendError> {
        // Nothing is attempted under an assumption: one protection's bytes are
        // indistinguishable from another's. A key encrypted to a public key
        // has no key-encryption key and opens through `decrypt_key`.
        if protection != KeyProtection::AesKeyWrap {
            return Err(BackendError::UnsupportedAlgorithm(format!(
                "open_data_key opens a data key wrapped under a key-encryption key, and \
                 {protection} is not a key wrap"
            )));
        }
        let kek = self.get_key(kek)?;
        kek.policy.require(KeyUsages::UNWRAP, "open a data key")?;
        // A key of the other kind is refused by the accessor, which names it.
        let (secret, _) = kek.secret()?;
        Ok(Zeroizing::new(aes_key_wrap(
            secret,
            wrapped,
            KeyWrap::Plain,
            false,
        )?))
    }

    fn wrap_to_public(
        &mut self,
        key_id: &KeyId,
        recipient: &cms::Recipient,
        scheme: WrapScheme,
    ) -> Result<WrappedKey, BackendError> {
        let key_material = {
            let target = self.get_key(key_id)?;
            permits_export(target)?;
            wrappable_key_material(target)?
        };

        wrap_under(recipient, &key_material, scheme, self)
    }

    fn export_secret_key(&mut self, key_id: &KeyId) -> Result<SecretKeyValue, BackendError> {
        let key = self.get_key(key_id)?;
        let KeyMaterial::Symmetric { secret, .. } = &key.material else {
            return Err(BackendError::UnsupportedAlgorithm(format!(
                "'{}' is {}, a keypair. This operation returns only symmetric key \
                 values; use the `wrap_key` action to move a private key.",
                key.label, key.algorithm
            )));
        };
        permits_value_export(key)?;
        let value = Zeroizing::new(secret.to_vec());
        // Over the copy, not the cached one: what names these bytes.
        let check_value = key_check_value(&value)?;
        Ok(SecretKeyValue::new(value, check_value))
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use rite_sdk::{KeyPolicy, KeySpec, RecipientInfoKind};

    /// The host's generator, as the random source of a seal that does not
    /// care which source it has.
    fn host_random() -> OpenSslBackend {
        OpenSslBackend::try_new("random").unwrap()
    }

    /// A random source that hands out the draws it was given, in order.
    struct Draws(Vec<Vec<u8>>);

    impl Backend for Draws {
        fn name(&self) -> &'static str {
            "draws"
        }
        fn provider(&self) -> &'static str {
            "test"
        }
        fn fingerprint(&self) -> String {
            String::new()
        }
    }

    impl RandomBackend for Draws {
        fn generate_random(&mut self, len: usize) -> Result<Vec<u8>, BackendError> {
            let draw = self.0.remove(0);
            assert_eq!(draw.len(), len);
            Ok(draw)
        }
    }

    fn spec(algorithm: KeyAlgorithm, label: &str) -> KeySpec {
        KeySpec {
            algorithm,
            label: label.to_string(),
            policy: KeyPolicy::default_for(algorithm),
            location_hint: None,
        }
    }

    /// The policy the `unwrap_key` action hands a recovered key when the
    /// ceremony declares none.
    fn restored() -> KeyPolicy {
        KeyPolicy {
            extractable: true,
            ..KeyPolicy::default()
        }
    }

    /// A key a ceremony intends to wrap, so it has to be allowed to leave.
    fn extractable(algorithm: KeyAlgorithm, label: &str) -> KeySpec {
        KeySpec {
            policy: KeyPolicy {
                extractable: true,
                ..KeyPolicy::default()
            },
            ..spec(algorithm, label)
        }
    }

    /// A key whose value a ceremony intends to take out, to split it.
    fn exportable(algorithm: KeyAlgorithm, label: &str) -> KeySpec {
        KeySpec {
            policy: KeyPolicy {
                sensitive: false,
                extractable: true,
                ..KeyPolicy::default()
            },
            ..spec(algorithm, label)
        }
    }

    #[test]
    fn export_secret_key_hands_over_the_value_the_check_value_names() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let meta = backend
            .generate_key(exportable(KeyAlgorithm::Aes256, "kek"))
            .unwrap();

        let secret = backend.export_secret_key(&meta.key_id).unwrap();

        assert_eq!(secret.value().len(), 32);
        // The bytes that came out are the key the backend names, which is
        // what lets a split be tied to the check value its recovery meets.
        assert_eq!(
            key_check_value(secret.value()).unwrap(),
            *secret.check_value()
        );
        assert_eq!(Some(secret.check_value()), meta.check_value.as_ref());
    }

    #[test]
    fn export_secret_key_refuses_a_key_generated_to_stay_inside() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        // Each half of the policy alone is not enough, as on a PKCS#11 token.
        for (sensitive, extractable) in [(true, false), (true, true), (false, false)] {
            let meta = backend
                .generate_key(KeySpec {
                    policy: KeyPolicy {
                        sensitive,
                        extractable,
                        ..KeyPolicy::default()
                    },
                    ..spec(KeyAlgorithm::Aes256, "kept")
                })
                .unwrap();
            let error = backend.export_secret_key(&meta.key_id).unwrap_err();
            assert!(
                matches!(error, BackendError::OperationNotPermitted(_)),
                "sensitive={sensitive} extractable={extractable}: {error}"
            );
            assert!(error.to_string().contains("sensitive: false"), "{error}");
        }
    }

    #[test]
    fn export_secret_key_refuses_a_keypair_by_name() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let meta = backend
            .generate_key(exportable(KeyAlgorithm::EcdsaP256, "pair"))
            .unwrap();
        let error = backend.export_secret_key(&meta.key_id).unwrap_err();
        assert!(
            matches!(error, BackendError::UnsupportedAlgorithm(_)),
            "{error}"
        );
        assert!(error.to_string().contains("keypair"), "{error}");
    }

    /// A key-encryption key, which wraps and unwraps rather than signs.
    fn kek(algorithm: KeyAlgorithm, label: &str) -> KeySpec {
        KeySpec {
            policy: KeyPolicy {
                usages: KeyUsages::WRAP | KeyUsages::to_open(algorithm),
                ..KeyPolicy::default()
            },
            ..spec(algorithm, label)
        }
    }

    /// The content key `recipient_info_for` put in a key transport recipient.
    fn transported(info: cms::RecipientInfo) -> Vec<u8> {
        match info {
            cms::RecipientInfo::KeyTransport { encrypted_key, .. } => encrypted_key,
            other => panic!("expected key transport, got {other:?}"),
        }
    }

    /// A content key sealed to a public key needs no backend key on the way
    /// in, and the private key the backend holds opens it on the way out.
    #[test]
    fn a_content_key_sealed_to_an_rsa_key_opens_under_its_private_half() {
        let mut backend = OpenSslBackend::try_new("software").unwrap();
        let recipient = backend
            .generate_key(kek(KeyAlgorithm::Rsa2048, "recipient"))
            .unwrap();
        let public = backend.export_public_key(&recipient.key_id).unwrap();

        let cek = random_bytes(32).unwrap();
        let info = recipient_info_for(
            &cms::Recipient::key(public.clone()).unwrap(),
            &cek,
            &mut host_random(),
        )
        .unwrap();
        assert_eq!(
            info.key_identifier().as_bytes(),
            public.rfc5280_key_identifier().unwrap().as_bytes()
        );
        let encrypted = transported(info);
        assert_eq!(encrypted.len(), 256, "one RSA-2048 block");

        let opened = backend
            .decrypt_key(&recipient.key_id, &encrypted, KeyProtection::RsaOaepSha256)
            .unwrap();
        assert_eq!(opened, cek);
    }

    /// An EC recipient takes a key agreement: the backend holding the private
    /// key agrees the secret with the ephemeral key, and the host unwraps.
    #[test]
    fn a_content_key_sealed_to_an_ec_key_opens_by_agreement() {
        let mut backend = OpenSslBackend::try_new("software").unwrap();
        for (algorithm, kdf, field_len) in [
            (KeyAlgorithm::EcdsaP256, cms::X963Kdf::Sha256, 32),
            (KeyAlgorithm::EcdsaP384, cms::X963Kdf::Sha384, 48),
        ] {
            let recipient = backend.generate_key(kek(algorithm, "recipient")).unwrap();
            let public = backend.export_public_key(&recipient.key_id).unwrap();

            let cek = random_bytes(32).unwrap();
            let cms::RecipientInfo::KeyAgreement(agreed) = recipient_info_for(
                &cms::Recipient::key(public.clone()).unwrap(),
                &cek,
                &mut host_random(),
            )
            .unwrap() else {
                panic!("{algorithm} is a key agreement recipient");
            };
            assert_eq!(agreed.kdf, kdf, "the hash RFC 5753 pairs with {algorithm}");
            assert_eq!(
                agreed.key_identifier.as_bytes(),
                public.rfc5280_key_identifier().unwrap().as_bytes()
            );
            assert_eq!(agreed.ukm, None);
            assert_eq!(agreed.wrapped_key.len(), 40, "AES-KW of 32 bytes");

            let ephemeral = agreed.ephemeral_key(&public).unwrap();
            let secret = backend.agree(&recipient.key_id, &ephemeral).unwrap();
            assert_eq!(
                secret.kdf_input().len(),
                field_len,
                "Z at the field's length"
            );
            assert_eq!(open_key_agreement(&agreed, &secret).unwrap(), cek);

            // Each container draws its own ephemeral key.
            let cms::RecipientInfo::KeyAgreement(again) = recipient_info_for(
                &cms::Recipient::key(public.clone()).unwrap(),
                &cek,
                &mut host_random(),
            )
            .unwrap() else {
                unreachable!()
            };
            assert_ne!(again.ephemeral_point, agreed.ephemeral_point);
        }
    }

    /// The ephemeral private key is drawn from the source the caller names,
    /// a draw outside 1 to the curve's order less one is drawn again, and the
    /// key is the one the draw makes.
    #[test]
    fn the_ephemeral_key_is_drawn_from_the_named_source() {
        let mut backend = OpenSslBackend::try_new("software").unwrap();
        let recipient = backend
            .generate_key(kek(KeyAlgorithm::EcdsaP256, "recipient"))
            .unwrap();
        let public = backend.export_public_key(&recipient.key_id).unwrap();
        let cek = random_bytes(32).unwrap();
        let point = |draws: Vec<Vec<u8>>| {
            let mut source = Draws(draws);
            let cms::RecipientInfo::KeyAgreement(agreed) = recipient_info_for(
                &cms::Recipient::key(public.clone()).unwrap(),
                &cek,
                &mut source,
            )
            .unwrap() else {
                panic!("P-256 is a key agreement recipient");
            };
            assert!(source.0.is_empty(), "every draw is used");
            agreed.ephemeral_point
        };

        // 1·G is the generator, so a scalar of one gives its point, which
        // SEC 2 §2.4.2 publishes.
        let mut one = vec![0u8; 32];
        if let Some(last) = one.last_mut() {
            *last = 1;
        }
        let generator = vec![
            0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63,
            0xa4, 0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39,
            0x45, 0xd8, 0x98, 0xc2, 0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e,
            0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e,
            0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
        ];
        assert_eq!(point(vec![vec![0; 32], vec![0xff; 32], one]), generator);
        assert_eq!(point(vec![vec![0x42; 32]]), point(vec![vec![0x42; 32]]));
    }

    /// The agreement runs only under an EC key on the peer's curve whose
    /// policy permits opening, and a secret agreed by any other key does not
    /// unwrap the content key.
    #[test]
    fn a_key_agreement_opens_only_under_its_recipient() {
        let mut backend = OpenSslBackend::try_new("software").unwrap();
        let recipient = backend
            .generate_key(kek(KeyAlgorithm::EcdsaP256, "recipient"))
            .unwrap();
        let public = backend.export_public_key(&recipient.key_id).unwrap();
        let cms::RecipientInfo::KeyAgreement(agreed) = recipient_info_for(
            &cms::Recipient::key(public.clone()).unwrap(),
            &random_bytes(32).unwrap(),
            &mut host_random(),
        )
        .unwrap() else {
            unreachable!()
        };
        let ephemeral = agreed.ephemeral_key(&public).unwrap();

        let other = backend
            .generate_key(kek(KeyAlgorithm::EcdsaP256, "other"))
            .unwrap();
        let secret = backend.agree(&other.key_id, &ephemeral).unwrap();
        assert!(
            matches!(
                open_key_agreement(&agreed, &secret),
                Err(BackendError::InvalidData(_))
            ),
            "another key's secret fails the unwrap's integrity check"
        );

        let p384 = backend
            .generate_key(kek(KeyAlgorithm::EcdsaP384, "p384"))
            .unwrap();
        let rsa = backend
            .generate_key(kek(KeyAlgorithm::Rsa2048, "rsa"))
            .unwrap();
        let signing_only = backend
            .generate_key(spec(KeyAlgorithm::EcdsaP256, "signer"))
            .unwrap();
        // ECDH is a derivation, so `unwrap` alone does not permit it.
        let unwrap_only = backend
            .generate_key(KeySpec {
                policy: KeyPolicy {
                    usages: KeyUsages::UNWRAP,
                    ..KeyPolicy::default()
                },
                ..spec(KeyAlgorithm::EcdsaP256, "unwrap only")
            })
            .unwrap();
        for (key, named) in [
            (&p384.key_id, "one curve"),
            (&rsa.key_id, "runs under an ec key"),
            (&signing_only.key_id, "may not open a data key"),
            (&unwrap_only.key_id, "needs derive"),
        ] {
            let error = backend.agree(key, &ephemeral).unwrap_err().to_string();
            assert!(error.to_lowercase().contains(named), "{error}");
        }

        // A point off the curve, as a crafted container would carry it.
        let mut off_curve = ephemeral.as_bytes().to_vec();
        if let Some(last) = off_curve.last_mut() {
            *last ^= 1;
        }
        let off_curve = PublicKeyDer::new(off_curve).unwrap();
        assert!(matches!(
            backend.agree(&recipient.key_id, &off_curve),
            Err(BackendError::InvalidData(_))
        ));
    }

    #[test]
    fn content_is_sealed_only_to_a_key_a_container_addresses() {
        let mut backend = OpenSslBackend::try_new("software").unwrap();
        let ed25519 = backend
            .generate_key(spec(KeyAlgorithm::Ed25519, "ed"))
            .unwrap();
        let public = backend.export_public_key(&ed25519.key_id).unwrap();
        let message = recipient_info_for(
            &cms::Recipient::key(public.clone()).unwrap(),
            &random_bytes(32).unwrap(),
            &mut host_random(),
        )
        .unwrap_err()
        .to_string();
        assert!(message.contains("Ed25519"), "{message}");

        // An RSA size the rest of the backend refuses is refused here too,
        // though a 32-byte key would fit under its OAEP ceiling.
        let weak = PKey::from_rsa(Rsa::generate(1024).unwrap()).unwrap();
        let weak = PublicKeyDer::new(weak.public_key_to_der().unwrap()).unwrap();
        let message = recipient_info_for(
            &cms::Recipient::key(weak).unwrap(),
            &random_bytes(32).unwrap(),
            &mut host_random(),
        )
        .unwrap_err()
        .to_string();
        assert!(message.contains("1024"), "{message}");
    }

    /// A tampered ciphertext fails with `InvalidData` and one message,
    /// whichever OAEP check OpenSSL failed it on.
    #[test]
    fn a_key_that_does_not_decrypt_fails_with_one_message() {
        let mut backend = OpenSslBackend::try_new("software").unwrap();
        let recipient = backend
            .generate_key(kek(KeyAlgorithm::Rsa2048, "recipient"))
            .unwrap();
        let public = backend.export_public_key(&recipient.key_id).unwrap();
        let encrypted = transported(
            recipient_info_for(
                &cms::Recipient::key(public.clone()).unwrap(),
                &random_bytes(32).unwrap(),
                &mut host_random(),
            )
            .unwrap(),
        );

        let mut messages = std::collections::BTreeSet::new();
        for at in [0, 1, 100, 255] {
            let mut tampered = encrypted.clone();
            tampered[at] ^= 0x01;
            match backend.decrypt_key(&recipient.key_id, &tampered, KeyProtection::RsaOaepSha256) {
                Err(BackendError::InvalidData(message)) => {
                    messages.insert(message);
                }
                other => panic!("byte {at}: {other:?}"),
            }
        }
        assert_eq!(messages.len(), 1, "{messages:?}");
    }

    /// Opening follows the protection the container names, and a key of the
    /// other kind, or one whose policy does not allow it, is refused.
    #[test]
    fn an_rsa_protected_data_key_opens_only_under_an_rsa_key_allowed_to() {
        let mut backend = OpenSslBackend::try_new("software").unwrap();
        let recipient = backend
            .generate_key(kek(KeyAlgorithm::Rsa2048, "recipient"))
            .unwrap();
        let public = backend.export_public_key(&recipient.key_id).unwrap();
        let encrypted = transported(
            recipient_info_for(
                &cms::Recipient::key(public.clone()).unwrap(),
                &random_bytes(32).unwrap(),
                &mut host_random(),
            )
            .unwrap(),
        );

        let ec = backend
            .generate_key(kek(KeyAlgorithm::EcdsaP256, "ec"))
            .unwrap();
        let aes = backend
            .generate_key(spec(KeyAlgorithm::Aes256, "aes"))
            .unwrap();
        let signing_only = backend
            .generate_key(spec(KeyAlgorithm::Rsa2048, "signer"))
            .unwrap();
        for (key, case) in [
            (&ec.key_id, "an EC key"),
            (&aes.key_id, "a symmetric key"),
            (&signing_only.key_id, "an RSA key without the unwrap usage"),
        ] {
            assert!(
                backend
                    .decrypt_key(key, &encrypted, KeyProtection::RsaOaepSha256)
                    .is_err(),
                "{case} must not open it"
            );
        }

        // The right key under the wrong protection is refused too.
        assert!(matches!(
            backend.decrypt_key(&recipient.key_id, &encrypted, KeyProtection::AesKeyWrap),
            Err(BackendError::UnsupportedAlgorithm(_))
        ));
        // And `open_data_key` no longer opens a key encrypted to a public key:
        // there is no key-encryption key to unwrap under.
        assert!(matches!(
            backend.open_data_key(&recipient.key_id, &encrypted, KeyProtection::RsaOaepSha256),
            Err(BackendError::UnsupportedAlgorithm(_))
        ));
    }

    /// Check a signature against the key's exported public half.
    ///
    /// Verification deliberately does not go back through the key object that
    /// produced the signature. Reusing it would let a bug in export or in SPKI
    /// encoding pass unnoticed, which is the pairing every consumer of these
    /// keys actually relies on.
    fn check(
        metadata: &KeyMetadata,
        message: &[u8],
        signature: &[u8],
        algorithm: SignAlgorithm,
    ) -> bool {
        let public = metadata
            .public_key
            .as_ref()
            .expect("software keys always export a public half");
        verify_signature(public.as_bytes(), message, signature, algorithm)
            .expect("verification must run")
    }

    #[test]
    fn generates_an_rsa_2048_key() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let metadata = backend
            .generate_key(spec(KeyAlgorithm::Rsa2048, "test-key-2048"))
            .unwrap();
        assert_eq!(metadata.algorithm, KeyAlgorithm::Rsa2048);
        assert_eq!(metadata.label, "test-key-2048");
        assert!(metadata.public_key.is_some());
    }

    #[test]
    fn generates_an_rsa_4096_key() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let metadata = backend
            .generate_key(spec(KeyAlgorithm::Rsa4096, "test-key-4096"))
            .unwrap();
        assert_eq!(metadata.algorithm, KeyAlgorithm::Rsa4096);
        assert_eq!(metadata.label, "test-key-4096");
        assert!(metadata.public_key.is_some());
    }

    #[test]
    fn generates_an_ecdsa_p256_key() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let metadata = backend
            .generate_key(spec(KeyAlgorithm::EcdsaP256, "test-key-p256"))
            .unwrap();
        assert_eq!(metadata.algorithm, KeyAlgorithm::EcdsaP256);
        assert_eq!(metadata.label, "test-key-p256");
        assert!(metadata.public_key.is_some());
    }

    #[test]
    fn list_keys_reports_what_was_generated() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        assert_eq!(backend.list_keys().unwrap().len(), 0);
        backend
            .generate_key(spec(KeyAlgorithm::Rsa2048, "key1"))
            .unwrap();
        let keys = backend.list_keys().unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].label, "key1");
    }

    #[test]
    fn delete_key_removes_it_from_the_listing() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let metadata = backend
            .generate_key(spec(KeyAlgorithm::Rsa2048, "key1"))
            .unwrap();
        assert_eq!(
            backend.delete_key(&metadata.key_id).unwrap(),
            KeyDeletion::Destroyed
        );
        assert_eq!(backend.list_keys().unwrap().len(), 0);
    }

    /// A key id that names nothing is `KeyNotFound` wherever it arrives, and
    /// the message repeats the id.
    ///
    /// A ceremony reaches these through artifact references, so a step that
    /// names an artifact the wrong way lands here rather than at resolution.
    /// The operator needs to read which name failed.
    #[test]
    fn every_method_that_takes_a_key_id_refuses_one_that_names_nothing() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let missing = KeyId::new("no-such-key");

        let errors = [
            backend.export_public_key(&missing).unwrap_err(),
            backend
                .sign(&missing, b"anything", SignAlgorithm::EcdsaSha256)
                .unwrap_err(),
            backend.delete_key(&missing).unwrap_err(),
        ];

        for error in errors {
            assert!(
                matches!(error, BackendError::KeyNotFound(_)),
                "{error:?} is not KeyNotFound"
            );
            assert!(
                error.to_string().contains("no-such-key"),
                "the message names the id that failed: {error}"
            );
        }
    }

    /// The `VerifyBackend` impl must agree with the free function it wraps.
    ///
    /// Everything else here checks signatures through `verify_signature`
    /// directly, so without this the trait impl the runtime dispatches to would
    /// go unexercised in this crate.
    #[test]
    fn verifies_through_the_backend_capability() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let metadata = backend
            .generate_key(spec(KeyAlgorithm::EcdsaP256, "signing-key"))
            .unwrap();
        let message = b"ceremony transcript";
        let signature = backend
            .sign(&metadata.key_id, message, SignAlgorithm::EcdsaSha256)
            .unwrap();
        let public = metadata.public_key.clone().unwrap();

        assert!(
            backend
                .verify_public_key(&public, message, &signature, SignAlgorithm::EcdsaSha256)
                .unwrap()
        );
        assert!(
            !backend
                .verify_public_key(&public, b"tampered", &signature, SignAlgorithm::EcdsaSha256)
                .unwrap()
        );
    }

    /// Every signature family the backend claims must round-trip through
    /// `sign` and `verify`, including the two digest-free schemes whose OpenSSL
    /// path differs (Ed25519 and, above, ML-DSA).
    #[test]
    fn signs_and_verifies_every_supported_algorithm() {
        let cases: &[(KeyAlgorithm, SignAlgorithm)] = &[
            (KeyAlgorithm::Rsa2048, SignAlgorithm::RsaPkcs1Sha256),
            (KeyAlgorithm::Rsa2048, SignAlgorithm::RsaPssSha256),
            (KeyAlgorithm::EcdsaP256, SignAlgorithm::EcdsaSha256),
            (KeyAlgorithm::EcdsaP384, SignAlgorithm::EcdsaSha384),
            (KeyAlgorithm::Ed25519, SignAlgorithm::Ed25519),
        ];

        for &(key_algorithm, algorithm) in cases {
            let mut backend = OpenSslBackend::try_new("test").unwrap();
            let metadata = backend
                .generate_key(spec(key_algorithm, "signing-key"))
                .unwrap();
            let message = b"ceremony transcript";

            let signature = backend
                .sign(&metadata.key_id, message, algorithm)
                .unwrap_or_else(|e| panic!("{key_algorithm} signs with {algorithm}: {e}"));

            assert!(
                check(&metadata, message, &signature, algorithm),
                "{key_algorithm} must verify its own {algorithm} signature"
            );
            assert!(
                !check(&metadata, b"tampered", &signature, algorithm),
                "{key_algorithm} must reject a {algorithm} signature over other data"
            );
        }
    }

    /// `verify_signature` takes its algorithm from the caller, which for CSR
    /// checking means from the document being checked. A key of another family
    /// must be refused rather than verified under whatever scheme it fits.
    #[test]
    fn backend_free_verification_refuses_a_key_of_the_wrong_family() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let metadata = backend
            .generate_key(spec(KeyAlgorithm::Rsa2048, "rsa-key"))
            .unwrap();
        let message = b"data";
        let signature = backend
            .sign(&metadata.key_id, message, SignAlgorithm::RsaPkcs1Sha256)
            .unwrap();
        let public_der = metadata.public_key.as_ref().unwrap();

        let err = verify_signature(
            public_der.as_bytes(),
            message,
            &signature,
            SignAlgorithm::EcdsaSha256,
        )
        .unwrap_err();
        assert!(
            matches!(err, BackendError::UnsupportedAlgorithm(_)),
            "{err:?}"
        );
    }

    /// A key of the wrong family is refused before any OpenSSL primitive is
    /// selected, and the error names both sides in their DSL spelling.
    #[test]
    fn rejects_a_signature_algorithm_the_key_cannot_perform() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let metadata = backend
            .generate_key(spec(KeyAlgorithm::EcdsaP256, "signing-key-p256"))
            .unwrap();

        let err = backend
            .sign(&metadata.key_id, b"data", SignAlgorithm::RsaPkcs1Sha256)
            .unwrap_err();

        let BackendError::UnsupportedAlgorithm(message) = err else {
            panic!("expected an unsupported-algorithm error, got {err:?}");
        };
        assert!(message.contains("RSA-PKCS1-SHA256"), "{message}");
        assert!(message.contains("ECDSA-P256"), "{message}");
    }

    #[test]
    fn the_fingerprint_names_the_backend_and_the_openssl_version() {
        let backend = OpenSslBackend::try_new("my-backend").unwrap();
        assert_eq!(backend.name(), "my-backend");
        assert_eq!(backend.provider(), "openssl");
        assert!(
            backend
                .fingerprint()
                .starts_with("openssl-backend=my-backend+openssl="),
            "fingerprint should include backend name and OpenSSL version: {}",
            backend.fingerprint()
        );
    }

    #[test]
    fn wrapping_then_unwrapping_an_rsa_key_round_trips() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let kek = backend
            .generate_key(kek(KeyAlgorithm::Rsa2048, "kek"))
            .unwrap();
        let target = backend
            .generate_key(extractable(KeyAlgorithm::Rsa2048, "target"))
            .unwrap();
        let original_pub = backend.export_public_key(&target.key_id).unwrap();

        let wrapped = backend
            .wrap(&target.key_id, &kek.key_id, WrapScheme::CmsAes256Gcm)
            .unwrap();
        let unwrapped = backend
            .unwrap(&wrapped, &kek.key_id, "unwrapped", restored(), None)
            .unwrap();

        let unwrapped_pub = backend.export_public_key(&unwrapped.key_id).unwrap();
        assert_eq!(original_pub, unwrapped_pub);
    }

    #[test]
    fn unwrap_recovers_the_algorithm_of_the_wrapped_key() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let kek = backend
            .generate_key(kek(KeyAlgorithm::Rsa4096, "kek"))
            .unwrap();
        let target = backend
            .generate_key(extractable(KeyAlgorithm::Rsa2048, "target-2048"))
            .unwrap();
        assert_eq!(target.algorithm, KeyAlgorithm::Rsa2048);

        let wrapped = backend
            .wrap(&target.key_id, &kek.key_id, WrapScheme::CmsAes256Gcm)
            .unwrap();
        let unwrapped = backend
            .unwrap(&wrapped, &kek.key_id, "unwrapped-2048", restored(), None)
            .unwrap();

        assert_eq!(
            unwrapped.algorithm,
            KeyAlgorithm::Rsa2048,
            "Unwrapped key should be detected as RSA-2048"
        );
    }

    #[test]
    fn wrap_to_public_addresses_a_recipient_by_its_spki() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();

        let recipient = backend
            .generate_key(kek(KeyAlgorithm::Rsa2048, "recipient"))
            .unwrap();
        let recipient_pub_der = backend.export_public_key(&recipient.key_id).unwrap();

        let target = backend
            .generate_key(extractable(KeyAlgorithm::Rsa2048, "target"))
            .unwrap();
        let original_pub = backend.export_public_key(&target.key_id).unwrap();

        let wrapped = backend
            .wrap_to_public(
                &target.key_id,
                &cms::Recipient::key(recipient_pub_der).unwrap(),
                WrapScheme::CmsAes256Gcm,
            )
            .unwrap();
        assert!(!wrapped.data().is_empty());

        let unwrapped = backend
            .unwrap(&wrapped, &recipient.key_id, "unwrapped", restored(), None)
            .unwrap();
        let unwrapped_pub = backend.export_public_key(&unwrapped.key_id).unwrap();
        assert_eq!(original_pub, unwrapped_pub);
    }

    #[test]
    fn unwrap_refuses_a_kek_that_did_not_wrap_the_key() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let key_a = backend
            .generate_key(kek(KeyAlgorithm::Rsa2048, "key-a"))
            .unwrap();
        let key_b = backend
            .generate_key(kek(KeyAlgorithm::Rsa2048, "key-b"))
            .unwrap();
        let plaintext_key = backend
            .generate_key(extractable(KeyAlgorithm::Rsa2048, "plaintext"))
            .unwrap();

        let wrapped = backend
            .wrap(
                &plaintext_key.key_id,
                &key_a.key_id,
                WrapScheme::CmsAes256Gcm,
            )
            .unwrap();

        // Attempt to unwrap with key_b (wrong key); must fail.
        let result = backend.unwrap(&wrapped, &key_b.key_id, "unwrapped", restored(), None);
        assert!(
            result.is_err(),
            "Expected error when unwrapping with wrong key"
        );
    }

    /// The default policy is the restrictive one, so a ceremony that means to
    /// wrap a key has to say so at the step that generates it.
    #[test]
    fn refuses_to_wrap_a_key_generated_as_non_extractable() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let kek = backend
            .generate_key(kek(KeyAlgorithm::Rsa2048, "kek"))
            .unwrap();
        let target = backend
            .generate_key(spec(KeyAlgorithm::Rsa2048, "stays-put"))
            .unwrap();

        let error = backend
            .wrap(&target.key_id, &kek.key_id, WrapScheme::CmsAes256Gcm)
            .unwrap_err();
        assert!(
            error.to_string().contains("non-extractable"),
            "unexpected error: {error}"
        );

        // And the same key cannot leave by the other path either.
        let recipient = backend.export_public_key(&kek.key_id).unwrap();
        let error = backend
            .wrap_to_public(
                &target.key_id,
                &cms::Recipient::key(recipient).unwrap(),
                WrapScheme::CmsAes256Gcm,
            )
            .unwrap_err();
        assert!(error.to_string().contains("non-extractable"));
    }

    /// A signing key is not a wrapping key, and the usage set says which.
    #[test]
    fn refuses_to_wrap_under_a_key_with_no_wrap_usage() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let signing_only = backend
            .generate_key(spec(KeyAlgorithm::Rsa2048, "signing-only"))
            .unwrap();
        let target = backend
            .generate_key(extractable(KeyAlgorithm::Rsa2048, "target"))
            .unwrap();

        let error = backend
            .wrap(
                &target.key_id,
                &signing_only.key_id,
                WrapScheme::CmsAes256Gcm,
            )
            .unwrap_err();
        let message = error.to_string();
        assert!(message.contains("may not wrap another key"), "{message}");
        assert!(
            message.contains("allows sign"),
            "the message should say what the policy does allow: {message}"
        );
    }

    /// Wrapping and unwrapping are separate usages, so a KEK can be granted
    /// one without the other.
    ///
    /// That is how a ceremony says a station seals and cannot open: the key is
    /// present at both ends, and the policy is the only thing that separates
    /// them.
    #[test]
    fn refuses_to_unwrap_under_a_key_with_no_unwrap_usage() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let seal_only = backend
            .generate_key(KeySpec {
                policy: KeyPolicy {
                    usages: KeyUsages::WRAP,
                    ..KeyPolicy::default()
                },
                ..spec(KeyAlgorithm::Rsa2048, "seal-only")
            })
            .unwrap();
        let target = backend
            .generate_key(extractable(KeyAlgorithm::Rsa2048, "target"))
            .unwrap();
        let wrapped = backend
            .wrap(&target.key_id, &seal_only.key_id, WrapScheme::CmsAes256Gcm)
            .expect("the policy grants wrapping");

        let message = backend
            .unwrap(&wrapped, &seal_only.key_id, "restored", restored(), None)
            .expect_err("the same policy withholds unwrapping")
            .to_string();
        assert!(message.contains("may not unwrap a key"), "{message}");
        assert!(
            message.contains("wrap"),
            "the message should say what the policy does allow: {message}"
        );
    }

    /// The same set gates signing, so a key generated to wrap cannot sign.
    #[test]
    fn refuses_to_sign_with_a_key_that_has_no_sign_usage() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let wrapping_only = backend
            .generate_key(kek(KeyAlgorithm::Rsa2048, "wrapping-only"))
            .unwrap();

        let error = backend
            .sign(
                &wrapping_only.key_id,
                b"message",
                SignAlgorithm::RsaPkcs1Sha256,
            )
            .unwrap_err();
        assert!(error.to_string().contains("may not sign"), "{error}");
    }

    #[test]
    fn a_wrap_names_the_recipient_key_it_was_made_for() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let kek = backend
            .generate_key(kek(KeyAlgorithm::Rsa2048, "kek"))
            .unwrap();
        let target = backend
            .generate_key(extractable(KeyAlgorithm::Rsa2048, "target"))
            .unwrap();

        let wrapped = backend
            .wrap(&target.key_id, &kek.key_id, WrapScheme::CmsAes256Gcm)
            .unwrap();

        // The recipient identifier is the SHA-256 of the KEK's SPKI, so a
        // reader holding the public key can tell which blob is theirs.
        let facts = rite_sdk::cms::describe(wrapped.data()).unwrap();
        let kek_public = backend.export_public_key(&kek.key_id).unwrap();
        let expected = openssl::hash::hash(MessageDigest::sha256(), kek_public.as_bytes()).unwrap();
        assert_eq!(
            facts
                .recipient_key_identifier
                .as_ref()
                .map(cms::RecipientIdentifier::as_bytes),
            Some(&expected[..])
        );
    }

    #[test]
    fn the_description_matches_the_bytes_for_both_recipient_key_types() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let target = backend
            .generate_key(extractable(KeyAlgorithm::Rsa2048, "target"))
            .unwrap();

        // An RSA recipient takes key transport, with no KEK of its own.
        let rsa_kek = backend
            .generate_key(kek(KeyAlgorithm::Rsa2048, "rsa-kek"))
            .unwrap();
        let wrapped = backend
            .wrap(&target.key_id, &rsa_kek.key_id, WrapScheme::CmsAes256Gcm)
            .unwrap();
        let description = wrapped.description();
        assert_eq!(description.recipient_info, Some(RecipientInfoKind::Ktri));
        assert_eq!(
            description.key_encryption_oid.as_str(),
            rite_sdk::oid::RSAES_OAEP
        );
        assert_eq!(description.kek_wrap_oid, None);
        assert!(description.content_is_authenticated());

        // An EC recipient takes key agreement under AES-256 key wrap.
        let ec_kek = backend
            .generate_key(kek(KeyAlgorithm::EcdsaP256, "ec-kek"))
            .unwrap();
        let wrapped = backend
            .wrap(&target.key_id, &ec_kek.key_id, WrapScheme::CmsAes256Gcm)
            .unwrap();
        let description = wrapped.description();
        assert_eq!(description.recipient_info, Some(RecipientInfoKind::Kari));
        assert_eq!(
            description.key_encryption_oid.as_str(),
            rite_sdk::oid::DH_SINGLE_PASS_STDDH_SHA256KDF
        );
        assert_eq!(
            description.kek_wrap_oid.as_ref().map(rite_sdk::Oid::as_str),
            Some(rite_sdk::oid::AES_256_WRAP)
        );
    }

    #[test]
    fn a_container_in_the_openssl_defaults_still_unwraps() {
        // OpenSSL's CMS_encrypt writes PKCS#1 v1.5 for RSA and the SHA-1 KDF
        // for EC. The CMS reader opens neither, so these go to OpenSSL's
        // decrypt.
        for (algorithm, legacy_oid) in [
            (KeyAlgorithm::Rsa2048, rite_sdk::oid::RSA_ENCRYPTION),
            (
                KeyAlgorithm::EcdsaP256,
                rite_sdk::oid::DH_SINGLE_PASS_STDDH_SHA1KDF,
            ),
            (
                KeyAlgorithm::EcdsaP384,
                rite_sdk::oid::DH_SINGLE_PASS_STDDH_SHA1KDF,
            ),
        ] {
            let mut backend = OpenSslBackend::try_new("test").unwrap();
            let kek = backend.generate_key(kek(algorithm, "kek")).unwrap();
            let target = backend
                .generate_key(extractable(KeyAlgorithm::EcdsaP256, "target"))
                .unwrap();
            let target_public = backend.export_public_key(&target.key_id).unwrap();

            let legacy = {
                let stored = backend.get_key(&kek.key_id).unwrap();
                let material =
                    wrappable_key_material(backend.get_key(&target.key_id).unwrap()).unwrap();
                let public =
                    PublicKeyDer::new(stored.pkey().unwrap().public_key_to_der().unwrap()).unwrap();
                cms_encrypt(
                    cert_for_public_key(
                        stored.pkey().unwrap(),
                        cms::Recipient::by_fingerprint(public).identifier(),
                    )
                    .unwrap(),
                    &material,
                )
                .unwrap()
            };
            assert_eq!(
                legacy.description().key_encryption_oid.as_str(),
                legacy_oid,
                "{algorithm}"
            );

            let restored = backend
                .unwrap(
                    &legacy,
                    &kek.key_id,
                    "restored",
                    KeyPolicy::default_for(KeyAlgorithm::EcdsaP256),
                    None,
                )
                .unwrap();
            assert_eq!(restored.public_key, Some(target_public), "{algorithm}");
        }
    }

    #[test]
    fn a_container_for_another_key_is_refused_by_its_recipient() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let target = backend
            .generate_key(extractable(KeyAlgorithm::EcdsaP256, "target"))
            .unwrap();
        for algorithm in [KeyAlgorithm::Rsa2048, KeyAlgorithm::EcdsaP256] {
            let sealed_to = backend.generate_key(kek(algorithm, "sealed-to")).unwrap();
            let other = backend.generate_key(kek(algorithm, "other")).unwrap();
            let wrapped = backend
                .wrap(&target.key_id, &sealed_to.key_id, WrapScheme::CmsAes256Gcm)
                .unwrap();

            let error = backend
                .unwrap(
                    &wrapped,
                    &other.key_id,
                    "restored",
                    KeyPolicy::default_for(KeyAlgorithm::EcdsaP256),
                    None,
                )
                .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("addressed to the key identified by"),
                "{algorithm}: {error}"
            );
        }
    }

    #[test]
    fn unwrap_refuses_a_corrupted_container() {
        // GCM authenticates the content, so any modification to the ciphertext
        // or its tag fails decryption rather than yielding garbled key bytes
        // the backend would then import.
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let kek = backend
            .generate_key(kek(KeyAlgorithm::Rsa2048, "kek"))
            .unwrap();
        let target = backend
            .generate_key(extractable(KeyAlgorithm::Rsa2048, "target"))
            .unwrap();

        let wrapped = backend
            .wrap(&target.key_id, &kek.key_id, WrapScheme::CmsAes256Gcm)
            .unwrap();

        // Flip a byte in the middle of the CMS blob.
        let mut data = wrapped.data().to_vec();
        let mid = data.len() / 2;
        data[mid] ^= 0xff;
        let wrapped =
            WrappedKey::new(wrapped.scheme(), wrapped.description().clone(), data).unwrap();

        let result = backend.unwrap(&wrapped, &kek.key_id, "unwrapped", restored(), None);
        assert!(
            result.is_err(),
            "Expected error when unwrapping corrupted CMS"
        );
    }

    #[test]
    fn an_imported_key_signs_under_its_original_public_key() {
        let rsa = Rsa::generate(2048).unwrap();
        let original_pkey = PKey::from_rsa(rsa).unwrap();
        let pkcs8_der = original_pkey.private_key_to_pkcs8().unwrap();
        let pub_der = original_pkey.public_key_to_der().unwrap();
        let pub_pkey = PKey::public_key_from_der(&pub_der).unwrap();

        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let meta = backend
            .import_key(spec(KeyAlgorithm::Rsa2048, "imported"), &pkcs8_der, None)
            .unwrap();

        let message = b"import round-trip verification message";
        let signature = backend
            .sign(&meta.key_id, message, SignAlgorithm::RsaPkcs1Sha256)
            .unwrap();

        // Verify using the original public key (not retrieved from backend).
        let mut verifier = Verifier::new(MessageDigest::sha256(), &pub_pkey).unwrap();
        verifier.set_rsa_padding(Padding::PKCS1).unwrap();
        let valid = verifier.verify_oneshot(&signature, message).unwrap();
        assert!(
            valid,
            "Signature produced by imported key must verify against original public key"
        );
    }

    /// The salt is as long as the digest whatever OpenSSL is linked: a
    /// verifier told to expect 32 bytes refuses any other length.
    #[test]
    fn a_pss_signature_carries_a_salt_as_long_as_the_digest() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let meta = backend
            .generate_key(spec(KeyAlgorithm::Rsa2048, "signer"))
            .unwrap();
        let message = b"salt length";
        let signature = backend
            .sign(&meta.key_id, message, SignAlgorithm::RsaPssSha256)
            .unwrap();

        let public =
            PKey::public_key_from_der(meta.public_key.as_ref().unwrap().as_bytes()).unwrap();
        let mut verifier = Verifier::new(MessageDigest::sha256(), &public).unwrap();
        verifier.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
        verifier.set_rsa_mgf1_md(MessageDigest::sha256()).unwrap();
        verifier
            .set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
            .unwrap();
        assert!(verifier.verify_oneshot(&signature, message).unwrap());
    }

    /// PKCS#8 material for a key this build can make.
    fn pkcs8_of(key: &PKey<Private>) -> Vec<u8> {
        key.private_key_to_pkcs8().unwrap()
    }

    /// Import material for the post-quantum algorithms, built from a seed.
    fn post_quantum_material() -> Vec<(KeyAlgorithm, Vec<u8>)> {
        use openssl::pkey::KeyType;

        [
            (KeyAlgorithm::MlDsa44, KeyType::ML_DSA_44, ML_DSA_SEED_LEN),
            (KeyAlgorithm::MlDsa65, KeyType::ML_DSA_65, ML_DSA_SEED_LEN),
            (KeyAlgorithm::MlDsa87, KeyType::ML_DSA_87, ML_DSA_SEED_LEN),
            (KeyAlgorithm::MlKem512, KeyType::ML_KEM_512, ML_KEM_SEED_LEN),
            (KeyAlgorithm::MlKem768, KeyType::ML_KEM_768, ML_KEM_SEED_LEN),
            (
                KeyAlgorithm::MlKem1024,
                KeyType::ML_KEM_1024,
                ML_KEM_SEED_LEN,
            ),
        ]
        .into_iter()
        .map(|(algorithm, key_type, seed_len)| {
            let seed = vec![9u8; seed_len];
            let key = PKey::private_key_from_seed(None, key_type, None, &seed).unwrap();
            (algorithm, pkcs8_of(&key))
        })
        .collect()
    }

    /// Every algorithm this build supports, imported once.
    ///
    /// The two arms of `import_key` differ in how they read the material and in
    /// what names the key afterwards, so both are asserted per algorithm rather
    /// than once for the family.
    ///
    /// The whole sweep lives here rather than beside the action tests in
    /// `rite-stdlib`, because reading the material is what varies per algorithm
    /// and that is this crate's work.
    #[test]
    fn imports_every_algorithm_this_build_supports() {
        let ec = |nid| {
            let group = EcGroup::from_curve_name(nid).unwrap();
            pkcs8_of(&PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap())
        };

        let cases: Vec<(KeyAlgorithm, Vec<u8>)> = vec![
            (
                KeyAlgorithm::Aes128,
                vec![7u8; KeyAlgorithm::Aes128.key_bytes().unwrap()],
            ),
            (
                KeyAlgorithm::Aes256,
                vec![7u8; KeyAlgorithm::Aes256.key_bytes().unwrap()],
            ),
            (
                KeyAlgorithm::Rsa2048,
                pkcs8_of(&PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()),
            ),
            (
                KeyAlgorithm::Rsa4096,
                pkcs8_of(&PKey::from_rsa(Rsa::generate(4096).unwrap()).unwrap()),
            ),
            (KeyAlgorithm::EcdsaP256, ec(Nid::X9_62_PRIME256V1)),
            (KeyAlgorithm::EcdsaP384, ec(Nid::SECP384R1)),
            (
                KeyAlgorithm::Ed25519,
                pkcs8_of(&PKey::generate_ed25519().unwrap()),
            ),
        ];

        for (algorithm, material) in cases.into_iter().chain(post_quantum_material()) {
            let mut backend = OpenSslBackend::try_new("test").unwrap();
            let meta = backend
                .import_key(spec(algorithm, "imported"), &material, None)
                .unwrap_or_else(|e| panic!("import_key must accept {algorithm}: {e}"));

            assert_eq!(meta.algorithm, algorithm);
            if algorithm.is_symmetric() {
                assert!(
                    meta.public_key.is_none(),
                    "{algorithm} has no public half to name it"
                );
                assert!(
                    meta.check_value.is_some(),
                    "{algorithm} is named by its check value"
                );
            } else {
                assert!(
                    meta.public_key.is_some(),
                    "{algorithm} is named by its public half"
                );
                assert!(meta.check_value.is_none(), "{algorithm} has no check value");
            }
        }
    }

    /// Encrypted PKCS#8 DER, which `openssl pkcs8 -topk8` writes, has no
    /// callback form and is told apart from a plain key by its structure.
    #[test]
    fn opens_encrypted_pkcs8_der_with_the_passphrase() {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let cipher = openssl::symm::Cipher::aes_256_cbc();
        let encrypted = key
            .private_key_to_pkcs8_passphrase(cipher, b"correct horse")
            .unwrap();
        assert!(looks_like_encrypted_pkcs8(&encrypted));
        assert!(!looks_like_encrypted_pkcs8(
            &key.private_key_to_pkcs8().unwrap()
        ));

        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let meta = backend
            .import_key(
                spec(KeyAlgorithm::Rsa2048, "imported"),
                &encrypted,
                Some(b"correct horse"),
            )
            .expect("the passphrase opens the key");
        assert_eq!(
            meta.public_key.unwrap().as_bytes(),
            key.public_key_to_der().unwrap()
        );

        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let error = backend
            .import_key(spec(KeyAlgorithm::Rsa2048, "imported"), &encrypted, None)
            .expect_err("no passphrase, no key");
        assert!(error.to_string().contains("encrypted DER"), "{error}");

        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let error = backend
            .import_key(
                spec(KeyAlgorithm::Rsa2048, "imported"),
                &encrypted,
                Some(b"wrong horse"),
            )
            .expect_err("the wrong passphrase does not open it");
        assert!(error.to_string().contains("does not open"), "{error}");
    }

    /// A raw key has nothing to decrypt, and a passphrase the record would
    /// say was used cannot have been.
    #[test]
    fn refuses_a_passphrase_where_nothing_is_encrypted() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let error = backend
            .import_key(
                spec(KeyAlgorithm::Aes256, "kek"),
                &[7u8; 32],
                Some(b"correct horse"),
            )
            .expect_err("a raw key takes no passphrase");
        assert!(error.to_string().contains("raw key"), "{error}");

        let plain = PKey::from_rsa(Rsa::generate(2048).unwrap())
            .unwrap()
            .private_key_to_pkcs8()
            .unwrap();
        let error = backend
            .import_key(
                spec(KeyAlgorithm::Rsa2048, "imported"),
                &plain,
                Some(b"correct horse"),
            )
            .expect_err("plain DER takes no passphrase");
        assert!(error.to_string().contains("not encrypted"), "{error}");
    }

    /// The declared algorithm is checked against what the material turns out to
    /// be, including between two parameter sets of one family.
    #[test]
    fn refuses_post_quantum_material_that_is_not_the_declared_algorithm() {
        use openssl::pkey::KeyType;

        let seed = vec![9u8; ML_DSA_SEED_LEN];
        let material =
            pkcs8_of(&PKey::private_key_from_seed(None, KeyType::ML_DSA_44, None, &seed).unwrap());

        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let error = backend
            .import_key(spec(KeyAlgorithm::MlDsa87, "imported"), &material, None)
            .expect_err("ML-DSA-44 material declared as ML-DSA-87 must be refused");

        let message = error.to_string();
        assert!(
            message.contains("ML-DSA-44") && message.contains("ML-DSA-87"),
            "the refusal should name both, got: {message}"
        );
    }

    // EC key-transport round-trip tests.
    //
    // All three combinations of (content key type, KEK type) are exercised:
    //   RSA content + EC KEK  → RFC 5753 ECDH encapsulation
    //   EC content  + RSA KEK → RSAES-OAEP key transport, SEC1 payload
    //   EC content  + EC KEK  → RFC 5753 ECDH encapsulation, SEC1 payload

    #[test]
    fn wraps_an_rsa_key_to_an_ec_kek() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        // EC P-256 KEK → RFC 5753 ECDH key agreement.
        let kek = backend
            .generate_key(kek(KeyAlgorithm::EcdsaP256, "ec-kek"))
            .unwrap();
        let target = backend
            .generate_key(extractable(KeyAlgorithm::Rsa2048, "rsa-target"))
            .unwrap();
        let original_pub = backend.export_public_key(&target.key_id).unwrap();

        let wrapped = backend
            .wrap(&target.key_id, &kek.key_id, WrapScheme::CmsAes256Gcm)
            .unwrap();
        let unwrapped = backend
            .unwrap(&wrapped, &kek.key_id, "unwrapped", restored(), None)
            .unwrap();

        assert_eq!(unwrapped.algorithm, KeyAlgorithm::Rsa2048);
        let unwrapped_pub = backend.export_public_key(&unwrapped.key_id).unwrap();
        assert_eq!(original_pub, unwrapped_pub);
    }

    #[test]
    fn wraps_an_ec_key_to_an_rsa_kek() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        // RSA KEK → RSAES-OAEP key transport; the payload is an EC private key
        // serialised in SEC1 (traditional EC DER), recovered via the EcKey fallback parser.
        let kek = backend
            .generate_key(kek(KeyAlgorithm::Rsa2048, "rsa-kek"))
            .unwrap();
        let target = backend
            .generate_key(extractable(KeyAlgorithm::EcdsaP256, "ec-target"))
            .unwrap();
        let original_pub = backend.export_public_key(&target.key_id).unwrap();

        let wrapped = backend
            .wrap(&target.key_id, &kek.key_id, WrapScheme::CmsAes256Gcm)
            .unwrap();
        let unwrapped = backend
            .unwrap(&wrapped, &kek.key_id, "unwrapped", restored(), None)
            .unwrap();

        assert_eq!(unwrapped.algorithm, KeyAlgorithm::EcdsaP256);
        let unwrapped_pub = backend.export_public_key(&unwrapped.key_id).unwrap();
        assert_eq!(original_pub, unwrapped_pub);
    }

    #[test]
    fn wraps_an_ec_key_to_an_ec_kek() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        // Both keys are EC P-256: RFC 5753 ECDH encapsulation wraps an SEC1 payload.
        let kek = backend
            .generate_key(kek(KeyAlgorithm::EcdsaP256, "ec-kek"))
            .unwrap();
        let target = backend
            .generate_key(extractable(KeyAlgorithm::EcdsaP256, "ec-target"))
            .unwrap();
        let original_pub = backend.export_public_key(&target.key_id).unwrap();

        let wrapped = backend
            .wrap(&target.key_id, &kek.key_id, WrapScheme::CmsAes256Gcm)
            .unwrap();
        let unwrapped = backend
            .unwrap(&wrapped, &kek.key_id, "unwrapped", restored(), None)
            .unwrap();

        assert_eq!(unwrapped.algorithm, KeyAlgorithm::EcdsaP256);
        let unwrapped_pub = backend.export_public_key(&unwrapped.key_id).unwrap();
        assert_eq!(original_pub, unwrapped_pub);
    }

    #[test]
    fn wraps_an_ec_key_to_an_ec_public_key() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        // wrap_to_public with an EC recipient: the throwaway cert carries the EC public key
        // as its subject, triggering RFC 5753 ECDH encapsulation in CMS.
        let recipient = backend
            .generate_key(kek(KeyAlgorithm::EcdsaP256, "ec-recipient"))
            .unwrap();
        let recipient_pub = backend.export_public_key(&recipient.key_id).unwrap();

        let target = backend
            .generate_key(extractable(KeyAlgorithm::EcdsaP256, "ec-target"))
            .unwrap();
        let original_pub = backend.export_public_key(&target.key_id).unwrap();

        let wrapped = backend
            .wrap_to_public(
                &target.key_id,
                &cms::Recipient::key(recipient_pub).unwrap(),
                WrapScheme::CmsAes256Gcm,
            )
            .unwrap();
        let unwrapped = backend
            .unwrap(&wrapped, &recipient.key_id, "unwrapped", restored(), None)
            .unwrap();

        assert_eq!(unwrapped.algorithm, KeyAlgorithm::EcdsaP256);
        let unwrapped_pub = backend.export_public_key(&unwrapped.key_id).unwrap();
        assert_eq!(original_pub, unwrapped_pub);

        // An EC key opens by key agreement, which `unwrap` alone does not
        // permit.
        let unwrap_only = backend
            .generate_key(KeySpec {
                policy: KeyPolicy {
                    usages: KeyUsages::WRAP | KeyUsages::UNWRAP,
                    ..KeyPolicy::default()
                },
                ..spec(KeyAlgorithm::EcdsaP256, "unwrap only")
            })
            .unwrap();
        let wrapped = backend
            .wrap_to_public(
                &target.key_id,
                &cms::Recipient::key(backend.export_public_key(&unwrap_only.key_id).unwrap())
                    .unwrap(),
                WrapScheme::CmsAes256Gcm,
            )
            .unwrap();
        let error = backend
            .unwrap(&wrapped, &unwrap_only.key_id, "unwrapped", restored(), None)
            .unwrap_err()
            .to_string();
        assert!(error.contains("needs derive"), "{error}");
    }

    #[test]
    fn generate_random_returns_the_requested_length_and_differs_per_call() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();

        let bytes = backend.generate_random(32).unwrap();
        assert_eq!(bytes.len(), 32);

        // Two calls should produce different results (with overwhelming probability)
        let bytes2 = backend.generate_random(32).unwrap();
        assert_ne!(bytes, bytes2);
    }

    /// Every ML-DSA parameter set, with the FIPS 204 sizes each one fixes.
    const ML_DSA_PARAMS: [(KeyAlgorithm, SignAlgorithm, usize, usize); 3] = [
        (KeyAlgorithm::MlDsa44, SignAlgorithm::MlDsa44, 1312, 2420),
        (KeyAlgorithm::MlDsa65, SignAlgorithm::MlDsa65, 1952, 3309),
        (KeyAlgorithm::MlDsa87, SignAlgorithm::MlDsa87, 2592, 4627),
    ];

    /// Known-answer test for seed-derived key generation.
    ///
    /// FIPS 204 expands the keypair deterministically from the 32-byte seed, so
    /// a fixed seed pins an exact public key. The expected digests are an
    /// independent cross-check produced with the OpenSSL CLI
    /// (`openssl genpkey -algorithm ML-DSA-NN -pkeyopt hexseed:...`), which
    /// exercises the provider through a different entry point than the
    /// `EVP_PKEY_fromdata` path the backend uses.
    #[test]
    fn ml_dsa_seed_derivation_matches_known_answer() {
        use openssl::hash::{MessageDigest, hash};

        let seed: [u8; ML_DSA_SEED_LEN] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let expected = [
            (
                KeyAlgorithm::MlDsa44,
                "837832708c5236d951581f1fddf2b79991b3424a0486d16da1ddad0fd69701be",
            ),
            (
                KeyAlgorithm::MlDsa65,
                "b8b62131bfbe84433efb2273d7f5b87f7a22854a2cfd366fc2aead86d837c52d",
            ),
            (
                KeyAlgorithm::MlDsa87,
                "07e57c4f14dbad1267f621ec3777b4e2e6c4fbc4c22fbb87510ff8e0b3c6a642",
            ),
        ];

        // Zipped against the production table so a reordering there is caught
        // rather than silently pairing a digest with the wrong parameter set.
        for ((algorithm, key_type), (expected_algorithm, expected_digest)) in
            ML_DSA_KEY_TYPES.into_iter().zip(expected)
        {
            assert_eq!(algorithm, expected_algorithm);
            let pkey = PKey::private_key_from_seed(None, key_type, None, &seed).unwrap();
            let spki = pkey.public_key_to_der().unwrap();
            let digest = hash(MessageDigest::sha256(), &spki).unwrap();
            assert_eq!(
                base16ct::lower::encode_string(&digest),
                expected_digest,
                "{algorithm} public key does not match the known answer for this seed"
            );
        }
    }

    #[test]
    fn ml_dsa_generate_sign_and_verify_roundtrip() {
        for (key_algorithm, sign_algorithm, public_len, signature_len) in ML_DSA_PARAMS {
            let mut backend = OpenSslBackend::try_new("test").unwrap();
            let metadata = backend.generate_key(spec(key_algorithm, "pq-key")).unwrap();

            assert_eq!(metadata.algorithm, key_algorithm);
            let public_key = metadata.public_key.as_ref().unwrap();
            // SPKI wraps the raw public key in an AlgorithmIdentifier header,
            // so the encoding is a little longer than the FIPS 204 figure.
            assert!(
                public_key.as_bytes().len() > public_len,
                "{key_algorithm} SPKI ({}) should exceed the raw public key ({public_len})",
                public_key.as_bytes().len()
            );

            let message = b"ceremony transcript digest";
            let signature = backend
                .sign(&metadata.key_id, message, sign_algorithm)
                .unwrap();
            assert_eq!(signature.len(), signature_len, "{key_algorithm}");

            assert!(
                check(&metadata, message, &signature, sign_algorithm),
                "{key_algorithm} signature should verify"
            );
            assert!(
                !check(&metadata, b"tampered", &signature, sign_algorithm),
                "{key_algorithm} signature should not verify against a different message"
            );
        }
    }

    /// ML-DSA signing is hedged by default: it mixes fresh randomness into every
    /// signature, so the same key over the same message yields different bytes.
    /// Ceremony assertions must therefore verify signatures, never compare them.
    #[test]
    fn ml_dsa_signing_is_hedged() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let metadata = backend
            .generate_key(spec(KeyAlgorithm::MlDsa65, "pq-key"))
            .unwrap();

        let message = b"same message";
        let first = backend
            .sign(&metadata.key_id, message, SignAlgorithm::MlDsa65)
            .unwrap();
        let second = backend
            .sign(&metadata.key_id, message, SignAlgorithm::MlDsa65)
            .unwrap();

        assert_ne!(first, second);
        assert!(check(&metadata, message, &first, SignAlgorithm::MlDsa65));
        assert!(check(&metadata, message, &second, SignAlgorithm::MlDsa65));
    }

    /// Each parameter set is its own signature scheme, so a request naming a
    /// different one is rejected rather than silently signing.
    #[test]
    fn ml_dsa_rejects_mismatched_parameter_set() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let metadata = backend
            .generate_key(spec(KeyAlgorithm::MlDsa65, "pq-key"))
            .unwrap();

        let result = backend.sign(&metadata.key_id, b"data", SignAlgorithm::MlDsa87);
        assert!(matches!(result, Err(BackendError::UnsupportedAlgorithm(_))));
    }

    /// Two independently generated keys must differ, confirming the seed is
    /// drawn fresh per key rather than fixed.
    #[test]
    fn ml_dsa_generation_uses_a_fresh_seed() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let first = backend
            .generate_key(kek(KeyAlgorithm::MlDsa65, "key-a"))
            .unwrap();
        let second = backend
            .generate_key(kek(KeyAlgorithm::MlDsa65, "key-b"))
            .unwrap();

        assert_ne!(first.public_key, second.public_key);
    }

    /// A recovered key gets the receiving ceremony's policy, not the origin's:
    /// nothing travels with a wrapped key that says what it may do. Without
    /// this, a restored key could never serve as a wrapping key again.
    #[test]
    fn a_restored_key_takes_the_policy_the_step_declares() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let transport = backend
            .generate_key(kek(KeyAlgorithm::Rsa2048, "transport"))
            .unwrap();
        let backup = backend
            .generate_key(extractable(KeyAlgorithm::Rsa2048, "backup-kek"))
            .unwrap();
        let wrapped = backend
            .wrap(&backup.key_id, &transport.key_id, WrapScheme::CmsAes256Gcm)
            .unwrap();
        let payload = backend
            .generate_key(extractable(KeyAlgorithm::EcdsaP256, "payload"))
            .unwrap();

        let default_policy = backend
            .unwrap(
                &wrapped,
                &transport.key_id,
                "restored-default",
                restored(),
                None,
            )
            .unwrap();
        let refused = backend
            .wrap(
                &payload.key_id,
                &default_policy.key_id,
                WrapScheme::CmsAes256Gcm,
            )
            .unwrap_err();
        assert!(
            refused.to_string().contains("may not wrap"),
            "the default policy does not grant wrapping: {refused}"
        );

        let declared = backend
            .unwrap(
                &wrapped,
                &transport.key_id,
                "restored-kek",
                KeyPolicy {
                    usages: KeyUsages::WRAP | KeyUsages::UNWRAP,
                    ..restored()
                },
                None,
            )
            .unwrap();
        backend
            .wrap(&payload.key_id, &declared.key_id, WrapScheme::CmsAes256Gcm)
            .expect("a key restored as a wrapping key wraps");
    }

    /// The AES-256-GCM vector of Appendix B, Test Case 15, of the GCM
    /// specification NIST published alongside the mode.
    ///
    /// The content cipher of every CMS wrap Rite writes. A published vector is
    /// what separates "our seal and our open agree" from "both are right".
    #[test]
    fn aes_gcm_matches_the_published_test_case() {
        let key = base16ct::lower::decode_vec(
            "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
        )
        .unwrap();
        let nonce = base16ct::lower::decode_vec("cafebabefacedbaddecaf888").unwrap();
        let plaintext = base16ct::lower::decode_vec(concat!(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72",
            "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
        ))
        .unwrap();
        let expected_ciphertext = base16ct::lower::decode_vec(concat!(
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa",
            "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
        ))
        .unwrap();
        // Test Case 15 publishes the full 16-byte tag, which is the length
        // Rite writes.
        let expected_tag = base16ct::lower::decode_vec("b094dac5d93471bdec1a502270e3cc6c").unwrap();

        let (ciphertext, tag) = aes_256_gcm_seal(&key, &nonce, &plaintext).unwrap();
        assert_eq!(ciphertext, expected_ciphertext);
        assert_eq!(tag, expected_tag);

        let recovered = aes_256_gcm_open(&key, &nonce, &ciphertext, &tag).unwrap();
        assert_eq!(recovered.as_slice(), plaintext.as_slice());
    }

    /// A tampered tag or ciphertext gives an error, not plaintext. This is the
    /// property the CMS container rests on, and the reason `CMS-RSA-CBC` went.
    #[test]
    fn aes_gcm_refuses_a_tampered_blob() {
        let key = [4u8; 32];
        let nonce = [9u8; 12];
        let (ciphertext, tag) = aes_256_gcm_seal(&key, &nonce, b"a key that matters").unwrap();

        let mut flipped = ciphertext.clone();
        flipped[0] ^= 0x01;
        assert!(aes_256_gcm_open(&key, &nonce, &flipped, &tag).is_err());

        let mut bad_tag = tag.clone();
        bad_tag[0] ^= 0x01;
        assert!(aes_256_gcm_open(&key, &nonce, &ciphertext, &bad_tag).is_err());
    }

    /// A symmetric KEK takes the same container the public-key paths take, so
    /// the wrap is evidence rather than an assertion: the algorithms are read
    /// back out of the artifact and the scheme admits what they say.
    #[test]
    fn a_symmetric_kek_produces_a_readable_cms_wrap() {
        let mut backend = OpenSslBackend::try_new("software").unwrap();
        let kek = backend
            .generate_key(spec(KeyAlgorithm::Aes256, "kek"))
            .unwrap();
        let target = backend
            .generate_key(extractable(KeyAlgorithm::EcdsaP256, "target"))
            .unwrap();

        let wrapped = backend
            .wrap(&target.key_id, &kek.key_id, WrapScheme::CmsAes256Gcm)
            .expect("a symmetric KEK takes the CMS container");

        let facts = rite_sdk::cms::describe(wrapped.data()).unwrap();
        assert_eq!(
            facts.description.recipient_info,
            Some(RecipientInfoKind::Kekri)
        );
        assert_eq!(
            facts.description.key_encryption_oid.as_str(),
            rite_sdk::oid::AES_256_WRAP
        );
        assert_eq!(
            facts
                .description
                .content_encryption_oid
                .as_ref()
                .map(rite_sdk::Oid::as_str),
            Some(rite_sdk::oid::AES_256_GCM),
            "the content is authenticated, which is what the scheme promises"
        );
        assert!(
            WrapScheme::CmsAes256Gcm.permits(&facts.description),
            "the scheme has to admit what its own artifact says it did"
        );

        // The blob names the KEK by its check value, so a transcript and an
        // artifact compare without either side holding the key.
        assert!(
            facts
                .recipient_key_identifier
                .is_some_and(|named| named.is_check_value(kek.check_value.as_ref().unwrap()))
        );

        let restored = backend
            .unwrap(
                &wrapped,
                &kek.key_id,
                "restored",
                KeyPolicy::default(),
                None,
            )
            .expect("the same KEK recovers it");
        assert_eq!(restored.public_key, target.public_key);
    }

    /// A symmetric KEK and an extractable symmetric payload, for the tests
    /// that wrap one under the other.
    ///
    /// The raw AES schemes name the KEK size they take, and CMS takes a
    /// 256-bit one, so the scheme decides the KEK rather than the caller.
    fn a_wrapped_secret(
        backend: &mut OpenSslBackend,
        algorithm: KeyAlgorithm,
        scheme: WrapScheme,
    ) -> (KeyId, KeyCheckValue, WrappedKey) {
        let kek = backend
            .generate_key(spec(
                scheme.required_kek().unwrap_or(KeyAlgorithm::Aes256),
                "kek",
            ))
            .unwrap();
        let payload = backend
            .generate_key(KeySpec {
                policy: KeyPolicy {
                    extractable: true,
                    ..KeyPolicy::default_for(algorithm)
                },
                ..spec(algorithm, "payload")
            })
            .unwrap();
        let wrapped = backend.wrap(&payload.key_id, &kek.key_id, scheme).unwrap();
        (
            kek.key_id,
            payload.check_value.expect("a symmetric key has one"),
            wrapped,
        )
    }

    /// A declared symmetric key is recovered, and it is the key that went in.
    ///
    /// The check value is what says so: a symmetric key has no public half, so
    /// it is the only thing the two sides can compare without either holding
    /// the secret.
    #[test]
    fn a_declared_symmetric_key_round_trips() {
        for scheme in [
            WrapScheme::Aes128Kw,
            WrapScheme::Aes128Kwp,
            WrapScheme::Aes256Kw,
            WrapScheme::Aes256Kwp,
            WrapScheme::CmsAes256Gcm,
        ] {
            for algorithm in [KeyAlgorithm::Aes128, KeyAlgorithm::Aes256] {
                let mut backend = OpenSslBackend::try_new("software").unwrap();
                let (kek, original, wrapped) = a_wrapped_secret(&mut backend, algorithm, scheme);

                let restored = backend
                    .unwrap(
                        &wrapped,
                        &kek,
                        "restored",
                        KeyPolicy::default_for(algorithm),
                        Some(algorithm),
                    )
                    .unwrap_or_else(|e| panic!("{scheme} under {algorithm}: {e}"));

                assert_eq!(restored.algorithm, algorithm);
                assert_eq!(restored.public_key, None, "a secret has no public half");
                assert_eq!(
                    restored.check_value,
                    Some(original),
                    "{scheme} did not return the key that went in"
                );
            }
        }
    }

    /// Without the declaration the recovered bytes are refused by name.
    ///
    /// Nothing travels with a wrapped key saying what it is, and a 32-byte
    /// secret is indistinguishable from any other 32 bytes. Left to OpenSSL the
    /// operator would read an ASN.1 dump naming a key type unrelated to the
    /// operation, in the middle of a ceremony.
    #[test]
    fn recovering_an_undeclared_symmetric_key_is_refused_by_name() {
        for scheme in [WrapScheme::Aes256Kwp, WrapScheme::CmsAes256Gcm] {
            let mut backend = OpenSslBackend::try_new("software").unwrap();
            let (kek, _, wrapped) = a_wrapped_secret(&mut backend, KeyAlgorithm::Aes256, scheme);

            let message = backend
                .unwrap(&wrapped, &kek, "restored", KeyPolicy::default(), None)
                .expect_err("an undeclared symmetric key cannot be imported")
                .to_string();
            assert!(
                message.contains("not a private key") && message.contains("algorithm:"),
                "{scheme}: {message}"
            );
        }
    }

    /// A raw AES scheme unwraps only under the size its name carries.
    ///
    /// The cipher follows the secret's length, so a 128-bit key opening an
    /// AES-256-KWP blob would run AES-128-KWP while the scheme, and the
    /// transcript with it, said otherwise. The wrap side refuses the same
    /// mismatch, and the two have to agree or the record is a claim about an
    /// operation that did not happen.
    #[test]
    fn a_raw_scheme_refuses_a_kek_of_the_other_size() {
        let mut backend = OpenSslBackend::try_new("software").unwrap();
        let (_, _, wrapped) =
            a_wrapped_secret(&mut backend, KeyAlgorithm::Aes256, WrapScheme::Aes256Kwp);
        let small = backend
            .generate_key(spec(KeyAlgorithm::Aes128, "small-kek"))
            .unwrap();

        let message = backend
            .unwrap(
                &wrapped,
                &small.key_id,
                "restored",
                KeyPolicy::default_for(KeyAlgorithm::Aes256),
                Some(KeyAlgorithm::Aes256),
            )
            .expect_err("the scheme names a size the key does not have")
            .to_string();
        assert!(
            message.contains("AES-256") && message.contains("AES-128"),
            "{message}"
        );
    }

    /// The CMS path refuses the same mismatch.
    ///
    /// A symmetric recipient is admitted only under id-aes256-wrap, and the
    /// CEK is then unwrapped with a cipher chosen from the local secret, so
    /// without this guard a container could name one algorithm and be opened
    /// under another.
    #[test]
    fn a_cms_wrap_refuses_a_kek_of_the_other_size() {
        let mut backend = OpenSslBackend::try_new("software").unwrap();
        let (_, _, wrapped) =
            a_wrapped_secret(&mut backend, KeyAlgorithm::Aes256, WrapScheme::CmsAes256Gcm);
        let small = backend
            .generate_key(spec(KeyAlgorithm::Aes128, "small-kek"))
            .unwrap();

        let message = backend
            .unwrap(
                &wrapped,
                &small.key_id,
                "restored",
                KeyPolicy::default_for(KeyAlgorithm::Aes256),
                Some(KeyAlgorithm::Aes256),
            )
            .expect_err("a 128-bit key cannot open an id-aes256-wrap container")
            .to_string();
        assert!(message.contains("id-aes256-wrap"), "{message}");
    }

    /// A declaration that disagrees with what came out fails, in both
    /// directions: the wrong symmetric size, and a keypair declared as a
    /// secret's algorithm or the other way round.
    #[test]
    fn a_declaration_that_disagrees_with_the_bytes_fails() {
        let mut backend = OpenSslBackend::try_new("software").unwrap();
        let (wrapping_key, _, wrapped) =
            a_wrapped_secret(&mut backend, KeyAlgorithm::Aes256, WrapScheme::Aes256Kwp);

        // 32 bytes recovered, 16 declared.
        let message = backend
            .unwrap(
                &wrapped,
                &wrapping_key,
                "restored",
                KeyPolicy::default_for(KeyAlgorithm::Aes128),
                Some(KeyAlgorithm::Aes128),
            )
            .expect_err("the sizes disagree")
            .to_string();
        assert!(
            message.contains("16 bytes") && message.contains("32 were recovered"),
            "{message}"
        );

        // A keypair declared as something it is not.
        let mut backend = OpenSslBackend::try_new("software").unwrap();
        let transport = backend
            .generate_key(kek(KeyAlgorithm::Rsa2048, "transport"))
            .unwrap();
        let target = backend
            .generate_key(extractable(KeyAlgorithm::EcdsaP256, "target"))
            .unwrap();
        let wrapped = backend
            .wrap(&target.key_id, &transport.key_id, WrapScheme::CmsAes256Gcm)
            .unwrap();
        let message = backend
            .unwrap(
                &wrapped,
                &transport.key_id,
                "restored",
                restored(),
                Some(KeyAlgorithm::Rsa2048),
            )
            .expect_err("the algorithms disagree")
            .to_string();
        assert!(
            message.contains("RSA-2048") && message.contains("ECDSA-P256"),
            "{message}"
        );
    }

    /// Every region of a CMS wrap is tamper-evident, though not all by the
    /// same mechanism.
    ///
    /// AES-GCM authenticates the content and nothing around it, which is what
    /// RFC 5083 specifies when `authAttrs` is absent. The other regions are
    /// covered anyway: the wrapped key by AES-KW's own integrity check, the
    /// nonce by being an input to the tag, and the recipient identifier by the
    /// check-value comparison, which is a Rite-level check rather than a
    /// cryptographic one. That last one is the reason this test names the
    /// regions separately.
    #[test]
    fn a_tampered_cms_wrap_is_refused_in_every_region() {
        let mut backend = OpenSslBackend::try_new("software").unwrap();
        let kek = backend
            .generate_key(spec(KeyAlgorithm::Aes256, "kek"))
            .unwrap();
        let target = backend
            .generate_key(extractable(KeyAlgorithm::EcdsaP256, "target"))
            .unwrap();
        let wrapped = backend
            .wrap(&target.key_id, &kek.key_id, WrapScheme::CmsAes256Gcm)
            .unwrap();
        let good = cms::read_auth_enveloped(wrapped.data()).unwrap();
        let cms::RecipientInfo::Kek {
            key_identifier,
            wrapped_key,
        } = &good.recipient
        else {
            panic!("a symmetric KEK is a kekri recipient");
        };

        let flip = |bytes: &[u8]| {
            let mut bytes = bytes.to_vec();
            if let Some(first) = bytes.first_mut() {
                *first ^= 0x01;
            }
            bytes
        };
        let variants = [
            (
                "ciphertext",
                cms::Envelope {
                    ciphertext: flip(&good.ciphertext),
                    ..good.clone()
                },
            ),
            (
                "tag",
                cms::Envelope {
                    tag: flip(&good.tag),
                    ..good.clone()
                },
            ),
            (
                "nonce",
                cms::Envelope {
                    nonce: flip(&good.nonce),
                    ..good.clone()
                },
            ),
            (
                "wrapped key",
                cms::Envelope {
                    recipient: cms::RecipientInfo::Kek {
                        key_identifier: key_identifier.clone(),
                        wrapped_key: flip(wrapped_key),
                    },
                    ..good.clone()
                },
            ),
            (
                "recipient identifier",
                cms::Envelope {
                    recipient: cms::RecipientInfo::Kek {
                        key_identifier: cms::RecipientIdentifier::new(flip(
                            key_identifier.as_bytes(),
                        )),
                        wrapped_key: wrapped_key.clone(),
                    },
                    ..good.clone()
                },
            ),
        ];

        for (region, envelope) in variants {
            let der = cms::write_auth_enveloped(&envelope).unwrap();
            let facts = cms::describe(&der).unwrap();
            // Each variant is still a well-formed CMS wrap the scheme admits,
            // so nothing before the decrypt would notice.
            assert!(
                WrapScheme::CmsAes256Gcm.permits(&facts.description),
                "{region}: the structure should still parse as one"
            );

            let tampered =
                WrappedKey::new(WrapScheme::CmsAes256Gcm, facts.description, der).unwrap();
            assert!(
                backend
                    .unwrap(
                        &tampered,
                        &kek.key_id,
                        "restored",
                        KeyPolicy::default(),
                        None
                    )
                    .is_err(),
                "a flipped bit in the {region} was accepted"
            );
        }
    }

    /// A `KEKRecipientInfo` container from an earlier build, frozen.
    ///
    /// Rite writes this recipient itself rather than through OpenSSL, so the
    /// writer and the reader are one pair of hands. A round-trip test passes
    /// for as long as the two agree with each other, whatever they agree on. A
    /// blob captured before a change is the only thing that catches them
    /// moving together away from what a recipient already holds.
    ///
    /// The KEK and the payload are fixed, so the check value below is the whole
    /// assertion: it says the bytes that came out are the key that went in.
    const FROZEN_KEK: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const FROZEN_PAYLOAD_KCV: &str = "8210d0";
    const FROZEN_KEK_ENVELOPED: &str = concat!(
        "3081bc060b2a864886f70d0109100117a081ac3081a90201003143a241020104",
        "30050403377822300b060960864801650304012d0428a71ffa1b085b7f8abf9b",
        "404c4119c9d191c43f7ca3c574b84e1892bb9b654e35d3574dba049f6954304d",
        "06092a864886f70d010701301e060960864801650304012e3011040cb719bb91",
        "92b8d1c4275a01280201108020d6545bbca8df877f0196db179608dd08fff270",
        "ea137f54514a42a1ed8223c2b10410d619eebcddec436e99dd5b33a8c0f577",
    );

    #[test]
    fn a_frozen_kek_enveloped_container_still_opens() {
        let mut backend = OpenSslBackend::try_new("software").unwrap();
        let kek = backend
            .import_key(
                KeySpec {
                    policy: KeyPolicy::default_for(KeyAlgorithm::Aes256),
                    ..spec(KeyAlgorithm::Aes256, "kek")
                },
                &base16ct::lower::decode_vec(FROZEN_KEK).unwrap(),
                None,
            )
            .unwrap();

        let der = base16ct::lower::decode_vec(FROZEN_KEK_ENVELOPED).unwrap();
        let facts = cms::describe(&der).expect("the reader still parses it");
        assert!(
            WrapScheme::CmsAes256Gcm.permits(&facts.description),
            "the frozen container no longer answers to the scheme that wrote it"
        );
        assert_eq!(
            facts.description.recipient_info,
            Some(RecipientInfoKind::Kekri)
        );

        let wrapped = WrappedKey::new(WrapScheme::CmsAes256Gcm, facts.description, der).unwrap();
        let restored = backend
            .unwrap(
                &wrapped,
                &kek.key_id,
                "restored",
                KeyPolicy::default_for(KeyAlgorithm::Aes256),
                Some(KeyAlgorithm::Aes256),
            )
            .expect("the frozen container opens under the frozen KEK");

        assert_eq!(
            base16ct::lower::encode_string(
                restored
                    .check_value
                    .expect("a symmetric key has one")
                    .as_bytes()
            ),
            FROZEN_PAYLOAD_KCV
        );
    }

    /// A blob addressed to one key must not open under another, and the
    /// refusal has to name the mismatch rather than surface as a decrypt
    /// error.
    #[test]
    fn a_cms_wrap_refuses_the_wrong_symmetric_key() {
        let mut backend = OpenSslBackend::try_new("software").unwrap();
        let kek = backend
            .generate_key(spec(KeyAlgorithm::Aes256, "kek"))
            .unwrap();
        let other = backend
            .generate_key(spec(KeyAlgorithm::Aes256, "other"))
            .unwrap();
        let target = backend
            .generate_key(extractable(KeyAlgorithm::EcdsaP256, "target"))
            .unwrap();

        let wrapped = backend
            .wrap(&target.key_id, &kek.key_id, WrapScheme::CmsAes256Gcm)
            .unwrap();
        let message = backend
            .unwrap(
                &wrapped,
                &other.key_id,
                "restored",
                KeyPolicy::default(),
                None,
            )
            .expect_err("a different key is not the recipient")
            .to_string();
        assert!(message.contains("check value"), "{message}");
    }

    /// A 128-bit KEK cannot take the CMS path, whose key-encryption algorithm
    /// is fixed at `id-aes256-wrap`. The refusal says so before any wrapping.
    #[test]
    fn a_cms_wrap_needs_a_256_bit_symmetric_key() {
        let mut backend = OpenSslBackend::try_new("software").unwrap();
        let kek = backend
            .generate_key(spec(KeyAlgorithm::Aes128, "kek"))
            .unwrap();
        let target = backend
            .generate_key(extractable(KeyAlgorithm::EcdsaP256, "target"))
            .unwrap();

        let message = backend
            .wrap(&target.key_id, &kek.key_id, WrapScheme::CmsAes256Gcm)
            .expect_err("a 128-bit KEK is not a 256-bit one")
            .to_string();
        assert!(message.contains("256-bit"), "{message}");
    }

    /// RFC 3394 sections 4.1, 4.4 and 4.6, byte for byte.
    ///
    /// One vector per KEK size, since the size selects the cipher and a
    /// mis-selected one still round-trips against itself.
    #[test]
    fn aes_kw_matches_the_rfc_3394_vectors() {
        let cases = [
            (
                "000102030405060708090a0b0c0d0e0f",
                "00112233445566778899aabbccddeeff",
                "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5",
            ),
            (
                "000102030405060708090a0b0c0d0e0f1011121314151617",
                "00112233445566778899aabbccddeeff0001020304050607",
                "031d33264e15d33268f24ec260743edce1c6c7ddee725a936ba814915c6762d2",
            ),
            (
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                "00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f",
                "28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21",
            ),
        ];
        for (kek, payload, expected) in cases {
            let kek = base16ct::lower::decode_vec(kek).unwrap();
            let payload = base16ct::lower::decode_vec(payload).unwrap();
            let expected = base16ct::lower::decode_vec(expected).unwrap();
            assert_eq!(
                aes_key_wrap(&kek, &payload, KeyWrap::Plain, true).unwrap(),
                expected
            );
            assert_eq!(
                aes_key_wrap(&kek, &expected, KeyWrap::Plain, false).unwrap(),
                payload
            );
        }
    }

    /// AES-KW carries a multiple of 8 bytes and at least 16, so it cannot
    /// carry a PKCS#8 private key. OpenSSL's own refusal says "invalid input
    /// length" and neither names the rule nor what to reach for.
    #[test]
    fn aes_kw_refuses_a_payload_it_cannot_carry() {
        let kek = [3u8; 32];
        for unusable in [vec![7u8; 121], vec![7u8; 8]] {
            let message = aes_key_wrap(&kek, &unusable, KeyWrap::Plain, true)
                .expect_err("AES-KW takes 8-byte blocks of at least 16 bytes")
                .to_string();
            assert!(message.contains("AES-KWP"), "{message}");
        }
        assert!(aes_key_wrap(&kek, &[7u8; 32], KeyWrap::Plain, true).is_ok());
    }

    /// The value a custodian reads off the token, cross-checked against
    /// `openssl mac -macopt cipher:AES-256-CBC ... CMAC` over a zero block.
    #[test]
    fn a_key_check_value_matches_the_cmac_of_a_zero_block() {
        assert_eq!(
            key_check_value(&[0u8; 16]).unwrap().to_string(),
            "cmac-aes:763cbc"
        );
        assert_eq!(
            key_check_value(&[0u8; 32]).unwrap().to_string(),
            "cmac-aes:921105"
        );
        // RFC 4493's own key, so the full CMAC is checkable against the
        // document before truncation.
        let rfc4493 = base16ct::lower::decode_vec("2b7e151628aed2a6abf7158809cf4f3c").unwrap();
        assert_eq!(
            key_check_value(&rfc4493).unwrap().to_string(),
            "cmac-aes:7ad386"
        );
    }

    /// A generated AES key is a backend key with a check value and no public
    /// half, and it wraps another key under the scheme naming its size.
    #[test]
    fn a_symmetric_key_wraps_under_the_scheme_naming_its_size() {
        let mut backend = OpenSslBackend::try_new("software").unwrap();
        let kek = backend
            .generate_key(spec(KeyAlgorithm::Aes256, "kek"))
            .unwrap();
        assert!(kek.public_key.is_none(), "a secret has no public half");
        let check_value = kek.check_value.expect("a symmetric key answers to a KCV");

        assert!(
            backend.export_public_key(&kek.key_id).is_err(),
            "there is nothing to export"
        );
        let listed = backend.list_keys().unwrap();
        assert_eq!(listed[0].check_value.as_ref(), Some(&check_value));

        let target = backend
            .generate_key(extractable(KeyAlgorithm::EcdsaP256, "target"))
            .unwrap();
        let wrapped = backend
            .wrap(&target.key_id, &kek.key_id, WrapScheme::Aes256Kwp)
            .expect("AES-256-KWP wraps under a 256-bit KEK");
        assert_eq!(
            wrapped.description().key_encryption_oid.as_str(),
            rite_sdk::oid::AES_256_WRAP_PAD
        );

        let restored = backend
            .unwrap(
                &wrapped,
                &kek.key_id,
                "restored",
                KeyPolicy::default(),
                None,
            )
            .expect("the same KEK recovers it");
        assert_eq!(restored.algorithm, KeyAlgorithm::EcdsaP256);
        assert_eq!(restored.public_key, target.public_key);
    }

    /// The scheme names a KEK size because the object identifiers are
    /// per-size and the output carries neither. A KEK of the other size is
    /// refused rather than recorded as something it is not.
    #[test]
    fn a_symmetric_scheme_refuses_a_kek_of_the_wrong_size() {
        let mut backend = OpenSslBackend::try_new("software").unwrap();
        let kek = backend
            .generate_key(spec(KeyAlgorithm::Aes128, "kek"))
            .unwrap();
        let target = backend
            .generate_key(extractable(KeyAlgorithm::EcdsaP256, "target"))
            .unwrap();

        let message = backend
            .wrap(&target.key_id, &kek.key_id, WrapScheme::Aes256Kwp)
            .expect_err("a 128-bit KEK is not a 256-bit one")
            .to_string();
        assert!(message.contains("AES-256"), "{message}");

        let wrapped = backend
            .wrap(&target.key_id, &kek.key_id, WrapScheme::Aes128Kwp)
            .expect("the scheme naming its own size wraps");
        assert_eq!(
            wrapped.description().key_encryption_oid.as_str(),
            rite_sdk::oid::AES_128_WRAP_PAD
        );
    }

    /// An AES scheme wraps under a symmetric key and nothing else, so a
    /// keypair given to one is refused rather than used some other way.
    ///
    /// The reverse pairing is not an error: a symmetric key under
    /// `CMS-AES-256-GCM` is the `KEKRecipientInfo` path.
    #[test]
    fn an_aes_scheme_refuses_a_keypair() {
        let mut backend = OpenSslBackend::try_new("software").unwrap();
        let keypair = backend
            .generate_key(kek(KeyAlgorithm::Rsa2048, "keypair"))
            .unwrap();
        let target = backend
            .generate_key(extractable(KeyAlgorithm::EcdsaP256, "target"))
            .unwrap();

        let message = backend
            .wrap(&target.key_id, &keypair.key_id, WrapScheme::Aes256Kwp)
            .expect_err("an RSA key is not an AES KEK")
            .to_string();
        assert!(message.contains("RSA-2048"), "{message}");
    }

    /// A symmetric key signs nothing, and the refusal says so rather than
    /// failing inside OpenSSL.
    #[test]
    fn a_symmetric_key_does_not_sign() {
        let mut backend = OpenSslBackend::try_new("software").unwrap();
        let key = backend
            .generate_key(KeySpec {
                policy: KeyPolicy {
                    usages: KeyUsages::SIGN,
                    ..KeyPolicy::default()
                },
                ..spec(KeyAlgorithm::Aes256, "kek")
            })
            .unwrap();
        let message = backend
            .sign(&key.key_id, b"anything", SignAlgorithm::EcdsaSha256)
            .expect_err("a symmetric key has no keypair")
            .to_string();
        assert!(message.contains("AES-256"), "{message}");
    }

    /// RFC 5649 section 6, both published vectors, byte for byte.
    ///
    /// AES-KWP is half of `RSA-AES-KEY-WRAP`, so a wrong implementation would
    /// still round-trip against itself and only fail against a recipient. A
    /// published vector is what catches that here rather than in the field.
    #[test]
    fn aes_kwp_matches_the_rfc_5649_vectors() {
        // Section 6.1: a 192-bit KEK and a 20-octet payload.
        let kek = base16ct::lower::decode_vec("5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8")
            .unwrap();
        let payload =
            base16ct::lower::decode_vec("c37b7e6492584340bed12207808941155068f738").unwrap();
        let expected = base16ct::lower::decode_vec(
            "138bdeaa9b8fa7fc61f97742e72248ee5ae6ae5360d1ae6a5f54f373fa543b6a",
        )
        .unwrap();
        assert_eq!(
            aes_key_wrap(&kek, &payload, KeyWrap::Padded, true).unwrap(),
            expected
        );
        assert_eq!(
            aes_key_wrap(&kek, &expected, KeyWrap::Padded, false).unwrap(),
            payload
        );

        // Section 6.2: the same KEK, a 7-octet payload, so padding dominates.
        let payload = base16ct::lower::decode_vec("466f7250617369").unwrap();
        let expected = base16ct::lower::decode_vec("afbeb0f07dfbf5419200f2ccb50bb24f").unwrap();
        assert_eq!(
            aes_key_wrap(&kek, &payload, KeyWrap::Padded, true).unwrap(),
            expected
        );
        assert_eq!(
            aes_key_wrap(&kek, &expected, KeyWrap::Padded, false).unwrap(),
            payload
        );
    }

    /// AES-KWP rejects a tampered blob rather than returning plaintext, which
    /// is the property `WrapScheme::is_authenticated` claims for the schemes
    /// built on it.
    #[test]
    fn aes_kwp_refuses_a_tampered_blob() {
        let kek = [7u8; 32];
        let mut wrapped = aes_key_wrap(&kek, b"a key that matters", KeyWrap::Padded, true).unwrap();
        wrapped[4] ^= 0x01;
        assert!(aes_key_wrap(&kek, &wrapped, KeyWrap::Padded, false).is_err());
    }

    /// The ceiling is a property of the modulus, and an over-size payload has
    /// to be refused with a message an author can act on, not with OpenSSL's
    /// "data too large for key size".
    #[test]
    fn rsa_oaep_names_its_ceiling_rather_than_truncating() {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        assert_eq!(oaep_capacity(&key).unwrap(), 190);

        assert!(rsa_oaep_encrypt(&key, &[0u8; 190]).is_ok());
        let error = rsa_oaep_encrypt(&key, &[0u8; 191]).unwrap_err();
        let message = error.to_string();
        assert!(message.contains("at most 190"), "{message}");
        assert!(
            message.contains("RSA-AES-KEY-WRAP-SHA256"),
            "the message names the way past the ceiling: {message}"
        );
    }

    /// The composition PKCS#11 specifies: the OAEP part first, exactly the
    /// modulus size, then AES-KWP over the payload, with no framing between
    /// them. A recipient splits by that length, so the sizes are the contract.
    #[test]
    fn rsa_aes_key_wrap_lays_the_two_parts_out_as_the_spec_says() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let kek = backend
            .generate_key(kek(KeyAlgorithm::Rsa2048, "transport"))
            .unwrap();
        let target = backend
            .generate_key(extractable(KeyAlgorithm::Rsa2048, "target"))
            .unwrap();

        let wrapped = backend
            .wrap(&target.key_id, &kek.key_id, WrapScheme::RsaAesKeyWrapSha256)
            .unwrap();

        // RSA-2048 encapsulation, then a KWP blob that is a multiple of 8.
        assert!(wrapped.data().len() > 256);
        assert_eq!((wrapped.data().len() - 256) % 8, 0);
    }

    /// Both raw schemes round-trip, and what comes back is the key that went
    /// in rather than merely something that parses.
    #[test]
    fn the_raw_schemes_round_trip_a_key() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let kek = backend
            .generate_key(kek(KeyAlgorithm::Rsa2048, "transport"))
            .unwrap();

        for (scheme, algorithm) in [
            // P-256 is 138 bytes as PKCS#8, inside RSA-2048's 190-byte ceiling.
            (WrapScheme::RsaOaepSha256, KeyAlgorithm::EcdsaP256),
            // RSA-2048 is 1218 bytes, which only the hybrid carries.
            (WrapScheme::RsaAesKeyWrapSha256, KeyAlgorithm::Rsa2048),
        ] {
            let target = backend
                .generate_key(extractable(algorithm, "target"))
                .unwrap();
            let original = backend.export_public_key(&target.key_id).unwrap();

            let wrapped = backend.wrap(&target.key_id, &kek.key_id, scheme).unwrap();

            let restored = backend
                .unwrap(&wrapped, &kek.key_id, "restored", restored(), None)
                .unwrap();
            assert_eq!(
                original,
                backend.export_public_key(&restored.key_id).unwrap(),
                "{scheme} did not return the key that went in"
            );
        }
    }

    /// The wrapped payload is PKCS#8, which is what PKCS#11 specifies and what
    /// every cloud KMS import expects. PKCS#1 is ~26 bytes shorter for RSA and
    /// starts straight into the modulus.
    #[test]
    fn the_wrapped_payload_is_pkcs8() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let target = backend
            .generate_key(extractable(KeyAlgorithm::Rsa2048, "target"))
            .unwrap();
        let material = wrappable_key_material(backend.get_key(&target.key_id).unwrap()).unwrap();

        // PKCS#8 PrivateKeyInfo opens with version 0 then an AlgorithmIdentifier;
        // PKCS#1 RSAPrivateKey opens with version 0 then the modulus INTEGER.
        let header = base16ct::lower::encode_string(&material[..16]);
        assert!(
            header.contains("020100300d06092a864886f7"),
            "expected version 0 then a PKCS#8 AlgorithmIdentifier, found {header}"
        );
        assert!(
            openssl::pkey::PKey::private_key_from_pkcs8(&material).is_ok(),
            "the bytes parse as PKCS#8"
        );
    }

    /// A KEM key cannot sign, so it could not be its own certificate's signer.
    /// With that requirement gone, it wraps like any other recipient.
    #[test]
    #[cfg(ossl360)]
    fn wraps_and_unwraps_under_an_ml_kem_key() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let kek = backend
            .generate_key(kek(KeyAlgorithm::MlKem768, "kem-kek"))
            .unwrap();
        let target = backend
            .generate_key(extractable(KeyAlgorithm::EcdsaP256, "target"))
            .unwrap();
        let original_pub = backend.export_public_key(&target.key_id).unwrap();

        let wrapped = backend
            .wrap(&target.key_id, &kek.key_id, WrapScheme::CmsAes256Gcm)
            .unwrap();
        let unwrapped = backend
            .unwrap(&wrapped, &kek.key_id, "restored", restored(), None)
            .unwrap();

        assert_eq!(
            original_pub,
            backend.export_public_key(&unwrapped.key_id).unwrap()
        );
    }

    /// An ML-KEM container sealed to a certificate carries the certificate's
    /// subject key identifier, whatever its issuer chose, and the held key
    /// opens it under that name.
    #[test]
    #[cfg(ossl360)]
    fn an_ml_kem_wrap_to_a_certificate_opens_under_its_identifier() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let kek = backend
            .generate_key(kek(KeyAlgorithm::MlKem768, "kem-kek"))
            .unwrap();
        let target = backend
            .generate_key(extractable(KeyAlgorithm::EcdsaP256, "target"))
            .unwrap();
        let original_pub = backend.export_public_key(&target.key_id).unwrap();

        let chosen = cms::RecipientIdentifier::new(vec![0x5a; 20]);
        let certificate = {
            let stored = backend.get_key(&kek.key_id).unwrap();
            let cert = cert_for_public_key(stored.pkey().unwrap(), &chosen).unwrap();
            rite_sdk::CertificateDer::new(cert.to_der().unwrap()).unwrap()
        };
        let recipient = cms::Recipient::certified(&certificate).unwrap();
        assert_eq!(recipient.identifier(), &chosen);

        let wrapped = backend
            .wrap_to_public(&target.key_id, &recipient, WrapScheme::CmsAes256Gcm)
            .unwrap();
        let facts = cms::describe(wrapped.data()).unwrap();
        assert_eq!(facts.recipient_key_identifier, Some(chosen));
        let unwrapped = backend
            .unwrap(&wrapped, &kek.key_id, "restored", restored(), None)
            .unwrap();
        assert_eq!(
            original_pub,
            backend.export_public_key(&unwrapped.key_id).unwrap()
        );
    }

    /// The record has to name the post-quantum path for what it is, and a KEM
    /// is the one encapsulation that carries its KDF in a field of its own.
    #[test]
    #[cfg(ossl360)]
    fn records_the_kem_algorithms_the_blob_carries() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let kek = backend
            .generate_key(kek(KeyAlgorithm::MlKem768, "kem-kek"))
            .unwrap();
        let target = backend
            .generate_key(extractable(KeyAlgorithm::Rsa2048, "target"))
            .unwrap();

        let wrapped = backend
            .wrap(&target.key_id, &kek.key_id, WrapScheme::CmsAes256Gcm)
            .unwrap();
        let description = wrapped.description();

        assert_eq!(description.recipient_info, Some(RecipientInfoKind::Kemri));
        assert_eq!(description.key_encryption_oid.as_str(), ML_KEM_768_OID);
        assert_eq!(
            description.kdf_oid.as_ref().map(rite_sdk::Oid::as_str),
            Some(HKDF_SHA256_OID)
        );
        assert_eq!(
            description.kek_wrap_oid.as_ref().map(rite_sdk::Oid::as_str),
            Some(rite_sdk::oid::AES_256_WRAP)
        );
        assert!(description.content_is_authenticated());

        // And the recipient is named the same way every other wrap names one.
        let facts = rite_sdk::cms::describe(wrapped.data()).unwrap();
        let kek_public = backend.export_public_key(&kek.key_id).unwrap();
        let expected = openssl::hash::hash(MessageDigest::sha256(), kek_public.as_bytes()).unwrap();
        assert_eq!(
            facts
                .recipient_key_identifier
                .as_ref()
                .map(cms::RecipientIdentifier::as_bytes),
            Some(&expected[..])
        );
    }

    /// An Ed25519 key used to fail inside the certificate builder with a
    /// digest complaint, which said nothing about the actual problem.
    #[test]
    fn refuses_a_recipient_that_only_signs() {
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let target = backend
            .generate_key(extractable(KeyAlgorithm::Rsa2048, "target"))
            .unwrap();

        // Given the WRAP usage, so the refusal that follows is about the
        // algorithm rather than about the policy.
        for algorithm in [KeyAlgorithm::Ed25519, KeyAlgorithm::MlDsa65] {
            let signer = backend.generate_key(kek(algorithm, "signer")).unwrap();
            let error = backend
                .wrap(&target.key_id, &signer.key_id, WrapScheme::CmsAes256Gcm)
                .unwrap_err();
            let message = error.to_string();
            assert!(
                message.contains("cannot be a recipient: it only signs"),
                "unhelpful error for {algorithm}: {message}"
            );
        }
    }

    /// OpenSSL 3.5 reads ML-KEM keys but has no `KEMRecipientInfo`, so a 3.5
    /// build refuses to generate an ML-KEM key or wrap to one, and still
    /// imports one.
    #[test]
    #[cfg(not(ossl360))]
    fn refuses_ml_kem_below_openssl_3_6() {
        let key = PKey::private_key_from_seed(
            None,
            openssl::pkey::KeyType::ML_KEM_768,
            None,
            &[9u8; ML_KEM_SEED_LEN],
        )
        .unwrap();
        let mut backend = OpenSslBackend::try_new("test").unwrap();
        let target = backend
            .generate_key(extractable(KeyAlgorithm::Rsa2048, "target"))
            .unwrap();

        backend
            .import_key(
                spec(KeyAlgorithm::MlKem768, "imported"),
                &pkcs8_of(&key),
                None,
            )
            .unwrap();

        let errors = [
            backend
                .generate_key(kek(KeyAlgorithm::MlKem768, "kem-kek"))
                .unwrap_err(),
            backend
                .wrap_to_public(
                    &target.key_id,
                    &cms::Recipient::key(
                        PublicKeyDer::new(key.public_key_to_der().unwrap()).unwrap(),
                    )
                    .unwrap(),
                    WrapScheme::CmsAes256Gcm,
                )
                .unwrap_err(),
        ];
        for error in errors {
            assert!(
                matches!(error, BackendError::UnsupportedAlgorithm(_))
                    && error.to_string().contains("OpenSSL 3.6"),
                "{error:?}"
            );
        }
    }

    /// `id-alg-ml-kem-768` (NIST CSOR 2.16.840.1.101.3.4.4.2).
    #[cfg(ossl360)]
    const ML_KEM_768_OID: &str = "2.16.840.1.101.3.4.4.2";
    /// `id-alg-hkdf-with-sha256` (RFC 8619).
    #[cfg(ossl360)]
    const HKDF_SHA256_OID: &str = "1.2.840.113549.1.9.16.3.28";
}
