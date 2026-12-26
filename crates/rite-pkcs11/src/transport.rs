//! Keys that move in and out of the token under another key, and the secrets
//! that open a container: wrapping, unwrapping, data keys, RSA decryption,
//! key agreement and random bytes.
//!
//! A wrap runs inside the token, on a key the host never sees. That is why
//! only the raw schemes are here. A CMS container encrypts its content under
//! a content key the host assembles the container with, so wrapping a token's
//! key in one would first bring the key to the host.

use cryptoki::context::Function;
use cryptoki::error::{Error, RvError};
use cryptoki::mechanism::elliptic_curve::{EcKdf, Ecdh1DeriveParams};
use cryptoki::mechanism::rsa::{PkcsMgfType, PkcsOaepParams, PkcsOaepSource};
use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::{Attribute, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::Session;
use rite_sdk::cms::Recipient;
use rite_sdk::{
    AgreedSecret, BackendError, DataKey, EcCurve, KemBackend, KeyAgreementBackend, KeyAlgorithm,
    KeyDecryptBackend, KeyId, KeyMetadata, KeyPolicy, KeyProtection, KeySpec, KeyTransportBackend,
    KeyUsages, PublicKeyDer, RandomBackend, SecretKeyValue, WrapScheme, WrappedKey,
};
use zeroize::Zeroizing;

use crate::backend::{KeyClass, Pkcs11TokenBackend, find_key, public_object, read_key_attributes};
use crate::error::backend_error;
use crate::keys::refuse_access;
use crate::objects::{
    Made, Temporary, check_value, discarded, key_algorithm, key_type, new_object_id, parameters,
    public_key, read_value, refuse_taken_label, template, the_key, the_private_key, the_secret_key,
    usage_names, value_len,
};

/// The length of the ephemeral key of an RSA-AES key wrap.
const AES_256_LENGTH: u64 = 32;

/// The length of the secret every ML-KEM parameter set shares.
const ML_KEM_SECRET_LENGTH: usize = 32;

impl KeyTransportBackend for Pkcs11TokenBackend {
    fn wrap(
        &mut self,
        key_id: &KeyId,
        wrapping_key_id: &KeyId,
        scheme: WrapScheme,
    ) -> Result<WrappedKey, BackendError> {
        self.require_scheme(scheme)?;
        let session = self.session()?;
        let target = Target::find(&session, key_id)?;
        let (wrapping, class) = the_key(&session, wrapping_key_id)?;
        let held = key_algorithm(&session, wrapping)?;
        refuse_kek(scheme, held, wrapping_key_id)?;
        // The public half of a pair is what wraps, and what holds the usage.
        let (wrapping, class) = match class {
            KeyClass::Secret => (wrapping, class),
            KeyClass::Private | KeyClass::Public => {
                let public = public_object(&session, wrapping_key_id, wrapping)?;
                let public = public.ok_or_else(|| {
                    BackendError::KeyNotFound(format!(
                        "the token holds no public key for '{}'",
                        wrapping_key_id.as_str()
                    ))
                })?;
                (public, KeyClass::Public)
            }
        };
        require_usage(
            &session,
            wrapping,
            class,
            KeyUsages::WRAP,
            wrapping_key_id,
            "wrap another key",
        )?;
        wrap_under(&session, &target, (wrapping, held), scheme)
    }

    fn unwrap(
        &mut self,
        wrapped: &WrappedKey,
        unwrapping_key_id: &KeyId,
        label: &str,
        policy: KeyPolicy,
        expected: Option<KeyAlgorithm>,
    ) -> Result<KeyMetadata, BackendError> {
        refuse_access(policy.access)?;
        let scheme = wrapped.scheme();
        self.require_scheme(scheme)?;
        // The token takes the type of key it is making in the request, and
        // the bytes do not say it.
        let algorithm = expected.ok_or_else(|| {
            BackendError::UnsupportedOperation(format!(
                "a PKCS#11 token unwraps a key only as an algorithm it is told; set 'algorithm' \
                 to say what '{label}' is"
            ))
        })?;
        let spec = KeySpec {
            algorithm,
            label: label.to_string(),
            policy,
            location_hint: None,
        };
        spec.policy.check_usages(algorithm)?;
        refuse_public_usages(&spec)?;
        let session = self.session()?;
        refuse_taken_label(&session, &KeyId::new(label))?;
        let (unwrapping, class) = the_key(&session, unwrapping_key_id)?;
        let held = key_algorithm(&session, unwrapping)?;
        refuse_kek(scheme, held, unwrapping_key_id)?;
        require_usage(
            &session,
            unwrapping,
            class,
            KeyUsages::UNWRAP,
            unwrapping_key_id,
            "unwrap a key",
        )?;

        let class = if algorithm.is_symmetric() {
            KeyClass::Secret
        } else {
            KeyClass::Private
        };
        let id = new_object_id(label);
        let mut key = template(class, &spec, &id);
        key.extend([
            Attribute::Class(class.object_class()),
            Attribute::KeyType(key_type(algorithm)?),
        ]);
        let parameters = parameters(algorithm)?;
        let unwrap = |mechanism: &Mechanism<'_>, unwrapping, data: &[u8]| {
            let attempt =
                |key: &[Attribute]| match session.unwrap_key(mechanism, unwrapping, data, key) {
                    Ok(made) => Ok(Ok(made)),
                    Err(error) => sweep(&session, class, label, &id).map(|()| Err(error)),
                };
            let first = match (attempt(&key)?, &parameters) {
                (Ok(made), _) => return Ok(made),
                (Err(first), Some(parameters)) if lacks_an_attribute(&first) => {
                    // The PKCS#8 inside names the curve or the parameter set.
                    // Some tokens want it in the request too (BouncyHsm), and
                    // others refuse it there (SoftHSM).
                    let mut longer = key.clone();
                    longer.push(parameters.clone());
                    match attempt(&longer)? {
                        Ok(made) => return Ok(made),
                        // The parameters were not what the token missed.
                        Err(second) if lacks_an_attribute(&second) => first,
                        Err(second) => second,
                    }
                }
                (Err(first), _) => first,
            };
            Err(unwrap_error(&first))
        };
        let key = unwrap_under(&session, wrapped, unwrapping, held, unwrap)?;
        let mut made = Made {
            key,
            class,
            public: None,
        };
        // An RSA private key carries its public numbers, so its public half
        // can be put beside it. Nothing gives the token another one's.
        if key_type(algorithm)? == KeyType::RSA {
            match put_public_half(&session, key, &id, &spec) {
                Ok(public) => made.public = Some(public),
                Err(error) => {
                    let key_id = KeyId::new(label);
                    let destroyed = made.destroy(&session, &key_id);
                    return Err(discarded(error, destroyed, &key_id));
                }
            }
        }
        made.accept(&session, spec)
    }

    /// The token generates the data key, wraps it under `kek`, and lets its
    /// value out: the caller encrypts with it.
    fn generate_data_key(
        &mut self,
        kek: &KeyId,
        algorithm: KeyAlgorithm,
    ) -> Result<DataKey, BackendError> {
        let length = algorithm.key_bytes().ok_or_else(|| {
            BackendError::UnsupportedAlgorithm(format!(
                "a data key is a secret the caller encrypts with, and {algorithm} is not a \
                 symmetric algorithm"
            ))
        })?;
        self.require_mechanism(MechanismType::AES_KEY_WRAP, "protect a data key")?;
        let session = self.session()?;
        let kek_handle = the_secret_key(&session, kek)?;
        require_usage(
            &session,
            kek_handle,
            KeyClass::Secret,
            KeyUsages::WRAP,
            kek,
            "protect a data key",
        )?;
        let key = sized_secret(KeyType::AES, length)?;
        let data_key = session
            .generate_key(&Mechanism::AesKeyGen, &key)
            .map(|handle| Temporary::new(&session, handle))
            .map_err(|e| backend_error("generate a data key", &e))?;
        let wrapped = wrap_key(
            &session,
            &Mechanism::AesKeyWrap,
            (kek_handle, KeyAlgorithm::Aes256),
            data_key.handle,
            |e| backend_error("wrap the data key", e),
        )?;
        let value = read_value(&session, data_key.handle)?;
        Ok(DataKey::new(value, wrapped, KeyProtection::AesKeyWrap))
    }

    fn open_data_key(
        &mut self,
        kek: &KeyId,
        wrapped: &[u8],
        protection: KeyProtection,
    ) -> Result<Zeroizing<Vec<u8>>, BackendError> {
        if protection != KeyProtection::AesKeyWrap {
            return Err(BackendError::UnsupportedAlgorithm(format!(
                "open_data_key opens a data key wrapped under a key-encryption key, and \
                 {protection} is not a key wrap"
            )));
        }
        self.require_mechanism(MechanismType::AES_KEY_WRAP, "open a data key")?;
        let session = self.session()?;
        let kek_handle = the_secret_key(&session, kek)?;
        require_usage(
            &session,
            kek_handle,
            KeyClass::Secret,
            KeyUsages::UNWRAP,
            kek,
            "open a data key",
        )?;
        unwrap_to_host(&session, &Mechanism::AesKeyWrap, kek_handle, wrapped, kek)
    }

    /// The recipient's key is put on the token as a session object, wraps,
    /// and goes: the token has no other way to take a public key.
    fn wrap_to_public(
        &mut self,
        key_id: &KeyId,
        recipient: &Recipient,
        scheme: WrapScheme,
    ) -> Result<WrappedKey, BackendError> {
        self.require_scheme(scheme)?;
        let algorithm = recipient.public_key().algorithm()?;
        if !scheme.accepts_recipient(algorithm) {
            return Err(BackendError::UnsupportedAlgorithm(format!(
                "{scheme} wraps to an RSA public key, and the recipient's is {algorithm}"
            )));
        }
        let session = self.session()?;
        let target = Target::find(&session, key_id)?;
        let mut key = rsa_public_object(recipient.public_key())?;
        key.extend([
            Attribute::Token(false),
            Attribute::Private(false),
            Attribute::Wrap(true),
        ]);
        let recipient = session
            .create_object(&key)
            .map(|handle| Temporary::new(&session, handle))
            .map_err(|e| backend_error("load the recipient's public key", &e))?;
        wrap_under(&session, &target, (recipient.handle, algorithm), scheme)
    }

    fn export_secret_key(&mut self, key_id: &KeyId) -> Result<SecretKeyValue, BackendError> {
        let session = self.session()?;
        let (key, class) = the_key(&session, key_id)?;
        if class != KeyClass::Secret {
            return Err(BackendError::UnsupportedAlgorithm(format!(
                "'{}' is {}, a keypair. This operation returns only symmetric key values; use \
                 the `wrap_key` action to move a private key.",
                key_id.as_str(),
                key_algorithm(&session, key)?
            )));
        }
        let value = read_value(&session, key).map_err(|error| match error {
            BackendError::TokenNotPresent => error,
            _ => BackendError::OperationNotPermitted(format!(
                "the token keeps the value of key '{}'. To let the value leave, give the step \
                 that generates, imports or unwraps it `policy: {{ sensitive: false, \
                 extractable: true }}`.",
                key_id.as_str()
            )),
        })?;
        let check_value = check_value(&session, key)?.ok_or_else(|| {
            BackendError::UnsupportedOperation(format!(
                "the token cannot compute the check value of '{}', which names the value it \
                 lets out",
                key_id.as_str()
            ))
        })?;
        Ok(SecretKeyValue::new(value, check_value))
    }
}

impl KeyDecryptBackend for Pkcs11TokenBackend {
    /// RSA-OAEP with SHA-256.
    ///
    /// PKCS#11 has two usages that open an encrypted key. `unwrap` makes it an
    /// object on the token, which is read and destroyed; it is what Rite asks
    /// of a key that opens containers. `decrypt` returns the bytes, and is the
    /// only one some tokens have (`NetHSM`). Whichever the key holds is used.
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
        self.require_mechanism(MechanismType::RSA_PKCS_OAEP, "open a data key")?;
        let session = self.session()?;
        let key = the_private_key(&session, key_id)?;
        let held = key_algorithm(&session, key)?;
        if key_type(held)? != KeyType::RSA {
            return Err(BackendError::UnsupportedAlgorithm(format!(
                "a key protected with {protection} decrypts under an RSA key, and '{}' is {held}",
                key_id.as_str()
            )));
        }
        let usages = read_key_attributes(&session, key, KeyClass::Private, &[])?.permitted;
        if usages.contains(KeyUsages::UNWRAP) {
            return unwrap_to_host(&session, &oaep(), key, encrypted, key_id);
        }
        if usages.contains(KeyUsages::DECRYPT) {
            let opened = self.decrypt_apart(&session, key, encrypted);
            return opened
                .map(Zeroizing::new)
                .map_err(|e| opening_error(&e, key_id));
        }
        Err(lacks_usage(KeyUsages::UNWRAP, key_id, "open a data key"))
    }
}

impl KeyAgreementBackend for Pkcs11TokenBackend {
    /// ECDH with no KDF: the caller runs the one its container names.
    fn agree(&mut self, key_id: &KeyId, peer: &PublicKeyDer) -> Result<AgreedSecret, BackendError> {
        self.require_mechanism(MechanismType::ECDH1_DERIVE, "agree a key")?;
        let session = self.session()?;
        let key = the_private_key(&session, key_id)?;
        let held = key_algorithm(&session, key)?;
        let Some(curve) = EcCurve::of(held) else {
            return Err(BackendError::UnsupportedAlgorithm(format!(
                "a key agreement runs under an EC key, and '{}' is {held}",
                key_id.as_str()
            )));
        };
        require_usage(
            &session,
            key,
            KeyClass::Private,
            KeyUsages::DERIVE,
            key_id,
            "open a data key",
        )?;
        let point = peer.ec_point()?;
        if point.curve() != curve {
            return Err(BackendError::InvalidData(format!(
                "the peer key is on {}, and '{}' is on {curve}: an agreement needs one curve",
                point.curve(),
                key_id.as_str()
            )));
        }
        // The x-coordinate.
        let length = curve.field_len();
        let secret = sized_secret(KeyType::GENERIC_SECRET, length)?;
        // The token checks that the point is on the curve.
        let agreed = session
            .derive_key(
                &Mechanism::Ecdh1Derive(Ecdh1DeriveParams::new(
                    EcKdf::null(),
                    point.sec1_uncompressed(),
                )),
                key,
                &secret,
            )
            .map(|handle| Temporary::new(&session, handle))
            .map_err(|e| backend_error("agree a key", &e))?;
        let value = read_value(&session, agreed.handle)?;
        if value.len() != length {
            return Err(BackendError::InvalidData(format!(
                "the token agreed a secret of {} bytes on {curve}, which gives {length}",
                value.len()
            )));
        }
        Ok(AgreedSecret::new(value))
    }
}

impl KemBackend for Pkcs11TokenBackend {
    /// ML-KEM decapsulation, with no KDF: the caller runs the one its
    /// container names.
    fn decapsulate(
        &mut self,
        key_id: &KeyId,
        ciphertext: &[u8],
    ) -> Result<AgreedSecret, BackendError> {
        self.require_mechanism(MechanismType::ML_KEM, "decapsulate a key")?;
        let session = self.session()?;
        let key = the_private_key(&session, key_id)?;
        let held = key_algorithm(&session, key)?;
        let length = held.kem_ciphertext_len().ok_or_else(|| {
            BackendError::UnsupportedAlgorithm(format!(
                "decapsulation runs under an ML-KEM key, and '{}' is {held}",
                key_id.as_str()
            ))
        })?;
        if ciphertext.len() != length {
            return Err(BackendError::InvalidData(format!(
                "{held} encapsulates in {length} bytes, and this ciphertext is {}",
                ciphertext.len()
            )));
        }
        require_usage(
            &session,
            key,
            KeyClass::Private,
            KeyUsages::DECAPSULATE,
            key_id,
            "open a data key",
        )?;
        let secret = sized_secret(KeyType::GENERIC_SECRET, ML_KEM_SECRET_LENGTH)?;
        let secret = session
            .decapsulate_key(&Mechanism::MlKem, key, &secret, ciphertext)
            .map(|handle| Temporary::new(&session, handle))
            .map_err(|e| backend_error("decapsulate a key", &e))?;
        read_value(&session, secret.handle).map(AgreedSecret::new)
    }
}

impl RandomBackend for Pkcs11TokenBackend {
    fn generate_random(&mut self, len: usize) -> Result<Vec<u8>, BackendError> {
        let length = u32::try_from(len).map_err(|_| {
            BackendError::InvalidData(format!("{len} random bytes are more than a token gives"))
        })?;
        self.session()?
            .generate_random_vec(length)
            .map_err(|e| backend_error("draw random bytes", &e))
    }
}

impl Pkcs11TokenBackend {
    /// Decrypt in a session of its own, or in `session` on a token that keeps
    /// its login to the session that made it (`NetHSM`).
    ///
    /// A decryption that fails can stay open on the token (`BouncyHsm`), and
    /// its session then takes nothing else. Closing that session ends it;
    /// closing the backend's would destroy the session keys made in it.
    fn decrypt_apart(
        &self,
        session: &Session,
        key: ObjectHandle,
        encrypted: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let apart = self
            .open_session()
            .and_then(|apart| apart.decrypt(&oaep(), key, encrypted));
        match apart {
            Err(Error::Pkcs11(
                RvError::UserNotLoggedIn
                | RvError::KeyHandleInvalid
                | RvError::ObjectHandleInvalid
                | RvError::SessionCount
                // No read-only session opens while the security officer is
                // logged in.
                | RvError::SessionReadWriteSoExists,
                _,
            )) => session.decrypt(&oaep(), key, encrypted),
            answered => answered,
        }
    }

    /// Refuse a scheme this backend or the token does not run, before
    /// anything is made for it.
    fn require_scheme(&self, scheme: WrapScheme) -> Result<(), BackendError> {
        let purpose = format!("run {scheme}");
        match scheme {
            WrapScheme::RsaOaepSha256 => {
                self.require_mechanism(MechanismType::RSA_PKCS_OAEP, &purpose)
            }
            WrapScheme::RsaAesKeyWrapSha256 => {
                self.require_mechanism(MechanismType::RSA_PKCS_OAEP, &purpose)?;
                self.padded_wrap_checked(|| self.require_padded_wrap(&purpose))
            }
            WrapScheme::Aes128Kw | WrapScheme::Aes256Kw => {
                self.require_mechanism(MechanismType::AES_KEY_WRAP, &purpose)
            }
            WrapScheme::Aes128Kwp | WrapScheme::Aes256Kwp => {
                self.padded_wrap_checked(|| self.require_padded_wrap(&purpose))
            }
            other => Err(BackendError::UnsupportedOperation(format!(
                "{other} is a container the host assembles, and a key held by a PKCS#11 token \
                 stays off the host. Set 'scheme' to one the token runs itself: {}, {} or {}",
                WrapScheme::Aes256Kwp,
                WrapScheme::RsaAesKeyWrapSha256,
                WrapScheme::RsaOaepSha256
            ))),
        }
    }

    /// Refuse a token whose `CKM_AES_KEY_WRAP_PAD` is not RFC 5649.
    ///
    /// The mechanism's name covers two algorithms. Before PKCS#11 3.0 the
    /// specification left the padding open, and some tokens pad as PKCS#7 and
    /// wrap as RFC 3394. The scheme a transcript records names RFC 5649, so
    /// the token shows which it runs on the RFC's own example.
    fn require_padded_wrap(&self, purpose: &str) -> Result<(), BackendError> {
        /// RFC 5649, section 6: the key-encryption key, the 20-byte key data,
        /// and the wrapped result.
        const KEK: [u8; 24] = [
            0x58, 0x40, 0xdf, 0x6e, 0x29, 0xb0, 0x2a, 0xf1, 0xab, 0x49, 0x3b, 0x70, 0x5b, 0xf1,
            0x6e, 0xa1, 0xae, 0x83, 0x38, 0xf4, 0xdc, 0xc1, 0x76, 0xa8,
        ];
        const DATA: [u8; 20] = [
            0xc3, 0x7b, 0x7e, 0x64, 0x92, 0x58, 0x43, 0x40, 0xbe, 0xd1, 0x22, 0x07, 0x80, 0x89,
            0x41, 0x15, 0x50, 0x68, 0xf7, 0x38,
        ];
        const WRAPPED: [u8; 32] = [
            0x13, 0x8b, 0xde, 0xaa, 0x9b, 0x8f, 0xa7, 0xfc, 0x61, 0xf9, 0x77, 0x42, 0xe7, 0x22,
            0x48, 0xee, 0x5a, 0xe6, 0xae, 0x53, 0x60, 0xd1, 0xae, 0x6a, 0x5f, 0x54, 0xf3, 0x73,
            0xfa, 0x54, 0x3b, 0x6a,
        ];
        self.require_mechanism(MechanismType::AES_KEY_WRAP_PAD, purpose)?;
        let session = self.session()?;
        let put = |kind, value: &[u8], usage: Option<Attribute>| {
            let mut key = readable_secret(kind);
            key.push(Attribute::Value(value.to_vec()));
            key.extend(usage);
            session
                .create_object(&key)
                .map(|handle| Temporary::new(&session, handle))
        };
        let wrapped = put(KeyType::AES, &KEK, Some(Attribute::Wrap(true))).and_then(|kek| {
            let data = put(KeyType::GENERIC_SECRET, &DATA, None)?;
            session.wrap_key(&Mechanism::AesKeyWrapPad, kek.handle, data.handle)
        });
        match wrapped {
            Ok(wrapped) if wrapped == WRAPPED => Ok(()),
            Ok(_) => Err(BackendError::UnsupportedAlgorithm(format!(
                "the token's {} is not AES key wrap with padding as RFC 5649 defines it, which \
                 Rite needs to {purpose}",
                MechanismType::AES_KEY_WRAP_PAD
            ))),
            Err(error) => match backend_error("run the RFC 5649 example", &error) {
                BackendError::TokenNotPresent => Err(BackendError::TokenNotPresent),
                BackendError::PinRequired => Err(BackendError::PinRequired),
                other => Err(BackendError::UnsupportedOperation(format!(
                    "Rite cannot tell which padding the token's {} uses, which it checks before \
                     it will {purpose}: {other}",
                    MechanismType::AES_KEY_WRAP_PAD
                ))),
            },
        }
    }
}

/// The key a wrap sends out.
struct Target<'a> {
    key_id: &'a KeyId,
    handle: ObjectHandle,
    class: KeyClass,
}

impl<'a> Target<'a> {
    fn find(session: &Session, key_id: &'a KeyId) -> Result<Self, BackendError> {
        let (handle, class) = the_key(session, key_id)?;
        Ok(Self {
            key_id,
            handle,
            class,
        })
    }

    /// Wrap the key with one mechanism, under one key.
    fn wrap(
        &self,
        session: &Session,
        mechanism: &Mechanism<'_>,
        wrapping: (ObjectHandle, KeyAlgorithm),
    ) -> Result<Vec<u8>, BackendError> {
        wrap_key(
            session,
            mechanism,
            wrapping,
            self.handle,
            |error| match error {
                Error::Pkcs11(RvError::KeyUnextractable, _) => {
                    BackendError::OperationNotPermitted(format!(
                        "key '{}' was made as non-extractable, so it cannot be wrapped. Add \
                     `policy: {{ extractable: true }}` to the step that makes it, or leave the \
                     key where it is.",
                        self.key_id.as_str()
                    ))
                }
                error => key_wrap_error("wrap", error),
            },
        )
    }
}

/// Wrap `target` under `wrapping`, an AES key or an RSA public key as the
/// scheme needs, with its algorithm, already checked.
fn wrap_under(
    session: &Session,
    target: &Target<'_>,
    wrapping: (ObjectHandle, KeyAlgorithm),
    scheme: WrapScheme,
) -> Result<WrappedKey, BackendError> {
    let data = match scheme {
        WrapScheme::Aes128Kw | WrapScheme::Aes256Kw => {
            target.wrap(session, &Mechanism::AesKeyWrap, wrapping)?
        }
        WrapScheme::Aes128Kwp | WrapScheme::Aes256Kwp => {
            target.wrap(session, &Mechanism::AesKeyWrapPad, wrapping)?
        }
        WrapScheme::RsaOaepSha256 if target.class != KeyClass::Secret => {
            return Err(BackendError::UnsupportedOperation(format!(
                "a PKCS#11 token wraps only symmetric keys under {scheme}, and '{}' is a private \
                 key; use {}",
                target.key_id.as_str(),
                WrapScheme::RsaAesKeyWrapSha256
            )));
        }
        WrapScheme::RsaOaepSha256 => target.wrap(session, &oaep(), wrapping)?,
        // CKM_RSA_AES_KEY_WRAP, made of its two parts: few tokens offer the
        // whole, and the binding does not name it.
        WrapScheme::RsaAesKeyWrapSha256 => {
            let ephemeral = session
                .generate_key(
                    &Mechanism::AesKeyGen,
                    &[
                        Attribute::Token(false),
                        Attribute::Private(true),
                        Attribute::ValueLen(AES_256_LENGTH.into()),
                        Attribute::Sensitive(true),
                        Attribute::Extractable(true),
                        Attribute::Wrap(true),
                    ],
                )
                .map(|handle| Temporary::new(session, handle))
                .map_err(|e| backend_error("generate the ephemeral key", &e))?;
            let payload = target.wrap(
                session,
                &Mechanism::AesKeyWrapPad,
                (ephemeral.handle, KeyAlgorithm::Aes256),
            )?;
            let mut data = wrap_key(session, &oaep(), wrapping, ephemeral.handle, |e| {
                key_wrap_error("wrap", e)
            })?;
            data.extend(payload);
            data
        }
        other => {
            return Err(BackendError::UnsupportedOperation(format!(
                "a PKCS#11 token does not run {other}"
            )));
        }
    };
    let description = scheme.fixed_description().ok_or_else(|| {
        BackendError::Other(format!("{scheme} does not say what its output holds"))
    })?;
    WrappedKey::new(scheme, description, data).map_err(|e| BackendError::Other(e.to_string()))
}

/// Destroy what a failed unwrap left of the object it was asked for: a token
/// can keep one it did not finish (`SoftHSM`). The label was free and the
/// `CKA_ID` is fresh, so an object with both is that one.
///
/// # Errors
///
/// Returns that an object stays, when it could not be destroyed.
fn sweep(session: &Session, class: KeyClass, label: &str, id: &[u8]) -> Result<(), BackendError> {
    let key_id = KeyId::new(label);
    // A search that fails found nothing to say: the unwrap's own error stands.
    let Ok(Some(left)) = find_key(session, &key_id, class, Some(id)) else {
        return Ok(());
    };
    let destroyed = session
        .destroy_object(left)
        .map_err(|e| backend_error("destroy the key", &e));
    if destroyed.is_ok() {
        return Ok(());
    }
    Err(discarded(
        BackendError::InvalidData("the token left an unfinished key after a failed unwrap".into()),
        destroyed,
        &key_id,
    ))
}

/// Refuse a public-key usage for a key pair whose public half the token will
/// not hold: only an RSA private key says what its public half is.
fn refuse_public_usages(spec: &KeySpec) -> Result<(), BackendError> {
    let asked = spec.policy.usages & KeyClass::Public.usages();
    if spec.algorithm.is_symmetric()
        || key_type(spec.algorithm)? == KeyType::RSA
        || asked.is_empty()
    {
        return Ok(());
    }
    Err(BackendError::UnsupportedOperation(format!(
        "'{}' is {}, whose public key the token does not learn from an unwrap, so it cannot hold \
         the usages {}: leave them out of the policy. The public key verifies outside the token.",
        spec.label,
        spec.algorithm,
        usage_names(asked)
    )))
}

/// Run `C_WrapKey`, and check that the output has the length its mechanism
/// gives. `refused` says what a token's refusal means.
///
/// A token may first announce more bytes than it writes, and the binding
/// returns the announced length, the rest zero. Such an output would not
/// unwrap, which nobody would learn before the original is gone.
fn wrap_key(
    session: &Session,
    mechanism: &Mechanism<'_>,
    (wrapping, held): (ObjectHandle, KeyAlgorithm),
    key: ObjectHandle,
    refused: impl FnOnce(&Error) -> BackendError,
) -> Result<Vec<u8>, BackendError> {
    let wrapped = session
        .wrap_key(mechanism, wrapping, key)
        .map_err(|e| refused(&e))?;
    if has_wrapped_length(mechanism, held, &wrapped) {
        return Ok(wrapped);
    }
    Err(BackendError::InvalidData(format!(
        "the token returned a wrapped key of {} bytes, which is not what {} gives; it would not \
         unwrap",
        wrapped.len(),
        mechanism.mechanism_type()
    )))
}

/// Whether `wrapped` can be what `mechanism` wrote under a key of the
/// algorithm `held`, with no zeros after it.
fn has_wrapped_length(mechanism: &Mechanism<'_>, held: KeyAlgorithm, wrapped: &[u8]) -> bool {
    match mechanism {
        // Blocks of 8 bytes, the last of them never zero but once in 2^64.
        Mechanism::AesKeyWrap | Mechanism::AesKeyWrapPad => {
            wrapped.len().is_multiple_of(8) && !wrapped.ends_with(&[0; 8])
        }
        // The length of the modulus.
        Mechanism::RsaPkcsOaep(_) => matches!(
            (held, wrapped.len()),
            (KeyAlgorithm::Rsa2048, 256) | (KeyAlgorithm::Rsa4096, 512)
        ),
        _ => true,
    }
}

/// Unwrap `wrapped` under `unwrapping`, a key of the algorithm `held`, already
/// checked. `make` runs the mechanism that gives the key itself, under a key,
/// on the bytes it opens.
fn unwrap_under(
    session: &Session,
    wrapped: &WrappedKey,
    unwrapping: ObjectHandle,
    held: KeyAlgorithm,
    make: impl FnOnce(&Mechanism<'_>, ObjectHandle, &[u8]) -> Result<ObjectHandle, BackendError>,
) -> Result<ObjectHandle, BackendError> {
    let data = wrapped.data();
    match wrapped.scheme() {
        WrapScheme::Aes128Kw | WrapScheme::Aes256Kw => {
            make(&Mechanism::AesKeyWrap, unwrapping, data)
        }
        WrapScheme::Aes128Kwp | WrapScheme::Aes256Kwp => {
            make(&Mechanism::AesKeyWrapPad, unwrapping, data)
        }
        WrapScheme::RsaOaepSha256 => make(&oaep(), unwrapping, data),
        WrapScheme::RsaAesKeyWrapSha256 => {
            // The first part is exactly the modulus long.
            let modulus = match held {
                KeyAlgorithm::Rsa4096 => 512,
                _ => 256,
            };
            let (ephemeral, payload) = data.split_at_checked(modulus).ok_or_else(|| {
                BackendError::InvalidData(format!(
                    "the wrapped key is {} bytes, shorter than the {modulus} its first part has \
                     under this key",
                    data.len()
                ))
            })?;
            let ephemeral = session
                .unwrap_key(
                    &oaep(),
                    unwrapping,
                    ephemeral,
                    &[
                        Attribute::Class(ObjectClass::SECRET_KEY),
                        Attribute::KeyType(KeyType::AES),
                        Attribute::Token(false),
                        Attribute::Private(true),
                        Attribute::Sensitive(true),
                        Attribute::Extractable(false),
                        Attribute::Unwrap(true),
                    ],
                )
                .map(|handle| Temporary::new(session, handle))
                .map_err(|e| unwrap_error(&e))?;
            make(&Mechanism::AesKeyWrapPad, ephemeral.handle, payload)
        }
        other => Err(BackendError::UnsupportedOperation(format!(
            "a PKCS#11 token does not open {other}"
        ))),
    }
}

/// The [`BackendError`] for `error`, raised by `C_UnwrapKey`.
fn unwrap_error(error: &Error) -> BackendError {
    match key_wrap_error("unwrap", error) {
        // The token's word for bytes that do not open under the key.
        BackendError::HardwareFailure(detail) => BackendError::InvalidData(format!(
            "the token did not unwrap the key: {detail}. The wrong key or damaged data gives this \
             answer"
        )),
        other => other,
    }
}

/// Whether `error` can be a token's answer to a template that says too little
/// of the key. The specification has `CKR_TEMPLATE_INCOMPLETE` for it, and
/// `BouncyHsm` answers `CKR_ATTRIBUTE_VALUE_INVALID`.
fn lacks_an_attribute(error: &Error) -> bool {
    matches!(
        error,
        Error::Pkcs11(
            RvError::TemplateIncomplete
                | RvError::TemplateInconsistent
                | RvError::AttributeValueInvalid,
            _
        )
    )
}

/// Open `wrapped` under `key` and bring the secret to the host: as an object
/// the token lets out, read and destroyed.
fn unwrap_to_host(
    session: &Session,
    mechanism: &Mechanism<'_>,
    key: ObjectHandle,
    wrapped: &[u8],
    key_id: &KeyId,
) -> Result<Zeroizing<Vec<u8>>, BackendError> {
    let opened = session
        .unwrap_key(
            mechanism,
            key,
            wrapped,
            // Many tokens refuse to unwrap into a generic secret.
            &readable_secret(KeyType::AES),
        )
        .map(|handle| Temporary::new(session, handle))
        .map_err(|e| opening_error(&e, key_id))?;
    read_value(session, opened.handle)
}

/// The template of a session secret of `kind` whose value the host reads.
fn readable_secret(kind: KeyType) -> Vec<Attribute> {
    vec![
        Attribute::Class(ObjectClass::SECRET_KEY),
        Attribute::KeyType(kind),
        Attribute::Token(false),
        Attribute::Private(true),
        Attribute::Sensitive(false),
        Attribute::Extractable(true),
    ]
}

/// [`readable_secret`] for a mechanism that makes `length` bytes.
fn sized_secret(kind: KeyType, length: usize) -> Result<Vec<Attribute>, BackendError> {
    let mut secret = readable_secret(kind);
    secret.push(value_len(length)?);
    Ok(secret)
}

/// Put the public half of the RSA private key `private` beside it.
fn put_public_half(
    session: &Session,
    private: ObjectHandle,
    id: &[u8],
    spec: &KeySpec,
) -> Result<ObjectHandle, BackendError> {
    let mut public = template(KeyClass::Public, spec, id);
    public.extend(rsa_public_object(&public_key(session, private)?)?);
    session
        .create_object(&public)
        .map_err(|e| backend_error("store the public key", &e))
}

/// The attributes that hold an RSA public key.
fn rsa_public_object(key: &PublicKeyDer) -> Result<Vec<Attribute>, BackendError> {
    let (modulus, exponent) = key.rsa_numbers()?;
    Ok(vec![
        Attribute::Class(ObjectClass::PUBLIC_KEY),
        Attribute::KeyType(KeyType::RSA),
        Attribute::Modulus(modulus),
        Attribute::PublicExponent(exponent),
    ])
}

/// RSAES-OAEP with SHA-256 for the digest and the mask, and no label.
fn oaep() -> Mechanism<'static> {
    Mechanism::RsaPkcsOaep(PkcsOaepParams::new(
        MechanismType::SHA256,
        PkcsMgfType::MGF1_SHA256,
        PkcsOaepSource::empty(),
    ))
}

/// Refuse a wrapping key `scheme` does not run under.
fn refuse_kek(scheme: WrapScheme, held: KeyAlgorithm, key_id: &KeyId) -> Result<(), BackendError> {
    if scheme.accepts_recipient(held) {
        return Ok(());
    }
    let needed = scheme
        .required_kek()
        .map_or_else(|| "an RSA key".to_string(), |kek| kek.to_string());
    Err(BackendError::UnsupportedAlgorithm(format!(
        "{scheme} runs under {needed}, and '{}' is {held}",
        key_id.as_str()
    )))
}

/// Refuse a key whose object does not hold `usage`. A token checks it too,
/// with an answer that names no usage.
fn require_usage(
    session: &Session,
    handle: ObjectHandle,
    class: KeyClass,
    usage: KeyUsages,
    key_id: &KeyId,
    operation: &str,
) -> Result<(), BackendError> {
    let permitted = read_key_attributes(session, handle, class, &[])?.permitted;
    if permitted.contains(usage) {
        return Ok(());
    }
    Err(lacks_usage(usage, key_id, operation))
}

fn lacks_usage(usage: KeyUsages, key_id: &KeyId, operation: &str) -> BackendError {
    BackendError::OperationNotPermitted(format!(
        "'{}' may not {operation}: the token does not grant it the usage '{}'. Declare the usage \
         under `policy:` on the step that makes the key.",
        key_id.as_str(),
        usage.describe()
    ))
}

/// The [`BackendError`] for `error`, raised by a wrap or an unwrap.
fn key_wrap_error(operation: &str, error: &Error) -> BackendError {
    refused_oaep(error).unwrap_or_else(|| backend_error(operation, error))
}

/// The [`BackendError`] for `error`, raised by opening an encrypted key.
///
/// Which check failed on the ciphertext is not said: it tells an attacker who
/// can submit many what the plaintext looks like. What does not depend on the
/// ciphertext is reported as it is.
fn opening_error(error: &Error, key_id: &KeyId) -> BackendError {
    if let Some(refused) = refused_oaep(error) {
        return refused;
    }
    let before_the_data = matches!(error, Error::Pkcs11(_, Function::DecryptInit));
    match backend_error("open the key", error) {
        kept @ (BackendError::TokenNotPresent
        | BackendError::PinRequired
        | BackendError::UnsupportedAlgorithm(_)
        | BackendError::UnsupportedOperation(_)
        | BackendError::OperationNotPermitted(_)) => kept,
        kept if before_the_data => kept,
        _ => BackendError::InvalidData(format!(
            "the ciphertext does not decrypt under '{}'",
            key_id.as_str()
        )),
    }
}

/// The error of a token that takes the OAEP mechanism and refuses its
/// parameters (`SoftHSM` 2.7, which runs OAEP with SHA-1 only).
fn refused_oaep(error: &Error) -> Option<BackendError> {
    matches!(error, Error::Pkcs11(RvError::ArgumentsBad, _)).then(|| {
        BackendError::UnsupportedAlgorithm(
            "the token refuses these mechanism parameters; a token that runs RSA-OAEP only with \
             SHA-1 answers so to SHA-256"
                .to_string(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An output with zeros after it is not what the token wrote.
    #[test]
    fn a_wrapped_key_has_the_length_of_its_mechanism() {
        let wrapped = [7; 40];
        for mechanism in [Mechanism::AesKeyWrap, Mechanism::AesKeyWrapPad] {
            assert!(has_wrapped_length(
                &mechanism,
                KeyAlgorithm::Aes256,
                &wrapped
            ));
            for zeros in [4, 8, 24] {
                let mut longer = wrapped.to_vec();
                longer.resize(wrapped.len() + zeros, 0);
                assert!(
                    !has_wrapped_length(&mechanism, KeyAlgorithm::Aes256, &longer),
                    "{zeros}"
                );
            }
        }
        let oaep = |held, length| has_wrapped_length(&oaep(), held, &vec![7; length]);
        assert!(oaep(KeyAlgorithm::Rsa2048, 256) && oaep(KeyAlgorithm::Rsa4096, 512));
        assert!(!oaep(KeyAlgorithm::Rsa2048, 512) && !oaep(KeyAlgorithm::Rsa4096, 256));
    }

    /// Naming the curve helps only a token that missed it. A key without the
    /// usage or a wrong wrapping key is refused once.
    #[test]
    fn only_a_short_template_is_tried_again() {
        let error = |rv| Error::Pkcs11(rv, Function::UnwrapKey);
        assert!(lacks_an_attribute(&error(RvError::TemplateIncomplete)));
        assert!(lacks_an_attribute(&error(RvError::AttributeValueInvalid)));
        for rv in [
            RvError::KeyFunctionNotPermitted,
            RvError::TokenWriteProtected,
            RvError::AttributeTypeInvalid,
            RvError::WrappedKeyInvalid,
        ] {
            assert!(!lacks_an_attribute(&error(rv)), "{rv:?}");
        }
    }
}
