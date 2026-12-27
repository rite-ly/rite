//! Keys on the token: generation, import, the public half, listing,
//! deletion, and signing.
//!
//! A key's [`KeyId`] is its `CKA_LABEL`, which is what an operator reads in
//! the vendor's tools. A key made here never takes a label the token already
//! carries, and the objects of a pair get one fresh `CKA_ID`, which is how
//! tools pair them.

use cryptoki::error::{Error, RvError};
use cryptoki::mechanism::dsa::{HedgeType, SignAdditionalContext};
use cryptoki::mechanism::eddsa::{EddsaParams, EddsaSignatureScheme};
use cryptoki::mechanism::rsa::{PkcsMgfType, PkcsPssParams};
use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass};
use rite_sdk::signature::der_from_fixed_width;
use rite_sdk::{
    AccessAxis, AccessPolicy, AccessWhen, BackendError, KeyAlgorithm, KeyDeletion, KeyId,
    KeyMetadata, KeySpec, KeyStoreBackend, PublicKeyDer, SignAlgorithm, SignBackend,
};

use zeroize::Zeroize;

use crate::backend::{KeyClass, Pkcs11TokenBackend, find_key, object_id, public_object};
use crate::error::backend_error;
use crate::objects::{
    Made, authentication, check_value, destroy_private, destroy_public, held_check_value,
    key_algorithm, key_type, label_of, new_object_id, parameters, public_key, public_key_info,
    refuse_taken_label, template, the_key, the_private_key, value_len,
};

/// The public exponent of every RSA key generated: 65537.
const RSA_EXPONENT: [u8; 3] = [0x01, 0x00, 0x01];

impl KeyStoreBackend for Pkcs11TokenBackend {
    /// Generate a key pair or an AES key on the token.
    ///
    /// The token's answer is read back and checked against the request; a key
    /// the token made otherwise is destroyed and the step fails.
    fn generate_key(&mut self, spec: KeySpec) -> Result<KeyMetadata, BackendError> {
        refuse_slot(&spec)?;
        refuse_access(spec.policy.access)?;
        spec.policy.check_usages(spec.algorithm)?;
        let (mechanism, shape) = shape(spec.algorithm)?;
        self.require_mechanism(
            mechanism.mechanism_type(),
            &format!("generate an {} key", spec.algorithm),
        )?;
        let session = self.session()?;
        refuse_taken_label(&session, &KeyId::new(&spec.label))?;

        let id = new_object_id(&spec.label);
        let object = |class| template(class, &spec, &id);
        let made = if spec.algorithm.is_symmetric() {
            let mut key = object(KeyClass::Secret);
            key.extend(shape);
            Made {
                key: session
                    .generate_key(&mechanism, &key)
                    .map_err(|e| generation_error(&e))?,
                class: KeyClass::Secret,
                public: None,
            }
        } else {
            let mut public = object(KeyClass::Public);
            public.extend(shape);
            let (public, private) = session
                .generate_key_pair(&mechanism, &public, &object(KeyClass::Private))
                .map_err(|e| generation_error(&e))?;
            Made {
                key: private,
                class: KeyClass::Private,
                public: Some(public),
            }
        };
        made.accept(&session, spec)
    }

    /// Put an AES key on the token from its bytes.
    ///
    /// The host holds the bytes already, so this protects the key from here
    /// on and not before; the token reports it as not made there
    /// (`CKA_LOCAL`). A private key is refused: PKCS#11 takes its numbers one
    /// by one, and `unwrap_key` brings one in without the host seeing it.
    fn import_key(
        &mut self,
        spec: KeySpec,
        material: &[u8],
        protection: Option<&[u8]>,
    ) -> Result<KeyMetadata, BackendError> {
        refuse_slot(&spec)?;
        refuse_access(spec.policy.access)?;
        let algorithm = spec.algorithm;
        spec.policy.check_usages(algorithm)?;
        let Some(length) = algorithm.key_bytes() else {
            return Err(BackendError::UnsupportedOperation(format!(
                "Rite imports only AES keys into a PKCS#11 token, and '{}' is {algorithm}; bring \
                 a private key in with 'unwrap_key'",
                spec.label
            )));
        };
        if protection.is_some() {
            return Err(BackendError::InvalidData(format!(
                "{algorithm} is a raw key with nothing to decrypt, so a passphrase cannot apply \
                 to it"
            )));
        }
        if material.len() != length {
            return Err(BackendError::InvalidData(format!(
                "{algorithm} is a {length}-byte key, and this is {}",
                material.len()
            )));
        }
        let session = self.session()?;
        refuse_taken_label(&session, &KeyId::new(&spec.label))?;
        let mut key = template(KeyClass::Secret, &spec, &new_object_id(&spec.label));
        key.extend([
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::KeyType(key_type(algorithm)?),
            Attribute::Value(material.to_vec()),
        ]);
        let created = session.create_object(&key);
        // The binding does not wipe an attribute.
        for attribute in &mut key {
            if let Attribute::Value(value) = attribute {
                value.zeroize();
            }
        }
        let key = created.map_err(|e| backend_error("import the key", &e))?;
        Made {
            key,
            class: KeyClass::Secret,
            public: None,
        }
        .accept(&session, spec)
    }

    /// The public object under the label, paired by `CKA_ID` when the
    /// private key is visible. Before a login a token hides its private
    /// objects, and the public object is found by its label alone, so a
    /// held key binds before the login.
    fn export_public_key(&self, key_id: &KeyId) -> Result<PublicKeyDer, BackendError> {
        let session = self.session()?;
        let private = find_key(&session, key_id, KeyClass::Private, None)?;
        let id = private.and_then(|private| object_id(&session, private));
        match (
            find_key(&session, key_id, KeyClass::Public, id.as_deref())?,
            private,
        ) {
            (Some(public), _) => public_key(&session, public),
            // An RSA private key carries its public numbers, and a PKCS#11 3
            // token may report the public key of any. No other private key
            // is read: the value of an ML-DSA one is the secret.
            (None, Some(private)) => key_algorithm(&session, private)
                .ok()
                .filter(|algorithm| key_type(*algorithm).is_ok_and(|its| its == KeyType::RSA))
                .and_then(|_| public_key(&session, private).ok())
                .or_else(|| public_key_info(&session, private))
                .ok_or_else(|| {
                    BackendError::KeyNotFound(format!(
                        "the token holds no public key for '{}'",
                        key_id.as_str()
                    ))
                }),
            (None, None) => Err(BackendError::KeyNotFound(key_id.as_str().to_string())),
        }
    }

    /// The secret key under the label. A token hides its secret keys until a
    /// login, so a missing key says so.
    fn symmetric_key(&self, key_id: &KeyId) -> Result<KeyMetadata, BackendError> {
        let session = self.session()?;
        let key = find_key(&session, key_id, KeyClass::Secret, None)?.ok_or_else(|| {
            BackendError::KeyNotFound(format!(
                "the token shows no symmetric key labelled '{}'; most tokens show one only after \
                 a login",
                key_id.as_str()
            ))
        })?;
        Ok(KeyMetadata {
            key_id: key_id.clone(),
            algorithm: key_algorithm(&session, key)?,
            label: key_id.as_str().to_string(),
            public_key: None,
            check_value: held_check_value(&session, key)?,
        })
    }

    fn list_keys(&self) -> Result<Vec<KeyMetadata>, BackendError> {
        let session = self.session()?;
        let mut keys = Vec::new();
        for class in [KeyClass::Private, KeyClass::Secret] {
            let found = session
                .find_objects(&[Attribute::Class(class.object_class())])
                .map_err(|e| backend_error("find objects", &e))?;
            for key in found {
                // A key with no label has no name a ceremony can use.
                let Some(label) = label_of(&session, key) else {
                    continue;
                };
                let Ok(algorithm) = key_algorithm(&session, key) else {
                    continue;
                };
                let key_id = KeyId::new(&label);
                let (public_key, check_value) = if class == KeyClass::Secret {
                    (None, check_value(&session, key)?)
                } else {
                    let public = public_object(&session, &key_id, key)
                        .ok()
                        .flatten()
                        .and_then(|public| public_key(&session, public).ok());
                    (public, None)
                };
                keys.push(KeyMetadata {
                    key_id,
                    algorithm,
                    label,
                    public_key,
                    check_value,
                });
            }
        }
        Ok(keys)
    }

    /// Destroy the key, and its public half if it has one. The public half
    /// goes first, and a failure there stops the step with the private key
    /// still on the token: a failure never follows a destruction it would
    /// hide.
    fn delete_key(&mut self, key_id: &KeyId) -> Result<KeyDeletion, BackendError> {
        let session = self.session()?;
        let (key, class) = the_key(&session, key_id)?;
        if class == KeyClass::Secret {
            session
                .destroy_object(key)
                .map_err(|e| backend_error("destroy the key", &e))?;
            return Ok(KeyDeletion::Destroyed);
        }
        let public = public_object(&session, key_id, key)?;
        if let Some(public) = public {
            destroy_public(&session, public)?;
        }
        destroy_private(&session, key_id, key, public.is_some())?;
        Ok(KeyDeletion::Destroyed)
    }

    fn access_policy(&self, key_id: &KeyId) -> Result<Option<AccessPolicy>, BackendError> {
        let session = self.session()?;
        let (key, class) = the_key(&session, key_id)?;
        // PKCS#11 asks again before each use of a private key only.
        if class == KeyClass::Secret {
            return Ok(None);
        }
        let attributes = session
            .get_attributes(key, &[AttributeType::AlwaysAuthenticate])
            .map_err(|e| backend_error("read the access policy", &e))?;
        Ok(authentication(&attributes).map(|when| AccessPolicy {
            authentication: Some(when),
            presence: None,
        }))
    }
}

impl SignBackend for Pkcs11TokenBackend {
    /// Sign with a mechanism that hashes on the token, in one part: `SoftHSM`
    /// refuses a multi-part ECDSA signature. A token may refuse an input
    /// larger than it takes in one call. A token without the ECDSA
    /// mechanisms that hash, as `SoftHSM` before 2.7, hashes with its digest
    /// mechanism, then signs the digest with `CKM_ECDSA`. An ECDSA signature
    /// comes back as `r || s` and is returned as DER.
    fn sign(
        &mut self,
        key_id: &KeyId,
        message: &[u8],
        algorithm: SignAlgorithm,
    ) -> Result<Vec<u8>, BackendError> {
        let session = self.session()?;
        let key = the_private_key(&session, key_id)?;
        let held = key_algorithm(&session, key)?;
        if !algorithm.accepts_key(held) {
            return Err(BackendError::UnsupportedAlgorithm(format!(
                "'{}' is a {held} key, which cannot use signature algorithm {algorithm}",
                key_id.as_str()
            )));
        }
        let mechanism = sign_mechanism(algorithm)?;
        let offered = self.mechanism_types()?;
        let signature = match ecdsa_digest(algorithm) {
            Some(digest) if !offered.contains(&mechanism.mechanism_type()) => {
                if !offered.contains(&digest.mechanism_type()) {
                    return Err(BackendError::UnsupportedAlgorithm(format!(
                        "the token offers neither {} nor {} to hash on the token, so it cannot \
                         sign with {algorithm}",
                        mechanism.mechanism_type(),
                        digest.mechanism_type()
                    )));
                }
                let hashed = session
                    .digest(&digest, message)
                    .map_err(|e| backend_error("hash", &e))?;
                session.sign(&Mechanism::Ecdsa, key, &hashed)
            }
            _ => session.sign(&mechanism, key, message),
        }
        .map_err(|e| backend_error("sign", &e))?;
        match algorithm {
            SignAlgorithm::EcdsaSha256 | SignAlgorithm::EcdsaSha384 => {
                der_from_fixed_width(algorithm, &signature)
            }
            _ => Ok(signature),
        }
    }
}

/// Refuse an access policy other than the one a token's user login gives:
/// `authentication: per_session`.
pub(crate) fn refuse_access(access: AccessPolicy) -> Result<(), BackendError> {
    for axis in AccessAxis::ALL {
        match (axis, access.get(axis)) {
            (_, None) | (AccessAxis::Authentication, Some(AccessWhen::PerSession)) => {}
            (_, Some(value)) => {
                return Err(BackendError::OperationNotPermitted(format!(
                    "a PKCS#11 token does not accept '{axis}: {value}' in 'policy'; remove it"
                )));
            }
        }
    }
    Ok(())
}

/// Refuse a slot: a token has none for its keys, and names them by label.
fn refuse_slot(spec: &KeySpec) -> Result<(), BackendError> {
    match &spec.location_hint {
        None => Ok(()),
        Some(slot) => Err(BackendError::OperationNotPermitted(format!(
            "a PKCS#11 token cannot put a key in slot '{slot}'; remove 'slot' and set 'label' \
             instead"
        ))),
    }
}

/// The generation mechanism for `algorithm`, and the attributes that shape
/// the key: of the public object of a pair, or of a symmetric key.
fn shape(algorithm: KeyAlgorithm) -> Result<(Mechanism<'static>, Vec<Attribute>), BackendError> {
    let mechanism = match key_type(algorithm)? {
        KeyType::RSA => Mechanism::RsaPkcsKeyPairGen,
        KeyType::EC => Mechanism::EccKeyPairGen,
        KeyType::EC_EDWARDS => Mechanism::EccEdwardsKeyPairGen,
        KeyType::ML_DSA => Mechanism::MlDsaKeyPairGen,
        KeyType::ML_KEM => Mechanism::MlKemKeyPairGen,
        KeyType::AES => Mechanism::AesKeyGen,
        other => {
            return Err(BackendError::UnsupportedAlgorithm(format!(
                "Rite does not generate a {other} key on a PKCS#11 token"
            )));
        }
    };
    let rsa = |bits: u64| {
        vec![
            Attribute::ModulusBits(bits.into()),
            Attribute::PublicExponent(RSA_EXPONENT.to_vec()),
        ]
    };
    let shape = match (algorithm, algorithm.key_bytes()) {
        (KeyAlgorithm::Rsa2048, _) => rsa(2048),
        (KeyAlgorithm::Rsa4096, _) => rsa(4096),
        (_, Some(length)) => vec![value_len(length)?],
        _ => parameters(algorithm)?.into_iter().collect(),
    };
    Ok((mechanism, shape))
}

/// The [`BackendError`] for `error`, raised by the generation of a key.
///
/// A token that generates only under one login may answer another with
/// `CKR_FUNCTION_FAILED` and no reason (`NetHSM`, under the user's login): the
/// message says what to look at first.
fn generation_error(error: &Error) -> BackendError {
    match backend_error("generate a key", error) {
        BackendError::HardwareFailure(detail)
            if matches!(error, Error::Pkcs11(RvError::FunctionFailed, _)) =>
        {
            BackendError::HardwareFailure(format!(
                "{detail}. The token gave no reason; a token that generates only under one of \
                 its logins answers so to the other: check that the session open grants \
                 manage_keys on this token"
            ))
        }
        other => other,
    }
}

/// The digest mechanism of an ECDSA `algorithm`, for a token that signs
/// only a digest with `CKM_ECDSA`.
fn ecdsa_digest(algorithm: SignAlgorithm) -> Option<Mechanism<'static>> {
    match algorithm {
        SignAlgorithm::EcdsaSha256 => Some(Mechanism::Sha256),
        SignAlgorithm::EcdsaSha384 => Some(Mechanism::Sha384),
        _ => None,
    }
}

/// The mechanism that signs `algorithm`, hashing on the token.
fn sign_mechanism(algorithm: SignAlgorithm) -> Result<Mechanism<'static>, BackendError> {
    Ok(match algorithm {
        SignAlgorithm::EcdsaSha256 => Mechanism::EcdsaSha256,
        SignAlgorithm::EcdsaSha384 => Mechanism::EcdsaSha384,
        SignAlgorithm::RsaPkcs1Sha256 => Mechanism::Sha256RsaPkcs,
        // SHA-256, MGF1 with SHA-256 and a 32-byte salt, as the other
        // backends sign PSS.
        SignAlgorithm::RsaPssSha256 => Mechanism::Sha256RsaPkcsPss(PkcsPssParams {
            hash_alg: MechanismType::SHA256,
            mgf: PkcsMgfType::MGF1_SHA256,
            s_len: 32.into(),
        }),
        SignAlgorithm::Ed25519 => Mechanism::Eddsa(EddsaParams::new(EddsaSignatureScheme::Pure)),
        // The message itself and no context, as the other backends sign.
        // Signatures are randomised where the token can (FIPS 204, 3.4).
        SignAlgorithm::MlDsa44 | SignAlgorithm::MlDsa65 | SignAlgorithm::MlDsa87 => {
            Mechanism::MlDsa(SignAdditionalContext::new(HedgeType::Preferred, None))
        }
        other => {
            return Err(BackendError::UnsupportedAlgorithm(format!(
                "Rite does not support signature algorithm {other} on a PKCS#11 token"
            )));
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A login is per session; a token gives no other access policy.
    #[test]
    fn takes_only_the_access_a_login_gives() {
        let policy = |authentication, presence| AccessPolicy {
            authentication,
            presence,
        };
        assert!(refuse_access(policy(None, None)).is_ok());
        assert!(refuse_access(policy(Some(AccessWhen::PerSession), None)).is_ok());
        assert!(refuse_access(policy(Some(AccessWhen::PerUse), None)).is_err());
        assert!(refuse_access(policy(None, Some(AccessWhen::Never))).is_err());
    }
}
