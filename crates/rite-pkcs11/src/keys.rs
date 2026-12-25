//! Key pairs on the token: generation, the public half, listing, deletion,
//! and signing.
//!
//! A key's [`KeyId`] is its `CKA_LABEL`, which is what an operator reads in
//! the vendor's tools. Generation refuses a label the token already carries
//! and gives both objects of the pair one fresh `CKA_ID`, which is how
//! tools pair them.

use cryptoki::error::{Error, RvError};
use cryptoki::mechanism::rsa::{PkcsMgfType, PkcsPssParams};
use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectHandle};
use cryptoki::session::Session;
use rite_sdk::signature::der_from_fixed_width;
use rite_sdk::{
    AccessAxis, AccessPolicy, AccessWhen, BackendError, EcCurve, KeyAlgorithm, KeyDeletion, KeyId,
    KeyMetadata, KeySpec, KeyStoreBackend, KeyUsages, PublicKeyDer, Sha256Digest, SignAlgorithm,
    SignBackend, rsa_algorithm_of_modulus,
};

use crate::backend::{KeyClass, Pkcs11TokenBackend, find_key, object_id, read_key_attributes};
use crate::error::backend_error;

/// The length of the `CKA_ID` generation gives a pair, in bytes.
const ID_LENGTH: usize = 16;

/// The public exponent of every RSA key generated: 65537.
const RSA_EXPONENT: [u8; 3] = [0x01, 0x00, 0x01];

impl KeyStoreBackend for Pkcs11TokenBackend {
    /// Generate a key pair on the token, as token objects.
    ///
    /// Every usage of each object is written, true or false: a token grants
    /// a usage the template leaves out (`SoftHSM` does). The token's answer
    /// is read back and checked against the request; a pair the token made
    /// otherwise is destroyed and the step fails.
    fn generate_key(&mut self, spec: KeySpec) -> Result<KeyMetadata, BackendError> {
        if let Some(slot) = &spec.location_hint {
            return Err(BackendError::OperationNotPermitted(format!(
                "a PKCS#11 token cannot generate a key in slot '{slot}'; remove 'slot' and set \
                 'label' instead"
            )));
        }
        refuse_access(spec.policy.access)?;
        let (mechanism, mut public) = shape(spec.algorithm)?;
        let key_id = KeyId::new(&spec.label);
        let session = self.session()?;
        refuse_taken_label(&session, &key_id)?;

        let id = new_object_id(&spec.label);
        let label = spec.label.as_bytes().to_vec();
        let policy = &spec.policy;
        let usage = |usage: KeyUsages| policy.usages.contains(usage);
        public.extend([
            Attribute::Token(policy.persistent),
            Attribute::Private(false),
            Attribute::Label(label.clone()),
            Attribute::Id(id.clone()),
            Attribute::Verify(usage(KeyUsages::VERIFY)),
            Attribute::Encrypt(usage(KeyUsages::ENCRYPT)),
            Attribute::Wrap(usage(KeyUsages::WRAP)),
        ]);
        let mut private = vec![
            Attribute::Token(policy.persistent),
            Attribute::Private(true),
            Attribute::Label(label),
            Attribute::Id(id),
            Attribute::Sensitive(policy.sensitive),
            Attribute::Extractable(policy.extractable),
            Attribute::Sign(usage(KeyUsages::SIGN)),
            Attribute::Decrypt(usage(KeyUsages::DECRYPT)),
            Attribute::Unwrap(usage(KeyUsages::UNWRAP)),
            Attribute::Derive(usage(KeyUsages::DERIVE)),
        ];
        // Written only when true: some tokens refuse the attribute as false.
        if policy.wrap_with_trusted_only {
            private.push(Attribute::WrapWithTrusted(true));
        }
        let (public_handle, private_handle) = session
            .generate_key_pair(&mechanism, &public, &private)
            .map_err(|e| generation_error(&e))?;

        let checked = check_generated(&session, private_handle, public_handle, &spec)
            .and_then(|()| public_key(&session, public_handle));
        let public_key = match checked {
            Ok(public_key) => public_key,
            Err(error) => {
                // A pair the step cannot stand behind is not left for a
                // later step to find under the label.
                let destroyed = destroy_pair(&session, &key_id, public_handle, private_handle);
                return Err(discarded(error, destroyed, &key_id));
            }
        };
        Ok(KeyMetadata {
            key_id,
            algorithm: spec.algorithm,
            label: spec.label,
            public_key: Some(public_key),
            check_value: None,
        })
    }

    fn import_key(
        &mut self,
        _spec: KeySpec,
        _material: &[u8],
        _protection: Option<&[u8]>,
    ) -> Result<KeyMetadata, BackendError> {
        Err(BackendError::UnsupportedOperation(
            "Rite does not import keys into a PKCS#11 token".to_string(),
        ))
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
            // An RSA private key carries its public numbers; an EC one does
            // not carry its point.
            (None, Some(private)) => public_key(&session, private).map_err(|_| {
                BackendError::KeyNotFound(format!(
                    "the token holds no public key for '{}'",
                    key_id.as_str()
                ))
            }),
            (None, None) => Err(BackendError::KeyNotFound(key_id.as_str().to_string())),
        }
    }

    fn list_keys(&self) -> Result<Vec<KeyMetadata>, BackendError> {
        let session = self.session()?;
        let privates = session
            .find_objects(&[Attribute::Class(KeyClass::Private.object_class())])
            .map_err(|e| backend_error("find objects", &e))?;
        let mut keys = Vec::new();
        for private in privates {
            // A key with no label has no name a ceremony can use.
            let Some(label) = label_of(&session, private) else {
                continue;
            };
            let Ok(algorithm) = key_algorithm(&session, private) else {
                continue;
            };
            let key_id = KeyId::new(&label);
            let id = object_id(&session, private);
            let public_key = find_key(&session, &key_id, KeyClass::Public, id.as_deref())
                .ok()
                .flatten()
                .and_then(|public| public_key(&session, public).ok());
            keys.push(KeyMetadata {
                key_id,
                algorithm,
                label,
                public_key,
                check_value: None,
            });
        }
        Ok(keys)
    }

    /// Destroy the private key and its public half. The public half goes
    /// first, and a failure there stops the step with the private key still
    /// on the token: a failure never follows a destruction it would hide.
    fn delete_key(&mut self, key_id: &KeyId) -> Result<KeyDeletion, BackendError> {
        let session = self.session()?;
        let private = the_private_key(&session, key_id)?;
        let id = object_id(&session, private);
        let public = find_key(&session, key_id, KeyClass::Public, id.as_deref())?;
        if let Some(public) = public {
            destroy_public(&session, public)?;
        }
        destroy_private(&session, key_id, private, public.is_some())?;
        Ok(KeyDeletion::Destroyed)
    }
    fn access_policy(&self, key_id: &KeyId) -> Result<Option<AccessPolicy>, BackendError> {
        let session = self.session()?;
        let private = the_private_key(&session, key_id)?;
        let attributes = session
            .get_attributes(private, &[AttributeType::AlwaysAuthenticate])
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
fn refuse_access(access: AccessPolicy) -> Result<(), BackendError> {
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

/// When the token asks for the PIN before it uses the private key `handle`,
/// from `CKA_ALWAYS_AUTHENTICATE`: at each use, or once at the login. `None`
/// when the token does not report the attribute.
fn authentication(attributes: &[Attribute]) -> Option<AccessWhen> {
    pick(attributes, |attribute| match attribute {
        Attribute::AlwaysAuthenticate(true) => Some(AccessWhen::PerUse),
        Attribute::AlwaysAuthenticate(false) => Some(AccessWhen::PerSession),
        _ => None,
    })
}

/// The generation mechanism for `algorithm`, and the attributes of its
/// public template that shape the key.
fn shape(algorithm: KeyAlgorithm) -> Result<(Mechanism<'static>, Vec<Attribute>), BackendError> {
    if let Some(curve) = EcCurve::of(algorithm) {
        return Ok((
            Mechanism::EccKeyPairGen,
            vec![Attribute::EcParams(curve.named_curve_der()?)],
        ));
    }
    let bits: u64 = match algorithm {
        KeyAlgorithm::Rsa2048 => 2048,
        KeyAlgorithm::Rsa4096 => 4096,
        other => {
            return Err(BackendError::UnsupportedAlgorithm(format!(
                "Rite can generate only EC and RSA key pairs on a PKCS#11 token, not {other}"
            )));
        }
    };
    Ok((
        Mechanism::RsaPkcsKeyPairGen,
        vec![
            Attribute::ModulusBits(bits.into()),
            Attribute::PublicExponent(RSA_EXPONENT.to_vec()),
        ],
    ))
}

/// A fresh `CKA_ID` for a pair labelled `label`: the first [`ID_LENGTH`]
/// bytes of SHA-256 over the label, the time and the process.
///
/// An identifier that tools pair a key's objects by, and no secret, so it is
/// made on the host rather than drawn from the token: some tokens give random
/// bytes only to their user (`NetHSM` refuses `C_GenerateRandom` to its
/// Administrator, who generates).
fn new_object_id(label: &str) -> Vec<u8> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos());
    let seed = format!("{label}\n{nanos}\n{}", std::process::id());
    let digest = Sha256Digest::of(seed.as_bytes()).to_bytes();
    digest.iter().take(ID_LENGTH).copied().collect()
}

/// Refuse a label any key object on the token already carries. A retry
/// after a generation whose outcome was unknown stops here rather than
/// making a second key.
fn refuse_taken_label(session: &Session, key_id: &KeyId) -> Result<(), BackendError> {
    for class in [KeyClass::Private, KeyClass::Public, KeyClass::Secret] {
        let taken = session
            .find_objects(&[
                Attribute::Label(key_id.as_str().as_bytes().to_vec()),
                Attribute::Class(class.object_class()),
            ])
            .map_err(|e| backend_error("find objects", &e))?;
        if !taken.is_empty() {
            return Err(BackendError::OperationNotPermitted(format!(
                "the token already holds a key labeled '{}'; choose another label or delete the \
                 existing key first",
                key_id.as_str()
            )));
        }
    }
    Ok(())
}

/// The [`BackendError`] for `error`, raised by `C_GenerateKeyPair`.
///
/// A token that generates only under one login may answer another with
/// `CKR_FUNCTION_FAILED` and no reason (`NetHSM`, under the user's login): the
/// message says what to look at first.
fn generation_error(error: &Error) -> BackendError {
    match backend_error("generate a key pair", error) {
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

/// Destroy both halves of a pair the step refuses. Both are tried before
/// either failure is reported, so that as little as possible stays.
fn destroy_pair(
    session: &Session,
    key_id: &KeyId,
    public: ObjectHandle,
    private: ObjectHandle,
) -> Result<(), BackendError> {
    let public = destroy_public(session, public);
    let private = destroy_private(session, key_id, private, public.is_ok());
    public.and(private)
}

fn destroy_public(session: &Session, public: ObjectHandle) -> Result<(), BackendError> {
    session
        .destroy_object(public)
        .map_err(|e| backend_error("destroy the public key", &e))
}

/// Destroy the private key labelled `key_id`.
///
/// Some tokens keep a pair as one key and remove both halves with the first
/// (`NetHSM`). After `public_destroyed`, a private key the token no longer
/// knows, and no longer finds under its label, is destroyed.
fn destroy_private(
    session: &Session,
    key_id: &KeyId,
    private: ObjectHandle,
    public_destroyed: bool,
) -> Result<(), BackendError> {
    match session.destroy_object(private) {
        Ok(()) => Ok(()),
        Err(Error::Pkcs11(RvError::ObjectHandleInvalid, _))
            if public_destroyed
                && matches!(find_key(session, key_id, KeyClass::Private, None), Ok(None)) =>
        {
            Ok(())
        }
        Err(e) => Err(backend_error("destroy the private key", &e)),
    }
}

/// The error of a generation whose pair was refused, saying whether the pair
/// is gone. A missing token stays the error it is: that is what a retry acts
/// on.
fn discarded(
    error: BackendError,
    destroyed: Result<(), BackendError>,
    key_id: &KeyId,
) -> BackendError {
    let reason = match error {
        BackendError::TokenNotPresent => return error,
        BackendError::OperationNotPermitted(reason) => reason,
        other => other.to_string(),
    };
    BackendError::OperationNotPermitted(match destroyed {
        Ok(()) => format!("{reason}; Rite destroyed the key pair"),
        Err(failure) => format!(
            "{reason}; Rite could not destroy the key pair ({failure}): delete '{}' from the \
             token with the vendor's tool",
            key_id.as_str()
        ),
    })
}

/// Check what the token made against what `spec` asked: every usage on
/// both objects, sensitivity and extractability on the private one.
fn check_generated(
    session: &Session,
    private: ObjectHandle,
    public: ObjectHandle,
    spec: &KeySpec,
) -> Result<(), BackendError> {
    let private_report = read_key_attributes(
        session,
        private,
        KeyClass::Private,
        &[
            AttributeType::Sensitive,
            AttributeType::Extractable,
            AttributeType::AlwaysAuthenticate,
        ],
    )?;
    let public_report = read_key_attributes(session, public, KeyClass::Public, &[])?;
    let granted = private_report.permitted | public_report.permitted;
    if granted != spec.policy.usages {
        return Err(BackendError::OperationNotPermitted(format!(
            "the token made a key with usages {}, but the step requested {}",
            usage_names(granted),
            usage_names(spec.policy.usages)
        )));
    }
    // An attribute the token does not report is a claim it does not make,
    // so a key that may not be what was asked is refused.
    let unreported = |name: &str| {
        BackendError::OperationNotPermitted(format!(
            "the token did not report whether the key is {name}, which the step requires"
        ))
    };
    if let Some(asked) = spec.policy.access.authentication {
        // CKA_ALWAYS_AUTHENTICATE is false unless the token says otherwise.
        let set = authentication(&private_report.attributes).unwrap_or(AccessWhen::PerSession);
        if set != asked {
            return Err(BackendError::OperationNotPermitted(format!(
                "the token made a key with authentication set to {set}, but the step requested \
                 {asked}"
            )));
        }
    }
    let attributes = &private_report.attributes;
    for (name, set, asked) in [
        (
            "sensitive",
            pick(attributes, |a| match a {
                Attribute::Sensitive(set) => Some(*set),
                _ => None,
            }),
            spec.policy.sensitive,
        ),
        (
            "extractable",
            pick(attributes, |a| match a {
                Attribute::Extractable(set) => Some(*set),
                _ => None,
            }),
            spec.policy.extractable,
        ),
    ] {
        let set = set.ok_or_else(|| unreported(name))?;
        if set != asked {
            return Err(BackendError::OperationNotPermitted(format!(
                "the token made a key with {name} set to {set}, but the step requested {asked}"
            )));
        }
    }
    Ok(())
}

/// `usages` by name, for a message.
fn usage_names(usages: KeyUsages) -> String {
    if usages.is_empty() {
        return "none".to_string();
    }
    usages.names().join(", ")
}

/// The first attribute in `attributes` that `pick` takes.
fn pick<'a, T>(
    attributes: &'a [Attribute],
    pick: impl Fn(&'a Attribute) -> Option<T>,
) -> Option<T> {
    attributes.iter().find_map(pick)
}

/// The one private key labelled `key_id`.
fn the_private_key(session: &Session, key_id: &KeyId) -> Result<ObjectHandle, BackendError> {
    find_key(session, key_id, KeyClass::Private, None)?
        .ok_or_else(|| BackendError::KeyNotFound(key_id.as_str().to_string()))
}

/// The label of `handle`, when it has a non-empty UTF-8 one.
fn label_of(session: &Session, handle: ObjectHandle) -> Option<String> {
    let attributes = session
        .get_attributes(handle, &[AttributeType::Label])
        .ok()?;
    attributes
        .into_iter()
        .find_map(|attribute| match attribute {
            Attribute::Label(label) if !label.is_empty() => String::from_utf8(label).ok(),
            _ => None,
        })
}

/// The algorithm of the key object `handle`, from its type and its curve or
/// modulus.
fn key_algorithm(session: &Session, handle: ObjectHandle) -> Result<KeyAlgorithm, BackendError> {
    let attributes = session
        .get_attributes(
            handle,
            &[
                AttributeType::KeyType,
                AttributeType::EcParams,
                AttributeType::Modulus,
            ],
        )
        .map_err(|e| backend_error("read the key type", &e))?;
    let key_type = pick(&attributes, |a| match a {
        Attribute::KeyType(value) => Some(*value),
        _ => None,
    });
    match key_type {
        Some(KeyType::EC) => {
            let params = pick(&attributes, |a| match a {
                Attribute::EcParams(value) => Some(value.as_slice()),
                _ => None,
            })
            .ok_or_else(|| {
                BackendError::InvalidKeyFormat("the token reports no curve for the EC key".into())
            })?;
            EcCurve::from_named_curve_der(params).map(EcCurve::key_algorithm)
        }
        Some(KeyType::RSA) => {
            let modulus = pick(&attributes, |a| match a {
                Attribute::Modulus(value) => Some(value.as_slice()),
                _ => None,
            })
            .ok_or_else(|| {
                BackendError::InvalidKeyFormat(
                    "the token reports no modulus for the RSA key".into(),
                )
            })?;
            rsa_algorithm_of_modulus(modulus)
        }
        key_type => Err(BackendError::UnsupportedAlgorithm(format!(
            "the token reports unsupported key type {}",
            key_type.map_or_else(|| "none".to_string(), |t| t.to_string())
        ))),
    }
}

/// The public key the object `handle` holds: an EC point and its curve, or
/// an RSA modulus and exponent.
fn public_key(session: &Session, handle: ObjectHandle) -> Result<PublicKeyDer, BackendError> {
    let attributes = session
        .get_attributes(
            handle,
            &[
                AttributeType::EcParams,
                AttributeType::EcPoint,
                AttributeType::Modulus,
                AttributeType::PublicExponent,
            ],
        )
        .map_err(|e| backend_error("read the public key", &e))?;
    let bytes = |wanted: AttributeType| {
        pick(&attributes, |a| match (a, wanted) {
            (Attribute::EcParams(v), AttributeType::EcParams)
            | (Attribute::EcPoint(v), AttributeType::EcPoint)
            | (Attribute::Modulus(v), AttributeType::Modulus)
            | (Attribute::PublicExponent(v), AttributeType::PublicExponent) => Some(v.as_slice()),
            _ => None,
        })
    };
    let (params, point, modulus, exponent) = (
        bytes(AttributeType::EcParams),
        bytes(AttributeType::EcPoint),
        bytes(AttributeType::Modulus),
        bytes(AttributeType::PublicExponent),
    );
    match (params, point, modulus, exponent) {
        (Some(params), Some(point), _, _) => {
            let curve = EcCurve::from_named_curve_der(params)?;
            PublicKeyDer::from_ec_point(curve, unwrap_octet_string(point, curve))
        }
        (_, _, Some(modulus), Some(exponent)) => PublicKeyDer::from_rsa(modulus, exponent),
        _ => Err(BackendError::InvalidKeyFormat(
            "the token reports neither an EC point nor an RSA modulus for the key".to_string(),
        )),
    }
}

/// The point inside `CKA_EC_POINT`, which the specification wraps in a DER
/// OCTET STRING and a few tokens leave bare.
fn unwrap_octet_string(value: &[u8], curve: EcCurve) -> &[u8] {
    if value.len() == curve.point_len() {
        return value;
    }
    // An OCTET STRING with a short or one-byte long length: 0x04 len, or
    // 0x04 0x81 len. A point is at most 133 bytes.
    match value {
        [0x04, len, rest @ ..] if usize::from(*len) == rest.len() => rest,
        [0x04, 0x81, len, rest @ ..] if usize::from(*len) == rest.len() => rest,
        _ => value,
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

    #[test]
    fn reads_when_the_token_asks_for_the_pin() {
        let read = |set| authentication(&[Attribute::AlwaysAuthenticate(set)]);
        assert_eq!(read(true), Some(AccessWhen::PerUse));
        assert_eq!(read(false), Some(AccessWhen::PerSession));
        assert_eq!(authentication(&[]), None);
    }

    /// A refused pair is called destroyed only when it is, and the operator
    /// is told to delete one that stays.
    #[test]
    fn a_refused_pair_is_destroyed_or_reported() {
        let refused = || BackendError::OperationNotPermitted("wrong usages".to_string());
        let key_id = KeyId::new("root-ca");
        let gone = discarded(refused(), Ok(()), &key_id).to_string();
        assert!(gone.contains("wrong usages; Rite destroyed"), "{gone}");
        let left = discarded(
            refused(),
            Err(BackendError::InvalidData("no".to_string())),
            &key_id,
        )
        .to_string();
        assert!(
            left.contains("could not destroy") && left.contains("delete 'root-ca'"),
            "{left}"
        );
        assert!(matches!(
            discarded(BackendError::TokenNotPresent, Ok(()), &key_id),
            BackendError::TokenNotPresent
        ));
    }

    /// `CKA_EC_POINT` is an OCTET STRING by the specification, and bare on a
    /// few tokens; both give the point.
    #[test]
    fn reads_the_point_wrapped_or_bare() {
        let point = [0x04; 65];
        let mut wrapped = vec![0x04, 65];
        wrapped.extend(point);
        assert_eq!(unwrap_octet_string(&wrapped, EcCurve::P256), point);
        assert_eq!(unwrap_octet_string(&point, EcCurve::P256), point);
        let long = [0x04; 97];
        let mut wrapped = vec![0x04, 0x81, 97];
        wrapped.extend(long);
        assert_eq!(unwrap_octet_string(&wrapped, EcCurve::P384), long);
    }
}
