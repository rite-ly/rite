//! The key objects on the token: the template that asks for one, what the
//! token reports of it, and the check between the two.
//!
//! Generating, importing and unwrapping a key all end the same way. The token
//! made objects from a template; what it reports is compared with what the
//! step asked; and a key made otherwise is destroyed, since a later step
//! would find it under the label.

use cryptoki::error::{Error, RvError};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{
    Attribute, AttributeType, KeyType, MlDsaParameterSetType, MlKemParameterSetType, ObjectHandle,
    ParameterSetType,
};
use cryptoki::session::{Session, SessionState};
use rite_sdk::{
    AccessWhen, BackendError, EcCurve, KeyAlgorithm, KeyCheckValue, KeyId, KeyMetadata, KeySpec,
    KeyUsages, PublicKeyDer, Sha256Digest, rsa_algorithm_of_modulus,
};
use zeroize::Zeroizing;

use crate::backend::{KeyClass, find_key, read_key_attributes};
use crate::error::backend_error;

/// The length of the `CKA_ID` a key is given, in bytes.
const ID_LENGTH: usize = 16;

/// `id-Ed25519` as the DER of an object identifier: `CKA_EC_PARAMS` of an
/// Ed25519 key.
const ED25519_PARAMS: [u8; 5] = [0x06, 0x03, 0x2b, 0x65, 0x70];

/// The same curve by its name, `edwards25519` as a `PrintableString`, which
/// PKCS#11 allows too.
const ED25519_NAME: &[u8] = b"\x13\x0cedwards25519";

/// The length of an Ed25519 public key.
const ED25519_LENGTH: usize = 32;

/// The one private or secret key labelled `key_id`, and which it is.
///
/// Both classes are looked up, so a label on one of each is refused rather
/// than resolved by the order of the lookups.
pub(crate) fn the_key(
    session: &Session,
    key_id: &KeyId,
) -> Result<(ObjectHandle, KeyClass), BackendError> {
    let private = find_key(session, key_id, KeyClass::Private, None)?;
    let secret = find_key(session, key_id, KeyClass::Secret, None)?;
    match (private, secret) {
        (Some(handle), None) => Ok((handle, KeyClass::Private)),
        (None, Some(handle)) => Ok((handle, KeyClass::Secret)),
        (None, None) => Err(BackendError::KeyNotFound(key_id.as_str().to_string())),
        (Some(_), Some(_)) => Err(BackendError::AmbiguousKey(format!(
            "a private key and a secret key are both labelled '{}'",
            key_id.as_str()
        ))),
    }
}

/// The one private key labelled `key_id`.
pub(crate) fn the_private_key(
    session: &Session,
    key_id: &KeyId,
) -> Result<ObjectHandle, BackendError> {
    match the_key(session, key_id)? {
        (handle, KeyClass::Private) => Ok(handle),
        _ => Err(BackendError::UnsupportedAlgorithm(format!(
            "'{}' is a symmetric key, and this operation uses a private key",
            key_id.as_str()
        ))),
    }
}

/// The one symmetric key labelled `key_id`.
pub(crate) fn the_secret_key(
    session: &Session,
    key_id: &KeyId,
) -> Result<ObjectHandle, BackendError> {
    match the_key(session, key_id)? {
        (handle, KeyClass::Secret) => Ok(handle),
        _ => Err(BackendError::UnsupportedAlgorithm(format!(
            "'{}' is a key pair, and this operation uses a symmetric key",
            key_id.as_str()
        ))),
    }
}

/// An object made for one operation and destroyed at the end of it, on every
/// way out.
pub(crate) struct Temporary<'a> {
    session: &'a Session,
    pub(crate) handle: ObjectHandle,
}

impl<'a> Temporary<'a> {
    /// Take charge of `handle`, a session object.
    pub(crate) fn new(session: &'a Session, handle: ObjectHandle) -> Self {
        Self { session, handle }
    }
}

impl Drop for Temporary<'_> {
    fn drop(&mut self) {
        // A session object: one that stays goes when the session closes.
        let _ = self.session.destroy_object(self.handle);
    }
}

/// The attributes an object of `class` is asked for, whatever makes it.
///
/// Every usage of the class is written, true or false: a token grants a usage
/// the template leaves out (`SoftHSM` does).
pub(crate) fn template(class: KeyClass, spec: &KeySpec, id: &[u8]) -> Vec<Attribute> {
    let policy = &spec.policy;
    let mut template = vec![
        Attribute::Token(policy.persistent),
        Attribute::Private(class != KeyClass::Public),
        Attribute::Label(spec.label.as_bytes().to_vec()),
        Attribute::Id(id.to_vec()),
    ];
    template.extend(
        class
            .usage_attributes()
            .map(|(_, usage, attribute)| attribute(policy.usages.contains(usage))),
    );
    // Only for an ML-KEM key: a token older than PKCS#11 3.2 refuses the
    // attribute, and makes no such key.
    if class == KeyClass::Private && spec.algorithm.is_kem() {
        template.push(Attribute::Decapsulate(
            policy.usages.contains(KeyUsages::DECAPSULATE),
        ));
    }
    if class != KeyClass::Public {
        template.push(Attribute::Sensitive(policy.sensitive));
        template.push(Attribute::Extractable(policy.extractable));
        // Written only when true: some tokens refuse the attribute as false.
        if policy.wrap_with_trusted_only {
            template.push(Attribute::WrapWithTrusted(true));
        }
    }
    template
}

/// The PKCS#11 key type of `algorithm`.
pub(crate) fn key_type(algorithm: KeyAlgorithm) -> Result<KeyType, BackendError> {
    Ok(match algorithm {
        KeyAlgorithm::Rsa2048 | KeyAlgorithm::Rsa4096 => KeyType::RSA,
        KeyAlgorithm::EcdsaP256 | KeyAlgorithm::EcdsaP384 => KeyType::EC,
        KeyAlgorithm::Ed25519 => KeyType::EC_EDWARDS,
        KeyAlgorithm::MlDsa44 | KeyAlgorithm::MlDsa65 | KeyAlgorithm::MlDsa87 => KeyType::ML_DSA,
        KeyAlgorithm::MlKem512 | KeyAlgorithm::MlKem768 | KeyAlgorithm::MlKem1024 => {
            KeyType::ML_KEM
        }
        KeyAlgorithm::Aes128 | KeyAlgorithm::Aes256 => KeyType::AES,
        other => {
            return Err(BackendError::UnsupportedAlgorithm(format!(
                "Rite does not support {other} on a PKCS#11 token"
            )));
        }
    })
}

/// `CKA_PARAMETER_SET` of `algorithm`, for the algorithms that have one.
fn parameter_set(algorithm: KeyAlgorithm) -> Option<ParameterSetType> {
    Some(match algorithm {
        KeyAlgorithm::MlDsa44 => MlDsaParameterSetType::ML_DSA_44.into(),
        KeyAlgorithm::MlDsa65 => MlDsaParameterSetType::ML_DSA_65.into(),
        KeyAlgorithm::MlDsa87 => MlDsaParameterSetType::ML_DSA_87.into(),
        KeyAlgorithm::MlKem512 => MlKemParameterSetType::ML_KEM_512.into(),
        KeyAlgorithm::MlKem768 => MlKemParameterSetType::ML_KEM_768.into(),
        KeyAlgorithm::MlKem1024 => MlKemParameterSetType::ML_KEM_1024.into(),
        _ => return None,
    })
}

/// `CKA_VALUE_LEN` for a secret of `length` bytes.
pub(crate) fn value_len(length: usize) -> Result<Attribute, BackendError> {
    u64::try_from(length)
        .map(|length| Attribute::ValueLen(length.into()))
        .map_err(|e| BackendError::InvalidData(e.to_string()))
}

/// The attribute that names the curve or the parameter set of `algorithm`,
/// for an algorithm that has one.
pub(crate) fn parameters(algorithm: KeyAlgorithm) -> Result<Option<Attribute>, BackendError> {
    if let Some(curve) = EcCurve::of(algorithm) {
        return curve
            .named_curve_der()
            .map(|der| Some(Attribute::EcParams(der)));
    }
    Ok(match algorithm {
        KeyAlgorithm::Ed25519 => Some(Attribute::EcParams(ED25519_PARAMS.to_vec())),
        _ => parameter_set(algorithm).map(Attribute::ParameterSet),
    })
}

/// The objects of a key a step made on the token, not yet accepted.
pub(crate) struct Made {
    /// The private or secret key.
    pub(crate) key: ObjectHandle,
    pub(crate) class: KeyClass,
    /// The public half, when the token holds one.
    pub(crate) public: Option<ObjectHandle>,
}

impl Made {
    /// Check the key against what `spec` asked, and describe it. A key the
    /// step cannot stand behind is destroyed.
    pub(crate) fn accept(
        self,
        session: &Session,
        spec: KeySpec,
    ) -> Result<KeyMetadata, BackendError> {
        let described = self
            .check(session, &spec)
            .and_then(|()| self.names(session, spec.algorithm));
        let (public_key, check_value) = match described {
            Ok(names) => names,
            Err(error) => {
                let key_id = KeyId::new(&spec.label);
                return Err(discarded(error, self.destroy(session, &key_id), &key_id));
            }
        };
        Ok(KeyMetadata {
            key_id: KeyId::new(&spec.label),
            algorithm: spec.algorithm,
            label: spec.label,
            public_key,
            check_value,
        })
    }

    /// Destroy every object of the key. Both halves are tried before either
    /// failure is reported, so that as little as possible stays.
    pub(crate) fn destroy(&self, session: &Session, key_id: &KeyId) -> Result<(), BackendError> {
        let public = self.public.map(|public| destroy_public(session, public));
        let public_destroyed = matches!(public, Some(Ok(())));
        let key = match self.class {
            KeyClass::Secret => session
                .destroy_object(self.key)
                .map_err(|e| backend_error("destroy the key", &e)),
            KeyClass::Private | KeyClass::Public => {
                destroy_private(session, key_id, self.key, public_destroyed)
            }
        };
        public.unwrap_or(Ok(())).and(key)
    }

    /// What names the key: its public half, or a symmetric key's check value.
    /// Each is `None` when the token does not give it.
    fn names(
        &self,
        session: &Session,
        algorithm: KeyAlgorithm,
    ) -> Result<(Option<PublicKeyDer>, Option<KeyCheckValue>), BackendError> {
        if algorithm.is_symmetric() {
            return Ok((None, check_value(session, self.key)?));
        }
        let public = match self.public {
            Some(public) => Some(public_key(session, public)?),
            None => public_key_info(session, self.key),
        };
        Ok((public, None))
    }

    /// Check what the token made against what `spec` asked: the algorithm,
    /// every usage on each object, sensitivity and extractability.
    fn check(&self, session: &Session, spec: &KeySpec) -> Result<(), BackendError> {
        let refused = |reason: String| Err(BackendError::OperationNotPermitted(reason));
        let made = key_algorithm(session, self.key)?;
        if made != spec.algorithm {
            return Err(BackendError::InvalidData(format!(
                "the step declares '{}' is {}, and the key on the token is {made}",
                spec.label, spec.algorithm
            )));
        }
        let report = read_key_attributes(
            session,
            self.key,
            self.class,
            &[
                AttributeType::Sensitive,
                AttributeType::Extractable,
                AttributeType::AlwaysAuthenticate,
            ],
        )?;
        let mut granted = report.permitted;
        if let Some(public) = self.public {
            granted |= read_key_attributes(session, public, KeyClass::Public, &[])?.permitted;
        }
        if granted != spec.policy.usages {
            return refused(format!(
                "the token made a key with usages {}, but the step requested {}",
                usage_names(granted),
                usage_names(spec.policy.usages)
            ));
        }
        if let Some(asked) = spec.policy.access.authentication {
            // CKA_ALWAYS_AUTHENTICATE is false unless the token says otherwise.
            let set = authentication(&report.attributes).unwrap_or(AccessWhen::PerSession);
            if set != asked {
                return refused(format!(
                    "the token made a key with authentication set to {set}, but the step \
                     requested {asked}"
                ));
            }
        }
        for (name, set, asked) in [
            (
                "sensitive",
                pick(&report.attributes, |a| match a {
                    Attribute::Sensitive(set) => Some(*set),
                    _ => None,
                }),
                spec.policy.sensitive,
            ),
            (
                "extractable",
                pick(&report.attributes, |a| match a {
                    Attribute::Extractable(set) => Some(*set),
                    _ => None,
                }),
                spec.policy.extractable,
            ),
        ] {
            // An attribute the token does not report is a claim it does not
            // make, so a key that may not be what was asked is refused.
            let Some(set) = set else {
                return refused(format!(
                    "the token did not report whether the key is {name}, which the step requires"
                ));
            };
            if set != asked {
                return refused(format!(
                    "the token made a key with {name} set to {set}, but the step requested {asked}"
                ));
            }
        }
        Ok(())
    }
}

/// The error of a step whose key was refused, saying whether the key is gone.
/// A missing token stays the error it is: that is what a retry acts on.
pub(crate) fn discarded(
    error: BackendError,
    destroyed: Result<(), BackendError>,
    key_id: &KeyId,
) -> BackendError {
    let outcome = match destroyed {
        Ok(()) => "Rite destroyed the key".to_string(),
        Err(failure) => format!(
            "Rite could not destroy the key ({failure}): delete '{}' from the token with the \
             vendor's tool",
            key_id.as_str()
        ),
    };
    match error {
        BackendError::TokenNotPresent => BackendError::TokenNotPresent,
        BackendError::InvalidData(reason) => {
            BackendError::InvalidData(format!("{reason}; {outcome}"))
        }
        BackendError::OperationNotPermitted(reason) => {
            BackendError::OperationNotPermitted(format!("{reason}; {outcome}"))
        }
        other => BackendError::OperationNotPermitted(format!("{other}; {outcome}")),
    }
}

/// Destroy the public half of a pair.
pub(crate) fn destroy_public(session: &Session, public: ObjectHandle) -> Result<(), BackendError> {
    session
        .destroy_object(public)
        .map_err(|e| backend_error("destroy the public key", &e))
}

/// The check value of the symmetric key `key`, or `None` when the token will
/// not compute it, for a security officer included.
pub(crate) fn check_value(
    session: &Session,
    key: ObjectHandle,
) -> Result<Option<KeyCheckValue>, BackendError> {
    match compute_check_value(session, key) {
        Ok(value) => Ok(Some(value)),
        Err(BackendError::TokenNotPresent) => Err(BackendError::TokenNotPresent),
        Err(_) => Ok(None),
    }
}

/// The check value of a key the token held before the run, or `None` when the
/// token's answer is that it will not compute one.
///
/// Unlike [`check_value`], any other failure is an error: a device fault may
/// pass, and a token that refuses because nobody is logged in would compute
/// the value after a login. Taking either for a key without a check value
/// would end a ceremony that pins the key.
pub(crate) fn held_check_value(
    session: &Session,
    key: ObjectHandle,
) -> Result<Option<KeyCheckValue>, BackendError> {
    let error = match compute_check_value(session, key) {
        Ok(value) => return Ok(Some(value)),
        Err(error) => error,
    };
    let state = session
        .get_session_info()
        .map_err(|e| backend_error("read the session", &e))?
        .session_state();
    if matches!(state, SessionState::RoPublic | SessionState::RwPublic) {
        return Err(BackendError::PinRequired);
    }
    if is_refusal(&error) {
        Ok(None)
    } else {
        Err(error)
    }
}

/// Whether `error` is the token's answer that it does not do what it was
/// asked, however often it is asked.
fn is_refusal(error: &BackendError) -> bool {
    matches!(
        error,
        BackendError::OperationNotPermitted(_)
            | BackendError::UnsupportedAlgorithm(_)
            | BackendError::UnsupportedOperation(_)
            | BackendError::InvalidData(_)
    )
}

/// AES-CMAC over a block of zeros under `key`, computed on the token.
///
/// Computing a CMAC takes the `sign` usage, which a wrapping key does not
/// have. The usage goes on a copy that lives for this one call, so the key
/// itself is never given it. PKCS#11's own `CKA_CHECK_VALUE` is another
/// construction, AES-ECB over the same block, and would not match the check
/// value another backend computes for the key.
fn compute_check_value(
    session: &Session,
    key: ObjectHandle,
) -> Result<KeyCheckValue, BackendError> {
    let mac = session
        .copy_object(key, &[Attribute::Token(false), Attribute::Sign(true)])
        .map(|copy| Temporary::new(session, copy))
        .and_then(|copy| session.sign(&Mechanism::AesCMac, copy.handle, &[0; 16]))
        .map_err(|e| backend_error("compute the check value", &e))?;
    KeyCheckValue::from_cmac(&mac).map_err(|e| BackendError::InvalidData(e.to_string()))
}

/// The value of a key object the token lets out.
pub(crate) fn read_value(
    session: &Session,
    key: ObjectHandle,
) -> Result<Zeroizing<Vec<u8>>, BackendError> {
    read_bytes(session, key, AttributeType::Value)?
        .map(Zeroizing::new)
        .ok_or_else(|| {
            BackendError::OperationNotPermitted(
                "the token does not let the key's value out".to_string(),
            )
        })
}

/// The bytes of the attribute `wanted` of `handle`, when the token reports it
/// and it is not empty.
fn read_bytes(
    session: &Session,
    handle: ObjectHandle,
    wanted: AttributeType,
) -> Result<Option<Vec<u8>>, BackendError> {
    let attributes = session
        .get_attributes(handle, &[wanted])
        .map_err(|e| backend_error("read attributes", &e))?;
    Ok(attributes
        .into_iter()
        .find_map(|attribute| match attribute {
            Attribute::PublicKeyInfo(bytes) | Attribute::Value(bytes) => Some(bytes),
            _ => None,
        })
        .filter(|bytes| !bytes.is_empty()))
}

/// The bytes of the attribute `wanted` among `attributes`, which the key's
/// type requires.
fn required_bytes(attributes: &[Attribute], wanted: AttributeType) -> Result<&[u8], BackendError> {
    attributes
        .iter()
        .filter(|attribute| attribute.attribute_type() == wanted)
        .find_map(|attribute| match attribute {
            Attribute::EcParams(bytes)
            | Attribute::EcPoint(bytes)
            | Attribute::Modulus(bytes)
            | Attribute::PublicExponent(bytes)
            | Attribute::Value(bytes) => Some(bytes.as_slice()),
            _ => None,
        })
        .filter(|bytes| !bytes.is_empty())
        .ok_or_else(|| {
            BackendError::InvalidKeyFormat(format!("the token reports no {wanted} for the key"))
        })
}

/// The type of the key object `handle`, with the attributes that `wanted`
/// names for that type, read in one call. A strict token fails a query for an
/// attribute the type does not define, so the type is read first.
fn read_typed(
    session: &Session,
    handle: ObjectHandle,
    wanted: impl FnOnce(KeyType) -> Vec<AttributeType>,
) -> Result<(KeyType, Vec<Attribute>), BackendError> {
    let read = |wanted: &[AttributeType]| {
        session
            .get_attributes(handle, wanted)
            .map_err(|e| backend_error("read the key type", &e))
    };
    let kind = pick(&read(&[AttributeType::KeyType])?, |a| match a {
        Attribute::KeyType(value) => Some(*value),
        _ => None,
    })
    .ok_or_else(|| unsupported("no key type"))?;
    let wanted = wanted(kind);
    let attributes = if wanted.is_empty() {
        Vec::new()
    } else {
        read(&wanted)?
    };
    Ok((kind, attributes))
}

fn unsupported(what: impl std::fmt::Display) -> BackendError {
    BackendError::UnsupportedAlgorithm(format!(
        "the token reports {what}, which Rite does not support"
    ))
}

/// The attribute that tells apart the algorithms of the key type `kind`: a
/// curve, a modulus, a parameter set or a length.
fn distinguishing(kind: KeyType) -> Option<AttributeType> {
    Some(match kind {
        KeyType::EC | KeyType::EC_EDWARDS => AttributeType::EcParams,
        KeyType::RSA => AttributeType::Modulus,
        KeyType::AES => AttributeType::ValueLen,
        KeyType::ML_DSA | KeyType::ML_KEM => AttributeType::ParameterSet,
        _ => return None,
    })
}

/// The algorithm of the key object `handle`.
pub(crate) fn key_algorithm(
    session: &Session,
    handle: ObjectHandle,
) -> Result<KeyAlgorithm, BackendError> {
    let (kind, attributes) = read_typed(session, handle, |kind| {
        distinguishing(kind).into_iter().collect()
    })?;
    algorithm_of(kind, &attributes)
}

/// The algorithm of a key of type `kind`, whose [`distinguishing`] attribute
/// is among `attributes`.
fn algorithm_of(kind: KeyType, attributes: &[Attribute]) -> Result<KeyAlgorithm, BackendError> {
    match kind {
        KeyType::EC => {
            EcCurve::from_named_curve_der(required_bytes(attributes, AttributeType::EcParams)?)
                .map(EcCurve::key_algorithm)
        }
        KeyType::EC_EDWARDS => {
            let params = required_bytes(attributes, AttributeType::EcParams)?;
            if params == ED25519_PARAMS || params == ED25519_NAME {
                Ok(KeyAlgorithm::Ed25519)
            } else {
                Err(unsupported("an Edwards curve other than Ed25519"))
            }
        }
        KeyType::RSA => {
            rsa_algorithm_of_modulus(required_bytes(attributes, AttributeType::Modulus)?)
        }
        KeyType::AES => {
            let length = pick(attributes, |a| match a {
                Attribute::ValueLen(length) => usize::try_from(**length).ok(),
                _ => None,
            });
            match length {
                // SoftHSM says 0 of every AES key it unwrapped. AES-128 and
                // AES-256 cannot be told apart then, and the difference is
                // what a wrap records.
                Some(0) | None => Err(BackendError::UnsupportedOperation(
                    "the token does not report the length of this AES key, so Rite cannot tell \
                     AES-128 from AES-256"
                        .to_string(),
                )),
                Some(length) => algorithm_where(|algorithm| algorithm.key_bytes() == Some(length))
                    .ok_or_else(|| unsupported(format!("an AES key of {length} bytes"))),
            }
        }
        KeyType::ML_DSA | KeyType::ML_KEM => pick(attributes, |a| match a {
            Attribute::ParameterSet(set) => Some(*set),
            _ => None,
        })
        // ML-DSA and ML-KEM number their sets alike, so the key type decides
        // which numbering this is.
        .and_then(|set| {
            algorithm_where(|algorithm| {
                key_type(algorithm).is_ok_and(|its| its == kind)
                    && parameter_set(algorithm) == Some(set)
            })
        })
        .ok_or_else(|| unsupported(format!("a {kind} key of an unknown parameter set"))),
        other => Err(unsupported(format!("key type {other}"))),
    }
}

/// The algorithm `fits` accepts, if any.
fn algorithm_where(fits: impl Fn(KeyAlgorithm) -> bool) -> Option<KeyAlgorithm> {
    KeyAlgorithm::ALL
        .iter()
        .copied()
        .find(|algorithm| fits(*algorithm))
}

/// The public key the object `handle` holds. A public object holds its own,
/// and an RSA private key carries its public numbers.
pub(crate) fn public_key(
    session: &Session,
    handle: ObjectHandle,
) -> Result<PublicKeyDer, BackendError> {
    let (kind, attributes) = read_typed(session, handle, |kind| {
        let number = match kind {
            KeyType::RSA => Some(AttributeType::PublicExponent),
            KeyType::EC | KeyType::EC_EDWARDS => Some(AttributeType::EcPoint),
            KeyType::ML_DSA | KeyType::ML_KEM => Some(AttributeType::Value),
            _ => None,
        };
        distinguishing(kind).into_iter().chain(number).collect()
    })?;
    let algorithm = algorithm_of(kind, &attributes)?;
    let bytes = |wanted| required_bytes(&attributes, wanted);
    match kind {
        KeyType::RSA => PublicKeyDer::from_rsa(
            bytes(AttributeType::Modulus)?,
            bytes(AttributeType::PublicExponent)?,
        ),
        KeyType::EC_EDWARDS => PublicKeyDer::from_raw(
            algorithm,
            unwrap_octet_string(bytes(AttributeType::EcPoint)?, ED25519_LENGTH),
        ),
        KeyType::ML_DSA | KeyType::ML_KEM => {
            PublicKeyDer::from_raw(algorithm, bytes(AttributeType::Value)?)
        }
        _ => {
            let curve = EcCurve::of(algorithm).ok_or_else(|| {
                BackendError::UnsupportedAlgorithm(format!("{algorithm} has no public key"))
            })?;
            let point = bytes(AttributeType::EcPoint)?;
            PublicKeyDer::from_ec_point(curve, unwrap_octet_string(point, curve.point_len()))
        }
    }
}

/// The public key a private key object reports of itself in
/// `CKA_PUBLIC_KEY_INFO`, which PKCS#11 3.0 defines and a token may leave
/// empty.
pub(crate) fn public_key_info(session: &Session, private: ObjectHandle) -> Option<PublicKeyDer> {
    read_bytes(session, private, AttributeType::PublicKeyInfo)
        .ok()
        .flatten()
        .and_then(|spki| PublicKeyDer::new(spki).ok())
}

/// The point inside `CKA_EC_POINT`, `length` bytes long, which the
/// specification wraps in a DER OCTET STRING and a few tokens leave bare.
fn unwrap_octet_string(value: &[u8], length: usize) -> &[u8] {
    if value.len() == length {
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

/// A fresh `CKA_ID` for a pair labelled `label`: the first [`ID_LENGTH`]
/// bytes of SHA-256 over the label, the time and the process.
///
/// An identifier that tools pair a key's objects by, and no secret, so it is
/// made on the host rather than drawn from the token: some tokens give random
/// bytes only to their user (`NetHSM` refuses `C_GenerateRandom` to its
/// Administrator, who generates).
pub(crate) fn new_object_id(label: &str) -> Vec<u8> {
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
pub(crate) fn refuse_taken_label(session: &Session, key_id: &KeyId) -> Result<(), BackendError> {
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

/// When the token asks for the PIN before it uses the private key `handle`,
/// from `CKA_ALWAYS_AUTHENTICATE`: at each use, or once at the login. `None`
/// when the token does not report the attribute.
pub(crate) fn authentication(attributes: &[Attribute]) -> Option<AccessWhen> {
    pick(attributes, |attribute| match attribute {
        Attribute::AlwaysAuthenticate(true) => Some(AccessWhen::PerUse),
        Attribute::AlwaysAuthenticate(false) => Some(AccessWhen::PerSession),
        _ => None,
    })
}

/// Destroy the private key labelled `key_id`.
///
/// Some tokens keep a pair as one key and remove both halves with the first
/// (`NetHSM`). After `public_destroyed`, a private key the token no longer
/// knows, and no longer finds under its label, is destroyed.
pub(crate) fn destroy_private(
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

/// The label of `handle`, when it has a non-empty UTF-8 one.
pub(crate) fn label_of(session: &Session, handle: ObjectHandle) -> Option<String> {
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

/// `usages` by name, for a message.
pub(crate) fn usage_names(usages: KeyUsages) -> String {
    if usages.is_empty() {
        return "none".to_string();
    }
    usages.names().join(", ")
}

/// The first attribute in `attributes` that `pick` takes.
pub(crate) fn pick<'a, T>(
    attributes: &'a [Attribute],
    pick: impl Fn(&'a Attribute) -> Option<T>,
) -> Option<T> {
    attributes.iter().find_map(pick)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fault may pass, so it never stands for "no check value".
    #[test]
    fn only_a_refusal_means_the_token_has_no_check_value() {
        let refusal = |rv| {
            let error = Error::Pkcs11(rv, cryptoki::context::Function::Sign);
            is_refusal(&backend_error("test", &error))
        };
        assert!(refusal(RvError::MechanismInvalid));
        assert!(refusal(RvError::FunctionNotSupported));
        assert!(refusal(RvError::ActionProhibited));
        assert!(!refusal(RvError::DeviceError));
        assert!(!refusal(RvError::DeviceRemoved));
        assert!(!refusal(RvError::UserNotLoggedIn));
    }

    #[test]
    fn reads_when_the_token_asks_for_the_pin() {
        let read = |set| authentication(&[Attribute::AlwaysAuthenticate(set)]);
        assert_eq!(read(true), Some(AccessWhen::PerUse));
        assert_eq!(read(false), Some(AccessWhen::PerSession));
        assert_eq!(authentication(&[]), None);
    }

    /// A refused key is called destroyed only when it is, and the operator
    /// is told to delete one that stays.
    #[test]
    fn a_refused_key_is_destroyed_or_reported() {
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
        assert_eq!(
            unwrap_octet_string(&wrapped, EcCurve::P256.point_len()),
            point
        );
        assert_eq!(
            unwrap_octet_string(&point, EcCurve::P256.point_len()),
            point
        );
        let long = [0x04; 97];
        let mut wrapped = vec![0x04, 0x81, 97];
        wrapped.extend(long);
        assert_eq!(
            unwrap_octet_string(&wrapped, EcCurve::P384.point_len()),
            long
        );
    }
}
