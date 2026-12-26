//! `decrypt_data` action, recover the content of an encrypted-data artifact.

use std::borrow::Cow;

use rite_model::ActionType;
use rite_runtime::{
    Action, ActionError, ArtifactValue, BackendKeyMeta, HandlerContext, Icon, Reporter, StepInfo,
    StepResult, compute_fingerprint, resolve_backend_key,
};
use rite_sdk::{
    Backend, EncryptedData, FromCmsError, KeyCheckValue, KeyProtection, PublicKeyDer,
    RecipientInfoKind, WrapScheme, cms,
};
use secrecy::SecretBox;
use serde_json::json;
use zeroize::Zeroizing;

use crate::backend::{agreement_backend, kem_backend, key_decrypt_backend, transport_backend};
use crate::crypto::content::{self, SealedContent};

/// Open a container `encrypt_data` produced, or one supplied as a material,
/// back to bytes.
///
/// The container is undone in the order it was built: the backend opens the
/// data key it protected, and the content is decrypted under that. What comes
/// out is a byte artifact a later step reads the way it reads a material:
/// `import_key` lifts it into a key, `check_value` compares it, `sign_data`
/// signs it. It is held wiped in memory until the run drops it.
pub struct DecryptDataAction;

impl Action for DecryptDataAction {
    fn action_type(&self) -> ActionType {
        ActionType::DecryptData
    }

    fn execute(
        &self,
        step: &StepInfo,
        ctx: &HandlerContext,
        _params: &serde_json::Value,
        reporter: &mut Reporter<'_>,
        backend: Option<&mut dyn Backend>,
    ) -> Result<StepResult, ActionError> {
        // No params. Which container the bytes are in and how the content was
        // encrypted are both in the artifact, and a restated value could
        // disagree with the bytes that have to be decrypted.
        let data_ref = step.required_named_input("encrypted_data", "decrypt_data")?;
        let key_ref = step.required_named_input("decryption_key", "decrypt_data")?;

        let data_id = data_ref.artifact_id();
        let artifact = ctx.artifacts.get(&data_id).ok_or_else(|| {
            ActionError::Failed(format!("Encrypted data artifact '{data_id}' not found"))
        })?;
        let encrypted = encrypted_input(&data_id, artifact)?;
        let scheme = encrypted.scheme();
        let data_fingerprint = compute_fingerprint(encrypted.data());

        let key_id = key_ref.artifact_id();
        let key = resolve_backend_key(ctx.artifacts, &key_id).map_err(|e| {
            ActionError::Failed(format!(
                "decryption_key '{}' must be a key held by this backend: {e}",
                key_ref.display_name()
            ))
        })?;
        let key_backend = key.backend_name.to_string();
        let backend_key_id = key.key_id.clone();

        let envelope = cms::read_auth_enveloped(encrypted.data())
            .map_err(|e| ActionError::Failed(format!("Cannot read the container: {e}")))?;
        let own = KeyName::of(&key, envelope.recipient.kind(), &key_ref.display_name())?;

        // Checked before any decrypt, because the content tag authenticates the
        // content and nothing around it. A blob addressed elsewhere would
        // otherwise fail as an unauthenticated tag, which says nothing about
        // why.
        let identifier = envelope.recipient.key_identifier();
        if !own.answers_to(identifier) {
            return Err(ActionError::Failed(
                own.refusal(identifier, &key_ref.display_name()),
            ));
        }

        reporter.log(
            Icon::Spinner,
            format!("Decrypting '{}' under {scheme}...", data_ref.display_name()),
        )?;

        // A failure here and a failure of the content tag below are reported
        // differently, which tells whoever reads the message whether the
        // padding of the protected key was valid. Using that as a padding
        // oracle takes many adaptive attempts, and a ceremony step runs once,
        // in front of its witnesses.
        let data_key = open_content_key(
            &envelope.recipient,
            &own,
            backend,
            &key_backend,
            &backend_key_id,
            reporter,
        )?;
        if data_key.len() != content::KEY_BYTES {
            return Err(ActionError::Failed(format!(
                "The content key in this container is {} bytes, and AES-256-GCM takes {}",
                data_key.len(),
                content::KEY_BYTES
            )));
        }
        let mut plaintext = content::open(
            &data_key,
            &SealedContent {
                nonce: envelope.nonce,
                ciphertext: envelope.ciphertext,
                tag: envelope.tag,
            },
        )?;

        reporter.log(Icon::Checkmark, "Content decrypted")?;

        reporter.backend_operation(
            "decrypt_data",
            json!({
                "scheme": scheme.to_string(),
                "encrypted_data": data_ref.display_name(),
                "encrypted_data_fingerprint": data_fingerprint,
                "decryption_key": key_ref.display_name(),
                own.field(): own.recorded(),
            }),
            json!({}),
            // The artifact that was opened, which is what links this step to
            // the encrypt that produced it. The content names itself nowhere.
            Some(data_fingerprint),
        )?;

        let message = format!("'{}' decrypted", data_ref.display_name());
        // The buffer moves from the cipher's wiping wrapper into the artifact's
        // without a copy. What the wrapper wipes on drop is the empty vector
        // left in its place.
        let value =
            ArtifactValue::Secret(SecretBox::new(Box::new(std::mem::take(&mut *plaintext))));

        if let Some(produces) = &step.produces {
            reporter.log(
                Icon::Info,
                format!("Content stored as artifact '{produces}'"),
            )?;
            Ok(StepResult::completed_with_artifact(
                message,
                produces.clone(),
                value,
            ))
        } else {
            Ok(StepResult::completed(message))
        }
    }
}

/// Recover the content key `recipient` carries, under the backend key `own`
/// names.
///
/// The opening follows the recipient form rather than an assumption, so a
/// backend that does not implement it refuses rather than decrypting under the
/// wrong mechanism.
fn open_content_key(
    recipient: &cms::RecipientInfo,
    own: &KeyName<'_>,
    backend: Option<&mut dyn Backend>,
    key_backend: &str,
    key_id: &rite_sdk::KeyId,
    reporter: &mut Reporter<'_>,
) -> Result<Zeroizing<Vec<u8>>, ActionError> {
    match (recipient, own) {
        // The KEK is a symmetric key the backend holds and unwraps under.
        (cms::RecipientInfo::Kek { wrapped_key, .. }, _) => {
            let (transport, _) = transport_backend(backend, key_backend, "open a data key")?;
            Ok(transport.open_data_key(key_id, wrapped_key, KeyProtection::AesKeyWrap)?)
        }
        // No KEK: the content key itself was encrypted to the public key, so
        // the backend decrypts it, and a device that can do nothing else with
        // the key opens this.
        (cms::RecipientInfo::KeyTransport { encrypted_key, .. }, _) => {
            let decrypt = key_decrypt_backend(
                backend,
                key_backend,
                key_id,
                "decrypt a key to open a data key",
                reporter,
            )?;
            Ok(decrypt.decrypt_key(key_id, encrypted_key, KeyProtection::RsaOaepSha256)?)
        }
        // The backend agrees the secret, and the host derives the wrap key from
        // it and unwraps, so a device that only does ECDH opens this.
        (cms::RecipientInfo::KeyAgreement(agreed), KeyName::PublicKey(public_key)) => {
            let ephemeral = agreed
                .ephemeral_key(public_key)
                .map_err(|e| ActionError::Failed(format!("Cannot read the container: {e}")))?;
            let agreement = agreement_backend(
                backend,
                key_backend,
                key_id,
                "agree a key to open a data key",
                reporter,
            )?;
            let secret = agreement.agree(key_id, &ephemeral)?;
            Ok(content::open_key_agreement(agreed, &secret)?)
        }
        // As for an agreement: the backend recovers the secret, and the host
        // derives the wrap key from it and unwraps.
        (cms::RecipientInfo::Kem(kem), KeyName::PublicKey(_)) => {
            let backend = kem_backend(
                backend,
                key_backend,
                key_id,
                "decapsulate a key to open a data key",
                reporter,
            )?;
            let secret = backend.decapsulate(key_id, &kem.ciphertext)?;
            Ok(content::open_kem(kem, &secret)?)
        }
        // `KeyName::of` takes its form from the recipient, so a key agreement
        // always has a public key to agree under. The remaining forms are the
        // ones this crate does not open.
        (other, _) => Err(ActionError::Failed(format!(
            "This container's recipient is a {}, which decrypt_data does not open",
            other.kind()
        ))),
    }
}

/// The content a step opens: one a step sealed, or a material's bytes read as
/// a CMS container.
fn encrypted_input<'a>(
    data_id: &impl std::fmt::Display,
    artifact: &'a ArtifactValue,
) -> Result<Cow<'a, EncryptedData>, ActionError> {
    match artifact {
        ArtifactValue::EncryptedData(encrypted) => Ok(Cow::Borrowed(encrypted)),
        // A container sealed outside the ceremony, with `openssl cms
        // -encrypt` for instance, arrives as a material's bytes. It is
        // described from those bytes, as one this ceremony produced was.
        ArtifactValue::Bytes(bytes) => EncryptedData::from_cms(bytes.clone())
            .map(Cow::Owned)
            .map_err(|e| match e {
                FromCmsError::Unreadable(e) => ActionError::Failed(format!(
                    "Artifact '{data_id}' is neither encrypted content nor a CMS container: {e}"
                )),
                incoherent @ FromCmsError::Incoherent(_) => {
                    ActionError::Failed(format!("Artifact '{data_id}' is {incoherent}"))
                }
            }),
        ArtifactValue::WrappedKey(_) => Err(ActionError::Failed(format!(
            "Artifact '{data_id}' is a wrapped key, which is opened with 'unwrap_key': \
                 it installs what comes out rather than handing it over as bytes."
        ))),
        _ => Err(ActionError::Failed(format!(
            "Artifact '{data_id}' is not encrypted content"
        ))),
    }
}

/// The decryption key, in the form a container's recipient identifier is
/// matched against.
enum KeyName<'a> {
    /// A symmetric key, named by its check value.
    CheckValue(KeyCheckValue),
    /// A public key, which a container may name by its fingerprint or by its
    /// RFC 5280 identifier.
    PublicKey(&'a PublicKeyDer),
}

impl<'a> KeyName<'a> {
    /// The names `key` answers to, for a container whose recipient takes the
    /// `form`.
    fn of(
        key: &BackendKeyMeta<'a>,
        form: RecipientInfoKind,
        display_name: &str,
    ) -> Result<Self, ActionError> {
        // A key of another kind is the wrong kind of key, not a different key
        // of the right kind, and the refusal says so.
        let (accepted, addressed_to) = match form {
            RecipientInfoKind::Kekri => {
                let check_value = key.check_value.ok_or_else(|| {
                    ActionError::Failed(format!(
                        "'{display_name}' is {}, and this container is addressed to a \
                         symmetric key",
                        key.algorithm
                    ))
                })?;
                return Ok(Self::CheckValue(check_value.clone()));
            }
            RecipientInfoKind::Ktri => (
                WrapScheme::RsaOaepSha256.accepts_recipient(key.algorithm),
                "an RSA-2048 or RSA-4096 key",
            ),
            RecipientInfoKind::Kari => (
                cms::X963Kdf::for_recipient(key.algorithm).is_some(),
                "a P-256 or P-384 key",
            ),
            RecipientInfoKind::Kemri => (key.algorithm.is_kem(), "an ML-KEM key"),
            other => {
                return Err(ActionError::Failed(format!(
                    "This container's recipient is a {other}, which decrypt_data does not open"
                )));
            }
        };
        if !accepted {
            return Err(ActionError::Failed(format!(
                "'{display_name}' is {}, and this container is addressed to {addressed_to}",
                key.algorithm
            )));
        }
        let public_key = key.public_key.ok_or_else(|| {
            ActionError::Failed(format!(
                "'{display_name}' is {}, a key with no public half, and this container is \
                 addressed to {addressed_to}",
                key.algorithm
            ))
        })?;
        Ok(Self::PublicKey(public_key))
    }

    /// Whether the container's recipient identifier names this key.
    fn answers_to(&self, identifier: &cms::RecipientIdentifier) -> bool {
        match self {
            Self::CheckValue(check_value) => identifier.is_check_value(check_value),
            Self::PublicKey(public_key) => identifier.names_key(public_key),
        }
    }

    /// Why a container naming `identifier` is not this key's.
    ///
    /// The identifier is shown as the bytes it is, and the key by the names a
    /// container could give it, in the same hex, so the reader compares like
    /// with like. Read as a check value or a fingerprint, any identifier would
    /// look like one.
    fn refusal(&self, identifier: &cms::RecipientIdentifier, display_name: &str) -> String {
        match self {
            Self::CheckValue(check_value) => format!(
                "This artifact is addressed to the key identified by {identifier}, and \
                 '{display_name}' has check value {check_value}"
            ),
            Self::PublicKey(public_key) => format!(
                "This artifact is addressed to the key identified by {identifier}, and \
                 '{display_name}' is identified by {}",
                cms::describe_key_names(public_key)
            ),
        }
    }

    /// The transcript field this key is recorded under.
    fn field(&self) -> &'static str {
        match self {
            Self::CheckValue(_) => "decryption_key_check_value",
            Self::PublicKey(_) => "decryption_key_fingerprint",
        }
    }

    /// The key as the transcript names it.
    fn recorded(&self) -> String {
        match self {
            Self::CheckValue(check_value) => check_value.to_string(),
            Self::PublicKey(public_key) => public_key.fingerprint().to_string(),
        }
    }
}
