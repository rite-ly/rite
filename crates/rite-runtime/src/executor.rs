//! Execution-level error / outcome types and shared helpers used by
//! [`crate::runner::Executor`] when walking a resolved ceremony.

use crate::actions::ArtifactValue;
use crate::step_info::StepInfo;
use rite_model::{
    ActionType, ArtifactId, ArtifactKind, FileKind, Material, MaterialKind, MaterialSource,
    Sha256Digest, Step, StepId,
};
use rite_sdk::{
    Attestation, BackendError, CertificateDer, EncryptedData, PublicKeyDer, WrapScheme, WrappedKey,
    csr_from_file,
};
use secrecy::{ExposeSecret, SecretBox};
use std::fs;
use std::io;
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::output_config::OutputConfig;

/// Errors during ceremony execution.
#[derive(Debug, Error)]
pub enum ExecutionError {
    /// Required parameters are missing values.
    #[error("Validation failed: {0}")]
    ValidationFailed(String),

    /// The operator chose to stop the ceremony. Not an error condition: the
    /// active step (if any) is already recorded in the transcript stream, so
    /// the terminal message stays ceremony-level rather than naming a step.
    #[error("Ceremony aborted by the operator")]
    Aborted,

    /// An I/O error occurred.
    #[error("IO error: {0}")]
    Io(#[from] io::Error),

    /// A step handler returned a failure.
    #[error("Step '{step}' failed: {reason}")]
    StepFailed {
        /// Step that failed.
        step: StepId,
        /// Failure description.
        reason: String,
    },

    /// The action type is not registered.
    #[error("Unknown action: '{0}'")]
    UnknownAction(ActionType),

    /// Invalid or missing parameters for a handler.
    #[error("Invalid params: {0}")]
    InvalidParams(String),

    /// The host operating system failed to provide entropy for the seed.
    #[error("Failed to gather machine entropy: {0}")]
    EntropyError(String),

    /// A material could not be loaded.
    #[error("Failed to load material '{name}': {reason}")]
    MaterialLoadFailed {
        /// Material name.
        name: String,
        /// Failure description.
        reason: String,
    },

    /// An output artifact could not be written.
    #[error("Failed to write output '{name}': {reason}")]
    OutputWriteFailed {
        /// Output name.
        name: String,
        /// Failure description.
        reason: String,
    },

    /// Transcript writing failed.
    #[error("Transcript error: {0}")]
    TranscriptError(String),

    /// A backend returned an error.
    #[error("Backend error: {0}")]
    BackendError(#[from] BackendError),

    /// An action produced an artifact of a kind its spec does not allow: a
    /// defect in the action, stopped before any later step reads the
    /// artifact or an output writes it.
    #[error(
        "Step '{step}': '{action}' produced '{artifact}' as {produced}, a kind it never \
         creates"
    )]
    UnexpectedArtifactKind {
        /// Step whose action produced the artifact.
        step: StepId,
        /// The action.
        action: ActionType,
        /// The artifact produced.
        artifact: ArtifactId,
        /// Its kind.
        produced: ArtifactKind,
    },
}

/// Build a `StepInfo` from a resolved `Step`.
pub(crate) fn step_info_from(step: &Step) -> StepInfo {
    StepInfo::new(
        step.id.clone(),
        step.role.clone(),
        step.backend.clone(),
        step.creates.clone(),
        step.reads_resolved.clone(),
    )
}

/// A material as the run holds it, with the digest of the file it came from.
pub(crate) struct LoadedMaterial {
    /// The artifact the material is.
    pub(crate) value: ArtifactValue,
    /// The digest of the file's bytes as read, for a file whose kind is not
    /// secret: a digest of a secret can be tested against guesses.
    pub(crate) digest: Option<Sha256Digest>,
}

/// Load a single material into an `ArtifactValue`.
///
/// A key a backend holds is not loaded here: it binds at the first step that
/// reads it.
pub(crate) fn load_material_artifact(
    name: &str,
    material: &Material,
) -> Result<LoadedMaterial, ExecutionError> {
    let unhashed = |value| LoadedMaterial {
        value,
        digest: None,
    };
    match &material.kind {
        MaterialKind::BackendKey(_) => Err(ExecutionError::MaterialLoadFailed {
            name: name.to_string(),
            reason: "a key a backend holds binds at the first step that reads it".to_string(),
        }),
        MaterialKind::Physical { identifier, .. } => {
            let text = identifier
                .as_deref()
                .or(material.title.as_deref())
                .unwrap_or(name)
                .to_string();
            Ok(unhashed(ArtifactValue::Text(text)))
        }
        MaterialKind::File {
            kind,
            scheme,
            source,
        } => {
            let source = source
                .as_ref()
                .ok_or_else(|| ExecutionError::MaterialLoadFailed {
                    name: name.to_string(),
                    reason: "no file given for the material".to_string(),
                })?;
            match source {
                MaterialSource::File { file } => {
                    let bytes = fs::read(file).map_err(|e| ExecutionError::MaterialLoadFailed {
                        name: name.to_string(),
                        reason: e.to_string(),
                    })?;
                    let digest = (!kind.is_secret()).then(|| Sha256Digest::of(&bytes));
                    let value = file_material(*kind, *scheme, bytes).map_err(|reason| {
                        ExecutionError::MaterialLoadFailed {
                            name: name.to_string(),
                            reason: format!("declared as '{kind}', but {reason}"),
                        }
                    })?;
                    Ok(LoadedMaterial { value, digest })
                }
                MaterialSource::Identifier { identifier } => {
                    // A file material given an identifier: treat as text content.
                    Ok(unhashed(ArtifactValue::Text(identifier.clone())))
                }
            }
        }
    }
}

/// A file's bytes as the kind it declares.
///
/// Where the bytes say what they are, they are checked: a certificate, a
/// public key and a request parse, text is UTF-8, and a PEM private key is
/// labelled as one. A checked file is still held as the bytes it holds, not
/// re-encoded: a step that signs or hashes it, and a person comparing its
/// digest with `sha256sum`, work on the file, which is also what
/// `material_digest` records. A step that needs a key or a certificate
/// parses the bytes again.
///
/// A wrapped key is read as what `scheme` writes, and encrypted content as a
/// CMS container. Each is held as that, so the claim travels with the value:
/// a step that installs keys is never handed content, whatever the check let
/// through, and a file that cannot be what it claims is refused before the
/// first step. `scheme` says nothing about any other kind. A signature is the
/// author's claim, held as its bytes. A secret's bytes go
/// straight into the box that wipes them, before anything can fail.
///
/// # Errors
///
/// Returns why the bytes are not the declared kind.
pub fn file_material(
    kind: FileKind,
    scheme: Option<WrapScheme>,
    bytes: Vec<u8>,
) -> Result<ArtifactValue, String> {
    let secret = |bytes: Vec<u8>| SecretBox::new(Box::new(bytes));
    Ok(match kind {
        FileKind::Bytes => ArtifactValue::Bytes(bytes),
        FileKind::WrappedKey => {
            let scheme =
                scheme.ok_or("a wrapped key does not say which scheme wrapped it".to_string())?;
            ArtifactValue::WrappedKey(
                WrappedKey::from_file(scheme, bytes).map_err(|e| e.to_string())?,
            )
        }
        FileKind::EncryptedData => {
            ArtifactValue::EncryptedData(EncryptedData::from_cms(bytes).map_err(|e| e.to_string())?)
        }
        FileKind::Text => ArtifactValue::Text(
            String::from_utf8(bytes).map_err(|_| "the file is not UTF-8 text".to_string())?,
        ),
        FileKind::Secret => ArtifactValue::Secret(secret(bytes)),
        FileKind::PrivateKey => {
            let key = secret(bytes);
            check_private_key_label(key.expose_secret())?;
            ArtifactValue::PrivateKey(key)
        }
        FileKind::PublicKey => {
            PublicKeyDer::from_file(&bytes).map_err(|e| e.to_string())?;
            ArtifactValue::Bytes(bytes)
        }
        FileKind::Certificate => {
            CertificateDer::from_key_material(&bytes).map_err(|e| e.to_string())?;
            ArtifactValue::Bytes(bytes)
        }
        // Unlike a certificate, kept as what it is: the step that verifies it
        // reads the chain, not bytes.
        FileKind::Attestation => ArtifactValue::Attestation(
            Attestation::from_key_material(&bytes).map_err(|e| e.to_string())?,
        ),
        FileKind::Certificates => ArtifactValue::Certificates(
            CertificateDer::list_from_key_material(&bytes).map_err(|e| e.to_string())?,
        ),
        FileKind::Csr => {
            csr_from_file(&bytes).map_err(|e| e.to_string())?;
            ArtifactValue::Bytes(bytes)
        }
        FileKind::Signature => ArtifactValue::Signature(bytes),
    })
}

/// Refuse a PEM file whose first block names something other than a private
/// key.
///
/// Only the block's first line is read, so nothing of the key is decoded or
/// copied. The block may follow text, as the attributes `openssl pkcs12`
/// writes before each. A file with no PEM block is taken as DER, which says
/// nothing about itself: the step that installs the key reads it.
///
/// The refusal reaches the screen and the public part of the transcript, and
/// a damaged first line can run into the key. It therefore never quotes the
/// file: a label it names comes from [`known_label`].
fn check_private_key_label(bytes: &[u8]) -> Result<(), String> {
    const BEGIN: &[u8] = b"-----BEGIN ";
    let Some(rest) = (0..bytes.len()).find_map(|at| bytes.get(at..)?.strip_prefix(BEGIN)) else {
        return Ok(());
    };
    let line = rest
        .split(|b| matches!(b, b'\r' | b'\n'))
        .next()
        .unwrap_or_default();
    let Some(label) = line
        .trim_ascii_end()
        .strip_suffix(b"-----")
        .filter(|label| !label.contains(&b'-'))
    else {
        return Err(
            "the first line of its PEM block is damaged: it must be '-----BEGIN', a label and \
             '-----', with nothing after them"
                .to_string(),
        );
    };
    if label.ends_with(b"PRIVATE KEY") {
        return Ok(());
    }
    Err(match known_label(label) {
        Some(known) => format!("its PEM block is labelled '{known}', not a private key"),
        None => "its PEM block is not labelled as a private key".to_string(),
    })
}

/// The PEM label equal to `label`, among those of files likely to be given in
/// place of a private key.
fn known_label(label: &[u8]) -> Option<&'static str> {
    [
        "CERTIFICATE",
        "CERTIFICATE REQUEST",
        "NEW CERTIFICATE REQUEST",
        "PUBLIC KEY",
        "RSA PUBLIC KEY",
        "EC PARAMETERS",
        "CMS",
        "PKCS7",
        "X509 CRL",
    ]
    .into_iter()
    .find(|known| known.as_bytes() == label)
}

/// Write `bytes` to a freshly created file at `path`, failing if anything already exists there.
///
/// Uses `create_new` so the write cannot follow a pre-existing symlink planted at the
/// destination (which could otherwise redirect artifact bytes outside the run directory) and
/// cannot clobber an existing file. On Unix the file is created with `0o600` so artifact
/// material is not world-readable.
///
/// # Errors
///
/// Returns the I/O error if the file exists or cannot be written and synced.
pub fn write_new_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Serialize an artifact, write it to disk, and return `(path, sha256-hex, size-bytes, mime-type)`.
pub(crate) fn write_artifact_to_disk(
    artifact_id: &ArtifactId,
    artifact_value: &ArtifactValue,
    output_config: &OutputConfig,
) -> Result<(PathBuf, Sha256Digest, u64, Option<String>), ExecutionError> {
    let serialized =
        artifact_value
            .serialize(None)
            .map_err(|e| ExecutionError::OutputWriteFailed {
                name: artifact_id.as_str().to_string(),
                reason: e,
            })?;
    // The serialized copy is the one buffer this path owns. Moved into a
    // wiping wrapper rather than dropped as is, so writing opened content
    // leaves no copy of it behind in memory once the file exists.
    let bytes = Zeroizing::new(serialized.bytes);

    let path = output_config
        .artifact_path(artifact_id.as_str(), serialized.extension)
        .map_err(|e| ExecutionError::OutputWriteFailed {
            name: artifact_id.as_str().to_string(),
            reason: e.to_string(),
        })?;

    write_new_file(&path, &bytes).map_err(|e| ExecutionError::OutputWriteFailed {
        name: artifact_id.as_str().to_string(),
        reason: e.to_string(),
    })?;

    // Hashed from the buffer just written and synced, not read back from the
    // file: a read-back would be one more unwiped copy of opened content.
    let hash = Sha256Digest::of(&bytes);

    let size = fs::metadata(&path)
        .map_err(|e| ExecutionError::OutputWriteFailed {
            name: artifact_id.as_str().to_string(),
            reason: format!("metadata read failed: {e}"),
        })?
        .len();

    Ok((path, hash, size, serialized.mime_type))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rite_model::MaterialId;

    fn example(path: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../examples/showcase")
            .join(path)
    }

    fn load(kind: FileKind, path: &str) -> Result<LoadedMaterial, ExecutionError> {
        let material = Material {
            id: MaterialId::new("m"),
            kind: MaterialKind::File {
                kind,
                scheme: (kind == FileKind::WrappedKey).then_some(WrapScheme::CmsAes256Gcm),
                source: Some(MaterialSource::File {
                    file: example(path),
                }),
            },
            title: None,
            description: None,
        };
        load_material_artifact("m", &material)
    }

    fn refusal(kind: FileKind, path: &str) -> String {
        match load(kind, path) {
            Err(ExecutionError::MaterialLoadFailed { reason, .. }) => reason,
            Err(other) => panic!("unexpected error: {other}"),
            Ok(loaded) => panic!("loaded as {}", loaded.value.kind()),
        }
    }

    /// A file loads as the kind it declares, and a secret kind has no
    /// digest.
    #[test]
    fn a_file_loads_as_its_kind() {
        // Checked, and held as the file's bytes, which the digest covers.
        let file = fs::read(example("test_keys/escrow_public.pem")).expect("readable");
        let public = load(FileKind::PublicKey, "test_keys/escrow_public.pem").expect("loads");
        assert!(matches!(&public.value, ArtifactValue::Bytes(bytes) if *bytes == file));
        assert_eq!(public.digest, Some(Sha256Digest::of(&file)));

        let private = load(FileKind::PrivateKey, "test_keys/escrow_private.pem").expect("loads");
        assert!(matches!(private.value, ArtifactValue::PrivateKey(_)));
        assert!(private.digest.is_none(), "a private key has no digest");

        let secret = load(FileKind::Secret, "test_data/secret.txt").expect("loads");
        assert!(matches!(secret.value, ArtifactValue::Secret(_)));
        assert!(secret.digest.is_none(), "a secret has no digest");

        let text = load(FileKind::Text, "test_data/release_manifest.txt").expect("loads");
        assert!(matches!(text.value, ArtifactValue::Text(_)));
    }

    /// Where the bytes say what they are, a file that is not its declared
    /// kind is refused when it loads, before the first step.
    #[test]
    fn a_file_that_is_not_its_kind_is_refused() {
        let reason = refusal(FileKind::Certificate, "test_keys/escrow_public.pem");
        assert!(
            reason.starts_with("declared as 'certificate', but"),
            "{reason}"
        );

        let reason = refusal(FileKind::PrivateKey, "test_keys/escrow_public.pem");
        assert!(reason.contains("labelled 'PUBLIC KEY'"), "{reason}");

        let reason = refusal(FileKind::Csr, "test_keys/escrow_public.pem");
        assert!(
            reason.contains("expected 'CERTIFICATE REQUEST'"),
            "{reason}"
        );

        // A wrapped key and encrypted content are read as CMS containers.
        for kind in [FileKind::WrappedKey, FileKind::EncryptedData] {
            let reason = refusal(kind, "test_keys/escrow_public.pem");
            assert!(reason.contains("CMS artifact is not readable"), "{reason}");
        }

        assert!(file_material(FileKind::Text, None, vec![0xff, 0xfe]).is_err());
    }

    /// A raw file says nothing of itself: its length is checked, and a
    /// container declared as one is refused.
    #[test]
    fn a_wrapped_key_is_read_as_its_scheme_writes() {
        let load = |scheme, bytes| file_material(FileKind::WrappedKey, scheme, bytes);
        let raw = load(Some(WrapScheme::Aes256Kwp), vec![7; 40]).expect("loads");
        let ArtifactValue::WrappedKey(raw) = raw else {
            panic!("loaded as {}", raw.kind());
        };
        assert_eq!(raw.scheme(), WrapScheme::Aes256Kwp);
        assert_eq!(raw.data(), [7; 40]);
        let reason = load(Some(WrapScheme::Aes256Kwp), vec![7; 41]).unwrap_err();
        assert!(reason.contains("41 bytes"), "{reason}");
        assert!(load(None, vec![7; 40]).is_err());
    }

    /// A private key's label is all that is read of it, and DER passes.
    #[test]
    fn a_private_key_is_checked_by_its_label_only() {
        assert!(check_private_key_label(b"-----BEGIN EC PRIVATE KEY-----\n...").is_ok());
        assert!(check_private_key_label(b"-----BEGIN ENCRYPTED PRIVATE KEY-----").is_ok());
        assert!(check_private_key_label(&[0x30, 0x82, 0x01]).is_ok());
        assert!(check_private_key_label(b"-----BEGIN CERTIFICATE-----").is_err());
        let exported = b"Bag Attributes\n    localKeyID: 01\n-----BEGIN CERTIFICATE-----\n";
        assert!(check_private_key_label(exported).is_err());
        let exported = b"Bag Attributes\n-----BEGIN PRIVATE KEY-----\n";
        assert!(check_private_key_label(exported).is_ok());
        assert!(check_private_key_label(b"-----BEGIN PRIVATE KEY----- \r\nAAAA\r\n").is_ok());
    }

    #[test]
    fn a_refused_private_key_is_never_quoted() {
        for damaged in [
            "-----BEGIN PRIVATE KEY\nc2VjcmV0\n-----END PRIVATE KEY-----\n",
            "-----BEGIN PRIVATE KEY----\nc2VjcmV0\n-----END PRIVATE KEY-----\n",
            "-----BEGIN PRIVATE KEY\u{2013}\u{2013}\nc2VjcmV0\n-----END PRIVATE KEY-----\n",
            "-----BEGIN PRIVATE KEYc2VjcmV0-----END PRIVATE KEY-----\n",
            "-----BEGIN PRIVATE KEY-----c2VjcmV0-----END PRIVATE KEY-----\n",
            "-----BEGIN PRIVATE KEY",
        ] {
            let reason = check_private_key_label(damaged.as_bytes()).expect_err(damaged);
            assert!(reason.contains("is damaged"), "{damaged}: {reason}");
            assert!(!reason.contains("c2Vj"), "{reason}");
        }

        // A well-formed line with a label Rite does not know.
        let reason = check_private_key_label(b"-----BEGIN c2VjcmV0-----\n").expect_err("refused");
        assert_eq!(reason, "its PEM block is not labelled as a private key");
    }
}
