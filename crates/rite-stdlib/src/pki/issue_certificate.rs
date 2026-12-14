//! Issue an X.509 certificate from a PKCS#10 CSR.
//!
//! Assembles a `TbsCertificate` from the CSR plus a chosen profile,
//! signs it via the backend's `SignBackend`, and produces a DER-encoded
//! X.509 certificate.
//!
//! # Design
//!
//! Certificate construction goes through `x509_cert`'s `CertificateBuilder`,
//! using its external-signature path (`finalize` to obtain the TBS bytes,
//! `assemble` to attach the signature). The backend only provides raw
//! signature bytes via `SignBackend::sign`; no private key material enters
//! this process. This means the action works with any backend implementing
//! `SignBackend` (software, PKCS#11, `YubiKey`) without per-backend
//! cert-building code.

use rite_model::ActionType;
use rite_runtime::{
    Action, ActionError, ArtifactValue, HandlerContext, Icon, Reporter, StepInfo, StepResult,
    parse_params, resolve_artifact_bytes, resolve_backend_key,
};
use rite_sdk::{Backend, CertificateDer, CertificateFingerprint, PublicKeyDer, SignAlgorithm};
use x509_cert::der::{
    self, Decode, DecodePem, Encode,
    asn1::{BitString, ObjectIdentifier, OctetString},
    oid::AssociatedOid,
    referenced::OwnedToRef,
};
use x509_cert::{
    Certificate, TbsCertificate, Version,
    builder::{Builder, CertificateBuilder, profile::BuilderProfile},
    ext::pkix::{AuthorityKeyIdentifier, BasicConstraints, KeyUsage, SubjectKeyIdentifier},
    name::Name,
    request::CertReq,
    serial_number::SerialNumber,
    spki::SubjectPublicKeyInfoRef,
};

use rite_model::params::{
    CertificateExtensions, DEFAULT_VALIDITY_DAYS, Issuance, IssueCertificateParams, Issuer,
    IssuerCertificate, KeyType, Signing,
};

use x509_cert::attr::AttributeTypeAndValue;
use x509_cert::der::oid::db::rfc4519::COMMON_NAME;
use x509_cert::der::oid::db::rfc5912::{
    ID_EC_PUBLIC_KEY, RSA_ENCRYPTION, SECP_256_R_1, SECP_384_R_1, SECP_521_R_1,
};
use x509_cert::der::oid::db::rfc8410::ID_ED_25519;
use x509_cert::der::{Any, asn1::Utf8StringRef};
use x509_cert::name::{RdnSequence, RelativeDistinguishedName};

use super::extensions;
use super::issuing_key::BackendIssuingKey;
use super::oids::{
    sig_profile_for_algorithm, verifiable_algorithm_names, verifiable_sign_algorithm,
};
use super::record;
use super::validity;

/// Adapts a [`CertProfile`] to the `x509_cert` builder's profile interface,
/// carrying the run-specific values the extensions are derived from.
struct ProfileAdapter {
    /// The extensions the profile and the step give, encoded.
    extensions: Vec<x509_cert::ext::Extension>,
    subject: Name,
    issuer: Name,
    /// The issuer certificate's key identifier, which the issued certificate's
    /// `AuthorityKeyIdentifier` repeats. `None` without an issuer certificate,
    /// and the certificate then carries no `AuthorityKeyIdentifier`.
    issuer_key_id: Option<SubjectKeyIdentifier>,
}

impl BuilderProfile for ProfileAdapter {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.issuer.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        spk: SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: SubjectPublicKeyInfoRef<'_>,
        _tbs: &TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<x509_cert::ext::Extension>> {
        let mut extensions = self.extensions.clone();
        key_identifiers(&mut extensions, spk, self.issuer_key_id.as_ref())
            .map_err(x509_cert::builder::Error::from)?;
        Ok(extensions)
    }
}

/// Issue an X.509 certificate from a PKCS#10 CSR.
pub struct IssueCertificateAction;

impl Action for IssueCertificateAction {
    fn action_type(&self) -> ActionType {
        ActionType::IssueCertificate
    }

    #[allow(clippy::too_many_lines)]
    fn execute(
        &self,
        step: &StepInfo,
        ctx: &HandlerContext,
        params: &serde_json::Value,
        reporter: &mut Reporter<'_>,
        backend: Option<&mut dyn Backend>,
    ) -> Result<StepResult, ActionError> {
        let typed: IssueCertificateParams = parse_params(params)?;

        let profile = typed.profile;

        let signing_key_ref = step.required_named_input("signing_key", "issue_certificate")?;
        let csr_ref = step.required_named_input("csr", "issue_certificate")?;
        let issuer_cert_ref = step.named_input("issuer_cert");
        if issuer_cert_ref.is_some() && typed.issuer_cn.is_some() {
            return Err(ActionError::Failed(
                "issue_certificate takes the issuer name from issuer_cert or from issuer_cn, \
                 not both"
                    .to_string(),
            ));
        }

        let signing_key_id = signing_key_ref.artifact_id();
        let signing_key = resolve_backend_key(ctx.artifacts, &signing_key_id).map_err(|e| {
            ActionError::Failed(format!(
                "signing_key '{}' must be a BackendKey: {e}",
                signing_key_ref.display_name()
            ))
        })?;
        let key_algorithm = signing_key.algorithm;

        let csr_id = csr_ref.artifact_id();
        let csr_bytes = resolve_artifact_bytes(ctx.artifacts, &csr_id, csr_ref.property())
            .map_err(|e| {
                ActionError::Failed(format!(
                    "csr '{}' could not be resolved: {e}",
                    csr_ref.display_name()
                ))
            })?;

        let csr = parse_csr(csr_bytes)
            .map_err(|e| ActionError::Failed(format!("Failed to parse CSR: {e}")))?;

        reporter.log(Icon::Info, "Parsed CSR successfully")?;
        reporter.log(Icon::Info, format!("Subject: {}", csr.info.subject))?;

        verify_csr_signature(&csr).map_err(ActionError::Failed)?;
        reporter.log(Icon::Checkmark, "CSR signature verified")?;

        let issuer_cert_opt = if let Some(issuer_ref) = issuer_cert_ref {
            let issuer_id = issuer_ref.artifact_id();
            let issuer_der = crate::signatures::resolve_certificate(
                ctx.artifacts,
                &issuer_id,
                issuer_ref.property(),
            )
            .map_err(|e| {
                ActionError::Failed(format!(
                    "issuer_cert '{}' could not be resolved: {e}",
                    issuer_ref.display_name()
                ))
            })?;
            let issuer_cert = Certificate::from_der(issuer_der.as_bytes())
                .map_err(|e| ActionError::Failed(format!("Failed to parse issuer cert: {e}")))?;
            Some(issuer_cert)
        } else {
            None
        };

        let issuer_name: Name = if let Some(ref ic) = issuer_cert_opt {
            ic.tbs_certificate().subject().clone()
        } else if let Some(cn) = typed.issuer_cn.as_deref() {
            if cn.is_empty() {
                return Err(ActionError::Failed(
                    "issuer_cn must not be empty".to_string(),
                ));
            }
            common_name_only(cn)
                .map_err(|e| ActionError::Failed(format!("Invalid issuer CN '{cn}': {e}")))?
        } else {
            // Self-signed issuance: the issuer is the CSR subject, so the
            // certificate chains to itself (RFC 5280 self-issued).
            csr.info.subject.clone()
        };

        let issuer = match &issuer_cert_opt {
            Some(ic) => Issuer::Certificate(Some(issuer_facts(ic).map_err(ActionError::Failed)?)),
            None if typed.issuer_cn.is_some() => Issuer::Named,
            None => Issuer::SelfSigned,
        };
        // The issuing key's public half and the identifier the certificate
        // names it by, both from the issuer certificate. Without one, the
        // CSR's own key stands in. A self-signed certificate names that key
        // as its issuer. An `issuer_cn` gives no certificate to take an
        // identifier from, and an issuer may choose its identifier freely
        // (TLS BR 7.1.2.11.4), so none is written rather than a guess that
        // would break path building. Read before the serial is drawn, so a
        // bad issuer certificate fails the step before it uses ceremony
        // entropy.
        let (issuer_spki, issuer_key_id) = match (&issuer_cert_opt, issuer) {
            (Some(ic), _) => (
                ic.tbs_certificate().subject_public_key_info().clone(),
                Some(issuer_key_identifier(ic).map_err(ActionError::Failed)?),
            ),
            (None, Issuer::SelfSigned) => (
                csr.info.public_key.clone(),
                Some(
                    SubjectKeyIdentifier::try_from(csr.info.public_key.owned_to_ref()).map_err(
                        |e| ActionError::Failed(format!("The CSR's key has no identifier: {e}")),
                    )?,
                ),
            ),
            (None, _) => (csr.info.public_key.clone(), None),
        };
        // The issuer's public half, which signing_key must match before
        // signing and the signature must verify against after. An
        // `issuer_cn` names no key.
        let issuer_public = if issuer == Issuer::Named {
            None
        } else {
            let public = issuer_spki
                .to_der()
                .ok()
                .and_then(|der| PublicKeyDer::new(der).ok());
            if public.is_none() {
                reporter.log(
                    Icon::Warning,
                    "The issuer's key is in a form Rite does not read, such as a compressed \
                     EC point, so signing_key is not checked against it",
                )?;
            }
            public
        };
        if let Some(issuer_public) = &issuer_public {
            check_signing_key(&signing_key, issuer_public, issuer_cert_opt.is_some())?;
        }

        // Checked before the serial is drawn, like the issuer certificate.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| ActionError::Failed(format!("The system clock is before 1970: {e}")))?
            .as_secs();
        let issuer_not_after = issuer_cert_opt.as_ref().map(|ic| {
            ic.tbs_certificate()
                .validity()
                .not_after
                .to_unix_duration()
                .as_secs()
        });
        let (not_before, not_after) =
            validity::bounds(&typed, now, issuer_not_after).map_err(ActionError::Failed)?;
        let validity = validity::validity(not_before, not_after)
            .map_err(|e| ActionError::Failed(format!("Failed to build validity period: {e}")))?;

        // The extensions, checked before the serial is drawn like the
        // issuer certificate and the validity.
        let written = CertificateExtensions::of_profile(
            profile,
            transports_keys(csr.info.public_key.algorithm.oid),
        )
        .with(&typed.extensions);
        let issuance = Issuance {
            extensions: &written,
            issuer,
            period: Some(not_after.saturating_sub(not_before).saturating_add(1)),
            signing: Some(Signing {
                subject_key: key_type(&csr.info.public_key),
                issuer_key: key_type(&issuer_spki),
                subject_attributes: csr
                    .info
                    .subject
                    .iter()
                    .map(|attribute| attribute.oid.to_string())
                    .collect(),
                not_before,
                now,
            }),
        };
        let subject_is_empty = extensions::is_empty_name(&csr.info.subject);
        let mut problems = written.problems();
        problems.extend(profile.problems(&issuance));
        if subject_is_empty && written.subject_alt_name.is_none() {
            problems.push(
                "the CSR's subject is empty, and a certificate with no subject needs \
                 'subject_alt_name' to name it (RFC 5280 section 4.2.1.6)"
                    .to_string(),
            );
        }
        if !problems.is_empty() {
            return Err(ActionError::Failed(format!(
                "The certificate breaks its profile, {profile}: {}",
                problems.join("; ")
            )));
        }
        let requested = extensions::requested_extensions(&csr);
        let encoded_extensions = extensions::encode(&written, &requested, subject_is_empty)
            .map_err(ActionError::Failed)?;

        // Draw the serial from the ceremony entropy source rather than an
        // unrecorded RNG, so it is auditable and re-derivable by `rite verify`.
        // `SerialNumber` wraps an unsigned ASN.1 INTEGER, so the raw bytes need
        // no sign fixup (no bit is spent on representation). Sixteen bytes give
        // 128 bits, the conventional CA serial size and well above the 64-bit
        // CA/Browser Forum floor. An all-zero draw (p = 2^-128) would yield
        // serial 0; negligible, so it is not guarded.
        let serial_bytes = reporter.draw(rite_model::CERT_SERIAL_PURPOSE, 16)?;
        let serial = SerialNumber::new(&serial_bytes)
            .map_err(|e| ActionError::Failed(format!("Failed to build serial number: {e}")))?;

        let (sign_algorithm, sig_alg, evidence_algorithm) =
            sig_profile_for_algorithm(key_algorithm).map_err(|e| {
                ActionError::Failed(format!("Failed to build signature algorithm: {e}"))
            })?;

        let issuing_key = BackendIssuingKey::new(issuer_spki, sig_alg);

        let profile_name = profile.to_string();
        let adapter = ProfileAdapter {
            extensions: encoded_extensions,
            subject: csr.info.subject.clone(),
            issuer: issuer_name,
            issuer_key_id,
        };

        let mut builder = CertificateBuilder::new(adapter, serial, validity, csr.info.public_key)
            .map_err(|e| {
            ActionError::Failed(format!("Failed to set up certificate builder: {e}"))
        })?;

        let tbs_der = builder
            .finalize(&issuing_key)
            .map_err(|e| ActionError::Failed(format!("TBSCertificate DER encoding failed: {e}")))?;

        // Compared with the whole set the certificate carries, key
        // identifiers included.
        let tbs = x509_cert::TbsCertificate::from_der(&tbs_der)
            .map_err(|e| ActionError::Failed(format!("TBSCertificate does not decode: {e}")))?;
        let carried = tbs.extensions().map(Vec::as_slice).unwrap_or_default();
        let dropped: Vec<String> = extensions::not_carried(&requested, carried)
            .into_iter()
            .map(record::extension_name)
            .collect();
        if !dropped.is_empty() {
            reporter.log(
                Icon::Warning,
                format!(
                    "The CSR requests extensions the certificate does not carry as \
                     requested: {}",
                    dropped.join(", ")
                ),
            )?;
        }

        reporter.log(Icon::Spinner, "Signing TBSCertificate...")?;

        let backend = backend.ok_or_else(|| {
            ActionError::Failed(
                "Backend required for certificate signing (use MockBackend for dry-run)"
                    .to_string(),
            )
        })?;

        let sign_backend = crate::backend::sign_backend(
            backend,
            &signing_key,
            &signing_key_ref.display_name(),
            reporter,
        )?;

        let signature_bytes = sign_backend.sign(signing_key.key_id, &tbs_der, sign_algorithm)?;
        let signature_error = issuer_public.as_ref().and_then(|key| {
            check_signature(
                key,
                &tbs_der,
                &signature_bytes,
                sign_algorithm,
                issuer_cert_opt.is_some(),
            )
            .err()
        });

        let signature = BitString::from_bytes(&signature_bytes).map_err(|e| {
            ActionError::Failed(format!("Failed to encode signature as BitString: {e}"))
        })?;

        let cert = builder
            .assemble(signature, &issuing_key)
            .map_err(|e| ActionError::Failed(format!("Certificate assembly failed: {e}")))?;

        let cert_der = cert
            .to_der()
            .map_err(|e| ActionError::Failed(format!("Certificate DER encoding failed: {e}")))?;

        reporter.log(Icon::Checkmark, "Certificate signed")?;

        let fingerprint = CertificateFingerprint::of_der(&cert_der).to_string();
        // The key has signed, so the operation is recorded even when the
        // certificate does not read back or its signature does not verify.
        // The step then fails.
        let (mut outputs, read_back_error) = match record::record(&cert_der) {
            Ok(outputs) => (outputs, None),
            Err(error) => (
                serde_json::json!({
                    "certificate_fingerprint": fingerprint,
                    "read_back_error": error,
                }),
                Some(error),
            ),
        };
        if let (Some(error), Some(fields)) = (&signature_error, outputs.as_object_mut()) {
            fields.insert("signature_error".to_string(), error.as_str().into());
        }
        reporter.log(
            Icon::Info,
            format!("Certificate fingerprint: {fingerprint}"),
        )?;

        let mut inputs = serde_json::Map::new();
        inputs.insert("algorithm".to_string(), evidence_algorithm.into());
        inputs.insert("profile".to_string(), profile_name.into());
        inputs.insert("standard".to_string(), profile.standard().into());
        // The validity as the step gave it. The record holds the dates.
        if let Some(time) = typed.not_before {
            inputs.insert("not_before".to_string(), time.to_string().into());
        }
        if let Some(time) = typed.not_after {
            inputs.insert("not_after".to_string(), time.to_string().into());
        } else {
            let days = typed.validity_days.unwrap_or(DEFAULT_VALIDITY_DAYS);
            inputs.insert("validity_days".to_string(), days.into());
        }
        if typed.outlive_issuer {
            inputs.insert("outlive_issuer".to_string(), true.into());
        }
        if typed.extensions != CertificateExtensions::default() {
            inputs.insert(
                "extensions".to_string(),
                serde_json::to_value(&typed.extensions).map_err(|e| {
                    ActionError::Failed(format!("The step's extensions do not record: {e}"))
                })?,
            );
        }
        if !dropped.is_empty() {
            inputs.insert("csr_extensions_dropped".to_string(), dropped.into());
        }
        inputs.insert(
            "signing_key".to_string(),
            signing_key_ref.display_name().into(),
        );
        inputs.insert("csr".to_string(), csr_ref.display_name().into());
        if let Some(issuer_ref) = issuer_cert_ref {
            inputs.insert("issuer_cert".to_string(), issuer_ref.display_name().into());
        } else if let Some(cn) = &typed.issuer_cn {
            inputs.insert("issuer_cn".to_string(), cn.as_str().into());
        }
        reporter.backend_operation(
            "issue_certificate",
            inputs.into(),
            outputs,
            Some(fingerprint),
        )?;
        if let Some(error) = signature_error {
            return Err(ActionError::Failed(format!(
                "The issued certificate is refused: {error}"
            )));
        }
        if let Some(error) = read_back_error {
            return Err(ActionError::Failed(format!(
                "Issued certificate cannot be read back: {error}"
            )));
        }

        let artifact = ArtifactValue::Certificate(CertificateDer::new(cert_der).map_err(|e| {
            ActionError::Failed(format!("Issued certificate does not parse back: {e}"))
        })?);
        let message = "X.509 certificate issued from CSR".to_string();

        if let Some(produces) = &step.produces {
            reporter.log(
                Icon::Info,
                format!("Certificate stored as artifact '{produces}'"),
            )?;
            Ok(StepResult::completed_with_artifact(
                message,
                produces.clone(),
                artifact,
            ))
        } else {
            Ok(StepResult::completed(message))
        }
    }
}

/// Add the subject's key identifier, and the issuer's when the certificate
/// names an issuer certificate, after the other extensions.
fn key_identifiers(
    extensions: &mut Vec<x509_cert::ext::Extension>,
    subject_spki: SubjectPublicKeyInfoRef<'_>,
    issuer_key_id: Option<&SubjectKeyIdentifier>,
) -> Result<(), der::Error> {
    // A certificate issued under an issuer certificate names it by the
    // identifier that certificate carries.
    if let Some(key_id) = issuer_key_id {
        extensions.push(build_aki(key_id)?);
    }

    // Every profile names its subject's key. RFC 5280 section 4.2.1.2
    // requires the identifier on a CA certificate and asks for it on every
    // other, and tools that name a recipient or a signer by key identifier
    // find the certificate through it. It grants nothing. The CA/Browser
    // Forum profiles leave it off subscriber certificates (TLS Baseline
    // Requirements section 7.1.2.7.6, Code Signing section 7.1.2.3). They
    // apply to publicly trusted CAs, and a ceremony that issues leaf
    // certificates rarely runs one.
    extensions.push(build_ski(subject_spki)?);
    Ok(())
}

/// A name with one attribute, the common name `cn`.
///
/// Built from its parts rather than parsed from `CN=...`: a comma or a plus
/// sign in `cn` is part of the name, not the start of another attribute.
fn common_name_only(cn: &str) -> Result<Name, der::Error> {
    let common_name = AttributeTypeAndValue {
        oid: COMMON_NAME,
        value: Any::encode_from(&Utf8StringRef::new(cn)?)?,
    };
    let mut rdns = RdnSequence::default();
    rdns.push(RelativeDistinguishedName::try_from(vec![common_name])?);
    // `Name` is built only by parsing, from a string or from DER.
    Name::from_der(&rdns.to_der()?)
}

/// Whether a subject key of type `key_type` can transport keys with RSA,
/// which only an `rsaEncryption` key can. RFC 4055 section 1.2 limits an
/// RSASSA-PSS key to signatures.
fn transports_keys(key_type: ObjectIdentifier) -> bool {
    key_type == RSA_ENCRYPTION
}

fn build_ski(spki: SubjectPublicKeyInfoRef<'_>) -> Result<x509_cert::ext::Extension, der::Error> {
    // RFC 5280 Section 4.2.1.2 method-1 derivation, provided by `x509_cert`.
    let subject_key_id = SubjectKeyIdentifier::try_from(spki)?;
    Ok(x509_cert::ext::Extension {
        extn_id: SubjectKeyIdentifier::OID,
        critical: false,
        extn_value: OctetString::new(subject_key_id.to_der()?)?,
    })
}

/// The identifier a certificate issued by `issuer` names it by: the issuer's
/// own `SubjectKeyIdentifier`, whatever method made it, since RFC 5280 section
/// 4.2.1.2 requires the two to match. An issuer certificate without one gets
/// the method-1 identifier of its key, which most issuers write.
fn issuer_key_identifier(issuer: &Certificate) -> Result<SubjectKeyIdentifier, String> {
    let tbs = issuer.tbs_certificate();
    match tbs.get_extension::<SubjectKeyIdentifier>() {
        Ok(Some((_critical, key_id))) => Ok(key_id),
        Ok(None) => SubjectKeyIdentifier::try_from(tbs.subject_public_key_info().owned_to_ref())
            .map_err(|e| {
                format!(
                    "issuer_cert has no subjectKeyIdentifier, and none derives from its key: {e}"
                )
            }),
        Err(e) => Err(format!(
            "issuer_cert's subjectKeyIdentifier is malformed or repeated: {e}"
        )),
    }
}

/// Refuse a `signing_key` other than `issuer_public`, the key the certificate
/// names as its issuer: the issuer certificate's key, or the CSR's for a
/// self-signed certificate. A certificate signed by another key would not
/// verify.
///
/// A backend that does not export the public half leaves only the
/// algorithms to compare. The keys themselves are compared by
/// [`check_signature`], after the key signs.
fn check_signing_key(
    signing_key: &rite_runtime::BackendKeyMeta<'_>,
    issuer_public: &PublicKeyDer,
    from_issuer_cert: bool,
) -> Result<(), ActionError> {
    let same = match signing_key.public_key {
        Some(signing_public) => issuer_public == signing_public,
        None => issuer_public
            .algorithm()
            .is_ok_and(|algorithm| algorithm == signing_key.algorithm),
    };
    if same {
        return Ok(());
    }
    Err(ActionError::Failed(not_the_issuers_key(from_issuer_cert)))
}

/// Why a certificate signed by `signing_key` would not verify: the key is not
/// the issuer certificate's, or not the CSR's for a self-signed certificate.
fn not_the_issuers_key(from_issuer_cert: bool) -> String {
    if from_issuer_cert {
        "signing_key is not the key of the issuer certificate, so the certificate would \
         not verify against it. Read the issuer certificate's own key as signing_key"
            .to_string()
    } else {
        "signing_key is not the CSR's key, and a self-signed certificate is signed by its \
         own key. Read the key the CSR was made from, or give reads.issuer_cert for a \
         certificate issued by another key"
            .to_string()
    }
}

/// Check that `signature` over `tbs` verifies against the issuer's `key`. A
/// signature that does not verify means `signing_key` is not the key the
/// issuer certificate, or the CSR of a self-signed certificate, names.
fn check_signature(
    key: &PublicKeyDer,
    tbs: &[u8],
    signature: &[u8],
    algorithm: SignAlgorithm,
    from_issuer_cert: bool,
) -> Result<(), String> {
    match crate::signatures::verify(key, tbs, signature, algorithm) {
        Ok(true) => Ok(()),
        Ok(false) => Err(format!(
            "its signature does not verify against the issuer's key. {}",
            not_the_issuers_key(from_issuer_cert)
        )),
        Err(e) => Err(format!(
            "its signature could not be checked against the issuer's key: {e}"
        )),
    }
}

/// A public key's type, as the profiles' rules ask: RSA with its modulus
/// length, or ECDSA with its curve.
fn key_type(spki: &x509_cert::spki::SubjectPublicKeyInfoOwned) -> KeyType {
    let describe = || format!("a key of type {}", spki.algorithm.oid);
    match spki.algorithm.oid {
        RSA_ENCRYPTION => spki
            .to_der()
            .ok()
            .and_then(|der| PublicKeyDer::new(der).ok())
            .and_then(|key| key.rsa_modulus_bits())
            .map_or_else(|| KeyType::Other(describe()), |bits| KeyType::Rsa { bits }),
        ID_EC_PUBLIC_KEY => match spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|parameters| parameters.decode_as::<ObjectIdentifier>().ok())
        {
            Some(SECP_256_R_1) => KeyType::EcdsaP256,
            Some(SECP_384_R_1) => KeyType::EcdsaP384,
            Some(SECP_521_R_1) => KeyType::EcdsaP521,
            Some(curve) => KeyType::Other(format!("ECDSA on curve {curve}")),
            None => KeyType::Other(describe()),
        },
        ID_ED_25519 => KeyType::Other("Ed25519".to_string()),
        _ => KeyType::Other(describe()),
    }
}

/// What `issuer` says about the certificates it may sign.
///
/// A v1 or v2 certificate has no extensions to say it is a CA. RFC 5280
/// section 6.1.4 (k) leaves that to knowledge from outside the certificate,
/// and a ceremony that reads it as its issuer gives that knowledge. A v3
/// certificate must say so in basicConstraints.
fn issuer_facts(issuer: &Certificate) -> Result<IssuerCertificate, String> {
    let tbs = issuer.tbs_certificate();
    let ca = tbs.version() != Version::V3
        || tbs
            .get_extension::<BasicConstraints>()
            .map_err(|e| format!("issuer_cert's basicConstraints is malformed or repeated: {e}"))?
            .is_some_and(|(_, bc)| bc.ca);
    let key_cert_sign = tbs
        .get_extension::<KeyUsage>()
        .map_err(|e| format!("issuer_cert's keyUsage is malformed or repeated: {e}"))?
        .is_none_or(|(_, ku)| ku.key_cert_sign());
    Ok(IssuerCertificate { ca, key_cert_sign })
}

fn build_aki(
    issuer_key_id: &SubjectKeyIdentifier,
) -> Result<x509_cert::ext::Extension, der::Error> {
    // Key-identifier-only AKI (RFC 5280 Section 4.2.1.1).
    let authority_key_id = AuthorityKeyIdentifier {
        key_identifier: Some(issuer_key_id.0.clone()),
        ..AuthorityKeyIdentifier::default()
    };
    Ok(x509_cert::ext::Extension {
        extn_id: AuthorityKeyIdentifier::OID,
        critical: false,
        extn_value: OctetString::new(authority_key_id.to_der()?)?,
    })
}

/// Verify the CSR's self-signature.
///
/// Proof of possession: the requester holds the private key matching the public
/// key inside the request. The algorithm is named by the CSR itself, so it is
/// resolved against the allowlist first and passed to the verifier explicitly.
/// Letting the verifier infer a scheme from the key would accept a request that
/// claims one algorithm and carries a key for another.
fn verify_csr_signature(csr: &CertReq) -> Result<(), String> {
    let oid = csr.algorithm.oid;
    let algorithm = verifiable_sign_algorithm(oid).ok_or_else(|| {
        format!(
            "CSR signature algorithm {oid} is not supported for verification. \
             Supported algorithms are {}.",
            verifiable_algorithm_names()
        )
    })?;

    let spki_der = csr
        .info
        .public_key
        .to_der()
        .map_err(|e| format!("Failed to encode public key: {e}"))?;
    let key = PublicKeyDer::new(spki_der)
        .map_err(|e| format!("CSR does not carry a usable public key: {e}"))?;
    let info_der = csr
        .info
        .to_der()
        .map_err(|e| format!("Failed to encode CertReqInfo: {e}"))?;

    match crate::signatures::verify(&key, &info_der, csr.signature.raw_bytes(), algorithm) {
        Ok(true) => Ok(()),
        Ok(false) => Err(format!(
            "CSR self-signature verification failed: {algorithm} signature does not match"
        )),
        Err(e) => Err(format!("Failed to verify CSR self-signature: {e}")),
    }
}

fn parse_csr(bytes: &[u8]) -> Result<CertReq, der::Error> {
    if bytes.starts_with(b"-----") {
        let pem_str =
            std::str::from_utf8(bytes).map_err(|_| der::Error::from(der::ErrorKind::Failed))?;
        CertReq::from_pem(pem_str)
    } else {
        CertReq::from_der(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_cert::der::oid::db::rfc5912::ID_RSASSA_PSS;

    /// `generate_key` cannot produce this key type, so only a CSR from outside
    /// can bring one here. It is RSA and still may not transport keys.
    #[test]
    fn an_rsa_pss_subject_is_not_given_key_encipherment() {
        assert!(!transports_keys(ID_RSASSA_PSS));
        assert!(transports_keys(RSA_ENCRYPTION));
    }
}
