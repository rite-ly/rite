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

use rite_model::{ActionType, CertProfile};
use rite_runtime::{
    Action, ActionError, ArtifactValue, HandlerContext, Icon, Reporter, StepInfo, StepResult,
    parse_params, resolve_artifact_bytes, resolve_backend_key,
};
use rite_sdk::{Backend, CertificateDer, CertificateFingerprint, PublicKeyDer};
use x509_cert::der::{
    self, Decode, DecodePem, Encode,
    asn1::{BitString, ObjectIdentifier, OctetString},
    oid::AssociatedOid,
    referenced::OwnedToRef,
};
use x509_cert::{
    Certificate, TbsCertificate,
    builder::{Builder, CertificateBuilder, profile::BuilderProfile},
    ext::pkix::{
        AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages,
        SubjectAltName, SubjectKeyIdentifier,
    },
    name::Name,
    request::{CertReq, ExtensionReq},
    serial_number::SerialNumber,
    spki::SubjectPublicKeyInfoRef,
    time::Validity,
};

use rite_model::params::IssueCertificateParams;

use x509_cert::attr::AttributeTypeAndValue;
use x509_cert::der::oid::db::rfc4519::COMMON_NAME;
use x509_cert::der::oid::db::rfc5280::{ID_KP_CODE_SIGNING, ID_KP_SERVER_AUTH};
use x509_cert::der::oid::db::rfc5912::RSA_ENCRYPTION;
use x509_cert::der::{Any, asn1::Utf8StringRef};
use x509_cert::name::{RdnSequence, RelativeDistinguishedName};

use super::issuing_key::BackendIssuingKey;
use super::oids::{
    sig_profile_for_algorithm, verifiable_algorithm_names, verifiable_sign_algorithm,
};
use super::record;

/// Adapts a [`CertProfile`] to the `x509_cert` builder's profile interface,
/// carrying the run-specific values the extensions are derived from.
struct ProfileAdapter {
    profile: CertProfile,
    /// Depth constraint for `sub_ca`, ignored by every other profile.
    path_len: Option<u8>,
    subject: Name,
    issuer: Name,
    /// The issuer certificate's key identifier, which the issued certificate's
    /// `AuthorityKeyIdentifier` repeats. `None` without an issuer certificate,
    /// and the certificate then carries no `AuthorityKeyIdentifier`.
    issuer_key_id: Option<SubjectKeyIdentifier>,
    /// `SubjectAltName` carried over from the CSR's extensionRequest
    /// attribute, for profiles that honor it.
    san: Option<x509_cert::ext::Extension>,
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
        build_extensions(
            self.profile,
            self.path_len,
            spk,
            self.issuer_key_id.as_ref(),
            self.san.as_ref(),
        )
        .map_err(x509_cert::builder::Error::from)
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

        let validity_days = typed.validity_days;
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

        // The issuing key's public half and the identifier the certificate
        // names it by, both from the issuer certificate. Without one, the
        // CSR's own key stands in and no identifier is written: a self-signed
        // certificate has no issuer to name, and an `issuer_cn` gives no
        // certificate to take an identifier from. Read before the serial is
        // drawn, so a bad issuer certificate fails the step before it uses
        // ceremony entropy.
        let (issuer_spki, issuer_key_id) = match &issuer_cert_opt {
            Some(ic) => (
                ic.tbs_certificate().subject_public_key_info().clone(),
                Some(issuer_key_identifier(ic).map_err(ActionError::Failed)?),
            ),
            None => (csr.info.public_key.clone(), None),
        };

        // Draw the serial from the ceremony entropy source rather than an
        // unrecorded RNG, so it is auditable and re-derivable by `rite verify`.
        // `SerialNumber` wraps an unsigned ASN.1 INTEGER, so the raw bytes need
        // no sign fixup (no bit is spent on representation). Sixteen bytes give
        // 128 bits, the conventional CA serial size and well above the 64-bit
        // CA/Browser Forum floor. An all-zero draw (p = 2^-128) would yield
        // serial 0; negligible, so it is not guarded.
        let serial_bytes = reporter.draw("cert-serial", 16)?;
        let serial = SerialNumber::new(&serial_bytes)
            .map_err(|e| ActionError::Failed(format!("Failed to build serial number: {e}")))?;

        let validity = build_validity(validity_days)
            .map_err(|e| ActionError::Failed(format!("Failed to build validity period: {e}")))?;

        let (sign_algorithm, sig_alg, evidence_algorithm) =
            sig_profile_for_algorithm(key_algorithm).map_err(|e| {
                ActionError::Failed(format!("Failed to build signature algorithm: {e}"))
            })?;

        let issuing_key = BackendIssuingKey::new(issuer_spki, sig_alg);

        let profile_name = profile.to_string();
        let adapter = ProfileAdapter {
            profile,
            path_len: typed.path_len,
            subject: csr.info.subject.clone(),
            issuer: issuer_name,
            issuer_key_id,
            san: extract_san_from_csr(&csr),
        };

        let mut builder = CertificateBuilder::new(adapter, serial, validity, csr.info.public_key)
            .map_err(|e| {
            ActionError::Failed(format!("Failed to set up certificate builder: {e}"))
        })?;

        let tbs_der = builder
            .finalize(&issuing_key)
            .map_err(|e| ActionError::Failed(format!("TBSCertificate DER encoding failed: {e}")))?;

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
        // certificate does not read back. The step then fails.
        let (outputs, read_back_error) = match record::record(&cert_der) {
            Ok(outputs) => (outputs, None),
            Err(error) => (
                serde_json::json!({
                    "certificate_fingerprint": fingerprint,
                    "read_back_error": error,
                }),
                Some(error),
            ),
        };
        reporter.log(
            Icon::Info,
            format!("Certificate fingerprint: {fingerprint}"),
        )?;

        let mut inputs = serde_json::Map::new();
        inputs.insert("algorithm".to_string(), evidence_algorithm.into());
        inputs.insert("profile".to_string(), profile_name.into());
        inputs.insert("validity_days".to_string(), validity_days.into());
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

fn build_extensions(
    profile: CertProfile,
    path_len: Option<u8>,
    subject_spki: SubjectPublicKeyInfoRef<'_>,
    issuer_key_id: Option<&SubjectKeyIdentifier>,
    san_ext: Option<&x509_cert::ext::Extension>,
) -> Result<x509_cert::ext::Extensions, der::Error> {
    let mut exts: x509_cert::ext::Extensions = Vec::new();

    match profile {
        CertProfile::RootCa => {
            exts.push(build_basic_constraints(true, None)?);
            exts.push(build_key_usage(
                KeyUsages::KeyCertSign | KeyUsages::CRLSign | KeyUsages::DigitalSignature,
            )?);
        }
        CertProfile::SubCa => {
            exts.push(build_basic_constraints(true, Some(path_len.unwrap_or(0)))?);
            exts.push(build_key_usage(
                KeyUsages::KeyCertSign | KeyUsages::CRLSign | KeyUsages::DigitalSignature,
            )?);
        }
        CertProfile::TlsServer => {
            exts.push(build_basic_constraints(false, None)?);
            exts.push(build_key_usage(tls_server_key_usages(
                subject_spki.algorithm.oid,
            ))?);
            exts.push(build_eku(&[ID_KP_SERVER_AUTH])?);
            if let Some(ext) = san_ext {
                exts.push(ext.clone());
            }
        }
        CertProfile::CodeSigning => {
            exts.push(build_basic_constraints(false, None)?);
            exts.push(build_key_usage(KeyUsages::DigitalSignature.into())?);
            exts.push(build_eku(&[ID_KP_CODE_SIGNING])?);
        }
        // `CertProfile` is `#[non_exhaustive]`, so a crate downstream of the
        // one defining it cannot match exhaustively. A profile with no
        // extension set of its own gets the least privileged shape rather than
        // a guess: no CA rights, no extended key usage.
        CertProfile::EndEntity | _ => {
            exts.push(build_basic_constraints(false, None)?);
        }
    }

    // A certificate issued under an issuer certificate names it by the
    // identifier that certificate carries.
    if let Some(key_id) = issuer_key_id {
        exts.push(build_aki(key_id)?);
    }

    // Every profile names its subject's key. RFC 5280 section 4.2.1.2
    // requires the identifier on a CA certificate and asks for it on every
    // other, and tools that name a recipient or a signer by key identifier
    // find the certificate through it. It grants nothing. The CA/Browser
    // Forum profiles leave it off subscriber certificates (TLS Baseline
    // Requirements section 7.1.2.7.6, Code Signing section 7.1.2.3). They
    // apply to publicly trusted CAs, and a ceremony that issues leaf
    // certificates rarely runs one.
    exts.push(build_ski(subject_spki)?);

    Ok(exts)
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

/// What a TLS server certificate permits, given its subject's public key type.
///
/// RSA key transport is the only use of `keyEncipherment` in TLS, and only an
/// `rsaEncryption` key can perform it. The bit is outside what the other key
/// types allow: RFC 5480 section 3 and RFC 8410 section 9 leave it off their
/// lists, RFC 4055 section 1.2 limits an RSASSA-PSS key to signatures, and
/// RFC 9881 section 5 says MUST NOT. A type not named here gets the narrower set.
fn tls_server_key_usages(subject_key_type: ObjectIdentifier) -> der::flagset::FlagSet<KeyUsages> {
    if subject_key_type == RSA_ENCRYPTION {
        KeyUsages::DigitalSignature | KeyUsages::KeyEncipherment
    } else {
        KeyUsages::DigitalSignature.into()
    }
}

fn build_basic_constraints(
    ca: bool,
    path_len: Option<u8>,
) -> Result<x509_cert::ext::Extension, der::Error> {
    let bc = BasicConstraints {
        ca,
        path_len_constraint: path_len,
    };
    Ok(x509_cert::ext::Extension {
        extn_id: BasicConstraints::OID,
        critical: true,
        extn_value: OctetString::new(bc.to_der()?)?,
    })
}

fn build_key_usage(
    bits: der::flagset::FlagSet<KeyUsages>,
) -> Result<x509_cert::ext::Extension, der::Error> {
    let ku = KeyUsage(bits);
    Ok(x509_cert::ext::Extension {
        extn_id: KeyUsage::OID,
        critical: true,
        extn_value: OctetString::new(ku.to_der()?)?,
    })
}

fn build_eku(oids: &[ObjectIdentifier]) -> Result<x509_cert::ext::Extension, der::Error> {
    let eku = ExtendedKeyUsage(oids.to_vec());
    Ok(x509_cert::ext::Extension {
        extn_id: ExtendedKeyUsage::OID,
        critical: false,
        extn_value: OctetString::new(eku.to_der()?)?,
    })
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

/// Extract the `SubjectAltName` extension from a CSR's extensionRequest attribute (if present).
fn extract_san_from_csr(csr: &CertReq) -> Option<x509_cert::ext::Extension> {
    for attr in csr.info.attributes.iter() {
        if attr.oid != ExtensionReq::OID {
            continue;
        }
        for val in attr.values.iter() {
            if let Ok(exts) = val.decode_as::<x509_cert::ext::Extensions>() {
                for ext in exts {
                    if ext.extn_id == SubjectAltName::OID {
                        return Some(ext);
                    }
                }
            }
        }
    }
    None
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

fn build_validity(validity_days: u32) -> Result<Validity, der::Error> {
    let duration = std::time::Duration::from_secs(u64::from(validity_days).saturating_mul(86_400));
    Validity::from_now(duration)
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_cert::der::oid::db::rfc5912::ID_RSASSA_PSS;

    /// `generate_key` cannot produce this key type, so only a CSR from outside
    /// can bring one here. It is RSA and still may not transport keys.
    #[test]
    fn an_rsa_pss_subject_is_not_given_key_encipherment() {
        assert!(!tls_server_key_usages(ID_RSASSA_PSS).contains(KeyUsages::KeyEncipherment));
        assert!(tls_server_key_usages(RSA_ENCRYPTION).contains(KeyUsages::KeyEncipherment));
    }
}
