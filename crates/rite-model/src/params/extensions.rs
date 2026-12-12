//! The extensions `issue_certificate` writes, by name.
//!
//! A profile fills in the extensions its standard fixes. A step's
//! `extensions` block states the rest, and an entry it gives replaces the
//! profile's entry of the same name. Each extension has the criticality RFC
//! 5280 gives it; only `name_constraints` lets a step choose.
//!
//! These are the values as a ceremony writes them. The action encodes them,
//! and adds the key identifiers, which derive from the keys.

use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::CertProfile;

/// The extensions of a certificate, each absent until a profile or the step
/// gives it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct CertificateExtensions {
    /// basicConstraints, critical: whether the subject is a CA, and how many
    /// CA certificates may follow it in a chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub basic_constraints: Option<BasicConstraints>,
    /// keyUsage, critical: what the subject key may do.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1))]
    pub key_usage: Option<Vec<KeyUsageBit>>,
    /// extKeyUsage, not critical: the purposes the certificate serves, by
    /// name (`server_auth`, `client_auth`, `code_signing`,
    /// `email_protection`, `time_stamping`, `ocsp_signing`) or by OID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1))]
    pub extended_key_usage: Option<Vec<KeyPurpose>>,
    /// certificatePolicies, not critical: the policies the certificate is
    /// issued under.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1))]
    pub certificate_policies: Option<Vec<CertificatePolicy>>,
    /// cRLDistributionPoints, not critical: where the issuer's CRL is
    /// published, one distribution point per URI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1))]
    pub crl_distribution_points: Option<Vec<Uri>>,
    /// authorityInfoAccess, not critical: where the issuer's certificate and
    /// its OCSP responder are.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_info_access: Option<AuthorityInfoAccess>,
    /// nameConstraints: the names the certificates below this CA may hold.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_constraints: Option<NameConstraints>,
    /// subjectAltName: the subject's other names, or `from_csr` to copy the
    /// ones the CSR requests. Critical when the subject is empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_alt_name: Option<SubjectAltName>,
    /// id-pkix-ocsp-nocheck, not critical: an OCSP responder's certificate is
    /// not itself checked for revocation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ocsp_no_check: Option<bool>,
}

impl CertificateExtensions {
    /// The extensions `profile` writes, for a subject whose key does or does
    /// not transport keys with RSA.
    #[must_use]
    pub fn of_profile(profile: CertProfile, rsa_key_transport: bool) -> Self {
        let leaf = Some(BasicConstraints {
            ca: false,
            path_len: None,
        });
        // A CA key signs certificates and CRLs. One that also signs OCSP
        // responses asks for digital_signature in the step.
        let ca_usages = Some(vec![KeyUsageBit::KeyCertSign, KeyUsageBit::CrlSign]);
        match profile {
            // TLS BR 7.1.2.1 asks the same of a root: no path length (NOT
            // RECOMMENDED), no extended key usage (MUST NOT).
            CertProfile::RootCa | CertProfile::CabfTlsRoot => Self {
                basic_constraints: Some(BasicConstraints {
                    ca: true,
                    path_len: None,
                }),
                key_usage: ca_usages,
                ..Self::default()
            },
            CertProfile::SubCa => Self {
                basic_constraints: Some(BasicConstraints {
                    ca: true,
                    path_len: Some(0),
                }),
                key_usage: ca_usages,
                ..Self::default()
            },
            CertProfile::TlsServer => Self {
                basic_constraints: leaf,
                // RSA key transport is the only use of `keyEncipherment` in
                // TLS, and only an `rsaEncryption` key can perform it. RFC
                // 5480 section 3 and RFC 8410 section 9 leave it off the other
                // key types' lists, and RFC 9881 section 5 says MUST NOT.
                key_usage: Some(if rsa_key_transport {
                    vec![KeyUsageBit::DigitalSignature, KeyUsageBit::KeyEncipherment]
                } else {
                    vec![KeyUsageBit::DigitalSignature]
                }),
                extended_key_usage: Some(vec![KeyPurpose::ServerAuth]),
                subject_alt_name: Some(SubjectAltName::Source(SanSource::FromCsr)),
                ..Self::default()
            },
            CertProfile::CodeSigning => Self {
                basic_constraints: leaf,
                key_usage: Some(vec![KeyUsageBit::DigitalSignature]),
                extended_key_usage: Some(vec![KeyPurpose::CodeSigning]),
                ..Self::default()
            },
            CertProfile::EndEntity => Self {
                basic_constraints: leaf,
                ..Self::default()
            },
            // TLS BR 7.1.2.6: serverAuth (MUST). The policies and the CRL
            // location are the CA's own, so the step gives them.
            CertProfile::CabfTlsSubCa => Self {
                basic_constraints: Some(BasicConstraints {
                    ca: true,
                    path_len: Some(0),
                }),
                key_usage: ca_usages,
                extended_key_usage: Some(vec![KeyPurpose::ServerAuth]),
                ..Self::default()
            },
        }
    }

    /// These extensions with each entry `step` gives in place of this one.
    #[must_use]
    pub fn with(self, step: &Self) -> Self {
        Self {
            basic_constraints: step.basic_constraints.or(self.basic_constraints),
            key_usage: step.key_usage.clone().or(self.key_usage),
            extended_key_usage: step.extended_key_usage.clone().or(self.extended_key_usage),
            certificate_policies: step
                .certificate_policies
                .clone()
                .or(self.certificate_policies),
            crl_distribution_points: step
                .crl_distribution_points
                .clone()
                .or(self.crl_distribution_points),
            authority_info_access: step
                .authority_info_access
                .clone()
                .or(self.authority_info_access),
            name_constraints: step.name_constraints.clone().or(self.name_constraints),
            subject_alt_name: step.subject_alt_name.clone().or(self.subject_alt_name),
            ocsp_no_check: step.ocsp_no_check.or(self.ocsp_no_check),
        }
    }

    /// What RFC 5280 forbids in these extensions, whatever the profile, each
    /// naming the entry it is about.
    ///
    /// Each rule here reads one entry, and holds of what is known of it: at
    /// `rite check` a value that is an expression is left out, and must not
    /// make an entry look empty. A rule that would, or that reads several
    /// entries, is in [`CertProfile::problems`].
    #[must_use]
    pub fn problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if let Some(BasicConstraints {
            ca: false,
            path_len: Some(_),
        }) = self.basic_constraints
        {
            problems.push(
                "'basic_constraints.path_len' is only for a CA: set 'ca: true' or remove it \
                 (RFC 5280 section 4.2.1.9)"
                    .to_string(),
            );
        }
        if let Some(usages) = &self.key_usage {
            let only = |bit| usages.contains(&bit) && !usages.contains(&KeyUsageBit::KeyAgreement);
            if only(KeyUsageBit::EncipherOnly) || only(KeyUsageBit::DecipherOnly) {
                problems.push(
                    "'key_usage' has encipher_only or decipher_only without key_agreement, \
                     which gives them no meaning (RFC 5280 section 4.2.1.3)"
                        .to_string(),
                );
            }
            if has_repeats(usages) {
                problems.push("'key_usage' names a usage twice".to_string());
            }
        }
        if self.extended_key_usage.as_deref().is_some_and(has_repeats) {
            problems.push("'extended_key_usage' names a purpose twice".to_string());
        }
        if let Some(policies) = &self.certificate_policies
            && has_repeats(&policies.iter().map(|p| &p.oid).collect::<Vec<_>>())
        {
            problems.push(
                "'certificate_policies' names a policy twice (RFC 5280 section 4.2.1.4)"
                    .to_string(),
            );
        }
        if let Some(SubjectAltName::Names(names)) = &self.subject_alt_name
            && names.is_empty()
        {
            problems.push("'subject_alt_name' lists no name".to_string());
        }
        problems
    }
}

/// What a step knows of the certificate that issues it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Issuer {
    /// The certificate signs itself: the step reads no issuer certificate
    /// and gives no `issuer_cn`.
    SelfSigned,
    /// Named by `issuer_cn`, with no certificate to read.
    Named,
    /// An issuer certificate, with what it says once it has been read.
    Certificate(Option<IssuerCertificate>),
}

/// What an issuer certificate says about the certificates it may sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssuerCertificate {
    /// Whether basicConstraints asserts cA.
    pub ca: bool,
    /// Whether keyUsage allows keyCertSign. A certificate with no keyUsage
    /// allows every use.
    pub key_cert_sign: bool,
}

/// What a step knows of the certificate it is about to sign. `rite check`
/// knows the extensions and the issuer; the run also knows the keys, the
/// subject and the time of signing.
#[derive(Debug, Clone)]
pub struct Issuance<'a> {
    /// The profile's extensions merged with the step's.
    pub extensions: &'a CertificateExtensions,
    /// The certificate that issues it.
    pub issuer: Issuer,
    /// The length of the validity period in seconds, when the step's values
    /// fix it. RFC 5280 counts notAfter inside the period, so the length is
    /// notAfter minus notBefore plus one second.
    pub period: Option<u64>,
    /// What only the run knows.
    pub signing: Option<Signing>,
}

impl<'a> Issuance<'a> {
    /// What `rite check` knows: the extensions and the issuer.
    #[must_use]
    pub fn new(extensions: &'a CertificateExtensions, issuer: Issuer) -> Self {
        Self {
            extensions,
            issuer,
            period: None,
            signing: None,
        }
    }
}

/// What the run knows of a certificate when the key is about to sign it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signing {
    /// The subject's key, from the CSR.
    pub subject_key: KeyType,
    /// The issuing key: the issuer certificate's, or the subject's own.
    pub issuer_key: KeyType,
    /// The subject's attribute types, as dotted OIDs.
    pub subject_attributes: Vec<String>,
    /// notBefore, in seconds since the Unix epoch.
    pub not_before: u64,
    /// The time of signing, in seconds since the Unix epoch.
    pub now: u64,
}

/// A public key's type, as far as a profile's rules ask.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyType {
    /// RSA, with its modulus length in bits.
    Rsa {
        /// The modulus length.
        bits: u32,
    },
    /// ECDSA on NIST P-256.
    EcdsaP256,
    /// ECDSA on NIST P-384.
    EcdsaP384,
    /// ECDSA on NIST P-521.
    EcdsaP521,
    /// Anything else, described for a message.
    Other(String),
}

impl fmt::Display for KeyType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rsa { bits } => write!(f, "RSA-{bits}"),
            Self::EcdsaP256 => f.write_str("ECDSA P-256"),
            Self::EcdsaP384 => f.write_str("ECDSA P-384"),
            Self::EcdsaP521 => f.write_str("ECDSA P-521"),
            Self::Other(what) => f.write_str(what),
        }
    }
}

impl CertProfile {
    /// The standard the profile follows, with its version, as the
    /// transcript records it.
    #[must_use]
    pub fn standard(self) -> &'static str {
        if self.follows_tls_br() {
            super::cabf::TLS_BR
        } else {
            "RFC 5280"
        }
    }

    /// Whether the profile describes a CA certificate.
    #[must_use]
    pub fn is_ca(self) -> bool {
        match self {
            Self::RootCa | Self::SubCa | Self::CabfTlsRoot | Self::CabfTlsSubCa => true,
            Self::TlsServer | Self::CodeSigning | Self::EndEntity => false,
        }
    }

    /// Whether the certificate signs itself.
    #[must_use]
    pub fn is_root(self) -> bool {
        match self {
            Self::RootCa | Self::CabfTlsRoot => true,
            Self::SubCa
            | Self::CabfTlsSubCa
            | Self::TlsServer
            | Self::CodeSigning
            | Self::EndEntity => false,
        }
    }

    /// Whether the CA/Browser Forum TLS Baseline Requirements apply, on top
    /// of RFC 5280.
    #[must_use]
    pub fn follows_tls_br(self) -> bool {
        match self {
            Self::CabfTlsRoot | Self::CabfTlsSubCa => true,
            Self::RootCa | Self::SubCa | Self::TlsServer | Self::CodeSigning | Self::EndEntity => {
                false
            }
        }
    }

    /// What the profile's standard forbids in `issuance`, each naming the
    /// field to change and the clause.
    ///
    /// The extensions are the profile's merged with the step's. Each rule
    /// here looks at several entries, the issuer, or the run, so it runs on
    /// the whole set; [`CertificateExtensions::problems`] checks each entry
    /// alone.
    #[must_use]
    pub fn problems(self, issuance: &Issuance<'_>) -> Vec<String> {
        let extensions = issuance.extensions;
        let mut problems = Vec::new();
        let ca = extensions.basic_constraints.is_some_and(|bc| bc.ca);
        let usages = extensions.key_usage.as_deref().unwrap_or_default();
        if usages.contains(&KeyUsageBit::KeyCertSign) && !ca {
            problems.push(
                "'key_usage' has key_cert_sign, and 'basic_constraints' does not assert \
                 'ca' (RFC 5280 section 4.2.1.3)"
                    .to_string(),
            );
        }
        if let Some(access) = &extensions.authority_info_access
            && access.ca_issuers.is_empty()
            && access.ocsp.is_empty()
        {
            problems
                .push("'authority_info_access' gives neither 'ca_issuers' nor 'ocsp'".to_string());
        }
        if let Some(constraints) = &extensions.name_constraints {
            if constraints.permitted.is_empty() && constraints.excluded.is_empty() {
                problems.push(
                    "'name_constraints' gives neither 'permitted' nor 'excluded' (RFC 5280 \
                     section 4.2.1.10)"
                        .to_string(),
                );
            }
            if !ca {
                problems.push(
                    "'name_constraints' is only for a CA certificate, and \
                     'basic_constraints' does not assert 'ca' (RFC 5280 section 4.2.1.10)"
                        .to_string(),
                );
            }
            // The TLS Baseline Requirements 7.1.2.10.8 allow a non-critical
            // extension, for legacy clients, as an exception to RFC 5280.
            if !constraints.critical && !self.follows_tls_br() {
                problems.push(format!(
                    "'name_constraints' is not critical, and RFC 5280 section 4.2.1.10 \
                     requires it to be. Only the cabf profiles allow it non-critical, and \
                     {self} is not one"
                ));
            }
        }
        problems.extend(issuer_problem(issuance.issuer));
        if self.is_ca() {
            self.ca_problems(ca, usages, issuance.issuer, &mut problems);
        } else {
            self.leaf_problems(ca, extensions, &mut problems);
        }
        if self.follows_tls_br() {
            super::cabf::tls_problems(self, issuance, &mut problems);
        }
        problems
    }

    /// The RFC 5280 rules of a CA profile.
    fn ca_problems(
        self,
        ca: bool,
        usages: &[KeyUsageBit],
        issuer: Issuer,
        problems: &mut Vec<String>,
    ) {
        if !ca {
            problems.push(format!(
                "profile {self} is a CA certificate, and 'basic_constraints' does not \
                 assert 'ca' (RFC 5280 section 4.2.1.9)"
            ));
        }
        if !usages.contains(&KeyUsageBit::KeyCertSign) {
            problems.push(format!(
                "profile {self} is a CA certificate, and 'key_usage' does not have \
                 key_cert_sign (RFC 5280 section 4.2.1.3)"
            ));
        }
        match (self.is_root(), issuer) {
            (true, Issuer::Named | Issuer::Certificate(_)) => problems.push(format!(
                "profile {self} signs itself: remove reads.issuer_cert and 'issuer_cn', or \
                 use a sub-CA profile for a CA below another"
            )),
            (false, Issuer::SelfSigned | Issuer::Named) => problems.push(format!(
                "profile {self} needs reads.issuer_cert: its authority key identifier comes \
                 from the issuer certificate (RFC 5280 section 4.2.1.1)"
            )),
            _ => {}
        }
    }

    /// The rules of a leaf profile.
    fn leaf_problems(
        self,
        ca: bool,
        extensions: &CertificateExtensions,
        problems: &mut Vec<String>,
    ) {
        if ca {
            problems.push(format!(
                "profile {self} is not a CA certificate, and 'basic_constraints' asserts \
                 'ca'. Use a CA profile for a CA"
            ));
        }
        let purposes = extensions.extended_key_usage.as_deref().unwrap_or_default();
        let required = match self {
            Self::TlsServer => Some(KeyPurpose::ServerAuth),
            Self::CodeSigning => Some(KeyPurpose::CodeSigning),
            _ => None,
        };
        if let Some(purpose) = required
            && !purposes.contains(&purpose)
        {
            problems.push(format!(
                "profile {self} needs '{purpose}' in 'extended_key_usage'"
            ));
        }
        if self == Self::TlsServer && extensions.subject_alt_name.is_none() {
            problems.push(format!(
                "profile {self} needs 'subject_alt_name': clients match the server's name \
                 against it"
            ));
        }
    }
}

/// Why `issuer` cannot sign a certificate that verifies, if it cannot.
fn issuer_problem(issuer: Issuer) -> Option<String> {
    let Issuer::Certificate(Some(issuer)) = issuer else {
        return None;
    };
    if !issuer.ca {
        Some(
            "the issuer certificate is not a CA certificate, so the certificate would not \
             verify (RFC 5280 section 6.1.4)"
                .to_string(),
        )
    } else if !issuer.key_cert_sign {
        Some(
            "the issuer certificate's keyUsage does not allow keyCertSign, so the \
             certificate would not verify (RFC 5280 section 6.1.4)"
                .to_string(),
        )
    } else {
        None
    }
}

fn has_repeats<T: Eq + std::hash::Hash>(items: &[T]) -> bool {
    let mut seen = HashSet::new();
    !items.iter().all(|item| seen.insert(item))
}

/// basicConstraints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BasicConstraints {
    /// Whether the subject is a CA.
    pub ca: bool,
    /// For a CA, how many CA certificates may follow this one in a chain.
    /// Absent, the number is not limited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_len: Option<u8>,
}

/// A keyUsage bit (RFC 5280 section 4.2.1.3).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum KeyUsageBit {
    /// digitalSignature.
    DigitalSignature,
    /// nonRepudiation, which recent editions of X.509 call contentCommitment.
    NonRepudiation,
    /// keyEncipherment.
    KeyEncipherment,
    /// dataEncipherment.
    DataEncipherment,
    /// keyAgreement.
    KeyAgreement,
    /// keyCertSign.
    KeyCertSign,
    /// cRLSign.
    CrlSign,
    /// encipherOnly, with keyAgreement.
    EncipherOnly,
    /// decipherOnly, with keyAgreement.
    DecipherOnly,
}

impl fmt::Display for KeyUsageBit {
    /// The name a step writes, as serde reads it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::DigitalSignature => "digital_signature",
            Self::NonRepudiation => "non_repudiation",
            Self::KeyEncipherment => "key_encipherment",
            Self::DataEncipherment => "data_encipherment",
            Self::KeyAgreement => "key_agreement",
            Self::KeyCertSign => "key_cert_sign",
            Self::CrlSign => "crl_sign",
            Self::EncipherOnly => "encipher_only",
            Self::DecipherOnly => "decipher_only",
        })
    }
}

/// An object identifier in dotted decimal, such as `2.23.140.1.2.2`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Oid(String);

impl Oid {
    /// The dotted decimal form.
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

impl TryFrom<String> for Oid {
    type Error = String;

    /// Two arcs at least, in decimal without leading zeros, that the DER
    /// encoder accepts: the first arc 0, 1 or 2, the second below 40, each
    /// arc within 32 bits. X.660 allows a larger second arc under 2, but the
    /// certificate encoder refuses it, so `rite check` does too.
    fn try_from(s: String) -> Result<Self, Self::Error> {
        let canonical = s
            .split('.')
            .all(|arc| !arc.is_empty() && (arc == "0" || !arc.starts_with('0')));
        if canonical && const_oid::ObjectIdentifier::new(&s).is_ok() {
            Ok(Self(s))
        } else {
            Err(format!(
                "'{s}' is not an object identifier in dotted decimal"
            ))
        }
    }
}

impl From<Oid> for String {
    fn from(oid: Oid) -> Self {
        oid.0
    }
}

impl JsonSchema for Oid {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Oid".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": "An object identifier in dotted decimal, such as 2.23.140.1.2.2.",
            "type": "string",
            "pattern": r"^[0-2](\.(0|[1-9][0-9]*))+$",
        })
    }
}

/// An extended key usage purpose, by name or by OID. An OID with a name
/// is the named purpose, so a purpose is written one way.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum KeyPurpose {
    /// id-kp-serverAuth.
    ServerAuth,
    /// id-kp-clientAuth.
    ClientAuth,
    /// id-kp-codeSigning.
    CodeSigning,
    /// id-kp-emailProtection.
    EmailProtection,
    /// id-kp-timeStamping.
    TimeStamping,
    /// id-kp-OCSPSigning.
    OcspSigning,
    /// A purpose Rite has no name for.
    Other(Oid),
}

/// The purposes with a name, their names and their OIDs (RFC 5280 section
/// 4.2.1.12).
const PURPOSES: [(KeyPurpose, &str, &str); 6] = [
    (KeyPurpose::ServerAuth, "server_auth", "1.3.6.1.5.5.7.3.1"),
    (KeyPurpose::ClientAuth, "client_auth", "1.3.6.1.5.5.7.3.2"),
    (KeyPurpose::CodeSigning, "code_signing", "1.3.6.1.5.5.7.3.3"),
    (
        KeyPurpose::EmailProtection,
        "email_protection",
        "1.3.6.1.5.5.7.3.4",
    ),
    (
        KeyPurpose::TimeStamping,
        "time_stamping",
        "1.3.6.1.5.5.7.3.8",
    ),
    (KeyPurpose::OcspSigning, "ocsp_signing", "1.3.6.1.5.5.7.3.9"),
];

impl KeyPurpose {
    /// The purpose's OID in dotted decimal.
    #[must_use]
    pub fn oid(&self) -> &str {
        match self {
            Self::Other(oid) => oid.as_str(),
            named => named.row().map_or("", |(_, _, oid)| oid),
        }
    }

    /// The purpose's row in [`PURPOSES`]; `None` for [`KeyPurpose::Other`].
    fn row(&self) -> Option<&'static (KeyPurpose, &'static str, &'static str)> {
        PURPOSES.iter().find(|(purpose, _, _)| purpose == self)
    }
}

impl fmt::Display for KeyPurpose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Other(oid) => f.write_str(oid.as_str()),
            named => f.write_str(named.row().map_or("", |(_, name, _)| name)),
        }
    }
}

impl TryFrom<String> for KeyPurpose {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        if let Some((purpose, _, _)) = PURPOSES
            .iter()
            .find(|(_, name, oid)| *name == s || *oid == s)
        {
            return Ok(purpose.clone());
        }
        Oid::try_from(s.clone()).map(Self::Other).map_err(|_| {
            format!(
                "'{s}' is neither a purpose Rite names ({}) nor an OID in dotted decimal",
                PURPOSES.map(|(_, name, _)| name).join(", ")
            )
        })
    }
}

impl From<KeyPurpose> for String {
    fn from(purpose: KeyPurpose) -> Self {
        purpose.to_string()
    }
}

impl JsonSchema for KeyPurpose {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "KeyPurpose".into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let names: Vec<&str> = PURPOSES.iter().map(|(_, name, _)| *name).collect();
        schemars::json_schema!({
            "description": "An extended key usage purpose, by name or by OID.",
            // A name is not dotted decimal, so exactly one matches.
            "oneOf": [
                { "type": "string", "enum": names },
                generator.subschema_for::<Oid>(),
            ],
        })
    }
}

/// A URI, such as `http://crl.example/root.crl`. X.509 holds it as an
/// `IA5String`, so it is ASCII, and it names its scheme.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Uri(String);

impl Uri {
    /// The URI as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The scheme, lowercased: `http` for `HTTP://crl.example`.
    #[must_use]
    pub fn scheme(&self) -> String {
        self.0
            .split_once(':')
            .map_or_else(String::new, |(scheme, _)| scheme.to_ascii_lowercase())
    }
}

impl fmt::Display for Uri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for Uri {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        let scheme_ok = s.split_once(':').is_some_and(|(scheme, rest)| {
            scheme
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic())
                && scheme
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
                && !rest.is_empty()
        });
        if scheme_ok && s.bytes().all(|b| b.is_ascii_graphic()) {
            Ok(Self(s))
        } else {
            Err(format!(
                "'{s}' is not a URI: it needs a scheme, such as http:, and only printable \
                 ASCII without spaces"
            ))
        }
    }
}

impl From<Uri> for String {
    fn from(uri: Uri) -> Self {
        uri.0
    }
}

impl JsonSchema for Uri {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Uri".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": "A URI with its scheme, such as http://crl.example/root.crl.",
            "type": "string",
            "pattern": r"^[A-Za-z][A-Za-z0-9+.\-]*:[!-~]+$",
        })
    }
}

/// A certificate policy (RFC 5280 section 4.2.1.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CertificatePolicy {
    /// The policy's OID.
    pub oid: Oid,
    /// Where the certification practice statement is published.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cps_uri: Option<Uri>,
    /// A notice for relying parties, written as a `UTF8String` of at most
    /// 200 characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explicit_text: Option<ExplicitText>,
}

/// The text of a user notice: 1 to 200 characters (RFC 5280 section
/// 4.2.1.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ExplicitText(String);

impl ExplicitText {
    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ExplicitText {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        if (1..=200).contains(&s.chars().count()) {
            Ok(Self(s))
        } else {
            Err("'explicit_text' holds 1 to 200 characters (RFC 5280 section 4.2.1.4)".into())
        }
    }
}

impl From<ExplicitText> for String {
    fn from(text: ExplicitText) -> Self {
        text.0
    }
}

impl JsonSchema for ExplicitText {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "ExplicitText".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": "A notice for relying parties, 1 to 200 characters.",
            "type": "string",
            "pattern": r"^[\s\S]{1,200}$",
        })
    }
}

/// authorityInfoAccess (RFC 5280 section 4.2.2.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthorityInfoAccess {
    /// Where the issuer's certificate is published.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ca_issuers: Vec<Uri>,
    /// Where the issuer's OCSP responder answers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ocsp: Vec<Uri>,
}

/// nameConstraints (RFC 5280 section 4.2.1.10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NameConstraints {
    /// The name spaces certificates below may use.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permitted: Vec<NameSubtree>,
    /// The name spaces certificates below may not use.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded: Vec<NameSubtree>,
    /// Whether the extension is critical. RFC 5280 requires it; the TLS
    /// Baseline Requirements allow it not to be, for relying parties that
    /// cannot process it. Defaults to true.
    #[serde(default = "critical")]
    pub critical: bool,
}

fn critical() -> bool {
    true
}

/// A name space for `name_constraints`: `DNS:example.com`,
/// `IP:192.0.2.0/24`, `email:example.com`, `URI:.example.com`, or
/// `DN:O=Example,C=CH`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum NameSubtree {
    /// A DNS name and the names below it.
    Dns(String),
    /// An IP address range, as an address and a prefix length.
    Ip(IpAddr, u8),
    /// A mailbox, a host, or a domain for email addresses.
    Email(String),
    /// A host or a domain for URIs.
    Uri(String),
    /// A directory name, written as RFC 4514.
    Directory(String),
}

impl fmt::Display for NameSubtree {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dns(name) => write!(f, "DNS:{name}"),
            Self::Ip(address, prefix) => write!(f, "IP:{address}/{prefix}"),
            Self::Email(name) => write!(f, "email:{name}"),
            Self::Uri(name) => write!(f, "URI:{name}"),
            Self::Directory(name) => write!(f, "DN:{name}"),
        }
    }
}

impl TryFrom<String> for NameSubtree {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        let ascii = |value: &str| {
            (!value.is_empty() && value.bytes().all(|b| b.is_ascii_graphic()))
                .then(|| value.to_string())
                .ok_or_else(|| format!("'{s}' needs a name of printable ASCII after its prefix"))
        };
        let (prefix, value) = s
            .split_once(':')
            .ok_or_else(|| format!("'{s}' has no prefix: write DNS:, IP:, email:, URI: or DN:"))?;
        match prefix {
            "DNS" => ascii(value).map(Self::Dns),
            "email" => ascii(value).map(Self::Email),
            "URI" => ascii(value).map(Self::Uri),
            "DN" if !value.is_empty() => Ok(Self::Directory(value.to_string())),
            "IP" => {
                let (address, prefix) = value
                    .split_once('/')
                    .and_then(|(address, prefix)| {
                        Some((address.parse::<IpAddr>().ok()?, prefix.parse::<u8>().ok()?))
                    })
                    .filter(|(address, prefix)| *prefix <= if address.is_ipv4() { 32 } else { 128 })
                    .ok_or_else(|| {
                        format!("'{s}' needs an address range, such as IP:192.0.2.0/24")
                    })?;
                // A validator may compare the stored address itself, so it
                // must be the first address of its range.
                let network = network_address(address, prefix);
                if network == address {
                    Ok(Self::Ip(address, prefix))
                } else {
                    Err(format!(
                        "'{s}' sets address bits past its prefix length: write IP:{network}/{prefix}"
                    ))
                }
            }
            _ => Err(format!(
                "'{s}' has no known prefix: write DNS:, IP:, email:, URI: or DN:"
            )),
        }
    }
}

impl From<NameSubtree> for String {
    fn from(subtree: NameSubtree) -> Self {
        subtree.to_string()
    }
}

impl JsonSchema for NameSubtree {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "NameSubtree".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": "A name space: DNS:example.com, IP:192.0.2.0/24, \
                email:example.com, URI:.example.com or DN:O=Example,C=CH.",
            "type": "string",
            "pattern": "^(DNS|IP|email|URI|DN):.+$",
        })
    }
}

/// The first address of the range `address/prefix`: `address` with every
/// bit past the prefix cleared.
fn network_address(address: IpAddr, prefix: u8) -> IpAddr {
    let host_bits = |width: u32| width.saturating_sub(u32::from(prefix));
    match address {
        IpAddr::V4(v4) => {
            let mask = u32::MAX.checked_shl(host_bits(32)).unwrap_or(0);
            IpAddr::V4((u32::from(v4) & mask).into())
        }
        IpAddr::V6(v6) => {
            let mask = u128::MAX.checked_shl(host_bits(128)).unwrap_or(0);
            IpAddr::V6((u128::from(v6) & mask).into())
        }
    }
}

/// subjectAltName: names given by the step, or the CSR's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SubjectAltName {
    /// Where the names come from.
    Source(SanSource),
    /// The names.
    Names(Vec<AltName>),
}

impl JsonSchema for SubjectAltName {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "SubjectAltName".into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": "The subject's alternative names, or from_csr to copy the ones \
                the CSR requests.",
            // A string and a list, so exactly one matches.
            "oneOf": [
                generator.subschema_for::<SanSource>(),
                { "type": "array", "items": generator.subschema_for::<AltName>(), "minItems": 1 },
            ],
        })
    }
}

/// Where a certificate's alternative names come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SanSource {
    /// The names the CSR requests.
    FromCsr,
}

/// An alternative name: `DNS:example.com`, `IP:192.0.2.1`,
/// `email:admin@example.com` or `URI:https://example.com`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum AltName {
    /// A DNS name.
    Dns(String),
    /// An IP address.
    Ip(IpAddr),
    /// An email address.
    Email(String),
    /// A URI.
    Uri(Uri),
}

impl fmt::Display for AltName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dns(name) => write!(f, "DNS:{name}"),
            Self::Ip(address) => write!(f, "IP:{address}"),
            Self::Email(name) => write!(f, "email:{name}"),
            Self::Uri(uri) => write!(f, "URI:{uri}"),
        }
    }
}

impl TryFrom<String> for AltName {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        let ascii = |value: &str| {
            (!value.is_empty() && value.bytes().all(|b| b.is_ascii_graphic()))
                .then(|| value.to_string())
                .ok_or_else(|| format!("'{s}' needs a name of printable ASCII after its prefix"))
        };
        let (prefix, value) = s
            .split_once(':')
            .ok_or_else(|| format!("'{s}' has no prefix: write DNS:, IP:, email: or URI:"))?;
        match prefix {
            "DNS" => ascii(value).map(Self::Dns),
            "email" => ascii(value).map(Self::Email),
            "URI" => Uri::try_from(value.to_string()).map(Self::Uri),
            "IP" => value
                .parse()
                .map(Self::Ip)
                .map_err(|_| format!("'{s}' needs an IPv4 or IPv6 address")),
            _ => Err(format!(
                "'{s}' has no known prefix: write DNS:, IP:, email: or URI:"
            )),
        }
    }
}

impl From<AltName> for String {
    fn from(name: AltName) -> Self {
        name.to_string()
    }
}

impl JsonSchema for AltName {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "AltName".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": "An alternative name: DNS:example.com, IP:192.0.2.1, \
                email:admin@example.com or URI:https://example.com.",
            "type": "string",
            "pattern": "^(DNS|IP|email|URI):.+$",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(with: serde_json::Value) -> Result<CertificateExtensions, String> {
        serde_json::from_value(with).map_err(|e| e.to_string())
    }

    /// A key usage prints as the name a step writes.
    #[test]
    fn a_key_usage_prints_as_written() {
        for bit in [
            KeyUsageBit::DigitalSignature,
            KeyUsageBit::NonRepudiation,
            KeyUsageBit::KeyEncipherment,
            KeyUsageBit::DataEncipherment,
            KeyUsageBit::KeyAgreement,
            KeyUsageBit::KeyCertSign,
            KeyUsageBit::CrlSign,
            KeyUsageBit::EncipherOnly,
            KeyUsageBit::DecipherOnly,
        ] {
            assert_eq!(serde_json::to_value(bit).unwrap(), bit.to_string());
        }
    }

    #[test]
    fn an_oid_is_dotted_decimal() {
        for good in ["2.23.140.1.2.2", "1.3.6.1.4.1.311", "2.39", "0.39"] {
            assert!(Oid::try_from(good.to_string()).is_ok(), "{good}");
        }
        for bad in [
            "",
            "2",
            "3.1",
            "1.40",
            "1.02",
            "1..2",
            "1.2.",
            "a.b",
            "1.-2",
            "2.999",
            "1.2.4294967296",
        ] {
            assert!(Oid::try_from(bad.to_string()).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_purpose_is_written_one_way() {
        let by_oid = KeyPurpose::try_from("1.3.6.1.5.5.7.3.1".to_string()).unwrap();
        assert_eq!(by_oid, KeyPurpose::ServerAuth);
        assert_eq!(by_oid.to_string(), "server_auth");
        assert_eq!(by_oid.oid(), "1.3.6.1.5.5.7.3.1");
        let other = KeyPurpose::try_from("1.3.6.1.4.1.311.10.3.13".to_string()).unwrap();
        assert_eq!(other.to_string(), "1.3.6.1.4.1.311.10.3.13");
        assert!(KeyPurpose::try_from("serverAuth".to_string()).is_err());
    }

    #[test]
    fn a_uri_names_its_scheme_and_is_ascii() {
        let uri = Uri::try_from("HTTP://crl.example/root.crl".to_string()).unwrap();
        assert_eq!(uri.scheme(), "http");
        for bad in [
            "crl.example/root.crl",
            "http:",
            "http://a b",
            "http://zürich.ch",
            ":x",
        ] {
            assert!(Uri::try_from(bad.to_string()).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_name_subtree_takes_a_range_for_an_address() {
        let ip = NameSubtree::try_from("IP:192.0.2.0/24".to_string()).unwrap();
        assert_eq!(ip, NameSubtree::Ip("192.0.2.0".parse().unwrap(), 24));
        assert_eq!(ip.to_string(), "IP:192.0.2.0/24");
        for good in [
            "IP:2001:db8::/32",
            "IP:0.0.0.0/0",
            "IP:192.0.2.1/32",
            "IP:::1/128",
        ] {
            assert!(NameSubtree::try_from(good.to_string()).is_ok(), "{good}");
        }
        for bad in ["IP:192.0.2.0", "IP:192.0.2.0/33", "DNS:", "host:x", "DN:"] {
            assert!(NameSubtree::try_from(bad.to_string()).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_name_subtree_range_starts_at_its_network_address() {
        let error = NameSubtree::try_from("IP:10.1.2.3/8".to_string()).unwrap_err();
        assert!(error.contains("write IP:10.0.0.0/8"), "{error}");
        let error = NameSubtree::try_from("IP:2001:db8::1/32".to_string()).unwrap_err();
        assert!(error.contains("write IP:2001:db8::/32"), "{error}");
    }

    #[test]
    fn subject_alt_name_is_names_or_from_csr() {
        let from_csr = parse(serde_json::json!({ "subject_alt_name": "from_csr" })).unwrap();
        assert_eq!(
            from_csr.subject_alt_name,
            Some(SubjectAltName::Source(SanSource::FromCsr))
        );
        let names =
            parse(serde_json::json!({ "subject_alt_name": ["DNS:a.example", "IP:::1"] })).unwrap();
        assert_eq!(
            names.subject_alt_name,
            Some(SubjectAltName::Names(vec![
                AltName::Dns("a.example".into()),
                AltName::Ip("::1".parse().unwrap()),
            ]))
        );
        assert!(parse(serde_json::json!({ "subject_alt_name": "from_request" })).is_err());
    }

    #[test]
    fn a_step_entry_replaces_the_profile_entry() {
        let step = parse(serde_json::json!({
            "basic_constraints": { "ca": true, "path_len": 2 },
            "crl_distribution_points": ["http://crl.example/root.crl"],
        }))
        .unwrap();
        let merged = CertificateExtensions::of_profile(CertProfile::SubCa, false).with(&step);
        assert_eq!(
            merged.basic_constraints,
            Some(BasicConstraints {
                ca: true,
                path_len: Some(2)
            })
        );
        assert_eq!(
            merged.key_usage,
            CertificateExtensions::of_profile(CertProfile::SubCa, false).key_usage
        );
        assert_eq!(
            merged
                .crl_distribution_points
                .unwrap()
                .first()
                .map(Uri::as_str),
            Some("http://crl.example/root.crl")
        );
    }

    #[test]
    fn problems_name_what_rfc_5280_forbids() {
        let problems = |with| parse(with).unwrap().problems();
        assert!(
            problems(serde_json::json!({ "basic_constraints": { "ca": true, "path_len": 0 } }))
                .is_empty()
        );
        for (with, expected) in [
            (
                serde_json::json!({ "basic_constraints": { "ca": false, "path_len": 0 } }),
                "'basic_constraints.path_len' is only for a CA",
            ),
            (
                serde_json::json!({ "key_usage": ["digital_signature", "encipher_only"] }),
                "without key_agreement",
            ),
            (
                serde_json::json!({ "key_usage": ["crl_sign", "crl_sign"] }),
                "names a usage twice",
            ),
            (
                serde_json::json!({ "extended_key_usage": ["server_auth", "1.3.6.1.5.5.7.3.1"] }),
                "names a purpose twice",
            ),
            (
                serde_json::json!({ "certificate_policies": [{ "oid": "2.5.29.32.0" }, { "oid": "2.5.29.32.0" }] }),
                "names a policy twice",
            ),
            (
                serde_json::json!({ "subject_alt_name": [] }),
                "lists no name",
            ),
        ] {
            let found = problems(with.clone());
            assert!(
                matches!(found.as_slice(), [only] if only.contains(expected)),
                "{with}: {found:?}"
            );
        }
    }

    #[test]
    fn a_ca_profile_signs_certificates_and_has_no_digital_signature() {
        for profile in [CertProfile::RootCa, CertProfile::SubCa] {
            let usages = CertificateExtensions::of_profile(profile, false).key_usage;
            assert_eq!(
                usages,
                Some(vec![KeyUsageBit::KeyCertSign, KeyUsageBit::CrlSign])
            );
        }
    }

    #[test]
    fn every_profile_keeps_to_its_own_rules() {
        let issuer = |profile: CertProfile| match profile {
            profile if profile.is_root() => Issuer::SelfSigned,
            _ => Issuer::Certificate(None),
        };
        // The CA/Browser Forum sub-CA needs the CA's own policy and CRL.
        for &profile in CertProfile::ALL
            .iter()
            .filter(|p| **p != CertProfile::CabfTlsSubCa)
        {
            let extensions = CertificateExtensions::of_profile(profile, true);
            assert_eq!(
                profile.problems(&Issuance::new(&extensions, issuer(profile))),
                Vec::<String>::new()
            );
        }
    }

    #[test]
    fn a_profile_refuses_what_its_standard_forbids() {
        let step = |with| parse(with).unwrap();
        let problems = |profile: CertProfile, with, issuer| {
            let extensions = CertificateExtensions::of_profile(profile, false).with(&step(with));
            profile.problems(&Issuance::new(&extensions, issuer))
        };
        let none = serde_json::json!({});
        let one = |found: Vec<String>, expected: &str| {
            assert!(
                matches!(found.as_slice(), [only] if only.contains(expected)),
                "{expected}: {found:?}"
            );
        };
        one(
            problems(CertProfile::RootCa, none.clone(), Issuer::Certificate(None)),
            "profile root_ca signs itself",
        );
        one(
            problems(CertProfile::RootCa, none.clone(), Issuer::Named),
            "profile root_ca signs itself",
        );
        one(
            problems(CertProfile::SubCa, none.clone(), Issuer::SelfSigned),
            "profile sub_ca needs reads.issuer_cert",
        );
        one(
            problems(
                CertProfile::SubCa,
                serde_json::json!({ "key_usage": ["crl_sign"] }),
                Issuer::Certificate(None),
            ),
            "does not have key_cert_sign",
        );
        let found = problems(
            CertProfile::RootCa,
            serde_json::json!({ "basic_constraints": { "ca": false } }),
            Issuer::SelfSigned,
        );
        assert_eq!(found.len(), 2, "{found:?}");
        one(
            problems(
                CertProfile::EndEntity,
                serde_json::json!({ "basic_constraints": { "ca": true } }),
                Issuer::SelfSigned,
            ),
            "profile end_entity is not a CA certificate",
        );
        one(
            problems(
                CertProfile::TlsServer,
                serde_json::json!({ "extended_key_usage": ["client_auth"] }),
                Issuer::SelfSigned,
            ),
            "needs 'server_auth'",
        );
        one(
            problems(
                CertProfile::EndEntity,
                serde_json::json!({ "key_usage": ["key_cert_sign"] }),
                Issuer::SelfSigned,
            ),
            "does not assert 'ca'",
        );
        one(
            problems(
                CertProfile::SubCa,
                serde_json::json!({ "authority_info_access": {} }),
                Issuer::Certificate(None),
            ),
            "neither 'ca_issuers' nor 'ocsp'",
        );
        one(
            problems(
                CertProfile::SubCa,
                serde_json::json!({ "name_constraints": {} }),
                Issuer::Certificate(None),
            ),
            "neither 'permitted' nor 'excluded'",
        );
        let not_a_ca = Issuer::Certificate(Some(IssuerCertificate {
            ca: false,
            key_cert_sign: true,
        }));
        one(
            problems(CertProfile::EndEntity, none.clone(), not_a_ca),
            "is not a CA certificate, so the certificate would not verify",
        );
        let cannot_sign = Issuer::Certificate(Some(IssuerCertificate {
            ca: true,
            key_cert_sign: false,
        }));
        one(
            problems(CertProfile::EndEntity, none, cannot_sign),
            "does not allow keyCertSign",
        );
    }

    /// Name constraints belong in a CA certificate, critical outside the
    /// CA/Browser Forum profiles (RFC 5280 section 4.2.1.10).
    #[test]
    fn name_constraints_are_for_a_ca_and_critical() {
        let problems = |profile: CertProfile, with, issuer| {
            let step: CertificateExtensions = parse(with).unwrap();
            let extensions = CertificateExtensions::of_profile(profile, false).with(&step);
            profile.problems(&Issuance::new(&extensions, issuer))
        };
        let one = |found: Vec<String>, expected: &str| {
            assert!(
                matches!(found.as_slice(), [only] if only.contains(expected)),
                "{expected}: {found:?}"
            );
        };
        let permitted = |critical: bool| {
            serde_json::json!({
                "name_constraints": { "permitted": ["DNS:example.com"], "critical": critical },
            })
        };
        one(
            problems(CertProfile::EndEntity, permitted(true), Issuer::SelfSigned),
            "'name_constraints' is only for a CA certificate",
        );
        one(
            problems(
                CertProfile::SubCa,
                permitted(false),
                Issuer::Certificate(None),
            ),
            "Only the cabf profiles allow it non-critical",
        );
        assert!(
            problems(
                CertProfile::SubCa,
                permitted(true),
                Issuer::Certificate(None)
            )
            .is_empty()
        );
        assert!(
            problems(
                CertProfile::CabfTlsSubCa,
                permitted(false),
                Issuer::Certificate(None)
            )
            .iter()
            .all(|problem| !problem.contains("name_constraints")),
        );
    }

    #[test]
    fn explicit_text_holds_at_most_200_characters() {
        assert!(ExplicitText::try_from("é".repeat(200)).is_ok());
        assert!(ExplicitText::try_from("é".repeat(201)).is_err());
        assert!(ExplicitText::try_from(String::new()).is_err());
    }
}
