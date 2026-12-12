//! What the transcript records about a certificate a step issued.
//!
//! The record is read back from the signed certificate, not from the values
//! the step asked for, so it states what the key signed. It lets a reader of
//! the transcript see the certificate's names, validity and extensions without
//! the file, including for a certificate the ceremony does not write out.

use rite_sdk::{CertificateFingerprint, KeyFingerprint, PublicKeyDer};
use serde::Serialize;
use serde_json::{Value, json};
use x509_cert::Certificate;
use x509_cert::der::asn1::ObjectIdentifier;
use x509_cert::der::asn1::{Ia5String, Null};
use x509_cert::der::oid::db::rfc5280::{
    ID_KP_CLIENT_AUTH, ID_KP_CODE_SIGNING, ID_KP_EMAIL_PROTECTION, ID_KP_OCSP_SIGNING,
    ID_KP_SERVER_AUTH, ID_KP_TIME_STAMPING,
};
use x509_cert::der::oid::db::rfc5912::{ID_AD_CA_ISSUERS, ID_AD_OCSP, ID_QT_CPS, ID_QT_UNOTICE};
use x509_cert::der::oid::db::rfc6960::ID_PKIX_OCSP_NOCHECK;
use x509_cert::der::{Decode, Encode, oid::AssociatedOid};
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::certpolicy::{DisplayText, PolicyInformation, UserNotice};
use x509_cert::ext::pkix::constraints::name::GeneralSubtree;
use x509_cert::ext::pkix::crl::dp::DistributionPoint;
use x509_cert::ext::pkix::name::{DistributionPointName, GeneralName};
use x509_cert::ext::pkix::{
    AuthorityInfoAccessSyntax, AuthorityKeyIdentifier, BasicConstraints, CertificatePolicies,
    CrlDistributionPoints, ExtendedKeyUsage, KeyUsage, KeyUsages, NameConstraints, SubjectAltName,
    SubjectKeyIdentifier,
};

/// The contents of an issued certificate, as the transcript records them.
#[derive(Debug, Serialize)]
struct IssuedCertificate {
    /// SHA-256 of the certificate's DER.
    certificate_fingerprint: CertificateFingerprint,
    /// The string form `x509-cert` gives a name: most specific attribute
    /// first, RFC 4514 for the attributes RFC 4519 names, an upper-cased
    /// short name or `OID=#hex` for others.
    subject: String,
    /// The same form as `subject`.
    issuer: String,
    /// The serial's content octets in lowercase hex, without the zero octet
    /// DER puts before a high bit to keep a positive integer positive.
    serial: String,
    /// RFC 3339, UTC.
    not_before: String,
    /// RFC 3339, UTC.
    not_after: String,
    /// Fingerprint of the certified public key.
    public_key_fingerprint: KeyFingerprint,
    /// Every extension, in the order the certificate carries them.
    extensions: Vec<ExtensionRecord>,
}

/// One extension: which it is, whether it is critical, and its value.
#[derive(Debug, Serialize)]
struct ExtensionRecord {
    /// The extension's RFC 5280 name, or its dotted OID when Rite has no name
    /// for it.
    name: String,
    critical: bool,
    /// The decoded value for an extension Rite reads, or `{"der": hex}`.
    value: Value,
}

impl IssuedCertificate {
    /// Read the record from a certificate's DER.
    ///
    /// # Errors
    ///
    /// When the DER does not parse as a certificate, or its public key does
    /// not re-encode.
    fn read(der: &[u8]) -> Result<Self, String> {
        let cert =
            Certificate::from_der(der).map_err(|e| format!("certificate does not parse: {e}"))?;
        let tbs = cert.tbs_certificate();
        let spki_der = tbs
            .subject_public_key_info()
            .to_der()
            .map_err(|e| format!("certificate public key does not encode: {e}"))?;
        let public_key = PublicKeyDer::new(spki_der)
            .map_err(|e| format!("certificate public key is not usable: {e}"))?;
        let validity = tbs.validity();
        Ok(Self {
            certificate_fingerprint: CertificateFingerprint::of_der(der),
            subject: tbs.subject().to_string(),
            issuer: tbs.issuer().to_string(),
            serial: hex(serial_value(tbs.serial_number().as_bytes())),
            not_before: validity.not_before.to_date_time().to_string(),
            not_after: validity.not_after.to_date_time().to_string(),
            public_key_fingerprint: public_key.fingerprint(),
            extensions: tbs
                .extensions()
                .map(|exts| exts.iter().map(ExtensionRecord::of).collect())
                .unwrap_or_default(),
        })
    }
}

/// The record of the certificate `der`, as the operation's `outputs`.
///
/// # Errors
///
/// When the DER does not read back as a certificate, or the record does not
/// serialize.
pub(super) fn record(der: &[u8]) -> Result<Value, String> {
    let issued = IssuedCertificate::read(der)?;
    serde_json::to_value(&issued).map_err(|e| format!("record does not serialize: {e}"))
}

impl ExtensionRecord {
    fn of(ext: &Extension) -> Self {
        let bytes = ext.extn_value.as_bytes();
        let (name, value) = read(ext.extn_id, bytes);
        Self {
            name: name.map_or_else(|| ext.extn_id.to_string(), str::to_string),
            critical: ext.critical,
            value: value.unwrap_or_else(|| json!({ "der": hex(bytes) })),
        }
    }
}

/// The RFC 5280 name of an extension Rite reads, and its decoded value.
///
/// The name is `None` for an extension Rite does not read. The value is
/// `None`, and the caller records the DER, for such an extension, a value that
/// does not decode, or a form Rite does not write.
fn read(oid: ObjectIdentifier, bytes: &[u8]) -> (Option<&'static str>, Option<Value>) {
    match oid {
        BasicConstraints::OID => (
            Some("basicConstraints"),
            BasicConstraints::from_der(bytes)
                .ok()
                .map(|bc| json!({ "ca": bc.ca, "path_len": bc.path_len_constraint })),
        ),
        KeyUsage::OID => (
            Some("keyUsage"),
            KeyUsage::from_der(bytes)
                .ok()
                .map(|ku| json!(key_usage_names(ku))),
        ),
        ExtendedKeyUsage::OID => (
            Some("extKeyUsage"),
            ExtendedKeyUsage::from_der(bytes)
                .ok()
                .map(|eku| json!(eku.0.iter().map(key_purpose_name).collect::<Vec<_>>())),
        ),
        SubjectKeyIdentifier::OID => (
            Some("subjectKeyIdentifier"),
            SubjectKeyIdentifier::from_der(bytes)
                .ok()
                .map(|ski| json!(hex(ski.0.as_bytes()))),
        ),
        // Rite writes the key identifier alone.
        AuthorityKeyIdentifier::OID => (
            Some("authorityKeyIdentifier"),
            match AuthorityKeyIdentifier::from_der(bytes) {
                Ok(AuthorityKeyIdentifier {
                    key_identifier: Some(id),
                    authority_cert_issuer: None,
                    authority_cert_serial_number: None,
                }) => Some(json!({ "key_identifier": hex(id.as_bytes()) })),
                _ => None,
            },
        ),
        SubjectAltName::OID => (
            Some("subjectAltName"),
            SubjectAltName::from_der(bytes).ok().and_then(|san| {
                san.0
                    .iter()
                    .map(general_name)
                    .collect::<Option<Vec<_>>>()
                    .map(|names| json!(names))
            }),
        ),
        CertificatePolicies::OID => (
            Some("certificatePolicies"),
            CertificatePolicies::from_der(bytes)
                .ok()
                .and_then(|policies| {
                    policies
                        .0
                        .iter()
                        .map(policy)
                        .collect::<Option<Vec<_>>>()
                        .map(|policies| json!(policies))
                }),
        ),
        CrlDistributionPoints::OID => (
            Some("cRLDistributionPoints"),
            CrlDistributionPoints::from_der(bytes)
                .ok()
                .and_then(|points| {
                    points
                        .0
                        .iter()
                        .map(distribution_point)
                        .collect::<Option<Vec<_>>>()
                        .map(|points| json!(points.concat()))
                }),
        ),
        AuthorityInfoAccessSyntax::OID => (
            Some("authorityInfoAccess"),
            AuthorityInfoAccessSyntax::from_der(bytes)
                .ok()
                .and_then(|access| authority_info_access(&access)),
        ),
        NameConstraints::OID => (
            Some("nameConstraints"),
            NameConstraints::from_der(bytes)
                .ok()
                .and_then(|constraints| {
                    Some(json!({
                        "permitted": subtrees(constraints.permitted_subtrees.as_deref())?,
                        "excluded": subtrees(constraints.excluded_subtrees.as_deref())?,
                    }))
                }),
        ),
        // Its value is NULL: the extension is all it says.
        ID_PKIX_OCSP_NOCHECK => (
            Some("ocspNoCheck"),
            Null::from_der(bytes).ok().map(|_| json!(true)),
        ),
        _ => (None, None),
    }
}

/// A policy with a CPS URI and an explicit text at most, as Rite writes it.
fn policy(policy: &PolicyInformation) -> Option<Value> {
    let mut record = serde_json::Map::new();
    record.insert(
        "oid".to_string(),
        json!(policy.policy_identifier.to_string()),
    );
    for qualifier in policy.policy_qualifiers.iter().flatten() {
        let value = qualifier.qualifier.as_ref()?;
        match qualifier.policy_qualifier_id {
            ID_QT_CPS => {
                let uri: Ia5String = value.decode_as().ok()?;
                record.insert("cps_uri".to_string(), json!(uri.to_string()));
            }
            ID_QT_UNOTICE => match value.decode_as::<UserNotice>().ok()? {
                UserNotice {
                    notice_ref: None,
                    explicit_text: Some(DisplayText::Utf8String(text)),
                } => {
                    record.insert("explicit_text".to_string(), json!(text));
                }
                _ => return None,
            },
            _ => return None,
        }
    }
    Some(Value::Object(record))
}

/// The names of a distribution point that gives only full names.
fn distribution_point(point: &DistributionPoint) -> Option<Vec<String>> {
    match point {
        DistributionPoint {
            distribution_point: Some(DistributionPointName::FullName(names)),
            reasons: None,
            crl_issuer: None,
        } => names.iter().map(general_name).collect(),
        _ => None,
    }
}

/// The issuer's certificate and OCSP locations, when those are all there is.
fn authority_info_access(access: &AuthorityInfoAccessSyntax) -> Option<Value> {
    let (mut ca_issuers, mut ocsp) = (Vec::new(), Vec::new());
    for description in &access.0 {
        let location = general_name(&description.access_location)?;
        match description.access_method {
            ID_AD_CA_ISSUERS => ca_issuers.push(location),
            ID_AD_OCSP => ocsp.push(location),
            _ => return None,
        }
    }
    Some(json!({ "ca_issuers": ca_issuers, "ocsp": ocsp }))
}

/// Name spaces as a step writes them: `DNS:`, `email:`, `URI:`, `DN:`, or
/// `IP:` with a prefix length. A subtree with bounds Rite does not write, or
/// an address mask that is not a prefix, reads as nothing.
fn subtrees(subtrees: Option<&[GeneralSubtree]>) -> Option<Vec<String>> {
    subtrees
        .unwrap_or_default()
        .iter()
        .map(|subtree| {
            if subtree.minimum != 0 || subtree.maximum.is_some() {
                return None;
            }
            match &subtree.base {
                GeneralName::DirectoryName(name) => Some(format!("DN:{name}")),
                GeneralName::IpAddress(octets) => address_range(octets.as_bytes()),
                name => general_name(name),
            }
        })
        .collect()
}

/// `IP:address/prefix` for an address followed by its mask.
fn address_range(bytes: &[u8]) -> Option<String> {
    let (address, mask) = bytes.split_at_checked(bytes.len() / 2)?;
    let address = match address {
        &[a, b, c, d] => std::net::IpAddr::from([a, b, c, d]),
        bytes => std::net::IpAddr::from(<[u8; 16]>::try_from(bytes).ok()?),
    };
    let prefix: u32 = mask.iter().map(|byte| byte.leading_ones()).sum();
    // A prefix mask is ones, then zeros.
    let ones = mask.iter().map(|byte| byte.count_ones()).sum::<u32>();
    let contiguous = ones == prefix
        && mask
            .iter()
            .skip_while(|byte| **byte == 0xff)
            .skip(1)
            .all(|byte| *byte == 0);
    contiguous.then(|| format!("IP:{address}/{prefix}"))
}

/// An extension's RFC 5280 name, or its dotted OID when Rite has none.
pub(super) fn extension_name(oid: ObjectIdentifier) -> String {
    read(oid, &[])
        .0
        .map_or_else(|| oid.to_string(), str::to_string)
}

/// The keyUsage bits that are set, by their RFC 5280 names.
fn key_usage_names(ku: KeyUsage) -> Vec<&'static str> {
    [
        (KeyUsages::DigitalSignature, "digitalSignature"),
        (KeyUsages::NonRepudiation, "nonRepudiation"),
        (KeyUsages::KeyEncipherment, "keyEncipherment"),
        (KeyUsages::DataEncipherment, "dataEncipherment"),
        (KeyUsages::KeyAgreement, "keyAgreement"),
        (KeyUsages::KeyCertSign, "keyCertSign"),
        (KeyUsages::CRLSign, "cRLSign"),
        (KeyUsages::EncipherOnly, "encipherOnly"),
        (KeyUsages::DecipherOnly, "decipherOnly"),
    ]
    .into_iter()
    .filter(|(bit, _)| ku.0.contains(*bit))
    .map(|(_, name)| name)
    .collect()
}

/// A key purpose by its RFC 5280 name, or its dotted OID. A name never
/// contains a dot, so the two cannot be confused.
fn key_purpose_name(oid: &ObjectIdentifier) -> String {
    let name = match *oid {
        ID_KP_SERVER_AUTH => "serverAuth",
        ID_KP_CLIENT_AUTH => "clientAuth",
        ID_KP_CODE_SIGNING => "codeSigning",
        ID_KP_EMAIL_PROTECTION => "emailProtection",
        ID_KP_TIME_STAMPING => "timeStamping",
        ID_KP_OCSP_SIGNING => "OCSPSigning",
        _ => return oid.to_string(),
    };
    name.to_string()
}

/// A subject alternative name as `DNS:`, `IP:` or `email:`, the forms
/// `generate_csr` takes, or `URI:`, which a CSR from outside may carry. `None`
/// for any other name type, so the caller records the DER.
fn general_name(name: &GeneralName) -> Option<String> {
    match name {
        GeneralName::DnsName(dns) => Some(format!("DNS:{dns}")),
        GeneralName::Rfc822Name(email) => Some(format!("email:{email}")),
        GeneralName::UniformResourceIdentifier(uri) => Some(format!("URI:{uri}")),
        GeneralName::IpAddress(octets) => {
            let ip = match octets.as_bytes() {
                &[a, b, c, d] => std::net::IpAddr::from([a, b, c, d]),
                bytes => std::net::IpAddr::from(<[u8; 16]>::try_from(bytes).ok()?),
            };
            Some(format!("IP:{ip}"))
        }
        _ => None,
    }
}

/// An INTEGER's content octets without the zero octet DER puts before a
/// high bit. Other octets are kept as they are: a negative serial, which
/// RFC 5280 forbids and Rite never draws, keeps its two's complement form.
fn serial_value(content: &[u8]) -> &[u8] {
    match content {
        [0x00, next, ..] if *next >= 0x80 => content.get(1..).unwrap_or(content),
        _ => content,
    }
}

fn hex(bytes: &[u8]) -> String {
    base16ct::lower::encode_string(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_cert::der::asn1::OctetString;

    #[test]
    fn a_serial_is_recorded_without_its_sign_octet() {
        assert_eq!(hex(serial_value(&[0x00, 0xdd, 0x11])), "dd11");
        assert_eq!(hex(serial_value(&[0x7f, 0x00])), "7f00");
        assert_eq!(hex(serial_value(&[0x00])), "00");
        assert_eq!(hex(serial_value(&[0x00, 0x7f])), "007f");
        assert_eq!(hex(serial_value(&[0xff, 0x01])), "ff01");
    }

    /// An extension Rite does not read is recorded whole, so nothing a
    /// certificate carries is left out of the record.
    #[test]
    fn an_unread_extension_is_recorded_as_der() {
        // The Certificate Transparency precertificate poison.
        let ext = Extension {
            extn_id: ObjectIdentifier::new_unwrap("1.3.6.1.4.1.11129.2.4.3"),
            critical: true,
            extn_value: OctetString::new([0x05, 0x00]).unwrap(),
        };
        let record = ExtensionRecord::of(&ext);
        assert_eq!(record.name, "1.3.6.1.4.1.11129.2.4.3");
        assert_eq!(record.value, json!({ "der": "0500" }));
    }

    /// An authority key identifier naming the issuer by name and serial is
    /// not a form Rite writes, so it is kept as DER rather than half-read.
    #[test]
    fn an_issuer_and_serial_authority_key_identifier_is_recorded_as_der() {
        let aki = AuthorityKeyIdentifier {
            key_identifier: Some(OctetString::new([1, 2, 3]).unwrap()),
            authority_cert_issuer: None,
            authority_cert_serial_number: Some(
                x509_cert::serial_number::SerialNumber::new(&[7]).unwrap(),
            ),
        };
        let ext = Extension {
            extn_id: AuthorityKeyIdentifier::OID,
            critical: false,
            extn_value: OctetString::new(aki.to_der().unwrap()).unwrap(),
        };
        let record = ExtensionRecord::of(&ext);
        assert_eq!(record.name, "authorityKeyIdentifier");
        assert!(record.value.get("der").is_some());
    }
}
