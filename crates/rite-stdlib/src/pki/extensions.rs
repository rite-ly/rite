//! The extensions of an issued certificate, encoded.
//!
//! The profile and the step fix them as typed values (see
//! [`CertificateExtensions`]). This module writes them in DER, in a fixed
//! order, with the criticality each one has. The key identifiers derive from
//! the keys, and the caller adds them.

use rite_model::params::{
    AltName, AuthorityInfoAccess, CertificateExtensions, CertificatePolicy, KeyPurpose,
    KeyUsageBit, NameSubtree, SanSource, SubjectAltName, Uri,
};
use x509_cert::der::asn1::{Ia5String, Null, ObjectIdentifier, OctetString};
use x509_cert::der::flagset::FlagSet;
use x509_cert::der::oid::AssociatedOid;
use x509_cert::der::oid::db::rfc5912::{ID_AD_CA_ISSUERS, ID_AD_OCSP, ID_QT_CPS, ID_QT_UNOTICE};
use x509_cert::der::oid::db::rfc6960::ID_PKIX_OCSP_NOCHECK;
use x509_cert::der::{Any, Encode, EncodeValue, Tagged};
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::certpolicy::{
    DisplayText, PolicyInformation, PolicyQualifierInfo, UserNotice,
};
use x509_cert::ext::pkix::constraints::name::{GeneralSubtree, GeneralSubtrees};
use x509_cert::ext::pkix::crl::dp::DistributionPoint;
use x509_cert::ext::pkix::name::{DistributionPointName, GeneralName};
use x509_cert::ext::pkix::{
    AccessDescription, AuthorityInfoAccessSyntax, BasicConstraints, CertificatePolicies,
    CrlDistributionPoints, ExtendedKeyUsage, KeyUsage, KeyUsages, NameConstraints,
};
use x509_cert::name::Name;
use x509_cert::request::{CertReq, ExtensionReq};

/// The extensions `extensions` gives, in DER, in the order RFC 5280 lists
/// them. `requested` holds the CSR's requested extensions, which
/// `subject_alt_name: from_csr` copies.
///
/// `subject_is_empty` makes the subjectAltName critical, as RFC 5280 section
/// 4.2.1.6 requires when it is the only name.
pub(super) fn encode(
    extensions: &CertificateExtensions,
    requested: &[Extension],
    subject_is_empty: bool,
) -> Result<Vec<Extension>, String> {
    let mut out = Vec::new();
    if let Some(bc) = extensions.basic_constraints {
        let value = BasicConstraints {
            ca: bc.ca,
            path_len_constraint: bc.path_len,
        };
        out.push(extension(BasicConstraints::OID, true, &value)?);
    }
    if let Some(usages) = &extensions.key_usage {
        let bits = usages
            .iter()
            .fold(FlagSet::<KeyUsages>::default(), |bits, bit| {
                bits | key_usage(*bit)
            });
        out.push(extension(KeyUsage::OID, true, &KeyUsage(bits))?);
    }
    if let Some(purposes) = &extensions.extended_key_usage {
        let oids = purposes.iter().map(purpose_oid).collect::<Result<_, _>>()?;
        out.push(extension(
            ExtendedKeyUsage::OID,
            false,
            &ExtendedKeyUsage(oids),
        )?);
    }
    if let Some(policies) = &extensions.certificate_policies {
        out.push(certificate_policies(policies)?);
    }
    if let Some(uris) = &extensions.crl_distribution_points {
        out.push(crl_distribution_points(uris)?);
    }
    if let Some(access) = &extensions.authority_info_access {
        out.push(authority_info_access(access)?);
    }
    if let Some(constraints) = &extensions.name_constraints {
        let value = NameConstraints {
            permitted_subtrees: subtrees(&constraints.permitted)?,
            excluded_subtrees: subtrees(&constraints.excluded)?,
        };
        out.push(extension(
            NameConstraints::OID,
            constraints.critical,
            &value,
        )?);
    }
    match &extensions.subject_alt_name {
        Some(SubjectAltName::Names(names)) => {
            let names = names.iter().map(alt_name).collect::<Result<_, _>>()?;
            out.push(extension(
                x509_cert::ext::pkix::SubjectAltName::OID,
                subject_is_empty,
                &x509_cert::ext::pkix::SubjectAltName(names),
            )?);
        }
        Some(SubjectAltName::Source(SanSource::FromCsr)) => {
            let requested_san = requested
                .iter()
                .find(|ext| ext.extn_id == x509_cert::ext::pkix::SubjectAltName::OID)
                .ok_or(
                    "'subject_alt_name' is from_csr, and the CSR requests no subjectAltName. \
                     Give the names in 'extensions.subject_alt_name', or use a CSR that \
                     requests them",
                )?;
            out.push(Extension {
                critical: subject_is_empty,
                ..requested_san.clone()
            });
        }
        None => {}
    }
    if extensions.ocsp_no_check == Some(true) {
        out.push(extension(ID_PKIX_OCSP_NOCHECK, false, &Null)?);
    }
    Ok(out)
}

/// The extensions of `requested` that `written` does not carry with the
/// value requested: left out, or replaced by the profile or the step.
/// `written` is the whole set, key identifiers included, so a requested
/// identifier equal to the one written is not reported.
pub(super) fn not_carried(requested: &[Extension], written: &[Extension]) -> Vec<ObjectIdentifier> {
    requested
        .iter()
        .filter(|requested| {
            !written.iter().any(|ext| {
                ext.extn_id == requested.extn_id && ext.extn_value == requested.extn_value
            })
        })
        .map(|ext| ext.extn_id)
        .collect()
}

fn certificate_policies(policies: &[CertificatePolicy]) -> Result<Extension, String> {
    let policies = policies
        .iter()
        .map(|policy| {
            let mut qualifiers = Vec::new();
            if let Some(uri) = &policy.cps_uri {
                qualifiers.push(PolicyQualifierInfo {
                    policy_qualifier_id: ID_QT_CPS,
                    qualifier: Some(any(&ia5(uri.as_str())?)?),
                });
            }
            if let Some(text) = &policy.explicit_text {
                let notice = UserNotice {
                    notice_ref: None,
                    explicit_text: Some(DisplayText::Utf8String(text.as_str().to_string())),
                };
                qualifiers.push(PolicyQualifierInfo {
                    policy_qualifier_id: ID_QT_UNOTICE,
                    qualifier: Some(any(&notice)?),
                });
            }
            Ok(PolicyInformation {
                policy_identifier: oid(policy.oid.as_str())?,
                policy_qualifiers: (!qualifiers.is_empty()).then_some(qualifiers),
            })
        })
        .collect::<Result<_, String>>()?;
    extension(
        CertificatePolicies::OID,
        false,
        &CertificatePolicies(policies),
    )
}

fn crl_distribution_points(uris: &[Uri]) -> Result<Extension, String> {
    let points = uris
        .iter()
        .map(|uri| {
            Ok(DistributionPoint {
                distribution_point: Some(DistributionPointName::FullName(vec![uri_name(uri)?])),
                reasons: None,
                crl_issuer: None,
            })
        })
        .collect::<Result<_, String>>()?;
    extension(
        CrlDistributionPoints::OID,
        false,
        &CrlDistributionPoints(points),
    )
}

fn authority_info_access(access: &AuthorityInfoAccess) -> Result<Extension, String> {
    let described = |method, uris: &[Uri]| {
        uris.iter()
            .map(move |uri| {
                Ok(AccessDescription {
                    access_method: method,
                    access_location: uri_name(uri)?,
                })
            })
            .collect::<Result<Vec<_>, String>>()
    };
    let mut descriptions = described(ID_AD_OCSP, &access.ocsp)?;
    descriptions.extend(described(ID_AD_CA_ISSUERS, &access.ca_issuers)?);
    extension(
        AuthorityInfoAccessSyntax::OID,
        false,
        &AuthorityInfoAccessSyntax(descriptions),
    )
}

/// Whether `name` has no attribute, as a subject left to its alternative
/// names is.
pub(super) fn is_empty_name(name: &Name) -> bool {
    name.to_der().is_ok_and(|der| der == [0x30, 0x00])
}

fn extension(
    id: ObjectIdentifier,
    critical: bool,
    value: &impl Encode,
) -> Result<Extension, String> {
    let der = value
        .to_der()
        .map_err(|e| format!("extension {id} does not encode: {e}"))?;
    Ok(Extension {
        extn_id: id,
        critical,
        extn_value: OctetString::new(der).map_err(|e| format!("extension {id}: {e}"))?,
    })
}

/// The extensions a CSR's extensionRequest attribute holds. A value that
/// does not decode holds none.
pub(super) fn requested_extensions(csr: &CertReq) -> Vec<Extension> {
    csr.info
        .attributes
        .iter()
        .filter(|attr| attr.oid == ExtensionReq::OID)
        .flat_map(|attr| attr.values.iter())
        .filter_map(|value| value.decode_as::<Vec<Extension>>().ok())
        .flatten()
        .collect()
}

fn key_usage(bit: KeyUsageBit) -> KeyUsages {
    match bit {
        KeyUsageBit::DigitalSignature => KeyUsages::DigitalSignature,
        KeyUsageBit::NonRepudiation => KeyUsages::NonRepudiation,
        KeyUsageBit::KeyEncipherment => KeyUsages::KeyEncipherment,
        KeyUsageBit::DataEncipherment => KeyUsages::DataEncipherment,
        KeyUsageBit::KeyAgreement => KeyUsages::KeyAgreement,
        KeyUsageBit::KeyCertSign => KeyUsages::KeyCertSign,
        KeyUsageBit::CrlSign => KeyUsages::CRLSign,
        KeyUsageBit::EncipherOnly => KeyUsages::EncipherOnly,
        KeyUsageBit::DecipherOnly => KeyUsages::DecipherOnly,
    }
}

fn purpose_oid(purpose: &KeyPurpose) -> Result<ObjectIdentifier, String> {
    oid(purpose.oid())
}

fn oid(dotted: &str) -> Result<ObjectIdentifier, String> {
    ObjectIdentifier::new(dotted).map_err(|e| format!("OID {dotted} does not encode: {e}"))
}

fn ia5(text: &str) -> Result<Ia5String, String> {
    Ia5String::new(text).map_err(|e| format!("'{text}' is not an IA5String: {e}"))
}

fn any<T: EncodeValue + Tagged>(value: &T) -> Result<Any, String> {
    Any::encode_from(value).map_err(|e| format!("a policy qualifier does not encode: {e}"))
}

fn uri_name(uri: &Uri) -> Result<GeneralName, String> {
    Ok(GeneralName::UniformResourceIdentifier(ia5(uri.as_str())?))
}

pub(super) fn alt_name(name: &AltName) -> Result<GeneralName, String> {
    Ok(match name {
        AltName::Dns(name) => GeneralName::DnsName(ia5(name)?),
        AltName::Ip(address) => GeneralName::from(*address),
        AltName::Email(name) => GeneralName::Rfc822Name(ia5(name)?),
        AltName::Uri(uri) => uri_name(uri)?,
    })
}

fn subtrees(names: &[NameSubtree]) -> Result<Option<GeneralSubtrees>, String> {
    if names.is_empty() {
        return Ok(None);
    }
    names
        .iter()
        .map(|name| {
            Ok(GeneralSubtree {
                base: subtree_base(name)?,
                minimum: 0,
                maximum: None,
            })
        })
        .collect::<Result<_, String>>()
        .map(Some)
}

/// A name space as RFC 5280 section 4.2.1.10 writes it. An address range is
/// the address followed by its mask.
fn subtree_base(name: &NameSubtree) -> Result<GeneralName, String> {
    Ok(match name {
        NameSubtree::Dns(name) => GeneralName::DnsName(ia5(name)?),
        NameSubtree::Email(name) => GeneralName::Rfc822Name(ia5(name)?),
        NameSubtree::Uri(name) => GeneralName::UniformResourceIdentifier(ia5(name)?),
        NameSubtree::Directory(dn) => GeneralName::DirectoryName(
            dn.parse::<Name>()
                .map_err(|e| format!("'DN:{dn}' is not an RFC 4514 name: {e}"))?,
        ),
        NameSubtree::Ip(address, prefix) => {
            let prefix = u32::from(*prefix);
            // The top `prefix` bits set. A shift by the whole width is none.
            let (mut octets, mask) = match address {
                std::net::IpAddr::V4(v4) => (
                    v4.octets().to_vec(),
                    u32::MAX
                        .checked_shl(32_u32.saturating_sub(prefix))
                        .unwrap_or(0)
                        .to_be_bytes()
                        .to_vec(),
                ),
                std::net::IpAddr::V6(v6) => (
                    v6.octets().to_vec(),
                    u128::MAX
                        .checked_shl(128_u32.saturating_sub(prefix))
                        .unwrap_or(0)
                        .to_be_bytes()
                        .to_vec(),
                ),
            };
            octets.extend(mask);
            GeneralName::IpAddress(OctetString::new(octets).map_err(|e| format!("'{name}': {e}"))?)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_range_is_the_address_and_its_mask() {
        let base = |s: &str| subtree_base(&NameSubtree::try_from(s.to_string()).unwrap()).unwrap();
        let GeneralName::IpAddress(v4) = base("IP:192.0.2.0/23") else {
            panic!()
        };
        assert_eq!(v4.as_bytes(), [192, 0, 2, 0, 255, 255, 254, 0]);
        let GeneralName::IpAddress(v6) = base("IP:2001:db8::/33") else {
            panic!()
        };
        let mut expected = vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        expected.extend([
            0xff, 0xff, 0xff, 0xff, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ]);
        assert_eq!(v6.as_bytes(), expected);
        let GeneralName::IpAddress(all) = base("IP:0.0.0.0/0") else {
            panic!()
        };
        assert_eq!(all.as_bytes(), [0; 8]);
    }
}
