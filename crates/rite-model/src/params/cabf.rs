//! The CA/Browser Forum TLS Baseline Requirements, for the profiles
//! `cabf_tls_root` and `cabf_tls_sub_ca`.
//!
//! Only the MUST and MUST NOT rules of the CA certificate profiles are
//! checked; a SHOULD is left to the CA. Each message names the clause of the
//! version in [`TLS_BR`].

use crate::CertProfile;

use super::extensions::{CertificatePolicy, Issuance, KeyPurpose, KeyType, KeyUsageBit, Signing};
use super::pki::SECONDS_PER_DAY as DAY;

/// The version of the Baseline Requirements the rules follow.
pub(super) const TLS_BR: &str = "TLS BR 2.2.8";

/// anyPolicy (RFC 5280 section 4.2.1.4).
const ANY_POLICY: &str = "2.5.29.32.0";

/// The Reserved Certificate Policy Identifiers for TLS (TLS BR 7.1.6.1): EV,
/// DV, OV and IV.
const RESERVED_POLICIES: [&str; 4] = [
    "2.23.140.1.1",
    "2.23.140.1.2.1",
    "2.23.140.1.2.2",
    "2.23.140.1.2.3",
];

/// Extended key usages a TLS sub-CA must not carry (TLS BR 7.1.2.10.6):
/// codeSigning, emailProtection, timeStamping, `OCSPSigning`,
/// anyExtendedKeyUsage and the Precertificate Signing Certificate.
const FORBIDDEN_PURPOSES: [&str; 6] = [
    "1.3.6.1.5.5.7.3.3",
    "1.3.6.1.5.5.7.3.4",
    "1.3.6.1.5.5.7.3.8",
    "1.3.6.1.5.5.7.3.9",
    "2.5.29.37.0",
    "1.3.6.1.4.1.11129.2.4.4",
];

/// What the TLS Baseline Requirements forbid in `issuance` under `profile`.
pub(super) fn tls_problems(
    profile: CertProfile,
    issuance: &Issuance<'_>,
    problems: &mut Vec<String>,
) {
    let extensions = issuance.extensions;
    let root = profile.is_root();
    let mut refuse = |message: String| problems.push(format!("profile {profile}: {message}"));

    // 7.1.2.10.7: keyCertSign and cRLSign, and digitalSignature at most.
    let usages = extensions.key_usage.as_deref().unwrap_or_default();
    if !usages.contains(&KeyUsageBit::CrlSign) {
        refuse("'key_usage' needs crl_sign (TLS BR 7.1.2.10.7)".to_string());
    }
    if let Some(bit) = usages.iter().find(|bit| {
        !matches!(
            bit,
            KeyUsageBit::DigitalSignature | KeyUsageBit::KeyCertSign | KeyUsageBit::CrlSign
        )
    }) {
        refuse(format!(
            "'key_usage' may hold only key_cert_sign, crl_sign and digital_signature, and has \
             {bit} (TLS BR 7.1.2.10.7)"
        ));
    }

    // 7.1.2.10.5, for a root when present and a sub-CA always.
    match &extensions.certificate_policies {
        Some(policies) => {
            for message in policy_problems(policies) {
                refuse(message);
            }
        }
        None if !root => {
            refuse("needs 'certificate_policies' (TLS BR 7.1.2.6.1)".to_string());
        }
        None => {}
    }

    // 7.1.2.10.3: an HTTP URL for each location.
    if let Some(access) = &extensions.authority_info_access {
        for uri in access.ca_issuers.iter().chain(&access.ocsp) {
            if uri.scheme() != "http" {
                refuse(format!(
                    "'authority_info_access' gives {uri}, and each location must be an \
                     http URL (TLS BR 7.1.2.10.3)"
                ));
            }
        }
    }

    if root {
        // 7.1.2.1.2.
        if extensions.extended_key_usage.is_some() {
            refuse("a root has no 'extended_key_usage' (TLS BR 7.1.2.1.2)".to_string());
        }
        // 7.1.2.1.1, with notAfter inside the period (TLS BR 1.6.1, from
        // RFC 5280).
        if let Some(period) = issuance.period
            && !(2922 * DAY..=9132 * DAY).contains(&period)
        {
            refuse(format!(
                "a root is valid for 2922 to 9132 days, and this one for {} (TLS BR \
                 7.1.2.1.1)",
                length(period)
            ));
        }
    } else {
        // 7.1.2.11.2.
        match &extensions.crl_distribution_points {
            None => refuse("needs 'crl_distribution_points' (TLS BR 7.1.2.11.2)".to_string()),
            Some(uris) => {
                if let Some(uri) = uris.iter().find(|uri| uri.scheme() != "http") {
                    refuse(format!(
                        "'crl_distribution_points' gives {uri}, and each must be an http URL \
                         (TLS BR 7.1.2.11.2)"
                    ));
                }
            }
        }
        // 7.1.2.10.6.
        let purposes = extensions.extended_key_usage.as_deref().unwrap_or_default();
        if !purposes.contains(&KeyPurpose::ServerAuth) {
            refuse("'extended_key_usage' needs server_auth (TLS BR 7.1.2.10.6)".to_string());
        }
        if let Some(purpose) = purposes
            .iter()
            .find(|purpose| FORBIDDEN_PURPOSES.contains(&purpose.oid()))
        {
            refuse(format!(
                "'extended_key_usage' has {purpose}, which a TLS CA must not carry (TLS BR \
                 7.1.2.10.6)"
            ));
        }
    }

    if let Some(signing) = &issuance.signing {
        for message in signing_problems(root, signing) {
            refuse(message);
        }
    }
}

/// A validity period's length in days, and the seconds left over.
fn length(period: u64) -> String {
    match period % DAY {
        0 => format!("{} days", period / DAY),
        1 => format!("{} days and 1 second", period / DAY),
        seconds => format!("{} days and {seconds} seconds", period / DAY),
    }
}

/// 7.1.2.10.5: anyPolicy alone, or exactly one Reserved Certificate Policy
/// Identifier and no anyPolicy; a CPS URI as the only qualifier, over HTTP.
fn policy_problems(policies: &[CertificatePolicy]) -> Vec<String> {
    let mut problems = Vec::new();
    let oids: Vec<&str> = policies.iter().map(|policy| policy.oid.as_str()).collect();
    let reserved = oids
        .iter()
        .filter(|oid| RESERVED_POLICIES.contains(oid))
        .count();
    let any_policy = oids.contains(&ANY_POLICY);
    if any_policy && oids.len() > 1 {
        problems.push(
            "'certificate_policies' has anyPolicy beside other policies, and anyPolicy must \
             be the only one (TLS BR 7.1.2.10.5)"
                .to_string(),
        );
    } else if !any_policy && reserved != 1 {
        problems.push(format!(
            "'certificate_policies' needs exactly one of the reserved TLS policies ({}), or \
             anyPolicy alone, and has {reserved} (TLS BR 7.1.2.10.5)",
            RESERVED_POLICIES.join(", ")
        ));
    }
    for policy in policies {
        if policy.explicit_text.is_some() {
            problems.push(format!(
                "policy {} has 'explicit_text', and a TLS CA certificate takes a CPS URI as \
                 its only qualifier (TLS BR 7.1.2.10.5)",
                policy.oid
            ));
        }
        if let Some(uri) = &policy.cps_uri
            && !matches!(uri.scheme().as_str(), "http" | "https")
        {
            problems.push(format!(
                "policy {} gives the CPS URI {uri}, and it must be an http or https URL (TLS \
                 BR 7.1.2.10.5)",
                policy.oid
            ));
        }
    }
    problems
}

/// The rules on the keys, the subject and notBefore, which only the run
/// knows.
fn signing_problems(root: bool, signing: &Signing) -> Vec<String> {
    let mut problems = Vec::new();
    // 6.1.5 and 7.1.3.1.
    let allowed = |key: &KeyType| match key {
        KeyType::Rsa { bits } => *bits >= 2048 && bits % 8 == 0,
        KeyType::EcdsaP256 | KeyType::EcdsaP384 | KeyType::EcdsaP521 => true,
        KeyType::Other(_) => false,
    };
    // A root's issuer key is its subject key.
    let keys = [
        ("subject", &signing.subject_key),
        ("issuer", &signing.issuer_key),
    ];
    for (whose, key) in keys.into_iter().take(if root { 1 } else { 2 }) {
        if !allowed(key) {
            problems.push(format!(
                "the {whose} key is {key}, and the TLS Baseline Requirements allow only RSA \
                 of 2048 bits or more, a multiple of 8, and ECDSA on P-256, P-384 or P-521 \
                 (TLS BR 6.1.5)"
            ));
        }
    }
    // 7.1.2.10.2: countryName, organizationName and commonName, and no
    // organizationalUnitName.
    for (oid, name) in [
        ("2.5.4.6", "countryName (C)"),
        ("2.5.4.10", "organizationName (O)"),
        ("2.5.4.3", "commonName (CN)"),
    ] {
        if !signing.subject_attributes.iter().any(|attr| attr == oid) {
            problems.push(format!(
                "the CSR's subject has no {name}, which a CA certificate must have (TLS BR \
                 7.1.2.10.2)"
            ));
        }
    }
    if signing
        .subject_attributes
        .iter()
        .any(|attr| attr == "2.5.4.11")
    {
        problems.push(
            "the CSR's subject has an organizationalUnitName (OU), which a TLS CA \
             certificate must not have (TLS BR 7.1.2.10.2)"
                .to_string(),
        );
    }
    // 7.1.2.1.1 and 7.1.2.10.1: notBefore between one day before signing and
    // the time of signing.
    if signing.not_before > signing.now {
        problems.push(
            "'not_before' is after the time of signing, and must not be (TLS BR 7.1.2.10.1)"
                .to_string(),
        );
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::extensions::{CertificateExtensions, Issuer};

    fn problems(
        profile: CertProfile,
        with: serde_json::Value,
        issuer: Issuer,
        signing: Option<Signing>,
    ) -> Vec<String> {
        problems_over(profile, with, issuer, 3650 * DAY, signing)
    }

    /// [`problems`] for a validity period of `period` seconds.
    fn problems_over(
        profile: CertProfile,
        with: serde_json::Value,
        issuer: Issuer,
        period: u64,
        signing: Option<Signing>,
    ) -> Vec<String> {
        let step: CertificateExtensions = serde_json::from_value(with).unwrap();
        let extensions = CertificateExtensions::of_profile(profile, false).with(&step);
        profile.problems(&Issuance {
            extensions: &extensions,
            issuer,
            period: Some(period),
            signing,
        })
    }

    fn sub_ca(with: serde_json::Value) -> Vec<String> {
        problems(
            CertProfile::CabfTlsSubCa,
            with,
            Issuer::Certificate(None),
            None,
        )
    }

    fn good_sub_ca() -> serde_json::Value {
        serde_json::json!({
            "certificate_policies": [{ "oid": "2.23.140.1.2.2" }],
            "crl_distribution_points": ["http://crl.example/root.crl"],
        })
    }

    /// `with` with `key` set to `value`.
    fn set(mut with: serde_json::Value, key: &str, value: serde_json::Value) -> serde_json::Value {
        if let Some(object) = with.as_object_mut() {
            object.insert(key.to_string(), value);
        }
        with
    }

    fn signing() -> Signing {
        Signing {
            subject_key: KeyType::EcdsaP384,
            issuer_key: KeyType::Rsa { bits: 4096 },
            subject_attributes: vec!["2.5.4.6".into(), "2.5.4.10".into(), "2.5.4.3".into()],
            not_before: 1_000,
            now: 1_000,
        }
    }

    fn one(found: &[String], expected: &str) {
        assert!(
            matches!(found, [only] if only.contains(expected)),
            "{expected}: {found:?}"
        );
    }

    #[test]
    fn the_profiles_pass_with_what_the_ca_gives() {
        assert_eq!(
            problems(
                CertProfile::CabfTlsRoot,
                serde_json::json!({}),
                Issuer::SelfSigned,
                Some(signing())
            ),
            Vec::<String>::new()
        );
        assert_eq!(
            problems(
                CertProfile::CabfTlsSubCa,
                good_sub_ca(),
                Issuer::Certificate(None),
                Some(signing())
            ),
            Vec::<String>::new()
        );
        let any_policy = serde_json::json!({
            "certificate_policies": [{ "oid": "2.5.29.32.0", "cps_uri": "https://pki.example/cps" }],
            "crl_distribution_points": ["http://crl.example/root.crl"],
        });
        assert_eq!(sub_ca(any_policy), Vec::<String>::new());
    }

    #[test]
    fn a_sub_ca_needs_its_policy_and_crl() {
        let found = sub_ca(serde_json::json!({}));
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(
            found
                .iter()
                .any(|m| m.contains("needs 'certificate_policies'"))
        );
        assert!(
            found
                .iter()
                .any(|m| m.contains("needs 'crl_distribution_points'"))
        );
    }

    #[test]
    fn a_sub_ca_policy_is_one_reserved_identifier_or_any_policy_alone() {
        for (policies, expected) in [
            (
                serde_json::json!([{ "oid": "1.3.6.1.4.1.99999.1" }]),
                "has 0",
            ),
            (
                serde_json::json!([{ "oid": "2.23.140.1.2.1" }, { "oid": "2.23.140.1.2.2" }]),
                "has 2",
            ),
            (
                serde_json::json!([{ "oid": "2.5.29.32.0" }, { "oid": "2.23.140.1.2.2" }]),
                "anyPolicy must be the only one",
            ),
            (
                serde_json::json!([{ "oid": "2.23.140.1.2.2", "explicit_text": "x" }]),
                "has 'explicit_text'",
            ),
            (
                serde_json::json!([{ "oid": "2.23.140.1.2.2", "cps_uri": "ldap://pki.example" }]),
                "must be an http or https URL",
            ),
        ] {
            let with = set(good_sub_ca(), "certificate_policies", policies);
            one(&sub_ca(with), expected);
        }
    }

    #[test]
    fn a_sub_ca_serves_tls_only() {
        for (purposes, expected) in [
            (serde_json::json!(["client_auth"]), "needs server_auth"),
            (
                serde_json::json!(["server_auth", "code_signing"]),
                "has code_signing",
            ),
            (
                serde_json::json!(["server_auth", "2.5.29.37.0"]),
                "has 2.5.29.37.0",
            ),
        ] {
            let with = set(good_sub_ca(), "extended_key_usage", purposes);
            one(&sub_ca(with), expected);
        }
        let both = set(
            good_sub_ca(),
            "extended_key_usage",
            serde_json::json!(["server_auth", "client_auth"]),
        );
        assert_eq!(sub_ca(both), Vec::<String>::new());
    }

    #[test]
    fn locations_are_http() {
        let with = set(
            good_sub_ca(),
            "crl_distribution_points",
            serde_json::json!(["https://crl.example/root.crl"]),
        );
        one(&sub_ca(with), "each must be an http URL");
        let with = set(
            good_sub_ca(),
            "authority_info_access",
            serde_json::json!({ "ca_issuers": ["https://pki.example/root.crt"] }),
        );
        one(&sub_ca(with), "each location must be an http URL");
    }

    #[test]
    fn a_ca_key_usage_is_limited() {
        let with = set(
            good_sub_ca(),
            "key_usage",
            serde_json::json!(["key_cert_sign", "crl_sign", "key_encipherment"]),
        );
        one(&sub_ca(with), "has key_encipherment");
        let with = set(
            good_sub_ca(),
            "key_usage",
            serde_json::json!(["key_cert_sign", "crl_sign", "digital_signature"]),
        );
        assert_eq!(sub_ca(with), Vec::<String>::new());
    }

    #[test]
    fn a_root_keeps_to_its_validity_and_has_no_purpose() {
        let root = |with, period| {
            problems_over(
                CertProfile::CabfTlsRoot,
                with,
                Issuer::SelfSigned,
                period,
                None,
            )
        };
        assert!(root(serde_json::json!({}), 2922 * DAY).is_empty());
        assert!(root(serde_json::json!({}), 9132 * DAY).is_empty());
        one(
            &root(serde_json::json!({}), 2921 * DAY),
            "2922 to 9132 days",
        );
        one(
            &root(serde_json::json!({}), 9133 * DAY),
            "2922 to 9132 days",
        );
        one(
            &root(
                serde_json::json!({ "extended_key_usage": ["server_auth"] }),
                3650 * DAY,
            ),
            "a root has no 'extended_key_usage'",
        );
    }

    #[test]
    fn the_run_checks_the_keys_the_subject_and_the_start() {
        let run = |signing| {
            problems(
                CertProfile::CabfTlsSubCa,
                good_sub_ca(),
                Issuer::Certificate(None),
                Some(signing),
            )
        };
        one(
            &run(Signing {
                subject_key: KeyType::Other("Ed25519".into()),
                ..signing()
            }),
            "the subject key is Ed25519",
        );
        one(
            &run(Signing {
                issuer_key: KeyType::Rsa { bits: 1024 },
                ..signing()
            }),
            "the issuer key is RSA-1024",
        );
        one(
            &run(Signing {
                subject_attributes: vec!["2.5.4.6".into(), "2.5.4.3".into()],
                ..signing()
            }),
            "no organizationName (O)",
        );
        let mut with_unit = signing();
        with_unit.subject_attributes.push("2.5.4.11".into());
        one(&run(with_unit), "organizationalUnitName (OU)");
        one(
            &run(Signing {
                not_before: 1_001,
                ..signing()
            }),
            "'not_before' is after the time of signing",
        );
    }
}
