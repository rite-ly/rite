// What each certificate profile writes, read back by OpenSSL rather than by the
// `x509_cert` code that wrote it: what the certificate permits its key to do,
// and the key identifiers that link it to its issuer.
//
// The rule for `keyEncipherment` comes from the key type. None of these keys can
// perform RSA key transport, and the bit is outside what each allows: RFC 5480
// section 3 for an elliptic curve key and RFC 8410 section 9 for Ed25519 leave it
// off their lists, and RFC 9881 section 5 says MUST NOT for ML-DSA.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use openssl::asn1::{Asn1Object, Asn1OctetString, Asn1OctetStringRef, Asn1Time};
use openssl::bn::BigNum;
use openssl::bn::BigNumContext;
use openssl::ec::{EcGroup, EcKey, PointConversionForm};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Public};
use openssl::x509::extension::{BasicConstraints, KeyUsage};
use openssl::x509::{X509, X509Builder, X509ExtendedKeyUsage, X509Extension, X509KeyUsage};
use rite_model::{ArtifactId, ArtifactRef, NamedInput, StepId, StepInputs};
use rite_openssl::{ChainOutcome, OpenSslBackend, verify_certificate_chain};
use rite_runtime::{
    Action, ArtifactValue, ExecutionState, StepInfo, test_support::ReporterHarness,
};
use rite_sdk::CertificateDer;
use rite_stdlib::{GenerateCsrAction, GenerateKeyAction, IssueCertificateAction};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};
use x509_cert::der::{
    Any, Decode, Encode,
    asn1::{BitString, OctetString},
    oid::AssociatedOid,
};
use x509_cert::ext::pkix::SubjectKeyIdentifier;
use x509_cert::spki::{SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef};

/// Where the certificates of a test chain end, far enough out that a test
/// never meets it. The outside CA in [`outside_ca`] ends at the same time.
const NOT_AFTER: &str = "2099-12-31T23:59:59Z";

const RSA_TLS_SERVER: X509KeyUsage =
    X509KeyUsage::DIGITAL_SIGNATURE.union(X509KeyUsage::KEY_ENCIPHERMENT);

/// Each signing algorithm, with what a `tls_server` certificate for its key
/// must permit.
const SIGNING_ALGORITHMS: [(&str, X509KeyUsage); 5] = [
    ("RSA-2048", RSA_TLS_SERVER),
    ("ECDSA-P256", X509KeyUsage::DIGITAL_SIGNATURE),
    ("ECDSA-P384", X509KeyUsage::DIGITAL_SIGNATURE),
    ("Ed25519", X509KeyUsage::DIGITAL_SIGNATURE),
    ("ML-DSA-65", X509KeyUsage::DIGITAL_SIGNATURE),
];

/// Drives the three actions of a chain over one backend and artifact state.
struct Chain {
    backend: OpenSslBackend,
    harness: ReporterHarness,
    state: ExecutionState,
}

impl Chain {
    fn new() -> Self {
        Self {
            backend: OpenSslBackend::try_new("test").unwrap(),
            harness: ReporterHarness::new(),
            state: empty_state(),
        }
    }

    /// Run one action and keep the artifact it produces. Returns its DER if it
    /// is a certificate, the only artifact these tests need to look inside.
    fn run(
        &mut self,
        action: &dyn Action,
        produces: &str,
        inputs: Option<StepInputs>,
        params: &serde_json::Value,
    ) -> Option<Vec<u8>> {
        self.try_run(action, produces, inputs, params)
            .unwrap_or_else(|e| panic!("making {produces} with {params}: {e}"))
    }

    /// [`Chain::run`], returning the step's error rather than panicking.
    fn try_run(
        &mut self,
        action: &dyn Action,
        produces: &str,
        inputs: Option<StepInputs>,
        params: &serde_json::Value,
    ) -> Result<Option<Vec<u8>>, String> {
        let id = ArtifactId::new(produces);
        let step = StepInfo::new(
            StepId::new(format!("make_{produces}")),
            None,
            Some("openssl".to_string()),
            Some(id.clone()),
            inputs,
        );
        let result = {
            let ctx = self.state.handler_context();
            let mut reporter = self.harness.reporter(step.id.clone());
            action
                .execute(&step, &ctx, params, &mut reporter, Some(&mut self.backend))
                .map_err(|e| e.to_string())?
        };
        let value = result
            .artifacts
            .into_iter()
            .find_map(|(candidate, value)| (candidate == id).then_some(value))
            .unwrap_or_else(|| panic!("{produces} must be produced"));
        let certificate = match &value {
            ArtifactValue::Certificate(certificate) => Some(certificate.as_bytes().to_vec()),
            _ => None,
        };
        self.store(id, value);
        Ok(certificate)
    }

    fn store(&mut self, id: ArtifactId, value: ArtifactValue) {
        let state = std::mem::replace(&mut self.state, empty_state());
        self.state = state.with_material(id, value);
    }

    /// Generate a key named `name` and a CSR for it, named `{name}_csr`.
    fn key_and_csr(&mut self, name: &str, algorithm: &str) {
        self.key_and_csr_for(
            name,
            algorithm,
            &serde_json::json!({
                "subject": format!("CN={name}"),
                "san": [format!("DNS:{name}.example")],
            }),
        );
    }

    /// [`Chain::key_and_csr`] with the CSR step's whole `with` block.
    fn key_and_csr_for(&mut self, name: &str, algorithm: &str, csr: &serde_json::Value) {
        self.run(
            &GenerateKeyAction,
            name,
            None,
            &serde_json::json!({ "algorithm": algorithm }),
        );
        self.run(
            &GenerateCsrAction,
            &format!("{name}_csr"),
            Some(named_inputs(&[("signing_key", name)])),
            csr,
        );
    }

    /// Issue a certificate ending at [`NOT_AFTER`], so a chain of them
    /// ends together and no certificate outlives its issuer.
    fn issue(&mut self, produces: &str, inputs: &[(&str, &str)], profile: &str) -> X509 {
        self.try_issue(produces, inputs, profile)
            .unwrap_or_else(|e| panic!("issuing {produces}: {e}"))
    }

    fn try_issue(
        &mut self,
        produces: &str,
        inputs: &[(&str, &str)],
        profile: &str,
    ) -> Result<X509, String> {
        let params = serde_json::json!({ "profile": profile, "not_after": NOT_AFTER });
        self.try_issue_with(produces, inputs, &params)
    }

    /// [`Chain::try_issue`] with the step's whole `with` block.
    fn try_issue_with(
        &mut self,
        produces: &str,
        inputs: &[(&str, &str)],
        params: &serde_json::Value,
    ) -> Result<X509, String> {
        let der = self
            .try_run(
                &IssueCertificateAction,
                produces,
                Some(named_inputs(inputs)),
                params,
            )?
            .expect("issue_certificate must produce a certificate");
        Ok(X509::from_der(&der).expect("certificate must be valid DER"))
    }

    /// The inputs, outputs and fingerprint the step `step` recorded for its
    /// `issue_certificate` operation.
    fn operation(&self, step: &str) -> (serde_json::Value, serde_json::Value, Option<String>) {
        self.try_operation(step)
            .unwrap_or_else(|| panic!("{step} records its operation"))
    }

    /// [`Chain::operation`], or `None` when the step signed nothing.
    fn try_operation(
        &self,
        step: &str,
    ) -> Option<(serde_json::Value, serde_json::Value, Option<String>)> {
        self.harness.facts().iter().find_map(|fact| match fact {
            rite_model::StepFact::BackendOperation {
                step: candidate,
                kind,
                inputs,
                outputs,
                fingerprint,
                ..
            } if candidate.as_str() == step && kind == "issue_certificate" => {
                Some((inputs.clone(), outputs.clone(), fingerprint.clone()))
            }
            _ => None,
        })
    }

    /// Store the backend key `from` again as `to`, without its public half,
    /// as a backend that does not export it gives the key.
    fn without_public_key(&mut self, from: &str, to: &str) {
        let context = self.state.handler_context();
        let Some(ArtifactValue::BackendKey {
            backend_name,
            key_id,
            algorithm,
            check_value,
            ..
        }) = context.get_artifact(&ArtifactId::new(from))
        else {
            panic!("{from} must be a backend key");
        };
        let value = ArtifactValue::BackendKey {
            backend_name: backend_name.clone(),
            key_id: key_id.clone(),
            algorithm: *algorithm,
            public_key: None,
            check_value: check_value.clone(),
        };
        self.store(ArtifactId::new(to), value);
    }

    /// Put a certificate made outside the chain in place as `name`.
    fn bring(&mut self, name: &str, certificate: &X509) {
        let value = ArtifactValue::Certificate(der(certificate));
        self.store(ArtifactId::new(name), value);
    }
}

/// A CA certificate for the key in `template`, as an issuer other than Rite
/// would write it: its `subjectKeyIdentifier` extension holds `ski`, the
/// extension's encoded value, or is absent. It is a valid trust anchor for
/// the chain check, which does not verify an anchor's own signature, so a
/// throwaway key signs it.
fn outside_ca(template: &X509, ski: Option<&[u8]>) -> X509 {
    let mut builder = outside_certificate(template, &template.public_key().unwrap());
    builder.set_version(2).unwrap();
    builder
        .append_extension(BasicConstraints::new().critical().ca().build().unwrap())
        .unwrap();
    builder
        .append_extension(
            KeyUsage::new()
                .critical()
                .key_cert_sign()
                .crl_sign()
                .build()
                .unwrap(),
        )
        .unwrap();
    if let Some(value) = ski {
        let extension = X509Extension::new_from_der(
            &Asn1Object::from_str(&SubjectKeyIdentifier::OID.to_string()).unwrap(),
            false,
            &Asn1OctetString::new_from_bytes(value).unwrap(),
        )
        .unwrap();
        builder.append_extension(extension).unwrap();
    }
    sign_outside(builder)
}

/// A certificate for `key` named as `template` is, with no version set and no
/// extensions: a v1 certificate until the caller says otherwise.
fn outside_certificate(template: &X509, key: &PKey<Public>) -> X509Builder {
    let mut builder = X509Builder::new().unwrap();
    let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
    builder.set_serial_number(&serial).unwrap();
    builder.set_subject_name(template.subject_name()).unwrap();
    builder.set_issuer_name(template.subject_name()).unwrap();
    builder.set_pubkey(key).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::from_str("20991231235959Z").unwrap())
        .unwrap();
    builder
}

/// Sign an outside certificate with a throwaway key: the chain check does
/// not verify a trust anchor's own signature.
fn sign_outside(mut builder: X509Builder) -> X509 {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let signer = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    builder.sign(&signer, MessageDigest::sha256()).unwrap();
    builder.build()
}

/// The encoded value of a `subjectKeyIdentifier` extension holding `key_id`.
fn ski(key_id: &[u8]) -> Vec<u8> {
    SubjectKeyIdentifier(OctetString::new(key_id).unwrap())
        .to_der()
        .unwrap()
}

/// Whether `leaf` chains to `ca` by the check Rite runs, which finds the
/// issuer through the leaf's `authorityKeyIdentifier`.
fn chains_to(leaf: &X509, ca: &X509) -> ChainOutcome {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    verify_certificate_chain(&der(leaf), &[], &[der(ca)], now.try_into().unwrap()).unwrap()
}

fn der(certificate: &X509) -> CertificateDer {
    CertificateDer::new(certificate.to_der().unwrap()).unwrap()
}

fn empty_state() -> ExecutionState {
    ExecutionState::new(HashMap::new(), HashMap::new(), HashMap::new(), false)
}

fn named_inputs(pairs: &[(&str, &str)]) -> StepInputs {
    StepInputs::Named(
        pairs
            .iter()
            .map(|(name, artifact)| {
                (
                    (*name).to_string(),
                    NamedInput::One(ArtifactRef::Produced {
                        id: ArtifactId::new(*artifact),
                        property: None,
                    }),
                )
            })
            .collect(),
    )
}

/// Each profile carries the usages its subject's key allows and the method-1
/// identifier of that key, so a tool that names a recipient or a signer by key
/// identifier finds the certificate.
#[test]
fn every_profile_describes_its_subject_key() {
    let ca = X509KeyUsage::KEY_CERT_SIGN | X509KeyUsage::CRL_SIGN;

    for (algorithm, tls_server) in SIGNING_ALGORITHMS {
        let expected = [
            ("root_ca", Some(ca), None),
            ("sub_ca", Some(ca), None),
            (
                "tls_server",
                Some(tls_server),
                Some(X509ExtendedKeyUsage::SSL_SERVER),
            ),
            (
                "code_signing",
                Some(X509KeyUsage::DIGITAL_SIGNATURE),
                Some(X509ExtendedKeyUsage::CODE_SIGN),
            ),
            ("end_entity", None, None),
        ];

        let mut chain = Chain::new();
        chain.key_and_csr("subject", algorithm);
        // The root signs itself, and the others are issued under it with the
        // same key, so each one's issuer key is its own.
        for (profile, key_usage, extended_key_usage) in expected {
            let self_signed = [("signing_key", "subject"), ("csr", "subject_csr")];
            let under_root = [
                ("signing_key", "subject"),
                ("csr", "subject_csr"),
                ("issuer_cert", "root_ca_cert"),
            ];
            let inputs: &[(&str, &str)] = if profile == "root_ca" {
                &self_signed
            } else {
                &under_root
            };
            let cert = chain.issue(&format!("{profile}_cert"), inputs, profile);
            assert_eq!(cert.key_usage(), key_usage, "{profile} on {algorithm}");
            assert_eq!(
                cert.extended_key_usage(),
                extended_key_usage,
                "{profile} on {algorithm}"
            );
            assert_eq!(
                cert.subject_key_id().map(Asn1OctetStringRef::as_slice),
                Some(method_1(&cert).as_slice()),
                "{profile} on {algorithm}"
            );
            assert_eq!(
                cert.authority_key_id().map(Asn1OctetStringRef::as_slice),
                Some(method_1(&cert).as_slice()),
                "{profile} on {algorithm} names its issuer's key, its own"
            );
        }
    }
}

/// RFC 5280 section 4.2.1.2 method 1: the SHA-1 of the subjectPublicKey bits.
/// OpenSSL hashes them, so the value does not come from the `x509_cert`
/// derivation under test.
fn method_1(certificate: &X509) -> Vec<u8> {
    let spki = certificate
        .public_key()
        .unwrap()
        .public_key_to_der()
        .unwrap();
    let spki = SubjectPublicKeyInfoRef::from_der(&spki).unwrap();
    openssl::sha::sha1(spki.subject_public_key.raw_bytes()).to_vec()
}

/// The issuing key signs the certificate but says nothing about what the
/// subject's key can do, so swapping the two must not change the usages.
#[test]
fn a_tls_server_certificate_takes_its_usages_from_the_subject_key_not_the_issuer() {
    // One key of each kind, each with its own root, so either can issue for
    // the other.
    let mut chain = Chain::new();
    for (name, algorithm) in [("rsa", "RSA-2048"), ("ecdsa", "ECDSA-P256")] {
        let csr = format!("{name}_csr");
        chain.key_and_csr(name, algorithm);
        chain.issue(
            &format!("{name}_root"),
            &[("signing_key", name), ("csr", csr.as_str())],
            "root_ca",
        );
    }

    for (issuer, subject, expected) in [
        ("rsa", "ecdsa", X509KeyUsage::DIGITAL_SIGNATURE),
        ("ecdsa", "rsa", RSA_TLS_SERVER),
    ] {
        let csr = format!("{subject}_csr");
        let root = format!("{issuer}_root");
        let cert = chain.issue(
            &format!("{subject}_by_{issuer}"),
            &[
                ("signing_key", issuer),
                ("csr", csr.as_str()),
                ("issuer_cert", root.as_str()),
            ],
            "tls_server",
        );

        assert_eq!(
            cert.key_usage(),
            Some(expected),
            "{subject} subject issued by {issuer}"
        );
    }
}

/// A certificate names its issuer by the identifier the issuer certificate
/// carries, whatever method made it (RFC 5280 section 4.2.1.2), and the chain
/// check finds the issuer through it. A root issued under another CA's
/// certificate, a cross-signed root, names its issuer too.
#[test]
fn a_certificate_names_its_issuer_by_the_issuer_certificates_own_key_identifier() {
    let mut chain = Chain::new();
    chain.key_and_csr("ca", "ECDSA-P256");
    let rite_ca = chain.issue(
        "rite_ca",
        &[("signing_key", "ca"), ("csr", "ca_csr")],
        "root_ca",
    );
    let rite_key_id = method_1(&rite_ca);
    // Not derived from the key by any method, as an issuer drawing random
    // identifiers writes it, and of a length no SHA-1 gives.
    let foreign = [0x5a; 8];

    let issuers = [
        ("rite_ca", rite_ca.clone(), rite_key_id.clone()),
        (
            "foreign_ski_ca",
            outside_ca(&rite_ca, Some(&ski(&foreign))),
            foreign.to_vec(),
        ),
        // Without an identifier to repeat, the method-1 one of its key.
        ("no_ski_ca", outside_ca(&rite_ca, None), rite_key_id),
    ];

    chain.key_and_csr("leaf", "ECDSA-P256");
    // Every profile but root_ca, which signs itself.
    for (issuer, ca, expected) in issuers {
        chain.bring(issuer, &ca);
        for profile in ["sub_ca", "tls_server", "code_signing", "end_entity"] {
            let cert = chain.issue(
                &format!("{profile}_by_{issuer}"),
                &[
                    ("signing_key", "ca"),
                    ("csr", "leaf_csr"),
                    ("issuer_cert", issuer),
                ],
                profile,
            );
            assert_eq!(
                cert.authority_key_id().map(Asn1OctetStringRef::as_slice),
                Some(expected.as_slice()),
                "{profile} by {issuer}"
            );
            assert_eq!(
                cert.subject_key_id().map(Asn1OctetStringRef::as_slice),
                Some(method_1(&cert).as_slice()),
                "{profile} by {issuer} names its own key"
            );
            if let ChainOutcome::Refused(why) = chains_to(&cert, &ca) {
                panic!("{profile} by {issuer} does not chain: {why}");
            }
        }
    }
}

/// An issuer certificate whose `subjectKeyIdentifier` does not decode refuses
/// the step, rather than falling back to an identifier the issuer does not
/// carry.
#[test]
fn an_unreadable_issuer_key_identifier_refuses_the_step() {
    let mut chain = Chain::new();
    chain.key_and_csr("ca", "ECDSA-P256");
    let rite_ca = chain.issue(
        "rite_ca",
        &[("signing_key", "ca"), ("csr", "ca_csr")],
        "root_ca",
    );
    // The identifier's bytes without the OCTET STRING around them.
    chain.bring("bad_ski_ca", &outside_ca(&rite_ca, Some(&[0x5a; 8])));
    chain.key_and_csr("leaf", "ECDSA-P256");

    let refusal = chain
        .try_issue(
            "leaf_cert",
            &[
                ("signing_key", "ca"),
                ("csr", "leaf_csr"),
                ("issuer_cert", "bad_ski_ca"),
            ],
            "end_entity",
        )
        .expect_err("an unreadable issuer key identifier must refuse the step");
    assert!(
        refusal.contains("subjectKeyIdentifier is malformed or repeated"),
        "{refusal}"
    );
}

/// The record of an issued certificate states what the certificate says, as
/// OpenSSL reads it, so a reader of the transcript can rely on it without the
/// file.
#[test]
fn the_transcript_records_what_the_issued_certificate_says() {
    let mut chain = Chain::new();
    chain.key_and_csr("root", "ECDSA-P384");
    let root = chain.issue(
        "root_cert",
        &[("signing_key", "root"), ("csr", "root_csr")],
        "root_ca",
    );
    chain.run(
        &GenerateKeyAction,
        "leaf",
        None,
        &serde_json::json!({ "algorithm": "ECDSA-P256" }),
    );
    chain.run(
        &GenerateCsrAction,
        "leaf_csr",
        Some(named_inputs(&[("signing_key", "leaf")])),
        &serde_json::json!({
            "subject": "CN=leaf.example,O=Example,C=CH",
            "san": ["DNS:leaf.example", "IP:192.0.2.1", "IP:2001:db8::1"],
        }),
    );
    let leaf = chain.issue(
        "leaf_cert",
        &[
            ("signing_key", "root"),
            ("csr", "leaf_csr"),
            ("issuer_cert", "root_cert"),
        ],
        "tls_server",
    );

    let (inputs, outputs, fingerprint) = chain.operation("make_leaf_cert");

    assert_record_matches(&leaf, &outputs, "tls_server leaf");
    assert_eq!(
        fingerprint.as_ref(),
        outputs
            .get("certificate_fingerprint")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .as_ref()
    );
    assert_eq!(field(&inputs, "issuer_cert"), "root_cert");
    assert_eq!(field(&outputs, "subject"), "CN=leaf.example,O=Example,C=CH");
    assert_eq!(field(&outputs, "issuer"), "CN=root");

    assert_eq!(
        field(&outputs, "extensions"),
        serde_json::json!([
            { "name": "basicConstraints", "critical": true,
              "value": { "ca": false, "path_len": null } },
            { "name": "keyUsage", "critical": true, "value": ["digitalSignature"] },
            { "name": "extKeyUsage", "critical": false, "value": ["serverAuth"] },
            { "name": "subjectAltName", "critical": false,
              "value": ["DNS:leaf.example", "IP:192.0.2.1", "IP:2001:db8::1"] },
            { "name": "authorityKeyIdentifier", "critical": false,
              "value": { "key_identifier": hex(root.subject_key_id().unwrap().as_slice()) } },
            { "name": "subjectKeyIdentifier", "critical": false,
              "value": hex(&method_1(&leaf)) },
        ])
    );
}

fn hex(bytes: &[u8]) -> String {
    base16ct::lower::encode_string(bytes)
}

/// The field `name` of a record, which must be present.
fn field(record: &serde_json::Value, name: &str) -> serde_json::Value {
    record
        .get(name)
        .cloned()
        .unwrap_or_else(|| panic!("the record has no {name}"))
}

/// The value the record gives the extension `name`, or `None` when the
/// certificate does not carry it.
fn recorded_extension<'a>(
    outputs: &'a serde_json::Value,
    name: &str,
) -> Option<&'a serde_json::Value> {
    outputs
        .get("extensions")?
        .as_array()?
        .iter()
        .find(|extension| extension.get("name").and_then(|n| n.as_str()) == Some(name))?
        .get("value")
}

/// The keyUsage bits OpenSSL reads, by the names the record uses.
fn openssl_key_usage(cert: &X509) -> Option<serde_json::Value> {
    cert.key_usage().map(|bits| {
        serde_json::json!(
            [
                (X509KeyUsage::DIGITAL_SIGNATURE, "digitalSignature"),
                (X509KeyUsage::NON_REPUDIATION, "nonRepudiation"),
                (X509KeyUsage::KEY_ENCIPHERMENT, "keyEncipherment"),
                (X509KeyUsage::DATA_ENCIPHERMENT, "dataEncipherment"),
                (X509KeyUsage::KEY_AGREEMENT, "keyAgreement"),
                (X509KeyUsage::KEY_CERT_SIGN, "keyCertSign"),
                (X509KeyUsage::CRL_SIGN, "cRLSign"),
                (X509KeyUsage::ENCIPHER_ONLY, "encipherOnly"),
                (X509KeyUsage::DECIPHER_ONLY, "decipherOnly"),
            ]
            .into_iter()
            .filter(|(bit, _)| bits.contains(*bit))
            .map(|(_, name)| name)
            .collect::<Vec<_>>()
        )
    })
}

/// The key purposes OpenSSL reads, by the names the record uses, sorted:
/// OpenSSL gives them as flags, without their order.
fn openssl_purposes(cert: &X509) -> Option<Vec<&'static str>> {
    cert.extended_key_usage().map(|bits| {
        let mut names: Vec<&str> = [
            (X509ExtendedKeyUsage::SSL_SERVER, "serverAuth"),
            (X509ExtendedKeyUsage::SSL_CLIENT, "clientAuth"),
            (X509ExtendedKeyUsage::CODE_SIGN, "codeSigning"),
            (X509ExtendedKeyUsage::SMIME, "emailProtection"),
            (X509ExtendedKeyUsage::TIMESTAMP, "timeStamping"),
            (X509ExtendedKeyUsage::OCSP_SIGN, "OCSPSigning"),
        ]
        .into_iter()
        .filter(|(bit, _)| bits.contains(*bit))
        .map(|(_, name)| name)
        .collect();
        names.sort_unstable();
        names
    })
}

/// Check the record of `cert` against OpenSSL's own reading of it: the
/// fingerprints, serial, validity, and the extensions OpenSSL decodes.
fn assert_record_matches(cert: &X509, outputs: &serde_json::Value, context: &str) {
    let digest = |bytes: &[u8]| rite_model::Sha256Digest::of(bytes).to_string();
    assert_eq!(
        field(outputs, "certificate_fingerprint"),
        digest(&cert.to_der().unwrap()),
        "{context}"
    );
    assert_eq!(
        field(outputs, "public_key_fingerprint"),
        digest(&cert.public_key().unwrap().public_key_to_der().unwrap()),
        "{context}"
    );
    assert_eq!(
        field(outputs, "serial"),
        hex(&cert.serial_number().to_bn().unwrap().to_vec()),
        "{context}"
    );
    for (name, time) in [
        ("not_before", cert.not_before()),
        ("not_after", cert.not_after()),
    ] {
        let recorded: String = field(outputs, name)
            .as_str()
            .unwrap()
            .chars()
            .filter(char::is_ascii_digit)
            .chain(['Z'])
            .collect();
        let recorded = Asn1Time::from_str(&recorded).unwrap();
        assert_eq!(
            time.compare(&recorded).unwrap(),
            std::cmp::Ordering::Equal,
            "{context}: {name}"
        );
    }

    assert_eq!(
        recorded_extension(outputs, "keyUsage"),
        openssl_key_usage(cert).as_ref(),
        "{context}"
    );

    let recorded_purposes = recorded_extension(outputs, "extKeyUsage").map(|value| {
        let mut names: Vec<&str> = value
            .as_array()
            .unwrap()
            .iter()
            .map(|name| name.as_str().unwrap())
            .collect();
        names.sort_unstable();
        names
    });
    assert_eq!(recorded_purposes, openssl_purposes(cert), "{context}");

    assert_eq!(
        recorded_extension(outputs, "subjectKeyIdentifier"),
        cert.subject_key_id()
            .map(|id| serde_json::json!(hex(id.as_slice())))
            .as_ref(),
        "{context}"
    );
    assert_eq!(
        recorded_extension(outputs, "authorityKeyIdentifier"),
        cert.authority_key_id()
            .map(|id| serde_json::json!({ "key_identifier": hex(id.as_slice()) }))
            .as_ref(),
        "{context}"
    );
    assert_eq!(
        recorded_extension(outputs, "basicConstraints")
            .and_then(|bc| bc.get("path_len"))
            .and_then(serde_json::Value::as_u64),
        cert.pathlen().map(u64::from),
        "{context}"
    );
}

/// Every profile, on every signing algorithm, records what OpenSSL reads.
/// The certificates end after 2049, where X.509 encodes a time as
/// `GeneralizedTime` rather than `UTCTime`. Each run draws about twenty-five
/// serials, so one with its high bit set, which DER prefixes with a zero
/// octet, is all but certain.
#[test]
fn every_profile_records_what_openssl_reads() {
    const PAST_2049: u32 = 9500;
    let profiles = [
        "root_ca",
        "sub_ca",
        "tls_server",
        "code_signing",
        "end_entity",
    ];

    for (algorithm, _) in SIGNING_ALGORITHMS {
        let mut chain = Chain::new();
        chain.key_and_csr("issuer", "ECDSA-P384");
        chain.issue(
            "issuer_cert",
            &[("signing_key", "issuer"), ("csr", "issuer_csr")],
            "root_ca",
        );
        chain.key_and_csr("subject", algorithm);
        for profile in profiles {
            let produces = format!("{profile}_cert");
            let mut params = serde_json::json!({
                "profile": profile,
                "validity_days": PAST_2049,
            });
            if profile == "sub_ca"
                && let Some(params) = params.as_object_mut()
            {
                params.insert(
                    "extensions".to_string(),
                    serde_json::json!({ "basic_constraints": { "ca": true, "path_len": 2 } }),
                );
            }
            // A root signs itself. Every other profile is issued under the
            // issuer, so it carries an authority key identifier.
            let inputs: &[(&str, &str)] = if profile == "root_ca" {
                &[("signing_key", "subject"), ("csr", "subject_csr")]
            } else {
                &[
                    ("signing_key", "issuer"),
                    ("csr", "subject_csr"),
                    ("issuer_cert", "issuer_cert"),
                ]
            };
            let cert = chain
                .try_issue_with(&produces, inputs, &params)
                .unwrap_or_else(|e| panic!("{profile} on {algorithm}: {e}"));
            let (_, outputs, _) = chain.operation(&format!("make_{produces}"));
            let context = format!("{profile} on {algorithm}");
            assert_record_matches(&cert, &outputs, &context);
            assert!(
                field(&outputs, "not_after").as_str().unwrap() > "2050",
                "{context}"
            );
        }
    }
}

/// A value as RFC 4514 section 2.4 writes it in a name string.
fn rfc4514_value(value: &str) -> String {
    let mut out = String::new();
    let last = value.chars().count().saturating_sub(1);
    for (index, c) in value.chars().enumerate() {
        let edge_space = c == ' ' && (index == 0 || index == last);
        if matches!(c, '"' | '+' | ',' | ';' | '<' | '>' | '\\')
            || edge_space
            || (c == '#' && index == 0)
        {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Names whose values need escaping are recorded as RFC 4514 writes them,
/// and hold the values OpenSSL reads.
#[test]
fn a_name_is_recorded_as_rfc_4514_writes_it() {
    let values = [
        "Leaf, Sub",
        "a+b",
        "say \"hi\"",
        "semi;colon",
        "<angle>",
        "back\\slash",
        " leading space",
        "trailing space ",
        "#hash",
        "Zürich",
    ];
    let mut chain = Chain::new();
    chain.run(
        &GenerateKeyAction,
        "subject",
        None,
        &serde_json::json!({ "algorithm": "ECDSA-P256" }),
    );
    for (index, value) in values.into_iter().enumerate() {
        let subject = format!("CN={},O=Example", rfc4514_value(value));
        let csr = format!("csr_{index}");
        chain.run(
            &GenerateCsrAction,
            &csr,
            Some(named_inputs(&[("signing_key", "subject")])),
            &serde_json::json!({ "subject": subject }),
        );
        let produces = format!("cert_{index}");
        let cert = chain.issue(
            &produces,
            &[("signing_key", "subject"), ("csr", &csr)],
            "end_entity",
        );

        let common_name = cert
            .subject_name()
            .entries_by_nid(Nid::COMMONNAME)
            .next()
            .unwrap()
            .data()
            .to_string()
            .unwrap();
        assert_eq!(common_name, value, "OpenSSL reads {value:?}");

        let (_, outputs, _) = chain.operation(&format!("make_{produces}"));
        assert_eq!(field(&outputs, "subject"), subject, "{value:?}");
        assert_eq!(field(&outputs, "issuer"), subject, "{value:?}");
    }
}

/// An `issuer_cn` is one common name, whatever it contains: a comma or a
/// plus sign does not start another attribute.
#[test]
fn an_issuer_cn_is_one_common_name() {
    for cn in ["Example, Inc.", "Root, O=Evil", "A+B", " padded "] {
        let mut chain = Chain::new();
        chain.key_and_csr("subject", "ECDSA-P256");
        let der = chain
            .run(
                &IssueCertificateAction,
                "cert",
                Some(named_inputs(&[
                    ("signing_key", "subject"),
                    ("csr", "subject_csr"),
                ])),
                &serde_json::json!({ "issuer_cn": cn }),
            )
            .expect("issue_certificate must produce a certificate");
        let cert = X509::from_der(&der).unwrap();
        let mut entries = cert.issuer_name().entries();
        let entry = entries.next().unwrap();
        assert!(entries.next().is_none(), "{cn:?} became several attributes");
        assert_eq!(entry.object().nid(), Nid::COMMONNAME, "{cn:?}");
        assert_eq!(entry.data().to_string().unwrap(), cn);
    }
}

/// A certificate under an `issuer_cn` carries no authorityKeyIdentifier: the
/// issuer may have chosen any identifier for its key, and a guess that differs
/// would stop path building. It chains to its issuer by name.
#[test]
fn an_issuer_cn_certificate_names_no_issuer_key() {
    let mut chain = Chain::new();
    chain.key_and_csr("ca", "ECDSA-P256");
    let ca = chain.issue(
        "ca_cert",
        &[("signing_key", "ca"), ("csr", "ca_csr")],
        "root_ca",
    );
    chain.key_and_csr("leaf", "ECDSA-P256");
    let leaf = chain
        .try_issue_with(
            "leaf_cert",
            &[("signing_key", "ca"), ("csr", "leaf_csr")],
            &serde_json::json!({ "issuer_cn": "ca", "not_after": NOT_AFTER }),
        )
        .unwrap();
    assert!(leaf.authority_key_id().is_none());
    if let ChainOutcome::Refused(why) = chains_to(&leaf, &ca) {
        panic!("the leaf does not chain to its issuer: {why}");
    }
}

/// A signing key whose public half the backend does not give passes the
/// check before signing. The signature then does not verify against the
/// issuer certificate's key, and the step fails with the operation recorded.
#[test]
fn a_signature_the_issuer_key_does_not_verify_fails_the_step() {
    let mut chain = Chain::new();
    chain.key_and_csr("root", "ECDSA-P256");
    chain.issue(
        "root_cert",
        &[("signing_key", "root"), ("csr", "root_csr")],
        "root_ca",
    );
    chain.key_and_csr("other", "ECDSA-P256");
    chain.without_public_key("other", "hidden_other");
    let error = chain
        .try_issue(
            "leaf",
            &[
                ("signing_key", "hidden_other"),
                ("csr", "other_csr"),
                ("issuer_cert", "root_cert"),
            ],
            "end_entity",
        )
        .unwrap_err();
    assert!(
        error.contains("does not verify against the issuer's key"),
        "{error}"
    );
    let (_, outputs, _) = chain.operation("make_leaf");
    assert!(
        field(&outputs, "signature_error")
            .as_str()
            .is_some_and(|text| text.contains("does not verify")),
        "{outputs}"
    );

    // Self-signed, the issuer's key is the CSR's.
    let error = chain
        .try_issue(
            "self_signed",
            &[("signing_key", "hidden_other"), ("csr", "root_csr")],
            "root_ca",
        )
        .unwrap_err();
    assert!(
        error.contains("signing_key is not the CSR's key"),
        "{error}"
    );
}

/// Without the public half, a signing key of another algorithm than the
/// issuer's is refused before it signs.
#[test]
fn a_signing_key_of_another_algorithm_is_refused_before_signing() {
    let mut chain = Chain::new();
    chain.key_and_csr("root", "ECDSA-P256");
    chain.issue(
        "root_cert",
        &[("signing_key", "root"), ("csr", "root_csr")],
        "root_ca",
    );
    chain.key_and_csr("other", "ECDSA-P384");
    chain.without_public_key("other", "hidden_other");
    let error = chain
        .try_issue(
            "leaf",
            &[
                ("signing_key", "hidden_other"),
                ("csr", "other_csr"),
                ("issuer_cert", "root_cert"),
            ],
            "end_entity",
        )
        .unwrap_err();
    assert!(
        error.contains("signing_key is not the key of the issuer certificate"),
        "{error}"
    );
    assert!(
        chain.try_operation("make_leaf").is_none(),
        "nothing was signed"
    );
}

#[test]
fn an_empty_issuer_cn_refuses_the_step() {
    let mut chain = Chain::new();
    chain.key_and_csr("subject", "ECDSA-P256");
    let error = chain
        .try_run(
            &IssueCertificateAction,
            "cert",
            Some(named_inputs(&[
                ("signing_key", "subject"),
                ("csr", "subject_csr"),
            ])),
            &serde_json::json!({ "issuer_cn": "" }),
        )
        .expect_err("an empty issuer CN is refused");
    assert!(error.contains("issuer_cn must not be empty"), "{error}");
}

/// An issuer certificate names the issuer, so an `issuer_cn` beside it would
/// be ignored. The step refuses it instead.
#[test]
fn an_issuer_cn_beside_an_issuer_certificate_refuses_the_step() {
    let mut chain = Chain::new();
    chain.key_and_csr("issuer", "ECDSA-P256");
    chain.issue(
        "issuer_cert",
        &[("signing_key", "issuer"), ("csr", "issuer_csr")],
        "root_ca",
    );
    let error = chain
        .try_issue_with(
            "cert",
            &[
                ("signing_key", "issuer"),
                ("csr", "issuer_csr"),
                ("issuer_cert", "issuer_cert"),
            ],
            &serde_json::json!({ "issuer_cn": "Other" }),
        )
        .expect_err("issuer_cn and issuer_cert together are refused");
    assert!(error.contains("not both"), "{error}");
}

/// A certificate ends where `not_after` says. One that would end after its
/// issuer certificate is refused before the key signs, unless the step sets
/// `outlive_issuer`, which the transcript then records.
#[test]
fn a_certificate_ends_at_not_after_and_not_after_its_issuer() {
    let mut chain = Chain::new();
    chain.key_and_csr("issuer", "ECDSA-P256");
    chain.issue(
        "issuer_cert",
        &[("signing_key", "issuer"), ("csr", "issuer_csr")],
        "root_ca",
    );
    let inputs = [
        ("signing_key", "issuer"),
        ("csr", "issuer_csr"),
        ("issuer_cert", "issuer_cert"),
    ];

    let cert = chain
        .try_issue_with(
            "leaf",
            &inputs,
            &serde_json::json!({ "not_after": "2040-06-30T12:00:00Z" }),
        )
        .unwrap();
    let wanted = Asn1Time::from_str("20400630120000Z").unwrap();
    assert_eq!(
        cert.not_after().compare(&wanted).unwrap(),
        std::cmp::Ordering::Equal
    );
    let (recorded, outputs, _) = chain.operation("make_leaf");
    assert_eq!(field(&recorded, "not_after"), "2040-06-30T12:00:00Z");
    assert!(recorded.get("validity_days").is_none(), "{recorded}");
    assert_eq!(field(&outputs, "not_after"), "2040-06-30T12:00:00Z");

    let error = chain
        .try_issue_with(
            "late",
            &inputs,
            &serde_json::json!({ "not_after": "2100-01-01T00:00:00Z" }),
        )
        .expect_err("a certificate outliving its issuer is refused");
    assert!(
        error.contains("after its issuer certificate ends at 2099-12-31T23:59:59Z"),
        "{error}"
    );
    assert!(
        chain.try_operation("make_late").is_none(),
        "nothing was signed"
    );

    chain
        .try_issue_with(
            "asked",
            &inputs,
            &serde_json::json!({ "not_after": "2100-01-01T00:00:00Z", "outlive_issuer": true }),
        )
        .unwrap();
    let (recorded, _, _) = chain.operation("make_asked");
    assert_eq!(field(&recorded, "outlive_issuer"), true);
}

/// A sub-CA certificate with every extension a step can write, the chain
/// that issued it, and the step's `extensions`.
fn issue_with_every_extension() -> (Chain, X509, serde_json::Value) {
    let mut chain = Chain::new();
    chain.key_and_csr("root", "ECDSA-P256");
    chain.issue(
        "root_cert",
        &[("signing_key", "root"), ("csr", "root_csr")],
        "root_ca",
    );
    chain.key_and_csr("sub", "ECDSA-P256");
    let extensions = serde_json::json!({
        "basic_constraints": { "ca": true, "path_len": 1 },
        "key_usage": ["key_cert_sign", "crl_sign"],
        "extended_key_usage": ["server_auth", "client_auth"],
        "certificate_policies": [
            {
                "oid": "2.23.140.1.2.2",
                "cps_uri": "http://pki.example/cps",
                "explicit_text": "Zürich policy",
            },
            { "oid": "1.3.6.1.4.1.99999.1" },
        ],
        "crl_distribution_points": ["http://crl.example/root.crl"],
        "authority_info_access": {
            "ca_issuers": ["http://pki.example/root.crt"],
            "ocsp": ["http://ocsp.example"],
        },
        "name_constraints": {
            "permitted": ["DNS:example.com", "IP:192.0.2.0/23", "email:example.com", "DN:O=Example,C=CH"],
            "excluded": ["IP:2001:db8::/32"],
        },
    });
    let cert = chain
        .try_issue_with(
            "sub_cert",
            &[
                ("signing_key", "root"),
                ("csr", "sub_csr"),
                ("issuer_cert", "root_cert"),
            ],
            &serde_json::json!({ "profile": "sub_ca", "extensions": extensions }),
        )
        .unwrap();

    (chain, cert, extensions)
}

/// Every extension a step can write, as OpenSSL reads it, and encoded with
/// the string types RFC 5280 asks for: a URI as an `IA5String`, an explicit
/// text as a `UTF8String`.
#[test]
fn the_extensions_a_step_gives_are_written() {
    let (_, cert, _) = issue_with_every_extension();
    let text = String::from_utf8(cert.to_text().unwrap()).unwrap();
    for expected in [
        "X509v3 Basic Constraints: critical\n                CA:TRUE, pathlen:1",
        "X509v3 Key Usage: critical\n                Certificate Sign, CRL Sign",
        "TLS Web Server Authentication, TLS Web Client Authentication",
        "Policy: 2.23.140.1.2.2",
        "CPS: http://pki.example/cps",
        "Policy: 1.3.6.1.4.1.99999.1",
        "URI:http://crl.example/root.crl",
        "OCSP - URI:http://ocsp.example",
        "CA Issuers - URI:http://pki.example/root.crt",
        "X509v3 Name Constraints: critical",
        "DNS:example.com",
        "IP:192.0.2.0/255.255.254.0",
        "email:example.com",
        // RFC 4514 writes the most specific attribute first, and OpenSSL
        // prints the attributes in the order the name holds them.
        "DirName:C = CH, O = Example",
        "IP:2001:DB8:0:0:0:0:0:0/FFFF:FFFF:0:0:0:0:0:0",
    ] {
        assert!(
            text.contains(expected),
            "OpenSSL does not read {expected:?} in\n{text}"
        );
    }
    // The CSR asks for a name a CA certificate has no use for.
    assert!(!text.contains("Subject Alternative Name"), "{text}");

    let der = cert.to_der().unwrap();
    let encoded = |tag: u8, value: &str| {
        let mut bytes = vec![tag, u8::try_from(value.len()).unwrap()];
        bytes.extend(value.as_bytes());
        der.windows(bytes.len()).any(|window| window == bytes)
    };
    assert!(
        encoded(0x0c, "Zürich policy"),
        "explicit text as a UTF8String"
    );
    assert!(
        encoded(0x16, "http://pki.example/cps"),
        "CPS URI as an IA5String"
    );
}

/// The step's extensions are recorded as given, and the certificate's in a
/// readable form.
#[test]
fn the_extensions_a_step_gives_are_recorded() {
    let (chain, _, extensions) = issue_with_every_extension();
    let (inputs, outputs, _) = chain.operation("make_sub_cert");
    // As given, with the criticality in effect.
    let mut given = extensions.clone();
    if let Some(constraints) = given
        .get_mut("name_constraints")
        .and_then(serde_json::Value::as_object_mut)
    {
        constraints.insert("critical".to_string(), serde_json::json!(true));
    }
    assert_eq!(field(&inputs, "extensions"), given);
    assert_eq!(
        field(&inputs, "csr_extensions_dropped"),
        serde_json::json!(["subjectAltName"])
    );
    let recorded = |name| recorded_extension(&outputs, name).cloned().unwrap();
    assert_eq!(
        recorded("certificatePolicies"),
        serde_json::json!([
            {
                "oid": "2.23.140.1.2.2",
                "cps_uri": "http://pki.example/cps",
                "explicit_text": "Zürich policy",
            },
            { "oid": "1.3.6.1.4.1.99999.1" },
        ])
    );
    assert_eq!(
        recorded("cRLDistributionPoints"),
        serde_json::json!(["URI:http://crl.example/root.crl"])
    );
    assert_eq!(
        recorded("authorityInfoAccess"),
        serde_json::json!({
            "ca_issuers": ["URI:http://pki.example/root.crt"],
            "ocsp": ["URI:http://ocsp.example"],
        })
    );
    assert_eq!(
        recorded("nameConstraints"),
        serde_json::json!({
            "permitted": ["DNS:example.com", "IP:192.0.2.0/23", "email:example.com", "DN:O=Example,C=CH"],
            "excluded": ["IP:2001:db8::/32"],
        })
    );
}

/// A CSR's request is copied only when the step asks: `tls_server` asks for
/// the subjectAltName, `end_entity` does not, and `from_csr` asks for it
/// under any profile.
#[test]
fn a_csr_extension_is_copied_only_when_asked() {
    let mut chain = Chain::new();
    chain.key_and_csr("issuer", "ECDSA-P256");
    chain.issue(
        "issuer_cert",
        &[("signing_key", "issuer"), ("csr", "issuer_csr")],
        "root_ca",
    );
    let inputs = [
        ("signing_key", "issuer"),
        ("csr", "issuer_csr"),
        ("issuer_cert", "issuer_cert"),
    ];
    let san = |cert: &X509| -> Vec<String> {
        cert.subject_alt_names()
            .map(|names| {
                names
                    .iter()
                    .filter_map(|n| n.dnsname().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };

    let tls = chain.issue("tls", &inputs, "tls_server");
    assert_eq!(san(&tls), ["issuer.example"]);

    let leaf = chain.issue("leaf", &inputs, "end_entity");
    assert!(san(&leaf).is_empty());
    let (recorded, _, _) = chain.operation("make_leaf");
    assert_eq!(
        field(&recorded, "csr_extensions_dropped"),
        serde_json::json!(["subjectAltName"])
    );

    let asked = chain
        .try_issue_with(
            "asked",
            &inputs,
            &serde_json::json!({ "extensions": { "subject_alt_name": "from_csr" } }),
        )
        .unwrap();
    assert_eq!(san(&asked), ["issuer.example"]);
    let (recorded, _, _) = chain.operation("make_asked");
    assert!(
        recorded.get("csr_extensions_dropped").is_none(),
        "{recorded}"
    );

    let named = chain
        .try_issue_with(
            "named",
            &inputs,
            &serde_json::json!({
                "profile": "tls_server",
                "extensions": { "subject_alt_name": ["DNS:other.example"] },
            }),
        )
        .unwrap();
    assert_eq!(san(&named), ["other.example"]);
    // The step's names replace the ones the CSR requests.
    let (recorded, _, _) = chain.operation("make_named");
    assert_eq!(
        field(&recorded, "csr_extensions_dropped"),
        serde_json::json!(["subjectAltName"])
    );
}

/// The key that signs is the key the certificate names as its issuer: the
/// CSR's own for a self-signed certificate, the issuer certificate's
/// otherwise. Another key is refused before it signs.
#[test]
fn a_signing_key_other_than_the_issuers_refuses_the_step() {
    let mut chain = Chain::new();
    chain.key_and_csr("root", "ECDSA-P256");
    chain.key_and_csr("other", "ECDSA-P256");
    let error = chain
        .try_issue(
            "root_cert",
            &[("signing_key", "other"), ("csr", "root_csr")],
            "root_ca",
        )
        .unwrap_err();
    assert!(
        error.contains("signing_key is not the CSR's key"),
        "{error}"
    );
    assert!(
        chain.try_operation("make_root_cert").is_none(),
        "nothing was signed"
    );

    chain.issue(
        "root_cert",
        &[("signing_key", "root"), ("csr", "root_csr")],
        "root_ca",
    );
    let error = chain
        .try_issue(
            "leaf",
            &[
                ("signing_key", "other"),
                ("csr", "other_csr"),
                ("issuer_cert", "root_cert"),
            ],
            "end_entity",
        )
        .unwrap_err();
    assert!(
        error.contains("signing_key is not the key of the issuer certificate"),
        "{error}"
    );
}

/// A v1 certificate has no basicConstraints to say it is a CA. Reading it as
/// the issuer says so, as RFC 5280 section 6.1.4 (k) allows.
#[test]
fn a_v1_issuer_certificate_is_taken_as_a_ca() {
    let mut chain = Chain::new();
    chain.key_and_csr("ca", "ECDSA-P256");
    let rite_ca = chain.issue(
        "rite_ca",
        &[("signing_key", "ca"), ("csr", "ca_csr")],
        "root_ca",
    );
    let v1_ca = sign_outside(outside_certificate(
        &rite_ca,
        &rite_ca.public_key().unwrap(),
    ));
    assert_eq!(v1_ca.version(), 0);
    chain.bring("v1_ca", &v1_ca);
    chain.key_and_csr("sub", "ECDSA-P256");
    let sub = chain.issue(
        "sub_cert",
        &[
            ("signing_key", "ca"),
            ("csr", "sub_csr"),
            ("issuer_cert", "v1_ca"),
        ],
        "sub_ca",
    );
    assert!(sub.verify(&rite_ca.public_key().unwrap()).unwrap());
}

/// An issuer certificate may write its EC key compressed, which Rite does not
/// read. The key is then not compared with `signing_key`, and the step signs.
#[test]
fn an_issuer_key_written_compressed_still_signs() {
    let mut chain = Chain::new();
    chain.key_and_csr("ca", "ECDSA-P256");
    let rite_ca = chain.issue(
        "rite_ca",
        &[("signing_key", "ca"), ("csr", "ca_csr")],
        "root_ca",
    );
    chain.bring("compressed_ca", &with_compressed_key(&rite_ca));
    chain.key_and_csr("leaf", "ECDSA-P256");
    let leaf = chain.issue(
        "leaf_cert",
        &[
            ("signing_key", "ca"),
            ("csr", "leaf_csr"),
            ("issuer_cert", "compressed_ca"),
        ],
        "end_entity",
    );
    assert!(leaf.verify(&rite_ca.public_key().unwrap()).unwrap());
}

/// `certificate` with its EC key written compressed. Its signature no longer
/// matches, which an issuer certificate the step only reads does not need.
fn with_compressed_key(certificate: &X509) -> X509 {
    let ec = certificate.public_key().unwrap().ec_key().unwrap();
    let mut context = BigNumContext::new().unwrap();
    let point = ec
        .public_key()
        .to_bytes(ec.group(), PointConversionForm::COMPRESSED, &mut context)
        .unwrap();
    let der = certificate.to_der().unwrap();
    // Certificate and TBSCertificate as their elements, so one can change.
    let mut outer = Vec::<Any>::from_der(&der).unwrap();
    let tbs_element = outer.first_mut().unwrap();
    let mut tbs = Vec::<Any>::from_der(&tbs_element.to_der().unwrap()).unwrap();
    // version, serialNumber, signature, issuer, validity, subject, then the key.
    let key = tbs.get_mut(6).unwrap();
    let spki = SubjectPublicKeyInfoOwned::from_der(&key.to_der().unwrap()).unwrap();
    let compressed = SubjectPublicKeyInfoOwned {
        algorithm: spki.algorithm,
        subject_public_key: BitString::from_bytes(&point).unwrap(),
    };
    *key = Any::from_der(&compressed.to_der().unwrap()).unwrap();
    *tbs_element = Any::from_der(&tbs.to_der().unwrap()).unwrap();
    X509::from_der(&outer.to_der().unwrap()).unwrap()
}

/// What RFC 5280 forbids is refused before the key signs.
#[test]
fn extensions_rfc_5280_forbids_refuse_the_step() {
    let mut chain = Chain::new();
    chain.key_and_csr("root", "ECDSA-P256");
    let error = chain
        .try_issue_with(
            "cert",
            &[("signing_key", "root"), ("csr", "root_csr")],
            &serde_json::json!({
                "extensions": { "basic_constraints": { "ca": false, "path_len": 0 } },
            }),
        )
        .unwrap_err();
    assert!(
        error.contains("'basic_constraints.path_len' is only for a CA"),
        "{error}"
    );
    assert!(
        chain.try_operation("make_cert").is_none(),
        "nothing was signed"
    );
}

/// A certificate under an issuer certificate that is not a CA would not
/// verify, so the step refuses it before the key signs.
#[test]
fn an_issuer_that_is_not_a_ca_refuses_the_step() {
    let mut chain = Chain::new();
    chain.key_and_csr("root", "ECDSA-P256");
    chain.issue(
        "root_cert",
        &[("signing_key", "root"), ("csr", "root_csr")],
        "root_ca",
    );
    chain.issue(
        "leaf_cert",
        &[
            ("signing_key", "root"),
            ("csr", "root_csr"),
            ("issuer_cert", "root_cert"),
        ],
        "end_entity",
    );
    let error = chain
        .try_issue(
            "below_leaf",
            &[
                ("signing_key", "root"),
                ("csr", "root_csr"),
                ("issuer_cert", "leaf_cert"),
            ],
            "end_entity",
        )
        .unwrap_err();
    assert!(
        error.contains("the issuer certificate is not a CA certificate"),
        "{error}"
    );
    assert!(
        chain.try_operation("make_below_leaf").is_none(),
        "nothing was signed"
    );
}

/// A key and a CSR whose subject a CA/Browser Forum CA certificate accepts:
/// countryName, organizationName and commonName.
fn cabf_key_and_csr(chain: &mut Chain, name: &str, algorithm: &str, subject: &str) {
    chain.key_and_csr_for(name, algorithm, &serde_json::json!({ "subject": subject }));
}

/// A TLS root and a TLS sub-CA under it, as the Baseline Requirements
/// describe them, verify as a chain, and the transcript names the rules
/// they were checked against.
#[test]
fn a_cabf_tls_root_and_sub_ca_follow_the_baseline_requirements() {
    let mut chain = Chain::new();
    cabf_key_and_csr(
        &mut chain,
        "root",
        "ECDSA-P384",
        "C=CH,O=Example,CN=Example TLS Root",
    );
    let root = chain
        .try_issue_with(
            "root_cert",
            &[("signing_key", "root"), ("csr", "root_csr")],
            &serde_json::json!({ "profile": "cabf_tls_root", "validity_days": 9000 }),
        )
        .unwrap();
    cabf_key_and_csr(
        &mut chain,
        "sub",
        "ECDSA-P256",
        "C=CH,O=Example,CN=Example TLS CA 1",
    );
    let sub = chain
        .try_issue_with(
            "sub_cert",
            &[
                ("signing_key", "root"),
                ("csr", "sub_csr"),
                ("issuer_cert", "root_cert"),
            ],
            &serde_json::json!({
                "profile": "cabf_tls_sub_ca",
                "validity_days": 3650,
                "extensions": {
                    "certificate_policies": [{ "oid": "2.23.140.1.2.2" }],
                    "crl_distribution_points": ["http://crl.example/root.crl"],
                    "authority_info_access": { "ca_issuers": ["http://pki.example/root.crt"] },
                },
            }),
        )
        .unwrap();
    assert!(
        matches!(chains_to(&sub, &root), ChainOutcome::Trusted(_)),
        "the chain verifies"
    );

    let text = String::from_utf8(sub.to_text().unwrap()).unwrap();
    for expected in [
        "CA:TRUE, pathlen:0",
        "Certificate Sign, CRL Sign",
        "TLS Web Server Authentication",
        "Policy: 2.23.140.1.2.2",
        "URI:http://crl.example/root.crl",
    ] {
        assert!(text.contains(expected), "{expected} in\n{text}");
    }
    let root_text = String::from_utf8(root.to_text().unwrap()).unwrap();
    assert!(!root_text.contains("Extended Key Usage"), "{root_text}");

    for step in ["make_root_cert", "make_sub_cert"] {
        let (inputs, _, _) = chain.operation(step);
        assert_eq!(
            inputs.get("standard"),
            Some(&"TLS BR 2.2.8".into()),
            "{step}"
        );
    }
}

/// The rules only the run can check, the keys and the subject, refuse the
/// step before the key signs.
#[test]
fn a_cabf_tls_root_refuses_what_the_baseline_requirements_forbid() {
    let mut chain = Chain::new();
    cabf_key_and_csr(&mut chain, "root", "ECDSA-P256", "CN=Example TLS Root");
    let error = chain
        .try_issue_with(
            "root_cert",
            &[("signing_key", "root"), ("csr", "root_csr")],
            &serde_json::json!({ "profile": "cabf_tls_root", "validity_days": 9000 }),
        )
        .unwrap_err();
    assert!(error.contains("no countryName (C)"), "{error}");
    assert!(error.contains("no organizationName (O)"), "{error}");

    cabf_key_and_csr(
        &mut chain,
        "ed",
        "Ed25519",
        "C=CH,O=Example,CN=Example TLS Root",
    );
    let error = chain
        .try_issue_with(
            "ed_cert",
            &[("signing_key", "ed"), ("csr", "ed_csr")],
            &serde_json::json!({ "profile": "cabf_tls_root", "validity_days": 9000 }),
        )
        .unwrap_err();
    assert!(error.contains("the subject key is Ed25519"), "{error}");
    assert!(
        chain.try_operation("make_ed_cert").is_none(),
        "nothing was signed"
    );
}

/// A certificate with an empty subject is named by its subjectAltName
/// alone, so a step that gives it none is refused (RFC 5280 section
/// 4.2.1.6).
#[test]
fn a_certificate_with_no_subject_needs_alternative_names() {
    let mut chain = Chain::new();
    chain.key_and_csr("root", "ECDSA-P256");
    chain.issue(
        "root_cert",
        &[("signing_key", "root"), ("csr", "root_csr")],
        "root_ca",
    );
    let key = PKey::from_ec_key(
        EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
    )
    .unwrap();
    let mut request = openssl::x509::X509ReqBuilder::new().unwrap();
    request.set_pubkey(&key).unwrap();
    request.sign(&key, MessageDigest::sha256()).unwrap();
    let csr = request.build().to_der().unwrap();
    chain.store(ArtifactId::new("nameless_csr"), ArtifactValue::Csr(csr));
    let inputs = [
        ("signing_key", "root"),
        ("csr", "nameless_csr"),
        ("issuer_cert", "root_cert"),
    ];

    let error = chain
        .try_issue("nameless", &inputs, "end_entity")
        .unwrap_err();
    assert!(error.contains("the CSR's subject is empty"), "{error}");

    let named = chain
        .try_issue_with(
            "named",
            &inputs,
            &serde_json::json!({
                "not_after": NOT_AFTER,
                "extensions": { "subject_alt_name": ["DNS:device.example"] },
            }),
        )
        .unwrap();
    let text = String::from_utf8(named.to_text().unwrap()).unwrap();
    assert!(
        text.contains("X509v3 Subject Alternative Name: critical"),
        "{text}"
    );
}
