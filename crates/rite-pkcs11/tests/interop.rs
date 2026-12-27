//! What the token makes, read by OpenSSL, and the reverse.
//!
//! A wrap that only the token that made it opens proves little, and a
//! signature checked by its signer proves less. Each test here crosses to the
//! OpenSSL backend.
//!
//! Tokens differ in what they offer. Where a token lacks a mechanism, the
//! test asserts the refusal that names it, so no token passes by skipping.
//!
//! Setup is that of `backend.rs`.
#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::unwrap_used)]

mod support;

use rite_openssl::OpenSslBackend;
use rite_pkcs11::Pkcs11TokenBackend;
use rite_sdk::cms::{self, Recipient};
use rite_sdk::{
    BackendError, KemBackend, KeyAgreementBackend, KeyAlgorithm, KeyDecryptBackend, KeyId,
    KeyMetadata, KeyPolicy, KeyProtection, KeySpec, KeyStoreBackend, KeyTransportBackend,
    KeyUsages, Pkcs11Backend, PublicKeyDer, RandomBackend, SignAlgorithm, SignBackend,
    VerifyBackend, WrapScheme,
};
use support::{backend, fresh_label, login, session_key};

fn token() -> Pkcs11TokenBackend {
    let mut token = backend();
    login(&mut token);
    token
}

fn openssl() -> OpenSslBackend {
    OpenSslBackend::try_new("host").unwrap()
}

fn offers(token: &Pkcs11TokenBackend, mechanism: &str) -> bool {
    token
        .supported_mechanisms()
        .unwrap()
        .iter()
        .any(|offered| offered.as_str() == mechanism)
}

/// `result`, when the token offers `mechanism`. Otherwise the result must be
/// the refusal that names it, and `None` is returned.
fn when_offered<T: std::fmt::Debug>(
    token: &Pkcs11TokenBackend,
    mechanism: &str,
    result: Result<T, BackendError>,
) -> Option<T> {
    if offers(token, mechanism) {
        return Some(result.unwrap());
    }
    let error = result.expect_err("the token does not offer the mechanism");
    assert!(
        matches!(&error, BackendError::UnsupportedAlgorithm(m) if m.contains(mechanism)),
        "{error:?}"
    );
    None
}

/// `result` of an RSA-OAEP operation. `SoftHSM` runs OAEP with SHA-1 only:
/// there, the result must be the refusal that says so.
fn when_oaep_takes_sha256<T: std::fmt::Debug>(
    token: &Pkcs11TokenBackend,
    result: Result<T, BackendError>,
) -> Option<T> {
    if !token.token_info().unwrap().manufacturer.contains("SoftHSM") {
        return Some(result.unwrap());
    }
    let error = result.expect_err("SoftHSM refuses SHA-256");
    assert!(
        matches!(&error, BackendError::UnsupportedAlgorithm(m) if m.contains("SHA-1")),
        "{error:?}"
    );
    None
}

/// `result` of unwrapping an AES key. `SoftHSM` forgets the length of one it
/// unwraps: there, the result must be the refusal that says so.
fn when_the_length_is_kept<T: std::fmt::Debug>(
    token: &Pkcs11TokenBackend,
    result: Result<T, BackendError>,
) -> Option<T> {
    if !token.token_info().unwrap().manufacturer.contains("SoftHSM") {
        return Some(result.unwrap());
    }
    let error = result.expect_err("SoftHSM keeps no length");
    assert!(
        error.to_string().contains("AES-128 from AES-256"),
        "{error:?}"
    );
    None
}

/// A session key with `usages`, free to be wrapped out.
fn spec(algorithm: KeyAlgorithm, usages: KeyUsages) -> KeySpec {
    let mut spec = session_key(algorithm, &fresh_label("interop"));
    spec.policy.usages = usages;
    spec.policy.extractable = true;
    spec
}

fn extractable(usages: KeyUsages) -> KeyPolicy {
    KeyPolicy {
        persistent: false,
        extractable: true,
        usages,
        ..KeyPolicy::default()
    }
}

const KEK: KeyUsages = KeyUsages::WRAP.union(KeyUsages::UNWRAP);

/// One AES-256 key on the token and in OpenSSL: imported on both sides.
fn shared_kek(token: &mut Pkcs11TokenBackend, host: &mut OpenSslBackend) -> (KeyId, KeyId) {
    let bytes = host.generate_random(32).unwrap();
    let kek = spec(KeyAlgorithm::Aes256, KEK);
    let on_token = token.import_key(kek.clone(), &bytes, None).unwrap();
    let on_host = host.import_key(kek, &bytes, None).unwrap();
    assert_eq!(on_token.check_value, on_host.check_value);
    assert!(on_token.check_value.is_some());
    (on_token.key_id, on_host.key_id)
}

/// Every signature algorithm the token offers verifies under OpenSSL, with
/// the public key the token reported.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn openssl_verifies_what_the_token_signs() {
    let mut token = token();
    let mut host = openssl();
    for (key, mechanism, algorithms) in [
        (
            KeyAlgorithm::Rsa2048,
            "CKM_RSA_PKCS_KEY_PAIR_GEN",
            &[SignAlgorithm::RsaPkcs1Sha256, SignAlgorithm::RsaPssSha256][..],
        ),
        (
            KeyAlgorithm::EcdsaP256,
            "CKM_EC_KEY_PAIR_GEN",
            &[SignAlgorithm::EcdsaSha256],
        ),
        (
            KeyAlgorithm::EcdsaP384,
            "CKM_EC_KEY_PAIR_GEN",
            &[SignAlgorithm::EcdsaSha384],
        ),
        (
            KeyAlgorithm::Ed25519,
            "CKM_EC_EDWARDS_KEY_PAIR_GEN",
            &[SignAlgorithm::Ed25519],
        ),
        (
            KeyAlgorithm::MlDsa44,
            "CKM_ML_DSA_KEY_PAIR_GEN",
            &[SignAlgorithm::MlDsa44],
        ),
        (
            KeyAlgorithm::MlDsa65,
            "CKM_ML_DSA_KEY_PAIR_GEN",
            &[SignAlgorithm::MlDsa65],
        ),
        (
            KeyAlgorithm::MlDsa87,
            "CKM_ML_DSA_KEY_PAIR_GEN",
            &[SignAlgorithm::MlDsa87],
        ),
    ] {
        let made = token.generate_key(session_key(key, &fresh_label("sign")));
        let Some(made) = when_offered(&token, mechanism, made) else {
            continue;
        };
        let public = made.public_key.unwrap();
        assert_eq!(public.algorithm().unwrap(), key);
        assert_eq!(token.export_public_key(&made.key_id).unwrap(), public);
        for algorithm in algorithms {
            let signature = token.sign(&made.key_id, b"manifest", *algorithm).unwrap();
            let verifies = |host: &mut OpenSslBackend, message: &[u8]| {
                host.verify_public_key(&public, message, &signature, *algorithm)
                    .unwrap()
            };
            assert!(verifies(&mut host, b"manifest"), "{algorithm}");
            assert!(!verifies(&mut host, b"manifesT"), "{algorithm}");
        }
    }
}

/// An AES key has a check value and no public half, is listed with it, and
/// keeps the usages it was given: computing the check value adds none.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn an_aes_key_is_named_by_its_check_value() {
    let mut token = token();
    for algorithm in [KeyAlgorithm::Aes128, KeyAlgorithm::Aes256] {
        let made = token
            .generate_key(session_key(algorithm, &fresh_label("aes")))
            .unwrap();
        assert!(made.check_value.is_some() && made.public_key.is_none());
        let listed = token.list_keys().unwrap();
        let listed: Vec<&KeyMetadata> = listed
            .iter()
            .filter(|key| key.key_id == made.key_id)
            .collect();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].check_value, made.check_value);
        assert_eq!(listed[0].algorithm, algorithm);
        let attributes = token.key_security_attributes(&made.key_id).unwrap();
        assert_eq!(attributes.usages, KEK);
        assert_eq!(attributes.never_extractable, Some(true));
        assert_eq!(token.access_policy(&made.key_id).unwrap(), None);
        token.delete_key(&made.key_id).unwrap();
        assert!(token.key_security_attributes(&made.key_id).is_err());
    }
}

/// A key wrapped on the token opens in OpenSSL and names itself the same,
/// and the reverse, under every AES scheme.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn aes_wraps_cross_both_ways() {
    let mut token = token();
    let mut host = openssl();
    let (kek, host_kek) = shared_kek(&mut token, &mut host);
    for (scheme, mechanism, algorithm, usages) in [
        (
            WrapScheme::Aes256Kw,
            "CKM_AES_KEY_WRAP",
            KeyAlgorithm::Aes128,
            KEK,
        ),
        (
            WrapScheme::Aes256Kwp,
            "CKM_AES_KEY_WRAP_PAD",
            KeyAlgorithm::Aes256,
            KEK,
        ),
        (
            WrapScheme::Aes256Kwp,
            "CKM_AES_KEY_WRAP_PAD",
            KeyAlgorithm::Rsa2048,
            KeyUsages::SIGN,
        ),
        (
            WrapScheme::Aes256Kwp,
            "CKM_AES_KEY_WRAP_PAD",
            KeyAlgorithm::EcdsaP256,
            KeyUsages::SIGN,
        ),
    ] {
        // Out of the token.
        let made = token.generate_key(spec(algorithm, usages)).unwrap();
        let wrapped = token.wrap(&made.key_id, &kek, scheme);
        let Some(wrapped) = when_offered(&token, mechanism, wrapped) else {
            continue;
        };
        let opened = host
            .unwrap(
                &wrapped,
                &host_kek,
                &fresh_label("out"),
                extractable(usages),
                Some(algorithm),
            )
            .unwrap();
        assert_eq!(opened.public_key, made.public_key, "{scheme} {algorithm}");
        assert_eq!(opened.check_value, made.check_value, "{scheme} {algorithm}");

        // Into the token.
        let made = host.generate_key(spec(algorithm, usages)).unwrap();
        let wrapped = host.wrap(&made.key_id, &host_kek, scheme).unwrap();
        let opened = token.unwrap(
            &wrapped,
            &kek,
            &fresh_label("in"),
            extractable(usages),
            Some(algorithm),
        );
        let opened = if algorithm.is_symmetric() {
            let Some(opened) = when_the_length_is_kept(&token, opened) else {
                continue;
            };
            opened
        } else {
            opened.unwrap()
        };
        assert_eq!(opened.check_value, made.check_value, "{scheme} {algorithm}");
        // An EC private key does not give its token the point.
        if algorithm == KeyAlgorithm::Rsa2048 {
            assert_eq!(opened.public_key, made.public_key);
        }
        if let Some(public) = made.public_key {
            let sign = match algorithm {
                KeyAlgorithm::Rsa2048 => SignAlgorithm::RsaPkcs1Sha256,
                _ => SignAlgorithm::EcdsaSha256,
            };
            let signature = token.sign(&opened.key_id, b"restored", sign).unwrap();
            assert!(
                host.verify_public_key(&public, b"restored", &signature, sign)
                    .unwrap()
            );
        }
        let attributes = token.key_security_attributes(&opened.key_id).unwrap();
        assert_eq!(attributes.local, Some(false));
    }
}

/// A key wrapped on the token to a public key opens in OpenSSL under the
/// private one, and OpenSSL's wrap opens on the token.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn rsa_wraps_cross_both_ways() {
    let mut token = token();
    let mut host = openssl();
    let theirs = host.generate_key(spec(KeyAlgorithm::Rsa2048, KEK)).unwrap();
    let ours = token
        .generate_key(spec(KeyAlgorithm::Rsa2048, KEK))
        .unwrap();
    for (scheme, algorithm, usages) in [
        (WrapScheme::RsaOaepSha256, KeyAlgorithm::Aes256, KEK),
        (WrapScheme::RsaAesKeyWrapSha256, KeyAlgorithm::Aes256, KEK),
        (
            WrapScheme::RsaAesKeyWrapSha256,
            KeyAlgorithm::Rsa2048,
            KeyUsages::SIGN,
        ),
    ] {
        let made = token.generate_key(spec(algorithm, usages)).unwrap();
        let recipient = Recipient::key(theirs.public_key.clone().unwrap()).unwrap();
        let wrapped = token.wrap_to_public(&made.key_id, &recipient, scheme);
        if let Some(wrapped) = when_oaep_takes_sha256(&token, wrapped) {
            let opened = host
                .unwrap(
                    &wrapped,
                    &theirs.key_id,
                    &fresh_label("out"),
                    extractable(usages),
                    Some(algorithm),
                )
                .unwrap();
            assert_eq!(opened.public_key, made.public_key, "{scheme} {algorithm}");
            assert_eq!(opened.check_value, made.check_value, "{scheme} {algorithm}");
        }

        let made = host.generate_key(spec(algorithm, usages)).unwrap();
        let recipient = Recipient::key(ours.public_key.clone().unwrap()).unwrap();
        let wrapped = host
            .wrap_to_public(&made.key_id, &recipient, scheme)
            .unwrap();
        let opened = token.unwrap(
            &wrapped,
            &ours.key_id,
            &fresh_label("in"),
            extractable(usages),
            Some(algorithm),
        );
        if let Some(opened) = when_oaep_takes_sha256(&token, opened) {
            assert_eq!(opened.public_key, made.public_key, "{scheme} {algorithm}");
            assert_eq!(opened.check_value, made.check_value, "{scheme} {algorithm}");
        }
    }
}

/// A pair whose private key names its curve or its parameter set comes back
/// under the label it had, and does what it did.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn a_pair_of_any_type_is_restored_after_it_is_deleted() {
    let mut token = token();
    let mut host = openssl();
    let (kek, _) = shared_kek(&mut token, &mut host);
    for (algorithm, sign, generation) in [
        (
            KeyAlgorithm::EcdsaP384,
            SignAlgorithm::EcdsaSha384,
            "CKM_EC_KEY_PAIR_GEN",
        ),
        (
            KeyAlgorithm::Ed25519,
            SignAlgorithm::Ed25519,
            "CKM_EC_EDWARDS_KEY_PAIR_GEN",
        ),
        (
            KeyAlgorithm::MlDsa65,
            SignAlgorithm::MlDsa65,
            "CKM_ML_DSA_KEY_PAIR_GEN",
        ),
    ] {
        let made = token.generate_key(spec(algorithm, KeyUsages::SIGN));
        let Some(made) = when_offered(&token, generation, made) else {
            continue;
        };
        let wrapped = token
            .wrap(&made.key_id, &kek, WrapScheme::Aes256Kwp)
            .unwrap();
        token.delete_key(&made.key_id).unwrap();
        let mut restore = |usages| {
            token.unwrap(
                &wrapped,
                &kek,
                made.key_id.as_str(),
                extractable(usages),
                Some(algorithm),
            )
        };
        let error = restore(KeyUsages::SIGN | KeyUsages::VERIFY).expect_err("no public half");
        assert!(
            matches!(&error, BackendError::UnsupportedOperation(m) if m.contains("verify")),
            "{error:?}"
        );
        let restored = restore(KeyUsages::SIGN).unwrap_or_else(|e| panic!("{algorithm}: {e:?}"));
        let signature = token.sign(&restored.key_id, b"restored", sign).unwrap();
        let public = made.public_key.unwrap();
        assert!(
            host.verify_public_key(&public, b"restored", &signature, sign)
                .unwrap(),
            "{algorithm}"
        );
    }
}

/// A key wrapped under a pair on the token, both halves used.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn a_pair_on_the_token_wraps_and_unwraps() {
    let mut token = token();
    let pair = token
        .generate_key(spec(KeyAlgorithm::Rsa2048, KEK))
        .unwrap();
    let made = token.generate_key(spec(KeyAlgorithm::Aes256, KEK)).unwrap();
    let wrapped = token.wrap(&made.key_id, &pair.key_id, WrapScheme::RsaAesKeyWrapSha256);
    let Some(wrapped) = when_oaep_takes_sha256(&token, wrapped) else {
        return;
    };
    let opened = token
        .unwrap(
            &wrapped,
            &pair.key_id,
            &fresh_label("back"),
            extractable(KEK),
            Some(KeyAlgorithm::Aes256),
        )
        .unwrap();
    assert_eq!(opened.check_value, made.check_value);
}

/// A data key made on either side opens on the other, and a damaged one
/// does not.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn data_keys_cross_both_ways() {
    let mut token = token();
    let mut host = openssl();
    let (kek, host_kek) = shared_kek(&mut token, &mut host);

    let made = token.generate_data_key(&kek, KeyAlgorithm::Aes256);
    if let Some(made) = when_offered(&token, "CKM_AES_KEY_WRAP", made) {
        assert_eq!(made.protection(), KeyProtection::AesKeyWrap);
        let opened = host
            .open_data_key(&host_kek, made.wrapped(), KeyProtection::AesKeyWrap)
            .unwrap();
        assert_eq!(&opened[..], made.plaintext());
    }

    let made = host
        .generate_data_key(&host_kek, KeyAlgorithm::Aes256)
        .unwrap();
    let opened = token.open_data_key(&kek, made.wrapped(), KeyProtection::AesKeyWrap);
    if let Some(opened) = when_offered(&token, "CKM_AES_KEY_WRAP", opened) {
        assert_eq!(&opened[..], made.plaintext());
        let mut damaged = made.wrapped().to_vec();
        damaged[3] ^= 1;
        let error = token
            .open_data_key(&kek, &damaged, KeyProtection::AesKeyWrap)
            .expect_err("damaged");
        assert!(matches!(error, BackendError::InvalidData(_)), "{error:?}");
    }
}

/// A key OpenSSL encrypted to the token's RSA key opens there under either
/// usage PKCS#11 has for it, and every failure reads the same.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn the_token_decrypts_a_key_encrypted_to_it() {
    let mut token = token();
    let mut host = openssl();
    for usage in [KeyUsages::UNWRAP, KeyUsages::DECRYPT] {
        let ours = token
            .generate_key(spec(KeyAlgorithm::Rsa2048, usage))
            .unwrap();
        // The raw scheme over a secret is what a container's ktri carries.
        let mut secret = spec(KeyAlgorithm::Aes256, KEK);
        secret.policy.sensitive = false;
        let secret = host.generate_key(secret).unwrap();
        let recipient = Recipient::key(ours.public_key.unwrap()).unwrap();
        let wrapped = host
            .wrap_to_public(&secret.key_id, &recipient, WrapScheme::RsaOaepSha256)
            .unwrap();
        let opened = token.decrypt_key(&ours.key_id, wrapped.data(), KeyProtection::RsaOaepSha256);
        let Some(opened) = when_oaep_takes_sha256(&token, opened) else {
            continue;
        };
        let value = host.export_secret_key(&secret.key_id).unwrap();
        assert_eq!(&opened[..], value.value());

        let mut messages = Vec::new();
        for position in [0, 100, 255] {
            let mut damaged = wrapped.data().to_vec();
            damaged[position] ^= 1;
            let error = token
                .decrypt_key(&ours.key_id, &damaged, KeyProtection::RsaOaepSha256)
                .expect_err("damaged");
            assert!(matches!(error, BackendError::InvalidData(_)), "{error:?}");
            messages.push(error.to_string());
        }
        messages.dedup();
        assert_eq!(messages.len(), 1, "{messages:?}");
    }
    let signer = token
        .generate_key(spec(KeyAlgorithm::Rsa2048, KeyUsages::SIGN))
        .unwrap();
    let error = token
        .decrypt_key(&signer.key_id, &[0; 256], KeyProtection::RsaOaepSha256)
        .expect_err("no usage");
    assert!(error.to_string().contains("'unwrap'"), "{error}");
}

/// Both sides of an ECDH agree, at the curve's full length; a peer on
/// another curve or off its own is refused.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn an_agreement_matches_openssl() {
    let mut token = token();
    let mut host = openssl();
    for (algorithm, length) in [(KeyAlgorithm::EcdsaP256, 32), (KeyAlgorithm::EcdsaP384, 48)] {
        let ours = token
            .generate_key(spec(algorithm, KeyUsages::DERIVE))
            .unwrap();
        let theirs = host
            .generate_key(spec(algorithm, KeyUsages::DERIVE))
            .unwrap();
        let peer = theirs.public_key.unwrap();
        let agreed = token.agree(&ours.key_id, &peer).unwrap();
        let back = host
            .agree(&theirs.key_id, ours.public_key.as_ref().unwrap())
            .unwrap();
        assert_eq!(agreed.kdf_input(), back.kdf_input());
        assert_eq!(agreed.kdf_input().len(), length);

        let mut off = peer.as_bytes().to_vec();
        *off.last_mut().unwrap() ^= 1;
        let off = PublicKeyDer::new(off).unwrap();
        assert!(token.agree(&ours.key_id, &off).is_err());

        let other = match algorithm {
            KeyAlgorithm::EcdsaP256 => KeyAlgorithm::EcdsaP384,
            _ => KeyAlgorithm::EcdsaP256,
        };
        let other = host
            .generate_key(spec(other, KeyUsages::DERIVE))
            .unwrap()
            .public_key
            .unwrap();
        let error = token.agree(&ours.key_id, &other).expect_err("curves");
        assert!(matches!(error, BackendError::InvalidData(_)), "{error:?}");
    }
}

/// OpenSSL seals to an ML-KEM key of the token, and the token's secret opens
/// the container. A ciphertext altered on the way gives another secret, which
/// opens nothing.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn the_token_decapsulates_what_openssl_encapsulated() {
    let mut token = token();
    let mut host = openssl();
    for algorithm in [
        KeyAlgorithm::MlKem512,
        KeyAlgorithm::MlKem768,
        KeyAlgorithm::MlKem1024,
    ] {
        let made = token.generate_key(spec(algorithm, KeyUsages::DECAPSULATE));
        let Some(ours) = when_offered(&token, "CKM_ML_KEM_KEY_PAIR_GEN", made) else {
            continue;
        };
        let public = ours.public_key.unwrap();
        assert_eq!(public.algorithm().unwrap(), algorithm);
        assert_eq!(token.export_public_key(&ours.key_id).unwrap(), public);

        let secret = [9; 32];
        let mut key = spec(KeyAlgorithm::Aes256, KEK);
        key.policy.sensitive = false;
        let key = host.import_key(key, &secret, None).unwrap();
        let recipient = Recipient::key(public).unwrap();
        let sealed = host
            .wrap_to_public(&key.key_id, &recipient, WrapScheme::CmsAes256Gcm)
            .unwrap();
        let envelope = cms::read_auth_enveloped(sealed.data()).unwrap();
        let cms::RecipientInfo::Kem(kem) = &envelope.recipient else {
            panic!("{:?}", envelope.recipient.kind());
        };

        let shared = token.decapsulate(&ours.key_id, &kem.ciphertext).unwrap();
        let content_key = rite_openssl::open_kem(kem, &shared).unwrap();
        let sealed = rite_openssl::SealedContent {
            nonce: envelope.nonce.clone(),
            ciphertext: envelope.ciphertext.clone(),
            tag: envelope.tag.clone(),
        };
        let opened = rite_openssl::open_content(&content_key, &sealed).unwrap();
        assert_eq!(opened.as_slice(), secret);

        let mut altered = kem.ciphertext.clone();
        altered[0] ^= 1;
        let shared = token.decapsulate(&ours.key_id, &altered).unwrap();
        assert!(rite_openssl::open_kem(kem, &shared).is_err());
        let error = token
            .decapsulate(&ours.key_id, &kem.ciphertext[1..])
            .expect_err("a short ciphertext");
        assert!(matches!(error, BackendError::InvalidData(_)), "{error:?}");
    }
}

/// `decapsulate` is an ML-KEM key's usage, and an ML-KEM key needs it.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn decapsulation_needs_an_ml_kem_key_with_the_usage() {
    let mut token = token();
    let error = token
        .generate_key(spec(KeyAlgorithm::EcdsaP256, KeyUsages::DECAPSULATE))
        .expect_err("not a KEM key");
    assert!(
        matches!(&error, BackendError::UnsupportedAlgorithm(m) if m.contains("decapsulate")),
        "{error:?}"
    );
    let error = token
        .generate_key(spec(KeyAlgorithm::MlKem768, KeyUsages::SIGN))
        .expect_err("a KEM key does not sign");
    assert!(
        matches!(&error, BackendError::UnsupportedAlgorithm(m) if m.contains("sign")),
        "{error:?}"
    );
    let made = token.generate_key(spec(KeyAlgorithm::MlKem768, KeyUsages::empty()));
    if let Some(made) = when_offered(&token, "CKM_ML_KEM_KEY_PAIR_GEN", made) {
        let error = token
            .decapsulate(&made.key_id, &[0; 1088])
            .expect_err("the key has no usage");
        assert!(
            matches!(&error, BackendError::OperationNotPermitted(m) if m.contains("decapsulate")),
            "{error:?}"
        );
    }
}

/// The policy a key was made with holds: a key made to stay does not leave,
/// by a wrap or by its value, and a key without a usage is not used for it.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn a_key_leaves_only_as_its_policy_allows() {
    let mut token = token();
    let mut host = openssl();
    let (kek, _) = shared_kek(&mut token, &mut host);

    let kept = token
        .generate_key(session_key(KeyAlgorithm::Aes256, &fresh_label("kept")))
        .unwrap();
    let error = token
        .wrap(&kept.key_id, &kek, WrapScheme::Aes256Kwp)
        .expect_err("not extractable");
    assert!(error.to_string().contains("non-extractable"), "{error}");
    let error = token.export_secret_key(&kept.key_id).err().unwrap();
    assert!(error.to_string().contains("sensitive: false"), "{error}");

    let mut open = spec(KeyAlgorithm::Aes256, KeyUsages::ENCRYPT);
    open.policy.sensitive = false;
    let open = token.generate_key(open).unwrap();
    let value = token.export_secret_key(&open.key_id).unwrap();
    assert_eq!(value.value().len(), 32);
    assert_eq!(Some(value.check_value()), open.check_value.as_ref());

    // AES-KW takes whole blocks, which a private key does not fill.
    let pair = token
        .generate_key(spec(KeyAlgorithm::EcdsaP256, KeyUsages::SIGN))
        .unwrap();
    let error = token
        .wrap(&pair.key_id, &kek, WrapScheme::Aes256Kw)
        .expect_err("a private key");
    let refusal = if offers(&token, "CKM_AES_KEY_WRAP") {
        "use AES-256-KWP"
    } else {
        "CKM_AES_KEY_WRAP"
    };
    assert!(error.to_string().contains(refusal), "{error}");

    // `open` may not wrap.
    let error = token
        .wrap(&kek, &open.key_id, WrapScheme::Aes256Kwp)
        .expect_err("no wrap usage");
    assert!(error.to_string().contains("'wrap'"), "{error}");
    // The scheme names its key size, and a container is not the token's.
    let error = token
        .wrap(&open.key_id, &kek, WrapScheme::Aes128Kwp)
        .expect_err("a 256-bit key");
    assert!(error.to_string().contains("AES-128"), "{error}");
    let error = token
        .wrap(&open.key_id, &kek, WrapScheme::CmsAes256Gcm)
        .expect_err("a container");
    assert!(error.to_string().contains("AES-256-KWP"), "{error}");
}

/// An unwrap that fails leaves nothing under the label: neither damaged
/// bytes nor a key other than the one declared.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn a_failed_unwrap_leaves_no_key() {
    let mut token = token();
    let mut host = openssl();
    let (kek, host_kek) = shared_kek(&mut token, &mut host);
    let made = host
        .generate_key(spec(KeyAlgorithm::Rsa2048, KeyUsages::SIGN))
        .unwrap();
    let wrapped = host
        .wrap(&made.key_id, &host_kek, WrapScheme::Aes256Kwp)
        .unwrap();
    let label = fresh_label("failed");
    let mut unwrap = |wrapped: &rite_sdk::WrappedKey, expected| {
        token
            .unwrap(
                wrapped,
                &kek,
                &label,
                extractable(KeyUsages::SIGN),
                expected,
            )
            .map(|key| key.algorithm)
    };
    let error = unwrap(&wrapped, None).expect_err("no algorithm");
    assert!(error.to_string().contains("'algorithm'"), "{error}");
    unwrap(&wrapped, Some(KeyAlgorithm::Rsa4096)).expect_err("another size");
    unwrap(&wrapped, Some(KeyAlgorithm::EcdsaP256)).expect_err("another type");
    unwrap(&wrapped, Some(KeyAlgorithm::Aes256)).expect_err("another class");
    let mut damaged = wrapped.data().to_vec();
    damaged[9] ^= 1;
    let damaged =
        rite_sdk::WrappedKey::new(wrapped.scheme(), wrapped.description().clone(), damaged)
            .unwrap();
    unwrap(&damaged, Some(KeyAlgorithm::Rsa2048)).expect_err("damaged");
    // The label is still free.
    assert_eq!(
        unwrap(&wrapped, Some(KeyAlgorithm::Rsa2048)).unwrap(),
        KeyAlgorithm::Rsa2048
    );
}

/// Random bytes have the length asked for and differ from one draw to the
/// next.
#[test]
#[ignore = "needs RITE_TOKEN_MODULE"]
fn draws_random_bytes() {
    let mut token = token();
    let first = token.generate_random(32).unwrap();
    assert_eq!(first.len(), 32);
    assert_ne!(first, token.generate_random(32).unwrap());
}
