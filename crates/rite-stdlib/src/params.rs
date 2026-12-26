//! Runtime helpers over the params types, which live in `rite_model::params`.

/// A key policy as the transcript records it.
///
/// One renderer, because three actions record a policy and an auditor
/// comparing a generate against an import in the same run should be reading a
/// difference in the policy, never a difference in who wrote it out.
#[cfg(feature = "crypto")]
#[must_use]
pub fn policy_json(policy: &rite_sdk::KeyPolicy) -> serde_json::Value {
    let mut fields = serde_json::Map::new();
    fields.insert("persistent".into(), policy.persistent.into());
    fields.insert("sensitive".into(), policy.sensitive.into());
    fields.insert("extractable".into(), policy.extractable.into());
    fields.insert(
        "wrap_with_trusted_only".into(),
        policy.wrap_with_trusted_only.into(),
    );
    fields.insert("usages".into(), policy.usages.names().into());
    // Only an axis the step declared: one left out is the device's default,
    // which the record shows as the device reported it.
    for axis in rite_sdk::AccessAxis::ALL {
        if let Some(value) = policy.access.get(axis) {
            fields.insert(axis.as_str().into(), value.as_str().into());
        }
    }
    fields.into()
}

/// What a PKCS#11 token reports of a key, as a record: each flag the token
/// returned, the `CKA_ID`, and the usages it permits and refuses, named as
/// a policy names them.
#[cfg(feature = "crypto")]
pub fn token_attributes_json(attributes: &rite_sdk::KeySecurityAttributes) -> serde_json::Value {
    let mut fields = serde_json::Map::new();
    for (name, value) in [
        ("always_sensitive", attributes.always_sensitive),
        ("never_extractable", attributes.never_extractable),
        ("sensitive", attributes.sensitive),
        ("extractable", attributes.extractable),
        ("wrap_with_trusted_only", attributes.wrap_with_trusted_only),
        ("local", attributes.local),
    ] {
        if let Some(value) = value {
            fields.insert(name.into(), value.into());
        }
    }
    if let Some(id) = &attributes.object_id {
        fields.insert("object_id".into(), id.clone().into());
    }
    fields.insert("usages".into(), attributes.usages.names().into());
    fields.insert(
        "refused_usages".into(),
        attributes.refused_usages.names().into(),
    );
    fields.into()
}

/// The policy a key installed from material the ceremony holds gets when the
/// step declares none. Shared by `unwrap_key` and `import_key`.
///
/// A software backend has just held the key in the clear, so there
/// `extractable` is true: claiming otherwise would be a claim the run cannot
/// support. A device that wraps its keys itself (`on_device`) keeps them from
/// leaving, so there it is false, as at generation. The
/// usages are the restrictive default, as they are at generation, and they
/// follow the declared algorithm for the same reason they do there: sign and
/// verify is right for a keypair and impossible for a symmetric key.
///
/// `None` is a ceremony that declared no algorithm, which only a keypair can
/// reach, since a symmetric key cannot be recovered without the declaration.
#[cfg(feature = "crypto")]
#[must_use]
pub fn installed_key_default_policy(
    algorithm: Option<rite_sdk::KeyAlgorithm>,
    on_device: bool,
) -> rite_sdk::KeyPolicy {
    let usages = algorithm.map_or_else(
        || rite_sdk::KeyPolicy::default().usages,
        |algorithm| rite_sdk::KeyPolicy::default_for(algorithm).usages,
    );
    rite_sdk::KeyPolicy {
        extractable: !on_device,
        usages,
        ..rite_sdk::KeyPolicy::default()
    }
}

#[cfg(all(test, feature = "crypto"))]
mod tests {
    use super::*;

    /// A recovered key's default usages follow what the ceremony declared it
    /// is, because signing is right for a keypair and impossible for a
    /// symmetric key, which exists only to wrap.
    #[test]
    fn the_default_policy_for_a_recovered_key_follows_its_algorithm() {
        use rite_sdk::{KeyAlgorithm, KeyUsages};

        let keypair = installed_key_default_policy(Some(KeyAlgorithm::Rsa4096), false);
        assert_eq!(keypair.usages, KeyUsages::SIGN);

        let secret = installed_key_default_policy(Some(KeyAlgorithm::Aes256), true);
        assert_eq!(secret.usages, KeyUsages::WRAP | KeyUsages::UNWRAP);

        // Undeclared is a keypair: a symmetric key cannot be recovered at all
        // without the declaration.
        assert_eq!(
            installed_key_default_policy(None, false).usages,
            installed_key_default_policy(Some(KeyAlgorithm::Rsa4096), false).usages
        );

        // Software held the key in the clear, so claiming it cannot leave
        // would be a claim the run does not support. A device keeps it.
        assert!(keypair.extractable && !secret.extractable);
    }

    /// A flag the token did not return is left out, not read as false, and
    /// usages are named as a policy names them.
    #[cfg(feature = "crypto")]
    #[test]
    fn token_attributes_keep_what_the_token_did_not_say_out() {
        use rite_sdk::{KeySecurityAttributes, KeyUsages};

        let attributes = KeySecurityAttributes {
            always_sensitive: Some(true),
            never_extractable: None,
            sensitive: Some(true),
            extractable: Some(false),
            wrap_with_trusted_only: None,
            local: Some(true),
            object_id: Some("68317fcd".to_string()),
            usages: KeyUsages::SIGN | KeyUsages::VERIFY,
            refused_usages: KeyUsages::DECRYPT,
        };
        assert_eq!(
            token_attributes_json(&attributes),
            serde_json::json!({
                "always_sensitive": true,
                "sensitive": true,
                "extractable": false,
                "local": true,
                "object_id": "68317fcd",
                "usages": ["sign", "verify"],
                "refused_usages": ["decrypt"],
            })
        );
    }
}
