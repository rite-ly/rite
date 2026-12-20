//! What a ceremony declares about a credential a backend has: what it is
//! used for, and where its value comes from when a step needs it.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::Provider;
use crate::ir::CredentialId;
use rite_sdk::LoginType;

/// One thing a session opened with a credential allows.
///
/// A credential grants one or more, as a set: [`CredentialGrants`]. Each
/// device maps them to its own logins. The field is `grants`, not `role`,
/// which names a person everywhere else in the definition.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum CredentialGrant {
    /// Generate, import and delete keys, and store certificates.
    ManageKeys,
    /// Use keys: sign, decrypt, issue certificates and requests.
    UseKeys,
    /// Administer the device: initialize it, set others' PINs, retry counts
    /// and transport modes.
    ManageDevice,
    /// Unblock a credential: a PIV PUK.
    Unblock,
}

crate::types::vocabulary!(CredentialGrant {
    ManageKeys => "manage_keys",
    UseKeys => "use_keys",
    ManageDevice => "manage_device",
    Unblock => "unblock",
});

impl fmt::Display for CredentialGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a session opened with a credential allows: one grant or more.
///
/// A declaration of intent, which `rite check` holds the steps to: a step
/// that generates needs a session granting `manage_keys`. The device may
/// still refuse what the ceremony declares.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct CredentialGrants(BTreeSet<CredentialGrant>);

impl CredentialGrants {
    /// The set of `grants`, or `None` when there is none, or one is given
    /// twice.
    #[must_use]
    pub fn new(grants: impl IntoIterator<Item = CredentialGrant>) -> Option<Self> {
        let mut set = BTreeSet::new();
        for grant in grants {
            if !set.insert(grant) {
                return None;
            }
        }
        (!set.is_empty()).then_some(Self(set))
    }

    /// The set of one grant.
    #[must_use]
    pub fn one(grant: CredentialGrant) -> Self {
        Self(BTreeSet::from([grant]))
    }

    /// Whether the set holds `grant`.
    #[must_use]
    pub fn contains(&self, grant: CredentialGrant) -> bool {
        self.0.contains(&grant)
    }

    /// The grants, in declaration order of [`CredentialGrant`].
    pub fn iter(&self) -> impl Iterator<Item = CredentialGrant> + '_ {
        self.0.iter().copied()
    }

    /// Whether every grant of this set is one of `allowed`.
    #[must_use]
    pub fn within(&self, allowed: &[CredentialGrant]) -> bool {
        self.0.iter().all(|grant| allowed.contains(grant))
    }
}

/// `[manage_keys, use_keys]`, as a definition writes it.
impl fmt::Display for CredentialGrants {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.iter().map(CredentialGrant::as_str).collect();
        write!(f, "[{}]", names.join(", "))
    }
}

/// Where a credential's value comes from when a step needs it.
//
// `C` is how a protected source names the credential that releases it: the
// `${credential.<id>}` a definition writes, then the credential's ID once
// resolved.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CredentialSource<C = CredentialId> {
    /// The vendor's well-known value.
    FactoryDefault,
    /// Typed, masked, by the person in the step's role.
    Entered,
    /// Kept outside the device; a step gives it from an artifact.
    Held,
    /// Presented to the device directly, on a PIN pad or a PED, when Rite
    /// logs in. Rite never sees it.
    OnDevice,
    /// Presented by people outside Rite, on the device or in a vendor tool,
    /// or held in the device's configuration: Rite does not log in. The
    /// step guides the login and records what people say of it, and the
    /// first operation that needs the session confirms it.
    OutOfBand,
    /// Stored on the device and released by another credential of the same
    /// backend, one its holder types that grants `use_keys`: a `YubiKey`'s
    /// PIN-protected management key.
    ProtectedBy(
        /// The user credential that releases it, as `${credential.<id>}`.
        C,
    ),
}

impl<C> CredentialSource<C> {
    /// The name a definition writes for this kind of source.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            CredentialSource::FactoryDefault => "factory_default",
            CredentialSource::Entered => "entered",
            CredentialSource::Held => "held",
            CredentialSource::OnDevice => "on_device",
            CredentialSource::OutOfBand => "out_of_band",
            CredentialSource::ProtectedBy(_) => "protected_by",
        }
    }

    /// The same source, with the releasing credential named another way.
    pub fn map<D>(self, f: impl FnOnce(C) -> D) -> CredentialSource<D> {
        match self {
            CredentialSource::FactoryDefault => CredentialSource::FactoryDefault,
            CredentialSource::Entered => CredentialSource::Entered,
            CredentialSource::Held => CredentialSource::Held,
            CredentialSource::OnDevice => CredentialSource::OnDevice,
            CredentialSource::OutOfBand => CredentialSource::OutOfBand,
            CredentialSource::ProtectedBy(by) => CredentialSource::ProtectedBy(f(by)),
        }
    }
}

/// `entered`, or `protected_by card_pin`.
impl<C: fmt::Display> fmt::Display for CredentialSource<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CredentialSource::ProtectedBy(by) => write!(f, "protected_by {by}"),
            other => f.write_str(other.as_str()),
        }
    }
}

/// Whether Rite can open a session, on a backend of `provider`, with a
/// credential that grants `grants`, logs in as `login` when written, and
/// takes its value from `source`.
///
/// - A PIV card: its PIN, `[use_keys]`, typed by its holder.
/// - A `YubiKey`: its PIN, and its management key, granting some of
///   `[manage_keys, manage_device]`, from the factory default, held, or
///   protected by the PIN.
/// - A PKCS#11 token: a user or security officer PIN, typed by its holder,
///   presented on the device when Rite logs in, or a login made out of
///   band. What each login may do is the token's rule, so any grants.
/// - The mock: whatever a `YubiKey` or a PKCS#11 token takes, so a rehearsal
///   walks either.
///
/// `login` is only for a device with more than one login type: PKCS#11.
#[must_use]
pub fn supports_credential<C>(
    provider: Provider,
    grants: &CredentialGrants,
    login: Option<LoginType>,
    source: &CredentialSource<C>,
) -> bool {
    let pin =
        grants.within(&[CredentialGrant::UseKeys]) && matches!(source, CredentialSource::Entered);
    let management_key = grants
        .within(&[CredentialGrant::ManageKeys, CredentialGrant::ManageDevice])
        && matches!(
            source,
            CredentialSource::FactoryDefault
                | CredentialSource::Held
                | CredentialSource::ProtectedBy(_)
        );
    let token = matches!(
        source,
        CredentialSource::Entered | CredentialSource::OnDevice | CredentialSource::OutOfBand
    );
    match provider {
        Provider::Piv => login.is_none() && pin,
        Provider::Yubikey => login.is_none() && (pin || management_key),
        Provider::Pkcs11 => token,
        Provider::Mock => token || (login.is_none() && management_key),
        Provider::Openssl => false,
    }
}

/// Whether a backend of `provider` has more than one login type, which a
/// credential chooses with `login`: a PKCS#11 token.
#[must_use]
pub fn has_login_types(provider: Provider) -> bool {
    matches!(provider, Provider::Pkcs11 | Provider::Mock)
}

/// Whether Rite can open a session granting `grant` on a backend of
/// `provider` at all: on a PIV card, only `use_keys`; on a `YubiKey`, also
/// what its management key grants.
#[must_use]
pub fn can_grant(provider: Provider, grant: CredentialGrant) -> bool {
    let set = CredentialGrants::one(grant);
    [
        CredentialSource::<CredentialId>::Entered,
        CredentialSource::FactoryDefault,
    ]
    .iter()
    .any(|source| supports_credential(provider, &set, None, source))
}

/// Whether a backend of `provider` keeps a step from its keys until a
/// session grants what the step needs, which `rite check` then follows: a PIV
/// card, a PKCS#11 token. The mock and software keys need no session.
#[must_use]
pub fn enforces_grants(provider: Provider) -> bool {
    matches!(
        provider,
        Provider::Piv | Provider::Yubikey | Provider::Pkcs11
    )
}

/// Whether Rite can end a session it opened on a backend of `provider`: a
/// PKCS#11 token logs out, a PIV card keeps its PIN verified until reset.
/// The mock ends one, so a rehearsal walks the step.
#[must_use]
pub fn ends_sessions(provider: Provider) -> bool {
    matches!(provider, Provider::Pkcs11 | Provider::Mock)
}

/// Whether a backend of `provider` holds one login at a time, and answers
/// a second one without checking it: a PKCS#11 token, whose login belongs
/// to the process until it logs out.
#[must_use]
pub fn one_login_at_a_time(provider: Provider) -> bool {
    matches!(provider, Provider::Pkcs11)
}

/// Whether a backend of `provider` can enforce `value` on `axis` of a key's
/// access policy: a `YubiKey` sets it as the key's PIN or touch policy, and
/// the mock answers what a `YubiKey` does. A PKCS#11 token uses a key after
/// one user login, which lasts for the run: `authentication: per_session`
/// and nothing else. A software key has no PIN and no touch, so it enforces
/// no value, `never` included.
#[must_use]
pub fn enforces_access(
    provider: Provider,
    axis: rite_sdk::AccessAxis,
    value: rite_sdk::AccessWhen,
) -> bool {
    match provider {
        Provider::Yubikey | Provider::Mock => axis.piv_enforces(value),
        Provider::Pkcs11 => {
            axis == rite_sdk::AccessAxis::Authentication
                && value == rite_sdk::AccessWhen::PerSession
        }
        Provider::Openssl | Provider::Piv => false,
    }
}
