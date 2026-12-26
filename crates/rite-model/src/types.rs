//! Shared semantic types for the ceremony domain model.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::sync::OnceLock;

use rite_sdk::Capability;

/// Ceremony metadata (name and optional description).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Metadata {
    /// Human-readable ceremony name.
    pub name: String,
    /// Optional description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Extract the role type from a role ID.
///
/// `"witness__1"` → `"witness"`, `"operator"` → `"operator"`.
pub fn role_type(id: &str) -> &str {
    id.split_once("__").map_or(id, |(prefix, _)| prefix)
}

/// Derive a display name from a step or section ID.
///
/// Splits on `_` and `-`, title-cases each word, joins with space.
/// `"verify_time"` → `"Verify Time"`, `"generate_root_ca"` → `"Generate Root Ca"`.
///
/// Note: this naive title-casing does not handle acronyms; `"root_ca"` becomes `"Root Ca"`
/// rather than `"Root CA"`. A lookup table for common ceremony acronyms (CA, CSR, PKI, HSM,
/// TPM) could improve this. See `derive_role_name` for the same limitation.
pub fn derive_step_name(id: &str) -> String {
    id.split(['_', '-'])
        .map(|word| {
            let mut chars = word.chars();
            match chars.next() {
                None => String::new(),
                Some(c) => c.to_uppercase().to_string() + chars.as_str(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Derive a display name from a role ID.
///
/// Title-cases each word (split on `_`, `-`, and `__`), including the discriminator suffix.
/// `"witness__1"` → `"Witness 1"`, `"hsm_operator__primary"` → `"Hsm Operator Primary"`.
pub fn derive_role_name(id: &str) -> String {
    id.replace("__", " ")
        .split(['_', '-', ' '])
        .filter(|s| !s.is_empty())
        .map(|word| {
            let mut chars = word.chars();
            match chars.next() {
                None => String::new(),
                Some(c) => c.to_uppercase().to_string() + chars.as_str(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// What a step does.
//
// Each variant's documentation is the text ceremony authors read: the schema
// carries it as the action's description, and editors show it on hover. The
// first paragraph is the summary, one sentence. Notes for this code's
// readers go in `//` comments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ActionType {
    /// Check the system clock before the ceremony continues.
    ///
    /// Shows the current system time and asks the operator to confirm that
    /// it is correct. Place it first, so that every recorded time can be
    /// trusted.
    ClockCheck,
    /// Record one person's yes-or-no decision.
    ///
    /// Use it for a check that needs human judgment or knowledge of
    /// something outside the machine, such as "Verify that every network
    /// cable is disconnected".
    Confirm,
    /// Compare two values and fail the step if they do not match.
    ///
    /// Use it for a check the machine can make on its own, such as comparing a
    /// computed SHA-256 digest with an expected one.
    CheckValue,
    /// Have one person read a value aloud for another to check.
    ///
    /// Use it to check an artifact, digest, or text value against something
    /// outside the machine, such as a label, device display, or printed sheet.
    OralReadback,
    /// Show a value for someone to copy, then remove it from the screen.
    ///
    /// The operator reveals the value once and confirms that every row is
    /// written down. The transcript records that it was shown, not its value.
    /// `rite script` prints a worksheet for the step. A headless run that is
    /// not a dry run stops here.
    Reveal,
    /// Record which machine runs the ceremony.
    ///
    /// Records details such as the hostname, the processor and the operating
    /// system as evidence. Place it early in the ceremony.
    MachineInfo,
    /// Ask someone to enter a value and record it as an artifact.
    ///
    /// The value is recorded in the transcript. The input format and length
    /// fields constrain what can be entered.
    EnterValue,
    /// Ask someone to enter a secret without recording its value.
    ///
    /// The input is hidden, and the secret is erased from memory when the run
    /// ends. The transcript records that a secret was entered, not its value. A
    /// later step can read it as an input.
    EnterSecret,

    /// Generate a key in a backend.
    GenerateKey,
    /// Encrypt a private key for transport.
    ///
    /// Reads `key_to_wrap` and exactly one of `wrapping_key` or `recipient`.
    WrapKey,
    /// Decrypt a wrapped key and import the recovered key into a backend.
    ///
    /// The wrapped data identifies its scheme. The step checks the recovered
    /// key against `algorithm` when one is given.
    UnwrapKey,
    /// Encrypt data for a key held by a backend or for a public key.
    ///
    /// Reads `data` and exactly one of `encryption_key` or `recipient`. With
    /// `encryption_key`, the backend generates a content-encryption key and
    /// protects it with that key. With `recipient`, a public key held
    /// elsewhere, the backend supplies the content-encryption key's random
    /// bytes, which are protected with RSAES-OAEP over SHA-256 for an RSA-2048
    /// or RSA-4096 key, or with ECDH and AES key wrap for a P-256 or P-384 key.
    /// The data itself is not sent to the backend.
    ///
    /// `data` can name one share, such as `shares.share_2`. The share is
    /// encrypted in the byte layout of the scheme that made it.
    EncryptData,
    /// Decrypt data encrypted by `encrypt_data`, or a CMS file sealed
    /// elsewhere and supplied as a material.
    ///
    /// The step checks that the container names the decryption key. The
    /// result is a byte artifact available to later steps and erased from
    /// memory when the run ends.
    DecryptData,
    /// Split a secret into shares so that `threshold` of them can recover it.
    ///
    /// Reads exactly one of `secret`, bytes the ceremony holds, or `key`, a
    /// symmetric key held by a backend. Using `key` shows that the key leaves
    /// its backend in this step. Its value leaves only as shares, and no later
    /// step can name it. The backend allows this only if the key's policy says
    /// `sensitive: false` and `extractable: true`.
    /// The step uses the backend for randomness and checks every subset of
    /// `threshold` shares before it completes. The shares are stored in one
    /// artifact, which records the `scheme`, and later steps can read
    /// individual shares.
    SplitSecret,
    /// Recover a secret from shares.
    ///
    /// Each entry is a share, or bytes in the share layout, such as a share
    /// that `decrypt_data` opened. The shares must have the same scheme,
    /// threshold and length. Shares from
    /// different splits can produce an incorrect result without an error, so
    /// verify the recovered secret separately. The result is erased from memory
    /// when the run ends.
    CombineShares,
    /// Enter a share from its worksheet.
    ///
    /// Each row is checked as it is typed. The step creates a share artifact
    /// for later use by `combine_shares`.
    EnterShare,
    /// Import key material into a backend.
    ///
    /// The material can come from a file or an artifact. The action imports the
    /// bytes as the key type named by `algorithm`.
    ImportKey,
    /// Export a keypair's public key as an artifact.
    ExportPublic,
    /// Delete a key held by a backend.
    ///
    /// The transcript records what the device reports it did with the key.
    /// Only the device's own copy is covered. A backup made elsewhere is
    /// destroyed in steps of its own.
    DeleteKey,
    /// Sign data with a key held by a backend.
    ///
    /// The key determines the signature algorithm unless `algorithm` names
    /// another one supported by the key.
    // The backend must implement `SignBackend`.
    SignData,
    /// Verify a signature using the signer's public key.
    ///
    /// A backend is optional. Without one, the action verifies in software.
    VerifySignature,
    /// Ask the device holding a key for its signed statement about the key.
    ///
    /// The device signs with a key its vendor provisioned, so the statement
    /// holds for anyone who trusts the vendor. A YubiKey states that it
    /// generated the key, and the key's PIN and touch policies; it attests
    /// only keys it generated. The step creates an `attestation`: the
    /// device's certificate chain for the key, leaf first.
    // The backend must implement `AttestationBackend`.
    AttestKey,
    /// Check a key attestation against the roots the ceremony trusts.
    ///
    /// The chain must lead from the attestation to one of `roots`, the
    /// attested key must be `key`, and each claim under `require` must be
    /// one of the values listed. Needs no device: the evidence and the roots
    /// suffice. The step records what was checked and against which root.
    VerifyAttestation,
    /// Record a formal statement in the transcript.
    Attest,
    /// Add a participant-supplied random value to the ceremony's entropy.
    ///
    /// Later values drawn from the entropy source depend on this contribution.
    GatherEntropy,

    /// Read a certificate from a PIV card.
    ///
    /// Reading a certificate from a PIV slot does not require a PIN.
    // Requires a PIV backend.
    PivReadCertificate,
    /// Open a session on a backend with one of its credentials.
    ///
    /// Reads a credential, as `${credential.<id>}`. Later steps on the same backend
    /// use the open session. A key whose PIN policy is `always` needs this
    /// step right before each use. Which grants and sources a backend
    /// accepts is `supports_credential`'s. The value is never recorded.
    // Reaches the device through `LoginBackend`, or a YubiKey's management
    // key.
    Authenticate,
    /// End the session a credential opened on a backend.
    ///
    /// Reads the credential, as `${credential.<id>}`. Rite logs out of a
    /// session it opened; people end a login they made out of band, and the
    /// step records it. Later steps on the backend need a new
    /// `authenticate`.
    EndSession,

    /// Issue an X.509 certificate for a certificate signing request.
    ///
    /// Reads the request and a signing key.
    // Assembles the `TBSCertificate` and signs it through the backend's
    // `SignBackend`, so any backend that signs can issue.
    IssueCertificate,
    /// Create a PKCS#10 certificate signing request.
    ///
    /// The request is built from `subject` and `san`, then signed with a key
    /// held by a backend.
    // Assembles the `CertReqInfo` and signs it through the backend's
    // `SignBackend`.
    GenerateCsr,
}

/// Whether an action needs the `backend:` field on its step.
///
/// Three states, not two: an action can also run without a backend and accept
/// one anyway. Verification is the case that forces the distinction, since a
/// signature check needs only a public key but a validated deployment may
/// require it inside the boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum BackendUsage {
    /// The step must name a backend; omitting it is an error.
    Required,
    /// The step runs in software unless it names a backend, which then does the
    /// work instead. Naming one changes who performs the operation, not what
    /// the step accepts or produces.
    SoftwareUnlessNamed,
    /// The action never uses a backend; naming one is a mistake worth warning about.
    Unused,
}

/// The certificate shape an `issue_certificate` step asks for.
///
/// DSL vocabulary rather than a backend concern: the author writes the name,
/// and the profile writes the extensions its standard fixes (see
/// [`CertificateExtensions::of_profile`](crate::params::CertificateExtensions::of_profile)).
/// The step's `extensions` give the values only it knows, so this enum
/// carries no run-specific values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
#[non_exhaustive]
pub enum CertProfile {
    /// Self-signed CA at the top of a chain.
    RootCa,
    /// CA below another, with a path length of 0 unless the step's
    /// `extensions` give another. Also written `intermediate_ca`.
    SubCa,
    /// TLS server certificate.
    TlsServer,
    /// Code-signing certificate.
    CodeSigning,
    /// A leaf with no CA rights and no extended key usage.
    EndEntity,
    /// A publicly trusted TLS root, per the CA/Browser Forum TLS Baseline
    /// Requirements section 7.1.2.1.
    CabfTlsRoot,
    /// A TLS subordinate CA below a publicly trusted root, per the TLS
    /// Baseline Requirements section 7.1.2.6.
    CabfTlsSubCa,
}

crate::types::vocabulary!(CertProfile {
    RootCa => "root_ca",
    SubCa => "sub_ca" | "intermediate_ca",
    TlsServer => "tls_server",
    CodeSigning => "code_signing",
    EndEntity => "end_entity",
    CabfTlsRoot => "cabf_tls_root",
    CabfTlsSubCa => "cabf_tls_sub_ca",
});

impl fmt::Display for CertProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for CertProfile {
    type Err = UnknownCertProfile;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_name(s).ok_or(UnknownCertProfile)
    }
}

impl From<CertProfile> for String {
    fn from(profile: CertProfile) -> Self {
        profile.as_str().to_string()
    }
}

impl TryFrom<String> for CertProfile {
    type Error = UnknownCertProfile;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl schemars::JsonSchema for CertProfile {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "CertProfile".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        Self::names_schema()
    }
}

/// A `profile:` value naming no certificate shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownCertProfile;

impl fmt::Display for UnknownCertProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = CertProfile::ALL.iter().map(|p| p.as_str()).collect();
        write!(f, "supported profiles: {}", names.join(", "))
    }
}

/// A DSL enum a ceremony writes as one of a fixed set of names.
///
/// Parsing and the schema both read the names from here, so an alias is
/// written once and the schema accepts exactly what parsing does.
pub(crate) trait Vocabulary: Copy + 'static {
    /// Every value, in declaration order.
    const VALUES: &'static [Self];
    /// Other names a ceremony may write, and the value each stands for.
    const ALIASES: &'static [(&'static str, Self)] = &[];

    /// The name a ceremony writes and a transcript records.
    fn name(self) -> &'static str;

    /// The value `name` stands for, under its own name or an alias.
    fn from_name(name: &str) -> Option<Self> {
        Self::VALUES
            .iter()
            .map(|&value| (value.name(), value))
            .chain(Self::ALIASES.iter().copied())
            .find(|(candidate, _)| *candidate == name)
            .map(|(_, value)| value)
    }

    /// A string schema that accepts every name and alias.
    fn names_schema() -> schemars::Schema {
        crate::params::names(
            Self::VALUES
                .iter()
                .map(|value| value.name())
                .chain(Self::ALIASES.iter().map(|(alias, _)| *alias)),
        )
    }
}

/// Give a DSL enum its names from one list: `ALL`, `as_str`, and its
/// [`Vocabulary`] impl, aliases written `Variant => "name" | "alias"`.
///
/// `as_str` matches every variant, so a variant left out of the list fails
/// to compile, and `ALL` is complete because it is built from the same list.
macro_rules! vocabulary {
    ($ty:ident { $($variant:ident => $name:literal $(| $alias:literal)*,)+ }) => {
        impl $ty {
            /// Every value, in declaration order.
            pub const ALL: &'static [$ty] = &[$($ty::$variant),+];

            /// The name a ceremony writes and a transcript records.
            #[must_use]
            pub fn as_str(self) -> &'static str {
                match self {
                    $($ty::$variant => $name,)+
                }
            }
        }

        impl $crate::types::Vocabulary for $ty {
            const VALUES: &'static [Self] = Self::ALL;
            const ALIASES: &'static [(&'static str, Self)] =
                &[$($(($alias, $ty::$variant),)*)+];

            fn name(self) -> &'static str {
                self.as_str()
            }
        }
    };
}

pub(crate) use vocabulary;

/// Names as a person reads a list of alternatives: `a, b or c`.
pub(crate) fn either<'a>(names: impl Iterator<Item = &'a str>) -> String {
    let names: Vec<&str> = names.collect();
    match names.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} or {last}", rest.join(", ")),
        Some((last, _)) => (*last).to_string(),
        None => String::new(),
    }
}

/// The secret sharing scheme a `split_secret` step names.
///
/// DSL vocabulary, like [`CertProfile`]: the author writes the name and the
/// transcript records it. One scheme today. The enum exists so a second one
/// (a prime field, a verifiable variant, codex32) is a variant rather than a
/// flag, and so a name this build does not implement is refused at `rite
/// check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
#[non_exhaustive]
pub enum SharingScheme {
    /// Shamir over GF(2^8), one polynomial per byte, the `rite-sss/v1`
    /// share format.
    RiteSssV1,
}

crate::types::vocabulary!(SharingScheme {
    RiteSssV1 => "rite-sss/v1",
});

impl SharingScheme {
    /// The most shares a split under this scheme may make.
    ///
    /// A policy limit rather than what the arithmetic allows: a share index
    /// is a byte, so `rite-sss/v1` could evaluate 255 points, and 100 is a
    /// round number well past any split a room of custodians receives. Kept
    /// low on purpose, since raising it later costs nothing and lowering it
    /// would break a ceremony that ran. It also leaves the indexes SLIP-0039
    /// reserves (254 for a digest, 255 for the secret) free for a scheme that
    /// wants them.
    pub fn max_shares(self) -> u8 {
        match self {
            SharingScheme::RiteSssV1 => 100,
        }
    }

    /// The bytes in front of a share's values: for `rite-sss/v1`, a
    /// version, a threshold and an index.
    #[must_use]
    pub fn header_len(self) -> usize {
        match self {
            SharingScheme::RiteSssV1 => 3,
        }
    }

    /// The byte a share's layout starts with under this scheme, which names
    /// the scheme when the share is read back.
    #[must_use]
    pub fn version_byte(self) -> u8 {
        match self {
            SharingScheme::RiteSssV1 => 1,
        }
    }

    /// The scheme whose layout starts with `byte`, if this build has one.
    #[must_use]
    pub fn from_version_byte(byte: u8) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|scheme| scheme.version_byte() == byte)
    }

    /// The length in bytes of one share of a secret of `secret_len` bytes,
    /// as a sheet or a transport holds it: the header, then one byte per
    /// byte of the secret.
    #[must_use]
    pub fn share_len(self, secret_len: usize) -> usize {
        match self {
            SharingScheme::RiteSssV1 => secret_len.saturating_add(self.header_len()),
        }
    }
}

impl fmt::Display for SharingScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<SharingScheme> for String {
    fn from(scheme: SharingScheme) -> Self {
        scheme.as_str().to_string()
    }
}

impl std::str::FromStr for SharingScheme {
    type Err = UnknownSharingScheme;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_name(s).ok_or(UnknownSharingScheme)
    }
}

impl schemars::JsonSchema for SharingScheme {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "SharingScheme".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        Self::names_schema()
    }
}

impl TryFrom<String> for SharingScheme {
    type Error = UnknownSharingScheme;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

/// A `scheme:` value naming no sharing scheme this build implements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownSharingScheme;

impl fmt::Display for UnknownSharingScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = SharingScheme::ALL.iter().map(|s| s.as_str()).collect();
        write!(f, "supported sharing schemes: {}", names.join(", "))
    }
}

impl std::error::Error for UnknownSharingScheme {}

/// What the language knows of an action beyond its `with:` schema.
///
/// See [`ActionType::spec`]. The resolver and the schema generator read it,
/// since they cannot see the runtime's `Action` trait. A fact that
/// depends on this build, as whether a parameter's value can be carried out,
/// stays on the runtime's handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ActionSpec {
    /// How the action relates to the `backend:` field on its step.
    pub backend: BackendUsage,
    /// What the action requires of its step's `reads:` map.
    pub reads: ReadsContract,
    /// The kinds of artifact the action may create, empty when it creates
    /// none. One kind but for an action whose `with:` decides between them,
    /// as `enter_value` makes text, or bytes when it decodes an encoding.
    pub creates: &'static [ArtifactKind],
    /// What the backend the step names must be able to do, empty when the
    /// action uses none. Every need applies; see [`BackendNeed`].
    pub needs: &'static [BackendNeed],
    /// Whether the action adds a key to its backend, removes one, or moves
    /// one out of it, which a device allows only in a session granting
    /// `manage_keys`. Using a key is read from the inputs instead.
    pub manages_keys: bool,
}

/// One capability an action needs of its step's backend.
///
/// Data rather than a function of the step, so a description of an action
/// that does not come from this crate can carry it too. What the inputs'
/// algorithms would narrow, as which of `decrypt_data`'s three paths a key
/// takes, stays a choice between capabilities here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct BackendNeed {
    /// The backend must have at least one of these.
    pub any_of: &'static [rite_sdk::Capability],
    /// The input that brings the need, for an action whose paths differ in
    /// what they ask of the backend; `None` when every step has it.
    pub when_reads: Option<&'static str>,
}

impl BackendNeed {
    /// A need every step of the action has.
    #[must_use]
    pub const fn always(any_of: &'static [rite_sdk::Capability]) -> Self {
        Self {
            any_of,
            when_reads: None,
        }
    }

    /// A need only a step naming `input` in its `reads:` has.
    #[must_use]
    pub const fn when_reads(input: &'static str, any_of: &'static [rite_sdk::Capability]) -> Self {
        Self {
            any_of,
            when_reads: Some(input),
        }
    }
}

/// What an action requires of its step's `reads:` map.
///
/// A group in `exactly_one_of` is how an action offers two paths over the
/// same operation. The input the author names selects the path, so naming
/// both is ambiguous and naming neither leaves the path undetermined.
///
/// See [`ActionSpec::reads`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReadsContract {
    /// Inputs every step of this action must name.
    pub required: &'static [ReadInput],
    /// Groups from which exactly one input must be named. Each group holds the
    /// alternatives in the order they should be listed to the author.
    pub exactly_one_of: &'static [&'static [ReadInput]],
    /// Inputs a step may name and the action reads when it does.
    ///
    /// Listed so that a key the action would never look at is refused rather
    /// than dropped: a `reads:` entry that nothing reads is a step running
    /// without what its author gave it.
    pub optional: &'static [ReadInput],
    /// `with:` fields that mean nothing unless the step also names a given
    /// input, as `(field, input)` pairs.
    ///
    /// Where an action offers two paths over one operation, a parameter can
    /// belong to only one of them. On the other path it would be parsed and
    /// never read, so the step would run without whatever the parameter asked
    /// for. This says which parameter needs which input.
    pub with_field_requires: &'static [(&'static str, &'static str)],
    /// Pairs `(input, with_field)` where the step must supply either
    /// `reads.<input>` or `with.<with_field>`, never both and never neither.
    pub or_with_field: &'static [(&'static str, &'static str)],
    /// Inputs that hold a list of references rather than one, each with the
    /// fewest entries a step may give.
    ///
    /// For an action that takes a set whose size the ceremony chooses, such
    /// as the shares of a split. Every other input named in this contract
    /// holds one reference, and the resolver reports a list where one is
    /// expected as it reports one where a list is.
    pub lists: &'static [ListInput],
    /// What a lone reference, `reads: "${artifact.x}"`, must be, for an
    /// action that reads one instead of a map. `None` where the action reads
    /// no lone reference.
    pub single: Option<Accepts>,
}

/// A `reads:` input that holds one reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadInput {
    /// The key under `reads:`.
    pub name: &'static str,
    /// What the reference may be.
    pub accepts: Accepts,
}

/// A `reads:` input that holds a list of references.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListInput {
    /// The key under `reads:`.
    pub name: &'static str,
    /// Fewest references the list may hold.
    pub at_least: usize,
    /// What each reference may be.
    pub accepts: Accepts,
}

/// What a `reads:` input takes: an artifact that claims one of `kinds`, or
/// any artifact that can be read as `view`.
///
/// A kind is a requirement on the claim. It is what tells a wrapped key from
/// encrypted content, whose bytes look alike: a step that installs a key
/// takes the one and not the other. A view is a requirement on the value:
/// a recipient is anything a public key can be read from, whatever made it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Accepts {
    /// The kinds taken for what they claim.
    pub kinds: &'static [ArtifactKind],
    /// What the input reads any other artifact as, if it reads any.
    pub view: Option<View>,
    /// What the step does with a backend key it takes.
    pub key_use: KeyUse,
}

/// What a step does with a backend key it reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyUse {
    /// Uses its private half, which a device may lock behind a PIN.
    Private,
    /// Signs with its private half, so its algorithm must have a signature
    /// scheme.
    Sign,
    /// Names it to the device that holds it without using it: `attest_key`
    /// signs with the device's attestation key, `delete_key` destroys it,
    /// `export_public` reads its public half.
    Named,
}

impl Accepts {
    /// Artifacts of these kinds, and no other.
    #[must_use]
    pub const fn kinds(kinds: &'static [ArtifactKind]) -> Self {
        Self {
            kinds,
            view: None,
            key_use: KeyUse::Private,
        }
    }

    /// The same input, naming a backend key it takes rather than using it.
    #[must_use]
    pub const fn naming_keys(self) -> Self {
        Self {
            key_use: KeyUse::Named,
            ..self
        }
    }

    /// The same input, signing with the backend key it takes.
    #[must_use]
    pub const fn signing(self) -> Self {
        Self {
            key_use: KeyUse::Sign,
            ..self
        }
    }

    /// Any artifact that can be read as `view`.
    #[must_use]
    pub const fn view(view: View) -> Self {
        Self {
            kinds: &[],
            view: Some(view),
            key_use: KeyUse::Private,
        }
    }

    /// Whether the input reads a public key from whatever it is given, so
    /// that only a key's public half is used.
    #[must_use]
    pub fn reads_public_key(self) -> bool {
        self.view == Some(View::PublicKey)
    }

    /// Whether an artifact of `kind` may be taken.
    ///
    /// False only where it never is. Where the value decides, as bytes that
    /// may or may not parse as a key, it is true, and the step that reads
    /// the bytes says which.
    #[must_use]
    pub fn may_take(self, kind: ArtifactKind) -> bool {
        self.kinds.contains(&kind) || self.view.is_some_and(|view| view.may_read(kind))
    }
}

impl fmt::Display for Accepts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts: Vec<String> = self.kinds.iter().map(ToString::to_string).collect();
        if let Some(view) = self.view {
            parts.push(view.to_string());
        }
        if parts.is_empty() {
            return f.write_str("nothing");
        }
        f.write_str(&either(parts.iter().map(String::as_str)))
    }
}

/// What an artifact can be read as, whatever kind it is.
///
/// A view is partial: a certificate gives a public key, and bytes give one
/// only if they parse as one, which only the step that reads them finds out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    /// Its bytes: every kind that exists as a file. A backend key is not one,
    /// though it is written as its public half: that is read as `.public`.
    /// Nor are certificates, which are several, each with bytes of its own.
    Bytes,
    /// A public key: a backend key's public half, a public key, the key a
    /// certificate holds, or bytes, text or a secret that parse as one.
    PublicKey,
    /// A certificate, or bytes, text or a secret that parse as one.
    Certificate,
}

impl View {
    /// Whether an artifact of `kind` may be read as this view.
    #[must_use]
    pub fn may_read(self, kind: ArtifactKind) -> bool {
        use FileKind as K;
        match self {
            View::Bytes => {
                matches!(kind, ArtifactKind::File(file) if file != K::Certificates)
            }
            View::PublicKey => matches!(
                kind,
                ArtifactKind::BackendKey
                    | ArtifactKind::File(
                        K::PublicKey | K::Certificate | K::Bytes | K::Text | K::Secret
                    )
            ),
            View::Certificate => matches!(
                kind,
                ArtifactKind::File(K::Certificate | K::Bytes | K::Text | K::Secret)
            ),
        }
    }
}

impl fmt::Display for View {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            View::Bytes => "any file's bytes",
            View::PublicKey => "anything a public key is read from",
            View::Certificate => "anything a certificate is read from",
        })
    }
}

/// The value of a held credential: typed in, recombined or opened.
const CREDENTIAL_VALUE: Accepts = Accepts::kinds(&[
    ArtifactKind::File(FileKind::Secret),
    ArtifactKind::File(FileKind::Bytes),
]);

/// A key held by a backend, and nothing else.
const BACKEND_KEY: Accepts = Accepts::kinds(&[ArtifactKind::BackendKey]);
/// A backend key named to its device, which acts with keys of its own.
const NAMED_BACKEND_KEY: Accepts = BACKEND_KEY.naming_keys();
/// A backend key the step signs with.
const SIGNING_KEY: Accepts = BACKEND_KEY.signing();
/// A credential a backend has, and nothing else.
const BACKEND_CREDENTIAL: Accepts = Accepts::kinds(&[ArtifactKind::Credential]);
/// Any artifact that is bytes once written.
const BYTES: Accepts = Accepts::view(View::Bytes);
/// Anything a public key is read from.
const PUBLIC_KEY: Accepts = Accepts::view(View::PublicKey);
/// A device's attestation of a key.
const ATTESTATION: Accepts = Accepts::kinds(&[ArtifactKind::File(FileKind::Attestation)]);
/// Certificates a check is given: one, or a list in one file.
const CERTIFICATES: Accepts = Accepts::kinds(&[
    ArtifactKind::File(FileKind::Certificates),
    ArtifactKind::File(FileKind::Certificate),
]);
/// A share, or a secret or bytes that hold one in its layout.
const SHARE_LAYOUT: Accepts = Accepts::kinds(&[
    ArtifactKind::Share,
    ArtifactKind::File(FileKind::Secret),
    ArtifactKind::File(FileKind::Bytes),
]);
/// One share, or any artifact's bytes.
const SHARE_OR_BYTES: Accepts = Accepts {
    kinds: &[ArtifactKind::Share],
    view: Some(View::Bytes),
    key_use: KeyUse::Private,
};
/// Any non-secret artifact that `oral_readback` can read aloud.
///
/// Excludes `Secret`, `PrivateKey`, `Shares`, `Share` and bare `BackendKey`
/// (pass `.public` or `.kcv` instead) so secrets belong to `reveal` and are
/// never logged or hashed into the transcript.
const READABLE_VALUE: Accepts = Accepts::kinds(&[
    ArtifactKind::File(FileKind::PublicKey),
    ArtifactKind::File(FileKind::Certificate),
    ArtifactKind::File(FileKind::Csr),
    ArtifactKind::File(FileKind::Attestation),
    ArtifactKind::File(FileKind::Signature),
    ArtifactKind::File(FileKind::WrappedKey),
    ArtifactKind::File(FileKind::EncryptedData),
    ArtifactKind::File(FileKind::Bytes),
    ArtifactKind::File(FileKind::Text),
]);

/// A backend that generates, imports and exports keys.
const KEY_STORE: &[BackendNeed] = &[BackendNeed::always(&[Capability::KeyStore])];
/// A backend that signs.
const SIGN: &[BackendNeed] = &[BackendNeed::always(&[Capability::Sign])];
/// A backend that wraps and unwraps keys.
const KEY_TRANSPORT: &[BackendNeed] = &[BackendNeed::always(&[Capability::KeyTransport])];
/// A backend that verifies inside its boundary.
const VERIFY: &[BackendNeed] = &[BackendNeed::always(&[Capability::Verify])];
/// A device a user logs in to: with a PIN, or on a YubiKey with its
/// management key, which only a device that also takes a PIN has.
const LOGIN: &[BackendNeed] = &[BackendNeed::always(&[Capability::Login])];
/// A device that attests its keys.
const ATTEST: &[BackendNeed] = &[BackendNeed::always(&[Capability::Attest])];
/// A device that stores certificates.
const CERT_STORE: &[BackendNeed] = &[BackendNeed::always(&[Capability::CertStore])];
/// A key the backend holds protects the data key; or the content key is drawn
/// from the backend and sealed to a recipient in software.
const ENCRYPT: &[BackendNeed] = &[
    BackendNeed::when_reads("encryption_key", &[Capability::KeyTransport]),
    BackendNeed::when_reads("recipient", &[Capability::Random]),
];
/// One of the four ways a backend opens a content key, which the key's
/// algorithm decides: unwrap under a symmetric key, decrypt under RSA, agree
/// under EC, decapsulate under ML-KEM.
const DECRYPT: &[BackendNeed] = &[BackendNeed::always(&[
    Capability::KeyTransport,
    Capability::KeyDecrypt,
    Capability::KeyAgreement,
    Capability::KeyDecapsulation,
])];
/// The polynomial's coefficients are drawn from the backend, and a key it
/// holds is exported from it to be split.
const SPLIT: &[BackendNeed] = &[
    BackendNeed::always(&[Capability::Random]),
    BackendNeed::when_reads("key", &[Capability::KeyTransport]),
];

impl ReadsContract {
    /// The contract of an action that constrains its inputs in neither way.
    pub const NONE: Self = Self::required(&[]);

    /// The contract of an action that requires these inputs and offers no
    /// alternatives between them.
    #[must_use]
    pub const fn required(fields: &'static [ReadInput]) -> Self {
        Self {
            required: fields,
            exactly_one_of: &[],
            optional: &[],
            with_field_requires: &[],
            or_with_field: &[],
            lists: &[],
            single: None,
        }
    }

    /// The contract of an action that reads one lone reference.
    #[must_use]
    pub const fn single(accepts: Accepts) -> Self {
        Self {
            single: Some(accepts),
            ..Self::NONE
        }
    }

    /// The inputs that hold one reference: required, then the alternatives,
    /// then optional.
    pub fn singles(&self) -> impl Iterator<Item = &ReadInput> {
        self.required
            .iter()
            .chain(self.exactly_one_of.iter().flat_map(|group| group.iter()))
            .chain(self.optional)
    }

    /// What the input of this name accepts, if the action reads one.
    #[must_use]
    pub fn input(&self, name: &str) -> Option<Accepts> {
        let one = self
            .singles()
            .find(|input| input.name == name)
            .map(|input| input.accepts);
        one.or_else(|| {
            self.lists
                .iter()
                .find(|list| list.name == name)
                .map(|list| list.accepts)
        })
    }

    /// Whether this contract constrains the `reads:` map at all.
    ///
    /// `with_field_requires`, `or_with_field`, and `single` are checked by
    /// their own rules rather than by the `reads:` object schema alone.
    pub fn is_empty(&self) -> bool {
        self.required.is_empty()
            && self.exactly_one_of.is_empty()
            && self.optional.is_empty()
            && self.lists.is_empty()
    }

    /// Whether the step must carry a `reads:` map at all (as opposed to an
    /// action whose `reads:` inputs are all optional).
    #[must_use]
    pub fn requires_reads(&self) -> bool {
        !self.required.is_empty() || !self.exactly_one_of.is_empty() || !self.lists.is_empty()
    }
}

impl ActionType {
    /// Every action type, for callers that need to enumerate them.
    ///
    /// Maintained by hand: `#[non_exhaustive]` means no downstream crate can
    /// derive this list, and adding a variant produces no error outside this
    /// crate. Adding one here is what keeps editor completion and any other
    /// catalogue from silently missing it. The test below catches omissions.
    pub const ALL: &'static [ActionType] = &[
        ActionType::ClockCheck,
        ActionType::Confirm,
        ActionType::CheckValue,
        ActionType::OralReadback,
        ActionType::Reveal,
        ActionType::MachineInfo,
        ActionType::EnterValue,
        ActionType::EnterSecret,
        ActionType::GenerateKey,
        ActionType::WrapKey,
        ActionType::UnwrapKey,
        ActionType::ImportKey,
        ActionType::EncryptData,
        ActionType::DecryptData,
        ActionType::SplitSecret,
        ActionType::CombineShares,
        ActionType::EnterShare,
        ActionType::ExportPublic,
        ActionType::DeleteKey,
        ActionType::SignData,
        ActionType::VerifySignature,
        ActionType::AttestKey,
        ActionType::VerifyAttestation,
        ActionType::Attest,
        ActionType::GatherEntropy,
        ActionType::PivReadCertificate,
        ActionType::Authenticate,
        ActionType::EndSession,
        ActionType::IssueCertificate,
        ActionType::GenerateCsr,
    ];

    /// What the language knows of this action beyond its `with:` schema: one
    /// descriptor, read by the resolver and the schema generator.
    ///
    /// Each arm writes every field, with no `..Default::default()`, so a field
    /// added to [`ActionSpec`] fails to compile until every action has decided
    /// it, the guarantee the separate exhaustive matches gave.
    #[must_use]
    // One table for every action is the point; splitting it would bring back
    // the separate tables this replaces.
    #[allow(clippy::too_many_lines)]
    pub fn spec(self) -> ActionSpec {
        match self {
            ActionType::ClockCheck
            | ActionType::Confirm
            | ActionType::CheckValue
            | ActionType::MachineInfo
            | ActionType::Attest
            | ActionType::GatherEntropy => ActionSpec {
                backend: BackendUsage::Unused,
                reads: ReadsContract::NONE,
                creates: &[],
                needs: &[],
                manages_keys: false,
            },
            ActionType::OralReadback => ActionSpec {
                backend: BackendUsage::Unused,
                reads: ReadsContract {
                    optional: &[ReadInput {
                        name: "value",
                        accepts: READABLE_VALUE,
                    }],
                    with_field_requires: &[("digest", "value")],
                    or_with_field: &[("value", "value")],
                    ..ReadsContract::NONE
                },
                creates: &[],
                needs: &[],
                manages_keys: false,
            },
            ActionType::Reveal => ActionSpec {
                backend: BackendUsage::Unused,
                // One share, or anything shown as its bytes.
                reads: ReadsContract::required(&[ReadInput {
                    name: "value",
                    accepts: SHARE_OR_BYTES,
                }]),
                creates: &[],
                needs: &[],
                manages_keys: false,
            },
            ActionType::EnterValue => ActionSpec {
                backend: BackendUsage::Unused,
                reads: ReadsContract::NONE,
                creates: &[
                    ArtifactKind::File(FileKind::Text),
                    ArtifactKind::File(FileKind::Bytes),
                ],
                needs: &[],
                manages_keys: false,
            },
            ActionType::EnterSecret => ActionSpec {
                backend: BackendUsage::Unused,
                reads: ReadsContract::NONE,
                creates: &[ArtifactKind::File(FileKind::Secret)],
                needs: &[],
                manages_keys: false,
            },
            ActionType::GenerateKey => ActionSpec {
                backend: BackendUsage::Required,
                reads: ReadsContract::NONE,
                creates: &[ArtifactKind::BackendKey],
                needs: KEY_STORE,
                manages_keys: true,
            },
            ActionType::WrapKey => ActionSpec {
                backend: BackendUsage::Required,
                reads: ReadsContract {
                    required: &[ReadInput {
                        name: "key_to_wrap",
                        accepts: BACKEND_KEY,
                    }],
                    exactly_one_of: &[&[
                        ReadInput {
                            name: "wrapping_key",
                            accepts: BACKEND_KEY,
                        },
                        ReadInput {
                            name: "recipient",
                            accepts: PUBLIC_KEY,
                        },
                    ]],
                    optional: &[],
                    // `expect_recipient` is compared against the recipient a
                    // wrap is given, and only the external path has one.
                    with_field_requires: &[("expect_recipient", "recipient")],
                    or_with_field: &[],
                    lists: &[],
                    single: None,
                },
                creates: &[ArtifactKind::File(FileKind::WrappedKey)],
                needs: KEY_TRANSPORT,
                manages_keys: true,
            },
            ActionType::UnwrapKey => ActionSpec {
                backend: BackendUsage::Required,
                reads: ReadsContract::required(&[
                    ReadInput {
                        name: "unwrapping_key",
                        accepts: BACKEND_KEY,
                    },
                    ReadInput {
                        name: "wrapped_data",
                        accepts: Accepts {
                            kinds: &[ArtifactKind::File(FileKind::WrappedKey)],
                            view: None,
                            key_use: KeyUse::Private,
                        },
                    },
                ]),
                creates: &[ArtifactKind::BackendKey],
                needs: KEY_TRANSPORT,
                manages_keys: true,
            },
            ActionType::ImportKey => ActionSpec {
                backend: BackendUsage::Required,
                reads: ReadsContract {
                    // A key file, or the raw bytes of a symmetric key.
                    required: &[ReadInput {
                        name: "key_material",
                        accepts: Accepts {
                            kinds: &[
                                ArtifactKind::File(FileKind::PrivateKey),
                                ArtifactKind::File(FileKind::Secret),
                                ArtifactKind::File(FileKind::Bytes),
                            ],
                            view: None,
                            key_use: KeyUse::Private,
                        },
                    }],
                    exactly_one_of: &[],
                    // What opens an encrypted private key. Read from the store
                    // rather than given in `with:`, so the value is borrowed
                    // and never copied into the step's parameters.
                    optional: &[ReadInput {
                        name: "passphrase",
                        accepts: Accepts {
                            kinds: &[ArtifactKind::File(FileKind::Secret)],
                            view: None,
                            key_use: KeyUse::Private,
                        },
                    }],
                    with_field_requires: &[],
                    or_with_field: &[],
                    lists: &[],
                    single: None,
                },
                creates: &[ArtifactKind::BackendKey],
                needs: KEY_STORE,
                manages_keys: true,
            },
            ActionType::EncryptData => ActionSpec {
                backend: BackendUsage::Required,
                reads: ReadsContract {
                    required: &[ReadInput {
                        name: "data",
                        accepts: SHARE_OR_BYTES,
                    }],
                    exactly_one_of: &[&[
                        ReadInput {
                            name: "encryption_key",
                            accepts: BACKEND_KEY,
                        },
                        ReadInput {
                            name: "recipient",
                            accepts: PUBLIC_KEY,
                        },
                    ]],
                    optional: &[],
                    // As at `wrap_key`: only the public-key path has a
                    // recipient to compare.
                    with_field_requires: &[("expect_recipient", "recipient")],
                    or_with_field: &[],
                    lists: &[],
                    single: None,
                },
                creates: &[ArtifactKind::File(FileKind::EncryptedData)],
                needs: ENCRYPT,
                manages_keys: false,
            },
            ActionType::DecryptData => ActionSpec {
                backend: BackendUsage::Required,
                // Bytes are a container sealed elsewhere, described when read.
                // A wrapped key is opened by `unwrap_key`, which installs it.
                reads: ReadsContract::required(&[
                    ReadInput {
                        name: "encrypted_data",
                        accepts: Accepts {
                            kinds: &[
                                ArtifactKind::File(FileKind::EncryptedData),
                                ArtifactKind::File(FileKind::Bytes),
                            ],
                            view: None,
                            key_use: KeyUse::Private,
                        },
                    },
                    ReadInput {
                        name: "decryption_key",
                        accepts: BACKEND_KEY,
                    },
                ]),
                creates: &[ArtifactKind::File(FileKind::Secret)],
                needs: DECRYPT,
                manages_keys: false,
            },
            ActionType::SplitSecret => ActionSpec {
                backend: BackendUsage::Required,
                reads: ReadsContract {
                    required: &[],
                    exactly_one_of: &[&[
                        ReadInput {
                            name: "secret",
                            accepts: BYTES,
                        },
                        ReadInput {
                            name: "key",
                            accepts: BACKEND_KEY,
                        },
                    ]],
                    optional: &[],
                    with_field_requires: &[],
                    or_with_field: &[],
                    lists: &[],
                    single: None,
                },
                creates: &[ArtifactKind::Shares],
                needs: SPLIT,
                manages_keys: false,
            },
            ActionType::CombineShares => ActionSpec {
                backend: BackendUsage::Unused,
                reads: ReadsContract {
                    required: &[],
                    exactly_one_of: &[],
                    optional: &[],
                    with_field_requires: &[],
                    or_with_field: &[],
                    // Two is the smallest threshold; the shares themselves say
                    // whether two is enough, at run time. A secret or bytes
                    // are a share in its layout, as `decrypt_data` returns
                    // one sealed to a holder; text or a certificate never is.
                    lists: &[ListInput {
                        name: "shares",
                        at_least: 2,
                        accepts: SHARE_LAYOUT,
                    }],
                    single: None,
                },
                creates: &[ArtifactKind::File(FileKind::Secret)],
                needs: &[],
                manages_keys: false,
            },
            ActionType::EnterShare => ActionSpec {
                backend: BackendUsage::Unused,
                reads: ReadsContract::NONE,
                creates: &[ArtifactKind::Share],
                needs: &[],
                manages_keys: false,
            },
            // The device gives the public half without a login.
            ActionType::ExportPublic => ActionSpec {
                backend: BackendUsage::Required,
                reads: ReadsContract::single(NAMED_BACKEND_KEY),
                creates: &[ArtifactKind::File(FileKind::PublicKey)],
                needs: KEY_STORE,
                manages_keys: false,
            },
            // The key is named, not used: deleting needs no session that
            // uses keys.
            ActionType::DeleteKey => ActionSpec {
                backend: BackendUsage::Required,
                reads: ReadsContract::single(NAMED_BACKEND_KEY),
                creates: &[],
                needs: KEY_STORE,
                manages_keys: true,
            },
            ActionType::SignData => ActionSpec {
                backend: BackendUsage::Required,
                reads: ReadsContract::required(&[
                    ReadInput {
                        name: "key",
                        accepts: SIGNING_KEY,
                    },
                    ReadInput {
                        name: "data",
                        accepts: BYTES,
                    },
                ]),
                creates: &[ArtifactKind::File(FileKind::Signature)],
                needs: SIGN,
                manages_keys: false,
            },
            ActionType::VerifySignature => ActionSpec {
                backend: BackendUsage::SoftwareUnlessNamed,
                reads: ReadsContract::required(&[
                    ReadInput {
                        name: "key",
                        accepts: PUBLIC_KEY,
                    },
                    ReadInput {
                        name: "data",
                        accepts: BYTES,
                    },
                    ReadInput {
                        name: "signature",
                        accepts: Accepts {
                            kinds: &[
                                ArtifactKind::File(FileKind::Signature),
                                ArtifactKind::File(FileKind::Bytes),
                            ],
                            view: None,
                            key_use: KeyUse::Private,
                        },
                    },
                ]),
                creates: &[],
                needs: VERIFY,
                manages_keys: false,
            },
            // A credential opens a session and makes nothing. A held
            // credential's value comes from an artifact, as `value`.
            ActionType::Authenticate => ActionSpec {
                backend: BackendUsage::Required,
                reads: ReadsContract {
                    required: &[ReadInput {
                        name: "credential",
                        accepts: BACKEND_CREDENTIAL,
                    }],
                    optional: &[ReadInput {
                        name: "value",
                        accepts: CREDENTIAL_VALUE,
                    }],
                    ..ReadsContract::NONE
                },
                creates: &[],
                needs: LOGIN,
                manages_keys: false,
            },
            ActionType::EndSession => ActionSpec {
                backend: BackendUsage::Required,
                reads: ReadsContract::required(&[ReadInput {
                    name: "credential",
                    accepts: BACKEND_CREDENTIAL,
                }]),
                creates: &[],
                needs: LOGIN,
                manages_keys: false,
            },

            // The key is named, not used: attesting needs no PIN.
            ActionType::AttestKey => ActionSpec {
                backend: BackendUsage::Required,
                reads: ReadsContract::required(&[ReadInput {
                    name: "key",
                    accepts: NAMED_BACKEND_KEY,
                }]),
                creates: &[ArtifactKind::File(FileKind::Attestation)],
                needs: ATTEST,
                manages_keys: false,
            },
            // Only the public half of `key` is compared, so no device is
            // asked for anything.
            ActionType::VerifyAttestation => ActionSpec {
                backend: BackendUsage::Unused,
                reads: ReadsContract {
                    required: &[
                        ReadInput {
                            name: "attestation",
                            accepts: ATTESTATION,
                        },
                        ReadInput {
                            name: "key",
                            accepts: PUBLIC_KEY,
                        },
                        ReadInput {
                            name: "roots",
                            accepts: CERTIFICATES,
                        },
                    ],
                    exactly_one_of: &[],
                    optional: &[ReadInput {
                        name: "intermediates",
                        accepts: CERTIFICATES,
                    }],
                    with_field_requires: &[],
                    or_with_field: &[],
                    lists: &[],
                    single: None,
                },
                creates: &[],
                needs: &[],
                manages_keys: false,
            },
            ActionType::PivReadCertificate => ActionSpec {
                backend: BackendUsage::Required,
                reads: ReadsContract::NONE,
                creates: &[ArtifactKind::File(FileKind::Certificate)],
                needs: CERT_STORE,
                manages_keys: false,
            },
            ActionType::IssueCertificate => ActionSpec {
                backend: BackendUsage::Required,
                reads: ReadsContract {
                    required: &[
                        ReadInput {
                            name: "signing_key",
                            accepts: SIGNING_KEY,
                        },
                        ReadInput {
                            name: "csr",
                            accepts: Accepts {
                                kinds: &[
                                    ArtifactKind::File(FileKind::Csr),
                                    ArtifactKind::File(FileKind::Bytes),
                                ],
                                view: None,
                                key_use: KeyUse::Private,
                            },
                        },
                    ],
                    exactly_one_of: &[],
                    // Without `issuer_cert` the certificate is self-issued
                    // under the CSR's subject; with it, the issuer name and key
                    // identifier come from the CA certificate.
                    optional: &[ReadInput {
                        name: "issuer_cert",
                        accepts: Accepts {
                            kinds: &[],
                            view: Some(View::Certificate),
                            key_use: KeyUse::Private,
                        },
                    }],
                    with_field_requires: &[],
                    or_with_field: &[],
                    lists: &[],
                    single: None,
                },
                creates: &[ArtifactKind::File(FileKind::Certificate)],
                needs: SIGN,
                manages_keys: false,
            },
            ActionType::GenerateCsr => ActionSpec {
                backend: BackendUsage::Required,
                reads: ReadsContract::required(&[ReadInput {
                    name: "signing_key",
                    accepts: SIGNING_KEY,
                }]),
                creates: &[ArtifactKind::File(FileKind::Csr)],
                needs: SIGN,
                manages_keys: false,
            },
        }
    }

    /// What the action does, for ceremony authors: the variant's
    /// documentation, as the schema carries it.
    #[must_use]
    pub fn description(self) -> &'static str {
        static DESCRIPTIONS: OnceLock<HashMap<ActionType, String>> = OnceLock::new();
        DESCRIPTIONS
            .get_or_init(|| {
                let schema = crate::params::generator().into_root_schema_for::<ActionType>();
                schema
                    .get("oneOf")
                    .and_then(serde_json::Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|variant| {
                        let action = serde_json::from_value(variant.get("const")?.clone()).ok()?;
                        let text = variant.get("description")?.as_str()?;
                        Some((action, text.to_string()))
                    })
                    .collect()
            })
            .get(&self)
            .map_or("", String::as_str)
    }

    /// The first paragraph of [`description`](Self::description), one
    /// sentence.
    #[must_use]
    pub fn summary(self) -> &'static str {
        let description = self.description();
        description
            .split_once("\n\n")
            .map_or(description, |(summary, _)| summary)
    }
}

impl std::fmt::Display for ActionType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ActionType::ClockCheck => write!(f, "clock_check"),
            ActionType::Confirm => write!(f, "confirm"),
            ActionType::CheckValue => write!(f, "check_value"),
            ActionType::OralReadback => write!(f, "oral_readback"),
            ActionType::Reveal => write!(f, "reveal"),
            ActionType::MachineInfo => write!(f, "machine_info"),
            ActionType::EnterValue => write!(f, "enter_value"),
            ActionType::EnterSecret => write!(f, "enter_secret"),
            ActionType::GenerateKey => write!(f, "generate_key"),
            ActionType::WrapKey => write!(f, "wrap_key"),
            ActionType::UnwrapKey => write!(f, "unwrap_key"),
            ActionType::ImportKey => write!(f, "import_key"),
            ActionType::EncryptData => write!(f, "encrypt_data"),
            ActionType::DecryptData => write!(f, "decrypt_data"),
            ActionType::SplitSecret => write!(f, "split_secret"),
            ActionType::CombineShares => write!(f, "combine_shares"),
            ActionType::EnterShare => write!(f, "enter_share"),
            ActionType::ExportPublic => write!(f, "export_public"),
            ActionType::DeleteKey => write!(f, "delete_key"),
            ActionType::SignData => write!(f, "sign_data"),
            ActionType::VerifySignature => write!(f, "verify_signature"),
            ActionType::AttestKey => write!(f, "attest_key"),
            ActionType::VerifyAttestation => write!(f, "verify_attestation"),
            ActionType::Attest => write!(f, "attest"),
            ActionType::GatherEntropy => write!(f, "gather_entropy"),
            ActionType::PivReadCertificate => write!(f, "piv_read_certificate"),
            ActionType::Authenticate => write!(f, "authenticate"),
            ActionType::EndSession => write!(f, "end_session"),
            ActionType::IssueCertificate => write!(f, "issue_certificate"),
            ActionType::GenerateCsr => write!(f, "generate_csr"),
        }
    }
}

/// What a file holds: the `type:` of an output.
///
/// A kind is what the step that made the file claims, not what the bytes
/// look like: a wrapped key and encrypted data have the same shape and
/// differ in the claim. How the file is laid out (DER, PEM) is the output's
/// `format:`, not part of the kind.
// Not `non_exhaustive`, nor is `ArtifactKind`: what decides by kind, as a
// level or how a file is written, matches every kind, so a new one fails to
// compile until each place has decided it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(
    description = "What a file holds, as the step that made it claims: a public key, a \
                   certificate, a secret, bytes, and so on."
)]
pub enum FileKind {
    /// A public key.
    PublicKey,
    /// A private key. Secret: never shown, and written only when declared.
    PrivateKey,
    /// An X.509 certificate.
    Certificate,
    /// X.509 certificates, one or more, such as the roots a check trusts.
    Certificates,
    /// A PKCS#10 certificate signing request.
    Csr,
    /// A device's signed statement about one of its keys: certificates, leaf first.
    Attestation,
    /// A signature over data.
    Signature,
    /// A key wrapped for transport, in the container its scheme names.
    WrappedKey,
    /// Content encrypted for a recipient, in the container its scheme names.
    EncryptedData,
    /// A value only the ceremony holds: typed in, opened or recombined. Never shown.
    Secret,
    /// Content with no cryptographic meaning of its own.
    Bytes,
    /// Text, as a person reads it.
    Text,
}

crate::types::vocabulary!(FileKind {
    PublicKey => "public_key",
    PrivateKey => "private_key",
    Certificate => "certificate",
    Certificates => "certificates",
    Csr => "csr",
    Attestation => "attestation",
    Signature => "signature",
    WrappedKey => "wrapped_key",
    EncryptedData => "encrypted_data",
    Secret => "secret",
    Bytes => "bytes",
    Text => "text",
});

impl FileKind {
    /// Whether the kind is secret: wiped when dropped, never shown, never
    /// digested in the transcript, and written only when an output declares
    /// it.
    #[must_use]
    pub fn is_secret(self) -> bool {
        match self {
            FileKind::PrivateKey | FileKind::Secret => true,
            FileKind::PublicKey
            | FileKind::Certificate
            | FileKind::Certificates
            | FileKind::Csr
            | FileKind::Attestation
            | FileKind::Signature
            | FileKind::WrappedKey
            | FileKind::EncryptedData
            | FileKind::Bytes
            | FileKind::Text => false,
        }
    }
}

impl fmt::Display for FileKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What an artifact is.
///
/// Most kinds exist as a file ([`FileKind`]). Shares and backend keys do
/// not: a key held by a backend lives in a device and is written as its
/// public half, and shares leave one at a time, shown or sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ArtifactKind {
    /// A kind that exists as a file.
    File(FileKind),
    /// A key held by a backend.
    BackendKey,
    /// The shares of a split secret, a set that is read one share at a
    /// time, by its `share_N`.
    Shares,
    /// One share: a set's `share_N`, or one a custodian typed back.
    Share,
    /// A credential a backend has. It holds no value, so it is never written.
    Credential,
}

impl ArtifactKind {
    /// The kind of an artifact's `property`: a backend key's `public` is a
    /// public key and its `kcv` three bytes, and a set's `share_N` one share
    /// of it. `None` for a property this kind does not have.
    #[must_use]
    pub fn property(self, property: &str) -> Option<ArtifactKind> {
        match (self, property) {
            (ArtifactKind::BackendKey, "public") => Some(ArtifactKind::File(FileKind::PublicKey)),
            (ArtifactKind::BackendKey, "kcv") => Some(ArtifactKind::File(FileKind::Bytes)),
            (ArtifactKind::Shares, share) if share_index(share).is_some() => {
                Some(ArtifactKind::Share)
            }
            _ => None,
        }
    }

    /// The kind this artifact has once written to a file, if it can be
    /// written: a backend key as its public half, shares not at all.
    #[must_use]
    pub fn written_as(self) -> Option<FileKind> {
        match self {
            ArtifactKind::File(kind) => Some(kind),
            ArtifactKind::BackendKey => Some(FileKind::PublicKey),
            ArtifactKind::Shares | ArtifactKind::Share | ArtifactKind::Credential => None,
        }
    }
}

impl fmt::Display for ArtifactKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ArtifactKind::File(kind) => f.write_str(kind.as_str()),
            ArtifactKind::BackendKey => f.write_str("backend_key"),
            ArtifactKind::Shares => f.write_str("shares"),
            ArtifactKind::Share => f.write_str("share"),
            ArtifactKind::Credential => f.write_str("credential"),
        }
    }
}

/// The `N` of a `share_N` property, or `None` for anything else.
///
/// `N` is one or more ASCII digits, no sign, no leading zero, from 1 to
/// 255: the one spelling of each index, so a name is a share or is not.
#[must_use]
pub fn share_index(property: &str) -> Option<u8> {
    let digits = property.strip_prefix("share_")?;
    if digits.is_empty() || digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u8>().ok()
}

/// What kind of value a ceremony parameter takes.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ParameterType {
    /// Text.
    String,
    /// A date in `YYYY-MM-DD` format.
    Date,
    /// A whole number.
    Integer,
    /// A Boolean value, `true` or `false`.
    Boolean,
}

impl std::fmt::Display for ParameterType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ParameterType::String => write!(f, "string"),
            ParameterType::Date => write!(f, "date (YYYY-MM-DD)"),
            ParameterType::Integer => write!(f, "integer"),
            ParameterType::Boolean => write!(f, "boolean (true/false)"),
        }
    }
}

/// What kind of duty is done after the run.
///
/// Each kind gives the duty a text for the script, used when it has no
/// `description`. Use `custom` for any other duty, with a `description`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DutyType {
    /// Return materials to secure storage.
    ReturnToVault,
    /// Give the shares to their custodians.
    DistributeShares,
    /// Give the backup media to its recipients.
    DistributeMedia,
    /// Store the ceremony's materials in an archive.
    ArchiveMaterials,
    /// Publish the ceremony record and witness attestations.
    PublishRecord,
    /// Notify stakeholders that the ceremony is complete.
    NotifyStakeholders,
    /// Import the generated keys into the system that uses them.
    ImportKeys,
    /// A duty described in `description`.
    Custom,
}

impl DutyType {
    /// Returns the built-in display name for this duty type.
    pub fn display_name(&self) -> &'static str {
        match self {
            DutyType::ReturnToVault => "Return to Vault",
            DutyType::DistributeShares => "Distribute Key Shares",
            DutyType::DistributeMedia => "Distribute Backup Media",
            DutyType::ArchiveMaterials => "Archive Materials",
            DutyType::PublishRecord => "Publish Record",
            DutyType::NotifyStakeholders => "Notify Stakeholders",
            DutyType::ImportKeys => "Import Keys",
            DutyType::Custom => "Custom Duty",
        }
    }

    /// Returns the built-in prose description for this duty type.
    ///
    /// Returns `None` for `Custom` (description must be provided explicitly).
    pub fn built_in_prose(&self) -> Option<&'static str> {
        match self {
            DutyType::ReturnToVault => Some("Return materials to secure storage"),
            DutyType::DistributeShares => Some("Distribute key shares to assigned custodians"),
            DutyType::DistributeMedia => Some("Distribute backup media to designated recipients"),
            DutyType::ArchiveMaterials => {
                Some("Archive ceremony materials at designated storage locations")
            }
            DutyType::PublishRecord => Some("Publish ceremony record and witness attestations"),
            DutyType::NotifyStakeholders => Some("Notify stakeholders of ceremony completion"),
            DutyType::ImportKeys => Some("Import generated keys into operational system"),
            DutyType::Custom => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_share_property_is_digits_from_one_with_no_sign_and_no_leading_zero() {
        assert_eq!(share_index("share_1"), Some(1));
        assert_eq!(share_index("share_255"), Some(255));
        assert_eq!(share_index("share_0"), None);
        assert_eq!(share_index("share_01"), None);
        assert_eq!(share_index("share_+1"), None);
        assert_eq!(share_index("share_256"), None);
        assert_eq!(share_index("share_"), None);
        assert_eq!(share_index("share1"), None);
        assert_eq!(share_index("shares_1"), None);
    }

    #[test]
    fn role_type_extracts_prefix() {
        assert_eq!(role_type("witness__1"), "witness");
        assert_eq!(role_type("hsm_operator__primary"), "hsm_operator");
        assert_eq!(role_type("operator"), "operator");
        assert_eq!(role_type("witness__"), "witness");
    }

    #[test]
    fn derive_step_name_title_cases() {
        assert_eq!(derive_step_name("verify_time"), "Verify Time");
        assert_eq!(derive_step_name("generate_root_ca"), "Generate Root Ca");
        assert_eq!(derive_step_name("wrap_root_ca_key"), "Wrap Root Ca Key");
        assert_eq!(derive_step_name("witness1_attest"), "Witness1 Attest");
        assert_eq!(derive_step_name("clock-check"), "Clock Check");
        assert_eq!(derive_step_name("opening"), "Opening");
    }

    #[test]
    fn derive_role_name_title_cases() {
        assert_eq!(derive_role_name("witness__1"), "Witness 1");
        assert_eq!(
            derive_role_name("hsm_operator__primary"),
            "Hsm Operator Primary"
        );
        assert_eq!(derive_role_name("operator"), "Operator");
        assert_eq!(derive_role_name("ceremony-admin"), "Ceremony Admin");
    }

    #[test]
    fn action_type_serde_roundtrip() {
        // `snake_case` rename means these exact strings appear in ceremony YAML.
        // A variant rename or serde attr change breaks YAML parsing silently.
        let cases: &[(ActionType, &str)] = &[
            (ActionType::ClockCheck, "\"clock_check\""),
            (ActionType::Confirm, "\"confirm\""),
            (ActionType::CheckValue, "\"check_value\""),
            (ActionType::OralReadback, "\"oral_readback\""),
            (ActionType::Reveal, "\"reveal\""),
            (ActionType::MachineInfo, "\"machine_info\""),
            (ActionType::GenerateKey, "\"generate_key\""),
            (ActionType::WrapKey, "\"wrap_key\""),
            (ActionType::UnwrapKey, "\"unwrap_key\""),
            (ActionType::ImportKey, "\"import_key\""),
            (ActionType::EncryptData, "\"encrypt_data\""),
            (ActionType::DecryptData, "\"decrypt_data\""),
            (ActionType::SplitSecret, "\"split_secret\""),
            (ActionType::CombineShares, "\"combine_shares\""),
            (ActionType::EnterShare, "\"enter_share\""),
            (ActionType::ExportPublic, "\"export_public\""),
            (ActionType::DeleteKey, "\"delete_key\""),
            (ActionType::Attest, "\"attest\""),
            (ActionType::AttestKey, "\"attest_key\""),
            (ActionType::VerifyAttestation, "\"verify_attestation\""),
            (ActionType::PivReadCertificate, "\"piv_read_certificate\""),
            (ActionType::Authenticate, "\"authenticate\""),
            (ActionType::EndSession, "\"end_session\""),
            (ActionType::IssueCertificate, "\"issue_certificate\""),
            (ActionType::GenerateCsr, "\"generate_csr\""),
        ];
        for &(variant, expected) in cases {
            let serialized = serde_json::to_string(&variant).unwrap();
            assert_eq!(serialized, expected, "serialize {variant:?}");
            let deserialized: ActionType = serde_json::from_str(expected).unwrap();
            assert_eq!(deserialized, variant, "deserialize {expected}");
        }
    }

    #[test]
    fn action_type_display_matches_serde() {
        // Display is used in transcript output and error messages; serde in YAML parsing.
        // They must agree or transcripts reference action names that differ from YAML.
        let actions = [
            ActionType::ClockCheck,
            ActionType::Confirm,
            ActionType::CheckValue,
            ActionType::OralReadback,
            ActionType::Reveal,
            ActionType::MachineInfo,
            ActionType::GenerateKey,
            ActionType::WrapKey,
            ActionType::UnwrapKey,
            ActionType::ImportKey,
            ActionType::ExportPublic,
            ActionType::DeleteKey,
            ActionType::AttestKey,
            ActionType::VerifyAttestation,
            ActionType::Attest,
            ActionType::PivReadCertificate,
            ActionType::Authenticate,
            ActionType::EndSession,
            ActionType::IssueCertificate,
            ActionType::GenerateCsr,
        ];
        for action in actions {
            let display = action.to_string();
            let serde_json = serde_json::to_string(&action).unwrap();
            assert_eq!(
                display,
                serde_json.trim_matches('"'),
                "Display and serde disagree for {action:?}"
            );
        }
    }

    #[test]
    fn file_kind_serde_matches_its_names() {
        // These strings appear in ceremony YAML `outputs:` blocks, and will
        // in a transcript: a rename breaks both.
        for &kind in FileKind::ALL {
            let serialized = serde_json::to_string(&kind).unwrap();
            assert_eq!(serialized, format!("\"{kind}\""), "serialize {kind:?}");
            let deserialized: FileKind = serde_json::from_str(&serialized).unwrap();
            assert_eq!(deserialized, kind, "deserialize {serialized}");
        }
    }

    #[test]
    fn parameter_type_serde_roundtrip() {
        // These strings appear in ceremony YAML `parameters:` blocks.
        let cases: &[(ParameterType, &str)] = &[
            (ParameterType::String, "\"string\""),
            (ParameterType::Date, "\"date\""),
            (ParameterType::Integer, "\"integer\""),
            (ParameterType::Boolean, "\"boolean\""),
        ];
        for (variant, expected) in cases {
            let serialized = serde_json::to_string(variant).unwrap();
            assert_eq!(serialized, *expected, "serialize {variant:?}");
            let deserialized: ParameterType = serde_json::from_str(expected).unwrap();
            // ParameterType does not implement PartialEq; check the display instead.
            assert_eq!(
                serde_json::to_string(&deserialized).unwrap(),
                *expected,
                "deserialize {expected}"
            );
        }
    }

    #[test]
    fn duty_type_serde_roundtrip() {
        // These strings appear in ceremony YAML `after:` blocks.
        let cases: &[(DutyType, &str)] = &[
            (DutyType::ReturnToVault, "\"return_to_vault\""),
            (DutyType::DistributeShares, "\"distribute_shares\""),
            (DutyType::DistributeMedia, "\"distribute_media\""),
            (DutyType::ArchiveMaterials, "\"archive_materials\""),
            (DutyType::PublishRecord, "\"publish_record\""),
            (DutyType::NotifyStakeholders, "\"notify_stakeholders\""),
            (DutyType::ImportKeys, "\"import_keys\""),
            (DutyType::Custom, "\"custom\""),
        ];
        for (variant, expected) in cases {
            let serialized = serde_json::to_string(variant).unwrap();
            assert_eq!(serialized, *expected, "serialize {variant:?}");
            let deserialized: DutyType = serde_json::from_str(expected).unwrap();
            assert_eq!(deserialized, *variant, "deserialize {expected}");
        }
    }

    #[test]
    fn duty_type_custom_has_no_built_in_prose() {
        // The runtime branches on this: if built_in_prose returns None, the description
        // field is required. A regression here would panic or produce empty script output.
        assert!(
            DutyType::Custom.built_in_prose().is_none(),
            "Custom duty must have no built-in prose"
        );
        // All other variants must have prose.
        for duty in [
            DutyType::ReturnToVault,
            DutyType::DistributeShares,
            DutyType::DistributeMedia,
            DutyType::ArchiveMaterials,
            DutyType::PublishRecord,
            DutyType::NotifyStakeholders,
            DutyType::ImportKeys,
        ] {
            assert!(
                duty.built_in_prose().is_some(),
                "{duty:?} must have built-in prose"
            );
        }
    }

    /// `vocabulary!` builds each `ALL` and `as_str` from one list, so neither
    /// can miss a variant. Each name parses back, and is the name serde
    /// writes, which for a derived serde is a second spelling.
    #[test]
    fn every_vocabulary_lists_every_value_under_its_serde_name() {
        use crate::{Format, RevealFormat};

        fn check<T>(all: &[T])
        where
            T: Copy + PartialEq + std::fmt::Debug + std::fmt::Display + Serialize,
            T: std::str::FromStr,
        {
            for &value in all {
                let name = value.to_string();
                assert!(
                    matches!(name.parse::<T>(), Ok(parsed) if parsed == value),
                    "{name}"
                );
                assert_eq!(serde_json::to_value(value).unwrap(), name.as_str());
            }
        }

        check(CertProfile::ALL);
        check(SharingScheme::ALL);
        check(RevealFormat::ALL);
        check(Format::ALL);
    }

    /// serde, `FromStr` and the schema accept the same names, aliases
    /// included, for every vocabulary whose schema is its names.
    #[test]
    fn a_vocabulary_schema_accepts_what_serde_reads() {
        use crate::params::{ReadbackDigest, ReadbackFormat};

        fn check<T>()
        where
            T: Vocabulary + std::fmt::Debug + PartialEq + schemars::JsonSchema,
            T: serde::de::DeserializeOwned,
        {
            let schema = schemars::schema_for!(T);
            let listed: Vec<&str> = schema
                .get("enum")
                .and_then(|names| names.as_array())
                .unwrap()
                .iter()
                .filter_map(|name| name.as_str())
                .collect();
            let named = T::VALUES.iter().map(|&value| (value.name(), value));
            let mut expected = Vec::new();
            for (name, value) in named.chain(T::ALIASES.iter().copied()) {
                assert_eq!(
                    serde_json::from_value::<T>(serde_json::json!(name)).unwrap(),
                    value
                );
                expected.push(name);
            }
            assert_eq!(listed, expected);
        }

        check::<CertProfile>();
        check::<SharingScheme>();
        check::<ReadbackFormat>();
        check::<ReadbackDigest>();
        assert_eq!("intermediate_ca".parse(), Ok(CertProfile::SubCa));
        assert_eq!(
            serde_json::from_value::<ReadbackFormat>(serde_json::json!("nato")).unwrap(),
            ReadbackFormat::NatoPhonetic
        );
    }

    /// `ActionType::ALL` is written by hand, so it can fall behind the enum.
    ///
    /// The match below is exhaustive, so adding a variant fails to compile
    /// here. That is the whole mechanism: it puts a compiler error next to the
    /// list an author has to extend. The name check then catches a variant
    /// listed twice, and `every_action_is_described` compares `ALL` with the
    /// derived schema, which is what catches one left out.
    #[test]
    fn all_lists_every_action_type() {
        for action in ActionType::ALL {
            match action {
                ActionType::ClockCheck
                | ActionType::Confirm
                | ActionType::CheckValue
                | ActionType::OralReadback
                | ActionType::Reveal
                | ActionType::MachineInfo
                | ActionType::EnterValue
                | ActionType::EnterSecret
                | ActionType::GenerateKey
                | ActionType::WrapKey
                | ActionType::UnwrapKey
                | ActionType::ImportKey
                | ActionType::EncryptData
                | ActionType::DecryptData
                | ActionType::SplitSecret
                | ActionType::CombineShares
                | ActionType::EnterShare
                | ActionType::ExportPublic
                | ActionType::DeleteKey
                | ActionType::SignData
                | ActionType::VerifySignature
                | ActionType::AttestKey
                | ActionType::VerifyAttestation
                | ActionType::Attest
                | ActionType::GatherEntropy
                | ActionType::PivReadCertificate
                | ActionType::Authenticate
                | ActionType::EndSession
                | ActionType::IssueCertificate
                | ActionType::GenerateCsr => {}
            }
        }

        let names: std::collections::BTreeSet<String> =
            ActionType::ALL.iter().map(ToString::to_string).collect();
        assert_eq!(
            names.len(),
            ActionType::ALL.len(),
            "two actions share a DSL name"
        );
    }

    /// The schema derived from the enum names every variant, so it holds
    /// `ALL` to the enum; and each action has a description whose summary
    /// is one sentence.
    #[test]
    fn every_action_is_described() {
        let schema = crate::params::generator().into_root_schema_for::<ActionType>();
        let derived: std::collections::BTreeSet<String> = schema
            .get("oneOf")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|variant| variant.get("const")?.as_str().map(str::to_string))
            .collect();
        let listed: std::collections::BTreeSet<String> =
            ActionType::ALL.iter().map(ToString::to_string).collect();
        assert_eq!(
            derived, listed,
            "ActionType::ALL is out of step with the enum"
        );

        for &action in ActionType::ALL {
            let summary = action.summary();
            assert!(
                summary.ends_with('.') && !summary.trim_end_matches('.').contains(". "),
                "{action}: the summary is not one sentence: {summary:?}"
            );
        }
    }
}
