//! Error types for the ceremony resolver.

use crate::diagnostic::ReferenceContext;
use rite_model::expression::{ExprError, RefType};
use rite_model::validate::{Anchor, Pointer};
use rite_model::{
    Accepts, ActId, ActionType, ArtifactId, ArtifactKind, CredentialId, FileKind, MaterialId,
    OutputId, ParamId, ParameterType, RoleId, SectionId, StepId,
};
use rite_sdk::KeyAlgorithm;
use std::path::PathBuf;
use thiserror::Error;

/// Errors that can occur during ceremony resolution.
#[derive(Debug, Error, Clone)]
pub enum ResolveError {
    /// Schema version is not supported by this resolver.
    #[error("unsupported schema version \"{version}\"; this resolver supports: {supported}")]
    UnsupportedVersion {
        /// The version string found in the ceremony file.
        version: String,
        /// Comma-separated list of supported versions.
        supported: String,
    },

    /// Failed to parse YAML.
    #[error("Failed to parse YAML: {message}")]
    Yaml {
        /// Error message.
        message: String,
        /// Source location `(line, column)` if known.
        location: Option<(usize, usize)>,
    },

    /// The definition is refused as it is read: it breaks the ceremony
    /// schema, or holds a value the reader cannot take.
    #[error("{}{message}", at(*location))]
    Definition {
        /// What is wrong, phrased for the ceremony author.
        message: String,
        /// Source location `(line, column)` if known.
        location: Option<(usize, usize)>,
    },

    /// Failed to read a file.
    #[error("Failed to read file '{path}': {message}")]
    Io {
        /// File path.
        path: PathBuf,
        /// Error message.
        message: String,
    },

    /// Duplicate role ID.
    #[error("Duplicate role ID: '{0}'")]
    DuplicateRole(RoleId),

    /// Duplicate step ID.
    #[error("Duplicate step ID: '{0}'")]
    DuplicateStep(StepId),

    /// Duplicate section ID.
    #[error("Duplicate section ID: '{0}'")]
    DuplicateSection(SectionId),

    /// Duplicate act ID.
    #[error("Duplicate act ID: '{0}'")]
    DuplicateAct(ActId),

    /// Duplicate parameter ID.
    #[error("Duplicate parameter ID: '{0}'")]
    DuplicateParam(ParamId),

    /// Duplicate material ID.
    #[error("Duplicate material ID: '{0}'")]
    DuplicateMaterial(MaterialId),

    /// Duplicate output ID.
    #[error("Duplicate output ID: '{0}'")]
    DuplicateOutput(OutputId),

    /// Unknown role reference.
    #[error("Unknown role '{role}' in '{context}'")]
    UnknownRole {
        /// The unknown role ID.
        role: RoleId,
        /// Where the reference appears.
        context: ReferenceContext,
    },

    /// Step references an unknown section.
    #[error("Step '{step}' references unknown section '{section}'")]
    UnknownSection {
        /// The unknown section ID.
        section: SectionId,
        /// The step that has the reference.
        step: StepId,
    },

    /// Section references an unknown act.
    #[error("Section '{section}' references unknown act '{act}'")]
    UnknownAct {
        /// The unknown act ID.
        act: ActId,
        /// The section that has the reference.
        section: SectionId,
    },

    /// Reference to an unknown parameter.
    #[error("Reference to unknown parameter '{param}' in '{context}'")]
    UnknownParam {
        /// The unknown parameter ID.
        param: ParamId,
        /// Where the reference appears.
        context: ReferenceContext,
    },

    /// Reference to an unknown material.
    #[error("Reference to unknown material '{material}' in '{context}'")]
    UnknownMaterial {
        /// The unknown material ID.
        material: MaterialId,
        /// Where the reference appears.
        context: ReferenceContext,
    },

    /// Step references an unknown artifact.
    #[error("Step '{step}' references unknown artifact '{artifact}'")]
    UnknownArtifact {
        /// The unknown artifact ID.
        artifact: ArtifactId,
        /// The step that has the reference.
        step: StepId,
    },

    /// A `with` value takes something from a held key that no earlier step
    /// reads, so the run does not have it yet.
    #[error(
        "Step '{step}' uses '{key}' in 'with', but no earlier step reads that key. Rite reads a \
         key a backend holds at the first step that has it in 'reads'. To check which key it is, \
         set 'expect_key' on the material"
    )]
    HeldKeyNotYetRead {
        /// The step that has the reference.
        step: StepId,
        /// The held key.
        key: MaterialId,
    },

    /// Required parameter is missing and has no default.
    #[error("Required parameter '{0}' is missing and has no default")]
    RequiredParamMissing(ParamId),

    /// Required material is missing.
    #[error("Required material '{0}' is missing")]
    RequiredMaterialMissing(MaterialId),

    /// Parameter value has wrong type.
    #[error("Parameter '{param}' has wrong type: expected {expected:?}, got {got}")]
    ParamTypeMismatch {
        /// The parameter ID.
        param: ParamId,
        /// Expected type.
        expected: ParameterType,
        /// Actual type received.
        got: String,
    },

    /// Integer parameter beyond the range the transcript records.
    #[error(
        "Parameter '{param}' is {value}, beyond ±(2^53 - 1), the integer range the transcript records"
    )]
    ParamOutOfRange {
        /// The parameter ID.
        param: ParamId,
        /// The value received.
        value: String,
    },

    /// Parameter has invalid date format.
    #[error("Parameter '{param}' has invalid date format: '{value}' (expected YYYY-MM-DD)")]
    InvalidDateFormat {
        /// The parameter ID.
        param: ParamId,
        /// The invalid value.
        value: String,
    },

    /// Material file path not found.
    #[error("Material '{material}' file not found: {path}")]
    MaterialPathNotFound {
        /// The material ID.
        material: MaterialId,
        /// The path that was not found.
        path: PathBuf,
    },

    /// Material input source type doesn't match material type.
    #[error("Material '{material}': input source type doesn't match material type")]
    MaterialSourceMismatch {
        /// The material ID.
        material: MaterialId,
    },

    /// A key a backend holds names a backend the ceremony does not declare.
    #[error("Material '{material}' is held by undeclared backend '{backend}'")]
    MaterialUndeclaredBackend {
        /// The material.
        material: MaterialId,
        /// The backend name that is not declared.
        backend: String,
    },

    /// A symmetric key declared on a backend that holds none before the run.
    #[error(
        "Material '{material}' is an {algorithm} key held by backend '{backend}', and provider \
         '{provider}' holds no symmetric key before the ceremony"
    )]
    SymmetricHeldKey {
        /// The material.
        material: MaterialId,
        /// The backend it names.
        backend: String,
        /// The backend's provider.
        provider: rite_sdk::Provider,
        /// The algorithm it declares.
        algorithm: rite_sdk::KeyAlgorithm,
    },

    /// A held key pinned by what names the other kind of key.
    #[error(
        "Material '{material}' expects the key '{expected}', which cannot name an {algorithm} \
         key: a key pair is named by its 'sha256:' fingerprint, and an AES key by its \
         'cmac-aes:' check value"
    )]
    HeldKeyIdentity {
        /// The material.
        material: MaterialId,
        /// The identity it declares.
        expected: rite_sdk::KeyIdentity,
        /// The algorithm it declares.
        algorithm: rite_sdk::KeyAlgorithm,
    },

    /// An `unwrap_key` step whose key the wrapped key's scheme does not run
    /// under.
    #[error(
        "Step '{step}' unwraps '{input}' with '{key}', an {algorithm} key, and '{input}' is \
         wrapped with {scheme}, which does not run under one"
    )]
    UnwrappingKeyMismatch {
        /// The step.
        step: StepId,
        /// The wrapped key.
        input: String,
        /// Its scheme.
        scheme: rite_sdk::WrapScheme,
        /// The unwrapping key.
        key: String,
        /// That key's algorithm.
        algorithm: rite_sdk::KeyAlgorithm,
    },

    /// A credential names a backend the ceremony does not declare.
    #[error("Credential '{credential}' belongs to undeclared backend '{backend}'")]
    CredentialUndeclaredBackend {
        /// The credential.
        credential: CredentialId,
        /// The backend name that is not declared.
        backend: String,
    },

    /// A step reads a credential the ceremony does not declare.
    #[error("Unknown credential '{credential}' in {context}")]
    UnknownCredential {
        /// The unknown credential ID.
        credential: CredentialId,
        /// Where the reference appears.
        context: ReferenceContext,
    },

    /// A step reads a property of a credential, which has none.
    #[error(
        "Step '{step}' reads '{credential}.{property}': a credential has no properties; read \
         it as '${{credential.{credential}}}'"
    )]
    CredentialProperty {
        /// The step.
        step: StepId,
        /// The credential.
        credential: CredentialId,
        /// The property written.
        property: String,
    },

    /// A credential Rite cannot authenticate with on its backend.
    #[error(
        "Credential '{credential}' declares 'grants: {grants}' with 'source: {value_source}', \
         which Rite does not support on backend '{backend}' (provider '{provider}'). Prepare \
         the device with its vendor's tool before the ceremony"
    )]
    UnsupportedCredential {
        /// The credential.
        credential: CredentialId,
        /// The grants written.
        grants: rite_model::CredentialGrants,
        /// The kind of source written. Not `source`, which `thiserror` reads
        /// as the error's cause.
        value_source: &'static str,
        /// Its backend.
        backend: String,
        /// The backend's provider.
        provider: rite_sdk::Provider,
    },

    /// A credential's `grants` is empty, or names a grant twice.
    #[error(
        "Credential '{credential}' declares 'grants' with no grant or with one twice: list \
         what its session allows, such as 'grants: [use_keys]'"
    )]
    InvalidGrants {
        /// The credential.
        credential: CredentialId,
    },

    /// A credential's `principal` is empty.
    #[error(
        "Credential '{credential}' declares an empty 'principal': name who logs in, or remove it"
    )]
    EmptyPrincipal {
        /// The credential.
        credential: CredentialId,
    },

    /// `login` on a credential of a device with one login type.
    #[error(
        "Credential '{credential}' declares 'login', and backend '{backend}' (provider \
         '{provider}') has one login type: remove 'login', which is for a PKCS#11 token"
    )]
    LoginTypeUnsupported {
        /// The credential.
        credential: CredentialId,
        /// Its backend.
        backend: String,
        /// The backend's provider.
        provider: rite_sdk::Provider,
    },

    /// A protected credential names something that cannot release it.
    #[error("Credential '{credential}' is protected by '{written}', {reason}")]
    InvalidProtectedBy {
        /// The protected credential.
        credential: CredentialId,
        /// What `protected_by` names, as written.
        written: String,
        /// Why it cannot release the credential.
        reason: String,
    },

    /// A step authenticates with a held credential and gives no value.
    #[error(
        "Step '{step}' authenticates with '{credential}', which is held: give its value from \
         an artifact, as 'value' under 'reads'"
    )]
    HeldCredentialWithoutValue {
        /// The step.
        step: StepId,
        /// The credential.
        credential: CredentialId,
    },

    /// A step gives a value for a credential that takes none.
    #[error(
        "Step '{step}' gives a value for '{credential}', whose source is '{value_source}': only \
         a held credential takes one"
    )]
    ValueForUnheldCredential {
        /// The step.
        step: StepId,
        /// The credential.
        credential: CredentialId,
        /// The kind of source the credential declares.
        value_source: &'static str,
    },

    /// A backend's `serial` is not a device serial number.
    #[error("Backend '{backend}': {error}")]
    InvalidSerial {
        /// The backend.
        backend: String,
        /// What is wrong with the value.
        error: rite_sdk::InvalidSerial,
    },

    /// A key generated on a PIV device is given a policy field its slot
    /// fixes, which the transcript would record as the key's.
    #[error(
        "Step '{step}' sets '{field}' in its key policy, but a key on backend '{backend}' \
         (provider '{provider}') has this attribute fixed by its slot. Leave '{field}' out"
    )]
    UnkeptKeyPolicy {
        /// The step.
        step: StepId,
        /// The policy field.
        field: &'static str,
        /// The backend.
        backend: String,
        /// The backend's provider.
        provider: rite_sdk::Provider,
    },

    /// A key's access policy names a value its backend cannot enforce.
    #[error(
        "Step '{step}' asks for '{axis}: {value}', which backend '{backend}' (provider \
         '{provider}') cannot enforce: leave '{axis}' out to take the device's default"
    )]
    UnenforceableAccess {
        /// The step.
        step: StepId,
        /// The axis.
        axis: rite_sdk::AccessAxis,
        /// The value written.
        value: rite_sdk::AccessWhen,
        /// The step's backend.
        backend: String,
        /// The backend's provider.
        provider: rite_sdk::Provider,
    },

    /// A key's access policy is given by an expression, which `rite check`
    /// cannot hold to what the backend enforces.
    #[error(
        "Step '{step}' gives '{field}' as an expression: a key's access policy is fixed when \
         the key is made, so write the value itself"
    )]
    AccessByExpression {
        /// The step.
        step: StepId,
        /// `policy`, or the axis under it.
        field: &'static str,
    },

    /// A step needs a session granting what no credential of its backend
    /// can be authenticated with.
    #[error(
        "Step '{step}' needs a session granting {grant} on backend '{backend}', and Rite opens \
         none on a '{provider}' backend: do it with the device's vendor tool before the \
         ceremony{}",
        if *provider == rite_sdk::Provider::Piv {
            ", or use 'provider: yubikey'"
        } else {
            ""
        }
    )]
    GrantUnavailable {
        /// The step.
        step: StepId,
        /// The backend.
        backend: String,
        /// The backend's provider.
        provider: rite_sdk::Provider,
        /// What the step needs.
        grant: rite_model::CredentialGrant,
    },

    /// A step runs before any session on its backend grants what it needs.
    #[error(
        "Step '{step}' needs a session granting {grant} on backend '{backend}', and none is \
         open: add an 'authenticate' step with {} before it",
        credential.as_ref().map_or_else(
            || format!("a credential of '{backend}' that grants {grant}"),
            |credential| format!("'${{credential.{credential}}}'")
        )
    )]
    GrantRequired {
        /// The step.
        step: StepId,
        /// The backend.
        backend: String,
        /// What the step needs.
        grant: rite_model::CredentialGrant,
        /// The backend's credential that grants it, when the ceremony
        /// declares exactly one.
        credential: Option<CredentialId>,
    },

    /// `end_session` for a credential with no session open on its backend.
    #[error(
        "Step '{step}' ends the session of '{credential}' on backend '{backend}', and none is \
         open: no earlier 'authenticate' step opened one, or an 'end_session' ended it"
    )]
    EndWithoutSession {
        /// The step.
        step: StepId,
        /// The credential.
        credential: CredentialId,
        /// The backend.
        backend: String,
    },

    /// `end_session` on a device where Rite cannot end a session it opened.
    #[error(
        "Step '{step}' ends a session on backend '{backend}', and a '{provider}' device keeps \
         it until it is reset or removed: remove the step"
    )]
    EndSessionUnsupported {
        /// The step.
        step: StepId,
        /// The backend.
        backend: String,
        /// The backend's provider.
        provider: rite_sdk::Provider,
    },

    /// `slot` on a backend that has no slots.
    #[error(
        "Step '{step}' gives 'slot' to backend '{backend}': the '{provider}' provider does not \
         accept 'slot'; remove it or use a YubiKey backend"
    )]
    SlotRefused {
        /// The step.
        step: StepId,
        /// The backend.
        backend: String,
        /// Its provider.
        provider: rite_sdk::Provider,
    },

    /// No `slot` for a key generated on a device that has slots.
    #[error(
        "Step '{step}' generates a key on backend '{backend}' without 'slot': add the PIV 'slot' \
         the key goes into, such as '9c'"
    )]
    SlotMissing {
        /// The step.
        step: StepId,
        /// The backend.
        backend: String,
    },

    /// A key generated in a slot that will already hold one.
    #[error(
        "Step '{step}' cannot generate a key in slot '{slot}' on backend '{backend}': {by} already \
         uses it, and generating never replaces a key; choose an empty slot"
    )]
    SlotTaken {
        /// The step.
        step: StepId,
        /// The backend.
        backend: String,
        /// The slot, as the step writes it.
        slot: String,
        /// What names it first: a step or a material.
        by: String,
    },

    /// `label` on a backend that keeps no name for a key.
    #[error(
        "Step '{step}' gives 'label' to backend '{backend}': the '{provider}' provider does not \
         accept 'label'; remove it or use a PKCS#11 backend"
    )]
    LabelRefused {
        /// The step.
        step: StepId,
        /// The backend.
        backend: String,
        /// Its provider.
        provider: rite_sdk::Provider,
    },

    /// No `label` for a key put on a device that names keys by it.
    #[error(
        "Step '{step}' puts a key on backend '{backend}' without 'label': add a 'label' so a \
         later ceremony can find the key"
    )]
    LabelMissing {
        /// The step.
        step: StepId,
        /// The backend.
        backend: String,
    },

    /// A key put on a PKCS#11 token under a label the token will
    /// already hold.
    #[error(
        "Step '{step}' cannot use label '{label}' on backend '{backend}': {by} already uses it; \
         choose a different label"
    )]
    LabelTaken {
        /// The step.
        step: StepId,
        /// The backend.
        backend: String,
        /// The label.
        label: String,
        /// What names it first: a step or a material.
        by: String,
    },

    /// Two PKCS#11 backends name one token.
    #[error(
        "Backends '{first}' and '{second}' select the same PKCS#11 token: declare one \
         backend for the token and use it for both sets of steps"
    )]
    SharedToken {
        /// The first backend, by name.
        first: String,
        /// The second.
        second: String,
    },

    /// A second login on a PKCS#11 token before the first ends, which the
    /// token refuses, or answers without checking the PIN.
    #[error(
        "Step '{step}' logs in to backend '{backend}' while the login of step '{first}' is \
         open: a PKCS#11 token holds one login at a time, so add an 'end_session' step \
         between the two, or remove one"
    )]
    SecondLogin {
        /// The second login.
        step: StepId,
        /// The backend.
        backend: String,
        /// The first login.
        first: StepId,
    },

    /// A step reads a key or a credential of a backend without running on
    /// that backend.
    #[error(
        "Step '{step}' reads '{read}', which belongs to backend '{holder}', {}",
        runs_on(.used.as_deref(), .holder)
    )]
    ReadOnOtherBackend {
        /// The step.
        step: StepId,
        /// The key or credential it reads, as written.
        read: String,
        /// The backend it belongs to.
        holder: String,
        /// The backend the step runs on, if any.
        used: Option<String>,
    },

    /// A step creates an artifact under a material's name, which readers
    /// would never reach: a name is looked up as a material first.
    #[error("Step '{step}' creates '{artifact}', the name of a material")]
    ArtifactNamesMaterial {
        /// The step.
        step: StepId,
        /// The artifact name it creates.
        artifact: ArtifactId,
    },

    /// A step names a backend whose provider lacks what its action needs.
    #[error(
        "Step '{step}' runs {action} on backend '{backend}', and provider '{provider}' cannot \
         {}",
        describe_any(.needs)
    )]
    BackendLacksCapability {
        /// The step.
        step: StepId,
        /// Its action.
        action: ActionType,
        /// The backend it names.
        backend: String,
        /// The backend's provider.
        provider: rite_sdk::Provider,
        /// The capabilities of which the backend would need one.
        needs: &'static [rite_sdk::Capability],
    },

    /// A `delete_key` step names a backend that cannot delete keys.
    #[error(
        "Step '{step}' asks backend '{backend}' to delete a key, and provider '{provider}' \
         cannot delete keys"
    )]
    BackendCannotDeleteKeys {
        /// The step.
        step: StepId,
        /// The backend it names.
        backend: String,
        /// The backend's provider.
        provider: rite_sdk::Provider,
    },

    /// An `import_key` step names a backend that cannot import keys.
    #[error(
        "Step '{step}' asks backend '{backend}' to import a key, and provider '{provider}' \
         cannot import keys"
    )]
    BackendCannotImportKeys {
        /// The step.
        step: StepId,
        /// The backend it names.
        backend: String,
        /// The backend's provider.
        provider: rite_sdk::Provider,
    },

    /// An `import_key` step brings a private key to a backend that imports
    /// only symmetric keys.
    #[error(
        "Step '{step}' imports an {algorithm} key on backend '{backend}', and provider \
         '{provider}' imports only AES keys; bring a private key in with 'unwrap_key'"
    )]
    PrivateKeyImportRefused {
        /// The step.
        step: StepId,
        /// The backend it names.
        backend: String,
        /// The backend's provider.
        provider: rite_sdk::Provider,
        /// What the step says the key is.
        algorithm: rite_sdk::KeyAlgorithm,
    },

    /// A container scheme on a device that wraps its keys itself.
    #[error(
        "Step '{step}' wraps a key of backend '{backend}' in {scheme}, a container Rite would \
         need the key in the clear to write, and provider '{provider}' keeps it on the device; \
         set 'scheme' to one the device runs: 'AES-256-KWP' under an AES key, or \
         'RSA-AES-KEY-WRAP-SHA256' under an RSA key"
    )]
    ContainerOnDevice {
        /// The step.
        step: StepId,
        /// The backend it names.
        backend: String,
        /// The backend's provider.
        provider: rite_sdk::Provider,
        /// The scheme, given or by default.
        scheme: rite_sdk::WrapScheme,
    },

    /// A private key wrapped with a scheme that a device runs for symmetric
    /// keys only.
    #[error(
        "Step '{step}' wraps '{artifact}', an {algorithm} key, with {scheme} on backend \
         '{backend}', and provider '{provider}' wraps only AES keys with it; set 'scheme' to \
         '{instead}'"
    )]
    SchemeForSymmetricKeys {
        /// The step.
        step: StepId,
        /// The key it wraps.
        artifact: String,
        /// The key's algorithm.
        algorithm: rite_sdk::KeyAlgorithm,
        /// The scheme the step names.
        scheme: rite_sdk::WrapScheme,
        /// The backend it names.
        backend: String,
        /// The backend's provider.
        provider: rite_sdk::Provider,
        /// The scheme that carries a private key under the same wrapping key.
        instead: rite_sdk::WrapScheme,
    },

    /// An `unwrap_key` step that reads a container on a device that unwraps
    /// only what its mechanisms wrote.
    #[error(
        "Step '{step}' unwraps '{input}' on backend '{backend}', and provider '{provider}' does \
         not open the CMS container it is; unwrap a key wrapped with a raw scheme, such as \
         'AES-256-KWP'"
    )]
    ContainerUnwrapOnDevice {
        /// The step.
        step: StepId,
        /// The backend it names.
        backend: String,
        /// The backend's provider.
        provider: rite_sdk::Provider,
        /// The material or artifact it reads.
        input: String,
    },

    /// An `unwrap_key` step that does not say what it restores, on a device
    /// that is told.
    #[error(
        "Step '{step}' unwraps a key on backend '{backend}' without 'algorithm': provider \
         '{provider}' unwraps a key only as a type it is told; add 'algorithm'"
    )]
    UnwrapAlgorithmMissing {
        /// The step.
        step: StepId,
        /// The backend it names.
        backend: String,
        /// The backend's provider.
        provider: rite_sdk::Provider,
    },

    /// A step uses a key that an earlier `delete_key` step deletes.
    #[error("Step '{step}' reads '{artifact}', which step '{deleted_by}' deletes before it")]
    ReadsDeletedKey {
        /// The step.
        step: StepId,
        /// The key it reads.
        artifact: ArtifactId,
        /// The step that deletes the key.
        deleted_by: StepId,
    },

    /// Step references a backend not declared in the ceremony.
    #[error("Step '{step}' references undeclared backend '{backend}'")]
    UndeclaredBackend {
        /// The step ID.
        step: StepId,
        /// The backend name that is not declared.
        backend: String,
    },

    /// Step `with:` block fails its action's schema.
    ///
    /// The schema says which keys an action takes and requires and what each
    /// value may be, the same in every build. A value still carrying an
    /// expression is checked when the step runs instead.
    #[error("Step '{step}': {message}")]
    SchemaViolation {
        /// The step ID.
        step: StepId,
        /// Where in the `with:` block; the root is the block itself.
        field: Pointer,
        /// Whether the diagnostic points at the key or the value there.
        anchor: Anchor,
        /// The JSON Schema keyword that failed, a stable code for machine
        /// output.
        keyword: String,
        /// What is wrong, phrased for the ceremony author.
        message: String,
    },

    /// Step `with:` block holds a value the action cannot accept.
    ///
    /// Only values wrong in every build reach here. Whether the running binary
    /// can carry out an otherwise valid value is a separate question, asked of
    /// the action handler where a backend exists to answer it.
    #[error("Step '{step}': action '{action}': {message}")]
    InvalidWithValue {
        /// The step ID.
        step: StepId,
        /// The action whose parameter is wrong.
        action: ActionType,
        /// What is wrong, phrased for the ceremony author. Names the `with:`
        /// key it is about.
        message: String,
    },

    /// Step `retry: { attempts: N }` has a zero attempt budget, which can never
    /// run the step. Use `retry: never` to forbid retries instead.
    #[error(
        "Step '{step}': retry attempts must be at least 1 (use 'retry: never' to forbid retries)"
    )]
    InvalidRetryAttempts {
        /// The step ID.
        step: StepId,
    },

    /// Duty references an unknown role.
    #[error("Duty '{duty_id}' references unknown role '{role}'")]
    DutyUnknownRole {
        /// The unknown role ID.
        role: RoleId,
        /// The duty ID.
        duty_id: String,
    },

    /// Custom duty is missing a description.
    #[error("Duty '{duty_id}' with type 'custom' requires a description")]
    CustomDutyMissingDescription {
        /// The duty ID.
        duty_id: String,
    },

    /// Artifact is used before it is produced.
    #[error(
        "Artifact '{artifact}' is used in step '{used_in}' before it is produced in step '{produced_in}'"
    )]
    ArtifactUsedBeforeProduced {
        /// The artifact ID.
        artifact: ArtifactId,
        /// The step that uses the artifact.
        used_in: StepId,
        /// The step that produces the artifact.
        produced_in: StepId,
    },

    /// Artifact is used but never produced.
    #[error("Artifact '{artifact}' is used in step '{step}' but is never produced")]
    ArtifactNeverProduced {
        /// The artifact ID.
        artifact: ArtifactId,
        /// The step that tries to use it.
        step: StepId,
    },

    /// Invalid reference syntax in a field.
    #[error("Invalid reference '{value}' in '{context}' field '{field}': {reason}")]
    InvalidReferenceSyntax {
        /// Where the reference appears.
        context: ReferenceContext,
        /// The field name.
        field: String,
        /// The invalid value, used to look up the expression span.
        value: String,
        /// Why the value is not a usable reference.
        reason: ExprError,
    },

    /// A field that names one thing holds an expression that computes a value.
    #[error("Expected a single reference in '{context}' field '{field}', not '{value}'")]
    ExpectedReference {
        /// Where the value appears.
        context: ReferenceContext,
        /// The field name.
        field: String,
        /// The value, used to look up the expression span.
        value: String,
    },

    /// A named entry under `reads:` holds a value of the wrong YAML type.
    #[error(
        "Expected a string holding an artifact reference, or a list of them, in '{context}' \
         field '{field}', found {found}"
    )]
    ReadsInputNotAString {
        /// Where the value appears.
        context: ReferenceContext,
        /// The field name.
        field: String,
        /// The YAML type found instead.
        found: &'static str,
    },

    /// A `reads:` value is neither a reference nor a map of named inputs.
    #[error(
        "Expected an artifact reference or a map of named inputs in '{context}' field \
         'reads', found {found}"
    )]
    ReadsNotAReferenceOrMap {
        /// Where the value appears.
        context: ReferenceContext,
        /// The YAML type found instead.
        found: &'static str,
    },

    /// An artifact id (from a step's `creates:`) is not a safe filename.
    ///
    /// Artifact ids become output filenames, so they must be plain names with no
    /// path separators or `..` traversal.
    #[error("Artifact id '{id}' is not a valid name: {reason}")]
    UnsafeArtifactId {
        /// The offending artifact id.
        id: ArtifactId,
        /// Why it was rejected.
        reason: String,
    },

    /// An output id (an `output:` key) is not a safe filename.
    ///
    /// Output ids become filenames in the run directory, so they must be plain
    /// names with no path separators or `..` traversal.
    #[error("Output id '{id}' is not a valid name: {reason}")]
    UnsafeOutputId {
        /// The offending output id.
        id: OutputId,
        /// Why it was rejected.
        reason: String,
    },

    /// An output's declared `type:` is not what the step creating it makes.
    #[error("{}", output_kind_mismatch(output, *declared, step, *action, makes))]
    OutputKindMismatch {
        /// The output.
        output: OutputId,
        /// The kind the output declares.
        declared: FileKind,
        /// The step that creates the artifact.
        step: StepId,
        /// That step's action.
        action: ActionType,
        /// What the step makes, as far as its definition tells.
        makes: Vec<ArtifactKind>,
    },

    /// A step reads an artifact of a kind its action does not take there.
    #[error("{}", input_kind_mismatch(step, *action, input.as_deref(), artifact, kinds, accepts))]
    InputKindMismatch {
        /// The step that reads the artifact.
        step: StepId,
        /// That step's action.
        action: ActionType,
        /// The key under `reads:`, or `None` for a lone reference.
        input: Option<String>,
        /// The artifact, as the step names it.
        artifact: String,
        /// What the artifact may be, as far as the definition tells.
        kinds: Vec<ArtifactKind>,
        /// What the input takes.
        accepts: Accepts,
    },

    /// An output declares a public key of a step that makes a symmetric key,
    /// which has none.
    #[error(
        "Output '{output}' is declared as 'public_key', but step '{step}' makes an {algorithm} \
         key, which has no public half to write"
    )]
    SymmetricKeyOutput {
        /// The output.
        output: OutputId,
        /// The step that makes the key.
        step: StepId,
        /// The key's algorithm.
        algorithm: KeyAlgorithm,
    },

    /// A step reads a property the artifact does not have.
    #[error("{}", unknown_property(step, *action, artifact, property, kinds))]
    UnknownProperty {
        /// The step that reads the property.
        step: StepId,
        /// That step's action.
        action: ActionType,
        /// The artifact, by its name.
        artifact: String,
        /// The property, without its dot.
        property: String,
        /// What the artifact may be, as far as the definition tells.
        kinds: Vec<ArtifactKind>,
    },

    /// A step reads the public half of a key known to be symmetric, which has
    /// none.
    #[error(
        "Step '{step}' ('{action}') reads the public half of '{artifact}', but '{artifact}' is \
         an {algorithm} key, which has none"
    )]
    SymmetricKeyRead {
        /// The step that reads the key.
        step: StepId,
        /// That step's action.
        action: ActionType,
        /// The key, as the step names it.
        artifact: String,
        /// The key's algorithm.
        algorithm: KeyAlgorithm,
    },

    /// A step reads the check value of a key known to be asymmetric, which is
    /// named by its public half instead.
    #[error(
        "Step '{step}' ('{action}') reads the check value of '{artifact}', but '{artifact}' is \
         an {algorithm} key, which is named by its public half rather than by a check value"
    )]
    AsymmetricKeyCheckValue {
        /// The step that reads the check value.
        step: StepId,
        /// That step's action.
        action: ActionType,
        /// The key, as the step names it.
        artifact: String,
        /// The key's algorithm.
        algorithm: KeyAlgorithm,
    },

    /// A step signs with a key whose algorithm has no signature scheme.
    #[error(
        "Step '{step}' ('{action}') signs with '{artifact}', but '{artifact}' is an {algorithm} \
         key, which cannot sign"
    )]
    KeyCannotSign {
        /// The step that signs.
        step: StepId,
        /// That step's action.
        action: ActionType,
        /// The key, as the step names it.
        artifact: String,
        /// The key's algorithm.
        algorithm: KeyAlgorithm,
    },

    /// A step names an artifact under `creates:`, but its action makes none.
    #[error("Step '{step}' names '{artifact}' under 'creates:', but '{action}' makes no artifact")]
    CreatesNothing {
        /// The step.
        step: StepId,
        /// The artifact it names.
        artifact: ArtifactId,
        /// Its action.
        action: ActionType,
    },

    /// A material's `path:` escapes the ceremony directory.
    ///
    /// Paths embedded in a ceremony file are confined to the directory that
    /// contains the ceremony; absolute paths or `..` traversal are rejected.
    /// Provide out-of-tree files via `--material name=@/path` instead.
    #[error("Material '{material}' path '{path}' is not allowed: {reason}")]
    UnsafeMaterialPath {
        /// The material whose path was rejected.
        material: MaterialId,
        /// The offending path.
        path: PathBuf,
        /// Why it was rejected.
        reason: String,
    },

    /// Reference type mismatch in a field.
    #[error(
        "Reference type mismatch in '{context}' field '{field}': expected {expected}, got {actual}"
    )]
    ReferenceTypeMismatch {
        /// Where the reference appears.
        context: ReferenceContext,
        /// The field name.
        field: String,
        /// The expected reference type.
        expected: RefType,
        /// The actual reference type.
        actual: RefType,
        /// The raw reference string, used to look up the expression span.
        value: String,
    },
}

/// Warnings that don't prevent resolution but may indicate issues.
#[derive(Debug, Clone)]
pub enum ResolveWarning {
    /// Parameter is declared but never referenced.
    UnusedParam(ParamId),
    /// Material is declared but never referenced.
    UnusedMaterial(MaterialId),
    /// Output is declared but no artifact produces it.
    UnusedOutput(OutputId),
    /// Artifact is produced but not written to any output.
    ArtifactNotOutput(ArtifactId),
    /// Inputs reference a role ID not declared in the ceremony.
    UnknownRoleInInputs {
        /// The role as the inputs name it, which may not be an ID.
        role: String,
    },
    /// Step has a `backend:` field but its action does not use a backend.
    UnusedBackend {
        /// The step ID.
        step: StepId,
    },
    /// A step uses the private half of a key on a PIV device, and no
    /// earlier `authenticate` step unlocks that device.
    ///
    /// A warning, not an error: a slot whose PIN policy is `never` needs no
    /// PIN, and the policy is not known until the card is read.
    HeldKeyWithoutPin {
        /// The step using the key.
        step: StepId,
        /// The key: a `backend_key` material or an artifact made on the device.
        key: String,
        /// The backend holding it.
        backend: String,
    },
    /// A key generated on a PKCS#11 token gets a label longer than every
    /// token takes.
    LongLabel {
        /// The `generate_key` step.
        step: StepId,
        /// The token.
        backend: String,
        /// The label's length, in bytes.
        length: usize,
    },
    /// A session that grants more than `use_keys` stays open after a later
    /// step on its backend needed something else, on a device where
    /// `end_session` ends it.
    SessionLeftOpen {
        /// The credential that opened it.
        credential: CredentialId,
        /// The backend.
        backend: String,
        /// The last step that needed it.
        last_use: StepId,
        /// The first later step that needed something else.
        idle_since: StepId,
    },
    /// A step uses a key in slot 9C again with no `authenticate` since its last
    /// use. Slot 9C's default PIN policy is `always`, which clears the PIN
    /// after each use; a warning, since the slot may have another policy.
    PinSpentBySlot {
        /// The step using the key again.
        step: StepId,
        /// The `backend_key` material.
        key: String,
        /// The backend holding it.
        backend: String,
    },
    /// An `attest_key` step creates an attestation no `verify_attestation`
    /// step checks. Until checked, it is a claim anyone holding the device's
    /// certificates could have made.
    AttestationNotVerified {
        /// The step that creates it.
        step: StepId,
        /// The attestation.
        attestation: ArtifactId,
    },
}

impl std::fmt::Display for ResolveWarning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ResolveWarning::UnusedParam(id) => {
                write!(f, "parameter '{id}' is declared but never used")
            }
            ResolveWarning::UnusedMaterial(id) => {
                write!(f, "material '{id}' is declared but never used")
            }
            ResolveWarning::UnusedOutput(id) => {
                write!(f, "output '{id}' is declared but no artifact produces it")
            }
            ResolveWarning::ArtifactNotOutput(id) => {
                write!(
                    f,
                    "artifact '{id}' is produced but not written to any output"
                )
            }
            ResolveWarning::UnknownRoleInInputs { role } => write!(
                f,
                "inputs reference role '{role}' which is not declared in the ceremony"
            ),
            ResolveWarning::UnusedBackend { step } => write!(
                f,
                "step '{step}' has a 'backend:' field but its action does not use a backend"
            ),
            ResolveWarning::HeldKeyWithoutPin { step, key, backend } => write!(
                f,
                "step '{step}' uses key '{key}' on backend '{backend}', and no earlier \
                 'authenticate' step unlocks it; the device refuses the key until its PIN is \
                 entered, unless the key needs none"
            ),
            ResolveWarning::LongLabel {
                step,
                backend,
                length,
            } => write!(
                f,
                "step '{step}' labels its key on backend '{backend}' with {length} bytes; some \
                 PKCS#11 tokens take 32 bytes at most, and refuse the key or fail to find it \
                 later"
            ),
            ResolveWarning::SessionLeftOpen {
                credential,
                backend,
                last_use,
                idle_since,
            } => write!(
                f,
                "the session '{credential}' opened on backend '{backend}' is still open at step \
                 '{idle_since}', after its last use at step '{last_use}'; add an 'end_session' \
                 step after '{last_use}'"
            ),
            ResolveWarning::PinSpentBySlot { step, key, backend } => write!(
                f,
                "step '{step}' uses key '{key}' in slot 9C on backend '{backend}' again with \
                 no 'authenticate' since its last use; slot 9C clears the PIN after each use \
                 unless it was provisioned with another PIN policy, so add an 'authenticate' \
                 step right before this one"
            ),
            ResolveWarning::AttestationNotVerified { step, attestation } => write!(
                f,
                "step '{step}' creates attestation '{attestation}', and no 'verify_attestation' \
                 step checks it; until it is checked against the vendor's roots, the ceremony \
                 records a claim, not evidence"
            ),
        }
    }
}

/// Result of resolution, containing either a value or accumulated errors.
#[derive(Debug)]
pub struct ResolveResult<T> {
    /// The resolved value, if successful.
    pub value: Option<T>,
    /// All errors encountered during resolution.
    pub errors: Vec<ResolveError>,
    /// Warnings that don't prevent success.
    pub warnings: Vec<ResolveWarning>,
}

impl<T> ResolveResult<T> {
    /// Create a successful result.
    pub fn ok(value: T) -> Self {
        Self {
            value: Some(value),
            errors: vec![],
            warnings: vec![],
        }
    }

    /// Create a failed result with a single error.
    pub fn err(error: ResolveError) -> Self {
        Self {
            value: None,
            errors: vec![error],
            warnings: vec![],
        }
    }

    /// Create a failed result with multiple errors.
    pub fn errors(errors: Vec<ResolveError>) -> Self {
        Self {
            value: None,
            errors,
            warnings: vec![],
        }
    }

    /// Check if resolution succeeded (no errors).
    pub fn is_ok(&self) -> bool {
        self.errors.is_empty()
    }

    /// Check if resolution failed.
    pub fn is_err(&self) -> bool {
        !self.errors.is_empty()
    }

    /// Convert to a standard `Result`.
    pub fn into_result(self) -> Result<T, Vec<ResolveError>> {
        match (self.errors.is_empty(), self.value) {
            (true, Some(v)) => Ok(v),
            (_, _) => Err(self.errors),
        }
    }

    /// Add a warning.
    pub fn add_warning(&mut self, warning: ResolveWarning) {
        self.warnings.push(warning);
    }

    /// Map the success value.
    pub fn map<U, F: FnOnce(T) -> U>(self, f: F) -> ResolveResult<U> {
        ResolveResult {
            value: self.value.map(f),
            errors: self.errors,
            warnings: self.warnings,
        }
    }
}

impl<T> From<Result<T, ResolveError>> for ResolveResult<T> {
    fn from(result: Result<T, ResolveError>) -> Self {
        match result {
            Ok(value) => Self::ok(value),
            Err(error) => Self::err(error),
        }
    }
}

/// `line 3, column 5: `, the place a message is about, or nothing.
fn at(location: Option<(usize, usize)>) -> String {
    location.map_or_else(String::new, |(line, column)| {
        format!("line {line}, column {column}: ")
    })
}

/// Why a step cannot read an artifact, from what it may be and what the
/// input takes.
fn input_kind_mismatch(
    step: &StepId,
    action: ActionType,
    input: Option<&str>,
    artifact: &str,
    kinds: &[ArtifactKind],
    accepts: &Accepts,
) -> String {
    let at = match input {
        None => format!("Step '{step}' ('{action}') reads '{artifact}'"),
        Some(input) => format!("Step '{step}' ('{action}') reads '{artifact}' as '{input}'"),
    };
    // A set read where one share is taken: the fix is to name one.
    let hint = if kinds.contains(&ArtifactKind::Shares) && accepts.may_take(ArtifactKind::Share) {
        format!("; name one share, as '{artifact}.share_1'")
    } else {
        String::new()
    };
    format!(
        "{at}, which takes {accepts}, but '{artifact}' is {}{hint}",
        quoted(kinds)
    )
}

/// Why a step cannot read a property of an artifact.
fn unknown_property(
    step: &StepId,
    action: ActionType,
    artifact: &str,
    property: &str,
    kinds: &[ArtifactKind],
) -> String {
    format!(
        "Step '{step}' ('{action}') reads '{artifact}.{property}', but '{artifact}' is {}, \
         which has no property '{property}' there",
        quoted(kinds)
    )
}

/// Why an output cannot be the kind it declares, from what its step's
/// action creates.
fn output_kind_mismatch(
    output: &OutputId,
    declared: FileKind,
    step: &StepId,
    action: ActionType,
    makes: &[ArtifactKind],
) -> String {
    let by = format!("step '{step}' ('{action}')");
    if makes.iter().all(|kind| kind.written_as().is_none()) {
        return format!(
            "Output '{output}' holds the shares {by} makes, which are never written: each \
             share is shown to its custodian by a 'reveal' step"
        );
    }
    let written: Vec<FileKind> = makes.iter().filter_map(|kind| kind.written_as()).collect();
    format!(
        "Output '{output}' is declared as '{declared}', but {by} writes {}",
        quoted(&written)
    )
}

/// Kinds as alternatives, each quoted: `'a' or 'b'`.
fn quoted<K: std::fmt::Display>(kinds: &[K]) -> String {
    kinds
        .iter()
        .map(|kind| format!("'{kind}'"))
        .collect::<Vec<_>>()
        .join(" or ")
}

/// The end of [`ResolveError::ReadOnOtherBackend`]'s message: the backend
/// the step runs on, or the field to add.
fn runs_on(used: Option<&str>, holder: &str) -> String {
    match used {
        Some(used) => format!("but runs on backend '{used}'"),
        None => format!("but names no backend: add 'backend: {holder}'"),
    }
}

/// "sign", or "decrypt a key or agree a key": what a backend with one of
/// `needs` can do.
fn describe_any(needs: &[rite_sdk::Capability]) -> String {
    needs
        .iter()
        .map(|need| need.describe())
        .collect::<Vec<_>>()
        .join(" or ")
}
