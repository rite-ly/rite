//! Resolved ceremony IR types.
//!
//! These types represent a fully resolved ceremony, ready for execution.
//! All references have been validated, execution order computed, and
//! parameter values merged with defaults.

use super::SymbolTable;
use super::ids::{
    ActId, ArtifactId, CredentialId, MaterialId, OutputId, ParamId, RoleId, SectionId, StepId,
};
use crate::expression::ExprValue;
use crate::material::MaterialSource;
use crate::types::{ActionType, ArtifactKind, DutyType, FileKind, Metadata, ParameterType};
use rite_sdk::{BackendConfig, KeyAlgorithm, KeyId, KeyIdentity, WrapScheme};
use std::collections::HashMap;

/// A fully resolved ceremony, ready for execution.
///
/// All references have been validated, the execution order has been computed,
/// and parameter values have been merged with external inputs.
#[derive(Debug, Clone)]
pub struct Ceremony {
    /// Ceremony metadata (name, description).
    pub metadata: Metadata,

    /// Resolved roles, keyed by role ID.
    pub roles: SymbolTable<RoleId, Role>,

    /// Resolved acts, keyed by act ID (for script display).
    pub acts: SymbolTable<ActId, Act>,

    /// Resolved sections, keyed by section ID.
    pub sections: SymbolTable<SectionId, Section>,

    /// Resolved parameters with their values, keyed by parameter ID.
    pub parameters: SymbolTable<ParamId, Parameter>,

    /// Resolved materials with their sources, keyed by material ID.
    pub materials: SymbolTable<MaterialId, Material>,

    /// Credentials the backends have, keyed by credential ID.
    pub credentials: SymbolTable<CredentialId, Credential>,

    /// Pre-ceremony conditions (prose-only checklist).
    pub prerequisites: Vec<String>,

    /// Resolved outputs with their destinations, keyed by output ID.
    pub outputs: SymbolTable<OutputId, Output>,

    /// Backend configurations, keyed by backend name.
    pub backends: HashMap<String, BackendConfig>,

    /// Steps in execution order.
    ///
    /// Pre-computed topological order based on sections.
    pub execution_plan: Vec<Step>,

    /// Post-ceremony duties, in declaration order.
    pub after: Vec<PostCeremonyDuty>,

    /// Digest of the ceremony YAML this ceremony was resolved from. Covers
    /// the template only: run-time inputs are merged into the fields above.
    pub source_digest: crate::Sha256Digest,
}

/// A resolved role.
#[derive(Debug, Clone)]
pub struct Role {
    /// Role identifier.
    pub id: RoleId,

    /// Human-readable name (derived or explicit).
    pub name: String,

    /// Role type: the prefix before `__` (or the whole ID if no `__`).
    ///
    /// E.g. `"witness__1"` → `"witness"`, `"operator"` → `"operator"`.
    pub role_type: String,

    /// The person assigned to this role slot, if any.
    pub person: Option<String>,
}

/// A resolved act (for script display).
#[derive(Debug, Clone)]
pub struct Act {
    /// Act identifier.
    pub id: ActId,

    /// Human-readable name.
    pub name: Option<String>,

    /// Preamble text displayed at the start of the act.
    pub description: Option<String>,
}

/// A resolved section.
#[derive(Debug, Clone)]
pub struct Section {
    /// Section identifier.
    pub id: SectionId,

    /// Reference to the act this section belongs to.
    pub act: Option<ActId>,

    /// Human-readable name.
    pub name: Option<String>,

    /// Section description.
    pub description: Option<String>,

    /// Default role for steps in this section.
    pub default_role: Option<RoleId>,
}

/// A resolved step, ready for execution.
#[derive(Debug, Clone)]
pub struct Step {
    /// Step identifier.
    pub id: StepId,

    /// Display label for this step (e.g., `"1.1"`, `"2.3"`).
    ///
    /// Uses hierarchical numbering: `act.step_within_act`.
    /// When there's only one act, just the step number (e.g., `"1"`, `"2"`).
    pub step_label: String,

    /// Section this step belongs to.
    pub section: SectionId,

    /// Action to perform.
    pub action: ActionType,

    /// Backend to use for this step (if action requires one).
    ///
    /// References a backend declared in the ceremony's backends section.
    pub backend: Option<String>,

    /// Role that performs this step (resolved from step or section default).
    pub role: Option<RoleId>,

    /// Human-confirmed preconditions before this step executes.
    pub preconditions: Vec<String>,

    /// Action-specific parameters with expressions parsed (not yet evaluated).
    ///
    /// The runtime evaluates these to `serde_json::Value` before passing to handlers.
    pub with: ExprValue,

    /// Validated input artifact references (for ordering validation).
    pub reads: Vec<ArtifactRef>,

    /// Pre-resolved input references for handlers.
    ///
    /// Handlers can access artifact IDs directly without parsing.
    pub reads_resolved: Option<StepInputs>,

    /// Artifact ID this step produces.
    pub creates: Option<ArtifactId>,

    /// Human-readable description for display (may contain interpolated expressions).
    pub description: Option<ExprValue>,

    /// Skip the default pause after step completion.
    ///
    /// When `true`, the executor auto-advances without waiting for user acknowledgment.
    pub silent: bool,

    /// How the runtime treats a *transient* failure of this step.
    ///
    /// The DSL constrains the retry-by-default; see [`RetryPolicy`]. Absent in
    /// the DSL means [`RetryPolicy::Prompt`].
    pub retry: RetryPolicy,
}

impl Step {
    /// What this step needs of its backend: for each need of its action that
    /// applies to it, the capabilities of which the backend must have one.
    ///
    /// A need tied to an input applies when the step's `reads:` names it, so
    /// the path the author chose decides, as it does at run time.
    pub fn backend_needs(&self) -> impl Iterator<Item = &'static [rite_sdk::Capability]> + '_ {
        let named = self.reads_resolved.as_ref().and_then(StepInputs::as_named);
        self.action
            .spec()
            .needs
            .iter()
            .filter(move |need| {
                need.when_reads
                    .is_none_or(|input| named.is_some_and(|inputs| inputs.contains_key(input)))
            })
            .map(|need| need.any_of)
    }
}

/// How the runtime treats a transient (retriable) failure of a step.
///
/// Rite ceremonies always have a human at the console, so the default is to
/// pause and let the operator decide, rather than burn a fixed retry budget.
/// The DSL field constrains that default rather than enabling it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RetryPolicy {
    /// Pause on a transient error and prompt the operator (Retry / Abort),
    /// unlimited times. The default when the DSL omits `retry:`.
    #[default]
    Prompt,
    /// Never retry: a transient error fails the step immediately. For steps
    /// where repeated attempts are themselves security-relevant.
    Never,
    /// Retry up to this many total attempts, then fail. A hard cap.
    MaxAttempts(u32),
}

/// A resolved parameter with its value.
#[derive(Debug, Clone)]
pub struct Parameter {
    /// Parameter identifier.
    pub id: ParamId,

    /// Declared type.
    pub declared_type: ParameterType,

    /// Resolved value (from CLI/env/prompt or default).
    pub value: serde_json::Value,

    /// Human-readable description.
    pub description: Option<String>,
}

/// What kind of material and its resolved source/identifier.
#[derive(Debug, Clone)]
pub enum MaterialKind {
    /// A file, holding the kind its `type:` declares.
    File {
        /// What the file holds.
        kind: FileKind,
        /// The scheme that wrapped the key, for a `wrapped_key` file, which
        /// always declares one, and for no other.
        scheme: Option<WrapScheme>,
        /// Resolved file source, or `None` if not yet provided.
        source: Option<MaterialSource>,
    },
    /// Physical: optional identifier string for display.
    Physical {
        /// Human-readable identifier (e.g., serial number).
        identifier: Option<String>,
        /// Item count for checklist rendering.
        quantity: Option<u32>,
    },
    /// A key a backend already holds, provisioned before the ceremony.
    BackendKey(HeldKey),
}

/// A key a backend already holds, as the ceremony declares it.
///
/// Nothing is loaded at the start. The first step that reads it asks the
/// backend what names the key, a public key or an AES key's check value, and
/// checks it against what is declared here, so the device need only be
/// present by then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldKey {
    /// The backend that holds the key, by its name in the ceremony.
    pub backend: String,
    /// The reference the backend answers to, such as `piv:9d`.
    pub key_id: KeyId,
    /// The algorithm the key must have.
    pub algorithm: KeyAlgorithm,
    /// What must name the key the backend holds, when the ceremony pins it.
    pub expect_key: Option<KeyIdentity>,
}

impl MaterialKind {
    /// What a step reading this material is given: the file's kind, the
    /// identifier of a physical item as text, or a key a backend holds.
    #[must_use]
    pub fn artifact_kind(&self) -> ArtifactKind {
        match self {
            MaterialKind::File { kind, .. } => ArtifactKind::File(*kind),
            MaterialKind::Physical { .. } => ArtifactKind::File(FileKind::Text),
            MaterialKind::BackendKey(_) => ArtifactKind::BackendKey,
        }
    }

    /// The `type:` a ceremony declares: the file's kind, `physical`, or
    /// `backend_key`.
    #[must_use]
    pub fn type_name(&self) -> &'static str {
        match self {
            MaterialKind::File { kind, .. } => kind.as_str(),
            MaterialKind::Physical { .. } => "physical",
            MaterialKind::BackendKey(_) => "backend_key",
        }
    }
}

/// A credential a backend has, as the ceremony declares it.
///
/// It holds no secret: `source` says where the value comes from when a step
/// needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    /// Credential identifier.
    pub id: CredentialId,
    /// Optional human-readable title for display (falls back to the ID).
    pub title: Option<String>,
    /// Human-readable description.
    pub description: Option<String>,
    /// The backend the credential belongs to, by its name in the ceremony.
    pub backend: String,
    /// What a session opened with it allows.
    pub grants: crate::CredentialGrants,
    /// Which of the device's logins it opens, when the definition says: on a
    /// device with more than one, the user's otherwise.
    pub login: Option<rite_sdk::LoginType>,
    /// Who logs in with it, as the definition names them: a device user, a
    /// key ID. A declaration: the device may know no names.
    pub principal: Option<String>,
    /// Where its value comes from.
    pub source: crate::CredentialSource,
}

impl Credential {
    /// The display name: the title, or the ID.
    #[must_use]
    pub fn display_name(&self) -> &str {
        self.title.as_deref().unwrap_or(self.id.as_str())
    }

    /// The login it opens: the one written, or the user's.
    #[must_use]
    pub fn login_type(&self) -> rite_sdk::LoginType {
        self.login.unwrap_or_default()
    }

    /// Whether Rite logs in with it: every source but `out_of_band`.
    #[must_use]
    pub fn rite_logs_in(&self) -> bool {
        self.source != crate::CredentialSource::OutOfBand
    }

    /// Whether it can release a credential stored `protected_by` it: a PIN
    /// its holder types, granting `use_keys`.
    #[must_use]
    pub fn releases_protected(&self) -> bool {
        self.grants.contains(crate::CredentialGrant::UseKeys)
            && self.source == crate::CredentialSource::Entered
    }

    /// Whether a session it opens allows more than using keys, or logs in as
    /// the security officer: a session to end once its work is done.
    #[must_use]
    pub fn grants_beyond_use(&self) -> bool {
        self.login_type() == rite_sdk::LoginType::SecurityOfficer
            || !self.grants.within(&[crate::CredentialGrant::UseKeys])
    }

    /// The credential that releases this one, when its source is protected.
    #[must_use]
    pub fn protected_by(&self) -> Option<&CredentialId> {
        match &self.source {
            crate::CredentialSource::ProtectedBy(by) => Some(by),
            _ => None,
        }
    }
}

/// `credential of token granting [use_keys], entered`.
impl std::fmt::Display for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "credential of {} granting {}, {}",
            self.backend, self.grants, self.source
        )
    }
}

/// A resolved material with its source.
#[derive(Debug, Clone)]
pub struct Material {
    /// Material identifier.
    pub id: MaterialId,

    /// What kind of material and its resolved source/identifier.
    pub kind: MaterialKind,

    /// Optional human-readable title for display (falls back to material ID).
    pub title: Option<String>,

    /// Human-readable description.
    pub description: Option<String>,
}

impl Material {
    /// Get the display name for this material (title or ID).
    pub fn display_name(&self) -> &str {
        self.title.as_deref().unwrap_or(self.id.as_str())
    }

    /// Whether this material is a file.
    pub fn is_file(&self) -> bool {
        matches!(self.kind, MaterialKind::File { .. })
    }

    /// Whether this is a physical material.
    pub fn is_physical(&self) -> bool {
        matches!(self.kind, MaterialKind::Physical { .. })
    }
}

/// A resolved post-ceremony duty.
#[derive(Debug, Clone)]
pub struct PostCeremonyDuty {
    /// Duty identifier (the dict key in the YAML `after:` block).
    pub id: String,

    /// Type of duty.
    pub kind: DutyType,

    /// Role responsible for this duty (resolved from plain role ID string).
    pub role: Option<RoleId>,

    /// Description of this duty (overrides built-in prose for the type).
    pub description: Option<String>,

    /// Checklist sub-items.
    pub items: Vec<String>,

    /// For distribute_* types: who receives.
    pub recipient: Option<String>,

    /// For storage/archive types: where.
    pub location: Option<String>,
}

/// A resolved output declaration.
#[derive(Debug, Clone)]
pub struct Output {
    /// Output identifier.
    pub id: OutputId,

    /// The kind of file the output is, as the ceremony declares it.
    pub kind: FileKind,

    /// Human-readable description.
    pub description: Option<String>,
}

/// Reference to an artifact (either a material or a produced artifact).
#[derive(Debug, Clone)]
pub enum ArtifactRef {
    /// References a pre-loaded material.
    Material {
        /// Material ID.
        id: MaterialId,
        /// Optional property accessor (e.g., `"public"` from a keypair).
        property: Option<String>,
    },

    /// References an artifact produced by an earlier step.
    Produced {
        /// Artifact ID.
        id: ArtifactId,
        /// Optional property accessor.
        property: Option<String>,
    },

    /// References a credential a backend has. It holds no value: the step
    /// reads its declaration.
    Credential {
        /// Credential ID.
        id: CredentialId,
    },
}

impl ArtifactRef {
    /// Get a display name for this reference.
    pub fn display_name(&self) -> String {
        match self {
            ArtifactRef::Material { id, property: None } => id.to_string(),
            ArtifactRef::Material {
                id,
                property: Some(p),
            } => format!("{id}.{p}"),
            ArtifactRef::Produced { id, property: None } => id.to_string(),
            ArtifactRef::Produced {
                id,
                property: Some(p),
            } => format!("{id}.{p}"),
            ArtifactRef::Credential { id } => id.to_string(),
        }
    }

    /// Get the artifact ID from this reference. A credential is no artifact:
    /// its ID names nothing in the artifact store.
    pub fn artifact_id(&self) -> ArtifactId {
        match self {
            ArtifactRef::Material { id, .. } => ArtifactId::new(id.as_str()),
            ArtifactRef::Produced { id, .. } => id.clone(),
            ArtifactRef::Credential { id } => ArtifactId::new(id.as_str()),
        }
    }

    /// Get the property accessor from this reference (if any).
    pub fn property(&self) -> Option<&str> {
        match self {
            ArtifactRef::Material { property, .. } | ArtifactRef::Produced { property, .. } => {
                property.as_deref()
            }
            ArtifactRef::Credential { .. } => None,
        }
    }
}

/// Pre-resolved input references for a step.
///
/// At resolution time, the resolver parses `${artifact.name}` strings and determines
/// whether they reference materials or produced artifacts. This eliminates runtime
/// string parsing in handlers.
#[derive(Debug, Clone)]
pub enum StepInputs {
    /// Single artifact reference (e.g., `reads: "${artifact.keypair}"`)
    Single(ArtifactRef),
    /// Named artifact references (e.g., `reads: { key_to_wrap: "...", wrapping_key: "..." }`)
    Named(HashMap<String, NamedInput>),
}

/// The value under one key of a `reads:` map: one reference, or a list of
/// them for an action that takes as many as the ceremony gives it.
///
/// Which shape a key takes is the action's contract, and the resolver
/// checks it, so a handler asks for the shape it expects and treats the
/// other as absent.
#[derive(Debug, Clone)]
pub enum NamedInput {
    /// `key: "${artifact.x}"`
    One(ArtifactRef),
    /// `key: ["${artifact.x}", "${artifact.y}"]`, in the order written.
    Many(Vec<ArtifactRef>),
}

impl NamedInput {
    /// Every reference under the key, one or many.
    pub fn refs(&self) -> &[ArtifactRef] {
        match self {
            NamedInput::One(r) => std::slice::from_ref(r),
            NamedInput::Many(refs) => refs,
        }
    }
}

impl StepInputs {
    /// Get a single input reference (returns `None` if this is `Named`).
    pub fn as_single(&self) -> Option<&ArtifactRef> {
        match self {
            StepInputs::Single(r) => Some(r),
            StepInputs::Named(_) => None,
        }
    }

    /// Get named input references (returns `None` if this is `Single`).
    pub fn as_named(&self) -> Option<&HashMap<String, NamedInput>> {
        match self {
            StepInputs::Single(_) => None,
            StepInputs::Named(m) => Some(m),
        }
    }

    /// Get a named input by key, when it holds one reference.
    pub fn get(&self, key: &str) -> Option<&ArtifactRef> {
        match self.as_named()?.get(key)? {
            NamedInput::One(r) => Some(r),
            NamedInput::Many(_) => None,
        }
    }

    /// Get a named input by key, when it holds a list.
    pub fn get_many(&self, key: &str) -> Option<&[ArtifactRef]> {
        match self.as_named()?.get(key)? {
            NamedInput::One(_) => None,
            NamedInput::Many(refs) => Some(refs),
        }
    }
}
