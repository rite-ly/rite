//! Core domain model and IR for the Rite ceremony DSL.
//!
//! `rite-model` defines the Intermediate Representation (IR): the fully resolved
//! ceremony data consumed by the executor. The YAML schema (parser input) lives in
//! `rite-resolver`; this crate contains only the runtime-facing types.
//!
//! # Module structure
//!
//! - [`ir`]: IR types: [`Ceremony`], [`Step`], [`Role`], etc. and typed ID newtypes
//! - [`expression`]: Expression parsing for `${artifact.name | sha256 | hex}` syntax
//! - [`transcript`]: Persisted transcript schema (`StepFact` + friends)
//! - [`safe_path`]: Confine untrusted, ceremony-derived names/paths to a directory
//! - `types` (private): Shared semantic enums: [`ActionType`], [`DutyType`], etc.
//!
//! # `BackendConfig` and `Provider`
//!
//! Re-exported from `rite-sdk` for convenience. The canonical definition lives there.

#![warn(missing_docs)]

pub mod bip39;
pub mod bundle;
mod canonical;
pub mod commitment;
mod credential;
pub mod display;
mod event_time;
pub mod expression;
pub mod ir;
pub mod network;

mod material;
pub mod paper32;
pub mod params;
pub mod platform;
pub mod safe_path;
#[cfg(test)]
mod schema;
pub mod transcript;
mod types;
pub mod validate;

pub use rite_sdk::{
    AccessAxis, AccessPolicy, AccessWhen, BackendConfig, KeyAlgorithm, KeyFingerprint, KeyId,
    Provider,
};

pub use canonical::{CanonicalJsonError, canonical_json, check_numbers};
pub use credential::{
    CredentialGrant, CredentialGrants, CredentialSource, can_grant, ends_sessions, enforces_access,
    enforces_grants, has_login_types, one_login_at_a_time, supports_credential,
};
pub use event_time::{EventTime, EventTimeFormatError, EventTimeRangeError};
pub use material::MaterialSource;
pub use rite_sdk::{DigestFormatError, Sha256Digest};

pub use safe_path::{
    PathSafetyError, check_links, confine, is_safe_component, safe_join, validate_component,
};

pub use types::{
    Accepts, ActionSpec, ActionType, ArtifactKind, BackendNeed, BackendUsage, CertProfile,
    DutyType, FileKind, KeyUse, ListInput, Metadata, ParameterType, ReadInput, ReadsContract,
    SharingScheme, UnknownCertProfile, UnknownSharingScheme, View, derive_role_name,
    derive_step_name, role_type, share_index,
};

pub use ir::{
    Act, ActId, ArtifactId, ArtifactRef, Ceremony, Credential, CredentialId, HeldKey,
    IDENTIFIER_PATTERN, InvalidId, Material, MaterialId, MaterialKind, NamedInput, Output,
    OutputId, ParamId, Parameter, PostCeremonyDuty, RetryPolicy, Role, RoleId, Section, SectionId,
    Step, StepId, StepInputs, SymbolTable, is_identifier,
};

pub use display::{Layout, RevealFormat, TypedRow, TypedValue, UnknownRevealFormat};
pub use params::{ReadbackDigest, ReadbackFormat};
pub use transcript::{
    AttestationAnchor, AttestedClaimsRecord, CERT_SERIAL_PURPOSE, ErrorClass, ErrorRecord,
    FACT_TYPES, FACT_VOCABULARY, Format, Level, PLACEHOLDER_LIMIT, Prompt, RequirementRecord,
    ResponseRecord, Shown, StepFact, StepOutcome, TRANSCRIPT_FORMAT, TRANSCRIPT_SCHEMA,
    TranscriptHeader, ValidatorSpec, compile_pattern,
};
