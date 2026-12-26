//! Execution runtime for Rite ceremonies.
//!
//! `rite-runtime` defines the protocol that frontends use to drive a
//! ceremony to completion, the executor that walks the ceremony plan,
//! and the supporting machinery for transcripts and action handlers.
//!
//! # Key types
//!
//! - [`Executor`], channel-driven engine that walks a ceremony plan.
//! - [`Action`] / [`ActionRegistry`], the handler trait and registry.
//! - [`BackendRegistry`] / [`BackendFactory`], lazy backend store.
//! - [`Reporter`], action-facing handle for facts, signals, and prompts.
//! - [`TranscriptSink`], durable JSONL audit log with hash chaining.
//! - [`terminal`], escaping of untrusted text before it reaches a terminal.
//!
//! # Stability
//!
//! Internal crate. This is an implementation detail of the `rite` CLI, with no
//! stable API and no semver guarantees across releases. Build against the
//! public `rite-sdk`, `rite-model`, or `rite-resolver` crates instead.

#![warn(missing_docs)]

mod actions;
mod artifact_resolver;
mod backend;
mod clock;
mod display;
mod entropy;
mod executor;
mod expressions;
mod os_random;
mod output_config;
mod protocol;
mod reporter;
mod runner;
mod state;
mod step_info;
mod system_info;
pub mod terminal;
pub mod test_support;
mod transcript;
mod transcript_sink;

// Execution
pub use executor::{ExecutionError, file_material, write_new_file};

// Actions
pub use actions::{ArtifactValue, Share, ShareSet};

// Backend registry (traits live in `rite-sdk`, not here)
pub use backend::{BackendFactory, BackendRegistry};

pub use clock::{Clock, SystemClock};

// Channel vocabulary for the runtime ↔ frontend boundary.
// Persisted transcript types (`StepFact`, `Prompt`, `ResponseRecord`, …)
// live in `rite_model::transcript` and are not re-exported here.
pub use protocol::{
    ExecEvent, Icon, MaterialOverview, MaterialOverviewKind, PromptId, Response, UiCommand,
    UiSignal,
};

// Structured machine/build/environment facts carried by UI signals.
pub use system_info::{
    BackendVersion, BuildInfo, Container, Counters, DefaultRoute, Disk, Environment, FeatureCheck,
    FeatureStatus, Hardening, HostInfo, InterfaceKind, NetworkInterface, NetworkProbe,
    NetworkSnapshot, OsIdentity, Platform, Radio, RiteLive, RunHost, StartupSnapshot, SystemInfo,
    Virtualization,
};

// Shared formatter for live frontends.
pub use display::{fact_summary, signal_summary, truncate_for_display};

// Entropy source: the single auditable source of ceremony randomness, plus
// the pure `rite-kdf/v1` derivation used by both the draw path and `rite verify`.
pub use entropy::{
    CeremonyRandom, DERIVATION_V1, Draw, MAX_DRAW_LEN, build_path, derive_value, fold_seed,
    initial_seed, path_draws,
};

// Reporter: action-facing handle for facts, signals, and prompts.
pub use reporter::{Reporter, ReporterError};

// Executor and its action trait.
pub use runner::{
    Action, ActionError, ActionRegistry, ExecutionSummary, Executor, PRODUCER, PlannedStep,
    StepUnsupportedParam, parse_params,
};

// Transcript sink, the durable consumer of `StepFact`s.
pub use transcript_sink::{
    EntropyVerified, InMemorySink, JsonlFileSink, LoadedTranscript, TimedFact,
    TranscriptFingerprint, TranscriptSink, TranscriptVerified, UnknownFact, VerifyError,
    WithheldLine, disclose_transcript, read_verified_transcript, verify_entropy, verify_jsonl,
    verify_transcript as verify_step_fact_transcript,
};

// State (needed by `Action` implementors in downstream crates).
pub use state::{ExecutionState, HandlerContext, StepResult};
pub use step_info::StepInfo;

// Output / fingerprint helpers.
pub use output_config::OutputConfig;
pub use transcript::{compute_file_fingerprint, compute_fingerprint};

// Expression evaluation (used by action implementors).
pub use expressions::{
    evaluate, evaluate_expr_value, evaluate_expr_value_to_string, value_to_json,
};

// Artifact resolution (used by action implementors).
pub use artifact_resolver::{
    BackendKeyMeta, resolve_artifact_bytes, resolve_backend_key, resolve_share,
};
