//! Channel-driven ceremony executor built around the protocol vocabulary.
//!
//! Frontends (TUI, console, headless) interact with the executor
//! exclusively through [`UiCommand`] and [`ExecEvent`]; the transcript is
//! recorded inline as facts are emitted.
//!
//! # Architecture
//!
//! ```text
//!         ┌──────────────────────────┐
//!         │      Frontend thread     │
//!         │  (TUI / console / etc.)  │
//!         └──────────────────────────┘
//!           ▲                   │
//!  ExecEvent│                   │UiCommand
//!           │                   ▼
//!         ┌──────────────────────────┐
//!         │      Executor thread     │
//!         │  ┌────────────────────┐  │
//!         │  │      Reporter      │──┼─→ TranscriptSink (inline)
//!         │  └────────────────────┘  │
//!         │      ▲                   │
//!         │      │ reporter.fact()   │
//!         │  ┌────────────────────┐  │
//!         │  │   Action handlers  │  │
//!         │  └────────────────────┘  │
//!         └──────────────────────────┘
//! ```
//!
//! The executor owns the [`TranscriptSink`] for the duration of the run and
//! finalizes it before returning. Action handlers receive a `&mut Reporter`
//! and emit transcript-worthy facts through it.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crossbeam_channel::{Receiver, Sender};
use rite_model::{
    ActId, ActionType, ArtifactId, Ceremony, EventTime, FileKind, HeldKey, Level, MaterialId,
    MaterialKind, MaterialSource, OutputId, ParamId, RoleId, Step, TranscriptHeader,
};
use rite_sdk::{
    Backend, BackendError, KeyAlgorithm, KeyIdentity, Provider, PublicKeyDer, Retriability,
};
use thiserror::Error;

use crate::actions::ArtifactValue;
use crate::backend::BackendRegistry;
use crate::clock::{Clock, SystemClock};
use crate::entropy::DERIVATION_V1;
use crate::executor::{
    ExecutionError, load_material_artifact, step_info_from, write_artifact_to_disk,
};
use crate::expressions;
use crate::output_config::OutputConfig;
use crate::protocol::{ExecEvent, MaterialOverview, Response, UiCommand, UiSignal};
use crate::reporter::{Reporter, ReporterError};
use crate::state::{ExecutionState, HandlerContext, StepResult};
use crate::step_info::StepInfo;
use crate::system_info::{RunHost, StartupSnapshot};
use crate::transcript_sink::{TranscriptFingerprint, TranscriptSink};
use rite_model::network::NetworkMoment;
use rite_model::validate::Values;
use rite_model::{
    ArtifactRef, ErrorClass, ErrorRecord, Prompt, RetryPolicy, StepFact, StepOutcome,
};

/// Gather the machine entropy `m` that seeds the ceremony entropy source.
///
/// Sourced directly from the host OS RNG, independent of any
/// ceremony backend, so a device the ceremony later challenges cannot
/// influence its own challenge nonce. A dry run instead returns a fixed,
/// clearly-labelled sentinel so a re-derived value can never be mistaken for
/// one produced under real entropy.
fn gather_machine_entropy(dry_run: bool) -> Result<([u8; 32], String), ExecutionError> {
    if dry_run {
        let mut m = [0u8; 32];
        for (slot, byte) in m.iter_mut().zip(b"rite-dry-run-not-real-entropy") {
            *slot = *byte;
        }
        return Ok((m, "dry-run".to_string()));
    }
    let m =
        crate::os_random::os_random().map_err(|e| ExecutionError::EntropyError(e.to_string()))?;
    Ok((m, "os".to_string()))
}

/// Name and version of the program writing transcripts, as the header
/// records it.
pub const PRODUCER: &str = concat!("rite ", env!("CARGO_PKG_VERSION"));

/// A fresh run identifier: 16 bytes from the OS RNG, as lowercase hex.
fn new_run_id() -> Result<String, ExecutionError> {
    let id: [u8; 16] =
        crate::os_random::os_random().map_err(|e| ExecutionError::EntropyError(e.to_string()))?;
    Ok(base16ct::lower::encode_string(&id))
}

/// Errors that may surface from an [`Action`] handler.
#[derive(Debug, Error)]
pub enum ActionError {
    /// Operator requested abort. Propagated from [`Reporter::check_abort`]
    /// or [`Reporter::prompt`].
    #[error("ceremony aborted by operator")]
    Aborted,
    /// Frontend channel disconnected. The executor unwinds to a failure.
    #[error("frontend channel disconnected")]
    Disconnected,
    /// Transcript sink failed to persist a fact.
    #[error("transcript write failed: {0}")]
    Transcript(std::io::Error),
    /// Underlying backend returned an error.
    #[error("backend error: {0}")]
    Backend(#[from] BackendError),
    /// Catch-all for handler-specific failures.
    #[error("{0}")]
    Failed(String),
}

impl From<ReporterError> for ActionError {
    fn from(value: ReporterError) -> Self {
        match value {
            ReporterError::Aborted => ActionError::Aborted,
            ReporterError::Disconnected => ActionError::Disconnected,
            ReporterError::Transcript(e) => ActionError::Transcript(e),
            ReporterError::Clock(_)
            | ReporterError::NoCurrentStep(_)
            | ReporterError::DuplicateDraw { .. }
            | ReporterError::Unseeded
            | ReporterError::DrawTooLong { .. } => ActionError::Failed(value.to_string()),
        }
    }
}

impl ActionError {
    /// Classify whether the step that failed with this error may be retried.
    ///
    /// Delegates to [`BackendError::retriability`] for [`ActionError::Backend`];
    /// every other handler-level error is [`Retriability::Fatal`]. `Failed`
    /// covers procedural failures (a `check_value` mismatch must never be
    /// re-run, that would be tampering) as well as integrity and configuration
    /// errors, all of which are non-retriable. `Aborted` is an operator decision
    /// handled on the abort path and is never auto-retried, so it is classified
    /// fatal here as a safe default.
    #[must_use]
    pub fn retriability(&self) -> Retriability {
        match self {
            ActionError::Backend(e) => e.retriability(),
            ActionError::Aborted
            | ActionError::Disconnected
            | ActionError::Transcript(_)
            | ActionError::Failed(_) => Retriability::Fatal,
        }
    }
}

/// Deserialize the per-step parameter blob into a typed handler-specific struct.
///
/// Wraps `serde_json::from_value` and converts the error into
/// [`ActionError::Failed`] with a consistent "invalid params: …" wording.
///
/// # Errors
///
/// Returns [`ActionError::Failed`] if `params` cannot be deserialized into `P`.
pub fn parse_params<P: serde::de::DeserializeOwned>(
    params: &serde_json::Value,
) -> Result<P, ActionError> {
    serde_json::from_value(params.clone())
        .map_err(|e| ActionError::Failed(format!("invalid params: {e}")))
}

impl From<ReporterError> for ExecutionError {
    fn from(value: ReporterError) -> Self {
        match value {
            ReporterError::Aborted => ExecutionError::Aborted,
            ReporterError::Disconnected => {
                ExecutionError::TranscriptError("frontend channel disconnected".to_string())
            }
            ReporterError::Transcript(e) => ExecutionError::TranscriptError(e.to_string()),
            ReporterError::Clock(_) | ReporterError::NoCurrentStep(_) => {
                ExecutionError::TranscriptError(value.to_string())
            }
            ReporterError::DuplicateDraw { .. }
            | ReporterError::Unseeded
            | ReporterError::DrawTooLong { .. } => ExecutionError::EntropyError(value.to_string()),
        }
    }
}

/// Action trait, every ceremony step handler implements this.
///
/// Handlers emit facts and prompts through [`Reporter`] and return a
/// [`StepResult`]. Transcript evidence is whatever facts the handler
/// emits via [`Reporter::fact`] during execution; there is no separate
/// evidence struct.
pub trait Action: Send + Sync {
    /// The action this handler implements, as the DSL names it.
    fn action_type(&self) -> ActionType;

    /// Fill in per-step parameter defaults. The executor calls this on a
    /// block the action's schema accepted, so `params` is an object.
    fn apply_defaults(&self, _params: &mut serde_json::Value, _step: &StepInfo) {}

    /// Report values in a step's `with:` block that *this build* cannot carry
    /// out, without executing the step.
    ///
    /// Only build-relative findings belong here. Whether a value is one the
    /// action accepts at all is settled by the action's schema, which the
    /// resolver checks, so that an editor linking no backend reports it too.
    /// What is left for a handler is the question only a linked binary can
    /// answer: whether the feature, backend or library that would carry the
    /// value out is present.
    ///
    /// `params` holds the literal part of the block, as produced by
    /// [`literal_expr_value`](rite_model::expression::literal_expr_value): a
    /// field whose value is an unevaluated expression is absent, because its
    /// value belongs to run time. Never report a field as missing.
    ///
    /// `step` says where the step runs and what keys it reads.
    fn unsupported_params(
        &self,
        _params: &serde_json::Value,
        _step: &PlannedStep<'_>,
    ) -> Vec<String> {
        Vec::new()
    }

    /// Execute the action.
    ///
    /// # Errors
    ///
    /// Returns [`ActionError`] when the handler cannot complete, when the
    /// operator aborts, or when the frontend disappears.
    fn execute(
        &self,
        step: &StepInfo,
        ctx: &HandlerContext,
        params: &serde_json::Value,
        reporter: &mut Reporter<'_>,
        backend: Option<&mut dyn Backend>,
    ) -> Result<StepResult, ActionError>;
}

/// A `with:` value this build cannot carry out, and the step holding it.
///
/// The same distinction [`ActionRegistry::unsupported_actions`] rests on: a
/// definition is validated on one machine and executed on another, so a
/// finding that depends on the running binary must not condemn the document.
/// `rite check` warns; `rite run` refuses, because that process is the one
/// that would have to do the work.
#[derive(Debug, Clone)]
pub struct StepUnsupportedParam {
    /// The step whose `with:` block holds the value.
    pub step: rite_model::StepId,
    /// What this build cannot do, phrased for the ceremony author.
    pub message: String,
}

/// Registry mapping action types to their handlers.
#[derive(Default)]
pub struct ActionRegistry {
    actions: HashMap<ActionType, Arc<dyn Action>>,
}

impl ActionRegistry {
    /// Create an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register an action handler.
    pub fn register(&mut self, action: Arc<dyn Action>) {
        let action_type = action.action_type();
        self.actions.insert(action_type, action);
    }

    /// Look up the handler for an action type.
    #[must_use]
    pub fn get(&self, action: &ActionType) -> Option<&Arc<dyn Action>> {
        self.actions.get(action)
    }

    /// Iterate over registered action types.
    pub fn action_types(&self) -> impl Iterator<Item = &ActionType> {
        self.actions.keys()
    }

    /// Return action types used in the execution plan that have no
    /// registered handler. Results are deduplicated and returned in
    /// first-occurrence order.
    #[must_use]
    pub fn unsupported_actions(&self, steps: &[rite_model::Step]) -> Vec<ActionType> {
        let mut seen = std::collections::HashSet::new();
        let mut result = Vec::new();
        for step in steps {
            if !self.actions.contains_key(&step.action) && seen.insert(step.action) {
                result.push(step.action);
            }
        }
        result
    }

    /// Ask each step's handler what this build cannot carry out.
    ///
    /// Handlers see the literal part of the block with defaults applied, the
    /// same order the executor uses. A step whose action has no handler in
    /// this build is skipped: [`unsupported_actions`](Self::unsupported_actions)
    /// already reports it, and there is nobody to ask. A step whose whole
    /// `with:` block is an expression is skipped too, since none of it is
    /// known yet.
    ///
    /// A dry run carries every step out on the mock, so there the limits are
    /// the mock's, whatever the ceremony declares.
    #[must_use]
    pub fn unsupported_step_params(
        &self,
        ceremony: &Ceremony,
        dry_run: bool,
    ) -> Vec<StepUnsupportedParam> {
        let algorithms = planned_algorithms(ceremony);
        let mut found = Vec::new();
        for step in &ceremony.execution_plan {
            let Some(handler) = self.actions.get(&step.action) else {
                continue;
            };
            let Some(mut params) = rite_model::expression::literal_expr_value(&step.with) else {
                continue;
            };
            let step_info = crate::executor::step_info_from(step);
            handler.apply_defaults(&mut params, &step_info);
            let provider = if dry_run {
                Some(Provider::Mock)
            } else {
                step.backend
                    .as_ref()
                    .and_then(|name| ceremony.backends.get(name.as_str()))
                    .map(|config| config.provider)
            };
            found.extend(
                handler
                    .unsupported_params(
                        &params,
                        &PlannedStep {
                            info: &step_info,
                            provider,
                            algorithms: &algorithms,
                        },
                    )
                    .into_iter()
                    .map(|message| StepUnsupportedParam {
                        step: step.id.clone(),
                        message,
                    }),
            );
        }
        found
    }
}

/// A step as the plan describes it, before anything runs.
#[derive(Debug, Clone, Copy)]
pub struct PlannedStep<'a> {
    info: &'a StepInfo,
    provider: Option<Provider>,
    algorithms: &'a HashMap<ArtifactId, KeyAlgorithm>,
}

impl<'a> PlannedStep<'a> {
    /// A step that runs on `provider`, in a plan whose keys have `algorithms`.
    #[must_use]
    pub fn new(
        info: &'a StepInfo,
        provider: Option<Provider>,
        algorithms: &'a HashMap<ArtifactId, KeyAlgorithm>,
    ) -> Self {
        Self {
            info,
            provider,
            algorithms,
        }
    }

    /// What the step's backend runs on: a library this build links limits
    /// only the steps that library carries out.
    #[must_use]
    pub fn provider(&self) -> Option<Provider> {
        self.provider
    }

    /// The algorithm of the key the step reads as `input`, when the plan says
    /// it. A key in a file has none here.
    #[must_use]
    pub fn key_algorithm(&self, input: &str) -> Option<KeyAlgorithm> {
        let key = self.info.named_input(input)?;
        self.algorithms.get(&key.artifact_id()).copied()
    }
}

/// The algorithm of each key the plan names one for: held by a backend, made
/// by a step, or the public half exported of either.
fn planned_algorithms(ceremony: &Ceremony) -> HashMap<ArtifactId, KeyAlgorithm> {
    let mut algorithms: HashMap<ArtifactId, KeyAlgorithm> = ceremony
        .materials
        .iter()
        .filter_map(|(id, material)| match &material.kind {
            MaterialKind::BackendKey(key) => Some((ArtifactId::new(id.as_str()), key.algorithm)),
            _ => None,
        })
        .collect();
    for step in &ceremony.execution_plan {
        let Some(created) = &step.creates else {
            continue;
        };
        let algorithm = match step.action {
            ActionType::GenerateKey | ActionType::ImportKey | ActionType::UnwrapKey => step
                .with
                .get("algorithm")
                .and_then(|value| value.as_literal_string())
                .and_then(|name| name.parse().ok()),
            ActionType::ExportPublic => step
                .reads
                .first()
                .and_then(|key| algorithms.get(&key.artifact_id()).copied()),
            _ => None,
        };
        algorithms.extend(algorithm.map(|algorithm| (created.clone(), algorithm)));
    }
    algorithms
}

/// Summary returned by [`Executor::run`] on a successful completion.
#[derive(Debug)]
pub struct ExecutionSummary {
    /// Ceremony name from the DSL.
    pub ceremony_name: String,
    /// Number of steps that completed successfully.
    pub steps_completed: usize,
    /// Final transcript fingerprint.
    pub transcript_fingerprint: TranscriptFingerprint,
}

/// Channel-driven executor. One per ceremony run.
pub struct Executor {
    ceremony: Ceremony,
    registry: ActionRegistry,
    backend_registry: BackendRegistry,
    output_config: OutputConfig,
    dry_run: bool,
    startup: StartupSnapshot,
    host: RunHost,
    clock: Arc<dyn Clock>,
    rehearsal_anchors: Vec<rite_sdk::CertificateDer>,
}

impl Executor {
    /// Build an executor for a single ceremony run.
    ///
    /// `startup` carries the system identity and device environment the CLI
    /// gathered at launch; the executor echoes them to the frontend as UI
    /// signals at ceremony start and does not otherwise inspect them.
    /// `host` is what the run records about the machine: the platform once,
    /// the network at the opening and the closing.
    #[must_use]
    pub fn new(
        ceremony: Ceremony,
        registry: ActionRegistry,
        backend_registry: BackendRegistry,
        output_config: OutputConfig,
        dry_run: bool,
        startup: StartupSnapshot,
        host: RunHost,
    ) -> Self {
        Self {
            ceremony,
            registry,
            backend_registry,
            output_config,
            dry_run,
            startup,
            host,
            clock: Arc::new(SystemClock),
            rehearsal_anchors: Vec::new(),
        }
    }

    /// Override the run clock. The default is [`SystemClock`]; tests inject a
    /// fixed or stepping clock to make recorded event times deterministic.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// The roots the substituted backends of a dry run attest under, for the
    /// steps that check attestations. Ignored outside a dry run, so a real
    /// run never trusts them.
    #[must_use]
    pub fn with_rehearsal_anchors(mut self, anchors: Vec<rite_sdk::CertificateDer>) -> Self {
        self.rehearsal_anchors = anchors;
        self
    }

    /// Drive the ceremony to completion.
    ///
    /// Blocking. Intended to be invoked on a dedicated executor thread
    /// spawned by the frontend. The `transcript_sink` is finalized before
    /// this function returns, and its fingerprint is included in the
    /// returned summary.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError`] for any condition that prevents the
    /// ceremony from completing, validation failures, missing actions,
    /// abort, backend errors, or transcript I/O failures.
    pub fn run(
        self,
        cmd_rx: &Receiver<UiCommand>,
        event_tx: &Sender<ExecEvent>,
        mut transcript_sink: Box<dyn TranscriptSink>,
    ) -> Result<ExecutionSummary, ExecutionError> {
        validate_parameters(&self.ceremony)?;

        // The header goes first: it says what the file is before any fact.
        let header = TranscriptHeader::new(PRODUCER, &new_run_id()?, self.dry_run);
        transcript_sink
            .begin(&header)
            .map_err(|e| ExecutionError::TranscriptError(e.to_string()))?;

        let resolved_params: HashMap<ParamId, serde_json::Value> = self
            .ceremony
            .parameters
            .iter()
            .map(|(id, p)| (id.clone(), p.value.clone()))
            .collect();

        let roles: HashMap<RoleId, String> = self
            .ceremony
            .roles
            .iter()
            .map(|(id, r)| (id.clone(), r.name.clone()))
            .collect();

        let materials_map: HashMap<MaterialId, String> = self
            .ceremony
            .materials
            .iter()
            .map(|(id, m)| (id.clone(), m.display_name().to_string()))
            .collect();

        let ceremony_name = self.ceremony.metadata.name.clone();
        // Keep a clock handle for the terminal facts below: `execute_inner`
        // consumes `self`, so the reporter and the runner share this clone.
        let clock = Arc::clone(&self.clock);
        let network = Arc::clone(&self.host.network);
        let mut reporter = Reporter::new(
            event_tx,
            cmd_rx,
            transcript_sink.as_mut(),
            Arc::clone(&clock),
        );

        let mut opened = false;
        let outcome = self.execute_inner(
            &mut reporter,
            &mut opened,
            resolved_params,
            roles,
            materials_map,
        );

        // Record the closing measurement before the terminal fact, even on
        // failure or abort. Runs that end before the opening measurement have
        // no closing measurement.
        let mut closing_recorded = Ok(());
        if opened {
            let closing = StepFact::NetworkStateRecorded {
                moment: NetworkMoment::Closing,
                network: network.snapshot().recorded(),
            };
            match record_now(&*clock, &mut *transcript_sink, &closing) {
                Ok(at) => {
                    let _ = event_tx.send(ExecEvent::Fact { at, fact: closing });
                }
                Err(e) => closing_recorded = Err(e),
            }
        }

        // Record the terminal fact first so it ends up on disk. Then
        // finalize the sink (which only returns the chain head, no
        // sidecar is written) and forward both the fact and the
        // fingerprint to the UI.
        match outcome {
            Ok(counts) => {
                closing_recorded.map_err(|e| ExecutionError::TranscriptError(e.to_string()))?;
                let completed = StepFact::CeremonyCompleted {};
                let at = record_now(&*clock, &mut *transcript_sink, &completed)
                    .map_err(|e| ExecutionError::TranscriptError(e.to_string()))?;
                let _ = event_tx.send(ExecEvent::Fact {
                    at,
                    fact: completed,
                });
                let fingerprint = transcript_sink
                    .finalize()
                    .map_err(|e| ExecutionError::TranscriptError(e.to_string()))?;
                let _ = event_tx.send(ExecEvent::Finalized {
                    fingerprint: fingerprint.as_str().to_string(),
                });
                Ok(ExecutionSummary {
                    ceremony_name,
                    steps_completed: counts.completed,
                    transcript_fingerprint: fingerprint,
                })
            }
            Err(err) => {
                let record = err.to_error_record();
                let failed = StepFact::CeremonyFailed { error: record };
                // Best effort: the run has already failed. The UI still hears
                // of it when only the write fails; a clock with no usable time
                // leaves no time to show it at.
                if let Ok(at) = clock.now() {
                    let _ = transcript_sink.record(at, failed.default_level(), &failed);
                    let _ = event_tx.send(ExecEvent::Fact { at, fact: failed });
                }
                if let Ok(fingerprint) = transcript_sink.finalize() {
                    let _ = event_tx.send(ExecEvent::Finalized {
                        fingerprint: fingerprint.as_str().to_string(),
                    });
                }
                Err(err)
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    /// Run the ceremony up to its terminal fact, which [`Self::run`] records.
    /// Sets `opened` once the opening network measurement is recorded, so the
    /// caller knows whether a closing one belongs in the transcript.
    fn execute_inner(
        mut self,
        reporter: &mut Reporter<'_>,
        opened: &mut bool,
        resolved_params: HashMap<ParamId, serde_json::Value>,
        roles: HashMap<RoleId, String>,
        materials_map: HashMap<MaterialId, String>,
    ) -> Result<StepCounts, ExecutionError> {
        let dry_run = self.dry_run;

        reporter.fact(StepFact::CeremonyStarted {
            name: self.ceremony.metadata.name.clone(),
            template: self.ceremony.source_digest.clone(),
        })?;
        // Record the platform before entropy setup or ceremony steps, so an
        // early failure still records where the run happened.
        reporter.fact(StepFact::PlatformRecorded {
            platform: self.host.platform.clone(),
        })?;

        // Establish the ceremony entropy source before any step can draw from
        // it. This machine seed is run-metadata (the runner-emitted exception
        // to "facts come from actions"); human contributions, by contrast, are
        // authored `gather_entropy` steps that fold into the ratchet later.
        let (m, source) = gather_machine_entropy(dry_run)?;
        reporter.seed_entropy(&m);
        reporter.fact(StepFact::EntropySeeded {
            m: base16ct::lower::encode_string(&m),
            source,
            derivation: DERIVATION_V1.to_string(),
        })?;

        // The inputs this run was given, one fact each so each can be
        // disclosed on its own. The template digest on `CeremonyStarted`
        // covers none of them.
        for (id, role) in self.ceremony.roles.iter() {
            reporter.fact(StepFact::RoleDeclared {
                role: id.clone(),
                name: role.name.clone(),
            })?;
        }
        for (id, role) in self.ceremony.roles.iter() {
            if let Some(person) = &role.person {
                reporter.fact(StepFact::RoleAssigned {
                    role: id.clone(),
                    person: person.clone(),
                })?;
            }
        }
        for (id, parameter) in self.ceremony.parameters.iter() {
            reporter.fact(StepFact::ParameterBound {
                name: id.clone(),
                value: parameter.value.clone(),
            })?;
        }

        // Pre-ceremony overview: descriptive metadata for the UI's
        // Overview screen. Sent as a UI-only signal, not a transcript
        // fact, because the YAML is the source of truth for these fields
        // and the run record shouldn't duplicate them.
        reporter.signal(UiSignal::CeremonyOverview {
            description: self.ceremony.metadata.description.clone(),
            materials: self
                .ceremony
                .materials
                .iter()
                .map(|(_, m)| MaterialOverview::from_material(m))
                .collect(),
            step_count: self.ceremony.execution_plan.len(),
        })?;

        // Machine identity and device environment for the System tab. Both
        // UI-only: identity that belongs in the transcript is recorded by the
        // `machine_info` action, not fed in here. `Environment` is emitted
        // once today but shaped to be re-emitted by a future live observer.
        reporter.signal(UiSignal::SystemInfo(Box::new(self.startup.system.clone())))?;
        reporter.signal(UiSignal::Environment(self.startup.environment.clone()))?;

        // Ceremony-start gate: let the operator review the overview
        // before any side effect (material loading, first step body). The
        // prompt is emitted with no current step set, so it carries
        // `step: None` through to the frontend.
        if !dry_run {
            reporter.prompt(&Prompt::Continue {
                hint: Some("Press Enter to start the ceremony".to_string()),
            })?;
        }

        // The opening measurement, once the operator started the ceremony:
        // a cable may be unplugged while the overview is on screen.
        reporter.fact(StepFact::NetworkStateRecorded {
            moment: NetworkMoment::Opening,
            network: self.host.network.snapshot().recorded(),
        })?;
        *opened = true;

        let mut state = ExecutionState::new(resolved_params, roles, materials_map, dry_run);
        if dry_run {
            state.rehearsal_anchors.clone_from(&self.rehearsal_anchors);
        }
        state.credentials = self
            .ceremony
            .credentials
            .iter()
            .map(|(id, credential)| (id.clone(), credential.clone()))
            .collect();

        // Load materials. The digest of a file is its own fact, so an
        // audience can learn that an input was loaded without being able to
        // test guesses against its content.
        for (id, material) in self.ceremony.materials.iter() {
            // A key a backend holds binds at the first step that reads it,
            // with no file to load or digest.
            let identifier = match &material.kind {
                MaterialKind::BackendKey(key) => {
                    state
                        .held_keys
                        .insert(ArtifactId::new(id.as_str()), key.clone());
                    continue;
                }
                MaterialKind::Physical { identifier, .. } => identifier.clone(),
                MaterialKind::File {
                    source: Some(MaterialSource::Identifier { identifier }),
                    ..
                } => Some(identifier.clone()),
                MaterialKind::File { .. } => None,
            };
            let loaded = load_material_artifact(id.as_str(), material)?;
            reporter.fact(StepFact::MaterialLoaded {
                name: id.clone(),
                identifier,
            })?;
            if let (Some(digest), MaterialKind::File { kind, .. }) = (loaded.digest, &material.kind)
            {
                reporter.fact_at(
                    material_digest_level(*kind),
                    StepFact::MaterialDigest {
                        name: id.clone(),
                        digest,
                    },
                )?;
            }
            state = state.with_material(ArtifactId::new(id.as_str()), loaded.value);
        }

        // Move the plan out so we can iterate it while still borrowing
        // other fields of `self.ceremony` (sections, acts, outputs).
        let plan = std::mem::take(&mut self.ceremony.execution_plan);
        let mut bound = HashSet::new();
        let mut backends = RunBackends {
            registry: &mut self.backend_registry,
            bound: &mut bound,
            plan: &plan,
        };
        let has_acts = !self.ceremony.acts.is_empty();
        let mut current_act: Option<ActId> = None;
        let mut counts = StepCounts::default();

        for step in &plan {
            // Act boundary
            if has_acts {
                let step_act = self
                    .ceremony
                    .sections
                    .get(&step.section)
                    .and_then(|s| s.act.clone());
                if step_act != current_act {
                    if let Some(act_id) = &step_act
                        && let Some(act) = self.ceremony.acts.get(act_id)
                    {
                        reporter.fact(StepFact::ActStarted {
                            id: act_id.clone(),
                            label: act
                                .name
                                .clone()
                                .unwrap_or_else(|| act_id.as_str().to_string()),
                        })?;
                    }
                    current_act = step_act;
                }
            }

            let result = run_step(
                step,
                &self.registry,
                &mut state,
                reporter,
                &mut backends,
                !dry_run,
            )?;

            if let StepOutcome::Completed { .. } = &result.outcome {
                counts.completed = counts.completed.saturating_add(1);
            }

            merge_step_result(&mut state, result);

            // Write output-bound artifacts. The DSL declares which artifact
            // a step `creates`; we promote that to disk if it is also a
            // ceremony-level output.
            if let Some(artifact_id) = &step.creates
                && !dry_run
            {
                let output_id = OutputId::new(artifact_id.as_str());
                if let Some(output) = self.ceremony.outputs.get(&output_id) {
                    let declared = output.kind;
                    let artifact_value = state.artifacts.get(artifact_id).ok_or_else(|| {
                        ExecutionError::OutputWriteFailed {
                            name: artifact_id.as_str().to_string(),
                            reason: "artifact not produced".to_string(),
                        }
                    })?;

                    // `rite check` compared the declared kind with what the
                    // action may create; this is the one it did create. From
                    // here on the file is the declared kind.
                    let made = artifact_value.kind();
                    if made.written_as() != Some(declared) {
                        return Err(ExecutionError::OutputWriteFailed {
                            name: artifact_id.as_str().to_string(),
                            reason: format!("declared as '{declared}', but the step made {made}"),
                        });
                    }

                    std::fs::create_dir_all(self.output_config.artifacts_dir()).map_err(|e| {
                        ExecutionError::OutputWriteFailed {
                            name: "artifacts directory".to_string(),
                            reason: e.to_string(),
                        }
                    })?;

                    let (path, digest, _size, _mime_type) =
                        write_artifact_to_disk(artifact_id, artifact_value, &self.output_config)?;

                    // Only the file name is recorded: the file lives under
                    // the run's `artifacts/` directory, and the operator's
                    // filesystem layout stays out of the transcript.
                    let file = path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .ok_or_else(|| ExecutionError::OutputWriteFailed {
                            name: artifact_id.as_str().to_string(),
                            reason: format!("'{}' has no UTF-8 file name", path.display()),
                        })?
                        .to_string();

                    // A secret gets no digest: a digest of a secret can be
                    // tested against guesses.
                    let digest = (!declared.is_secret()).then_some(digest);

                    reporter.fact_at(
                        artifact_level(declared),
                        StepFact::ArtifactWritten {
                            step: step.id.clone(),
                            name: artifact_id.as_str().to_string(),
                            file,
                            kind: Some(declared),
                            digest,
                        },
                    )?;
                }
            }
        }

        reporter.set_current_step(None);
        reporter.set_current_backend(None);
        drop(plan);

        Ok(counts)
    }
}

#[derive(Default, Debug, Clone, Copy)]
struct StepCounts {
    completed: usize,
}

/// Stamp `fact` from the run clock and record it at its default level.
/// Returns the time it was recorded at.
fn record_now(
    clock: &dyn Clock,
    sink: &mut dyn TranscriptSink,
    fact: &StepFact,
) -> std::io::Result<EventTime> {
    let at = clock.now().map_err(std::io::Error::other)?;
    sink.record(at, fact.default_level(), fact)?;
    Ok(at)
}

/// The level a file is recorded at, which decides whether a disclosure
/// carries it.
///
/// The level follows the kind of the file, not of the value it was written
/// from: a public key is public whether `export_public` made it or a backend
/// key was written as its public half. Certificates, public keys, requests
/// and signatures exist to be distributed. Bytes and text may be any
/// document the ceremony handled, and wrapped keys and encrypted content are
/// ciphertext: not secret, and not for everyone either. A secret is
/// confidential and never bundled.
fn artifact_level(kind: FileKind) -> Level {
    match kind {
        FileKind::Certificate
        | FileKind::Certificates
        | FileKind::PublicKey
        | FileKind::Csr
        | FileKind::Attestation
        | FileKind::Signature => Level::PUBLIC,
        FileKind::Bytes | FileKind::Text | FileKind::WrappedKey | FileKind::EncryptedData => {
            Level::RESTRICTED
        }
        FileKind::Secret | FileKind::PrivateKey => Level::CONFIDENTIAL,
    }
}

/// The level a material file's digest is recorded at.
///
/// A certificate, a public key and a request were parsed as such when the
/// file loaded, so their digest is as public as the file. Any other kind is
/// a claim the bytes did not confirm, and the file may hold what the author
/// did not mean to declare, so its digest stays confidential. A secret kind
/// has no digest at all.
fn material_digest_level(kind: FileKind) -> Level {
    match kind {
        FileKind::Certificate
        | FileKind::Certificates
        | FileKind::PublicKey
        | FileKind::Csr
        | FileKind::Attestation => artifact_level(kind),
        FileKind::Bytes
        | FileKind::Text
        | FileKind::Signature
        | FileKind::WrappedKey
        | FileKind::EncryptedData
        | FileKind::Secret
        | FileKind::PrivateKey => Level::CONFIDENTIAL,
    }
}

/// Run one step, from announcing it to recording how it ended: all the
/// executor does to a step that does not depend on the run around it.
///
/// `paced` asks the operator's acknowledgement before the step body, unless the
/// step is silent.
pub(crate) fn run_step(
    step: &Step,
    actions: &ActionRegistry,
    state: &mut ExecutionState,
    reporter: &mut Reporter<'_>,
    backends: &mut RunBackends<'_>,
    paced: bool,
) -> Result<StepResult, ExecutionError> {
    reporter.set_current_step(Some(step.id.clone()));
    reporter.set_current_backend(step.backend.clone());
    reporter.fact(StepFact::StepStarted {
        id: step.id.clone(),
        label: step.step_label.clone(),
        role: step.role.clone().unwrap_or_else(|| RoleId::new("")),
    })?;

    // Look up handler
    let handler = actions
        .get(&step.action)
        .ok_or(ExecutionError::UnknownAction(step.action))?;

    // The params depend only on what earlier steps produced, so a block that
    // cannot run is refused before the operator is asked to start the step.
    let step_info = step_info_from(step);
    let params = step_params(
        handler.as_ref(),
        step,
        &step_info,
        &state.handler_context(),
        reporter,
    )?;

    // Pacing: gate the step body on operator acknowledgement. The prompt fires
    // with the step header already visible, so the operator confirms "ready
    // for step X" rather than "what just happened was fine". `silent` skips it
    // for auto-advancing bookkeeping steps; a dry run is not paced, for
    // non-interactive verification.
    if !step.silent && paced {
        reporter.prompt(&Prompt::Continue {
            hint: Some(format!("Press Enter to start step {}", step.step_label)),
        })?;
    }

    let result = execute_step_with_retry(
        handler.as_ref(),
        step,
        &step_info,
        state,
        &params,
        reporter,
        backends,
    )?;

    check_created_kinds(step, &result)?;

    reporter.fact(StepFact::StepCompleted {
        id: step.id.clone(),
        outcome: result.outcome.clone(),
    })?;
    Ok(result)
}

/// Refuse an artifact of a kind the step's action never creates.
///
/// `rite check` reasons from the action's spec: what a step creates, and so
/// whether an output may hold it. An action that produces another kind breaks
/// what was checked, so the run stops before anything reads the artifact.
fn check_created_kinds(step: &Step, result: &StepResult) -> Result<(), ExecutionError> {
    let allowed = step.action.spec().creates;
    match result
        .artifacts
        .iter()
        .find(|(_, value)| !allowed.contains(&value.kind()))
    {
        Some((artifact, value)) => Err(ExecutionError::UnexpectedArtifactKind {
            step: step.id.clone(),
            action: step.action,
            artifact: artifact.clone(),
            produced: value.kind(),
        }),
        None => Ok(()),
    }
}

/// The run's backends, and which of them have had their identity recorded.
pub(crate) struct RunBackends<'a> {
    pub(crate) registry: &'a mut BackendRegistry,
    pub(crate) bound: &'a mut HashSet<String>,
    /// The steps of the run, which say what each backend will be asked for.
    pub(crate) plan: &'a [Step],
}

impl RunBackends<'_> {
    /// Hand out a backend, recording its identity the first time it is
    /// acquired. Operations name the backend and do not repeat the identity,
    /// which can carry device serials.
    ///
    /// The first time, the backend is also asked for everything the steps on
    /// it need, so a device that lacks one is refused when it is plugged in,
    /// before any operation on it. No step before this one used it.
    fn acquire(
        &mut self,
        name: &str,
        reporter: &mut Reporter<'_>,
    ) -> Result<&mut dyn Backend, ActionError> {
        let backend = self.registry.get_mut(name)?;
        if self.bound.insert(name.to_string()) {
            reporter.fact(StepFact::BackendBound {
                name: name.to_string(),
                provider: backend.provider().to_string(),
                identity: backend.fingerprint(),
            })?;
            lacking(&mut *backend, name, self.plan)
                .map_or(Ok(()), |m| Err(ActionError::Failed(m)))?;
        }
        Ok(backend)
    }
}

/// Why `backend` cannot run every step of `plan` on it, if it cannot: the
/// first step whose action needs a capability the backend lacks.
fn lacking(backend: &mut dyn Backend, name: &str, plan: &[Step]) -> Option<String> {
    plan.iter()
        .filter(|step| step.backend.as_deref() == Some(name))
        .find_map(|step| {
            step.backend_needs()
                .find(|needs| !needs.iter().any(|need| need.offered_by(&mut *backend)))
                .map(|needs| {
                    let can: Vec<&str> = needs.iter().map(|need| need.describe()).collect();
                    format!(
                        "Backend '{name}' cannot {}, which step '{}' ({}) needs",
                        can.join(" or "),
                        step.id,
                        step.action,
                    )
                })
        })
}

/// Check the evaluated `with:` block against the action's schema, and the
/// rules over several values that a schema cannot say.
///
/// The resolver checked what was literal; an expression's value is known
/// only now. It is refused under the rule a literal one would break, before
/// the handler or a backend sees it, so a handler can rely on its params
/// having the shape the schema describes. Every value is known here, so
/// nothing is deferred.
///
/// The value is evaluated, and may be a secret an expression copied in, so
/// the message names the field and the rule and never the value: it reaches
/// the transcript and the screen.
fn check_params(action: ActionType, params: &serde_json::Value) -> Result<(), String> {
    let check = rite_model::validate::params_check(action).map_err(|error| error.to_string())?;
    let mut messages: Vec<String> = Vec::new();
    let found = check
        .validate(params)
        .into_iter()
        .map(|violation| check.message(action, params, &violation, Values::Withheld))
        .chain(
            rite_model::params::cross_field(action, params)
                .into_iter()
                .map(|error| error.message),
        );
    for message in found {
        if !messages.contains(&message) {
            messages.push(message);
        }
    }
    if messages.is_empty() {
        Ok(())
    } else {
        Err(messages.join("; "))
    }
}

/// The step's params: its `with:` block evaluated, checked, and with the
/// handler's defaults filled in.
///
/// A refusal is recorded as the step's first attempt failing, and never
/// retried, since the params are the same on every attempt. The check sees
/// the block as the definition wrote it, as the resolver does; the defaults
/// are filled in after.
fn step_params(
    handler: &dyn Action,
    step: &Step,
    step_info: &StepInfo,
    ctx: &HandlerContext,
    reporter: &mut Reporter<'_>,
) -> Result<serde_json::Value, ExecutionError> {
    let mut params = expressions::evaluate_expr_value(&step.with, ctx)?;
    // A step with no `with:` has no parameters, as the resolver reads it.
    if params.is_null() {
        params = serde_json::Value::Object(serde_json::Map::new());
    }
    if let Err(reason) = check_params(step.action, &params) {
        let exec_err = ExecutionError::InvalidParams(format!("step '{}': {reason}", step.id));
        reporter.fact(StepFact::StepAttemptFailed {
            step: step.id.clone(),
            attempt: 1,
            error: exec_err.to_error_record(),
        })?;
        return Err(exec_err);
    }
    handler.apply_defaults(&mut params, step_info);
    Ok(params)
}

/// Run one step, retrying transient failures under operator control.
///
/// Each attempt first binds the keys a backend already held that the step
/// reads and no earlier step has, then re-acquires the backend handle (it is
/// moved into the handler). It snapshots the side-effect count beforehand: a
/// transient error is retriable only if the attempt performed no work on the
/// world yet (the conservative re-executability gate). Interaction records
/// such as an answered prompt do not close the gate: a retried attempt simply
/// prompts again. A retriable error within the step's [`RetryPolicy`] prompts
/// the operator; any other failure terminates the run.
fn execute_step_with_retry(
    handler: &dyn Action,
    step: &Step,
    step_info: &StepInfo,
    state: &mut ExecutionState,
    params: &serde_json::Value,
    reporter: &mut Reporter<'_>,
    backends: &mut RunBackends<'_>,
) -> Result<StepResult, ExecutionError> {
    let mut attempt: u32 = 1;
    loop {
        let side_effects_before = reporter.side_effects_emitted();

        // Binding a held key and acquiring the backend are part of the
        // attempt: an empty slot, the wrong card, or a failed lazy
        // initialization (device unplugged, daemon down) carries the same
        // retriability semantics as a backend error inside the handler.
        let attempt_result = bind_held_keys(step, state, reporter, backends).and_then(|()| {
            let ctx = state.handler_context();
            match &step_info.backend {
                Some(name) => backends.acquire(name, reporter).and_then(|backend| {
                    handler.execute(step_info, &ctx, params, reporter, Some(backend))
                }),
                None => handler.execute(step_info, &ctx, params, reporter, None),
            }
        });

        let action_err = match attempt_result {
            Ok(result) => return Ok(result),
            // Abort is an operator decision, not an attempt failure: no
            // StepAttemptFailed is recorded, the run terminates here.
            Err(ActionError::Aborted) => return Err(ExecutionError::Aborted),
            Err(action_err) => action_err,
        };

        // Conservative re-executability gate: a step that already performed
        // work on the world this attempt is not safely re-runnable.
        let no_new_side_effects = reporter.side_effects_emitted() == side_effects_before;
        let retriable = action_err.retriability().is_retriable() && no_new_side_effects;
        let pin_required = matches!(action_err, ActionError::Backend(BackendError::PinRequired));
        let exec_err = action_error_to_execution(action_err, &step.id);
        reporter.fact(StepFact::StepAttemptFailed {
            step: step.id.clone(),
            attempt,
            error: exec_err.to_error_record(),
        })?;
        if pin_required && let Some(backend) = &step_info.backend {
            reporter.log(crate::protocol::Icon::Warning, pin_hint(backend))?;
        }

        let policy_allows = match step.retry {
            RetryPolicy::Never => false,
            RetryPolicy::MaxAttempts(max) => attempt < max,
            RetryPolicy::Prompt => true,
        };

        if retriable && policy_allows {
            // Default `false`: the headless/dry-run driver answers the default,
            // so non-interactive runs abort rather than loop on a deterministic
            // error.
            let answer = reporter.prompt(&Prompt::Confirm {
                question: format!("Step {} failed: {exec_err}. Retry?", step.step_label),
                default: Some(false),
            })?;
            if matches!(answer, Response::Bool(true)) {
                attempt = attempt.saturating_add(1);
                continue;
            }
        }
        return Err(exec_err);
    }
}

/// What an operator is told when a device asks for its PIN mid-step.
///
/// Retrying does not ask for the PIN, so the hint says where it belongs.
fn pin_hint(backend: &str) -> String {
    format!(
        "Backend '{backend}' asks for its PIN. It is locked until an `authenticate` step \
         on it runs: one before this step, or right before it if the key's PIN \
         policy is `always`. A device reset or removed since its PIN was entered is \
         locked again. Retrying this step does not ask for the PIN."
    )
}

/// Bind each key a backend already held that the step reads and no earlier
/// step has: read its public key from the backend, check it against the
/// declaration, record a `key_bound` fact, and make it an artifact.
///
/// A bound key leaves `held_keys`, so a retried attempt binds only what the
/// failed one did not: a missing key or the wrong card is retried like a
/// backend error, once the operator inserts the right one.
fn bind_held_keys(
    step: &Step,
    state: &mut ExecutionState,
    reporter: &mut Reporter<'_>,
    backends: &mut RunBackends<'_>,
) -> Result<(), ActionError> {
    for input in &step.reads {
        let ArtifactRef::Material { id, .. } = input else {
            continue;
        };
        let artifact_id = ArtifactId::new(id.as_str());
        let Some(held) = state.held_keys.get(&artifact_id) else {
            continue;
        };
        let key = bind_held_key(id.as_str(), held, reporter, backends)?;
        state.held_keys.remove(&artifact_id);
        state.artifacts.insert(artifact_id, key);
    }
    Ok(())
}

/// Read one held key from its backend and check it against `held`.
///
/// A key that is not the declared one is `KeyNotFound`: the declared key is
/// not where the ceremony says, which the operator can fix by inserting the
/// right device.
fn bind_held_key(
    name: &str,
    held: &HeldKey,
    reporter: &mut Reporter<'_>,
    backends: &mut RunBackends<'_>,
) -> Result<ArtifactValue, ActionError> {
    let backend = backends.acquire(&held.backend, reporter)?;
    let keystore = backend.as_keystore_mut().ok_or_else(|| {
        ActionError::Failed(format!(
            "backend '{}' cannot report the keys it holds, so '{name}' cannot be read from it",
            held.backend
        ))
    })?;
    let (algorithm, public_key, check_value) = if held.algorithm.is_symmetric() {
        let key = keystore.symmetric_key(&held.key_id)?;
        (key.algorithm, None, key.check_value)
    } else {
        let public_key = keystore.export_public_key(&held.key_id)?;
        (public_key.algorithm()?, Some(public_key), None)
    };
    let fingerprint = public_key.as_ref().map(PublicKeyDer::fingerprint);
    let not_the_declared_key = |found: String| {
        ActionError::Backend(BackendError::KeyNotFound(format!(
            "'{name}' is declared as a {} key at {} on backend '{}', and {found}",
            held.algorithm, held.key_id, held.backend
        )))
    };
    if algorithm != held.algorithm {
        return Err(not_the_declared_key(format!(
            "the key there is {algorithm}"
        )));
    }
    if let Some(pinned) = &held.expect_key {
        match KeyIdentity::of(fingerprint, check_value.as_ref()) {
            Some(found) if found == *pinned => {}
            Some(found) => {
                return Err(not_the_declared_key(format!(
                    "the key there is {found}, not the pinned {pinned}"
                )));
            }
            None => {
                return Err(ActionError::Failed(format!(
                    "backend '{}' does not compute the check value of '{name}', so the declared \
                     {pinned} cannot be checked",
                    held.backend
                )));
            }
        }
    }
    reporter.fact(StepFact::KeyBound {
        name: name.to_string(),
        backend: held.backend.clone(),
        key_id: held.key_id.to_string(),
        algorithm,
        fingerprint,
        check_value: check_value.clone(),
        pinned: held.expect_key.is_some(),
    })?;
    Ok(ArtifactValue::BackendKey {
        backend_name: held.backend.clone(),
        key_id: held.key_id.clone(),
        algorithm,
        public_key,
        check_value,
    })
}

/// Map a handler-level [`ActionError`] to the execution-level error the run
/// terminates with. `Aborted` is included for completeness; the executor
/// special-cases it before calling this so it never records a step-attempt
/// failure for an abort.
fn action_error_to_execution(err: ActionError, step_id: &rite_model::StepId) -> ExecutionError {
    match err {
        ActionError::Aborted => ExecutionError::Aborted,
        ActionError::Disconnected => ExecutionError::StepFailed {
            step: step_id.clone(),
            reason: "frontend channel disconnected".to_string(),
        },
        ActionError::Transcript(e) => ExecutionError::TranscriptError(e.to_string()),
        ActionError::Backend(e) => ExecutionError::BackendError(e),
        ActionError::Failed(reason) => ExecutionError::StepFailed {
            step: step_id.clone(),
            reason,
        },
    }
}

impl ExecutionError {
    /// Convert this execution error into a transcript-friendly record.
    ///
    /// The audit `class` derives from the error's nature; for a backend error
    /// it reuses the same retriability judgment the runtime uses for retry
    /// (a retriable backend error is environmental).
    fn to_error_record(&self) -> ErrorRecord {
        let (class, kind) = match self {
            ExecutionError::ValidationFailed(_) => (ErrorClass::Integrity, "validation_failed"),
            ExecutionError::Aborted => (ErrorClass::Abort, "aborted"),
            ExecutionError::Io(_) => (ErrorClass::Integrity, "io"),
            ExecutionError::StepFailed { .. } => (ErrorClass::Procedural, "step_failed"),
            ExecutionError::UnknownAction(_) => (ErrorClass::Integrity, "unknown_action"),
            ExecutionError::InvalidParams(_) => (ErrorClass::Integrity, "invalid_params"),
            ExecutionError::EntropyError(_) => (ErrorClass::Integrity, "entropy_error"),
            ExecutionError::MaterialLoadFailed { .. } => {
                (ErrorClass::Integrity, "material_load_failed")
            }
            ExecutionError::OutputWriteFailed { .. } => {
                (ErrorClass::Integrity, "output_write_failed")
            }
            ExecutionError::TranscriptError(_) => (ErrorClass::Integrity, "transcript_error"),
            ExecutionError::UnexpectedArtifactKind { .. } => {
                (ErrorClass::Integrity, "unexpected_artifact_kind")
            }
            ExecutionError::BackendError(e) => {
                let class = if e.retriability().is_retriable() {
                    ErrorClass::Environmental
                } else {
                    ErrorClass::Integrity
                };
                (class, "backend_error")
            }
        };
        ErrorRecord::new(class, kind, self.to_string())
    }
}

fn validate_parameters(ceremony: &Ceremony) -> Result<(), ExecutionError> {
    let missing: Vec<_> = ceremony
        .parameters
        .iter()
        .filter(|(_, p)| p.value.is_null())
        .map(|(id, _)| id.as_str().to_string())
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(ExecutionError::ValidationFailed(format!(
            "Parameters missing values: {}",
            missing.join(", ")
        )))
    }
}

/// Fold a step's produced artifacts into the running [`ExecutionState`].
pub(crate) fn merge_step_result(state: &mut ExecutionState, result: StepResult) {
    state.artifacts.extend(result.artifacts);
}

#[cfg(test)]
mod tests {
    use crossbeam_channel::unbounded;
    use rite_model::ActionType;

    use super::*;
    use crate::actions::ArtifactValue;
    use crate::transcript_sink::InMemorySink;
    use rite_model::ArtifactKind;

    #[test]
    fn action_error_retriability_delegates_to_backend() {
        assert_eq!(
            ActionError::Backend(BackendError::TokenNotPresent).retriability(),
            Retriability::Transient,
        );
        assert_eq!(
            ActionError::Backend(BackendError::PinBlocked).retriability(),
            Retriability::Fatal,
        );
    }

    #[test]
    fn handler_level_errors_are_fatal() {
        assert_eq!(ActionError::Aborted.retriability(), Retriability::Fatal);
        assert_eq!(
            ActionError::Disconnected.retriability(),
            Retriability::Fatal
        );
        assert_eq!(
            ActionError::Failed("check_value mismatch".into()).retriability(),
            Retriability::Fatal,
        );
    }

    struct PingAction;

    impl Action for PingAction {
        fn action_type(&self) -> ActionType {
            ActionType::Attest
        }

        fn execute(
            &self,
            _step: &StepInfo,
            _ctx: &HandlerContext,
            _params: &serde_json::Value,
            reporter: &mut Reporter<'_>,
            _backend: Option<&mut dyn Backend>,
        ) -> Result<StepResult, ActionError> {
            reporter.log(crate::protocol::Icon::Info, "ping")?;
            Ok(StepResult::completed("pinged".to_string()))
        }
    }

    fn minimal_ceremony() -> Ceremony {
        let yaml = r#"
version: "0.3"
name: "Test"
roles:
  participant:
    person: "Alice"
sections:
  main:
    role: ${role.participant}
    steps:
      ping:
        action: attest
        silent: true
        with:
          statement: "I confirm."
"#;
        rite_resolver::resolve(yaml, None)
            .into_result()
            .expect("resolve")
    }

    /// Reports that this build has no puce, so a test can watch a
    /// build-relative finding travel through the registry.
    struct PickyAction;

    impl Action for PickyAction {
        fn action_type(&self) -> ActionType {
            ActionType::Attest
        }

        fn unsupported_params(
            &self,
            params: &serde_json::Value,
            _step: &PlannedStep<'_>,
        ) -> Vec<String> {
            match params.get("statement").and_then(serde_json::Value::as_str) {
                Some("puce") => vec!["this build has no puce".to_string()],
                _ => Vec::new(),
            }
        }

        fn execute(
            &self,
            _step: &StepInfo,
            _ctx: &HandlerContext,
            _params: &serde_json::Value,
            _reporter: &mut Reporter<'_>,
            _backend: Option<&mut dyn Backend>,
        ) -> Result<StepResult, ActionError> {
            Ok(StepResult::completed("done".to_string()))
        }
    }

    fn ceremony_with_statement(statement: &str) -> Ceremony {
        let yaml = format!(
            r#"
version: "0.3"
name: "Test"
roles:
  participant:
    person: "Alice"
sections:
  main:
    role: ${{role.participant}}
    steps:
      ping:
        action: attest
        with:
          statement: "{statement}"
"#
        );
        rite_resolver::resolve(&yaml, None)
            .into_result()
            .expect("resolve")
    }

    #[test]
    fn reports_what_this_build_cannot_carry_out() {
        let ceremony = ceremony_with_statement("puce");
        let mut registry = ActionRegistry::new();
        registry.register(Arc::new(PickyAction));

        let found = registry.unsupported_step_params(&ceremony, false);
        let [issue] = found.as_slice() else {
            panic!("expected exactly one finding, got {found:?}");
        };
        assert_eq!(issue.step.as_str(), "ping");
        assert_eq!(issue.message, "this build has no puce");
    }

    /// The algorithm of a generated key is known to the steps that read it,
    /// through its exported public key too.
    #[test]
    fn the_plan_says_what_a_step_wraps_to() {
        let ceremony = rite_resolver::resolve(
            r#"
version: "0.3"
name: "Test"
roles:
  officer:
    person: "Alice"
backends:
  keys:
    provider: openssl
sections:
  main:
    role: ${role.officer}
    steps:
      make:
        action: generate_key
        backend: keys
        with: { algorithm: ML-KEM-768 }
        creates: reader
      export:
        action: export_public
        backend: keys
        reads: ${artifact.reader}
        creates: reader_public
"#,
            None,
        )
        .into_result()
        .expect("resolve");
        let algorithms = planned_algorithms(&ceremony);
        for key in ["reader", "reader_public"] {
            assert_eq!(
                algorithms.get(&ArtifactId::new(key)),
                Some(&KeyAlgorithm::MlKem768),
                "{key}"
            );
        }
    }

    #[test]
    fn accepts_a_block_the_handler_is_happy_with() {
        let ceremony = ceremony_with_statement("I confirm.");
        let mut registry = ActionRegistry::new();
        registry.register(Arc::new(PickyAction));

        assert!(
            registry
                .unsupported_step_params(&ceremony, false)
                .is_empty()
        );
    }

    #[test]
    fn skips_an_action_this_build_has_no_handler_for() {
        // `unsupported_actions` is what reports these; asking a handler that
        // does not exist would be a second, misleading error on one step.
        let ceremony = ceremony_with_statement("puce");
        let registry = ActionRegistry::new();

        assert!(
            registry
                .unsupported_step_params(&ceremony, false)
                .is_empty()
        );
    }

    fn dry_run_output_config() -> OutputConfig {
        OutputConfig::new(std::path::PathBuf::from("/tmp/runner-test"))
    }

    #[test]
    fn runs_a_minimal_ceremony_and_emits_lifecycle_facts() {
        let ceremony = minimal_ceremony();
        let mut registry = ActionRegistry::new();
        registry.register(Arc::new(PingAction));

        let (cmd_tx, cmd_rx) = unbounded::<UiCommand>();
        let (event_tx, event_rx) = unbounded::<ExecEvent>();
        let sink: Box<dyn TranscriptSink> = Box::new(InMemorySink::new());

        let executor = Executor::new(
            ceremony,
            registry,
            BackendRegistry::new(),
            dry_run_output_config(),
            true,
            StartupSnapshot::placeholder(),
            RunHost::placeholder(),
        );

        let join = std::thread::spawn(move || executor.run(&cmd_rx, &event_tx, sink));

        // Drain events. With silent=true and dry_run=true, no prompts fire.
        let mut facts = Vec::new();
        while let Ok(ev) = event_rx.recv() {
            if let ExecEvent::Fact { fact, .. } = ev {
                facts.push(fact);
            }
        }

        let summary = join.join().expect("executor join").expect("run ok");
        assert_eq!(summary.steps_completed, 1);

        let kinds: Vec<&'static str> = facts.iter().map(fact_kind).collect();
        assert_eq!(
            kinds,
            vec![
                "ceremony_started",
                "platform_recorded",
                "entropy_seeded",
                "role_declared",
                "role_assigned",
                "network_state_recorded",
                "step_started",
                "step_completed",
                "network_state_recorded",
                "ceremony_completed",
            ],
        );

        drop(cmd_tx);
    }

    /// Produces opened content, so a test can watch it reach the run
    /// directory through the same path as any other artifact.
    struct OpensContent;

    impl Action for OpensContent {
        fn action_type(&self) -> ActionType {
            ActionType::EnterSecret
        }

        fn execute(
            &self,
            step: &StepInfo,
            _ctx: &HandlerContext,
            _params: &serde_json::Value,
            _reporter: &mut Reporter<'_>,
            _backend: Option<&mut dyn Backend>,
        ) -> Result<StepResult, ActionError> {
            let produces = step.produces.clone().expect("step creates");
            Ok(StepResult::completed_with_artifact(
                "opened",
                produces,
                crate::actions::ArtifactValue::Secret(secrecy::SecretBox::new(Box::new(
                    b"the recovery phrase".to_vec(),
                ))),
            ))
        }
    }

    /// A ceremony whose one step creates `opened`, declared as an output.
    fn ceremony_writing_opened_content() -> Ceremony {
        let yaml = r#"
version: "0.3"
name: "Test"
roles:
  participant:
    person: "Alice"
output:
  opened:
    type: secret
sections:
  main:
    role: ${role.participant}
    steps:
      open:
        action: enter_secret
        silent: true
        with:
          message: "The content"
        creates: opened
"#;
        rite_resolver::resolve(yaml, None)
            .into_result()
            .expect("resolve")
    }

    /// Run `ceremony` to completion, acknowledging every prompt, and return
    /// the run's result with the facts it emitted.
    fn run_acknowledging_prompts(
        ceremony: Ceremony,
        output_config: OutputConfig,
    ) -> (Result<ExecutionSummary, ExecutionError>, Vec<StepFact>) {
        let mut registry = ActionRegistry::new();
        registry.register(Arc::new(OpensContent));

        let (cmd_tx, cmd_rx) = unbounded::<UiCommand>();
        let (event_tx, event_rx) = unbounded::<ExecEvent>();
        let sink: Box<dyn TranscriptSink> = Box::new(InMemorySink::new());

        let executor = Executor::new(
            ceremony,
            registry,
            BackendRegistry::new(),
            output_config,
            false,
            StartupSnapshot::placeholder(),
            RunHost::placeholder(),
        );

        let frontend = std::thread::spawn({
            let cmd_tx = cmd_tx.clone();
            move || {
                let mut facts = Vec::new();
                while let Ok(event) = event_rx.recv() {
                    match event {
                        ExecEvent::Fact { fact, .. } => facts.push(fact),
                        ExecEvent::AwaitPrompt { prompt_id, .. } => {
                            let _ = cmd_tx.send(UiCommand::PromptResponse {
                                prompt_id,
                                response: crate::protocol::Response::Acknowledge,
                            });
                        }
                        _ => {}
                    }
                }
                facts
            }
        });

        let result = executor.run(&cmd_rx, &event_tx, sink);
        drop(event_tx);
        drop(cmd_tx);
        let facts = frontend.join().expect("frontend join");
        (result, facts)
    }

    /// An action that produces a kind its spec never creates is stopped:
    /// `rite check` reasoned from the spec, and the artifact would carry a
    /// claim nothing checked.
    #[test]
    fn a_kind_the_action_never_creates_is_refused() {
        let ceremony = ceremony_writing_opened_content();
        let step = ceremony.execution_plan.first().expect("one step");
        let produced =
            |value| StepResult::completed_with_artifact("done", ArtifactId::new("opened"), value);

        let secret = ArtifactValue::Secret(secrecy::SecretBox::new(Box::new(b"x".to_vec())));
        assert!(check_created_kinds(step, &produced(secret)).is_ok());

        let bytes = ArtifactValue::Bytes(b"x".to_vec());
        let refused = check_created_kinds(step, &produced(bytes)).unwrap_err();
        assert!(
            matches!(
                refused,
                ExecutionError::UnexpectedArtifactKind {
                    produced: ArtifactKind::File(FileKind::Bytes),
                    ..
                }
            ),
            "{refused}"
        );
    }

    #[test]
    fn opened_content_declared_as_an_output_is_written() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = OutputConfig::new(dir.path().to_path_buf());
        let (result, facts) = run_acknowledging_prompts(ceremony_writing_opened_content(), config);

        let summary = result.expect("ceremony runs");
        assert_eq!(summary.steps_completed, 1);
        let written = facts.iter().find_map(|f| match f {
            StepFact::ArtifactWritten {
                name, file, digest, ..
            } => Some((name.clone(), file.clone(), digest.clone())),
            _ => None,
        });
        let (name, file, digest) = written.expect("the artifact is written");
        assert_eq!(name, "opened");
        // Opened content: no digest of a secret goes into the record.
        assert_eq!(digest, None);
        assert_eq!(
            std::fs::read(dir.path().join("artifacts").join(file)).expect("read artifact"),
            b"the recovery phrase"
        );
    }

    #[test]
    fn run_stamps_every_fact_from_the_injected_clock() {
        use crate::test_support::{FixedClock, fixed_test_time};

        let mut registry = ActionRegistry::new();
        registry.register(Arc::new(PingAction));

        let (cmd_tx, cmd_rx) = unbounded::<UiCommand>();
        let (event_tx, event_rx) = unbounded::<ExecEvent>();
        let sink: Box<dyn TranscriptSink> = Box::new(InMemorySink::new());

        let fixed = fixed_test_time();
        let executor = Executor::new(
            minimal_ceremony(),
            registry,
            BackendRegistry::new(),
            dry_run_output_config(),
            true,
            StartupSnapshot::placeholder(),
            RunHost::placeholder(),
        )
        .with_clock(Arc::new(FixedClock(fixed)));

        let join = std::thread::spawn(move || executor.run(&cmd_rx, &event_tx, sink));

        let mut times = Vec::new();
        while let Ok(ev) = event_rx.recv() {
            if let ExecEvent::Fact { at, .. } = ev {
                times.push(at);
            }
        }
        join.join().expect("executor join").expect("run ok");

        // Every fact carries the injected time, including the terminal
        // `ceremony_completed`, which the runner emits outside `reporter.fact`.
        assert!(!times.is_empty());
        assert!(times.iter().all(|&t| t == fixed));

        drop(cmd_tx);
    }

    #[derive(Debug, PartialEq, Eq)]
    enum PacingTrace {
        CeremonyStarted,
        StepStarted(String),
        ContinuePrompt { step: Option<String> },
        StepCompleted,
        CeremonyCompleted,
    }

    /// Two-step ceremony with pacing enabled: each step's body must be
    /// gated on a `Continue` prompt that the executor emits **between**
    /// `StepStarted` and the handler. After the last step there must be
    /// no trailing pause, only `StepCompleted` and `CeremonyCompleted`.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn pacing_prompts_fire_at_step_start_not_step_end() {
        let yaml = r#"
version: "0.3"
name: "Pacing"
roles:
  participant:
    person: "Alice"
sections:
  main:
    role: ${role.participant}
    steps:
      first:
        action: attest
        with:
          statement: "first"
      second:
        action: attest
        with:
          statement: "second"
"#;
        let ceremony = rite_resolver::resolve(yaml, None)
            .into_result()
            .expect("resolve");
        let mut registry = ActionRegistry::new();
        registry.register(Arc::new(PingAction));

        let (cmd_tx, cmd_rx) = unbounded::<UiCommand>();
        let (event_tx, event_rx) = unbounded::<ExecEvent>();
        let sink: Box<dyn TranscriptSink> = Box::new(InMemorySink::new());

        let executor = Executor::new(
            ceremony,
            registry,
            BackendRegistry::new(),
            dry_run_output_config(),
            false, // dry_run=false so prompts actually fire
            StartupSnapshot::placeholder(),
            RunHost::placeholder(),
        );

        // Drive the frontend on a worker so the executor's prompt waits
        // don't deadlock. Acknowledge every Continue that arrives and
        // collect a trace of the events the executor emitted.
        let frontend = std::thread::spawn({
            let cmd_tx = cmd_tx.clone();
            move || {
                let mut trace = Vec::new();
                while let Ok(event) = event_rx.recv() {
                    match event {
                        ExecEvent::Fact {
                            fact: StepFact::CeremonyStarted { .. },
                            ..
                        } => {
                            trace.push(PacingTrace::CeremonyStarted);
                        }
                        ExecEvent::Fact {
                            fact: StepFact::StepStarted { label, .. },
                            ..
                        } => {
                            trace.push(PacingTrace::StepStarted(label));
                        }
                        ExecEvent::Fact {
                            fact: StepFact::StepCompleted { .. },
                            ..
                        } => {
                            trace.push(PacingTrace::StepCompleted);
                        }
                        ExecEvent::Fact {
                            fact: StepFact::CeremonyCompleted { .. },
                            ..
                        } => {
                            trace.push(PacingTrace::CeremonyCompleted);
                        }
                        ExecEvent::AwaitPrompt {
                            prompt_id,
                            prompt: Prompt::Continue { .. },
                            step,
                            ..
                        } => {
                            trace.push(PacingTrace::ContinuePrompt {
                                step: step.map(|s| s.as_str().to_string()),
                            });
                            let _ = cmd_tx.send(UiCommand::PromptResponse {
                                prompt_id,
                                response: crate::protocol::Response::Acknowledge,
                            });
                        }
                        _ => {}
                    }
                }
                trace
            }
        });

        let summary = executor
            .run(&cmd_rx, &event_tx, sink)
            .expect("ceremony runs");
        assert_eq!(summary.steps_completed, 2);
        // Drop the local senders so the frontend thread sees the
        // event channel close and returns.
        drop(event_tx);
        drop(cmd_tx);
        let trace = frontend.join().expect("frontend join");

        // Required order:
        //   CeremonyStarted, Continue{None},
        //   StepStarted(1), Continue{Some(1)}, StepCompleted,
        //   StepStarted(2), Continue{Some(2)}, StepCompleted,
        //   CeremonyCompleted
        let mut iter = trace.iter();
        assert_eq!(iter.next(), Some(&PacingTrace::CeremonyStarted));
        assert_eq!(
            iter.next(),
            Some(&PacingTrace::ContinuePrompt { step: None })
        );
        let first_step = match iter.next() {
            Some(PacingTrace::StepStarted(label)) => label.clone(),
            other => panic!("expected first StepStarted, got {other:?}"),
        };
        assert_eq!(
            iter.next(),
            Some(&PacingTrace::ContinuePrompt {
                step: Some("first".to_string()),
            }),
            "first step's Continue prompt must fire after StepStarted and before the body",
        );
        assert_eq!(iter.next(), Some(&PacingTrace::StepCompleted));
        let second_step = match iter.next() {
            Some(PacingTrace::StepStarted(label)) => label.clone(),
            other => panic!("expected second StepStarted, got {other:?}"),
        };
        assert_eq!(
            iter.next(),
            Some(&PacingTrace::ContinuePrompt {
                step: Some("second".to_string()),
            }),
        );
        assert_eq!(iter.next(), Some(&PacingTrace::StepCompleted));
        assert_eq!(iter.next(), Some(&PacingTrace::CeremonyCompleted));
        assert_eq!(iter.next(), None, "no further events expected");
        // Steps are auto-numbered when there's only one section.
        assert_eq!(first_step, "1");
        assert_eq!(second_step, "2");
    }

    #[test]
    fn aborts_when_action_returns_aborted() {
        struct AbortAction;
        impl Action for AbortAction {
            fn action_type(&self) -> ActionType {
                ActionType::Attest
            }
            fn execute(
                &self,
                _step: &StepInfo,
                _ctx: &HandlerContext,
                _params: &serde_json::Value,
                _reporter: &mut Reporter<'_>,
                _backend: Option<&mut dyn Backend>,
            ) -> Result<StepResult, ActionError> {
                Err(ActionError::Aborted)
            }
        }

        let ceremony = minimal_ceremony();
        let mut registry = ActionRegistry::new();
        registry.register(Arc::new(AbortAction));

        let (_cmd_tx, cmd_rx) = unbounded::<UiCommand>();
        let (event_tx, event_rx) = unbounded::<ExecEvent>();
        let sink: Box<dyn TranscriptSink> = Box::new(InMemorySink::new());

        let executor = Executor::new(
            ceremony,
            registry,
            BackendRegistry::new(),
            dry_run_output_config(),
            true,
            StartupSnapshot::placeholder(),
            RunHost::placeholder(),
        );

        let join = std::thread::spawn(move || executor.run(&cmd_rx, &event_tx, sink));

        let mut got_failed = false;
        let mut kinds = Vec::new();
        while let Ok(ev) = event_rx.recv() {
            let ExecEvent::Fact { fact, .. } = ev else {
                continue;
            };
            kinds.push(fact_kind(&fact));
            if let StepFact::CeremonyFailed { error, .. } = fact {
                assert_eq!(error.kind, "aborted");
                // An abort is classified distinctly from a failure, and its
                // message is ceremony-level (no empty step-id quotes).
                assert_eq!(error.class, ErrorClass::Abort);
                assert_eq!(error.message, "Ceremony aborted by the operator");
                got_failed = true;
            }
        }
        assert!(got_failed, "expected CeremonyFailed event");
        // An aborted run still records its closing measurement, before the
        // terminal fact.
        assert!(
            kinds.ends_with(&["network_state_recorded", "ceremony_failed"]),
            "{kinds:?}"
        );

        let result = join.join().expect("executor join");
        assert!(matches!(result, Err(ExecutionError::Aborted)));
    }

    #[test]
    fn an_abort_at_the_start_gate_records_no_network_measurement() {
        let (cmd_tx, cmd_rx) = unbounded::<UiCommand>();
        let (event_tx, event_rx) = unbounded::<ExecEvent>();
        let sink: Box<dyn TranscriptSink> = Box::new(InMemorySink::new());
        // Not a dry run, so the "Press Enter to start" gate prompts, and the
        // operator aborts there.
        cmd_tx.send(UiCommand::Abort).expect("send");

        let executor = Executor::new(
            minimal_ceremony(),
            ActionRegistry::new(),
            BackendRegistry::new(),
            dry_run_output_config(),
            false,
            StartupSnapshot::placeholder(),
            RunHost::placeholder(),
        );
        let join = std::thread::spawn(move || executor.run(&cmd_rx, &event_tx, sink));

        let mut kinds = Vec::new();
        while let Ok(ev) = event_rx.recv() {
            if let ExecEvent::Fact { fact, .. } = ev {
                kinds.push(fact_kind(&fact));
            }
        }
        assert!(!kinds.contains(&"network_state_recorded"), "{kinds:?}");
        assert_eq!(kinds.last(), Some(&"ceremony_failed"));
        let result = join.join().expect("executor join");
        assert!(matches!(result, Err(ExecutionError::Aborted)));
    }

    #[test]
    fn the_opening_and_closing_measurements_are_taken_when_they_are_recorded() {
        // A probe whose counter grows on every call, as a kernel's would.
        let calls = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let probe_calls = Arc::clone(&calls);
        let probe = move || {
            let call = probe_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            crate::NetworkSnapshot {
                interfaces: Some(vec![crate::NetworkInterface {
                    name: "eth0".to_string(),
                    kind: crate::InterfaceKind::Ethernet,
                    state: "up".to_string(),
                    carrier: Some(true),
                    mac: None,
                    addresses: Vec::new(),
                    counters: crate::Counters {
                        tx_bytes: call,
                        ..crate::Counters::default()
                    },
                }]),
                ..crate::NetworkSnapshot::default()
            }
        };
        let host = RunHost {
            network: Arc::new(probe),
            ..RunHost::placeholder()
        };
        let mut registry = ActionRegistry::new();
        registry.register(Arc::new(PingAction));
        let (_cmd_tx, cmd_rx) = unbounded::<UiCommand>();
        let (event_tx, event_rx) = unbounded::<ExecEvent>();
        let executor = Executor::new(
            minimal_ceremony(),
            registry,
            BackendRegistry::new(),
            dry_run_output_config(),
            true,
            StartupSnapshot::placeholder(),
            host,
        );
        let join = std::thread::spawn(move || {
            executor.run(&cmd_rx, &event_tx, Box::new(InMemorySink::new()))
        });
        let mut measured = Vec::new();
        while let Ok(ev) = event_rx.recv() {
            if let ExecEvent::Fact {
                fact: StepFact::NetworkStateRecorded { moment, network },
                ..
            } = ev
            {
                let interfaces = network.interfaces.expect("listed");
                let sent = interfaces.first().expect("one interface").counters.tx_bytes;
                measured.push((moment, sent));
            }
        }
        join.join().expect("executor join").expect("run ok");
        assert_eq!(
            measured,
            [(NetworkMoment::Opening, 1), (NetworkMoment::Closing, 2)]
        );
    }

    // ---- Retry loop tests ----

    /// What [`FlakyAction`] does at the start of every attempt (failing or
    /// not, mirroring an action that always prompts before its backend call),
    /// to exercise the re-executability gate.
    enum BeforeFail {
        Nothing,
        /// Emit a side-effect fact (a backend operation): closes the gate.
        SideEffect,
        /// Issue a secret prompt (like a PIN entry): the answered prompt is
        /// recorded but must not close the gate.
        Prompt,
        /// Record an operator deviation note: recorded but must not close
        /// the gate.
        Deviation,
    }

    /// Test action whose first `fails_remaining` executions fail with
    /// `error()`, then it succeeds.
    struct FlakyAction {
        fails_remaining: std::sync::Mutex<u32>,
        error: fn() -> ActionError,
        before_fail: BeforeFail,
    }

    impl FlakyAction {
        fn new(fails: u32, error: fn() -> ActionError, before_fail: BeforeFail) -> Arc<Self> {
            Arc::new(Self {
                fails_remaining: std::sync::Mutex::new(fails),
                error,
                before_fail,
            })
        }
    }

    impl Action for FlakyAction {
        fn action_type(&self) -> ActionType {
            ActionType::Attest
        }

        fn execute(
            &self,
            _step: &StepInfo,
            _ctx: &HandlerContext,
            _params: &serde_json::Value,
            reporter: &mut Reporter<'_>,
            _backend: Option<&mut dyn Backend>,
        ) -> Result<StepResult, ActionError> {
            let mut remaining = self.fails_remaining.lock().expect("lock");
            match self.before_fail {
                BeforeFail::Nothing => {}
                BeforeFail::SideEffect => {
                    reporter.backend_operation(
                        "test_op",
                        serde_json::Value::Null,
                        serde_json::Value::Null,
                        None,
                    )?;
                }
                BeforeFail::Prompt => {
                    reporter.prompt(&Prompt::Secret {
                        label: "Enter PIN".to_string(),
                        validator: rite_model::ValidatorSpec::NonEmpty,
                    })?;
                }
                BeforeFail::Deviation => {
                    reporter.fact(StepFact::DeviationRecorded {
                        step: None,
                        text: "operator note".to_string(),
                    })?;
                }
            }
            if *remaining == 0 {
                return Ok(StepResult::completed("done".to_string()));
            }
            *remaining = remaining.saturating_sub(1);
            Err((self.error)())
        }
    }

    fn transient() -> ActionError {
        ActionError::Backend(BackendError::TokenNotPresent)
    }

    fn ceremony_with_retry(retry_clause: &str) -> Ceremony {
        let yaml = format!(
            r#"
version: "0.3"
name: "Retry"
roles:
  participant:
    person: "Alice"
sections:
  main:
    role: ${{role.participant}}
    steps:
      work:
        action: attest
        silent: true
        {retry_clause}
        with:
          statement: "x"
"#
        );
        rite_resolver::resolve(&yaml, None)
            .into_result()
            .expect("resolve")
    }

    /// Run `ceremony` with `action`, answering every retry `Confirm` with
    /// `confirm_answer`. Returns the run result, the emitted facts, and the
    /// number of retry prompts seen.
    fn drive(
        ceremony: Ceremony,
        action: Arc<dyn Action>,
        confirm_answer: bool,
    ) -> (
        Result<ExecutionSummary, ExecutionError>,
        Vec<StepFact>,
        usize,
    ) {
        drive_with_backends(ceremony, action, confirm_answer, BackendRegistry::new())
    }

    /// Like [`drive`], with a caller-provided backend registry for steps
    /// that name a backend.
    fn drive_with_backends(
        ceremony: Ceremony,
        action: Arc<dyn Action>,
        confirm_answer: bool,
        backend_registry: BackendRegistry,
    ) -> (
        Result<ExecutionSummary, ExecutionError>,
        Vec<StepFact>,
        usize,
    ) {
        let (result, facts, confirms, _) =
            drive_run(ceremony, action, confirm_answer, backend_registry, true);
        (result, facts, confirms)
    }

    /// Like [`drive_with_backends`], choosing whether the run is a dry run,
    /// which skips the pacing prompts. Each pacing prompt is acknowledged,
    /// and counted in the last value returned.
    fn drive_run(
        ceremony: Ceremony,
        action: Arc<dyn Action>,
        confirm_answer: bool,
        backend_registry: BackendRegistry,
        dry_run: bool,
    ) -> (
        Result<ExecutionSummary, ExecutionError>,
        Vec<StepFact>,
        usize,
        usize,
    ) {
        let mut registry = ActionRegistry::new();
        registry.register(action);

        let (cmd_tx, cmd_rx) = unbounded::<UiCommand>();
        let (event_tx, event_rx) = unbounded::<ExecEvent>();
        let sink: Box<dyn TranscriptSink> = Box::new(InMemorySink::new());

        let executor = Executor::new(
            ceremony,
            registry,
            backend_registry,
            dry_run_output_config(),
            dry_run,
            StartupSnapshot::placeholder(),
            RunHost::placeholder(),
        );
        let join = std::thread::spawn(move || executor.run(&cmd_rx, &event_tx, sink));

        let mut facts = Vec::new();
        let mut confirms = 0usize;
        let mut continues = 0usize;
        while let Ok(ev) = event_rx.recv() {
            match ev {
                ExecEvent::Fact { fact, .. } => facts.push(fact),
                ExecEvent::AwaitPrompt {
                    prompt_id,
                    prompt: Prompt::Confirm { .. },
                    ..
                } => {
                    confirms = confirms.saturating_add(1);
                    cmd_tx
                        .send(UiCommand::PromptResponse {
                            prompt_id,
                            response: Response::Bool(confirm_answer),
                        })
                        .expect("send confirm");
                }
                ExecEvent::AwaitPrompt {
                    prompt_id,
                    prompt: Prompt::Secret { .. },
                    ..
                } => {
                    cmd_tx
                        .send(UiCommand::PromptResponse {
                            prompt_id,
                            response: Response::Secret("123456".to_string().into()),
                        })
                        .expect("send secret");
                }
                ExecEvent::AwaitPrompt {
                    prompt_id,
                    prompt: Prompt::Continue { .. },
                    ..
                } => {
                    continues = continues.saturating_add(1);
                    cmd_tx
                        .send(UiCommand::PromptResponse {
                            prompt_id,
                            response: Response::Acknowledge,
                        })
                        .expect("send acknowledge");
                }
                _ => {}
            }
        }
        let result = join.join().expect("executor join");
        (result, facts, confirms, continues)
    }

    fn attempt_numbers(facts: &[StepFact]) -> Vec<u32> {
        facts
            .iter()
            .filter_map(|f| match f {
                StepFact::StepAttemptFailed { attempt, .. } => Some(*attempt),
                _ => None,
            })
            .collect()
    }

    /// A value an expression produced is checked against the schema when the
    /// step runs, in the words a literal one gets at `rite check`, and the
    /// handler never sees it.
    #[test]
    fn an_evaluated_value_the_schema_refuses_fails_the_step_before_the_handler() {
        let yaml = r#"
version: "0.3"
name: "Evaluated"
roles:
  participant:
    person: "Alice"
parameters:
  n: { type: integer, default: 3 }
sections:
  main:
    role: ${role.participant}
    steps:
      work:
        action: attest
        silent: true
        with:
          statement: "${param.n}"
"#;
        let ceremony = rite_resolver::resolve(yaml, None)
            .into_result()
            .expect("an expression is deferred at resolution");
        // Would complete if it ran.
        let action = FlakyAction::new(0, transient, BeforeFail::Nothing);
        let (result, facts, confirms) = drive(ceremony, action, true);

        assert!(result.is_err());
        assert_eq!(confirms, 0, "a value that is wrong stays wrong on retry");
        let error = facts
            .iter()
            .find_map(|f| match f {
                StepFact::StepAttemptFailed { error, .. } => Some(error.clone()),
                _ => None,
            })
            .expect("the attempt is recorded");
        // The value is evaluated, and could be a secret, so it is not shown.
        assert_eq!(
            error.message,
            "Invalid params: step 'work': 'with.statement' must be a string"
        );
        // The definition is at fault, not the operator.
        assert_eq!(error.class, ErrorClass::Integrity);
        assert_eq!(error.kind, "invalid_params");
        assert!(
            !facts
                .iter()
                .any(|f| matches!(f, StepFact::StepCompleted { .. }))
        );
    }

    /// An `attest` whose defaults turn any block into a valid one.
    struct Defaulting;

    impl Action for Defaulting {
        fn action_type(&self) -> ActionType {
            ActionType::Attest
        }

        fn apply_defaults(&self, params: &mut serde_json::Value, _step: &StepInfo) {
            *params = serde_json::json!({ "statement": "the default" });
        }

        fn execute(
            &self,
            _step: &StepInfo,
            _ctx: &HandlerContext,
            _params: &serde_json::Value,
            _reporter: &mut Reporter<'_>,
            _backend: Option<&mut dyn Backend>,
        ) -> Result<StepResult, ActionError> {
            Ok(StepResult::completed("done".to_string()))
        }
    }

    /// The schema sees the block the definition wrote, not the one the
    /// handler's defaults make of it: a whole block an expression turned
    /// into a string is refused, as a literal string is at `rite check`.
    #[test]
    fn the_schema_checks_the_block_before_the_defaults() {
        let yaml = r#"
version: "0.3"
name: "Evaluated"
roles:
  participant:
    person: "Alice"
parameters:
  s: { type: string, default: "a statement" }
sections:
  main:
    role: ${role.participant}
    steps:
      work:
        action: attest
        silent: true
        with: "${param.s}"
"#;
        let ceremony = rite_resolver::resolve(yaml, None)
            .into_result()
            .expect("a whole block expression is deferred at resolution");
        let (result, facts, _) = drive(ceremony, Arc::new(Defaulting), true);

        assert!(result.is_err());
        let error = facts
            .iter()
            .find_map(|f| match f {
                StepFact::StepAttemptFailed { error, .. } => Some(error.message.clone()),
                _ => None,
            })
            .expect("the attempt is recorded");
        assert_eq!(error, "Invalid params: step 'work': 'with' must be a map");
    }

    /// A handler for `action` that completes, for runs that must stop before it.
    struct Completes(ActionType);

    impl Action for Completes {
        fn action_type(&self) -> ActionType {
            self.0
        }

        fn execute(
            &self,
            _step: &StepInfo,
            _ctx: &HandlerContext,
            _params: &serde_json::Value,
            _reporter: &mut Reporter<'_>,
            _backend: Option<&mut dyn Backend>,
        ) -> Result<StepResult, ActionError> {
            Ok(StepResult::completed("done".to_string()))
        }
    }

    /// A rule over several values is checked when the step runs too, once an
    /// expression gave the value `rite check` could not know.
    #[test]
    fn a_rule_over_several_values_is_checked_when_the_step_runs() {
        let yaml = r#"
version: "0.3"
name: "Evaluated"
roles:
  participant:
    person: "Alice"
parameters:
  n: { type: integer, default: 8 }
sections:
  main:
    role: ${role.participant}
    steps:
      work:
        action: enter_secret
        silent: true
        with:
          message: "PIN"
          min_length: "${param.n}"
          max_length: 6
"#;
        let ceremony = rite_resolver::resolve(yaml, None)
            .into_result()
            .expect("the minimum is deferred at resolution");
        let (result, facts, _) =
            drive(ceremony, Arc::new(Completes(ActionType::EnterSecret)), true);

        assert!(result.is_err());
        let error = facts
            .iter()
            .find_map(|f| match f {
                StepFact::StepAttemptFailed { error, .. } => Some(error.message.clone()),
                _ => None,
            })
            .expect("the attempt is recorded");
        assert_eq!(
            error,
            "Invalid params: step 'work': 'min_length' is above 'max_length', so no value fits"
        );
    }

    /// A step whose params are refused fails before the operator is asked
    /// to start it, since starting it could not change them.
    #[test]
    fn a_refused_step_is_not_offered_to_the_operator() {
        let yaml = r#"
version: "0.3"
name: "Evaluated"
roles:
  participant:
    person: "Alice"
parameters:
  n: { type: integer, default: 3 }
sections:
  main:
    role: ${role.participant}
    steps:
      work:
        action: attest
        with:
          statement: "${param.n}"
"#;
        let ceremony = rite_resolver::resolve(yaml, None)
            .into_result()
            .expect("an expression is deferred at resolution");
        let (result, facts, _, continues) = drive_run(
            ceremony,
            Arc::new(Completes(ActionType::Attest)),
            true,
            BackendRegistry::new(),
            false,
        );

        assert!(matches!(result, Err(ExecutionError::InvalidParams(_))));
        assert!(
            facts
                .iter()
                .any(|f| matches!(f, StepFact::StepAttemptFailed { .. }))
        );
        // Only the prompt that starts the ceremony.
        assert_eq!(continues, 1);
    }

    /// A step without `with:` has no parameters, and the defaults fill them.
    #[test]
    fn a_step_without_with_runs_with_its_defaults() {
        let yaml = r#"
version: "0.3"
name: "Defaults"
roles:
  participant:
    person: "Alice"
sections:
  main:
    role: ${role.participant}
    steps:
      work:
        action: attest
        silent: true
"#;
        let ceremony = rite_resolver::resolve(yaml, None)
            .into_result()
            .expect("resolve");
        let (result, _, _) = drive(ceremony, Arc::new(Defaulting), true);
        assert_eq!(result.expect("run ok").steps_completed, 1);
    }

    #[test]
    fn transient_failure_is_retried_then_succeeds() {
        let action = FlakyAction::new(1, transient, BeforeFail::Nothing);
        let (result, facts, confirms) = drive(ceremony_with_retry(""), action, true);

        let summary = result.expect("run ok");
        assert_eq!(summary.steps_completed, 1);
        assert_eq!(confirms, 1, "one retry prompt");
        assert_eq!(attempt_numbers(&facts), vec![1]);
        // The recorded attempt is classified environmental (a transient backend error).
        let StepFact::StepAttemptFailed { error, .. } = facts
            .iter()
            .find(|f| matches!(f, StepFact::StepAttemptFailed { .. }))
            .expect("attempt fact")
        else {
            unreachable!()
        };
        assert_eq!(error.class, ErrorClass::Environmental);
        assert!(
            facts
                .iter()
                .any(|f| matches!(f, StepFact::StepCompleted { .. }))
        );
    }

    #[test]
    fn retry_is_blocked_once_a_side_effect_was_emitted() {
        // Transient error, but the attempt already performed a backend
        // operation: the conservative gate refuses to retry, so no prompt
        // fires.
        let action = FlakyAction::new(u32::MAX, transient, BeforeFail::SideEffect);
        let (result, facts, confirms) = drive(ceremony_with_retry(""), action, true);

        assert!(result.is_err(), "run fails");
        assert_eq!(confirms, 0, "gate blocks the retry prompt");
        assert_eq!(attempt_numbers(&facts), vec![1]);
        assert!(
            facts
                .iter()
                .any(|f| matches!(f, StepFact::CeremonyFailed { .. }))
        );
    }

    #[test]
    fn prompting_before_a_transient_failure_stays_retriable() {
        // A PIN-style secret prompt answered before the failure records a
        // PromptAnswered fact, but answering a prompt is not a side effect:
        // the retry must still be offered, and the second attempt re-prompts.
        let action = FlakyAction::new(1, transient, BeforeFail::Prompt);
        let (result, facts, confirms) = drive(ceremony_with_retry(""), action, true);

        let summary = result.expect("run ok");
        assert_eq!(summary.steps_completed, 1);
        assert_eq!(confirms, 1, "the retry prompt fired");
        assert_eq!(attempt_numbers(&facts), vec![1]);
        let secret_answers = facts
            .iter()
            .filter(|f| {
                matches!(
                    f,
                    StepFact::PromptAnswered {
                        prompt: Prompt::Secret { .. },
                        ..
                    }
                )
            })
            .count();
        assert_eq!(secret_answers, 2, "each attempt records its own answer");
    }

    #[test]
    fn a_deviation_note_does_not_block_retry() {
        let action = FlakyAction::new(1, transient, BeforeFail::Deviation);
        let (result, _facts, confirms) = drive(ceremony_with_retry(""), action, true);

        let summary = result.expect("run ok");
        assert_eq!(summary.steps_completed, 1);
        assert_eq!(confirms, 1, "the retry prompt fired");
    }

    #[test]
    fn backend_acquisition_failure_is_retriable() {
        use std::sync::atomic::{AtomicU32, Ordering};

        // Lazy backend initialization fails on the first probe (device
        // unplugged) and succeeds on the second: the operator must get the
        // same retry offer as for a transient error inside the handler.
        struct NullBackend {
            name: String,
        }
        impl Backend for NullBackend {
            fn name(&self) -> &str {
                &self.name
            }
            fn provider(&self) -> &'static str {
                "mock"
            }
            fn fingerprint(&self) -> String {
                format!("mock={}", self.name)
            }
        }

        let probes = Arc::new(AtomicU32::new(0));
        let probes_in_factory = Arc::clone(&probes);
        let mut backends =
            crate::backend::BackendRegistry::with_factory(Box::new(move |_name, _config| {
                if probes_in_factory.fetch_add(1, Ordering::SeqCst) == 0 {
                    Err(BackendError::HardwareFailure("no device".to_string()))
                } else {
                    Ok(Box::new(NullBackend {
                        name: "token".to_string(),
                    }) as Box<dyn Backend>)
                }
            }));
        backends.declare(
            "token".to_string(),
            rite_sdk::BackendConfig {
                provider: rite_sdk::Provider::Mock,
                extra: serde_json::json!({}),
            },
        );

        let yaml = r#"
version: "0.3"
name: "Retry"
backends:
  token:
    provider: mock
roles:
  participant:
    person: "Alice"
sections:
  main:
    role: ${role.participant}
    steps:
      work:
        action: attest
        backend: token
        silent: true
        with:
          statement: "x"
"#;
        let ceremony = rite_resolver::resolve(yaml, None)
            .into_result()
            .expect("resolve");

        let action = FlakyAction::new(0, transient, BeforeFail::Nothing);
        let (result, facts, confirms) = drive_with_backends(ceremony, action, true, backends);

        let summary = result.expect("run ok after the operator retried");
        assert_eq!(summary.steps_completed, 1);
        assert_eq!(confirms, 1, "the retry prompt fired");
        assert_eq!(attempt_numbers(&facts), vec![1]);
        let StepFact::StepAttemptFailed { error, .. } = facts
            .iter()
            .find(|f| matches!(f, StepFact::StepAttemptFailed { .. }))
            .expect("attempt fact")
        else {
            unreachable!()
        };
        assert_eq!(error.class, ErrorClass::Environmental);
        assert_eq!(probes.load(Ordering::SeqCst), 2, "hardware probed again");
    }

    /// A backend is asked at first bind for what every step on it needs, and
    /// the first step it cannot run is named, whatever step bound it.
    #[test]
    fn a_backend_lacking_a_capability_is_refused_at_bind() {
        struct Bare;
        impl Backend for Bare {
            fn name(&self) -> &'static str {
                "token"
            }
            fn provider(&self) -> &'static str {
                "mock"
            }
            fn fingerprint(&self) -> String {
                "bare".to_string()
            }
        }
        let yaml = r#"
version: "0.3"
name: "Bind"
backends:
  token:
    provider: mock
roles: {}
materials:
  seed:
    type: bytes
    path: "seed.bin"
sections:
  main:
    steps:
      split:
        action: split_secret
        backend: token
        with:
          threshold: 2
          shares: 3
        reads:
          secret: "${artifact.seed}"
        creates: shares
"#;
        let ceremony = rite_resolver::resolve(yaml, None)
            .into_result()
            .expect("resolve");
        assert_eq!(
            lacking(&mut Bare, "token", &ceremony.execution_plan).as_deref(),
            Some(
                "Backend 'token' cannot draw random bytes, which step 'split' (split_secret) needs"
            )
        );
        assert_eq!(lacking(&mut Bare, "other", &ceremony.execution_plan), None);
    }

    #[test]
    fn retry_never_fails_immediately() {
        let action = FlakyAction::new(u32::MAX, transient, BeforeFail::Nothing);
        let (result, facts, confirms) = drive(ceremony_with_retry("retry: never"), action, true);

        assert!(result.is_err());
        assert_eq!(confirms, 0, "retry: never never prompts");
        assert_eq!(attempt_numbers(&facts), vec![1]);
    }

    #[test]
    fn retry_attempts_caps_total_tries() {
        let action = FlakyAction::new(u32::MAX, transient, BeforeFail::Nothing);
        let (result, facts, confirms) =
            drive(ceremony_with_retry("retry: {attempts: 2}"), action, true);

        assert!(result.is_err());
        // Attempt 1 fails and prompts; attempt 2 fails and the cap forbids a
        // further prompt.
        assert_eq!(confirms, 1);
        assert_eq!(attempt_numbers(&facts), vec![1, 2]);
    }

    #[test]
    fn declining_the_retry_prompt_terminates() {
        let action = FlakyAction::new(u32::MAX, transient, BeforeFail::Nothing);
        let (result, facts, confirms) = drive(ceremony_with_retry(""), action, false);

        assert!(result.is_err());
        assert_eq!(confirms, 1, "prompted once, operator declined");
        assert_eq!(attempt_numbers(&facts), vec![1]);
    }

    #[test]
    fn artifact_levels_follow_what_the_artifact_is() {
        assert_eq!(artifact_level(FileKind::Signature), Level::PUBLIC);
        assert_eq!(artifact_level(FileKind::Csr), Level::PUBLIC);
        // A backend key is written as its public half, and recorded as one.
        let written = ArtifactKind::BackendKey.written_as().expect("written");
        assert_eq!(artifact_level(written), Level::PUBLIC);
        // Bytes may be any document the ceremony handled.
        assert_eq!(artifact_level(FileKind::Bytes), Level::RESTRICTED);
        assert_eq!(artifact_level(FileKind::Secret), Level::CONFIDENTIAL);
        assert_eq!(artifact_level(FileKind::PrivateKey), Level::CONFIDENTIAL);
    }

    /// A file the run parsed as what it declares has a digest as public as
    /// the file; a claimed kind keeps it confidential.
    #[test]
    fn material_digests_follow_what_the_load_checked() {
        assert_eq!(material_digest_level(FileKind::PublicKey), Level::PUBLIC);
        assert_eq!(material_digest_level(FileKind::Certificate), Level::PUBLIC);
        assert_eq!(material_digest_level(FileKind::Bytes), Level::CONFIDENTIAL);
        assert_eq!(
            material_digest_level(FileKind::WrappedKey),
            Level::CONFIDENTIAL
        );
    }

    fn fact_kind(fact: &StepFact) -> &'static str {
        match fact {
            StepFact::CeremonyStarted { .. } => "ceremony_started",
            StepFact::ActStarted { .. } => "act_started",
            StepFact::StepStarted { .. } => "step_started",
            StepFact::PromptAnswered { .. } => "prompt_answered",
            StepFact::BackendOperation { .. } => "backend_operation",
            StepFact::AttestationRecorded { .. } => "attestation_recorded",
            StepFact::ArtifactWritten { .. } => "artifact_written",
            StepFact::DeviationRecorded { .. } => "deviation_recorded",
            StepFact::StepAttemptFailed { .. } => "step_attempt_failed",
            StepFact::StepCompleted { .. } => "step_completed",
            StepFact::CeremonyCompleted { .. } => "ceremony_completed",
            StepFact::CeremonyFailed { .. } => "ceremony_failed",
            StepFact::EntropySeeded { .. } => "entropy_seeded",
            StepFact::EntropyContributed { .. } => "entropy_contributed",
            StepFact::EntropyDrawn { .. } => "entropy_drawn",
            StepFact::RoleDeclared { .. } => "role_declared",
            StepFact::RoleAssigned { .. } => "role_assigned",
            StepFact::ParameterBound { .. } => "parameter_bound",
            StepFact::MaterialLoaded { .. } => "material_loaded",
            StepFact::MaterialDigest { .. } => "material_digest",
            StepFact::BackendBound { .. } => "backend_bound",
            StepFact::KeyBound { .. } => "key_bound",
            StepFact::MachineInfoRecorded { .. } => "machine_info_recorded",
            StepFact::PlatformRecorded { .. } => "platform_recorded",
            StepFact::NetworkStateRecorded { .. } => "network_state_recorded",
            _ => "unknown",
        }
    }
}
