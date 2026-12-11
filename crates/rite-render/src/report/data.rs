//! Report data extraction from a verified [`StepFact`] stream.
//!
//! The output is a `serde::Serialize` snapshot consumed by the built-in
//! HTML renderer and, in the future, by template engines.

use rite_model::network::{NetworkMoment, NetworkState};
use rite_model::platform::Platform;
use rite_model::transcript::{AttestationAnchor, Prompt, ResponseRecord};
use rite_model::{ErrorClass, EventTime, StepFact, StepOutcome};
use serde::Serialize;
use std::collections::HashMap;

/// One line of a verified transcript, in recorded order: either a disclosed
/// fact or a withheld line whose content was redacted at its confidentiality
/// level.
#[derive(Debug, Clone)]
pub enum ReportEntry<'a> {
    /// A disclosed fact with its recorded timestamp.
    Fact {
        /// Wall-clock timestamp recorded on the line.
        at: EventTime,
        /// The fact payload.
        fact: &'a StepFact,
    },
    /// A line whose content was withheld in a disclosure.
    Withheld {
        /// Human-readable confidentiality level name (e.g. `restricted`, `confidential`).
        level: String,
    },
}

/// Metadata carried on line 1 (`TranscriptHeader`) of the transcript.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ReportRunMeta {
    /// Program and version that ran the ceremony (e.g. `"rite 0.10.0"`).
    pub producer: Option<String>,
    /// Random identifier of this run (32 lowercase hex digits).
    pub run_id: Option<String>,
    /// Whether this was a dry run (rehearsal record, never ceremony evidence).
    pub dry_run: bool,
}

/// Top-level report shape consumed by the renderer.
///
/// Built from a verified `StepFact` stream plus the transcript's final
/// fingerprint. All fields are derived from the stream; no ceremony YAML
/// is consulted.
#[derive(Debug, Clone, Serialize)]
pub struct ReportData {
    /// Display name of the ceremony, as recorded in `CeremonyStarted`.
    pub ceremony_name: String,
    /// SHA-256 digest of the ceremony YAML definition (`CeremonyStarted.template`), if seen.
    pub definition_digest: Option<String>,
    /// Hash fingerprint of the full transcript (sidecar value).
    pub transcript_fingerprint: String,
    /// Transcript header metadata (`producer`, `run_id`, `dry_run`).
    pub run_meta: ReportRunMeta,
    /// Final ceremony status.
    pub status: ReportStatus,
    /// UTC timestamp of ceremony start.
    pub started_at: EventTime,
    /// UTC timestamp of ceremony completion or failure, if reached.
    pub completed_at: Option<EventTime>,
    /// Wall-clock duration in seconds, when both ends are known.
    pub duration_seconds: Option<i64>,
    /// Failure summary, populated when `status == Failed`.
    pub failure: Option<ReportFailure>,
    /// Declared roles and assigned participants, in declaration order.
    pub roles: Vec<ReportRole>,
    /// Cryptographic backends and devices bound during the run.
    pub backends: Vec<ReportBackend>,
    /// Keys generated, imported, unwrapped, or pre-existing on devices during the run.
    pub keys: Vec<ReportKey>,
    /// Bound ceremony parameters.
    pub parameters: Vec<ReportParam>,
    /// Loaded materials (with file digests when disclosed).
    pub materials: Vec<ReportMaterial>,
    /// Summary of the ceremony entropy seed, if recorded.
    pub entropy_seed: Option<String>,
    /// Steps in execution order.
    pub steps: Vec<ReportStep>,
    /// Artifacts produced during the ceremony.
    pub artifacts: Vec<ReportArtifact>,
    /// Deviations recorded during the ceremony.
    pub deviations: Vec<ReportDeviation>,
    /// Set when the transcript is a disclosure: what it withholds.
    pub withheld: Option<ReportWithheld>,
    /// Withheld lines recorded outside any step (run-level metadata and closing).
    pub run_withheld: Vec<WithheldGroup>,
    /// Where the run happened. `None` when the transcript does not hold it,
    /// as in a disclosure below its level.
    pub platform: Option<Platform>,
    /// The network measurements, in the order they were recorded.
    pub network: Vec<ReportMeasurement>,
}

/// A declared role and, when disclosed, the person assigned to it.
#[derive(Debug, Clone, Serialize)]
pub struct ReportRole {
    /// Role identifier.
    pub id: String,
    /// Human-readable role display name.
    pub name: String,
    /// Assigned person (`RoleAssigned`, confidential), when disclosed.
    pub person: Option<String>,
}

/// A cryptographic backend or hardware device bound during the run.
#[derive(Debug, Clone, Serialize)]
pub struct ReportBackend {
    /// Backend name in the ceremony.
    pub name: String,
    /// Provider kind (`openssl`, `yubikey`, `piv`, `pkcs11`, …).
    pub provider: String,
    /// Identity reported by the backend (serial, firmware, software version).
    pub identity: String,
}

/// How a key in the report's key inventory entered the ceremony.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyOrigin {
    /// Newly generated by `generate_key`.
    Generated,
    /// Imported via `import_key`.
    Imported,
    /// Unwrapped from a wrapped key via `unwrap_key`.
    Unwrapped,
    /// Already present on a backend and bound via `KeyBound`.
    #[serde(rename = "pre-existing")]
    PreExisting,
}

/// One entry in the ceremony's key inventory (generated, imported, unwrapped,
/// or pre-existing on a backend).
#[derive(Debug, Clone, Serialize)]
pub struct ReportKey {
    /// How this key entered the ceremony.
    pub origin: KeyOrigin,
    /// Step label where the key was created or bound, if any.
    pub step_label: Option<String>,
    /// Step identifier where the key was created or bound, if any.
    pub step_id: Option<String>,
    /// Backend holding the key.
    pub backend: String,
    /// Backend key identifier (e.g. hex id or `piv:9c`).
    pub key_id: Option<String>,
    /// Key algorithm (e.g. `RSA-4096`, `ECDSA-P256`).
    pub algorithm: Option<String>,
    /// SHA-256 SPKI fingerprint of the public key, when applicable.
    pub fingerprint: Option<String>,
    /// Flattened key generation / policy settings recorded in the transcript.
    pub settings: Vec<(String, String)>,
    /// Hardware attestation verdict when `KeyAttested` corroborated this key.
    pub attested: Option<String>,
}

/// A parameter value bound for the run.
#[derive(Debug, Clone, Serialize)]
pub struct ReportParam {
    /// Parameter identifier.
    pub name: String,
    /// Stringified value.
    pub value: String,
}

/// A material loaded at ceremony start.
#[derive(Debug, Clone, Serialize)]
pub struct ReportMaterial {
    /// Material identifier.
    pub name: String,
    /// Physical or pre-provisioned identifier, if any.
    pub identifier: Option<String>,
    /// SHA-256 digest of file bytes, when disclosed.
    pub digest: Option<String>,
}

/// Adjacent withheld lines of the same confidentiality level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WithheldGroup {
    /// Confidentiality level name (e.g. `restricted`, `confidential`).
    pub level: String,
    /// Number of consecutive withheld lines at this level.
    pub count: usize,
}

/// A network measurement, from `NetworkStateRecorded`.
#[derive(Debug, Clone, Serialize)]
pub struct ReportMeasurement {
    /// When the measurement was taken in the run.
    pub moment: NetworkMoment,
    /// UTC timestamp of the measurement.
    pub recorded_at: EventTime,
    /// What was measured.
    pub state: NetworkState,
}

/// What a disclosed transcript withholds, stated on the report's face.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReportWithheld {
    /// Number of withheld facts.
    pub facts: usize,
    /// Names of the levels the withheld facts were recorded at, narrowest
    /// last.
    pub levels: Vec<String>,
}

/// Terminal status of a ceremony.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportStatus {
    /// `CeremonyCompleted` was recorded.
    Completed,
    /// `CeremonyFailed` was recorded.
    Failed,
    /// Neither terminal fact was seen, the run was cut off before completion.
    InProgress,
}

/// Failure summary, extracted from `CeremonyFailed`.
#[derive(Debug, Clone, Serialize)]
pub struct ReportFailure {
    /// Audit classification of the failure.
    pub class: ErrorClass,
    /// Stable error kind label.
    pub kind: String,
    /// Human-readable message.
    pub message: String,
}

/// A failed attempt of a step, recorded from `StepAttemptFailed`. Present when
/// a step was retried (or failed terminally after exhausting its retries).
#[derive(Debug, Clone, Serialize)]
pub struct ReportAttempt {
    /// 1-based attempt number within the step.
    pub attempt: u32,
    /// Audit classification of the attempt's error.
    pub class: ErrorClass,
    /// Stable error kind label.
    pub kind: String,
    /// Human-readable message.
    pub message: String,
    /// UTC timestamp when the attempt failed.
    pub failed_at: EventTime,
}

/// One evidence item recorded inside a step, keeping human statements and
/// machine operations distinct.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum ReportStepEvent {
    /// A human attestation statement (`AttestationRecorded`).
    Attestation {
        /// Role display name.
        role: String,
        /// Verbatim attested statement.
        statement: String,
    },
    /// A substantive human prompt response (`PromptAnswered`, excluding pure pacing pauses).
    Prompt {
        /// Question or label shown to the participant.
        label: String,
        /// Recorded answer summary (`Yes`, `"attest"`, `entered, not recorded`, …).
        answer: String,
        /// Whether the answer was a secret or reveal (never recorded).
        secret: bool,
    },
    /// A machine / backend cryptographic operation (`BackendOperation`).
    Operation {
        /// Operation kind (`generate_key`, `issue_certificate`, …).
        kind: String,
        /// Backend name, if any.
        backend: Option<String>,
        /// Flattened inputs.
        inputs: Vec<(String, String)>,
        /// Flattened outputs.
        outputs: Vec<(String, String)>,
        /// Fingerprint produced, if any.
        fingerprint: Option<String>,
    },
    /// A device key attestation check (`KeyAttested`).
    KeyAttested {
        /// Format (e.g. `piv`).
        format: String,
        /// Anchor trust (`trusted root` or `rehearsal root`).
        anchor: String,
        /// Attested public key SPKI fingerprint.
        key: String,
        /// Attested claims as key-value pairs.
        claims: Vec<(String, String)>,
        /// Requirements checked (`label`, `met`).
        requirements: Vec<(String, bool)>,
    },
    /// A wrap / encryption recipient recorded (`WrapRecipientRecorded`).
    WrapRecipient {
        /// Recipient artifact or material name.
        source: String,
        /// Recipient SPKI fingerprint.
        fingerprint: String,
        /// Whether the ceremony pinned the fingerprint in advance.
        declared: bool,
    },
    /// Deterministic entropy drawn from the ceremony source (`EntropyDrawn`).
    EntropyDrawn {
        /// Derivation path.
        path: String,
        /// Hex-encoded drawn value.
        value: String,
    },
    /// Host snapshot captured by a `machine_info` step (`MachineInfoRecorded`).
    MachineInfo {
        /// Flattened host fields.
        fields: Vec<(String, String)>,
    },
    /// Withheld transcript lines that occurred during this step.
    Withheld {
        /// Confidentiality level name.
        level: String,
        /// Number of consecutive withheld lines at this level.
        count: usize,
    },
}

/// Execution record for a single ceremony step.
#[derive(Debug, Clone, Serialize)]
pub struct ReportStep {
    /// Step identifier as declared in the DSL.
    pub step_id: String,
    /// Step label as authored in the DSL.
    pub label: String,
    /// Act identifier active when this step ran, if acts were recorded.
    pub act_id: Option<String>,
    /// Act label active when this step ran, if acts were recorded.
    pub act_label: Option<String>,
    /// Human-readable role name, as recorded in the transcript.
    pub role: String,
    /// UTC timestamp when the step started.
    pub started_at: EventTime,
    /// UTC timestamp when the step completed, when a `StepCompleted`
    /// fact was recorded.
    pub completed_at: Option<EventTime>,
    /// Step outcome status: `"completed"`, `"skipped"`, or `"in_progress"`.
    pub outcome_status: String,
    /// Message attached to the outcome, if any.
    pub outcome_message: Option<String>,
    /// Failed attempts before this step succeeded or was given up on.
    pub attempts: Vec<ReportAttempt>,
    /// Ordered evidence recorded while this step ran.
    pub events: Vec<ReportStepEvent>,
}

/// An artifact produced during the ceremony.
#[derive(Debug, Clone, Serialize)]
pub struct ReportArtifact {
    /// Step that produced the artifact.
    pub step_id: String,
    /// Step display label, when known.
    pub step_label: Option<String>,
    /// Artifact name as declared in the DSL.
    pub name: String,
    /// Declared file kind, if recorded.
    pub kind: Option<String>,
    /// File name under the run's `artifacts/` directory.
    pub file: String,
    /// `sha256:<hex>` of the file's bytes. `None` for opened content, whose
    /// digest the transcript does not record.
    pub digest: Option<String>,
}

/// A deviation logged by the operator during the ceremony.
#[derive(Debug, Clone, Serialize)]
pub struct ReportDeviation {
    /// Step in which the deviation was recorded.
    pub step_id: String,
    /// Step display label, when known.
    pub step_label: Option<String>,
    /// Verbatim deviation text.
    pub text: String,
    /// UTC timestamp when the deviation was recorded.
    pub recorded_at: EventTime,
}

/// Build a [`ReportData`] from a verified `StepFact` stream and the
/// transcript's final fingerprint.
///
/// `transcript_fingerprint` is expected to come from the same call to
/// the runtime's `read_verified_transcript` that produced `facts`.
#[must_use]
pub fn build_report_data<'a>(
    facts: impl IntoIterator<Item = (EventTime, &'a StepFact)>,
    transcript_fingerprint: &str,
) -> ReportData {
    build_report_data_from_entries(
        facts
            .into_iter()
            .map(|(at, fact)| ReportEntry::Fact { at, fact }),
        transcript_fingerprint,
    )
}

/// Build a [`ReportData`] from an ordered stream of disclosed facts and
/// withheld-line placeholders, preserving where each redaction occurred.
#[must_use]
pub fn build_report_data_from_entries<'a>(
    entries: impl IntoIterator<Item = ReportEntry<'a>>,
    transcript_fingerprint: &str,
) -> ReportData {
    let mut builder = Builder::new(transcript_fingerprint.to_string());
    for entry in entries {
        match entry {
            ReportEntry::Fact { at, fact } => builder.ingest(at, fact),
            ReportEntry::Withheld { level } => builder.ingest_withheld(level),
        }
    }
    builder.finish()
}

struct Builder {
    transcript_fingerprint: String,
    ceremony_name: String,
    definition_digest: Option<String>,
    started_at: Option<EventTime>,
    completed_at: Option<EventTime>,
    status: ReportStatus,
    failure: Option<ReportFailure>,
    roles: Vec<ReportRole>,
    role_index: HashMap<String, usize>,
    backends: Vec<ReportBackend>,
    keys: Vec<ReportKey>,
    parameters: Vec<ReportParam>,
    materials: Vec<ReportMaterial>,
    material_index: HashMap<String, usize>,
    entropy_seed: Option<String>,
    current_act_id: Option<String>,
    current_act_label: Option<String>,
    active_step: Option<usize>,
    steps: Vec<ReportStep>,
    step_index: HashMap<String, usize>,
    artifacts: Vec<ReportArtifact>,
    deviations: Vec<ReportDeviation>,
    run_withheld: Vec<WithheldGroup>,
    platform: Option<Platform>,
    network: Vec<ReportMeasurement>,
}

impl Builder {
    fn new(transcript_fingerprint: String) -> Self {
        Self {
            transcript_fingerprint,
            ceremony_name: String::new(),
            definition_digest: None,
            started_at: None,
            completed_at: None,
            status: ReportStatus::InProgress,
            failure: None,
            roles: Vec::new(),
            role_index: HashMap::new(),
            backends: Vec::new(),
            keys: Vec::new(),
            parameters: Vec::new(),
            materials: Vec::new(),
            material_index: HashMap::new(),
            entropy_seed: None,
            current_act_id: None,
            current_act_label: None,
            active_step: None,
            steps: Vec::new(),
            step_index: HashMap::new(),
            artifacts: Vec::new(),
            deviations: Vec::new(),
            run_withheld: Vec::new(),
            platform: None,
            network: Vec::new(),
        }
    }

    fn ingest_withheld(&mut self, level: String) {
        if let Some(step) = self.active_step.and_then(|idx| self.steps.get_mut(idx)) {
            if let Some(ReportStepEvent::Withheld {
                level: last_level,
                count,
            }) = step.events.last_mut()
                && *last_level == level
            {
                *count = count.saturating_add(1);
                return;
            }
            step.events
                .push(ReportStepEvent::Withheld { level, count: 1 });
        } else {
            if let Some(last) = self.run_withheld.last_mut()
                && last.level == level
            {
                last.count = last.count.saturating_add(1);
                return;
            }
            self.run_withheld.push(WithheldGroup { level, count: 1 });
        }
    }

    fn role_display_name(&self, role_id: &str) -> String {
        self.role_index
            .get(role_id)
            .and_then(|&idx| self.roles.get(idx))
            .map_or_else(|| role_id.to_string(), |r| r.name.clone())
    }

    fn step_label_for(&self, step_id: &str) -> Option<String> {
        self.step_index
            .get(step_id)
            .and_then(|&idx| self.steps.get(idx))
            .map(|s| s.label.clone())
    }

    fn push_step_event(&mut self, step_id: &str, event: ReportStepEvent) {
        if let Some(step) = self
            .step_index
            .get(step_id)
            .and_then(|&i| self.steps.get_mut(i))
        {
            step.events.push(event);
        }
    }

    // One arm per fact type the report reads.
    #[allow(clippy::too_many_lines)]
    fn ingest(&mut self, at: EventTime, fact: &StepFact) {
        match fact {
            StepFact::CeremonyStarted { name, template } => {
                self.ceremony_name.clone_from(name);
                self.definition_digest = Some(template.as_str().to_string());
                self.started_at = Some(at);
            }
            // The runner records one; the first, as `rite verify` shows.
            StepFact::PlatformRecorded { platform } => {
                if self.platform.is_none() {
                    self.platform = Some(platform.clone());
                }
            }
            StepFact::NetworkStateRecorded { moment, network } => {
                self.network.push(ReportMeasurement {
                    moment: *moment,
                    recorded_at: at,
                    state: network.clone(),
                });
            }
            StepFact::EntropySeeded {
                source,
                derivation,
                m,
            } => {
                let prefix: String = m.chars().take(16).collect();
                self.entropy_seed = Some(format!(
                    "{derivation}, source {source}, seed {prefix}\u{2026}"
                ));
            }
            StepFact::RoleDeclared { role, name } => {
                let id = role.as_str().to_string();
                if let Some(&idx) = self.role_index.get(&id) {
                    if let Some(existing) = self.roles.get_mut(idx) {
                        existing.name.clone_from(name);
                    }
                } else {
                    self.role_index.insert(id.clone(), self.roles.len());
                    self.roles.push(ReportRole {
                        id,
                        name: name.clone(),
                        person: None,
                    });
                }
            }
            StepFact::RoleAssigned { role, person } => {
                let id = role.as_str().to_string();
                if let Some(&idx) = self.role_index.get(&id) {
                    if let Some(existing) = self.roles.get_mut(idx) {
                        existing.person = Some(person.clone());
                    }
                } else {
                    self.role_index.insert(id.clone(), self.roles.len());
                    self.roles.push(ReportRole {
                        id: id.clone(),
                        name: id,
                        person: Some(person.clone()),
                    });
                }
            }
            StepFact::ParameterBound { name, value } => {
                self.parameters.push(ReportParam {
                    name: name.as_str().to_string(),
                    value: crate::html::json_value_to_string(value),
                });
            }
            StepFact::MaterialLoaded { name, identifier } => {
                let key = name.as_str().to_string();
                if let Some(&idx) = self.material_index.get(&key) {
                    if let Some(existing) = self.materials.get_mut(idx) {
                        existing.identifier.clone_from(identifier);
                    }
                } else {
                    self.material_index
                        .insert(key.clone(), self.materials.len());
                    self.materials.push(ReportMaterial {
                        name: key,
                        identifier: identifier.clone(),
                        digest: None,
                    });
                }
            }
            StepFact::MaterialDigest { name, digest } => {
                let key = name.as_str().to_string();
                if let Some(&idx) = self.material_index.get(&key) {
                    if let Some(existing) = self.materials.get_mut(idx) {
                        existing.digest = Some(digest.as_str().to_string());
                    }
                } else {
                    self.material_index
                        .insert(key.clone(), self.materials.len());
                    self.materials.push(ReportMaterial {
                        name: key,
                        identifier: None,
                        digest: Some(digest.as_str().to_string()),
                    });
                }
            }
            StepFact::BackendBound {
                name,
                provider,
                identity,
            } => {
                self.backends.push(ReportBackend {
                    name: name.clone(),
                    provider: provider.clone(),
                    identity: identity.clone(),
                });
            }
            StepFact::KeyBound {
                name,
                backend,
                key_id,
                algorithm,
                fingerprint,
                pinned,
            } => {
                self.keys.push(ReportKey {
                    origin: KeyOrigin::PreExisting,
                    step_label: self
                        .active_step
                        .and_then(|idx| self.steps.get(idx))
                        .map(|s| s.label.clone()),
                    step_id: self
                        .active_step
                        .and_then(|idx| self.steps.get(idx))
                        .map(|s| s.step_id.clone()),
                    backend: backend.clone(),
                    key_id: Some(key_id.clone()),
                    algorithm: Some(algorithm.to_string()),
                    fingerprint: Some(fingerprint.to_string()),
                    settings: vec![
                        ("material".to_string(), name.clone()),
                        (
                            "fingerprint_pinned".to_string(),
                            if *pinned { "yes" } else { "no" }.to_string(),
                        ),
                    ],
                    attested: None,
                });
            }
            StepFact::ActStarted { id, label } => {
                self.current_act_id = Some(id.as_str().to_string());
                self.current_act_label = Some(label.clone());
            }
            StepFact::StepStarted { id, label, role } => {
                let step_id = id.as_str().to_string();
                let idx = self.steps.len();
                self.step_index.insert(step_id.clone(), idx);
                self.active_step = Some(idx);
                let role = self.role_display_name(role.as_str());
                self.steps.push(ReportStep {
                    step_id,
                    label: label.clone(),
                    act_id: self.current_act_id.clone(),
                    act_label: self.current_act_label.clone(),
                    role,
                    started_at: at,
                    completed_at: None,
                    outcome_status: "in_progress".to_string(),
                    outcome_message: None,
                    attempts: Vec::new(),
                    events: Vec::new(),
                });
            }
            StepFact::PromptAnswered {
                step: Some(step_id),
                prompt,
                response,
            } => {
                if let Some((label, answer, secret)) = describe_prompt_answer(prompt, response) {
                    self.push_step_event(
                        step_id.as_str(),
                        ReportStepEvent::Prompt {
                            label,
                            answer,
                            secret,
                        },
                    );
                }
            }
            StepFact::BackendOperation {
                step,
                kind,
                backend,
                inputs,
                outputs,
                fingerprint,
            } => {
                let step_id = step.as_str();
                let flat_inputs = flatten_json(inputs);
                let flat_outputs = flatten_json(outputs);
                if matches!(kind.as_str(), "generate_key" | "import_key" | "unwrap_key") {
                    let origin = match kind.as_str() {
                        "generate_key" => KeyOrigin::Generated,
                        "import_key" => KeyOrigin::Imported,
                        _ => KeyOrigin::Unwrapped,
                    };
                    let algorithm = inputs
                        .get("algorithm")
                        .and_then(serde_json::Value::as_str)
                        .map(ToString::to_string);
                    let key_id = outputs
                        .get("key_id")
                        .and_then(serde_json::Value::as_str)
                        .or_else(|| inputs.get("slot").and_then(serde_json::Value::as_str))
                        .map(ToString::to_string);
                    let key_fp = fingerprint.clone().or_else(|| {
                        outputs
                            .get("public_key_fingerprint")
                            .and_then(serde_json::Value::as_str)
                            .map(ToString::to_string)
                    });
                    let settings = flat_inputs
                        .iter()
                        .filter(|(k, _)| k != "algorithm")
                        .cloned()
                        .collect();
                    self.keys.push(ReportKey {
                        origin,
                        step_label: self.step_label_for(step_id),
                        step_id: Some(step_id.to_string()),
                        backend: backend.clone().unwrap_or_else(|| "software".to_string()),
                        key_id,
                        algorithm,
                        fingerprint: key_fp,
                        settings,
                        attested: None,
                    });
                }
                self.push_step_event(
                    step_id,
                    ReportStepEvent::Operation {
                        kind: kind.clone(),
                        backend: backend.clone(),
                        inputs: flat_inputs,
                        outputs: flat_outputs,
                        fingerprint: fingerprint.clone(),
                    },
                );
            }
            StepFact::KeyAttested {
                step,
                format,
                key,
                anchor,
                claims,
                requirements,
                ..
            } => {
                let anchor_label = match anchor {
                    AttestationAnchor::Trusted => "trusted root",
                    AttestationAnchor::Rehearsal => "rehearsal root",
                };
                let key_fp = key.to_string();
                let verdict = format!("{format} ({anchor_label})");
                // Mark any earlier key entry (generated or pre-existing) with the
                // same SPKI fingerprint as corroborated by this hardware attestation.
                for k in &mut self.keys {
                    if k.fingerprint.as_deref() == Some(key_fp.as_str()) {
                        k.attested = Some(verdict.clone());
                    }
                }
                let origin = serde_json::to_value(claims.origin)
                    .ok()
                    .and_then(|v| v.as_str().map(ToString::to_string))
                    .unwrap_or_else(|| format!("{:?}", claims.origin));
                let mut claim_pairs = vec![("origin".to_string(), origin)];
                if let Some(a) = &claims.authentication {
                    claim_pairs.push(("authentication".to_string(), a.clone()));
                }
                if let Some(p) = &claims.presence {
                    claim_pairs.push(("presence".to_string(), p.clone()));
                }
                if let Some(fw) = &claims.firmware {
                    claim_pairs.push(("firmware".to_string(), fw.clone()));
                }
                if let Some(ff) = &claims.form_factor {
                    claim_pairs.push(("form_factor".to_string(), ff.clone()));
                }
                if !claims.certifications.is_empty() {
                    claim_pairs.push((
                        "certifications".to_string(),
                        claims.certifications.join(", "),
                    ));
                }
                let req_list = requirements
                    .iter()
                    .map(|r| {
                        let observed = r.observed.as_deref().unwrap_or("none");
                        (format!("{} = {observed}", r.claim), r.met)
                    })
                    .collect();
                self.push_step_event(
                    step.as_str(),
                    ReportStepEvent::KeyAttested {
                        format: format.clone(),
                        anchor: anchor_label.to_string(),
                        key: key_fp,
                        claims: claim_pairs,
                        requirements: req_list,
                    },
                );
            }
            StepFact::WrapRecipientRecorded {
                step,
                source,
                fingerprint,
                declared,
                ..
            } => {
                self.push_step_event(
                    step.as_str(),
                    ReportStepEvent::WrapRecipient {
                        source: source.clone(),
                        fingerprint: fingerprint.to_string(),
                        declared: *declared,
                    },
                );
            }
            StepFact::AttestationRecorded {
                step,
                role,
                statement,
            } => {
                let role_name = self.role_display_name(role.as_str());
                self.push_step_event(
                    step.as_str(),
                    ReportStepEvent::Attestation {
                        role: role_name,
                        statement: statement.clone(),
                    },
                );
            }
            StepFact::EntropyDrawn { step, path, value } => {
                self.push_step_event(
                    step.as_str(),
                    ReportStepEvent::EntropyDrawn {
                        path: path.clone(),
                        value: value.clone(),
                    },
                );
            }
            StepFact::MachineInfoRecorded { step, info } => {
                self.push_step_event(
                    step.as_str(),
                    ReportStepEvent::MachineInfo {
                        fields: flatten_json(info),
                    },
                );
            }
            StepFact::StepAttemptFailed {
                step,
                attempt,
                error,
            } => {
                if let Some(report_step) = self
                    .step_index
                    .get(step.as_str())
                    .and_then(|&i| self.steps.get_mut(i))
                {
                    report_step.attempts.push(ReportAttempt {
                        attempt: *attempt,
                        class: error.class,
                        kind: error.kind.clone(),
                        message: error.message.clone(),
                        failed_at: at,
                    });
                }
            }
            StepFact::StepCompleted { id, outcome } => {
                if let Some(step) = self
                    .step_index
                    .get(id.as_str())
                    .and_then(|&i| self.steps.get_mut(i))
                {
                    step.completed_at = Some(at);
                    let (status, message) = describe_outcome(outcome);
                    step.outcome_status = status;
                    step.outcome_message = message;
                }
                self.active_step = None;
            }
            StepFact::ArtifactWritten {
                step,
                name,
                file,
                kind,
                digest,
            } => {
                let step_id = step.as_str().to_string();
                let step_label = self.step_label_for(&step_id);
                self.artifacts.push(ReportArtifact {
                    step_id,
                    step_label,
                    name: name.clone(),
                    kind: kind.map(|k| k.to_string()),
                    file: file.clone(),
                    digest: digest.as_ref().map(|d| d.as_str().to_string()),
                });
            }
            StepFact::DeviationRecorded { step, text } => {
                let step_id = step
                    .as_ref()
                    .map(|s| s.as_str().to_string())
                    .unwrap_or_default();
                let step_label = (!step_id.is_empty())
                    .then(|| self.step_label_for(&step_id))
                    .flatten();
                self.deviations.push(ReportDeviation {
                    step_id,
                    step_label,
                    text: text.clone(),
                    recorded_at: at,
                });
            }
            StepFact::CeremonyCompleted {} => {
                self.status = ReportStatus::Completed;
                self.completed_at = Some(at);
                self.active_step = None;
            }
            StepFact::CeremonyFailed { error } => {
                self.status = ReportStatus::Failed;
                self.completed_at = Some(at);
                self.active_step = None;
                self.failure = Some(ReportFailure {
                    class: error.class,
                    kind: error.kind.clone(),
                    message: error.message.clone(),
                });
            }
            _ => {}
        }
    }

    fn finish(self) -> ReportData {
        let duration_seconds = match (self.started_at, self.completed_at) {
            (Some(start), Some(end)) => {
                Some(end.timestamp().duration_since(start.timestamp()).as_secs())
            }
            _ => None,
        };
        ReportData {
            ceremony_name: self.ceremony_name,
            definition_digest: self.definition_digest,
            transcript_fingerprint: self.transcript_fingerprint,
            run_meta: ReportRunMeta::default(),
            status: self.status,
            // A report of a transcript with no facts has no start; it shows when
            // it was made, or the epoch if the host clock has no usable time.
            started_at: self
                .started_at
                .or_else(|| EventTime::now().ok())
                .unwrap_or(EventTime::UNIX_EPOCH),
            completed_at: self.completed_at,
            duration_seconds,
            failure: self.failure,
            roles: self.roles,
            backends: self.backends,
            keys: self.keys,
            parameters: self.parameters,
            materials: self.materials,
            entropy_seed: self.entropy_seed,
            steps: self.steps,
            artifacts: self.artifacts,
            deviations: self.deviations,
            withheld: None,
            run_withheld: self.run_withheld,
            platform: self.platform,
            network: self.network,
        }
    }
}

/// Turn a substantive `PromptAnswered` fact into `(label, answer, secret)`.
/// Returns `None` for pure pacing pauses (`Prompt::Continue`).
fn describe_prompt_answer(
    prompt: &Prompt,
    response: &ResponseRecord,
) -> Option<(String, String, bool)> {
    match prompt {
        Prompt::Confirm { question, .. } => {
            let answer = match response {
                ResponseRecord::Bool { value: true } => "Yes".to_string(),
                ResponseRecord::Bool { value: false } => "No".to_string(),
                _ => "acknowledged".to_string(),
            };
            Some((question.clone(), answer, false))
        }
        Prompt::Text { label, .. } | Prompt::Literal { label, .. } => {
            let answer = match response {
                ResponseRecord::Text { value } => format!("\"{value}\""),
                ResponseRecord::SecretRedacted {} => "entered (not recorded)".to_string(),
                ResponseRecord::Bool { value } => value.to_string(),
                ResponseRecord::Acknowledged => "acknowledged".to_string(),
                _ => "recorded".to_string(),
            };
            Some((label.clone(), answer, false))
        }
        Prompt::Secret { label, .. } => Some((label.clone(), "secret entered".to_string(), true)),
        Prompt::Reveal { label, .. } => Some((
            label.clone(),
            "value revealed and acknowledged".to_string(),
            true,
        )),
        Prompt::EnterRows { label, format, .. } => {
            Some((label.clone(), format!("{format} rows entered"), true))
        }
        // Pure pacing pauses carry no audit evidence and are omitted.
        Prompt::Continue { .. } => None,
        // `Prompt` is `#[non_exhaustive]`: record any future prompt variant generically
        // rather than dropping it silently.
        _ => Some(("Prompt".to_string(), "answered".to_string(), false)),
    }
}

/// Flatten a JSON object into sorted dotted `(key, value)` display pairs.
fn flatten_json(value: &serde_json::Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    flatten_json_rec("", value, &mut out);
    out
}

fn flatten_json_rec(prefix: &str, value: &serde_json::Value, out: &mut Vec<(String, String)>) {
    match value {
        serde_json::Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            for (k, v) in entries {
                let next = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                flatten_json_rec(&next, v, out);
            }
        }
        serde_json::Value::Array(items) => {
            if !prefix.is_empty() {
                let joined = items
                    .iter()
                    .map(crate::html::json_value_to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                out.push((prefix.to_string(), joined));
            }
        }
        other => {
            if !prefix.is_empty() {
                out.push((prefix.to_string(), crate::html::json_value_to_string(other)));
            }
        }
    }
}

fn describe_outcome(outcome: &StepOutcome) -> (String, Option<String>) {
    match outcome {
        StepOutcome::Completed { message } => ("completed".to_string(), Some(message.clone())),
        _ => ("unknown".to_string(), None),
    }
}

/// Format a duration in seconds as a short human string (e.g. `2m 7s`).
///
/// Exposed for renderer reuse; not part of the public report data.
#[must_use]
pub(crate) fn format_duration(seconds: i64) -> String {
    let total = seconds.max(0);
    let hours = total / 3600;
    let minutes = (total % 3600) / 60;
    let seconds = total % 60;
    if hours > 0 {
        format!("{hours}h {minutes}m {seconds}s")
    } else if minutes > 0 {
        format!("{minutes}m {seconds}s")
    } else {
        format!("{seconds}s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rite_model::{
        ActId, EventTime, FileKind, KeyFingerprint, MaterialId, ParamId, RoleId, Sha256Digest,
        StepId,
        transcript::{Prompt, ResponseRecord, StepFact, StepOutcome},
    };
    use serde_json::json;

    fn ts(s: &str) -> EventTime {
        s.parse().expect("valid timestamp")
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn extracts_run_context_key_inventory_attestation_and_step_events() {
        let key_fp: KeyFingerprint =
            "sha256:1dfea15e7b29e7199e27206b377565538acea75c7d5b3925c5921247044ec908"
                .parse()
                .expect("valid fp");
        let tpl_digest = Sha256Digest::parse(
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .expect("valid digest");
        let mat_digest = Sha256Digest::parse(
            "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        )
        .expect("valid digest");
        let key_attested: StepFact = serde_json::from_value(json!({
            "type": "key_attested",
            "step": "attest_key",
            "attestation": "signing_key_attestation",
            "format": "piv",
            "digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
            "key": key_fp.to_string(),
            "chain": ["sha256:2222222222222222222222222222222222222222222222222222222222222222"],
            "roots": ["sha256:3333333333333333333333333333333333333333333333333333333333333333"],
            "checked_at": "2026-12-10T14:00:09Z",
            "verifier": "OpenSSL 3.6.0",
            "anchor": "trusted",
            "claims": {
                "origin": "generated",
                "authentication": "per_use",
                "presence": "cached",
                "firmware": "5.7.1",
                "form_factor": "usb_a_keychain",
                "certifications": ["FIPS 140-3"]
            },
            "requirements": [
                { "claim": "origin", "met": true, "observed": "generated" }
            ]
        }))
        .expect("key_attested");

        let facts = vec![
            (
                ts("2026-12-10T14:00:00.000000Z"),
                StepFact::CeremonyStarted {
                    name: "YubiKey Ceremony".to_string(),
                    template: tpl_digest,
                },
            ),
            (
                ts("2026-12-10T14:00:00.100000Z"),
                StepFact::RoleDeclared {
                    role: RoleId::new("officer"),
                    name: "Crypto Officer".to_string(),
                },
            ),
            (
                ts("2026-12-10T14:00:00.200000Z"),
                StepFact::RoleAssigned {
                    role: RoleId::new("officer"),
                    person: "Alice".to_string(),
                },
            ),
            (
                ts("2026-12-10T14:00:00.300000Z"),
                StepFact::BackendBound {
                    name: "token".to_string(),
                    provider: "yubikey".to_string(),
                    identity: "YubiKey 5C serial 12345678".to_string(),
                },
            ),
            (
                ts("2026-12-10T14:00:00.400000Z"),
                StepFact::ParameterBound {
                    name: ParamId::new("ceremony_date"),
                    value: json!("2026-12-10"),
                },
            ),
            (
                ts("2026-12-10T14:00:00.500000Z"),
                StepFact::MaterialLoaded {
                    name: MaterialId::new("roots"),
                    identifier: Some("yubico-roots.pem".to_string()),
                },
            ),
            (
                ts("2026-12-10T14:00:00.600000Z"),
                StepFact::MaterialDigest {
                    name: MaterialId::new("roots"),
                    digest: mat_digest,
                },
            ),
            (
                ts("2026-12-10T14:00:01.000000Z"),
                StepFact::ActStarted {
                    id: ActId::new("act1"),
                    label: "Key Generation".to_string(),
                },
            ),
            (
                ts("2026-12-10T14:00:02.000000Z"),
                StepFact::StepStarted {
                    id: StepId::new("gen_key"),
                    label: "1.1".to_string(),
                    role: RoleId::new("officer"),
                },
            ),
            (
                ts("2026-12-10T14:00:03.000000Z"),
                StepFact::PromptAnswered {
                    step: Some(StepId::new("gen_key")),
                    prompt: Prompt::Continue {
                        hint: Some("Press enter".to_string()),
                    },
                    response: ResponseRecord::Acknowledged,
                },
            ),
            (
                ts("2026-12-10T14:00:04.000000Z"),
                StepFact::PromptAnswered {
                    step: Some(StepId::new("gen_key")),
                    prompt: Prompt::Confirm {
                        question: "Ready?".to_string(),
                        default: None,
                    },
                    response: ResponseRecord::Bool { value: true },
                },
            ),
            (
                ts("2026-12-10T14:00:05.000000Z"),
                StepFact::BackendOperation {
                    step: StepId::new("gen_key"),
                    backend: Some("token".to_string()),
                    kind: "generate_key".to_string(),
                    inputs: json!({
                        "algorithm": "ECDSA-P256",
                        "slot": "9c",
                        "policy": { "extractable": false }
                    }),
                    outputs: json!({ "key_id": "piv:9c" }),
                    fingerprint: Some(key_fp.to_string()),
                },
            ),
            (
                ts("2026-12-10T14:00:06.000000Z"),
                StepFact::ArtifactWritten {
                    step: StepId::new("gen_key"),
                    name: "pub".to_string(),
                    file: "pub.pem".to_string(),
                    kind: Some(FileKind::PublicKey),
                    digest: None,
                },
            ),
            (
                ts("2026-12-10T14:00:07.000000Z"),
                StepFact::StepCompleted {
                    id: StepId::new("gen_key"),
                    outcome: StepOutcome::Completed {
                        message: "Generated".to_string(),
                    },
                },
            ),
            (
                ts("2026-12-10T14:00:08.000000Z"),
                StepFact::StepStarted {
                    id: StepId::new("attest_key"),
                    label: "1.2".to_string(),
                    role: RoleId::new("officer"),
                },
            ),
            (ts("2026-12-10T14:00:09.000000Z"), key_attested),
            (
                ts("2026-12-10T14:00:10.000000Z"),
                StepFact::AttestationRecorded {
                    step: StepId::new("attest_key"),
                    role: RoleId::new("officer"),
                    statement: "Device serial matches.".to_string(),
                },
            ),
            (
                ts("2026-12-10T14:00:11.000000Z"),
                StepFact::DeviationRecorded {
                    step: Some(StepId::new("attest_key")),
                    text: "Paused to verify label.".to_string(),
                },
            ),
            (
                ts("2026-12-10T14:00:12.000000Z"),
                StepFact::StepCompleted {
                    id: StepId::new("attest_key"),
                    outcome: StepOutcome::Completed {
                        message: "Attested".to_string(),
                    },
                },
            ),
            (
                ts("2026-12-10T14:00:13.000000Z"),
                StepFact::CeremonyCompleted {},
            ),
        ];

        let data = build_report_data(facts.iter().map(|(t, f)| (*t, f)), "sha256:abcd");

        assert_eq!(data.ceremony_name, "YubiKey Ceremony");
        assert_eq!(
            data.definition_digest.as_deref(),
            Some("sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(data.roles.len(), 1);
        let role = data.roles.first().expect("role");
        assert_eq!(role.name, "Crypto Officer");
        assert_eq!(role.person.as_deref(), Some("Alice"));
        assert_eq!(data.backends.len(), 1);
        assert_eq!(
            data.backends.first().expect("backend").identity,
            "YubiKey 5C serial 12345678"
        );
        assert_eq!(data.parameters.len(), 1);
        assert_eq!(data.materials.len(), 1);
        assert_eq!(
            data.materials.first().expect("material").digest.as_deref(),
            Some("sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );

        assert_eq!(data.keys.len(), 1);
        let key = data.keys.first().expect("key");
        assert_eq!(key.origin, KeyOrigin::Generated);
        assert_eq!(key.step_label.as_deref(), Some("1.1"));
        assert_eq!(key.algorithm.as_deref(), Some("ECDSA-P256"));
        assert_eq!(key.key_id.as_deref(), Some("piv:9c"));
        assert_eq!(key.attested.as_deref(), Some("piv (trusted root)"));
        assert!(
            key.settings
                .iter()
                .any(|(k, v)| k == "policy.extractable" && v == "false")
        );

        // `Prompt::Continue` must be omitted, leaving Confirm + BackendOperation.
        let [step1, step2] = data.steps.as_slice() else {
            panic!("expected 2 steps, got {}", data.steps.len());
        };
        assert_eq!(step1.act_label.as_deref(), Some("Key Generation"));
        let [ev1, ev2] = step1.events.as_slice() else {
            panic!("expected 2 events in step 1, got {}", step1.events.len());
        };
        assert!(matches!(
            ev1,
            ReportStepEvent::Prompt { label, answer, secret: false }
            if label == "Ready?" && answer == "Yes"
        ));
        assert!(matches!(
            ev2,
            ReportStepEvent::Operation { kind, .. } if kind == "generate_key"
        ));

        // Step 1.2 carries KeyAttested + AttestationRecorded (using role display name).
        let [ev3, ev4] = step2.events.as_slice() else {
            panic!("expected 2 events in step 2, got {}", step2.events.len());
        };
        assert!(matches!(
            ev3,
            ReportStepEvent::KeyAttested { format, anchor, requirements, .. }
            if format == "piv" && anchor == "trusted root" && requirements.len() == 1
        ));
        assert!(matches!(
            ev4,
            ReportStepEvent::Attestation { role, statement }
            if role == "Crypto Officer" && statement == "Device serial matches."
        ));

        let artifact = data.artifacts.first().expect("artifact");
        assert_eq!(artifact.step_label.as_deref(), Some("1.1"));
        assert_eq!(artifact.kind.as_deref(), Some("public_key"));
        assert_eq!(
            data.deviations
                .first()
                .expect("deviation")
                .step_label
                .as_deref(),
            Some("1.2")
        );
    }

    #[test]
    fn withheld_entries_group_consecutive_levels_at_run_and_step_scope() {
        let tpl = Sha256Digest::parse(
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .expect("valid digest");
        let started = StepFact::CeremonyStarted {
            name: "Disclosed".to_string(),
            template: tpl,
        };
        let step_start = StepFact::StepStarted {
            id: StepId::new("s1"),
            label: "1".to_string(),
            role: RoleId::new("operator"),
        };
        let step_done = StepFact::StepCompleted {
            id: StepId::new("s1"),
            outcome: StepOutcome::Completed {
                message: "Done".to_string(),
            },
        };
        let completed = StepFact::CeremonyCompleted {};
        let t = ts("2026-12-10T14:00:00.000000Z");

        let entries = vec![
            ReportEntry::Fact {
                at: t,
                fact: &started,
            },
            ReportEntry::Withheld {
                level: "confidential".to_string(),
            },
            ReportEntry::Withheld {
                level: "confidential".to_string(),
            },
            ReportEntry::Withheld {
                level: "restricted".to_string(),
            },
            ReportEntry::Fact {
                at: t,
                fact: &step_start,
            },
            ReportEntry::Withheld {
                level: "restricted".to_string(),
            },
            ReportEntry::Withheld {
                level: "restricted".to_string(),
            },
            ReportEntry::Fact {
                at: t,
                fact: &step_done,
            },
            ReportEntry::Fact {
                at: t,
                fact: &completed,
            },
        ];

        let data = build_report_data_from_entries(entries, "sha256:abcd");
        assert_eq!(
            data.run_withheld,
            vec![
                WithheldGroup {
                    level: "confidential".to_string(),
                    count: 2
                },
                WithheldGroup {
                    level: "restricted".to_string(),
                    count: 1
                },
            ]
        );
        assert_eq!(data.steps.len(), 1);
        assert_eq!(
            data.steps.first().expect("step").events,
            vec![ReportStepEvent::Withheld {
                level: "restricted".to_string(),
                count: 2
            }]
        );
    }
}
