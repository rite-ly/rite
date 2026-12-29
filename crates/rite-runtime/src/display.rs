//! Line-oriented rendering of protocol events for live frontends.
//!
//! The console driver and the TUI both surface the same `StepFact` and
//! `UiSignal` stream; this module is the single source of truth for the
//! short one-line summary each variant produces. Frontends pick how to
//! style and place the line (stdout vs ratatui log feed), but the icon
//! and text are aligned.
//!
//! Returns `None` for variants intentionally suppressed from the live
//! feed (currently `StepFact::PromptAnswered`, since the prompt itself
//! was already surfaced by `AwaitPrompt` and the operator typed the
//! answer in front of them).
//!
//! Summary fields may come from ceremony files or tokens. The summaries
//! escape single-line values with [`crate::terminal::line`] and
//! multi-line messages with [`crate::terminal::text`].

use crate::terminal::{line, text};
use rite_model::{ErrorClass, StepFact};

use crate::protocol::{Icon, UiSignal};

/// What a fact with no summary of its own falls back to.
const UNSUMMARISED: &str = "unknown fact variant";

/// One-line summary of a [`StepFact`] for live-frontend display.
///
/// Returns `None` for facts the live UI shouldn't surface:
/// - `PromptAnswered`: the operator just typed it.
/// - `BackendOperation` / `AttestationRecorded` / `MachineInfoRecorded`: the
///   surrounding action handler already calls `Reporter::log` with its own
///   narrative line.
/// - `CeremonyCompleted`: the frontend renders a dedicated completion
///   screen with the fingerprint.
#[must_use]
pub fn fact_summary(fact: &StepFact) -> Option<(Icon, String)> {
    match fact {
        StepFact::CeremonyStarted { name, .. } => Some((Icon::Info, format!("Ceremony: {}", line(name)))),
        StepFact::ActStarted { label, .. } => Some((Icon::Info, format!("Act: {}", line(label)))),
        StepFact::StepStarted { id, label, role } => {
            Some((
            Icon::Info,
            format!("Step {} ({}), role: {}", line(label), line(id), line(role)),
        ))
        }
        StepFact::PromptAnswered { .. }
        | StepFact::BackendOperation { .. }
        | StepFact::AttestationRecorded { .. }
        | StepFact::MachineInfoRecorded { .. }
        // Roles show by name on each step, where a frontend that keeps the
        // declarations resolves them.
        | StepFact::RoleDeclared { .. }
        | StepFact::CeremonyCompleted { .. } => None,
        StepFact::RoleAssigned { role, person } => {
            Some((Icon::Info, format!("Role {}: {}", line(role), line(person))))
        }
        StepFact::ParameterBound { name, value } => {
            Some((Icon::Info, format!("Parameter {} = {}", line(name), line(value))))
        }
        StepFact::MaterialLoaded { name, identifier } => Some((
            Icon::Checkmark,
            match identifier {
                Some(identifier) => {
                    format!("Material loaded: {} ({})", line(name), line(identifier))
                }
                None => format!("Material loaded: {}", line(name)),
            },
        )),
        StepFact::MaterialDigest { name, digest } => {
            Some((Icon::Info, format!("Material {}: {digest}", line(name))))
        }
        StepFact::BackendBound { name, identity, .. } => {
            Some((Icon::Info, format!("Backend {}: {}", line(name), line(identity))))
        }
        StepFact::KeyBound {
            name,
            backend,
            key_id,
            algorithm,
            fingerprint,
            check_value,
            ..
        } => Some((
            Icon::Checkmark,
            format!(
                "Key {}: {algorithm}{}, {} on {}",
                line(name),
rite_sdk::KeyIdentity::of(*fingerprint, check_value.as_ref())
                    .map_or_else(String::new, |named| format!(" {named}")),
                line(key_id),
                line(backend)
            ),
        )),
        StepFact::ArtifactWritten { file, .. } => Some((
            Icon::Checkmark,
            format!("Artifact written: artifacts/{}", line(file)),
        )),
        StepFact::DeviationRecorded { text: deviation, .. } => {
            Some((Icon::Warning, format!("Deviation: {}", text(deviation))))
        }
        StepFact::StepCompleted { outcome, .. } => match outcome {
            rite_model::StepOutcome::Completed { message } => {
                Some((Icon::Checkmark, text(message).to_string()))
            }
            _ => Some((Icon::Checkmark, "Step completed".to_string())),
        },
        StepFact::StepAttemptFailed { attempt, error, .. } => Some((
            Icon::Cross,
            format!("Attempt {attempt} failed: {}", text(&error.message)),
        )),
        StepFact::CeremonyFailed { error, .. } => match error.class {
            // An abort is a deliberate operator decision, not a failure: show it
            // neutrally rather than with the failure cross.
            ErrorClass::Abort => Some((Icon::Info, text(&error.message).to_string())),
            _ => Some((
                Icon::Cross,
                format!("Ceremony failed: {}", text(&error.message)),
            )),
        },
        StepFact::PlatformRecorded { platform } => {
            Some((Icon::Info, format!("Platform: {}", line(platform))))
        }
        StepFact::NetworkStateRecorded { moment, network } => {
            Some((Icon::Info, format!("Network at {moment}: {}", line(network))))
        }
        StepFact::EntropySeeded { source, .. } => {
            Some((Icon::Info, format!("Entropy source seeded ({})", line(source))))
        }
        StepFact::EntropyContributed { epoch, .. } => Some((
            Icon::Info,
            format!("Entropy contribution folded (epoch {epoch})"),
        )),
        StepFact::EntropyDrawn { path, .. } => {
            Some((Icon::Info, format!("Random value drawn: {}", line(path))))
        }
        StepFact::WrapRecipientRecorded { .. } => wrap_recipient(fact),
        StepFact::KeyAttested { .. } => key_attested(fact),
        StepFact::ValueReadBack { .. } => value_read_back(fact),
        // `StepFact` is `#[non_exhaustive]`, so this arm is unavoidable in a
        // crate downstream of the one defining it. A variant reaching it is a
        // variant added without a line of its own, which an operator sees
        // mid-ceremony; give every new variant an arm above.
        _ => Some((Icon::Info, UNSUMMARISED.to_string())),
    }
}

/// Summarizes the recipient and its fingerprint for a wrap or encryption.
fn wrap_recipient(fact: &StepFact) -> Option<(Icon, String)> {
    let StepFact::WrapRecipientRecorded {
        source,
        fingerprint,
        declared,
        ..
    } = fact
    else {
        return None;
    };
    let source = line(source);
    Some((
        Icon::Info,
        if *declared {
            format!("Recipient {source} matches the declared {fingerprint}")
        } else {
            format!("Recipient {source} is {fingerprint}, undeclared")
        },
    ))
}

/// A checked attestation: what it attests and how many requirements held, a
/// warning when one did not, since the step then fails, or a warning that a
/// rehearsal root proves nothing.
fn key_attested(fact: &StepFact) -> Option<(Icon, String)> {
    let StepFact::KeyAttested {
        attestation,
        key,
        anchor,
        requirements,
        ..
    } = fact
    else {
        return None;
    };
    let met = requirements.iter().filter(|r| r.met).count();
    let total = requirements.len();
    Some(match anchor {
        rite_model::AttestationAnchor::Trusted if met == total => (
            Icon::Checkmark,
            format!(
                "Attestation {} verified for {key}, {met} of {total} requirements met",
                line(attestation)
            ),
        ),
        rite_model::AttestationAnchor::Trusted => (
            Icon::Warning,
            format!(
                "Attestation {} for {key} chains to a trusted root, but only {met} of \
                 {total} requirements met",
                line(attestation)
            ),
        ),
        rite_model::AttestationAnchor::Rehearsal => (
            Icon::Warning,
            format!(
                "Attestation {} chains to the rehearsal root, which proves nothing; \
                 requirements not exercised",
                line(attestation)
            ),
        ),
    })
}

/// Summary of an oral readback: what was read back, in what format, and
/// whether the confirmer verified it.
fn value_read_back(fact: &StepFact) -> Option<(Icon, String)> {
    let StepFact::ValueReadBack {
        source,
        hashed,
        format,
        characters,
        readings,
        confirmed,
        ..
    } = fact
    else {
        return None;
    };
    // `digest` applies only to an artifact, so a hash comes with a source.
    let subject = match (source, hashed) {
        (Some(name), Some(digest)) => format!(" of {digest}({name})"),
        (Some(name), None) => format!(" of {name}"),
        (None, _) => String::new(),
    };
    let attempts = if *readings == 1 {
        "1 reading".to_string()
    } else {
        format!("{readings} readings")
    };
    Some(if *confirmed {
        (
            Icon::Checkmark,
            format!("Read back {characters} {format}{subject}: confirmed ({attempts})"),
        )
    } else {
        (
            Icon::Cross,
            format!("Read back {characters} {format}{subject}: not confirmed after {attempts}"),
        )
    })
}

/// One-line summary of a [`UiSignal`] for live-frontend display.
///
/// Returns `None` for the structured signals that frontends handle
/// out-of-band ([`UiSignal::CeremonyOverview`], [`UiSignal::SystemInfo`],
/// [`UiSignal::Environment`]), which populate structured fields rather than a
/// single narration line.
#[must_use]
pub fn signal_summary(signal: &UiSignal) -> Option<(Icon, String)> {
    match signal {
        UiSignal::LogLine {
            icon, text: log, ..
        } => Some((*icon, text(log).to_string())),
        UiSignal::Progress {
            phase, fraction, ..
        } => {
            let text = match fraction {
                Some(f) => format!("{}: {:>5.1}%", line(phase), f * 100.0),
                None => format!("{}…", line(phase)),
            };
            Some((Icon::Spinner, text))
        }
        UiSignal::CeremonyOverview { .. } | UiSignal::SystemInfo(_) | UiSignal::Environment(_) => {
            None
        }
    }
}

/// Truncate a string to at most `max_chars` Unicode scalar values, appending
/// `"..."` when truncation occurs.
///
/// Safe on multibyte input: never slices inside a UTF-8 code point.
#[must_use]
pub fn truncate_for_display(s: &str, max_chars: usize) -> String {
    match s.char_indices().nth(max_chars) {
        Some((boundary, _)) => format!("{}...", &s[..boundary]),
        None => s.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::{Icon, UNSUMMARISED, fact_summary, truncate_for_display};
    use rite_model::{StepFact, StepId};

    /// A fact with no arm of its own reaches the operator as a placeholder in
    /// the middle of a ceremony, which is worse than saying nothing.
    #[test]
    fn the_wrap_recipient_carries_its_fingerprint() {
        let (_, line) = fact_summary(&StepFact::WrapRecipientRecorded {
            step: StepId::new("wrap"),
            source: "escrow_pubkey".to_string(),
            named_by: None,
            fingerprint: format!("sha256:{}", "ab".repeat(32)).parse().unwrap(),
            declared: false,
        })
        .expect("the live feed surfaces the recipient");
        assert_ne!(line, UNSUMMARISED);
        assert!(line.contains("escrow_pubkey"), "{line}");
        assert!(line.contains("sha256:abab"), "{line}");
    }

    /// A trusted chain with an unmet requirement fails the step next, so
    /// the line before it must not read as a pass.
    #[test]
    fn an_unmet_attestation_requirement_is_a_warning() {
        let fact = |met: bool| -> StepFact {
            let fingerprint = format!("sha256:{}", "ab".repeat(32));
            serde_json::from_value(serde_json::json!({
                "type": "key_attested",
                "step": "check",
                "attestation": "evidence",
                "format": "yubico-piv/v1",
                "digest": fingerprint,
                "key": fingerprint,
                "chain": [],
                "roots": [],
                "checked_at": "2026-11-27T10:00:00Z",
                "verifier": "OpenSSL",
                "anchor": "trusted",
                "claims": {"origin": "generated"},
                "requirements": [{"claim": "presence", "met": met}],
            }))
            .unwrap()
        };
        let (icon, line) = fact_summary(&fact(true)).unwrap();
        assert_eq!(icon, Icon::Checkmark, "{line}");
        let (icon, line) = fact_summary(&fact(false)).unwrap();
        assert_eq!(icon, Icon::Warning, "{line}");
        assert!(line.contains("0 of 1"), "{line}");
    }

    #[test]
    fn value_read_back_summarises_confirmed_and_declined_readings() {
        let fact = |readings: u32, confirmed: bool| StepFact::ValueReadBack {
            step: StepId::new("readback"),
            source: Some("backup_key".to_string()),
            input_digest: rite_model::Sha256Digest::of(b"backup"),
            hashed: Some(rite_model::ReadbackDigest::Sha256),
            format: rite_model::ReadbackFormat::Hex,
            characters: 32,
            shown: "0123456789ABCDEF0123456789ABCDEF".to_string(),
            readings,
            confirmed,
        };
        let (icon, line) = fact_summary(&fact(2, true)).unwrap();
        assert_eq!(icon, Icon::Checkmark, "{line}");
        assert!(line.contains("32 hex of sha256(backup_key)"), "{line}");
        assert!(line.contains("2 readings"), "{line}");

        let (icon, line) = fact_summary(&fact(1, false)).unwrap();
        assert_eq!(icon, Icon::Cross, "{line}");
        assert!(line.contains("not confirmed after 1 reading"), "{line}");
    }

    #[test]
    fn truncate_passes_through_short_input() {
        assert_eq!(truncate_for_display("short", 10), "short");
    }

    #[test]
    fn truncate_adds_ellipsis_when_too_long() {
        assert_eq!(
            truncate_for_display("this is a long string", 10),
            "this is a ..."
        );
    }

    #[test]
    fn truncate_respects_utf8_code_point_boundaries() {
        // Each emoji is a 4-byte UTF-8 sequence; naive byte slicing panics.
        let s = "🦀🦀🦀🦀🦀";
        assert_eq!(truncate_for_display(s, 2), "🦀🦀...");
        assert_eq!(truncate_for_display(s, 5), "🦀🦀🦀🦀🦀");
    }
}
