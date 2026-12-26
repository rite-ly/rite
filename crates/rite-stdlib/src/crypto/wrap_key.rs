//! `wrap_key` action, wrap a backend-resident key for transport.

use rite_model::{ActionType, ArtifactRef};
use rite_runtime::{
    Action, ActionError, ArtifactValue, HandlerContext, Icon, PlannedStep, Reporter, StepInfo,
    StepResult, compute_fingerprint, parse_params, resolve_backend_key,
};
use rite_sdk::Backend;

use crate::crypto::generate_key::unavailable_here;
use serde_json::json;

use crate::backend::transport_backend;
use rite_model::params::WrapKeyParams;

/// Wrap a key for transport, producing a wrapped-key artifact.
///
/// The input the step names selects who can undo it. `wrapping_key:` names a
/// key this backend holds, so the ceremony keeps the means to unwrap.
/// `recipient:` names a public key held elsewhere, so only its holder can open
/// the result and Rite has no evidence they can.
pub struct WrapKeyAction;

impl Action for WrapKeyAction {
    fn action_type(&self) -> ActionType {
        ActionType::WrapKey
    }

    /// The key wrapped to may be a device's, which this build's library then
    /// has to seal to.
    fn unsupported_params(
        &self,
        _params: &serde_json::Value,
        step: &PlannedStep<'_>,
    ) -> Vec<String> {
        ["wrapping_key", "recipient"]
            .into_iter()
            .filter_map(|input| step.key_algorithm(input))
            .filter_map(|algorithm| unavailable_here(algorithm, step.provider()))
            .collect()
    }

    #[allow(clippy::too_many_lines)]
    fn execute(
        &self,
        step: &StepInfo,
        ctx: &HandlerContext,
        params: &serde_json::Value,
        reporter: &mut Reporter<'_>,
        backend: Option<&mut dyn Backend>,
    ) -> Result<StepResult, ActionError> {
        let typed: WrapKeyParams = parse_params(params)?;
        let scheme = typed.scheme.unwrap_or_default();

        reporter.log(Icon::Spinner, format!("Wrapping key using {scheme}..."))?;

        let key_to_wrap_ref = step.required_named_input("key_to_wrap", "wrap_key")?;
        let (custody, wrapping_key_ref) = wrapping_input(step)?;

        reporter.log(
            Icon::Info,
            format!("Key to wrap: {}", key_to_wrap_ref.display_name()),
        )?;
        reporter.log(
            Icon::Info,
            format!("Wrapping key: {}", wrapping_key_ref.display_name()),
        )?;

        let key_to_wrap_id = key_to_wrap_ref.artifact_id();
        let wrapping_key_id = wrapping_key_ref.artifact_id();

        let key_to_wrap = resolve_backend_key(ctx.artifacts, &key_to_wrap_id).map_err(|e| {
            ActionError::Failed(format!(
                "key_to_wrap '{}' must be a BackendKey: {e}",
                key_to_wrap_ref.display_name()
            ))
        })?;

        // What names the key being wrapped, so the record names the key that
        // went in rather than only the label the author chose for it. A keypair
        // is named by its public half and a symmetric key by its check value,
        // and exactly one of the two is present.
        let target_fingerprint = key_to_wrap
            .public_key
            .map(|key| key.fingerprint().to_string());
        let target_check_value = key_to_wrap.check_value.map(ToString::to_string);

        let key_backend = key_to_wrap.backend_name;
        let wrapped_key = match custody {
            Custody::Backend => {
                let wrapping_key =
                    resolve_backend_key(ctx.artifacts, &wrapping_key_id).map_err(|e| {
                        ActionError::Failed(format!(
                            "wrapping_key '{}' must be a key held by this backend: {e}. \
                             Read it as 'recipient:' to wrap to a public key instead.",
                            wrapping_key_ref.display_name()
                        ))
                    })?;
                let wrap_key_backend = wrapping_key.backend_name;
                if key_backend != wrap_key_backend {
                    return Err(ActionError::Failed(format!(
                        "Key wrapping requires both keys on same backend (key: '{key_backend}', wrapper: '{wrap_key_backend}')"
                    )));
                }
                let (transport, _) = transport_backend(backend, key_backend, "wrap a key")?;
                reporter.log(Icon::Spinner, "Wrapping key using backend...")?;
                transport.wrap(key_to_wrap.key_id, wrapping_key.key_id, scheme)?
            }
            Custody::External => {
                // Who the ceremony is trusting. Which recipients a scheme
                // takes is the backend's to say, at the wrap.
                let recipient = crate::crypto::ExternalRecipient {
                    key_ref: wrapping_key_ref,
                    expected: crate::crypto::declared_fingerprint(
                        typed.expect_recipient.as_deref(),
                    )?,
                    consequence: "Wrapping to an unintended recipient cannot be undone, so this \
                                  step will not run.",
                    named: scheme.is_self_describing(),
                }
                .resolve(step, ctx, reporter, |_| Ok(()))?;

                let (transport, _) = transport_backend(backend, key_backend, "wrap a key")?;
                reporter.log(
                    Icon::Spinner,
                    "Wrapping key to external recipient public key...",
                )?;
                transport.wrap_to_public(key_to_wrap.key_id, &recipient, scheme)?
            }
        };

        let fingerprint = compute_fingerprint(wrapped_key.data());
        reporter.log(Icon::Checkmark, "Key wrapped")?;

        let description = wrapped_key.description();
        reporter.backend_operation(
            "wrap_key",
            json!({
                "scheme": wrapped_key.scheme().to_string(),
                "key_to_wrap": key_to_wrap_ref.display_name(),
                "wrapping_key": wrapping_key_ref.display_name(),
                "custody": match custody {
                    Custody::Backend => "backend",
                    Custody::External => "external_recipient",
                },
                "key_to_wrap_fingerprint": target_fingerprint,
                "key_to_wrap_check_value": target_check_value,
            }),
            json!({
                "wrapped_key_fingerprint": fingerprint,
                // Read back out of the artifact, not predicted from the
                // request, and recorded whole. A verifier compares the
                // description it re-derives from the blob against this one, so
                // a field added to it is checked without touching either side.
                "wrap": description,
            }),
            Some(fingerprint),
        )?;

        let message = format!("Key wrapped using {}", wrapped_key.scheme());
        let wrapped = ArtifactValue::WrappedKey(wrapped_key);

        if let Some(produces) = &step.produces {
            reporter.log(
                Icon::Info,
                format!("Wrapped key stored as artifact '{produces}'"),
            )?;
            Ok(StepResult::completed_with_artifact(
                message,
                produces.clone(),
                wrapped,
            ))
        } else {
            Ok(StepResult::completed(message))
        }
    }
}

/// Who holds the key that can undo the wrap.
///
/// The two paths differ by custody, not by exposure. A software backend exports
/// the target key either way. The input the author names selects the path, so
/// the choice is visible in the ceremony definition and in the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Custody {
    /// `wrapping_key:`, a key this backend already holds. The ceremony can
    /// unwrap what it wrapped.
    Backend,
    /// `recipient:`, a public key belonging to a party outside the room. Only
    /// that party can open the result, and Rite cannot check that they can.
    External,
}

/// Select the wrapping path from the input the step names.
///
/// The resolver rejects a step that names neither or both, so reaching the
/// error here means the step was built without going through resolution.
fn wrapping_input(step: &StepInfo) -> Result<(Custody, &ArtifactRef), ActionError> {
    if let Some(key) = step.named_input("wrapping_key") {
        if step.named_input("recipient").is_some() {
            return Err(ActionError::Failed(
                "wrap_key reads both 'wrapping_key' and 'recipient'; name one".to_string(),
            ));
        }
        return Ok((Custody::Backend, key));
    }
    match step.named_input("recipient") {
        Some(key) => Ok((Custody::External, key)),
        None => Err(ActionError::Failed(
            "wrap_key: missing required input 'wrapping_key' or 'recipient'".to_string(),
        )),
    }
}
