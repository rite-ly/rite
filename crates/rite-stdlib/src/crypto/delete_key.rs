//! `delete_key` action: delete a key a backend holds.

use rite_model::{ActionType, StepInputs};
use rite_runtime::{
    Action, ActionError, HandlerContext, Icon, Reporter, StepInfo, StepResult, resolve_backend_key,
};
use rite_sdk::{Backend, KeyDeletion};
use serde_json::json;

use crate::backend::keystore_backend;

/// Delete a key the backend holds, one a step made or one declared as a
/// `backend_key` material.
///
/// The record says what the device reports it did, which is not always
/// destruction: a cloud service may only schedule it. Each outcome is worded
/// on its own, so a new one does not compile until it has its own sentence.
pub struct DeleteKeyAction;

impl Action for DeleteKeyAction {
    fn action_type(&self) -> ActionType {
        ActionType::DeleteKey
    }

    fn execute(
        &self,
        step: &StepInfo,
        ctx: &HandlerContext,
        _params: &serde_json::Value,
        reporter: &mut Reporter<'_>,
        backend: Option<&mut dyn Backend>,
    ) -> Result<StepResult, ActionError> {
        let key_ref = step
            .typed_inputs
            .as_ref()
            .and_then(StepInputs::as_single)
            .ok_or_else(|| {
                ActionError::Failed("delete_key requires a key reference".to_string())
            })?;
        let name = key_ref.display_name();
        let key = resolve_backend_key(ctx.artifacts, &key_ref.artifact_id()).map_err(|e| {
            ActionError::Failed(format!(
                "delete_key input '{name}' must be a backend-managed key: {e}"
            ))
        })?;
        // What names the key in the record, as `generate_key` named it: its
        // public half, or its check value.
        let fingerprint = key
            .public_key
            .map(|public| public.fingerprint().to_string())
            .or_else(|| key.check_value.map(ToString::to_string));

        reporter.log(Icon::Spinner, format!("Deleting key '{name}'..."))?;
        let keystore = keystore_backend(backend, key.backend_name, "delete keys")?;
        let deletion = keystore.delete_key(key.key_id)?;

        reporter.backend_operation(
            "delete_key",
            json!({
                "key_artifact": name,
                "key_id": key.key_id.as_str(),
                "key_algorithm": key.algorithm.as_str(),
            }),
            json!({ "outcome": deletion.as_str() }),
            fingerprint,
        )?;

        let summary = match deletion {
            KeyDeletion::Destroyed => format!("The device reports key '{name}' destroyed"),
        };
        Ok(StepResult::completed(summary))
    }
}
