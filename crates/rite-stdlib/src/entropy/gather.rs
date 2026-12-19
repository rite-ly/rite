//! `gather_entropy` action, fold human-supplied entropy into the ceremony seed.

use rite_model::{ActionType, Prompt, ValidatorSpec};
use rite_runtime::{
    Action, ActionError, HandlerContext, Icon, Reporter, Response, StepInfo, StepResult,
    parse_params,
};
use rite_sdk::Backend;

use rite_model::params::{DEFAULT_ENTROPY_INSTRUCTION, GatherEntropyParams};

/// Fold a human entropy contribution into the ceremony entropy source.
///
/// Prompts the assigned participant for a free-form random value and mixes it
/// into the seed ratchet via [`Reporter::fold_entropy`], advancing the epoch.
/// The contribution is public, witnessed entropy: any input is safe and only
/// adds unpredictability, so it is validated non-empty but never rejected.
pub struct GatherEntropyAction;

impl Action for GatherEntropyAction {
    fn action_type(&self) -> ActionType {
        ActionType::GatherEntropy
    }

    fn apply_defaults(&self, params: &mut serde_json::Value, _step: &StepInfo) {
        if let Some(obj) = params.as_object_mut() {
            obj.entry("instruction".to_string())
                .or_insert_with(|| serde_json::json!(DEFAULT_ENTROPY_INSTRUCTION));
        }
    }

    fn execute(
        &self,
        step: &StepInfo,
        ctx: &HandlerContext,
        params: &serde_json::Value,
        reporter: &mut Reporter<'_>,
        _backend: Option<&mut dyn Backend>,
    ) -> Result<StepResult, ActionError> {
        let typed: GatherEntropyParams = parse_params(params)?;
        // A blank instruction counts as unset, as it does in the printed script.
        let instruction = typed
            .instruction
            .filter(|text| !text.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_ENTROPY_INSTRUCTION.to_string());

        let role_display = step
            .role
            .as_ref()
            .map_or_else(|| "Participant".to_string(), |role| ctx.resolve_role(role));

        reporter.log(Icon::Info, instruction.clone())?;

        let response = reporter.prompt(&Prompt::Text {
            label: instruction,
            validator: ValidatorSpec::NonEmpty,
        })?;
        let Response::Text(contribution) = response else {
            return Err(ActionError::Failed(
                "expected a text response for the entropy contribution".to_string(),
            ));
        };
        reporter.fold_entropy(&contribution)?;

        Ok(StepResult::completed(format!(
            "Entropy contribution recorded for {role_display}"
        )))
    }
}
