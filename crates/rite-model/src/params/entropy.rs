//! Params for the `gather_entropy` action.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The instruction `gather_entropy` shows when the step sets none.
///
/// Dice is only a suggestion: the participant may type any random value. A
/// ceremony makes a method mandatory by setting `instruction`.
pub const DEFAULT_ENTROPY_INSTRUCTION: &str =
    "Generate a random value, for example roll a die 10 times and type the result.";

/// The `with` block of `gather_entropy`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct GatherEntropyParams {
    /// Instructions shown to the participant for producing the random value.
    /// Without them, the prompt suggests rolling a die.
    #[serde(default)]
    pub instruction: Option<String>,
}
