//! `oral_readback` action, verbal verification of bytes or text.
//!
//! Artifacts reach the step through `reads.value` (borrowed bytes or text,
//! optionally hashed with `digest: sha256`) so binary values are encoded
//! directly rather than as base64 strings. Literals and run parameters reach
//! the step through `with.value` as text. Secret artifacts are refused because
//! they belong to `reveal` and must never be logged or hashed into the
//! transcript.

use std::borrow::Cow;

use base32ct::{Base32Unpadded, Encoding as _};
use rite_model::display::hex_upper;
use rite_model::params::{OralReadbackParams, ReadbackFormat, format_readback};
use rite_model::{ActionType, Prompt, Sha256Digest, StepFact};
use rite_runtime::{
    Action, ActionError, ArtifactValue, HandlerContext, Icon, Reporter, Response, StepInfo,
    StepResult, parse_params, resolve_artifact_bytes,
};
use rite_sdk::Backend;

/// Oral readback action for verbal verification.
pub struct OralReadbackAction;

/// Resolved input to read aloud: either raw bytes or text.
#[derive(Clone, Copy)]
enum ReadbackInput<'a> {
    /// Binary artifact bytes (optional `.public` or `.kcv` property already
    /// resolved).
    Bytes(&'a [u8]),
    /// Plain text, from `with.value` or a `Text` artifact.
    Text(&'a str),
}

/// Prepared readback payload ready to display and record.
struct PreparedReadback {
    input_digest: Sha256Digest,
    format: ReadbackFormat,
    characters: u32,
    shown: String,
    formatted: String,
}

impl Action for OralReadbackAction {
    fn action_type(&self) -> ActionType {
        ActionType::OralReadback
    }

    fn execute(
        &self,
        step: &StepInfo,
        ctx: &HandlerContext,
        params: &serde_json::Value,
        reporter: &mut Reporter<'_>,
        _backend: Option<&mut dyn Backend>,
    ) -> Result<StepResult, ActionError> {
        let typed: OralReadbackParams = parse_params(params)?;

        let (input, source) = match (step.named_input("value"), typed.value.as_deref()) {
            (Some(_), Some(_)) => {
                return Err(ActionError::Failed(
                    "oral_readback accepts either 'reads.value' or 'with.value', not both"
                        .to_string(),
                ));
            }
            (None, None) => {
                return Err(ActionError::Failed(
                    "oral_readback requires either 'reads.value' or 'with.value'".to_string(),
                ));
            }
            (Some(reference), None) => (
                resolve_readback_artifact(ctx, reference)?,
                Some(reference.display_name()),
            ),
            (None, Some(text)) => (ReadbackInput::Text(text), None),
        };

        let prepared = prepare_readback(input, &typed)?;

        let mut readings: u32 = 1;
        let confirmed = loop {
            if let Some(message) = &typed.message {
                reporter.log(Icon::Info, message.clone())?;
            }

            reporter.log(Icon::Info, "READER: Please read aloud the following value:")?;
            if prepared.format == ReadbackFormat::NatoPhonetic {
                reporter.log(Icon::Info, format!("    Value: {}", prepared.shown))?;
            }
            reporter.log(
                Icon::Info,
                format!("    {}: {}", prepared.format, prepared.formatted),
            )?;
            reporter.log(
                Icon::Info,
                "CONFIRMER: Verify the reader spoke the correct value.",
            )?;

            let confirmed = matches!(
                reporter.prompt(&Prompt::Confirm {
                    question: "Confirmer verifies readback is correct?".to_string(),
                    default: None,
                })?,
                Response::Bool(true)
            );
            if confirmed {
                break true;
            }

            let read_again = matches!(
                reporter.prompt(&Prompt::Confirm {
                    question: "Read the value aloud again?".to_string(),
                    default: Some(false),
                })?,
                Response::Bool(true)
            );
            if !read_again {
                break false;
            }
            readings = readings.saturating_add(1);
        };

        reporter.fact(StepFact::ValueReadBack {
            step: step.id.clone(),
            source,
            input_digest: prepared.input_digest,
            hashed: typed.digest,
            format: prepared.format,
            characters: prepared.characters,
            shown: prepared.shown,
            readings,
            confirmed,
        })?;
        if confirmed {
            Ok(StepResult::completed("Oral readback verified"))
        } else {
            Err(ActionError::Failed(
                "oral readback was not confirmed".to_string(),
            ))
        }
    }
}

/// Encode, bound, and format `input` according to `typed`.
fn prepare_readback(
    input: ReadbackInput<'_>,
    typed: &OralReadbackParams,
) -> Result<PreparedReadback, ActionError> {
    let (input_digest, format, symbols): (Sha256Digest, ReadbackFormat, String) = match input {
        ReadbackInput::Bytes(raw) => {
            let full_digest = Sha256Digest::of(raw);
            let to_encode: Cow<'_, [u8]> = match typed.digest {
                Some(alg) => Cow::Owned(alg.hash_bytes(raw)),
                None => Cow::Borrowed(raw),
            };
            let format = typed.format.unwrap_or(ReadbackFormat::Hex);
            let symbols = encode_bytes(format, &to_encode)?;
            (full_digest, format, symbols)
        }
        ReadbackInput::Text(text) => {
            if typed.digest.is_some() {
                return Err(ActionError::Failed(
                    "'digest' applies only to binary artifacts, not text".to_string(),
                ));
            }
            let format = typed.format.unwrap_or(ReadbackFormat::NatoPhonetic);
            match format {
                ReadbackFormat::NatoPhonetic => {}
                ReadbackFormat::Hex | ReadbackFormat::Base32 => {
                    return Err(ActionError::Failed(format!(
                        "'format: {format}' applies to bytes, not text; use 'format: nato' \
                         for text or pass an artifact through 'reads.value'"
                    )));
                }
                other => {
                    return Err(ActionError::Failed(format!(
                        "this build cannot read a value back as '{other}'"
                    )));
                }
            }
            (Sha256Digest::of(text.as_bytes()), format, text.to_string())
        }
    };

    let total_symbols = symbols.chars().count();
    if total_symbols == 0 {
        return Err(ActionError::Failed(
            "oral_readback value is empty".to_string(),
        ));
    }

    let shown: String = match typed.characters {
        Some(0) => {
            return Err(ActionError::Failed(
                "'characters' must be at least 1".to_string(),
            ));
        }
        Some(limit) => {
            let limit_usize = limit as usize;
            if limit_usize > total_symbols {
                return Err(ActionError::Failed(format!(
                    "'characters' ({limit}) exceeds the encoded value length ({total_symbols})"
                )));
            }
            symbols.chars().take(limit_usize).collect()
        }
        None => symbols,
    };

    let characters = u32::try_from(shown.chars().count()).map_err(|_| {
        ActionError::Failed("oral_readback value is too long to record".to_string())
    })?;

    let formatted = format_readback(format, &shown).map_err(|ch| {
        ActionError::Failed(format!(
            "oral_readback value contains character {ch:?}, which has no NATO phonetic \
             spelling"
        ))
    })?;

    Ok(PreparedReadback {
        input_digest,
        format,
        characters,
        shown,
        formatted,
    })
}

/// Resolve an artifact reference from `reads.value`, refusing secret kinds and
/// bare backend keys.
fn resolve_readback_artifact<'a>(
    ctx: &'a HandlerContext<'a>,
    reference: &rite_model::ArtifactRef,
) -> Result<ReadbackInput<'a>, ActionError> {
    let id = reference.artifact_id();
    let artifact = ctx
        .artifacts
        .get(&id)
        .ok_or_else(|| ActionError::Failed(format!("artifact '{id}' not found")))?;

    match artifact {
        ArtifactValue::Secret(_) => Err(ActionError::Failed(format!(
            "'{id}' is a secret and cannot be used with oral_readback; use 'reveal' for secrets"
        ))),
        ArtifactValue::PrivateKey(_) => Err(ActionError::Failed(format!(
            "'{id}' is a private key and cannot be used with oral_readback"
        ))),
        ArtifactValue::Shares(_) | ArtifactValue::Share { .. } => Err(ActionError::Failed(
            format!("'{id}' is a share and cannot be used with oral_readback; use 'reveal'"),
        )),
        ArtifactValue::BackendKey { .. } if reference.property().is_none() => {
            Err(ActionError::Failed(format!(
                "'{id}' is a backend key; read '{id}.public' or '{id}.kcv' with oral_readback"
            )))
        }
        ArtifactValue::Text(text) if reference.property().is_none() => {
            Ok(ReadbackInput::Text(text.as_str()))
        }
        _ => {
            let bytes =
                resolve_artifact_bytes(ctx.artifacts, &id, reference.property()).map_err(|e| {
                    ActionError::Failed(format!("value '{}': {e}", reference.display_name()))
                })?;
            Ok(ReadbackInput::Bytes(bytes))
        }
    }
}

/// Encode binary bytes into ungrouped symbols for `format`.
fn encode_bytes(format: ReadbackFormat, bytes: &[u8]) -> Result<String, ActionError> {
    match format {
        ReadbackFormat::Hex | ReadbackFormat::NatoPhonetic => Ok(hex_upper(bytes)),
        ReadbackFormat::Base32 => Ok(Base32Unpadded::encode_string(bytes).to_uppercase()),
        other => Err(ActionError::Failed(format!(
            "this build cannot read a value back as '{other}'"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use rite_model::params::{ReadbackFormat, format_readback};

    use super::*;

    #[test]
    fn hex_readback_groups_byte_pairs_in_fours() {
        let symbols = encode_bytes(ReadbackFormat::Hex, &[0xAB, 0xCD]).unwrap();
        assert_eq!(symbols, "ABCD");
        assert_eq!(
            format_readback(ReadbackFormat::Hex, &symbols).unwrap(),
            "AB CD"
        );

        let six = encode_bytes(ReadbackFormat::Hex, &[0x41, 0x42, 0x43, 0x44, 0x45, 0x46]).unwrap();
        assert_eq!(
            format_readback(ReadbackFormat::Hex, &six).unwrap(),
            "41 42 43 44  45 46"
        );
    }

    /// Vector from RFC 4648 section 10: BASE32("foobar") = "MZXW6YTBOI======"
    /// (unpadded here).
    #[test]
    fn base32_readback_is_rfc4648_unpadded_grouped_in_fours() {
        let symbols = encode_bytes(ReadbackFormat::Base32, b"foobar").unwrap();
        assert_eq!(symbols, "MZXW6YTBOI");
        assert_eq!(
            format_readback(ReadbackFormat::Base32, &symbols).unwrap(),
            "MZXW 6YTB OI"
        );
    }

    #[test]
    fn nato_on_bytes_spells_uppercase_hex() {
        let symbols = encode_bytes(ReadbackFormat::NatoPhonetic, &[0x4D, 0x0A]).unwrap();
        assert_eq!(symbols, "4D0A");
        assert_eq!(
            format_readback(ReadbackFormat::NatoPhonetic, &symbols).unwrap(),
            "Four (4), Delta (D), Zero (0), Alpha (A)"
        );
    }
}
