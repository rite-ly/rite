//! Template view models for Rite document generation.
//!
//! These are the flat, `serde::Serialize` shapes that the built-in theme
//! templates consume. They deliberately sit between the resolved
//! [`rite_model::Ceremony`] IR (for scripts) / [`crate::report::ReportData`]
//! (for reports) and the templates, so the IR can evolve without rewriting
//! every theme.
//!
//! # Stability
//!
//! This shape is **not** a stable contract. Only the built-in themes consume
//! it, and it may change between releases. A documented, versioned context is
//! future work, to be settled if and when user-supplied templates are exposed.

use crate::html::{capitalize_words, json_value_to_string};
use crate::structure::build_script_structure;
use base64ct::{Base64, Encoding};
use minijinja::HtmlEscape;
use rite_model::EventTime;
use rite_model::expression::{ExprValue, Expression, Literal, RefType, StringPart};
use rite_model::params::DEFAULT_ENTROPY_INSTRUCTION;
use rite_model::{
    ActionType, Ceremony, MaterialKind, MaterialSource, ParamId, RetryPolicy, RevealFormat, RoleId,
    Step, StepInputs,
};
use serde::Serialize;
use std::collections::{HashMap, HashSet};

/// Optional run-time branding applied on top of any built-in theme.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Branding {
    /// Organization conducting the ceremony, shown in the header.
    pub brand_name: Option<String>,
    /// Logo as a self-contained `data:` URI (embedded, not linked).
    pub logo_data_uri: Option<String>,
    /// Validated CSS accent color (hex), injected as the `--accent` variable.
    pub accent: Option<String>,
}

impl Branding {
    /// Assemble branding from raw CLI inputs.
    ///
    /// `logo` is the raw file bytes paired with the original file name (used to
    /// infer the MIME type). `accent` is validated as a hex CSS color.
    ///
    /// # Errors
    ///
    /// Returns an error string when `accent` is not a valid hex color.
    pub fn from_inputs(
        brand_name: Option<String>,
        logo: Option<(&[u8], &str)>,
        accent: Option<&str>,
    ) -> Result<Self, String> {
        let accent = match accent {
            Some(raw) => Some(validate_accent(raw)?),
            None => None,
        };
        let logo_data_uri = logo.map(|(bytes, name)| encode_logo(bytes, name));
        Ok(Self {
            brand_name,
            logo_data_uri,
            accent,
        })
    }
}

/// Validate and normalize a CSS hex color (`#rgb`, `#rgba`, `#rrggbb`, `#rrggbbaa`).
///
/// Branding accent values land directly in a stylesheet, so only a strict hex
/// form is accepted; anything else is rejected to avoid injecting arbitrary CSS.
///
/// # Errors
///
/// Returns an error string when the input is not one of the accepted hex forms.
pub fn validate_accent(raw: &str) -> Result<String, String> {
    let invalid = || format!("invalid accent color '{raw}': expected a hex color like #1f3a5f");
    let hex = raw.trim().strip_prefix('#').ok_or_else(invalid)?;
    if matches!(hex.len(), 3 | 4 | 6 | 8) && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(format!("#{}", hex.to_ascii_lowercase()))
    } else {
        Err(invalid())
    }
}

/// Encode logo bytes as a `data:` URI, inferring the MIME type from the file name.
fn encode_logo(bytes: &[u8], file_name: &str) -> String {
    let mime = match file_name
        .rsplit('.')
        .next()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("svg") => "image/svg+xml",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        _ => "application/octet-stream",
    };
    let encoded = Base64::encode_string(bytes);
    format!("data:{mime};base64,{encoded}")
}

/// Top-level context for the ceremony script templates.
#[derive(Debug, Clone, Serialize)]
pub struct ScriptView {
    /// Ceremony name (document title).
    pub title: String,
    /// Overview prose, if present.
    pub description: Option<String>,
    /// Full SHA-256 digest of the ceremony YAML (`sha256:<64 hex>`).
    pub source_digest: String,
    /// Short prefix of the definition digest (`sha256:<16 hex>`) for compact labels.
    pub source_digest_short: String,
    /// CSS-escaped running footer text for `@page { @bottom-left }`.
    pub page_footer_css: String,
    /// The `rite` version that rendered the script.
    pub rite_version: String,
    /// The `ceremony_date` parameter value, if declared (used by worksheets).
    pub ceremony_date: Option<String>,
    /// All parameters, sorted by name.
    pub parameters: Vec<ParamView>,
    /// Roles in declaration order, with abbreviations.
    pub roles: Vec<RoleView>,
    /// Cryptographic backends and hardware devices declared by the ceremony.
    pub backends: Vec<BackendView>,
    /// Physical materials for the preparation checklist.
    pub physical_materials: Vec<MaterialView>,
    /// File materials for the preparation checklist.
    pub digital_materials: Vec<MaterialView>,
    /// Keys a backend must already hold, for the preparation checklist: the
    /// identifier names the key, its device and algorithm, and the
    /// fingerprint when the ceremony pins one.
    pub held_keys: Vec<MaterialView>,
    /// Credentials a backend has, for the preparation checklist: the
    /// identifier says what each grants, on which device, and where its
    /// value comes from.
    pub credentials: Vec<MaterialView>,
    /// Prose prerequisites for the preparation checklist.
    pub prerequisites: Vec<String>,
    /// Whether any preparation content exists (materials, held keys, credentials or prerequisites).
    pub has_preparation: bool,
    /// Whether the ceremony declares named acts (drives act headers).
    pub has_named_acts: bool,
    /// Acts in execution order.
    pub acts: Vec<ActView>,
    /// Declared outputs, sorted by id.
    pub outputs: Vec<OutputView>,
    /// Post-ceremony duties in declaration order.
    pub post_ceremony: Vec<DutyView>,
}

/// A declared cryptographic backend or device in the script metadata.
#[derive(Debug, Clone, Serialize)]
pub struct BackendView {
    /// Backend name in the ceremony.
    pub name: String,
    /// Provider name (`openssl`, `yubikey`, `piv`, `pkcs11`, …).
    pub provider: String,
    /// Pinned device serial, when declared.
    pub serial: Option<String>,
}

/// A role as displayed in the script.
#[derive(Debug, Clone, Serialize)]
pub struct RoleView {
    /// Human-readable role name.
    pub name: String,
    /// Short abbreviation (unique within the ceremony).
    pub abbrev: String,
    /// Assigned person, if any.
    pub person: Option<String>,
}

/// A displayed parameter row.
#[derive(Debug, Clone, Serialize)]
pub struct ParamView {
    /// Title-cased label.
    pub label: String,
    /// Stringified value.
    pub value: String,
    /// Whether the value is a SHA-256 digest (`sha256:…`) for monospace/midpoint formatting.
    pub is_digest: bool,
}

/// A material checklist entry.
#[derive(Debug, Clone, Serialize)]
pub struct MaterialView {
    /// Display name.
    pub name: String,
    /// Optional kind label (e.g. `public_key`, `certificates`) for file materials.
    pub kind: Option<String>,
    /// Optional description.
    pub description: Option<String>,
    /// Human-readable identifier (serial, label, filename, or key summary).
    pub identifier: Option<String>,
    /// Quantity to bring, for physical items appearing more than once.
    pub quantity: Option<u32>,
}

/// An act grouping sections.
#[derive(Debug, Clone, Serialize)]
pub struct ActView {
    /// 1-based act number.
    pub number: usize,
    /// Act name, if any.
    pub name: Option<String>,
    /// Act preamble, if any.
    pub description: Option<String>,
    /// Sections in this act.
    pub sections: Vec<SectionView>,
}

/// A section grouping steps.
#[derive(Debug, Clone, Serialize)]
pub struct SectionView {
    /// Section name (falls back to its id).
    pub name: String,
    /// Section description, if any.
    pub description: Option<String>,
    /// Steps in execution order.
    pub steps: Vec<StepView>,
}

/// A single step row.
#[derive(Debug, Clone, Serialize)]
pub struct StepView {
    /// YAML step identifier (matches `rite report`).
    pub id: String,
    /// Display label (e.g. `1.2`).
    pub label: String,
    /// Action name (e.g. `generate_key`, `confirm`, `attest`).
    pub action: String,
    /// Backend name, when the step targets one.
    pub backend: Option<String>,
    /// Artifact ID produced by this step, if any.
    pub creates: Option<String>,
    /// Non-default retry policy (`retry: never`, `retry: max 3`), if constrained.
    pub retry: Option<String>,
    /// Primary human-readable instruction (may be empty for pure `attest` steps).
    pub prose: String,
    /// Additional prompt or attestation statement shown beside `prose`.
    pub prompt: Option<StepPromptView>,
    /// Optional handling note (e.g. `reveal` `note:`).
    pub note: Option<String>,
    /// Inputs and non-prose action parameters declared on the step.
    pub params: Vec<SpecParamView>,
    /// Role name, or an em-dash when unassigned.
    pub role_name: String,
    /// Role abbreviation, when a role is assigned.
    pub role_abbrev: Option<String>,
    /// Preconditions to confirm before this step.
    pub preconditions: Vec<String>,
    /// Pre-built "Before step …" label for the preconditions box.
    pub precondition_label: Option<String>,
    /// The sheet a `reveal` step hands its value over on.
    pub worksheet: Option<WorksheetView>,
}

/// Visual discriminator for a step's distinct prompt or attestation block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StepPromptKind {
    /// Interactive message/question shown to the operator.
    Prompt,
    /// Verbatim attestation statement (`attest` step).
    Statement,
}

/// A prompt or attestation statement rendered distinctly beneath step prose.
#[derive(Debug, Clone, Serialize)]
pub struct StepPromptView {
    /// Whether this block is an interactive prompt or an attestation statement.
    pub kind: StepPromptKind,
    /// Resolved text to display.
    pub text: String,
}

/// Visual treatment for a parameter value in a step's specification strip.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SpecParamKind {
    /// Static literal value declared in the ceremony definition.
    Literal,
    /// Value substituted from a resolved `${param.<name>}` reference.
    Resolved,
    /// Expression deferred until runtime (e.g. `${artifact.…}` or mixed unresolved).
    Expr,
    /// Declared artifact input (`reads:`).
    Ref,
}

/// One technical input or parameter shown in a step's specification strip.
#[derive(Debug, Clone, Serialize)]
pub struct SpecParamView {
    /// Parameter or input key (dotted for nested objects, e.g. `policy.extractable`).
    pub key: String,
    /// Display value (literal, resolved parameter value, or runtime expression).
    pub value: String,
    /// Visual treatment in the template.
    pub kind: SpecParamKind,
    /// Source expression when resolved from a parameter (e.g. `param.escrow_fingerprint`).
    pub origin: Option<String>,
}

/// A sheet for a value written by hand: what the step says it is, and
/// rows of boxes for the characters with the parity cells set apart.
///
/// The shape comes from the step's format, so it is known before the
/// ceremony runs. The rows are exact when the step has a `length:`, given
/// or worked out from the steps before it, and a generous grid otherwise.
#[derive(Debug, Clone, Serialize)]
pub struct WorksheetView {
    /// The step's `message:`, the heading of the sheet.
    pub title: String,
    /// The step's `note:`.
    pub note: Option<String>,
    /// The rows, in writing order.
    pub rows: Vec<WorksheetRow>,
    /// Whether the rows are exact or a grid to use as needed.
    pub exact: bool,
    /// The alphabet, in words.
    pub alphabet: String,
    /// The encoding's name.
    pub algorithm: String,
}

/// One row of boxes on a sheet.
#[derive(Debug, Clone, Serialize)]
pub struct WorksheetRow {
    /// Box counts per group of data characters.
    pub groups: Vec<usize>,
    /// Boxes for the parity characters; zero when there are none.
    pub parity: usize,
}

/// The worksheets document: one page per value written by hand.
#[derive(Debug, Clone, Serialize)]
pub struct WorksheetsView {
    /// Ceremony title.
    pub title: String,
    /// The ceremony date, when a parameter supplies one.
    pub ceremony_date: Option<String>,
    /// One sheet per `reveal` step, in execution order.
    pub sheets: Vec<SheetView>,
}

/// One page of the worksheets document.
#[derive(Debug, Clone, Serialize)]
pub struct SheetView {
    /// The sheet.
    pub worksheet: WorksheetView,
}

impl WorksheetsView {
    /// The sheets a ceremony's `reveal` steps call for, or `None` when it
    /// has none.
    #[must_use]
    pub fn from_ceremony(ceremony: &Ceremony) -> Option<Self> {
        let script = ScriptView::from_ceremony(ceremony);
        let sheets: Vec<SheetView> = script
            .acts
            .iter()
            .flat_map(|act| &act.sections)
            .flat_map(|section| &section.steps)
            .filter_map(|step| {
                step.worksheet.as_ref().map(|worksheet| SheetView {
                    worksheet: worksheet.clone(),
                })
            })
            .collect();
        if sheets.is_empty() {
            return None;
        }
        Some(Self {
            title: script.title,
            ceremony_date: script.ceremony_date,
            sheets,
        })
    }
}

/// A declared output.
#[derive(Debug, Clone, Serialize)]
pub struct OutputView {
    /// Output id.
    pub id: String,
    /// Output type.
    pub kind: String,
    /// Optional description.
    pub description: Option<String>,
}

/// A post-ceremony duty.
#[derive(Debug, Clone, Serialize)]
pub struct DutyView {
    /// Duty name (e.g. "Archive Materials").
    pub heading: String,
    /// Responsible role name, if the duty assigns one.
    pub role: Option<String>,
    /// Prose description (explicit or built-in).
    pub prose: Option<String>,
    /// Checklist sub-items.
    pub items: Vec<String>,
    /// Recipient, for distribute-style duties.
    pub recipient: Option<String>,
    /// Location, for storage-style duties.
    pub location: Option<String>,
}

impl ScriptView {
    /// Build a script view from a fully resolved ceremony.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn from_ceremony(resolved: &Ceremony) -> Self {
        let structure = build_script_structure(resolved);

        let ceremony_date = resolved
            .parameters
            .get(&ParamId::new("ceremony_date"))
            .map(|p| json_value_to_string(&p.value));

        let mut params: Vec<_> = resolved.parameters.iter().collect();
        params.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
        let parameters = params
            .into_iter()
            .map(|(id, param)| {
                let value = json_value_to_string(&param.value);
                let is_digest = is_sha256_digest(&value);
                ParamView {
                    label: capitalize_words(&id.as_str().replace('_', " ")),
                    value,
                    is_digest,
                }
            })
            .collect();

        let abbrevs = build_abbrevs(resolved);
        let roles = resolved
            .roles
            .iter()
            .map(|(id, role)| RoleView {
                name: role.name.clone(),
                abbrev: abbrevs
                    .get(id)
                    .cloned()
                    .unwrap_or_else(|| role.name.clone()),
                person: role.person.clone(),
            })
            .collect();

        let mut backends: Vec<BackendView> = resolved
            .backends
            .iter()
            .map(|(name, cfg)| BackendView {
                name: name.clone(),
                provider: cfg.provider.to_string(),
                serial: declared_serial(cfg),
            })
            .collect();
        backends.sort_by(|a, b| a.name.cmp(&b.name));

        let mut sorted_materials: Vec<_> = resolved.materials.iter().collect();
        sorted_materials.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));

        let physical_materials = sorted_materials
            .iter()
            .filter(|(_, m)| m.is_physical())
            .map(|(_, m)| {
                let (identifier, quantity) = match &m.kind {
                    MaterialKind::Physical {
                        identifier,
                        quantity,
                    } => (identifier.clone(), *quantity),
                    MaterialKind::File { .. } | MaterialKind::BackendKey(_) => (None, None),
                };
                MaterialView {
                    name: m.display_name().to_string(),
                    kind: None,
                    description: m.description.as_deref().map(|d| d.trim().to_string()),
                    identifier,
                    quantity,
                }
            })
            .collect::<Vec<_>>();
        let digital_materials = sorted_materials
            .iter()
            .filter_map(|(_, m)| match &m.kind {
                MaterialKind::File { kind, source } => {
                    let identifier = match source {
                        Some(MaterialSource::File { file }) => file
                            .file_name()
                            .and_then(|n| n.to_str())
                            .map(ToString::to_string),
                        Some(MaterialSource::Identifier { identifier }) => Some(identifier.clone()),
                        None => None,
                    };
                    Some(MaterialView {
                        name: m.display_name().to_string(),
                        kind: Some(kind.to_string()),
                        description: m.description.as_deref().map(|d| d.trim().to_string()),
                        identifier,
                        quantity: None,
                    })
                }
                MaterialKind::Physical { .. } | MaterialKind::BackendKey(_) => None,
            })
            .collect::<Vec<_>>();
        let held_keys = sorted_materials
            .iter()
            .filter_map(|(_, m)| match &m.kind {
                MaterialKind::BackendKey(key) => Some(MaterialView {
                    name: m.display_name().to_string(),
                    kind: None,
                    description: m.description.as_deref().map(|d| d.trim().to_string()),
                    identifier: Some(match &key.fingerprint {
                        Some(fingerprint) => format!(
                            "{} on {}, {}, {fingerprint}",
                            key.key_id, key.backend, key.algorithm
                        ),
                        None => format!("{} on {}, {}", key.key_id, key.backend, key.algorithm),
                    }),
                    quantity: None,
                }),
                MaterialKind::File { .. } | MaterialKind::Physical { .. } => None,
            })
            .collect::<Vec<_>>();
        let mut sorted_credentials: Vec<_> = resolved.credentials.iter().collect();
        sorted_credentials.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
        let credentials = sorted_credentials
            .into_iter()
            .map(|(_, credential)| MaterialView {
                name: credential.display_name().to_string(),
                kind: None,
                description: credential
                    .description
                    .as_deref()
                    .map(|d| d.trim().to_string()),
                identifier: Some(credential.to_string()),
                quantity: None,
            })
            .collect::<Vec<_>>();
        let prerequisites = resolved.prerequisites.clone();
        let has_preparation = !physical_materials.is_empty()
            || !digital_materials.is_empty()
            || !held_keys.is_empty()
            || !credentials.is_empty()
            || !prerequisites.is_empty();

        let has_named_acts = !resolved.acts.is_empty();
        let acts = structure
            .acts
            .iter()
            .map(|act| ActView {
                number: act.act_number,
                name: act.act_name.clone(),
                description: act.act_description.clone(),
                sections: act
                    .sections
                    .iter()
                    .map(|sg| SectionView {
                        name: sg
                            .section
                            .name
                            .clone()
                            .unwrap_or_else(|| sg.section.id.as_str().to_string()),
                        description: sg.section.description.clone(),
                        steps: sg
                            .steps
                            .iter()
                            .map(|step| step_view(step, resolved, &abbrevs))
                            .collect(),
                    })
                    .collect(),
            })
            .collect();

        let mut outputs: Vec<_> = resolved.outputs.iter().collect();
        outputs.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
        let outputs = outputs
            .into_iter()
            .map(|(id, output)| OutputView {
                id: id.as_str().to_string(),
                kind: output.kind.to_string(),
                description: output.description.clone(),
            })
            .collect();

        let post_ceremony = structure
            .post_ceremony
            .iter()
            .map(|duty| {
                let role = duty.role.as_ref().map(|role_id| {
                    resolved
                        .roles
                        .get(role_id)
                        .map_or_else(|| role_id.as_str().to_string(), |r| r.name.clone())
                });
                DutyView {
                    heading: duty.kind.display_name().to_string(),
                    role,
                    prose: duty
                        .description
                        .clone()
                        .or_else(|| duty.kind.built_in_prose().map(ToString::to_string)),
                    items: duty.items.clone(),
                    recipient: duty.recipient.clone(),
                    location: duty.location.clone(),
                }
            })
            .collect();

        let source_digest = resolved.source_digest.as_str().to_string();
        let source_digest_short = short_digest(&source_digest);
        let page_footer_css = css_string_escape(&format!(
            "{} \u{00b7} {source_digest_short}",
            truncate_chars(&resolved.metadata.name, 48)
        ));

        Self {
            title: resolved.metadata.name.clone(),
            description: resolved
                .metadata
                .description
                .as_deref()
                .map(|d| d.trim().to_string()),
            source_digest,
            source_digest_short,
            page_footer_css,
            rite_version: env!("CARGO_PKG_VERSION").to_string(),
            ceremony_date,
            parameters,
            roles,
            backends,
            physical_materials,
            digital_materials,
            held_keys,
            credentials,
            prerequisites,
            has_preparation,
            has_named_acts,
            acts,
            outputs,
            post_ceremony,
        }
    }
}

fn step_view(step: &Step, resolved: &Ceremony, abbrevs: &HashMap<RoleId, String>) -> StepView {
    let (role_name, role_abbrev) = match &step.role {
        Some(role_id) => {
            let name = resolved
                .roles
                .get(role_id)
                .map_or_else(|| role_id.as_str().to_string(), |r| r.name.clone());
            (name, abbrevs.get(role_id).cloned())
        }
        None => ("\u{2013}".to_string(), None),
    };

    let precondition_label =
        (!step.preconditions.is_empty()).then(|| format!("Before step {}:", step.step_label));

    let (prose, prompt) = step_prose_and_prompt(step, resolved);
    let note = step
        .with
        .get("note")
        .map(|v| render_expr_text(v, resolved).trim().to_string())
        .filter(|s| !s.is_empty());

    let retry = match step.retry {
        RetryPolicy::Prompt => None,
        RetryPolicy::Never => Some("retry: never".to_string()),
        RetryPolicy::MaxAttempts(n) => Some(format!("retry: max {n}")),
    };

    StepView {
        id: step.id.as_str().to_string(),
        label: step.step_label.clone(),
        action: step.action.to_string(),
        backend: step.backend.clone(),
        creates: step.creates.as_ref().map(|c| c.as_str().to_string()),
        retry,
        prose,
        prompt,
        note,
        params: step_spec_params(step, resolved),
        role_name,
        role_abbrev,
        preconditions: step.preconditions.clone(),
        precondition_label,
        worksheet: worksheet_view(step),
    }
}

/// Rows when the length is not known: enough for a share of a 64-byte
/// secret, 67 bytes, in either format (hex takes five rows of 32).
const OPEN_ROWS: usize = 5;

/// The sheet for a `reveal` step, from its definition alone.
fn worksheet_view(step: &Step) -> Option<WorksheetView> {
    if step.action != ActionType::Reveal {
        return None;
    }
    let literal = |key: &str| step.with.get(key).and_then(ExprValue::as_literal_string);
    let format = literal("format").and_then(|name| name.parse::<RevealFormat>().ok());
    let length = step
        .with
        .get("length")
        .and_then(ExprValue::as_literal_integer)
        .and_then(|n| usize::try_from(n).ok());

    // `length:` counts the value as shown: a share with its header, a
    // phrase in words.
    let layout = RevealFormat::layout_for(format);
    let characters = length.map(|len| layout.format.characters(layout.format.bytes_for(len)));

    // Rows of boxes: full rows, then whatever data is left with its own
    // parity; or the open grid.
    let row_len = layout.row.saturating_add(layout.parity).max(1);
    let group = layout.group.max(1);
    let row_of = |data: usize| {
        let mut groups = Vec::new();
        let mut left = data;
        while left > 0 {
            let take = left.min(group);
            groups.push(take);
            left = left.saturating_sub(take);
        }
        WorksheetRow {
            groups,
            parity: layout.parity,
        }
    };
    let rows: Vec<WorksheetRow> = if let Some(total) = characters {
        let mut rows = Vec::new();
        let mut left = total;
        while left > 0 {
            let take = left.min(row_len);
            rows.push(row_of(take.saturating_sub(layout.parity)));
            left = left.saturating_sub(take);
        }
        rows
    } else {
        // An open phrase gets a row for each word of the longest.
        let open = if layout.format.is_words() {
            rite_model::bip39::MAX_WORDS
        } else {
            OPEN_ROWS
        };
        (0..open).map(|_| row_of(layout.row)).collect()
    };

    Some(WorksheetView {
        title: literal("message")
            .unwrap_or("Write the value shown on screen")
            .to_string(),
        note: literal("note").map(str::to_string),
        rows,
        exact: characters.is_some(),
        alphabet: layout.alphabet,
        algorithm: layout.algorithm,
    })
}

/// Resolve the human-readable instruction and optional distinct prompt/statement
/// for a step, substituting `${param.…}` values already known at script time.
fn step_prose_and_prompt(step: &Step, resolved: &Ceremony) -> (String, Option<StepPromptView>) {
    let text = |value: &ExprValue| {
        Some(render_expr_text(value, resolved).trim().to_string()).filter(|s| !s.is_empty())
    };
    let desc = step.description.as_ref().and_then(text);
    // What the participant is told at the prompt. `gather_entropy` shows its
    // default when the step sets none, so the printed script names the method
    // the participant will be asked for.
    let msg = step
        .with
        .get(prompt_key(step.action))
        .and_then(text)
        .or_else(|| {
            (step.action == ActionType::GatherEntropy)
                .then(|| DEFAULT_ENTROPY_INSTRUCTION.to_string())
        });
    let stmt = step.with.get("statement").and_then(text);

    if step.action == ActionType::Attest {
        let prompt = stmt.map(|text| StepPromptView {
            kind: StepPromptKind::Statement,
            text,
        });
        let prose = desc.unwrap_or_else(|| {
            if prompt.is_some() {
                String::new()
            } else {
                step.action.summary().to_string()
            }
        });
        return (prose, prompt);
    }

    match (desc, msg) {
        (Some(desc), Some(msg)) if msg != desc => (
            desc,
            Some(StepPromptView {
                kind: StepPromptKind::Prompt,
                text: msg,
            }),
        ),
        (Some(desc), _) => (desc, None),
        (None, Some(msg)) => (msg, None),
        (None, None) => (step.action.summary().to_string(), None),
    }
}

/// Whether `key` is a parameter the script prints as the step's text rather
/// than in its list of parameters.
fn is_printed_as_prose(action: ActionType, key: &str) -> bool {
    matches!(key, "statement" | "note") || key == prompt_key(action)
}

/// The parameter holding what the participant is told at the step's prompt.
fn prompt_key(action: ActionType) -> &'static str {
    match action {
        ActionType::GatherEntropy => "instruction",
        _ => "message",
    }
}

/// Collect technical inputs (`reads:`) and non-prose parameters (`with:`) for
/// a step's specification strip, flattening nested objects with dotted keys.
fn step_spec_params(step: &Step, resolved: &Ceremony) -> Vec<SpecParamView> {
    let mut out = Vec::new();

    if let Some(inputs) = &step.reads_resolved {
        match inputs {
            StepInputs::Single(r) => out.push(SpecParamView {
                key: "reads".to_string(),
                value: r.display_name(),
                kind: SpecParamKind::Ref,
                origin: None,
            }),
            StepInputs::Named(map) => {
                let mut entries: Vec<_> = map.iter().collect();
                entries.sort_by(|a, b| a.0.cmp(b.0));
                for (name, input) in entries {
                    let joined = input
                        .refs()
                        .iter()
                        .map(rite_model::ArtifactRef::display_name)
                        .collect::<Vec<_>>()
                        .join(", ");
                    out.push(SpecParamView {
                        key: format!("reads.{name}"),
                        value: joined,
                        kind: SpecParamKind::Ref,
                        origin: None,
                    });
                }
            }
        }
    }

    if let ExprValue::Object(map) = &step.with {
        let mut entries: Vec<_> = map
            .iter()
            .filter(|(k, _)| !is_printed_as_prose(step.action, k))
            .collect();
        entries.sort_by(|a, b| a.0.cmp(b.0));
        for (key, value) in entries {
            flatten_spec_param(key, value, resolved, &mut out);
        }
    }

    out
}

/// Recursively flatten an [`ExprValue`] into specification rows.
fn flatten_spec_param(
    prefix: &str,
    value: &ExprValue,
    resolved: &Ceremony,
    out: &mut Vec<SpecParamView>,
) {
    match value {
        ExprValue::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            for (k, v) in entries {
                flatten_spec_param(&format!("{prefix}.{k}"), v, resolved, out);
            }
        }
        ExprValue::Array(items) => {
            let mut has_expr = false;
            let mut rendered = Vec::with_capacity(items.len());
            for item in items {
                let (val, kind, _) = render_spec_scalar(item, resolved);
                if kind == SpecParamKind::Expr {
                    has_expr = true;
                }
                rendered.push(val);
            }
            out.push(SpecParamView {
                key: prefix.to_string(),
                value: rendered.join(", "),
                kind: if has_expr {
                    SpecParamKind::Expr
                } else {
                    SpecParamKind::Literal
                },
                origin: None,
            });
        }
        other => {
            let (val, kind, origin) = render_spec_scalar(other, resolved);
            out.push(SpecParamView {
                key: prefix.to_string(),
                value: val,
                kind,
                origin,
            });
        }
    }
}

/// Render a leaf [`ExprValue`] for the specification strip, distinguishing
/// literals, resolved `${param.…}` references, and runtime expressions.
fn render_spec_scalar(
    value: &ExprValue,
    resolved: &Ceremony,
) -> (String, SpecParamKind, Option<String>) {
    match value {
        ExprValue::Literal(lit) => (literal_to_string(lit), SpecParamKind::Literal, None),
        ExprValue::Expr(expr) => {
            if let Some((origin, val)) = resolve_param_expr(expr, resolved) {
                (val, SpecParamKind::Resolved, Some(origin))
            } else {
                (value.to_display_string(), SpecParamKind::Expr, None)
            }
        }
        ExprValue::Interpolated(parts) => {
            let mut has_unresolved = false;
            let mut resolved_params = Vec::new();
            let mut buf = String::new();
            for part in parts {
                match part {
                    StringPart::Literal(s) => buf.push_str(s),
                    StringPart::Expr(expr) => {
                        if let Some((origin, val)) = resolve_param_expr(expr, resolved) {
                            resolved_params.push(origin);
                            buf.push_str(&val);
                        } else {
                            has_unresolved = true;
                            buf.push_str(&ExprValue::Expr(expr.clone()).to_display_string());
                        }
                    }
                }
            }
            if has_unresolved {
                (buf, SpecParamKind::Expr, None)
            } else if !resolved_params.is_empty() {
                (
                    buf,
                    SpecParamKind::Resolved,
                    Some(resolved_params.join(", ")),
                )
            } else {
                (buf, SpecParamKind::Literal, None)
            }
        }
        ExprValue::Object(_) | ExprValue::Array(_) => {
            (value.to_display_string(), SpecParamKind::Literal, None)
        }
    }
}

/// Render a prose or message [`ExprValue`] with `${param.…}` references
/// substituted inline, leaving runtime expressions intact.
fn render_expr_text(value: &ExprValue, resolved: &Ceremony) -> String {
    match value {
        ExprValue::Literal(lit) => literal_to_string(lit),
        ExprValue::Expr(expr) => {
            resolve_param_expr(expr, resolved).map_or_else(|| value.to_display_string(), |(_, v)| v)
        }
        ExprValue::Interpolated(parts) => parts
            .iter()
            .map(|p| match p {
                StringPart::Literal(s) => s.clone(),
                StringPart::Expr(expr) => resolve_param_expr(expr, resolved).map_or_else(
                    || ExprValue::Expr(expr.clone()).to_display_string(),
                    |(_, v)| v,
                ),
            })
            .collect(),
        ExprValue::Object(_) | ExprValue::Array(_) => value.to_display_string(),
    }
}

/// Resolve a bare `${param.<name>}` expression against the ceremony's
/// resolved parameters.
fn resolve_param_expr(expr: &Expression, resolved: &Ceremony) -> Option<(String, String)> {
    let Expression::Reference(r) = expr else {
        return None;
    };
    if r.ref_type != RefType::Param || r.property.is_some() {
        return None;
    }
    let param = resolved.parameters.get(&ParamId::new(&r.name))?;
    Some((
        format!("param.{}", r.name),
        json_value_to_string(&param.value),
    ))
}

fn literal_to_string(lit: &Literal) -> String {
    match lit {
        Literal::String(s) => s.clone(),
        Literal::Integer(i) => i.to_string(),
        Literal::Float(f) => f.to_string(),
        Literal::Boolean(b) => b.to_string(),
        Literal::Null => "\u{2013}".to_string(),
    }
}

/// Short `sha256:<16 hex>` form of a `sha256:<64 hex>` digest.
fn short_digest(full: &str) -> String {
    match full.strip_prefix("sha256:") {
        Some(hex) => {
            let prefix: String = hex.chars().take(16).collect();
            format!("sha256:{prefix}")
        }
        None => full.chars().take(23).collect(),
    }
}

/// Truncate text to at most `max_chars` Unicode scalar values, adding an ellipsis.
fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let taken: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{taken}\u{2026}")
    } else {
        taken
    }
}

/// Escape text for safe inclusion inside a double-quoted CSS `content: "..."`
/// string inside an inline `<style>` element.
fn css_string_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '<' => out.push_str("\\3c "),
            '\n' | '\r' | '\0' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Format a `sha256:<64 hex>` digest with a `<wbr>` breakpoint at the
/// 32-character midpoint, so it stays on one line when space allows and splits
/// cleanly into `sha256:<32 hex>` + `<32 hex>` when constrained without
/// altering copy-paste. Any other string is simply HTML-escaped.
#[must_use]
pub(crate) fn render_digest_html(text: &str) -> String {
    if let Some(hex) = text.strip_prefix("sha256:")
        && hex.len() == 64
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
        && let (Some(first), Some(second)) = (hex.get(..32), hex.get(32..))
    {
        return format!("sha256:{first}<wbr>{second}");
    }
    HtmlEscape(text).to_string()
}

fn is_sha256_digest(text: &str) -> bool {
    text.strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Render a multi-line instruction string as safe HTML.
///
/// Blank lines separate paragraphs; runs of lines beginning with `- ` or `* `
/// become an unordered list. All text is HTML-escaped. This lets ceremony
/// authors write full paragraphs and bullet lists in a step description and
/// have them render structurally rather than as one run-on line.
#[must_use]
pub(crate) fn render_prose_html(text: &str) -> String {
    let mut out = String::new();
    let mut paragraph: Vec<&str> = Vec::new();
    let mut bullets: Vec<&str> = Vec::new();

    let flush_paragraph = |out: &mut String, paragraph: &mut Vec<&str>| {
        if !paragraph.is_empty() {
            out.push_str("<p>");
            out.push_str(&HtmlEscape(&paragraph.join(" ")).to_string());
            out.push_str("</p>");
            paragraph.clear();
        }
    };
    let flush_bullets = |out: &mut String, bullets: &mut Vec<&str>| {
        if !bullets.is_empty() {
            out.push_str("<ul class=\"prose-list\">");
            for item in bullets.iter() {
                out.push_str("<li>");
                out.push_str(&HtmlEscape(item).to_string());
                out.push_str("</li>");
            }
            out.push_str("</ul>");
            bullets.clear();
        }
    };

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            flush_bullets(&mut out, &mut bullets);
            flush_paragraph(&mut out, &mut paragraph);
        } else if let Some(item) = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
        {
            flush_paragraph(&mut out, &mut paragraph);
            bullets.push(item.trim());
        } else {
            flush_bullets(&mut out, &mut bullets);
            paragraph.push(trimmed);
        }
    }
    flush_bullets(&mut out, &mut bullets);
    flush_paragraph(&mut out, &mut paragraph);
    out
}

/// Build a deterministic, unique abbreviation for every role, keyed by id.
fn build_abbrevs(resolved: &Ceremony) -> HashMap<RoleId, String> {
    let mut used: HashSet<String> = HashSet::new();
    resolved
        .roles
        .iter()
        .map(|(id, role)| (id.clone(), unique_abbrev(&abbrev_of(&role.name), &mut used)))
        .collect()
}

/// Reserve a unique abbreviation derived from `base`, suffixing `2`, `3`, ...
/// on collision. Records the chosen value in `used` so later calls stay unique.
#[allow(clippy::arithmetic_side_effects)]
fn unique_abbrev(base: &str, used: &mut HashSet<String>) -> String {
    let mut candidate = base.to_string();
    let mut n = 2u32;
    while used.contains(&candidate) {
        candidate = format!("{base}{n}");
        n += 1;
    }
    used.insert(candidate.clone());
    candidate
}

/// Derive a short abbreviation from a role name.
///
/// Multi-word names use word initials (`Crypto Officer` → `CO`); single words
/// use their first two alphanumerics (`Witness` → `Wi`).
fn abbrev_of(name: &str) -> String {
    let initials: String = name
        .split_whitespace()
        .filter_map(|w| w.chars().next())
        .flat_map(char::to_uppercase)
        .collect();
    if initials.chars().count() >= 2 {
        return initials;
    }
    let mut chars = name.chars().filter(|c| c.is_alphanumeric());
    let mut out = String::new();
    if let Some(first) = chars.next() {
        out.extend(first.to_uppercase());
    }
    if let Some(second) = chars.next() {
        out.push(second);
    }
    if out.is_empty() { "?".to_string() } else { out }
}

/// Top-level context for the post-ceremony report templates.
#[derive(Debug, Clone, Serialize)]
pub struct ReportView {
    /// Ceremony name.
    pub ceremony_name: String,
    /// SHA-256 digest of the ceremony YAML definition (`CeremonyStarted.template`), if seen.
    pub definition_digest: Option<String>,
    /// Short `sha256:<16 hex>` prefix of `definition_digest`.
    pub definition_digest_short: Option<String>,
    /// CSS-escaped running footer text for `@page { @bottom-left }`.
    pub page_footer_css: String,
    /// Program and version that ran the ceremony (`TranscriptHeader.producer`), if known.
    pub producer: Option<String>,
    /// Run identifier (`TranscriptHeader.run_id`), if known.
    pub run_id: Option<String>,
    /// Whether the transcript is a dry run (rehearsal).
    pub dry_run: bool,
    /// Renderer version note shown only when it differs from `producer` (or when `producer` is absent).
    pub renderer_note: Option<String>,
    /// Lowercase status slug (drives the status CSS class).
    pub status_slug: String,
    /// Title-cased status label.
    pub status_display: String,
    /// Formatted start timestamp.
    pub started: String,
    /// Formatted completion timestamp, if reached.
    pub completed: Option<String>,
    /// Human-readable duration, when known.
    pub duration: Option<String>,
    /// Transcript fingerprint.
    pub transcript_fingerprint: String,
    /// What a disclosed transcript withholds, when it is one.
    pub withheld: Option<String>,
    /// Withheld lines outside any step (run-level metadata / closing), grouped by level.
    pub run_withheld: Vec<WithheldBadgeView>,
    /// Where the run happened, in one line, when the transcript holds it.
    pub platform: Option<String>,
    /// The network measurements, in the order they were recorded.
    pub network: Vec<MeasurementView>,
    /// What each interface that is not virtual did between the opening and
    /// the closing measurement.
    pub traffic: Vec<TrafficView>,
    /// Summary of the entropy seed, if recorded.
    pub entropy_seed: Option<String>,
    /// Failure summary, when the ceremony failed.
    pub failure: Option<FailureView>,
    /// Failed step attempts (retries), across all steps.
    pub attempts: Vec<AttemptView>,
    /// Recorded deviations.
    pub deviations: Vec<DeviationView>,
    /// Cryptographic backends and hardware devices bound during the run.
    pub backends: Vec<ReportBackendView>,
    /// Key inventory (generated, imported, unwrapped, or pre-existing keys).
    pub keys: Vec<ReportKeyView>,
    /// Parameters bound at run start.
    pub parameters: Vec<ParamView>,
    /// Materials loaded at run start.
    pub materials: Vec<ReportMaterialView>,
    /// Produced artifacts.
    pub artifacts: Vec<ArtifactView>,
    /// Declared roles (with assigned people when disclosed) and abbreviations.
    pub roles: Vec<ReportRoleView>,
    /// Whether the execution log has named acts.
    pub has_acts: bool,
    /// Per-step execution log, grouped by act.
    pub acts: Vec<ReportActView>,
    /// The `rite` version that produced the report.
    pub rite_version: String,
}

/// A compact inline badge representing one or more withheld transcript lines.
#[derive(Debug, Clone, Serialize)]
pub struct WithheldBadgeView {
    /// Confidentiality level name (`restricted`, `confidential`, …).
    pub level: String,
    /// Number of consecutive withheld lines at this level.
    pub count: usize,
}

/// A bound backend or hardware device in a report.
#[derive(Debug, Clone, Serialize)]
pub struct ReportBackendView {
    /// Backend name in the ceremony.
    pub name: String,
    /// Provider kind.
    pub provider: String,
    /// Device or software identity string.
    pub identity: String,
}

/// One entry in the report's key inventory.
#[derive(Debug, Clone, Serialize)]
pub struct ReportKeyView {
    /// How this key entered the ceremony.
    pub origin: crate::report::KeyOrigin,
    /// Step label where the key was created or bound, if any.
    pub step_label: Option<String>,
    /// Backend holding the key.
    pub backend: String,
    /// Backend key id or slot, if recorded.
    pub key_id: Option<String>,
    /// Key algorithm, if recorded.
    pub algorithm: Option<String>,
    /// SPKI SHA-256 fingerprint, if recorded.
    pub fingerprint: Option<String>,
    /// Flattened key generation / policy settings.
    pub settings: Vec<KeyValueView>,
    /// Hardware attestation note, if corroborated by `KeyAttested`.
    pub attested: Option<String>,
}

/// A loaded material in the run-inputs section of a report.
#[derive(Debug, Clone, Serialize)]
pub struct ReportMaterialView {
    /// Material id.
    pub name: String,
    /// Physical / pre-provisioned identifier, if any.
    pub identifier: Option<String>,
    /// File SHA-256 digest, if disclosed.
    pub digest: Option<String>,
}

/// A key-value row used in report operations and key settings.
#[derive(Debug, Clone, Serialize)]
pub struct KeyValueView {
    /// Field key.
    pub key: String,
    /// Display value.
    pub value: String,
}

/// An act grouping steps in the report execution log.
#[derive(Debug, Clone, Serialize)]
pub struct ReportActView {
    /// Act label, if named acts were recorded.
    pub label: Option<String>,
    /// Steps executed in this act.
    pub steps: Vec<ExecStepView>,
}

/// The line a report of a disclosed transcript carries on its face.
fn withheld_notice(withheld: &crate::report::ReportWithheld) -> String {
    format!(
        "{} fact(s) withheld, recorded at {}. This report shows the disclosed part of the \
         transcript; the fingerprint covers the complete record.",
        withheld.facts,
        withheld.levels.join(", ")
    )
}

/// A network measurement in a report.
#[derive(Debug, Clone, Serialize)]
pub struct MeasurementView {
    /// `opening` or `closing`.
    pub moment: String,
    /// Formatted timestamp.
    pub recorded: String,
    /// The measurement in one line.
    pub summary: String,
}

impl From<&crate::report::ReportMeasurement> for MeasurementView {
    fn from(measurement: &crate::report::ReportMeasurement) -> Self {
        Self {
            moment: measurement.moment.to_string(),
            recorded: format_datetime(&measurement.recorded_at),
            summary: measurement.state.to_string(),
        }
    }
}

/// An interface between the opening and the closing measurement.
#[derive(Debug, Clone, Serialize)]
pub struct TrafficView {
    /// Interface name.
    pub name: String,
    /// Interface kind.
    pub kind: String,
    /// Its state at the opening, or `absent`.
    pub opening: String,
    /// Its state at the closing, or `absent`.
    pub closing: String,
    /// The traffic between the two, or why it cannot be computed.
    pub moved: String,
}

/// The traffic of each interface that is not virtual between the first
/// opening and the last closing measurement. Empty unless both exist and
/// list their interfaces.
fn traffic(network: &[crate::report::ReportMeasurement]) -> Vec<TrafficView> {
    use rite_model::network::{InterfaceKind, InterfaceState, NetworkMoment};
    let listed = |moment: NetworkMoment| {
        network
            .iter()
            .filter(|m| m.moment == moment)
            .find_map(|m| m.state.interfaces.as_ref())
    };
    let (Some(opening), Some(closing)) = (
        listed(NetworkMoment::Opening),
        network
            .iter()
            .rev()
            .filter(|m| m.moment == NetworkMoment::Closing)
            .find_map(|m| m.state.interfaces.as_ref()),
    ) else {
        return Vec::new();
    };
    let state = |interface: Option<&InterfaceState>| match interface {
        Some(i) => match i.carrier {
            Some(true) => format!("{}, carrier", i.state),
            Some(false) => format!("{}, no carrier", i.state),
            None => i.state.clone(),
        },
        None => "absent".to_string(),
    };
    let mut names: Vec<&str> = opening
        .iter()
        .chain(closing)
        .filter(|i| i.kind != InterfaceKind::Virtual)
        .map(|i| i.name.as_str())
        .collect();
    names.sort_unstable();
    names.dedup();
    names
        .into_iter()
        .map(|name| {
            let before = opening.iter().find(|i| i.name == name);
            let after = closing.iter().find(|i| i.name == name);
            let moved = match (before, after) {
                (Some(before), Some(after)) => {
                    let received = after
                        .counters
                        .rx_bytes
                        .checked_sub(before.counters.rx_bytes);
                    let sent = after
                        .counters
                        .tx_bytes
                        .checked_sub(before.counters.tx_bytes);
                    match (received, sent) {
                        (Some(received), Some(sent)) => {
                            format!("{received} B received, {sent} B sent")
                        }
                        _ => "a counter went down (the interface was reset)".to_string(),
                    }
                }
                (None, Some(_)) => "appeared during the run".to_string(),
                (Some(_), None) => "gone at the closing".to_string(),
                (None, None) => String::new(),
            };
            let kind = before
                .or(after)
                .map(|i| i.kind.to_string())
                .unwrap_or_default();
            TrafficView {
                name: name.to_string(),
                kind,
                opening: state(before),
                closing: state(after),
                moved,
            }
        })
        .collect()
}

/// A failure summary in a report.
#[derive(Debug, Clone, Serialize)]
pub struct FailureView {
    /// Audit classification (environmental / procedural / integrity / abort).
    pub class: String,
    /// Stable error kind label.
    pub kind: String,
    /// Human-readable message.
    pub message: String,
}

/// A failed step attempt (a retry) in a report.
#[derive(Debug, Clone, Serialize)]
pub struct AttemptView {
    /// Step label, when known.
    pub step_label: String,
    /// Step that failed.
    pub step_id: String,
    /// 1-based attempt number within the step.
    pub attempt: u32,
    /// Audit classification of the attempt's error.
    pub class: String,
    /// Stable error kind label.
    pub kind: String,
    /// Human-readable message.
    pub message: String,
    /// Formatted timestamp.
    pub recorded: String,
}

/// A recorded deviation in a report.
#[derive(Debug, Clone, Serialize)]
pub struct DeviationView {
    /// Formatted timestamp.
    pub recorded: String,
    /// Step label, when recorded inside a step.
    pub step_label: Option<String>,
    /// Step id (may be empty).
    pub step_id: String,
    /// Verbatim deviation text.
    pub text: String,
}

/// A produced artifact in a report.
#[derive(Debug, Clone, Serialize)]
pub struct ArtifactView {
    /// Artifact name.
    pub name: String,
    /// Declared file kind, if recorded.
    pub kind: Option<String>,
    /// Producing step label, when known.
    pub step_label: Option<String>,
    /// Producing step id.
    pub step_id: String,
    /// File name under the run's `artifacts/` directory.
    pub file: String,
    /// `sha256:<hex>` of the file, `None` for opened content.
    pub digest: Option<String>,
}

/// A role in the report's roles legend.
#[derive(Debug, Clone, Serialize)]
pub struct ReportRoleView {
    /// Human-readable role name.
    pub name: String,
    /// Short abbreviation, unique within the report.
    pub abbrev: String,
    /// Assigned person, when disclosed.
    pub person: Option<String>,
}

/// Visual discriminator for an evidence item inside a step in the execution log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StepEventKind {
    /// A human attestation statement.
    Attestation,
    /// A substantive human prompt response.
    Prompt,
    /// A backend cryptographic operation.
    Operation,
    /// A verified hardware key attestation.
    KeyAttested,
    /// A CMS/key-wrapping recipient record.
    WrapRecipient,
    /// Deterministic entropy drawn during the step.
    Entropy,
    /// Recorded machine/environment details.
    MachineInfo,
    /// One or more withheld transcript lines.
    Withheld,
}

/// One evidence item inside a step in the execution log.
#[derive(Debug, Clone, Serialize)]
pub struct StepEventView {
    /// Discriminator for template rendering.
    pub kind: StepEventKind,
    /// Primary title/label (e.g. operation kind, prompt question, attestation role).
    pub title: String,
    /// Secondary detail (e.g. statement text, prompt answer, backend name).
    pub detail: Option<String>,
    /// Optional badge (e.g. `"secret"`, `"pinned"`, `"trusted root"`, level name).
    pub badge: Option<String>,
    /// Optional structured key-value rows.
    pub rows: Vec<KeyValueView>,
    /// Optional requirement checks (`label`, `met`).
    pub checks: Vec<CheckView>,
}

/// A pass/fail check item inside a `KeyAttested` event.
#[derive(Debug, Clone, Serialize)]
pub struct CheckView {
    /// Requirement label and observed value.
    pub label: String,
    /// Whether the requirement passed.
    pub met: bool,
}

/// A per-step row in the report execution log.
#[derive(Debug, Clone, Serialize)]
pub struct ExecStepView {
    /// Step id.
    pub step_id: String,
    /// Step label.
    pub label: String,
    /// Role name.
    pub role: String,
    /// Role abbreviation, matching the roles legend.
    pub role_abbrev: String,
    /// Compact UTC time range (`HH:MM:SS` or `HH:MM:SS–HH:MM:SS`).
    pub time_range: String,
    /// Status slug (`completed`, `in_progress`, …).
    pub status_slug: String,
    /// Human-readable outcome text.
    pub outcome: String,
    /// Evidence items recorded during this step.
    pub events: Vec<StepEventView>,
}

impl ReportView {
    /// Build a report view from extracted report data.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn from_data(data: &crate::report::ReportData) -> Self {
        let status_slug = status_slug(data.status).to_string();
        let status_display = capitalize_words(&status_slug.replace('_', " "));
        let deviations = data
            .deviations
            .iter()
            .map(|d| DeviationView {
                recorded: format_datetime(&d.recorded_at),
                step_label: d.step_label.clone(),
                step_id: d.step_id.clone(),
                text: d.text.clone(),
            })
            .collect();
        let artifacts = data
            .artifacts
            .iter()
            .map(|a| ArtifactView {
                name: a.name.clone(),
                kind: a.kind.clone(),
                step_label: a.step_label.clone(),
                step_id: a.step_id.clone(),
                file: a.file.clone(),
                digest: a.digest.clone(),
            })
            .collect();
        let attempts = data
            .steps
            .iter()
            .flat_map(|s| {
                s.attempts.iter().map(move |a| AttemptView {
                    step_label: s.label.clone(),
                    step_id: s.step_id.clone(),
                    attempt: a.attempt,
                    class: error_class_label(a.class).to_string(),
                    kind: a.kind.clone(),
                    message: a.message.clone(),
                    recorded: format_datetime(&a.failed_at),
                })
            })
            .collect();

        // Build roles from `RoleDeclared`/`RoleAssigned` first (preserving declaration
        // order and assigned people), then append any role names seen only on steps.
        let mut used = HashSet::new();
        let mut roles: Vec<ReportRoleView> = data
            .roles
            .iter()
            .map(|r| ReportRoleView {
                name: r.name.clone(),
                abbrev: unique_abbrev(&abbrev_of(&r.name), &mut used),
                person: r.person.clone(),
            })
            .collect();
        for name in data.steps.iter().map(|s| &s.role) {
            if roles.iter().any(|r| &r.name == name) {
                continue;
            }
            roles.push(ReportRoleView {
                name: name.clone(),
                abbrev: unique_abbrev(&abbrev_of(name), &mut used),
                person: None,
            });
        }
        let abbrev_by_name: HashMap<&str, &str> = roles
            .iter()
            .map(|r| (r.name.as_str(), r.abbrev.as_str()))
            .collect();

        let backends = data
            .backends
            .iter()
            .map(|b| ReportBackendView {
                name: b.name.clone(),
                provider: b.provider.clone(),
                identity: b.identity.clone(),
            })
            .collect();

        let keys = data
            .keys
            .iter()
            .map(|k| ReportKeyView {
                origin: k.origin,
                step_label: k.step_label.clone(),
                backend: k.backend.clone(),
                key_id: k.key_id.clone(),
                algorithm: k.algorithm.clone(),
                fingerprint: k.fingerprint.clone(),
                settings: k
                    .settings
                    .iter()
                    .map(|(key, value)| KeyValueView {
                        key: key.clone(),
                        value: value.clone(),
                    })
                    .collect(),
                attested: k.attested.clone(),
            })
            .collect();

        let parameters = data
            .parameters
            .iter()
            .map(|p| {
                let is_digest = is_sha256_digest(&p.value);
                ParamView {
                    label: capitalize_words(&p.name.replace('_', " ")),
                    value: p.value.clone(),
                    is_digest,
                }
            })
            .collect();

        let materials = data
            .materials
            .iter()
            .map(|m| ReportMaterialView {
                name: m.name.clone(),
                identifier: m.identifier.clone(),
                digest: m.digest.clone(),
            })
            .collect();

        let run_withheld = data
            .run_withheld
            .iter()
            .map(|w| WithheldBadgeView {
                level: w.level.clone(),
                count: w.count,
            })
            .collect();

        let has_acts = data.steps.iter().any(|s| s.act_label.is_some());
        let mut acts: Vec<ReportActView> = Vec::new();
        let mut last_act_id: Option<&str> = None;
        for s in &data.steps {
            let outcome = s
                .outcome_message
                .clone()
                .unwrap_or_else(|| capitalize_words(&s.outcome_status.replace('_', " ")));
            let step_view = ExecStepView {
                step_id: s.step_id.clone(),
                label: s.label.clone(),
                role_abbrev: abbrev_by_name
                    .get(s.role.as_str())
                    .copied()
                    .unwrap_or_default()
                    .to_string(),
                role: s.role.clone(),
                time_range: format_time_range(&s.started_at, s.completed_at.as_ref()),
                status_slug: s.outcome_status.clone(),
                outcome,
                events: s.events.iter().map(step_event_view).collect(),
            };
            let current_act_id = s.act_id.as_deref();
            if let Some(last) = acts.last_mut()
                && last_act_id == current_act_id
                && last.label == s.act_label
            {
                last.steps.push(step_view);
            } else {
                last_act_id = current_act_id;
                acts.push(ReportActView {
                    label: s.act_label.clone(),
                    steps: vec![step_view],
                });
            }
        }

        let definition_digest_short = data.definition_digest.as_deref().map(short_digest);
        let fp_short = short_digest(&data.transcript_fingerprint);
        let title_for_footer = if data.ceremony_name.is_empty() {
            "Ceremony Report"
        } else {
            data.ceremony_name.as_str()
        };
        let page_footer_css = css_string_escape(&format!(
            "{} \u{00b7} {fp_short}",
            truncate_chars(title_for_footer, 48)
        ));

        let rite_version = env!("CARGO_PKG_VERSION").to_string();
        let expected_producer = format!("rite {rite_version}");
        let renderer_note = match data.run_meta.producer.as_deref() {
            Some(p) if p == expected_producer => None,
            _ => Some(expected_producer),
        };

        Self {
            ceremony_name: data.ceremony_name.clone(),
            definition_digest: data.definition_digest.clone(),
            definition_digest_short,
            page_footer_css,
            producer: data.run_meta.producer.clone(),
            run_id: data.run_meta.run_id.clone(),
            dry_run: data.run_meta.dry_run,
            renderer_note,
            status_slug,
            status_display,
            started: format_datetime(&data.started_at),
            completed: data.completed_at.as_ref().map(format_datetime),
            duration: data
                .duration_seconds
                .map(crate::report::data::format_duration),
            transcript_fingerprint: data.transcript_fingerprint.clone(),
            withheld: data.withheld.as_ref().map(withheld_notice),
            run_withheld,
            platform: data.platform.as_ref().map(ToString::to_string),
            network: data.network.iter().map(MeasurementView::from).collect(),
            traffic: traffic(&data.network),
            entropy_seed: data.entropy_seed.clone(),
            failure: data.failure.as_ref().map(|f| FailureView {
                class: error_class_label(f.class).to_string(),
                kind: f.kind.clone(),
                message: f.message.clone(),
            }),
            attempts,
            deviations,
            backends,
            keys,
            parameters,
            materials,
            artifacts,
            roles,
            has_acts,
            acts,
            rite_version,
        }
    }
}

#[allow(clippy::too_many_lines)]
fn step_event_view(ev: &crate::report::ReportStepEvent) -> StepEventView {
    use crate::report::ReportStepEvent;
    match ev {
        ReportStepEvent::Attestation { role, statement } => StepEventView {
            kind: StepEventKind::Attestation,
            title: role.clone(),
            detail: Some(statement.clone()),
            badge: None,
            rows: Vec::new(),
            checks: Vec::new(),
        },
        ReportStepEvent::Prompt {
            label,
            answer,
            secret,
        } => StepEventView {
            kind: StepEventKind::Prompt,
            title: label.clone(),
            detail: Some(answer.clone()),
            badge: secret.then(|| "not recorded".to_string()),
            rows: Vec::new(),
            checks: Vec::new(),
        },
        ReportStepEvent::Operation {
            kind,
            backend,
            inputs,
            outputs,
            fingerprint,
        } => {
            let mut rows: Vec<KeyValueView> = inputs
                .iter()
                .map(|(k, v)| KeyValueView {
                    key: k.clone(),
                    value: v.clone(),
                })
                .collect();
            for (k, v) in outputs {
                // Avoid duplicating the fingerprint when already shown via `fingerprint`.
                if fingerprint.as_deref() == Some(v.as_str()) {
                    continue;
                }
                rows.push(KeyValueView {
                    key: format!("out.{k}"),
                    value: v.clone(),
                });
            }
            if let Some(fp) = fingerprint {
                rows.push(KeyValueView {
                    key: "fingerprint".to_string(),
                    value: fp.clone(),
                });
            }
            StepEventView {
                kind: StepEventKind::Operation,
                title: kind.clone(),
                detail: backend.clone(),
                badge: None,
                rows,
                checks: Vec::new(),
            }
        }
        ReportStepEvent::KeyAttested {
            format,
            anchor,
            key,
            claims,
            requirements,
        } => {
            let mut rows = vec![KeyValueView {
                key: "key".to_string(),
                value: key.clone(),
            }];
            for (k, v) in claims {
                rows.push(KeyValueView {
                    key: k.clone(),
                    value: v.clone(),
                });
            }
            StepEventView {
                kind: StepEventKind::KeyAttested,
                title: format.clone(),
                detail: None,
                badge: Some(anchor.clone()),
                rows,
                checks: requirements
                    .iter()
                    .map(|(label, met)| CheckView {
                        label: label.clone(),
                        met: *met,
                    })
                    .collect(),
            }
        }
        ReportStepEvent::WrapRecipient {
            source,
            fingerprint,
            declared,
        } => StepEventView {
            kind: StepEventKind::WrapRecipient,
            title: source.clone(),
            detail: Some(fingerprint.clone()),
            badge: Some(if *declared { "pinned" } else { "recorded" }.to_string()),
            rows: Vec::new(),
            checks: Vec::new(),
        },
        ReportStepEvent::EntropyDrawn { path, value } => StepEventView {
            kind: StepEventKind::Entropy,
            title: path.clone(),
            detail: Some(value.clone()),
            badge: None,
            rows: Vec::new(),
            checks: Vec::new(),
        },
        ReportStepEvent::MachineInfo { fields } => StepEventView {
            kind: StepEventKind::MachineInfo,
            title: "machine_info".to_string(),
            detail: None,
            badge: None,
            rows: fields
                .iter()
                .map(|(k, v)| KeyValueView {
                    key: k.clone(),
                    value: v.clone(),
                })
                .collect(),
            checks: Vec::new(),
        },
        ReportStepEvent::Withheld { level, count } => StepEventView {
            kind: StepEventKind::Withheld,
            title: if *count == 1 {
                format!("redacted \u{00b7} {level}")
            } else {
                format!("{count} redacted \u{00b7} {level}")
            },
            detail: None,
            badge: Some(level.clone()),
            rows: Vec::new(),
            checks: Vec::new(),
        },
    }
}

fn format_time_range(start: &EventTime, end: Option<&EventTime>) -> String {
    let s_ts = start.timestamp();
    let s = s_ts.strftime("%H:%M:%S").to_string();
    match end {
        Some(e) => {
            let e_ts = e.timestamp();
            if s_ts.as_second() == e_ts.as_second() {
                s
            } else if s_ts.strftime("%Y-%m-%d").to_string() == e_ts.strftime("%Y-%m-%d").to_string()
            {
                format!("{s}\u{2013}{}", e_ts.strftime("%H:%M:%S"))
            } else {
                format!("{s}\u{2013}{}", e_ts.strftime("%Y-%m-%d %H:%M:%S"))
            }
        }
        None => format!("{s}\u{2013}\u{2026}"),
    }
}

fn status_slug(status: crate::report::ReportStatus) -> &'static str {
    use crate::report::ReportStatus;
    match status {
        ReportStatus::Completed => "completed",
        ReportStatus::Failed => "failed",
        ReportStatus::InProgress => "in_progress",
    }
}

fn error_class_label(class: rite_model::ErrorClass) -> &'static str {
    use rite_model::ErrorClass;
    match class {
        ErrorClass::Environmental => "environmental",
        ErrorClass::Procedural => "procedural",
        ErrorClass::Integrity => "integrity",
        ErrorClass::Abort => "abort",
        // `ErrorClass` is `#[non_exhaustive]`; a new variant renders generically
        // until it is given a label here.
        _ => "unknown",
    }
}

fn format_datetime(dt: &EventTime) -> String {
    dt.timestamp().strftime("%Y-%m-%d %H:%M:%S UTC").to_string()
}

/// The serial a backend's entry pins, as the operator reads it on the device.
///
/// A PKCS#11 token's serial is the token's own string, often hex, and is shown
/// as written. Other providers name a device by a decimal number.
fn declared_serial(config: &rite_model::BackendConfig) -> Option<String> {
    match config.provider {
        rite_model::Provider::Pkcs11 => config
            .extra
            .get("serial")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        _ => config.serial().ok().flatten().map(|s| s.get().to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ScriptView, SpecParamKind, StepPromptKind, abbrev_of, css_string_escape, declared_serial,
        flatten_spec_param, format_time_range, render_digest_html, render_expr_text,
        render_prose_html, short_digest, traffic, truncate_chars,
    };
    use rite_model::expression::{ExprValue, Expression, Literal, RefType, Reference, StringPart};

    #[test]
    fn traffic_between_opening_and_closing_skips_virtual_links() {
        use crate::report::ReportMeasurement;
        use rite_model::network::{
            Counters, DefaultRoute, InterfaceKind, InterfaceState, NetworkMoment, NetworkState,
        };
        let interface = |name: &str, kind, rx_bytes, tx_bytes| InterfaceState {
            name: name.to_string(),
            kind,
            state: "up".to_string(),
            carrier: Some(true),
            address: false,
            counters: Counters {
                rx_bytes,
                tx_bytes,
                ..Counters::default()
            },
        };
        let measurement = |moment, interfaces| ReportMeasurement {
            moment,
            recorded_at: rite_model::EventTime::UNIX_EPOCH,
            state: NetworkState {
                interfaces: Some(interfaces),
                default_route: DefaultRoute::default(),
                radios: None,
            },
        };
        let network = [
            measurement(
                NetworkMoment::Opening,
                vec![
                    interface("docker0", InterfaceKind::Virtual, 0, 0),
                    interface("eth0", InterfaceKind::Ethernet, 100, 10),
                    interface("eth1", InterfaceKind::Ethernet, 500, 0),
                ],
            ),
            measurement(
                NetworkMoment::Closing,
                vec![
                    interface("docker0", InterfaceKind::Virtual, 9, 9),
                    interface("eth0", InterfaceKind::Ethernet, 150, 10),
                    interface("eth1", InterfaceKind::Ethernet, 20, 0),
                    interface("usb0", InterfaceKind::Ethernet, 0, 0),
                ],
            ),
        ];
        let rows: Vec<(String, String)> = traffic(&network)
            .into_iter()
            .map(|row| (row.name, row.moved))
            .collect();
        let expected = [
            ("eth0", "50 B received, 0 B sent"),
            ("eth1", "a counter went down (the interface was reset)"),
            ("usb0", "appeared during the run"),
        ]
        .map(|(name, moved)| (name.to_string(), moved.to_string()));
        assert_eq!(rows, expected);
        assert!(traffic(&network[..1]).is_empty(), "no closing, no traffic");
    }

    /// A PKCS#11 serial is shown as written, not read as a number.
    #[test]
    fn declared_serial_keeps_a_pkcs11_serial_as_written() {
        let config = |provider, serial: &str| rite_model::BackendConfig {
            provider,
            extra: serde_json::json!({ "serial": serial }),
        };
        let pkcs11 = rite_model::Provider::Pkcs11;
        let piv = rite_model::Provider::Piv;
        assert_eq!(
            declared_serial(&config(pkcs11, "6a3f0c2e9b1d4f80")).as_deref(),
            Some("6a3f0c2e9b1d4f80")
        );
        assert_eq!(
            declared_serial(&config(pkcs11, "0012")).as_deref(),
            Some("0012")
        );
        assert_eq!(
            declared_serial(&config(piv, "0032456360")).as_deref(),
            Some("32456360")
        );
    }

    #[test]
    fn prose_single_line_is_one_paragraph() {
        assert_eq!(
            render_prose_html("Confirm readiness."),
            "<p>Confirm readiness.</p>"
        );
    }

    #[test]
    fn prose_blank_line_separates_paragraphs() {
        assert_eq!(
            render_prose_html("First.\n\nSecond."),
            "<p>First.</p><p>Second.</p>"
        );
    }

    #[test]
    fn prose_wrapped_lines_join_into_one_paragraph() {
        assert_eq!(
            render_prose_html("a line\nwrapped here"),
            "<p>a line wrapped here</p>"
        );
    }

    #[test]
    fn prose_bullets_become_a_list() {
        let html = render_prose_html("Check:\n- one\n- two");
        assert_eq!(
            html,
            "<p>Check:</p><ul class=\"prose-list\"><li>one</li><li>two</li></ul>"
        );
    }

    #[test]
    fn prose_escapes_html() {
        assert_eq!(render_prose_html("a < b & c"), "<p>a &lt; b &amp; c</p>");
    }

    #[test]
    fn abbrev_multi_word_uses_initials() {
        assert_eq!(abbrev_of("Crypto Officer"), "CO");
        assert_eq!(abbrev_of("Witness"), "Wi");
    }

    #[test]
    fn digest_html_inserts_midpoint_wbr_and_escapes_other_strings() {
        let valid = "sha256:0123456789abcdef0123456789abcdefdeadbeefdeadbeefdeadbeefdeadbeef";
        assert_eq!(
            render_digest_html(valid),
            "sha256:0123456789abcdef0123456789abcdef<wbr>deadbeefdeadbeefdeadbeefdeadbeef"
        );
        assert_eq!(render_digest_html("sha256:short"), "sha256:short");
        assert_eq!(render_digest_html("<script>"), "&lt;script&gt;");
    }

    #[test]
    fn css_string_escape_handles_quotes_backslashes_and_tags() {
        assert_eq!(
            css_string_escape("A \"B\" \\ </style>\nC"),
            r#"A \"B\" \\ \3c /style> C"#
        );
    }

    #[test]
    fn short_digest_and_truncate_chars_handle_unicode() {
        assert_eq!(
            short_digest("sha256:0123456789abcdef9999"),
            "sha256:0123456789abcdef"
        );
        assert_eq!(truncate_chars("éàüö", 3), "éàü\u{2026}");
        assert_eq!(truncate_chars("abc", 3), "abc");
    }

    #[test]
    fn spec_param_flattening_handles_nested_objects_mixed_interpolation_properties_and_arrays() {
        let yaml = r#"
version: "0.3"
name: "Param Helper Test"
parameters:
  region:
    type: string
    default: "eu-west"
roles: {}
sections: {}
"#;
        let ceremony = rite_resolver::resolve(yaml, None)
            .value
            .expect("valid ceremony");

        // Mixed resolved + unresolved interpolation becomes `Expr` with `origin: None`.
        let mixed = ExprValue::Interpolated(vec![
            StringPart::Literal("out/".to_string()),
            StringPart::Expr(Expression::Reference(Reference {
                ref_type: RefType::Param,
                name: "region".to_string(),
                property: None,
            })),
            StringPart::Literal("-".to_string()),
            StringPart::Expr(Expression::Reference(Reference {
                ref_type: RefType::Artifact,
                name: "cert".to_string(),
                property: None,
            })),
        ]);
        let mut out = Vec::new();
        flatten_spec_param("path", &mixed, &ceremony, &mut out);
        let [row] = out.as_slice() else {
            panic!("expected 1 row");
        };
        assert_eq!(row.value, "out/eu-west-${artifact.cert}");
        assert_eq!(row.kind, SpecParamKind::Expr);
        assert_eq!(row.origin, None);

        // `${param.region.prop}` (with a property) is not substituted.
        let param_prop = ExprValue::Expr(Expression::Reference(Reference {
            ref_type: RefType::Param,
            name: "region".to_string(),
            property: Some("prop".to_string()),
        }));
        assert_eq!(
            render_expr_text(&param_prop, &ceremony),
            "${param.region.prop}"
        );
        out.clear();
        flatten_spec_param("p", &param_prop, &ceremony, &mut out);
        assert_eq!(out.first().expect("row").kind, SpecParamKind::Expr);

        // Nested `with:` object flattens to dotted keys (`policy.extractable`).
        let policy = ExprValue::Object(
            [(
                "extractable".to_string(),
                ExprValue::Literal(Literal::Boolean(false)),
            )]
            .into_iter()
            .collect(),
        );
        out.clear();
        flatten_spec_param("policy", &policy, &ceremony, &mut out);
        let [flat] = out.as_slice() else {
            panic!("expected 1 row");
        };
        assert_eq!(flat.key, "policy.extractable");
        assert_eq!(flat.value, "false");
        assert_eq!(flat.kind, SpecParamKind::Literal);

        // Array containing a runtime expression marks the whole row as `Expr`.
        let arr = ExprValue::Array(vec![
            ExprValue::Literal(Literal::String("static".to_string())),
            ExprValue::Expr(Expression::Reference(Reference {
                ref_type: RefType::Artifact,
                name: "share_1".to_string(),
                property: None,
            })),
        ]);
        out.clear();
        flatten_spec_param("items", &arr, &ceremony, &mut out);
        let [arr_row] = out.as_slice() else {
            panic!("expected 1 row");
        };
        assert_eq!(arr_row.value, "static, ${artifact.share_1}");
        assert_eq!(arr_row.kind, SpecParamKind::Expr);
    }

    #[test]
    fn step_prose_handles_attest_variants_and_duplicate_message() {
        let yaml = r#"
version: "0.3"
name: "Prose Test"
roles:
  officer:
    name: "Officer"
sections:
  main:
    name: "Main"
    role: ${role.officer}
    steps:
      dup:
        description: "Verify room is clear."
        action: confirm
        with:
          message: "Verify room is clear."
      attest_both:
        description: "Officer attests to the room."
        action: attest
        with:
          statement: "I verified the room."
      attest_stmt_only:
        action: attest
        with:
          statement: "Statement only."
"#;
        let ceremony = rite_resolver::resolve(yaml, None)
            .value
            .expect("valid ceremony");
        let view = ScriptView::from_ceremony(&ceremony);
        let steps = &view
            .acts
            .first()
            .expect("act")
            .sections
            .first()
            .expect("section")
            .steps;
        let [dup, attest_both, attest_stmt] = steps.as_slice() else {
            panic!("expected 3 steps");
        };

        assert_eq!(dup.prose, "Verify room is clear.");
        assert!(dup.prompt.is_none(), "duplicate message must be dropped");

        assert_eq!(attest_both.prose, "Officer attests to the room.");
        let p = attest_both.prompt.as_ref().expect("attest statement");
        assert_eq!(p.kind, StepPromptKind::Statement);
        assert_eq!(p.text, "I verified the room.");

        assert!(attest_stmt.prose.is_empty());
        let p2 = attest_stmt.prompt.as_ref().expect("attest statement");
        assert_eq!(p2.kind, StepPromptKind::Statement);
        assert_eq!(p2.text, "Statement only.");

        // An `attest` step with neither description nor statement falls back to the action summary.
        let mut bare_attest = ceremony.execution_plan.first().expect("step").clone();
        bare_attest.action = rite_model::ActionType::Attest;
        bare_attest.description = None;
        bare_attest.with = ExprValue::Object(std::iter::empty().collect());
        let (prose, prompt) = super::step_prose_and_prompt(&bare_attest, &ceremony);
        assert!(!prose.is_empty());
        assert!(prompt.is_none());
    }

    #[test]
    fn an_entropy_instruction_is_the_steps_prose_default_included() {
        let yaml = r#"
version: "0.3"
name: "Entropy Prose Test"
roles:
  witness:
    name: "Witness"
sections:
  main:
    name: "Main"
    role: ${role.witness}
    steps:
      roll:
        action: gather_entropy
        with:
          instruction: "Roll the red die 10 times."
      default:
        action: gather_entropy
      blank:
        action: gather_entropy
        with:
          instruction: " "
"#;
        let ceremony = rite_resolver::resolve(yaml, None)
            .value
            .expect("valid ceremony");
        let view = ScriptView::from_ceremony(&ceremony);
        let steps = &view
            .acts
            .first()
            .expect("act")
            .sections
            .first()
            .expect("section")
            .steps;
        let [roll, default, blank] = steps.as_slice() else {
            panic!("expected 3 steps");
        };

        assert_eq!(roll.prose, "Roll the red die 10 times.");
        assert!(roll.params.iter().all(|p| p.key != "instruction"));
        // The script shows what the prompt will ask, though the step sets nothing.
        assert_eq!(
            default.prose,
            rite_model::params::DEFAULT_ENTROPY_INSTRUCTION
        );
        assert_eq!(blank.prose, default.prose);
    }

    #[test]
    fn format_time_range_handles_same_second_span_midnight_and_open_step() {
        let t0: rite_model::EventTime = "2026-12-10T14:00:05.000000Z".parse().unwrap();
        let t1: rite_model::EventTime = "2026-12-10T14:00:05.900000Z".parse().unwrap();
        let t2: rite_model::EventTime = "2026-12-10T14:01:12.000000Z".parse().unwrap();
        let t_next_day_same_clock: rite_model::EventTime =
            "2026-12-11T14:00:05.000000Z".parse().unwrap();
        let t_late: rite_model::EventTime = "2026-12-10T23:59:50.000000Z".parse().unwrap();
        let t_after_midnight: rite_model::EventTime =
            "2026-12-11T00:00:10.000000Z".parse().unwrap();

        assert_eq!(format_time_range(&t0, Some(&t1)), "14:00:05");
        assert_eq!(
            format_time_range(&t0, Some(&t2)),
            "14:00:05\u{2013}14:01:12"
        );
        assert_eq!(
            format_time_range(&t0, Some(&t_next_day_same_clock)),
            "14:00:05\u{2013}2026-12-11 14:00:05"
        );
        assert_eq!(
            format_time_range(&t_late, Some(&t_after_midnight)),
            "23:59:50\u{2013}2026-12-11 00:00:10"
        );
        assert_eq!(format_time_range(&t0, None), "14:00:05\u{2013}\u{2026}");
    }
}
