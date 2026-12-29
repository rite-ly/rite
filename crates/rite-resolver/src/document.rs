//! The JSON Schema of a whole ceremony definition, and its check.
//!
//! The schema is generated from the types the definition is read into, so
//! that every key the reader would drop is refused instead. Each step adds
//! what its action asks of it: a `backend:` where the action needs one, and
//! the `reads:` inputs its [`ReadsContract`] names. `with:` is left open here,
//! since each action's block is checked on its own, where a value still
//! carrying an expression is left to run time.
//!
//! A field the reader takes as text accepts any scalar, as YAML writes
//! `version: 0.3` or `name: 2026` without quotes and the reader still takes
//! them as text.
//!
//! The same schema, with each `with:` block held to its action's schema, is
//! published for editors and other tools: see [`editor_schema`].

use std::collections::HashMap;
use std::sync::OnceLock;

use rite_model::validate::{Check, Pointer, SchemaError};
use rite_model::{Accepts, ActionType, BackendUsage, ReadsContract};
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde_json::{Value, json};

use crate::schema::{
    Ceremony, Material, MaterialType, RetrySpec, WRAPPED_KEY_SCHEME_RULE, material_type_rule,
};
use rite_model::params::{EXPECT_KEY_MESSAGE, KEY_IDENTITY};
use rite_model::{FileKind, KeyAlgorithm};
use rite_sdk::WrapScheme;

/// The check of a whole definition, compiled on first use and kept for the
/// process.
pub(crate) fn ceremony_check() -> Result<&'static Check, SchemaError> {
    static CHECK: OnceLock<Result<Check, SchemaError>> = OnceLock::new();
    CHECK
        .get_or_init(|| Check::new(ceremony_schema()))
        .as_ref()
        .map_err(Clone::clone)
}

/// Where each release publishes [`editor_schema`].
pub const CEREMONY_SCHEMA: &str = concat!(
    "https://ritely.io/schemas/",
    env!("CARGO_PKG_VERSION"),
    "/ceremony.schema.json"
);

/// The schema of a ceremony definition, for editors and other tools.
///
/// The schema the resolver checks a definition against, with each step's
/// `with:` block held to its action's schema as well. Any value there may be
/// an expression instead, a string holding `${`, since its value is known
/// only when the step runs. The resolver checks more than the schema says:
/// that references resolve, that an artifact is produced before it is read,
/// and the rules over several `with:` values.
///
/// Each `x-message` is also given as `errorMessage`, and as
/// `patternErrorMessage` beside a pattern, which editors built on VS Code's
/// schema support show in place of their own words.
#[must_use]
pub fn editor_schema() -> Schema {
    let mut definitions = serde_json::Map::new();
    let mut with: HashMap<ActionType, Value> = HashMap::new();
    for &action in ActionType::ALL {
        let mut schema = rite_model::params::with_schema(action).to_value();
        let shared = schema.as_object_mut().and_then(|o| o.remove("$defs"));
        if let Some(Value::Object(shared)) = shared {
            for (name, mut definition) in shared {
                accept_expressions(&mut definition);
                definitions.entry(name).or_insert(definition);
            }
        }
        accept_expressions(&mut schema);
        with.insert(action, schema);
    }
    definitions.insert(
        "Expression".to_string(),
        json!({
            "description": "A value given by an expression, known when the step runs.",
            "type": "string",
            "pattern": "\\$\\{",
        }),
    );
    let Value::Object(generated) = build(|action| with.remove(&action)) else {
        return Schema::default();
    };
    let mut schema = serde_json::Map::new();
    schema.insert(
        "$schema".to_string(),
        json!("https://json-schema.org/draft/2020-12/schema"),
    );
    schema.insert("$id".to_string(), json!(CEREMONY_SCHEMA));
    schema.insert("title".to_string(), json!("Rite ceremony definition"));
    for (key, value) in generated {
        if key == "title" {
            continue;
        }
        if key == "$defs"
            && let Value::Object(mut own) = value
        {
            for (name, definition) in std::mem::take(&mut definitions) {
                own.entry(name).or_insert(definition);
            }
            schema.insert(key, Value::Object(own));
        } else {
            schema.insert(key, value);
        }
    }
    schema.values_mut().for_each(editor_messages);
    Schema::from(schema)
}

/// Give each `x-message` in `schema` under the names editors read.
fn editor_messages(schema: &mut Value) {
    match schema {
        Value::Object(object) => {
            if let Some(message) = object.get("x-message").cloned() {
                if object.contains_key("pattern") {
                    object.insert("patternErrorMessage".to_string(), message.clone());
                }
                object.insert("errorMessage".to_string(), message);
            }
            object.values_mut().for_each(editor_messages);
        }
        Value::Array(items) => items.iter_mut().for_each(editor_messages),
        _ => {}
    }
}

/// The schema of a whole definition, as the resolver checks it.
pub(crate) fn ceremony_schema() -> Value {
    build(|_| None)
}

/// The schema of a whole definition, where `with` gives the schema of each
/// action's `with:` block, or none to leave it open.
fn build(mut with: impl FnMut(ActionType) -> Option<Value>) -> Value {
    let mut schema = rite_model::params::generator()
        .root_schema_for::<Ceremony>()
        .to_value();
    if let Value::Object(object) = &mut schema {
        object.remove("$schema");
    }
    as_text(&mut schema);
    if let Some(Value::Object(step)) = schema.pointer_mut("/$defs/StepBody") {
        let rules: Vec<Value> = ActionType::ALL
            .iter()
            .filter_map(|&action| {
                let mut rules = step_rules(action);
                if let Some(with) = with(action) {
                    rules.push(json!({ "properties": { "with": with } }));
                }
                (!rules.is_empty()).then(|| {
                    json!({
                        "if": {
                            "properties": { "action": { "const": action.to_string() } },
                            "required": ["action"],
                        },
                        "then": { "allOf": rules },
                    })
                })
            })
            .collect();
        step.insert("allOf".to_string(), Value::Array(rules));
    }
    schema
}

/// The definition as the check reads it: an absent or empty `reads:` or
/// `with:` is an empty map, so an input the action requires is reported by
/// name.
pub(crate) fn normalize(document: &mut Value) {
    let steps = document
        .get_mut("sections")
        .and_then(Value::as_object_mut)
        .into_iter()
        .flat_map(|sections| sections.values_mut())
        .filter_map(|section| section.get_mut("steps").and_then(Value::as_object_mut))
        .flat_map(|steps| steps.values_mut())
        .filter_map(Value::as_object_mut);
    for step in steps {
        for key in ["reads", "with"] {
            if step.get(key).is_none_or(Value::is_null) {
                step.insert(key.to_string(), json!({}));
            }
        }
    }
}

/// The part of the definition `at` is in, as a message names it, and where
/// `at` is inside that part.
///
/// A step, section, role, parameter, material, output, backend or duty is
/// named by its id. Anything else is placed in the definition itself, named
/// by the empty string.
pub(crate) fn place(at: &Pointer) -> (String, Pointer) {
    let segments = at.segments();
    let rest = |from: usize| {
        segments
            .get(from..)
            .unwrap_or_default()
            .iter()
            .fold(Pointer::root(), |pointer, segment| pointer.join(segment))
    };
    match segments {
        [sections, _, steps, step, ..] if sections == "sections" && steps == "steps" => {
            (format!("step '{step}'"), rest(4))
        }
        [collection, id, ..] => {
            let kind = match collection.as_str() {
                "sections" => "section",
                "roles" => "role",
                "parameters" => "parameter",
                "materials" => "material",
                "output" => "output",
                "backends" => "backend",
                "after" => "duty",
                _ => return (String::new(), at.clone()),
            };
            (format!("{kind} '{id}'"), rest(2))
        }
        _ => (String::new(), at.clone()),
    }
}

/// What a step of `action` must hold beside its own fields.
fn step_rules(action: ActionType) -> Vec<Value> {
    let mut rules = Vec::new();
    let spec = action.spec();
    if spec.backend == BackendUsage::Required {
        rules.push(json!({
            "required": ["backend"],
            "x-message": format!("action '{action}' requires a backend; add a 'backend:' field"),
        }));
    }
    let contract = spec.reads;
    if !contract.is_empty() {
        let mut rule = json!({
            "properties": { "reads": reads_schema(&contract) },
        });
        if contract.requires_reads()
            && let Some(object) = rule.as_object_mut()
        {
            object.insert("required".to_string(), json!(["reads"]));
        }
        rules.push(rule);
    }
    for &(field, input) in contract.with_field_requires {
        let message = format!(
            "'with.{field}' applies only when '{action}' reads '{input}', which this step does not"
        );
        let mut then_rule = json!({
            "properties": {
                "reads": { "required": [input], "x-message": message },
            },
        });
        // An action whose inputs are all optional does not require `reads:`
        // itself, so its absence has to be refused here.
        if !contract.requires_reads()
            && let Some(object) = then_rule.as_object_mut()
        {
            object.insert("required".to_string(), json!(["reads"]));
            object.insert("x-message".to_string(), json!(message));
        }
        rules.push(json!({
            "if": {
                "properties": { "with": { "type": "object", "required": [field] } },
                "required": ["with"],
            },
            "then": then_rule,
        }));
    }
    for &(input, field) in contract.or_with_field {
        let has_read = json!({
            "required": ["reads"],
            "properties": { "reads": { "type": "object", "required": [input] } },
        });
        let has_with = json!({
            "required": ["with"],
            "properties": { "with": { "type": "object", "required": [field] } },
        });
        rules.push(json!({
            "not": {
                "allOf": [{ "not": has_read.clone() }, { "not": has_with.clone() }],
            },
            "x-message": format!(
                "'{action}' requires either 'reads.{input}' or 'with.{field}'"
            ),
        }));
        rules.push(json!({
            "not": {
                "allOf": [has_read, has_with],
            },
            "x-message": format!(
                "'{action}' cannot take both 'reads.{input}' and 'with.{field}'"
            ),
        }));
    }
    rules
}

/// The schema of a `reads:` map under `contract`: the inputs it requires and
/// accepts, one reference each or a list where the action takes a list, and
/// exactly one input of each group of alternatives.
fn reads_schema(contract: &ReadsContract) -> Value {
    let one =
        |accepts: &Accepts| json!({ "type": "string", "description": format!("Takes {accepts}.") });
    let mut properties = serde_json::Map::new();
    for input in contract.singles() {
        properties.insert(input.name.to_string(), one(&input.accepts));
    }
    for list in contract.lists {
        properties.insert(
            list.name.to_string(),
            json!({ "type": "array", "items": one(&list.accepts), "minItems": list.at_least }),
        );
    }
    let required: Vec<&str> = contract
        .required
        .iter()
        .map(|input| input.name)
        .chain(contract.lists.iter().map(|list| list.name))
        .collect();
    let alternatives: Vec<Value> = contract
        .exactly_one_of
        .iter()
        .map(|group| {
            let named = group
                .iter()
                .map(|input| format!("'{}'", input.name))
                .collect::<Vec<_>>()
                .join(", ");
            json!({
                "oneOf": group
                    .iter()
                    .map(|input| json!({ "required": [input.name] }))
                    .collect::<Vec<_>>(),
                "x-message": format!("'reads' must name exactly one of {named}"),
            })
        })
        .collect();
    let mut schema = json!({
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": false,
    });
    if !alternatives.is_empty()
        && let Value::Object(object) = &mut schema
    {
        object.insert("allOf".to_string(), Value::Array(alternatives));
    }
    schema
}

/// Let `schema`, and every value it holds, be an expression instead, as the
/// resolver leaves any value carrying one to run time: a single value, a
/// list, a map, or the whole block.
///
/// A rule that only refers to a definition is left as it is, since the
/// definition takes an expression itself. So is a condition: an expression
/// is not known to meet it. A description stays outside the alternatives,
/// so an editor shows it whichever one the value matches.
fn accept_expressions(schema: &mut Value) {
    within(schema);
    let Value::Object(object) = schema else {
        return;
    };
    let reference = object.contains_key("$ref")
        && object
            .keys()
            .all(|key| key == "$ref" || key == "description");
    if object.is_empty() || reference {
        return;
    }
    let mut rule = std::mem::take(object);
    if let Some(description) = rule.remove("description") {
        object.insert("description".to_string(), description);
    }
    object.insert(
        "anyOf".to_string(),
        json!([Value::Object(rule), { "$ref": "#/$defs/Expression" }]),
    );
}

/// Let every value `schema` holds be an expression. The rules `schema`
/// combines are about the same value, so they are reached but not changed.
fn within(schema: &mut Value) {
    let Value::Object(object) = schema else {
        return;
    };
    for (key, child) in object.iter_mut() {
        match (key.as_str(), child) {
            ("properties", Value::Object(properties)) => {
                properties.values_mut().for_each(accept_expressions);
            }
            ("items" | "additionalProperties", value) => accept_expressions(value),
            ("allOf" | "oneOf", Value::Array(rules)) => rules.iter_mut().for_each(within),
            ("then", rule) => within(rule),
            _ => {}
        }
    }
}

/// Make every plain text field accept any scalar: one with no rule on its
/// value beyond being a string.
fn as_text(schema: &mut Value) {
    match schema {
        Value::Object(object) => {
            let plain = object.get("type") == Some(&json!("string"))
                && !["enum", "const", "pattern"]
                    .iter()
                    .any(|keyword| object.contains_key(*keyword));
            if plain {
                object.insert("type".to_string(), json!(["string", "number", "boolean"]));
            }
            for child in object.values_mut() {
                as_text(child);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(as_text),
        _ => {}
    }
}

/// `backends:`: each entry names its provider, and the rest of it is the
/// provider's own configuration, read by the backend.
pub(crate) fn backends_schema(_: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "type": "object",
        "propertyNames": { "$ref": "#/$defs/Identifier" },
        "additionalProperties": {
            "type": "object",
            "properties": {
                "provider": {
                    "description": "The implementation the backend runs on.",
                    "type": "string",
                    "enum": rite_model::Provider::ALL
                        .iter()
                        .map(|provider| provider.as_str())
                        .collect::<Vec<_>>(),
                },
            },
            "required": ["provider"],
        },
    })
}

impl JsonSchema for RetrySpec {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "RetrySpec".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "oneOf": [
                { "const": "never", "description": "The step is never retried." },
                {
                    "type": "object",
                    "properties": {
                        "attempts": {
                            "description": "The total number of attempts allowed for the step.",
                            "type": "integer",
                            "minimum": 0,
                            "maximum": u32::MAX,
                        },
                    },
                    "required": ["attempts"],
                    "additionalProperties": false,
                },
            ],
            "x-message": "'retry' must be 'never' or a map with an 'attempts' field",
        })
    }
}

/// A whole number from 0 to `u32::MAX`, 4294967295, written as text, with
/// any leading zeros.
const U32_TEXT: &str = "^0*([0-9]{1,9}|[1-3][0-9]{9}|4[01][0-9]{8}|42[0-8][0-9]{7}\
    |429[0-3][0-9]{6}|4294[0-8][0-9]{5}|42949[0-5][0-9]{4}|429496[0-6][0-9]{3}\
    |4294967[01][0-9]{2}|42949672[0-8][0-9]|429496729[0-5])$";

impl JsonSchema for Material {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Material".into()
    }

    /// The fields a material takes depend on its `type:`. `quantity` takes a
    /// number written quoted as well, as the reader does.
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        let title = text("The name shown for this material in the script.");
        let description = text("A description of the material, shown in the script.");
        let of_type = |types: Value, fields: Value| {
            json!({
                "if": {
                    "properties": { "type": types },
                    "required": ["type"],
                },
                "then": { "properties": fields, "additionalProperties": false },
            })
        };
        let files: Vec<&str> = FileKind::ALL
            .iter()
            .filter(|kind| **kind != FileKind::WrappedKey)
            .map(|kind| kind.as_str())
            .collect();
        let path = text("The default file path, relative to the ceremony definition.");
        let names: Vec<&str> = MaterialType::names().collect();
        json_schema!({
            "type": "object",
            "properties": {
                "type": {
                    "description": "`physical` for an item brought to the ceremony, `backend_key` for \
                        a key a backend already holds, or the kind of file the material is: `bytes` \
                        for a file with no meaning of its own.",
                    "type": "string",
                    "enum": names,
                    "x-message": material_type_rule(),
                },
            },
            "required": ["type"],
            "allOf": [
                of_type(json!({ "enum": files }), json!({
                    "type": true,
                    "title": title,
                    "description": description,
                    "path": path,
                })),
                {
                    "if": {
                        "properties": { "type": { "const": "wrapped_key" } },
                        "required": ["type"],
                    },
                    "then": wrapped_key_fields(&title, &description, &path),
                },
                of_type(json!({ "const": "physical" }), json!({
                    "type": true,
                    "title": title,
                    "description": description,
                    "identifier": text(
                        "The default identifier, such as a serial number, label, or batch code."
                    ),
                    "quantity": {
                        "description": "The number of items listed in the checklist.",
                        "type": ["integer", "string"],
                        "pattern": U32_TEXT,
                        "minimum": 0,
                        "maximum": u32::MAX,
                        "x-message": format!(
                            "'quantity' must be a whole number from 0 to {}",
                            u32::MAX
                        ),
                    },
                })),
                {
                    "if": {
                        "properties": { "type": { "const": "backend_key" } },
                        "required": ["type"],
                    },
                    "then": backend_key_fields(&title, &description),
                },
            ],
        })
    }
}

/// A field of text.
fn text(description: &str) -> Value {
    json!({ "description": description, "type": "string" })
}

/// The fields of a `wrapped_key` material: a file's, and the scheme.
fn wrapped_key_fields(title: &Value, description: &Value, path: &Value) -> Value {
    json!({
        "properties": {
            "type": true,
            "title": title,
            "description": description,
            "path": path,
            "scheme": {
                "description": "The scheme that wrapped the key, as `wrap_key` \
                    names it. Rite checks the file against it as far as the \
                    bytes allow: a CMS container is read, and the output of any \
                    other scheme is checked for its length.",
                "type": "string",
                "enum": WrapScheme::ALL
                    .iter()
                    .map(|scheme| scheme.as_str())
                    .collect::<Vec<_>>(),
                "x-message": WRAPPED_KEY_SCHEME_RULE,
            },
        },
        "required": ["scheme"],
        "additionalProperties": false,
    })
}

/// The fields of a `backend_key` material.
fn backend_key_fields(title: &Value, description: &Value) -> Value {
    json!({
        "properties": {
            "type": true,
            "title": title,
            "description": description,
            "backend": text(
                "The backend that holds the key, by its name under `backends`."
            ),
            "id": text(
                "The reference the backend answers to, such as `piv:9d` for PIV \
                 slot 9D."
            ),
            "algorithm": {
                "description": "The algorithm the key must have, checked against \
                    the backend when the key is first read.",
                "type": "string",
                "enum": KeyAlgorithm::ALL
                    .iter()
                    .map(|algorithm| algorithm.as_str())
                    .collect::<Vec<_>>(),
            },
            "expect_key": {
                "description": "The key the backend must hold: `sha256:` and 64 \
                    hex digits for a key pair's public-key fingerprint, or \
                    `cmac-aes:` and 6 hex digits for an AES key's 3-byte check \
                    value. A check value detects a mistake, not a substitution. \
                    Here, a substitution is another AES key chosen to have the \
                    same check value. Optional: a template cannot know the value.",
                "type": "string",
                "pattern": KEY_IDENTITY,
                "x-message": EXPECT_KEY_MESSAGE,
            },
        },
        "required": ["backend", "id", "algorithm"],
        "additionalProperties": false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn repository(path: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(path)
    }

    /// The committed editor schema is the generated one. With
    /// `RITE_UPDATE_SCHEMA` set, the test writes it instead.
    #[test]
    fn the_committed_ceremony_schema_is_the_generated_one() {
        let mut generated = serde_json::to_string_pretty(&editor_schema()).unwrap();
        generated.push('\n');
        let path = repository("docs/schema/ceremony.schema.json");
        if std::env::var_os("RITE_UPDATE_SCHEMA").is_some() {
            std::fs::write(&path, generated).unwrap();
            return;
        }
        let committed = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(
            committed == generated,
            "docs/schema/ceremony.schema.json is not the generated schema; run \
             `RITE_UPDATE_SCHEMA=1 cargo test -p rite-resolver schema` and commit the result"
        );
    }

    /// Every map of declarations holds its keys to the ID form, so a map
    /// added later cannot leave out the attribute that says so.
    #[test]
    fn every_map_of_declarations_takes_ids_as_keys() {
        let schema = ceremony_schema();
        let steps = schema.pointer("/$defs/SectionBody/properties/steps");
        let properties = schema.get("properties").and_then(Value::as_object).unwrap();
        let maps: Vec<(&str, &Value)> = properties
            .iter()
            .map(|(name, field)| (name.as_str(), field))
            .chain(steps.map(|steps| ("steps", steps)))
            .filter(|(_, field)| field.get("additionalProperties").is_some())
            .collect();
        assert!(maps.len() >= 9, "{maps:?}");
        for (name, field) in maps {
            assert_eq!(
                field.get("propertyNames"),
                Some(&json!({ "$ref": "#/$defs/Identifier" })),
                "'{name}' does not hold its keys to the ID form"
            );
        }
    }

    /// Two actions' parameters that share a type share its definition, and
    /// none is named like one of the definition's own, so merging them loses
    /// nothing.
    #[test]
    fn the_actions_agree_on_every_definition_they_share() {
        let ceremony = ceremony_schema();
        let mut seen: HashMap<String, (ActionType, Value)> = HashMap::new();
        for &action in ActionType::ALL {
            let schema = rite_model::params::with_schema(action).to_value();
            let Some(Value::Object(definitions)) = schema.get("$defs") else {
                continue;
            };
            for (name, definition) in definitions {
                assert!(
                    ceremony.pointer(&format!("/$defs/{name}")).is_none(),
                    "{action} names a definition {name} the ceremony has"
                );
                if let Some((first, earlier)) = seen.get(name) {
                    assert_eq!(
                        earlier, definition,
                        "{name} differs in {first} and {action}"
                    );
                } else {
                    seen.insert(name.clone(), (action, definition.clone()));
                }
            }
        }
    }

    fn editor_validator() -> jsonschema::Validator {
        jsonschema::draft202012::new(editor_schema().as_value()).unwrap()
    }

    /// Every example passes the editor schema, read as an editor reads it:
    /// a plain YAML document, with no step's `with:` or `reads:` filled in.
    #[test]
    fn every_example_passes_the_editor_schema() {
        let validator = editor_validator();
        let mut examples = Vec::new();
        for directory in std::fs::read_dir(repository("examples")).unwrap() {
            let directory = directory.unwrap().path();
            if !directory.is_dir() {
                continue;
            }
            for file in std::fs::read_dir(&directory).unwrap() {
                let file = file.unwrap().path();
                if file.to_string_lossy().ends_with(".rite.yaml") {
                    examples.push(file);
                }
            }
        }
        assert!(examples.len() > 10, "{examples:?}");
        for example in examples {
            let yaml = std::fs::read_to_string(&example).unwrap();
            let options = marked_yaml::LoaderOptions::default().prevent_coercion(true);
            let node = marked_yaml::parse_yaml_with_options(0, &yaml, options).unwrap();
            let document = crate::lower::typed_json(&node);
            let errors: Vec<String> = validator
                .iter_errors(&document)
                .map(|e| format!("{} at {}", e, e.instance_path()))
                .collect();
            assert!(errors.is_empty(), "{}: {errors:#?}", example.display());
        }
    }

    /// In the editor schema, an expression stands for any value in `with:`,
    /// and a value that is neither breaks it.
    #[test]
    fn the_editor_schema_takes_an_expression_for_a_with_value() {
        let validator = editor_validator();
        let ceremony = |with: Value| {
            json!({
                "version": "0.3",
                "name": "Test",
                "roles": {},
                "backends": { "ssl": { "provider": "openssl" } },
                "sections": { "main": { "steps": { "gen": {
                    "action": "generate_key",
                    "backend": "ssl",
                    "with": with,
                } } } },
            })
        };
        assert!(validator.is_valid(&ceremony(json!({ "algorithm": "RSA-4096" }))));
        assert!(validator.is_valid(&ceremony(json!({ "algorithm": "${param.algorithm}" }))));
        assert!(!validator.is_valid(&ceremony(json!({ "algorithm": "RSA-9999" }))));
        assert!(!validator.is_valid(&ceremony(json!({ "algoritm": "RSA-4096" }))));
        // A list, a map, or the whole block may be one expression too.
        assert!(validator.is_valid(&ceremony(json!({
            "algorithm": "RSA-4096",
            "policy": { "usages": "${param.usages}" },
        }))));
        assert!(validator.is_valid(&ceremony(json!({
            "algorithm": "RSA-4096",
            "policy": "${param.policy}",
        }))));
        assert!(validator.is_valid(&ceremony(json!("${param.with}"))));
    }

    /// The schema stays within the keywords the engine knows, and compiles.
    #[test]
    fn the_ceremony_schema_compiles_within_the_keywords() {
        fn keywords(value: &Value, out: &mut Vec<String>) {
            match value {
                Value::Object(object) => {
                    for (key, child) in object {
                        out.push(key.clone());
                        // Property names are not keywords.
                        if matches!(key.as_str(), "properties" | "$defs")
                            && let Value::Object(named) = child
                        {
                            named.values().for_each(|v| keywords(v, out));
                        } else {
                            keywords(child, out);
                        }
                    }
                }
                Value::Array(items) => items.iter().for_each(|v| keywords(v, out)),
                _ => {}
            }
        }
        let schema = ceremony_schema();
        let mut found = Vec::new();
        keywords(&schema, &mut found);
        found.retain(|key| !rite_model::params::KEYWORDS.contains(&key.as_str()));
        found.sort();
        found.dedup();
        assert!(found.is_empty(), "outside the keywords: {found:?}");
        ceremony_check().unwrap();
    }

    /// Every field a definition writes has a description, and every
    /// description is plain text for ceremony authors: no Rust syntax, each
    /// paragraph on one line, ending in a full stop.
    #[test]
    fn every_field_is_described_for_authors() {
        fn texts(value: &Value, at: &str, wrong: &mut Vec<String>) {
            match value {
                Value::Object(object) => {
                    if let Some(Value::String(text)) = object.get("description") {
                        let plain = !text.contains("](")
                            && !text.contains("::")
                            && !text.replace("\n\n", "").contains('\n')
                            && text.ends_with('.');
                        if !plain {
                            wrong.push(format!("{at}: {text:?}"));
                        }
                    }
                    for (key, child) in object {
                        texts(child, &format!("{at}/{key}"), wrong);
                    }
                }
                Value::Array(items) => {
                    for (index, child) in items.iter().enumerate() {
                        texts(child, &format!("{at}/{index}"), wrong);
                    }
                }
                _ => {}
            }
        }
        // A map is a schema that says it is one; a rule over a map's fields,
        // or a condition on them, does not. `reads:` inputs are named by
        // the action's own description.
        fn fields(value: &Value, at: &str, wrong: &mut Vec<String>) {
            match value {
                Value::Object(object) => {
                    let map = object.get("type") == Some(&json!("object"))
                        || object.get("additionalProperties") == Some(&json!(false));
                    let named = object.get("properties").and_then(Value::as_object);
                    if map && !at.ends_with("/properties/reads") {
                        for (field, schema) in named.into_iter().flatten() {
                            if schema.is_object() && schema.get("description").is_none() {
                                wrong.push(format!("{at}/properties/{field} has no description"));
                            }
                        }
                    }
                    for (key, child) in object {
                        if key != "if" {
                            fields(child, &format!("{at}/{key}"), wrong);
                        }
                    }
                }
                Value::Array(items) => {
                    for (index, child) in items.iter().enumerate() {
                        fields(child, &format!("{at}/{index}"), wrong);
                    }
                }
                _ => {}
            }
        }
        let schema = editor_schema().to_value();
        let mut wrong = Vec::new();
        texts(&schema, "", &mut wrong);
        fields(&schema, "", &mut wrong);
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }
}
