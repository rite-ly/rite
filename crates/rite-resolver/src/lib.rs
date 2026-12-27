//! Ceremony resolver: parse YAML, validate, and produce IR.
//!
//! This crate transforms ceremony YAML into the [`rite_model::Ceremony`] IR
//! ready for execution. It owns the YAML schema (AST types), the lowering
//! pipeline, and the resolution pass.
//!
//! # Usage
//!
//! ```
//! use rite_resolver::resolve;
//!
//! let ceremony_yaml = r#"
//! version: "0.3"
//! name: "Example Ceremony"
//! roles: {}
//! sections: {}
//! "#;
//!
//! // Resolve from a string (no execution-time inputs).
//! let result = resolve(ceremony_yaml, None);
//! assert!(result.is_ok(), "ceremony should resolve: {:?}", result.errors);
//! ```
//!
//! For a file with rich, span-anchored diagnostics, use [`analyze`]; for a
//! ceremony plus its included files, use [`resolve_files`].

#![warn(missing_docs)]

mod certificates;
mod diagnostic;
mod document;
mod error;
mod lower;
mod resolve;
mod schema;
mod serde_utils;
mod sizes;

#[cfg(test)]
pub(crate) mod test_helpers;

pub use diagnostic::{
    Diagnostic, ReferenceContext, ReferenceEntry, ReferenceTarget, Severity, Span, SpanMap,
};
pub use document::{CEREMONY_SCHEMA, editor_schema};
pub use error::{ResolveError, ResolveResult, ResolveWarning};

use rite_model::MaterialSource;
use std::collections::HashMap;
use std::path::Path;

/// External inputs collected from CLI flags (`--param`, `--role`, `--material`)
/// and environment variables (`RITE_PARAM_*`, `RITE_ROLE_*`, `RITE_MATERIAL_*`).
///
/// These are merged with ceremony-level defaults during resolution.
#[derive(Debug, Clone, Default)]
pub struct CeremonyInputs {
    /// Parameter values keyed by parameter name.
    ///
    /// Values arrive as strings from CLI/env and are coerced to the declared
    /// type by the resolver.
    pub parameters: HashMap<String, serde_json::Value>,

    /// Role person assignments: `role_id` → person name.
    pub roles: HashMap<String, String>,

    /// Material sources keyed by material name.
    pub materials: HashMap<String, MaterialSource>,
}

impl CeremonyInputs {
    /// Returns `true` if no parameters, roles, or materials have been provided.
    pub fn is_empty(&self) -> bool {
        self.parameters.is_empty() && self.roles.is_empty() && self.materials.is_empty()
    }
}

/// Resolve `path:` values in digital materials against the ceremony file's directory,
/// confining them to that directory's subtree.
///
/// Called after `lower_ceremony` succeeds. Paths embedded in a ceremony file are
/// untrusted. This function rejects absolute paths and paths that climb above the
/// ceremony directory. It also rejects links that resolve outside that directory
/// and paths that resolve to something other than a regular file.
///
/// Operators can pass out-of-tree files with `--material name=@/path`. The CLI
/// resolves those paths relative to the current working directory, outside this
/// function.
///
/// Returns one [`ResolveError::UnsafeMaterialPath`] per rejected path; the caller surfaces
/// them alongside resolution errors.
fn resolve_material_paths(
    ceremony: &mut schema::Ceremony,
    ceremony_path: &Path,
) -> Vec<ResolveError> {
    let dir = ceremony_path.parent().unwrap_or_else(|| Path::new("."));
    let mut errors = Vec::new();
    for (name, material) in &mut ceremony.materials {
        if let schema::Material::File {
            path: Some(ref mut p),
            ..
        } = *material
        {
            let checked = rite_model::confine(dir, p)
                .and_then(|confined| rite_model::check_links(dir, &confined).map(|()| confined));
            match checked {
                Ok(confined) => *p = confined,
                Err(e) => errors.push(ResolveError::UnsafeMaterialPath {
                    material: rite_model::MaterialId::new(name.as_str()),
                    path: std::mem::take(p),
                    reason: e.to_string(),
                }),
            }
        }
    }
    errors
}

/// Confine material `path:` values, resolve the ceremony, and fold any path
/// errors into the result.
///
/// Shared by [`resolve_files`] and [`analyze`], which both own a lowered
/// ceremony and need its embedded paths confined before resolution. A non-empty
/// set of path errors fails the result, so `value` is cleared alongside.
fn resolve_with_material_paths(
    mut ceremony: schema::Ceremony,
    ceremony_path: &Path,
    inputs: Option<&CeremonyInputs>,
) -> ResolveResult<rite_model::Ceremony> {
    let path_errors = resolve_material_paths(&mut ceremony, ceremony_path);
    let mut result = resolve::resolve_ceremony(ceremony, inputs);
    if !path_errors.is_empty() {
        result.value = None;
        result.errors.extend(path_errors);
    }
    result
}

/// Add the errors found while reading the file to a resolution.
///
/// A file can deserialize and still be refused while it is read, a number the
/// transcript cannot record among them. `rite check` reports those; this
/// makes `rite run` refuse the same file rather than start it.
fn with_structural_errors<T>(
    mut result: ResolveResult<T>,
    diags: Vec<Diagnostic>,
) -> ResolveResult<T> {
    let errors: Vec<ResolveError> = diags
        .into_iter()
        .filter(|d| d.severity == Severity::Error)
        .map(lower::diagnostic_to_resolve_error)
        .collect();
    if !errors.is_empty() {
        result.value = None;
        result.errors.splice(0..0, errors);
    }
    result
}

/// Extract the first error diagnostic as a `ResolveError`, or return a generic parse failure.
fn first_resolve_error(diags: Vec<Diagnostic>) -> ResolveError {
    diags
        .into_iter()
        .find(|d| d.severity == Severity::Error)
        .map_or_else(
            || ResolveError::Yaml {
                message: "Failed to parse ceremony YAML".into(),
                location: None,
            },
            lower::diagnostic_to_resolve_error,
        )
}

/// Parse and resolve a ceremony from a YAML string.
///
/// This is the main entry point for resolution when no file paths are available.
pub fn resolve(
    ceremony_yaml: &str,
    inputs: Option<&CeremonyInputs>,
) -> ResolveResult<rite_model::Ceremony> {
    let (ceremony_opt, _span_map, diags) = lower::lower_ceremony(None, ceremony_yaml);

    let Some(ceremony) = ceremony_opt else {
        return ResolveResult::err(first_resolve_error(diags));
    };

    with_structural_errors(resolve::resolve_ceremony(ceremony, inputs), diags)
}

/// Parse and resolve a ceremony from a file path.
///
/// Like [`resolve`], but reads YAML from disk and resolves relative `path:`
/// values in digital materials against the ceremony file's directory.
pub fn resolve_files(
    ceremony_path: &Path,
    inputs: Option<&CeremonyInputs>,
) -> ResolveResult<rite_model::Ceremony> {
    let yaml = match std::fs::read_to_string(ceremony_path) {
        Ok(s) => s,
        Err(e) => {
            return ResolveResult::err(ResolveError::Io {
                path: ceremony_path.to_owned(),
                message: e.to_string(),
            });
        }
    };

    let (ceremony_opt, _span_map, diags) = lower::lower_ceremony(Some(ceremony_path), &yaml);

    let Some(ceremony) = ceremony_opt else {
        return ResolveResult::err(first_resolve_error(diags));
    };

    with_structural_errors(
        resolve_with_material_paths(ceremony, ceremony_path, inputs),
        diags,
    )
}

/// Parse and validate ceremony YAML that no path names.
///
/// Returns the resolved ceremony, span map, and diagnostics. It does not
/// check material paths, which need a directory: a definition named by a path
/// goes through [`analyze_text_with_spans`] instead.
pub fn analyze_str(yaml: &str) -> (Option<rite_model::Ceremony>, SpanMap, Vec<Diagnostic>) {
    analyze_text(None, yaml, |ceremony| {
        resolve::resolve_ceremony(ceremony, None)
    })
}

/// Parse and validate a ceremony file, returning both the resolved ceremony and diagnostics.
///
/// Returns `(Some(resolved), diags)` on success (diags may contain warnings).
/// Returns `(None, diags)` when errors prevent resolution.
///
/// Error diagnostics include `file:line:col: error: message` formatting for display.
pub fn analyze(
    ceremony_path: &Path,
    inputs: Option<&CeremonyInputs>,
) -> (Option<rite_model::Ceremony>, Vec<Diagnostic>) {
    let (resolved, _spans, diags) = analyze_with_spans(ceremony_path, inputs);
    (resolved, diags)
}

/// Parse and validate a ceremony file, keeping the span map.
///
/// Same as [`analyze`], for a caller that produces its own diagnostics after
/// resolution and needs somewhere in the source to point them at.
pub fn analyze_with_spans(
    ceremony_path: &Path,
    inputs: Option<&CeremonyInputs>,
) -> (Option<rite_model::Ceremony>, SpanMap, Vec<Diagnostic>) {
    let yaml = match std::fs::read_to_string(ceremony_path) {
        Ok(s) => s,
        Err(e) => {
            return (
                None,
                SpanMap::default(),
                vec![Diagnostic {
                    path: Some(ceremony_path.to_owned()),
                    span: None,
                    severity: Severity::Error,
                    message: format!("cannot read file: {e}"),
                }],
            );
        }
    };
    analyze_text_with_spans(ceremony_path, &yaml, inputs)
}

/// Same as [`analyze_with_spans`], for a definition whose text is not read
/// from `ceremony_path`, such as an editor's unsaved buffer.
///
/// `ceremony_path` still names the definition: diagnostics point at it, and
/// material paths resolve against its directory.
pub fn analyze_text_with_spans(
    ceremony_path: &Path,
    yaml: &str,
    inputs: Option<&CeremonyInputs>,
) -> (Option<rite_model::Ceremony>, SpanMap, Vec<Diagnostic>) {
    analyze_text(Some(ceremony_path), yaml, |ceremony| {
        resolve_with_material_paths(ceremony, ceremony_path, inputs)
    })
}

/// Lower `yaml`, resolve it with `resolve`, and gather every diagnostic.
fn analyze_text(
    path: Option<&Path>,
    yaml: &str,
    resolve: impl FnOnce(schema::Ceremony) -> ResolveResult<rite_model::Ceremony>,
) -> (Option<rite_model::Ceremony>, SpanMap, Vec<Diagnostic>) {
    let (ceremony_opt, span_map, mut diags) = lower::lower_ceremony(path, yaml);

    let Some(ceremony) = ceremony_opt else {
        return (None, span_map, diags);
    };
    let refused = has_errors(&diags);

    let result = resolve(ceremony);

    for e in &result.errors {
        diags.push(span_map.to_diagnostic(path, e));
    }
    for w in &result.warnings {
        diags.push(span_map.warning_to_diagnostic(path, w));
    }

    let resolved = result.into_result().ok().filter(|_| !refused);
    (resolved, span_map, diags)
}

/// Whether reading the definition found an error, which refuses it however
/// the rest resolves.
fn has_errors(diags: &[Diagnostic]) -> bool {
    diags.iter().any(|d| d.severity == Severity::Error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_helpers::span_text;
    use rite_model::{ParamId, RoleId};

    /// A definition given as text resolves its material paths against the
    /// directory of the path that names it, and the file at that path, which
    /// does not parse, is never read.
    #[test]
    fn text_resolves_material_paths_against_its_named_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("key.pem"), "key").expect("write material");
        let named = dir.path().join("saved.rite.yaml");
        std::fs::write(&named, "not: [a ceremony").expect("write the saved file");
        let yaml = r#"
version: "0.3"
name: "Test"
roles:
  operator: {}
materials:
  key:
    type: bytes
    path: key.pem
sections:
  s:
    role: ${role.operator}
    steps:
      check:
        action: confirm
"#;
        let (resolved, _, diags) = analyze_text_with_spans(&named, yaml, None);
        assert!(!has_errors(&diags), "{diags:?}");
        let resolved = resolved.expect("resolves");
        let material = resolved.materials.values().next().expect("one material");
        let rite_model::MaterialKind::File {
            source: Some(rite_model::MaterialSource::File { file }),
            ..
        } = &material.kind
        else {
            panic!("a file material: {material:?}");
        };
        assert_eq!(
            file.canonicalize().expect("material exists"),
            dir.path()
                .join("key.pem")
                .canonicalize()
                .expect("written above")
        );
    }

    #[test]
    fn rejects_material_path_escaping_ceremony_dir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ceremony_path = dir.path().join("c.rite.yaml");
        std::fs::write(
            &ceremony_path,
            r#"
version: "0.3"
name: "Test"
roles: {}
sections: {}
materials:
  leaked:
    type: bytes
    path: "../../../../etc/passwd"
"#,
        )
        .expect("write ceremony");

        let result = resolve_files(&ceremony_path, None);
        assert!(result.is_err());
        assert!(
            result
                .errors
                .iter()
                .any(|e| matches!(e, ResolveError::UnsafeMaterialPath { .. })),
            "expected UnsafeMaterialPath, got {:?}",
            result.errors
        );
    }

    /// An editor's buffer is refused like the file, and the error points at
    /// the material.
    #[test]
    fn text_rejects_material_path_escaping_its_dir_at_the_material() {
        let dir = tempfile::tempdir().expect("tempdir");
        let named = dir.path().join("c.rite.yaml");
        let yaml = r#"
version: "0.3"
name: "Test"
roles: {}
sections: {}
materials:
  leaked:
    type: bytes
    path: "../outside.txt"
"#;
        let (resolved, _, diags) = analyze_text_with_spans(&named, yaml, None);
        assert!(resolved.is_none());
        let error = diags
            .iter()
            .find(|d| d.message.contains("'leaked'"))
            .unwrap_or_else(|| panic!("an error on the material: {diags:?}"));
        assert_eq!(error.severity, Severity::Error);
        let span = error.span.expect("a position");
        assert_eq!(span_text(yaml, span), "leaked");
    }

    #[test]
    fn confines_relative_material_path_to_ceremony_dir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ceremony_path = dir.path().join("c.rite.yaml");
        std::fs::write(
            &ceremony_path,
            r#"
version: "0.3"
name: "Test"
roles: {}
sections: {}
materials:
  local:
    type: bytes
    path: "keys/root.pem"
"#,
        )
        .expect("write ceremony");

        let result = resolve_files(&ceremony_path, None);
        assert!(result.is_ok(), "Errors: {:?}", result.errors);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_a_material_link_outside_the_ceremony_directory() {
        let outside = tempfile::tempdir().expect("tempdir");
        let secret = outside.path().join("id_ed25519");
        std::fs::write(&secret, "secret").expect("write secret");
        let dir = tempfile::tempdir().expect("tempdir");
        std::os::unix::fs::symlink(&secret, dir.path().join("notes.txt")).expect("symlink");
        let ceremony_path = dir.path().join("c.rite.yaml");
        std::fs::write(
            &ceremony_path,
            r#"
version: "0.3"
name: "Test"
roles: {}
sections: {}
materials:
  notes:
    type: bytes
    path: "notes.txt"
"#,
        )
        .expect("write ceremony");

        let result = resolve_files(&ceremony_path, None);
        assert!(
            result.errors.iter().any(|e| matches!(
                e,
                ResolveError::UnsafeMaterialPath { reason, .. }
                    if reason.contains("symbolic link")
            )),
            "Errors: {:?}",
            result.errors
        );
    }

    #[test]
    fn resolve_minimal_ceremony() {
        let yaml = r#"
version: "0.3"
name: "Test Ceremony"
roles: {}
sections: {}
"#;
        let result = resolve(yaml, None);
        assert!(result.is_ok(), "Errors: {:?}", result.errors);

        let resolved = result.into_result().unwrap();
        assert_eq!(resolved.metadata.name, "Test Ceremony");
        assert!(resolved.execution_plan.is_empty());
    }

    #[test]
    fn resolve_with_roles_and_steps() {
        let yaml = r#"
version: "0.3"
name: "Test"
roles:
  admin:
    name: Administrator
sections:
  main:
    name: Main Section
    steps:
      step1:
        action: confirm
        role: "${role.admin}"
        with:
          message: "Ready?"
"#;
        let result = resolve(yaml, None);
        assert!(result.is_ok(), "Errors: {:?}", result.errors);

        let resolved = result.into_result().unwrap();
        assert_eq!(resolved.roles.len(), 1);
        assert_eq!(resolved.execution_plan.len(), 1);
        assert_eq!(
            resolved
                .execution_plan
                .first()
                .expect("should have first step")
                .role,
            Some(RoleId::new("admin"))
        );
    }

    #[test]
    fn resolve_with_input_parameters() {
        let ceremony = r#"
version: "0.3"
name: "Test"
roles: {}
sections:
  main:
    steps:
      step1:
        action: confirm
parameters:
  ceremony_name:
    type: string
"#;
        let inputs = CeremonyInputs {
            parameters: {
                let mut m = std::collections::HashMap::new();
                m.insert(
                    "ceremony_name".to_string(),
                    serde_json::json!("Production Ceremony"),
                );
                m
            },
            ..Default::default()
        };
        let result = resolve(ceremony, Some(&inputs));
        assert!(result.is_ok(), "Errors: {:?}", result.errors);

        let resolved = result.into_result().unwrap();
        let param = resolved
            .parameters
            .get(&ParamId::new("ceremony_name"))
            .unwrap();
        assert_eq!(param.value, serde_json::json!("Production Ceremony"));
    }

    #[test]
    fn fails_on_missing_required_parameter() {
        let ceremony = r#"
version: "0.3"
name: "Test"
roles: {}
sections: {}
parameters:
  required_param:
    type: string
"#;
        let inputs = CeremonyInputs::default();
        let result = resolve(ceremony, Some(&inputs));
        assert!(result.is_err());
        assert!(result.errors.iter().any(|e| matches!(
            e,
            ResolveError::RequiredParamMissing(id) if id.as_str() == "required_param"
        )));
    }

    #[test]
    fn allows_missing_required_parameter_without_inputs() {
        let ceremony = r#"
version: "0.3"
name: "Test"
roles: {}
sections: {}
parameters:
  required_param:
    type: string
"#;
        let result = resolve(ceremony, None);
        assert!(result.is_ok(), "Errors: {:?}", result.errors);
    }

    #[test]
    fn fails_on_unknown_role_reference() {
        let yaml = r#"
version: "0.3"
name: "Test"
roles: {}
sections:
  main:
    steps:
      step1:
        action: confirm
        role: "${role.nonexistent}"
"#;
        let result = resolve(yaml, None);
        assert!(result.is_err());
        assert!(result.errors.iter().any(|e| matches!(
            e,
            ResolveError::UnknownRole { role, .. } if role.as_str() == "nonexistent"
        )));
    }

    #[test]
    fn invalid_role_ref_diagnostic_spans_the_expression_not_the_step() {
        // When `role: "${xxxx}"` fails to parse as a valid role reference, the
        // diagnostic must underline "${xxxx}" — the expression that is wrong —
        // not the step key "my_step" where the reference happens to live.
        let yaml = r#"
version: "0.3"
name: "Test"
roles:
  alice: {}
sections:
  main:
    steps:
      my_step:
        action: confirm
        role: "${xxxx}"
"#;
        let (_, _, diags) = analyze_str(yaml);
        let diag = diags
            .iter()
            .find(|d| d.message.contains("Invalid reference '${xxxx}'"))
            .expect("should have an InvalidReferenceSyntax diagnostic");
        let span = diag.span.expect("diagnostic must have a span");

        // The span must cover "${xxxx}" (7 chars), not "my_step" or any other token.
        assert_eq!(
            span_text(yaml, span),
            "${xxxx}",
            "diagnostic should underline the bad expression, not the enclosing step key"
        );
    }

    #[test]
    fn a_reference_after_non_ascii_text_spans_the_expression() {
        // `é` is one column but two bytes.
        let yaml = r#"
version: "0.3"
name: "Test"
roles:
  alice: {}
sections:
  main:
    steps:
      my_step:
        action: confirm
        role: "${role.alice}"
        description: "Hélène signe pour ${role.alice}, é"
"#;
        let (_, span_map, _) = analyze_str(yaml);
        let spans: Vec<_> = span_map
            .references
            .iter()
            .filter(|e| e.value == "${role.alice}")
            .map(|e| span_text(yaml, e.span))
            .collect();
        assert_eq!(spans, ["${role.alice}", "${role.alice}"]);
    }

    #[test]
    fn a_quoted_value_after_a_non_ascii_comment_spans_its_text() {
        // The comment's `é` puts every later byte one past its character.
        let yaml = r#"
# Cérémonie de test
version: "0.3"
name: "Test"
roles:
  alice: {}
sections:
  main:
    steps:
      my_step:
        action: confirm
        role: "${role.ghost}"
"#;
        let (_, _, diags) = analyze_str(yaml);
        let span = diags
            .iter()
            .find(|d| d.message.contains("Unknown role"))
            .and_then(|d| d.span)
            .expect("an unknown role diagnostic with a span");
        assert_eq!(span_text(yaml, span), "${role.ghost}");
    }

    #[test]
    fn unknown_role_diagnostic_spans_the_full_expression() {
        // When `role: "${role.ghost}"` references a role that does not exist,
        // the diagnostic must underline the entire "${role.ghost}" expression.
        let yaml = r#"
version: "0.3"
name: "Test"
roles:
  alice: {}
sections:
  main:
    steps:
      my_step:
        action: confirm
        role: "${role.ghost}"
"#;
        let (_, _, diags) = analyze_str(yaml);
        let diag = diags
            .iter()
            .find(|d| d.message.contains("Unknown role") && d.message.contains("ghost"))
            .expect("should have an UnknownRole diagnostic");
        let span = diag.span.expect("diagnostic must have a span");

        // Must cover "${role.ghost}" (13 chars), not just "ghost".
        assert_eq!(
            span_text(yaml, span),
            "${role.ghost}",
            "diagnostic should underline the full expression including the ${{...}} delimiters"
        );
    }

    /// Each schema violation points at the entry it is about: the value that
    /// is wrong, the key that is unknown, or the `with:` key of a block
    /// missing a field.
    #[test]
    fn schema_diagnostics_point_at_the_field() {
        let yaml = r#"
version: "0.3"
name: "Test"
roles:
  alice: {}
sections:
  main:
    role: "${role.alice}"
    steps:
      bad_value:
        action: issue_certificate
        with:
          validity_days: ten
      bad_key:
        action: confirm
        with:
          message: "Ready"
          statment: "typo"
      bad_item:
        action: oral_readback
        with:
          value: abc
          format: nato_phonetik
      missing:
        action: check_value
        with:
          actual: "a"
      missing_block:
        action: enter_value
"#;
        let (_, _, diags) = analyze_str(yaml);
        let found: Vec<(String, String)> = diags
            .iter()
            .filter(|d| d.message.contains("'with") || d.message.contains("parameter"))
            .map(|d| {
                let span = d.span.expect("a schema diagnostic has a span");
                (span_text(yaml, span).to_string(), d.message.clone())
            })
            .collect();
        assert_eq!(
            found,
            [
                (
                    "ten".to_string(),
                    "Step 'bad_value': 'with.validity_days' must be an integer, found 'ten'"
                        .to_string()
                ),
                (
                    "statment".to_string(),
                    "Step 'bad_key': action 'confirm' has no 'statment' parameter. Accepted: \
                     message"
                        .to_string()
                ),
                (
                    "nato_phonetik".to_string(),
                    "Step 'bad_item': 'with.format' must be one of: nato_phonetic, hex, base32, \
                     nato, found 'nato_phonetik'"
                        .to_string()
                ),
                (
                    "with".to_string(),
                    "Step 'missing': action 'check_value' requires 'with.expected'".to_string()
                ),
                (
                    "missing_block".to_string(),
                    "Step 'missing_block': action 'enter_value' requires 'with.message'"
                        .to_string()
                ),
            ]
        );
    }

    /// A value still carrying an expression belongs to run time: nothing at
    /// or below it is reported. What is known now still is: a key, a count,
    /// the presence of a field.
    #[test]
    fn schema_violations_at_a_deferred_value_are_left_to_run_time() {
        let yaml = r#"
version: "0.3"
name: "Test"
roles:
  alice: {}
parameters:
  algo: { type: string }
  n: { type: integer }
  usages: { type: string }
sections:
  main:
    role: "${role.alice}"
    steps:
      algo:
        action: generate_key
        backend: soft
        with:
          algorithm: "${param.algo}"
          policy: "${param.usages}"
      count:
        action: issue_certificate
        backend: soft
        with:
          validity_days: "${param.n}"
      exact:
        action: enter_secret
        with:
          message: "PIN"
          length: "${param.n}"
          min_length: 4
      typo:
        action: generate_key
        backend: soft
        with:
          algorythm: "${param.algo}"
backends:
  soft: { provider: openssl }
"#;
        let (_, _, diags) = analyze_str(yaml);
        let schema: Vec<&str> = diags
            .iter()
            .map(|d| d.message.as_str())
            .filter(|m| m.contains("'with") || m.contains("parameter") || m.contains("exact"))
            .collect();
        assert_eq!(
            schema,
            [
                "Step 'exact': 'length' is exact, so 'min_length' and 'max_length' cannot be \
                 given beside it",
                "Step 'typo': action 'generate_key' has no 'algorythm' parameter. Accepted: \
                 algorithm, label, policy, slot",
            ],
            "{diags:#?}"
        );
    }

    /// Each mistake in a `with:` block is reported once, and none hides
    /// another: a rule over several values is checked beside the schema, a
    /// count is capped whatever the scheme, every spelling of YAML's null
    /// means null, and an expression that fails to parse is not also a value
    /// of the wrong type.
    #[test]
    fn each_with_mistake_is_reported_once_and_none_hides_another() {
        let yaml = r#"
version: "0.3"
name: "Test"
roles:
  alice: {}
parameters:
  s: { type: string }
sections:
  main:
    role: "${role.alice}"
    steps:
      both:
        action: enter_secret
        with:
          message: "PIN"
          mesage: "typo"
          min_length: 8
          max_length: 6
      capped:
        action: split_secret
        reads: { secret: "${param.s}" }
        with:
          scheme: "${param.s}"
          threshold: 2
          shares: 150
      empty:
        action: enter_value
        with:
          message:
      no_block:
        action: confirm
        with: Null
      no_reads:
        action: confirm
        reads: ~
      unclosed:
        action: issue_certificate
        with:
          validity_days: "${param.s"
"#;
        let (_, _, diags) = analyze_str(yaml);
        let messages: Vec<&str> = diags
            .iter()
            .map(|d| d.message.as_str())
            .filter(|m| m.starts_with("Step '"))
            .collect();
        assert_eq!(
            messages
                .iter()
                .filter(|m| !m.starts_with("Step 'unclosed'") && !m.starts_with("Step 'capped'"))
                .copied()
                .collect::<Vec<_>>(),
            [
                "Step 'both': action 'enter_secret' has no 'mesage' parameter. Accepted: \
                 format, length, max_length, message, min_length",
                "Step 'both': action 'enter_secret': 'min_length' is above 'max_length', so \
                 no value fits",
                "Step 'empty': 'with.message' must be a string, found null",
            ],
            "{diags:#?}"
        );
        assert!(
            messages.contains(&"Step 'capped': 'with.shares' must be at most 100, found 150"),
            "{diags:#?}"
        );
        let unclosed: Vec<&&str> = messages
            .iter()
            .filter(|m| m.starts_with("Step 'unclosed'"))
            .collect();
        assert!(
            unclosed.iter().all(|m| !m.contains("must be an integer")),
            "{unclosed:#?}"
        );
    }

    /// A file `rite check` refuses while reading it is refused by `resolve`
    /// too, so `rite run` never starts it.
    #[test]
    fn resolve_refuses_what_reading_the_file_refuses() {
        let yaml = r#"
version: "0.3"
name: "Test"
roles:
  alice: {}
sections:
  main:
    role: "${role.alice}"
    steps:
      read:
        action: oral_readback
        with:
          value: "ABCD"
          characters: 2.0
"#;
        let result = resolve(yaml, None);
        assert!(result.value.is_none());
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.to_string().contains("2.0 is not an integer")),
            "{:?}",
            result.errors
        );
    }

    /// What reading the definition refuses keeps its place for a caller of
    /// `resolve`, and stops `analyze` from handing back a ceremony.
    #[test]
    fn a_refused_definition_does_not_resolve() {
        let yaml = r#"
version: "0.3"
name: "Test"
roles: {}
stray: 1
sections: {}
"#;
        let result = resolve(yaml, None);
        let messages: Vec<String> = result.errors.iter().map(ToString::to_string).collect();
        assert_eq!(
            messages,
            [
                "line 5, column 1: the ceremony has no 'stray' field. Accepted: acts, after, \
              backends, credentials, description, materials, name, output, parameters, prerequisites, roles, \
              sections, version"
            ]
        );
        let (resolved, _, _) = analyze_str(yaml);
        assert!(resolved.is_none());
    }

    /// A value the schema refuses, even one the reader cannot read, leaves
    /// the rest of the definition to resolve, so its errors are reported
    /// with the schema's and none follows from the refusal.
    #[test]
    fn the_rest_resolves_beside_what_the_schema_refuses() {
        let errors = |steps: &str| {
            let yaml = format!(
                "version: \"0.3\"\nname: Test\nroles: {{}}\n\
                 backends: {{ ssl: {{ provider: openssl }} }}\n\
                 sections:\n  main:\n    steps:\n{steps}"
            );
            let (_, _, diags) = analyze_str(&yaml);
            diags
                .into_iter()
                .filter(|d| d.severity == Severity::Error)
                .map(|d| d.message)
                .collect::<Vec<_>>()
        };
        let ghost = "      ghost:\n        action: export_public\n        backend: ssl\n        \
                     reads: ${artifact.nothing}\n";
        let never_produced = "Artifact 'nothing' is used in step 'ghost' but is never produced";

        // A retry the reader cannot read, and a step without the backend it
        // needs that creates an artifact a later step reads.
        let yaml = format!(
            "      gen:\n        action: generate_key\n        creates: key\n        \
             with: {{ algorithm: RSA-4096 }}\n        retry: nevr\n      \
             export:\n        action: export_public\n        backend: ssl\n        \
             reads: ${{artifact.key}}\n{ghost}"
        );
        assert_eq!(
            errors(&yaml),
            [
                "step 'gen': action 'generate_key' requires a backend; add a 'backend:' field",
                "step 'gen': 'retry' must be 'never' or a map with an 'attempts' field, found 'nevr'",
                never_produced,
            ]
        );

        // A step without the action the reader requires.
        let yaml = format!("      first:\n        action: confrim\n{ghost}");
        let found = errors(&yaml);
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(found.last().map(String::as_str), Some(never_produced));
    }

    #[test]
    fn missing_action_diagnostic_spans_step_id_with_full_length() {
        // The diagnostic that the step has no 'action' must point at the step
        // key ("my_step") with its full length, so editors can underline the
        // identifier rather than showing a zero-width squiggly.
        let yaml = r#"
version: "0.3"
name: "Test"
roles: {}
sections:
  main:
    steps:
      my_step:
        description: "hello"
"#;
        let (_, _, diags) = analyze_str(yaml);
        let diag = diags
            .iter()
            .find(|d| d.message == "step 'my_step' requires 'action'")
            .expect("should have a missing-action diagnostic");
        let span = diag.span.expect("diagnostic must have a span");

        // Must cover "my_step" — the step ID key — not "description" or empty.
        assert_eq!(
            span_text(yaml, span),
            "my_step",
            "missing-action diagnostic should underline the step key with its full length"
        );
    }

    #[test]
    fn missing_required_backend_diagnostic_spans_step_id() {
        let yaml = r#"
version: "0.3"
name: "Test"
roles: {}
sections:
  main:
    steps:
      gen:
        action: generate_key
"#;
        let (_, _, diags) = analyze_str(yaml);
        let diag = diags
            .iter()
            .find(|d| d.message.contains("requires a backend"))
            .expect("should have a missing-backend diagnostic");
        let span = diag.span.expect("diagnostic must have a span");
        assert_eq!(span_text(yaml, span), "gen");
    }

    #[test]
    fn artifact_reference_type_mismatch_diagnostic_spans_the_expression() {
        // Artifact-typed `reads:` field given a role-typed expression. The
        // generic value-span lookup must find the entry pushed by the
        // `reads:` walk and underline the expression — not the step key.
        let yaml = r#"
version: "0.3"
name: "Test"
roles:
  alice: {}
sections:
  main:
    steps:
      my_step:
        action: confirm
        reads: "${role.alice}"
"#;
        let (_, _, diags) = analyze_str(yaml);
        let diag = diags
            .iter()
            .find(|d| d.message.contains("Reference type mismatch"))
            .expect("should have a ReferenceTypeMismatch diagnostic");
        let span = diag.span.expect("diagnostic must have a span");
        assert_eq!(span_text(yaml, span), "${role.alice}");
    }

    // ── span_for_error dispatch coverage ──────────────────────────────────────
    //
    // These tests exercise `SpanMap::to_diagnostic` directly so each `ResolveError`
    // variant can be span-checked without having to construct YAML that triggers
    // the variant through resolution. Add a row here whenever a new variant lands.
    //
    // TODO: collapse into a `&[SpanCase { name, make_err, expected }]` table once
    // the variant count grows; pair with the exhaustiveness sentinel in
    // `diagnostic.rs::span_for_error` so missing rows fail fast.

    use crate::diagnostic::{Severity, SpanMap};
    use rite_model::{ActId, ArtifactId, MaterialId, OutputId, SectionId, StepId};

    fn span_map_for(yaml: &str) -> SpanMap {
        let (_, span_map, _) = analyze_str(yaml);
        span_map
    }

    fn dispatch_span_text(yaml: &str, span_map: &SpanMap, err: &ResolveError) -> String {
        let diag = span_map.to_diagnostic(None, err);
        assert_eq!(diag.severity, Severity::Error);
        let span = diag
            .span
            .unwrap_or_else(|| panic!("dispatch returned no span for {err:?}"));
        span_text(yaml, span).to_string()
    }

    fn dispatch_warning_span_text(
        yaml: &str,
        span_map: &SpanMap,
        warning: &ResolveWarning,
    ) -> String {
        let diag = span_map.warning_to_diagnostic(None, warning);
        assert_eq!(diag.severity, Severity::Warning);
        let span = diag
            .span
            .unwrap_or_else(|| panic!("dispatch returned no span for {warning:?}"));
        span_text(yaml, span).to_string()
    }

    const DISPATCH_YAML: &str = r#"
version: "0.3"
name: "Test"
roles:
  alice: {}
acts:
  - id: setup
    name: Setup
sections:
  main:
    act: setup
    steps:
      my_step:
        action: confirm
        creates: my_artifact
parameters:
  my_param:
    type: string
materials:
  my_material:
    type: bytes
backends:
  ssl:
    provider: openssl
output:
  signed_cert:
    type: artifact
"#;

    #[test]
    fn dispatch_duplicate_role_spans_role_id() {
        let span_map = span_map_for(DISPATCH_YAML);
        let text = dispatch_span_text(
            DISPATCH_YAML,
            &span_map,
            &ResolveError::DuplicateRole(RoleId::new("alice")),
        );
        assert_eq!(text, "alice");
    }

    #[test]
    fn dispatch_duplicate_step_spans_step_id() {
        let span_map = span_map_for(DISPATCH_YAML);
        let text = dispatch_span_text(
            DISPATCH_YAML,
            &span_map,
            &ResolveError::DuplicateStep(StepId::new("my_step")),
        );
        assert_eq!(text, "my_step");
    }

    #[test]
    fn dispatch_duplicate_section_spans_section_id() {
        let span_map = span_map_for(DISPATCH_YAML);
        let text = dispatch_span_text(
            DISPATCH_YAML,
            &span_map,
            &ResolveError::DuplicateSection(SectionId::new("main")),
        );
        assert_eq!(text, "main");
    }

    #[test]
    fn dispatch_duplicate_param_spans_param_id() {
        let span_map = span_map_for(DISPATCH_YAML);
        let text = dispatch_span_text(
            DISPATCH_YAML,
            &span_map,
            &ResolveError::DuplicateParam(ParamId::new("my_param")),
        );
        assert_eq!(text, "my_param");
    }

    #[test]
    fn dispatch_duplicate_material_spans_material_id() {
        let span_map = span_map_for(DISPATCH_YAML);
        let text = dispatch_span_text(
            DISPATCH_YAML,
            &span_map,
            &ResolveError::DuplicateMaterial(MaterialId::new("my_material")),
        );
        assert_eq!(text, "my_material");
    }

    #[test]
    fn dispatch_duplicate_act_spans_act_id() {
        let span_map = span_map_for(DISPATCH_YAML);
        let text = dispatch_span_text(
            DISPATCH_YAML,
            &span_map,
            &ResolveError::DuplicateAct(ActId::new("setup")),
        );
        // Acts use node_to_span (the mapping node), not the id scalar — span has
        // no length, so span_text returns "" but the diagnostic still has a span.
        assert!(text.is_empty());
    }

    #[test]
    fn dispatch_required_param_missing_spans_param_declaration() {
        let span_map = span_map_for(DISPATCH_YAML);
        let text = dispatch_span_text(
            DISPATCH_YAML,
            &span_map,
            &ResolveError::RequiredParamMissing(ParamId::new("my_param")),
        );
        assert_eq!(text, "my_param");
    }

    #[test]
    fn dispatch_param_type_mismatch_spans_param_declaration() {
        let span_map = span_map_for(DISPATCH_YAML);
        let text = dispatch_span_text(
            DISPATCH_YAML,
            &span_map,
            &ResolveError::ParamTypeMismatch {
                param: ParamId::new("my_param"),
                expected: rite_model::ParameterType::Integer,
                got: "string".to_string(),
            },
        );
        assert_eq!(text, "my_param");
    }

    #[test]
    fn dispatch_param_out_of_range_spans_param_declaration() {
        let span_map = span_map_for(DISPATCH_YAML);
        let text = dispatch_span_text(
            DISPATCH_YAML,
            &span_map,
            &ResolveError::ParamOutOfRange {
                param: ParamId::new("my_param"),
                value: "12345678901234567890".to_string(),
            },
        );
        assert_eq!(text, "my_param");
    }

    #[test]
    fn dispatch_required_material_missing_spans_material_declaration() {
        let span_map = span_map_for(DISPATCH_YAML);
        let text = dispatch_span_text(
            DISPATCH_YAML,
            &span_map,
            &ResolveError::RequiredMaterialMissing(MaterialId::new("my_material")),
        );
        assert_eq!(text, "my_material");
    }

    #[test]
    fn dispatch_duplicate_output_spans_output_id() {
        let span_map = span_map_for(DISPATCH_YAML);
        let text = dispatch_span_text(
            DISPATCH_YAML,
            &span_map,
            &ResolveError::DuplicateOutput(OutputId::new("signed_cert")),
        );
        assert_eq!(text, "signed_cert");
    }

    #[test]
    fn dispatch_unsafe_output_id_spans_output_declaration() {
        let span_map = span_map_for(DISPATCH_YAML);
        let text = dispatch_span_text(
            DISPATCH_YAML,
            &span_map,
            &ResolveError::UnsafeOutputId {
                id: OutputId::new("signed_cert"),
                reason: "name must not contain a path separator ('/' or '\\')".to_string(),
            },
        );
        assert_eq!(text, "signed_cert");
    }

    #[test]
    fn dispatch_unused_output_warning_spans_output_declaration() {
        let span_map = span_map_for(DISPATCH_YAML);
        let text = dispatch_warning_span_text(
            DISPATCH_YAML,
            &span_map,
            &ResolveWarning::UnusedOutput(OutputId::new("signed_cert")),
        );
        assert_eq!(text, "signed_cert");
    }

    #[test]
    fn dispatch_artifact_not_output_warning_spans_creates_value() {
        let span_map = span_map_for(DISPATCH_YAML);
        let text = dispatch_warning_span_text(
            DISPATCH_YAML,
            &span_map,
            &ResolveWarning::ArtifactNotOutput(ArtifactId::new("my_artifact")),
        );
        assert_eq!(text, "my_artifact");
    }

    /// A reference whose namespace does not exist is a diagnostic, not a silent
    /// drop that keeps the value as literal text and reports the ceremony valid.
    /// Every field that takes one is covered here.
    mod unknown_namespaces {
        use super::*;

        /// Build a ceremony with `body` spliced into the one step that needs it.
        fn ceremony_with(step_fields: &str) -> String {
            format!(
                r#"
version: "0.3"
name: "Test"
roles:
  op:
    name: "Operator"
parameters:
  outdir:
    type: string
    default: "out"
materials:
  manifest:
    type: bytes
acts:
  - id: setup
    name: "Setup"
sections:
  main:
    act: setup
    steps:
      gen:
        action: generate_key
        backend: openssl
        creates: k
        with:
          algorithm: ECDSA-P256
      target:
{step_fields}
backends:
  openssl:
    provider: openssl
"#
            )
        }

        /// Resolve `step_fields` and return the field and rendered message of
        /// the single diagnostic it produces about a reference, or panic naming
        /// what came back instead.
        fn only_reference_error(step_fields: &str) -> (String, String) {
            let yaml = ceremony_with(step_fields);
            let result = resolve(&yaml, None);
            let found: Vec<_> = result
                .errors
                .iter()
                .filter_map(|e| match e {
                    ResolveError::InvalidReferenceSyntax { field, .. }
                    | ResolveError::ExpectedReference { field, .. }
                    | ResolveError::ReadsInputNotAString { field, .. } => {
                        Some((field.clone(), e.to_string()))
                    }
                    ResolveError::ReadsNotAReferenceOrMap { .. } => {
                        Some(("reads".to_string(), e.to_string()))
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(
                found.len(),
                1,
                "expected one reference error, got {:?}",
                result.errors
            );
            found.into_iter().next().expect("one error")
        }

        #[test]
        fn a_named_input_is_reported_rather_than_dropped() {
            let (field, reason) = only_reference_error(
                r#"        action: sign_data
        backend: openssl
        creates: sig
        reads:
          key: "${artifact.k}"
          data: "${nonsense.whatever}""#,
            );
            assert_eq!(field, "reads.data");
            assert!(reason.contains("unknown namespace 'nonsense'"), "{reason}");
        }

        #[test]
        fn a_single_input_is_reported() {
            let (field, reason) = only_reference_error(
                r#"        action: export_public
        creates: pub
        reads: "${nonsense.k}""#,
            );
            assert_eq!(field, "reads");
            assert!(reason.contains("unknown namespace 'nonsense'"), "{reason}");
        }

        #[test]
        fn a_with_value_is_reported_rather_than_kept_as_text() {
            let (field, reason) = only_reference_error(
                r#"        action: confirm
        with:
          message: "write to ${paramm.outdir}""#,
            );
            assert_eq!(field, "with.message");
            assert!(reason.contains("unknown namespace 'paramm'"), "{reason}");
        }

        #[test]
        fn a_description_is_reported() {
            let (field, reason) = only_reference_error(
                r#"        action: confirm
        description: "check ${material.manifest} first"
        with:
          message: "ok?""#,
            );
            assert_eq!(field, "description");
            assert!(reason.contains("no 'material' namespace"), "{reason}");
        }

        /// `creates` takes a bare ID, so an expression there is refused
        /// as one, and never becomes a filename.
        #[test]
        fn a_creates_value_is_reported_rather_than_becoming_a_filename() {
            let yaml = ceremony_with(
                r#"        action: generate_key
        backend: openssl
        creates: "${artifac.other}"
        with:
          algorithm: ECDSA-P256"#,
            );
            let result = resolve(&yaml, None);
            let messages: Vec<String> = result.errors.iter().map(ToString::to_string).collect();
            let [message] = messages.as_slice() else {
                panic!("{messages:?}");
            };
            assert!(message.contains("found '${artifac.other}'"), "{message}");
        }

        #[test]
        fn a_non_string_input_is_reported() {
            let (field, reason) = only_reference_error(
                r#"        action: sign_data
        backend: openssl
        creates: sig
        reads:
          key: "${artifact.k}"
          data: 5"#,
            );
            assert_eq!(field, "reads.data");
            assert!(reason.contains("found integer"), "{reason}");
        }

        #[test]
        fn a_pipeline_is_refused_where_one_reference_belongs() {
            let (field, reason) = only_reference_error(
                r#"        action: sign_data
        backend: openssl
        creates: sig
        reads:
          key: "${artifact.k}"
          data: "${artifact.k | sha256}""#,
            );
            assert_eq!(field, "reads.data");
            assert!(reason.contains("Expected a single reference"), "{reason}");
        }

        #[test]
        fn a_valid_ceremony_still_resolves() {
            let yaml = ceremony_with(
                r#"        action: confirm
        role: "${role.op}"
        description: "hash is ${artifact.k | sha256 | hex}"
        with:
          message: "write to ${param.outdir}, reading ${artifact.manifest}""#,
            );
            let result = resolve(&yaml, None);
            assert!(!result.is_err(), "unexpected errors: {:?}", result.errors);
        }

        #[test]
        fn the_diagnostic_underlines_the_occurrence_inside_a_longer_value() {
            let yaml = ceremony_with(
                r#"        action: confirm
        with:
          message: "write to ${paramm.outdir} now""#,
            );
            let (_, _, diags) = analyze_str(&yaml);
            let diag = diags
                .iter()
                .find(|d| d.message.contains("Invalid reference"))
                .expect("should have a reference diagnostic");
            let span = diag.span.expect("diagnostic must have a span");
            assert_eq!(span_text(&yaml, span), "${paramm.outdir}");
        }
    }

    /// A key a backend already holds, declared as a material.
    mod held_keys {
        use super::*;
        use rite_model::{KeyAlgorithm, MaterialKind};

        /// A ceremony signing with `signing_key`, a key on `token`. `material`
        /// replaces the key's declaration and `step` the signing step's
        /// `backend:` line.
        fn ceremony(material: &str, step_backend: &str) -> String {
            format!(
                r#"
version: "0.3"
name: "Held key"
roles: {{}}
backends:
  token:
    provider: mock
  software:
    provider: openssl
materials:
  signing_key:
{material}
  manifest:
    type: bytes
    path: "manifest.txt"
sections:
  main:
    steps:
      sign:
        action: sign_data
{step_backend}
        reads:
          key: "${{artifact.signing_key}}"
          data: "${{artifact.manifest}}"
        creates: signature
"#
            )
        }

        const DECLARED: &str = r#"    type: backend_key
    backend: token
    id: "piv:9c"
    algorithm: ECDSA-P256"#;

        fn messages(yaml: &str) -> Vec<String> {
            resolve(yaml, None)
                .errors
                .iter()
                .map(ToString::to_string)
                .collect()
        }

        /// `yaml` with `from` replaced by `to`, which must be in it: a
        /// replacement that matches nothing would let a test pass vacuously.
        fn replaced(yaml: &str, from: &str, to: &str) -> String {
            assert!(yaml.contains(from), "{from:?} is not in the ceremony");
            yaml.replace(from, to)
        }

        /// The ceremony with `signing_key` on a YubiKey, and the signing
        /// step on `step_backend`.
        fn on_card(material: &str, step_backend: &str) -> String {
            replaced(
                &ceremony(material, &format!("        backend: {step_backend}")),
                "    provider: mock",
                "    provider: yubikey",
            )
        }

        /// `yaml` with an `authenticate` step on `backend` just before
        /// `step`, reading `{backend}_pin`, a user credential of `backend`
        /// declared once.
        fn pin_before(yaml: &str, step: &str, backend: &str) -> String {
            let credential = format!("  {backend}_pin:\n");
            let entry = format!(
                "{credential}    backend: {backend}\n    grants: [use_keys]\n    source: entered\n"
            );
            let declared = if yaml.contains(&credential) {
                yaml.to_string()
            } else if yaml.contains("\ncredentials:\n") {
                replaced(
                    yaml,
                    "\ncredentials:\n",
                    &format!("\ncredentials:\n{entry}"),
                )
            } else {
                replaced(
                    yaml,
                    "materials:\n",
                    &format!("credentials:\n{entry}materials:\n"),
                )
            };
            replaced(
                &declared,
                &format!("      {step}:\n"),
                &format!(
                    "      unlock_{step}:\n        action: authenticate\n        backend: \
                     {backend}\n        reads:\n          credential: \
                     \"${{credential.{backend}_pin}}\"\n      {step}:\n"
                ),
            )
        }

        /// The warnings of a resolution about PIN steps, whether or not it succeeded.
        fn pin_warnings_of(result: &ResolveResult<rite_model::Ceremony>) -> Vec<String> {
            result
                .warnings
                .iter()
                .map(ToString::to_string)
                .filter(|w| w.contains("'authenticate'"))
                .collect()
        }

        /// The warnings of `yaml` about PIN steps; it must resolve.
        fn pin_warnings(yaml: &str) -> Vec<String> {
            let result = resolve(yaml, None);
            assert!(!result.is_err(), "unexpected errors: {:?}", result.errors);
            pin_warnings_of(&result)
        }

        /// The one PIN warning of `yaml`.
        fn only_pin_warning(yaml: &str) -> String {
            let found = pin_warnings(yaml);
            let [warning] = found.as_slice() else {
                panic!("expected one PIN warning: {found:?}");
            };
            warning.clone()
        }

        /// A card refuses its key until the PIN is entered, so using one
        /// with no `authenticate` before it is worth a word, but not an error.
        #[test]
        fn a_card_key_used_before_any_pin_step_is_warned() {
            let yaml = on_card(DECLARED, "token");
            let warning = only_pin_warning(&yaml);
            assert!(
                warning.contains("no earlier 'authenticate'")
                    && warning.contains("'signing_key'")
                    && warning.contains("'token'"),
                "{warning}"
            );
            assert_eq!(
                pin_warnings(&pin_before(&yaml, "sign", "token")),
                Vec::<String>::new()
            );

            // A software key needs no PIN, and nor does slot 9E by default.
            let software = ceremony(DECLARED, "        backend: token");
            assert_eq!(pin_warnings(&software), Vec::<String>::new());
            let in_9e = replaced(&yaml, "id: \"piv:9c\"", "id: \"piv:9e\"");
            assert_eq!(pin_warnings(&in_9e), Vec::<String>::new());
        }

        /// Slot 9C clears the PIN after each use by default, so a second
        /// use after one PIN step is worth a word; a PIN step between the
        /// two silences it.
        #[test]
        fn a_slot_9c_key_used_twice_after_one_pin_step_is_warned() {
            let twice = pin_before(&on_card(DECLARED, "token"), "sign", "token")
                + r#"      sign_again:
        action: sign_data
        backend: token
        reads:
          key: "${artifact.signing_key}"
          data: "${artifact.manifest}"
        creates: second_signature
"#;
            let warning = only_pin_warning(&twice);
            assert!(
                warning.contains("'sign_again'") && warning.contains("slot 9C"),
                "{warning}"
            );
            assert_eq!(
                pin_warnings(&pin_before(&twice, "sign_again", "token")),
                Vec::<String>::new()
            );

            // The slot named without its prefix is the same slot.
            let bare = replaced(&twice, "id: \"piv:9c\"", "id: \"9c\"");
            assert!(only_pin_warning(&bare).contains("'sign_again'"));
            // Another slot keeps the PIN, under the default policy.
            let in_9d = replaced(&twice, "id: \"piv:9c\"", "id: \"piv:9d\"");
            assert_eq!(pin_warnings(&in_9d), Vec::<String>::new());
        }

        /// An `attest_key` step reading `signing_key` on `backend`.
        fn attest_step(name: &str, backend: &str) -> String {
            format!(
                "      {name}:\n        action: attest_key\n        backend: {backend}\n        \
                 reads:\n          key: \"${{artifact.signing_key}}\"\n        creates: \
                 {name}_attestation\n"
            )
        }

        /// Attesting names the key without using it: no PIN before it, and
        /// none spent by it before a slot 9C signature.
        #[test]
        fn attesting_a_card_key_needs_no_pin_and_spends_none() {
            let signed = pin_before(&on_card(DECLARED, "token"), "sign", "token");
            let yaml = replaced(
                &signed,
                "      unlock_sign:\n",
                &format!("{}      unlock_sign:\n", attest_step("attest", "token")),
            );
            let yaml = replaced(
                &yaml,
                "      sign:\n",
                &format!("{}      sign:\n", attest_step("attest_again", "token")),
            );
            assert_eq!(pin_warnings(&yaml), Vec::<String>::new());
        }

        /// The device holding the key attests it, and only a device that
        /// attests.
        #[test]
        fn refuses_attesting_on_another_backend_or_one_that_cannot() {
            let elsewhere =
                ceremony(DECLARED, "        backend: token") + &attest_step("attest", "software");
            let found = messages(&elsewhere);
            assert!(
                found.iter().any(|m| m.starts_with(
                    "Step 'attest' reads 'signing_key', which belongs to backend 'token'"
                )),
                "{found:?}"
            );
            assert!(
                found.iter().any(|m| m
                    == "Step 'attest' runs attest_key on backend 'software', and provider \
                        'openssl' cannot attest its keys"),
                "{found:?}"
            );

            let piv = replaced(
                &(ceremony(DECLARED, "        backend: token") + &attest_step("attest", "token")),
                "    provider: mock",
                "    provider: piv",
            );
            assert!(
                messages(&piv)
                    .iter()
                    .any(|m| m.contains("provider 'piv' cannot attest its keys")),
                "{:?}",
                messages(&piv)
            );
            let mock =
                ceremony(DECLARED, "        backend: token") + &attest_step("attest", "token");
            assert_eq!(messages(&mock), Vec::<String>::new());
        }

        /// A key is deleted only on a provider that can delete one. A dry run
        /// swaps in the mock, which can, so the rehearsal would pass a step
        /// the device refuses.
        #[test]
        fn refuses_deleting_on_a_provider_that_cannot() {
            let yaml = ceremony(DECLARED, "        backend: token")
                + "      retire:\n        action: delete_key\n        backend: token\n        \
                   reads: \"${artifact.signing_key}\"\n";
            assert_eq!(messages(&yaml), Vec::<String>::new());

            for provider in ["piv", "yubikey"] {
                let on_card = replaced(
                    &yaml,
                    "    provider: mock",
                    &format!("    provider: {provider}"),
                );
                assert!(
                    messages(&on_card).contains(&format!(
                        "Step 'retire' asks backend 'token' to delete a key, and provider \
                         '{provider}' cannot delete keys"
                    )),
                    "{:?}",
                    messages(&on_card)
                );
            }
        }

        /// A key is imported only on a provider that can import one, for the
        /// same reason.
        #[test]
        fn refuses_importing_on_a_provider_that_cannot() {
            let on = |provider: &str| {
                format!(
                    r#"
version: "0.3"
name: "Import"
roles: {{}}
backends:
  token:
    provider: {provider}
materials:
  raw:
    type: secret
    path: key.bin
sections:
  main:
    steps:
      import:
        action: import_key
        backend: token
        reads:
          key_material: "${{artifact.raw}}"
        with:
          algorithm: AES-256
        creates: kek
"#
                )
            };
            for provider in ["mock", "openssl"] {
                assert_eq!(messages(&on(provider)), Vec::<String>::new());
            }
            for provider in ["piv", "yubikey"] {
                let found = messages(&on(provider));
                assert!(
                    found.contains(&format!(
                        "Step 'import' asks backend 'token' to import a key, and provider \
                         '{provider}' cannot import keys"
                    )),
                    "{found:?}"
                );
            }
            // A token takes an AES key's bytes, and no private key's.
            let on_token = |algorithm: &str| messages(&on("pkcs11").replace("AES-256", algorithm));
            let refusal = "imports only AES keys";
            let found = on_token("ECDSA-P256");
            assert!(found.iter().any(|e| e.contains(refusal)), "{found:?}");
            let found = on_token("AES-128");
            assert!(!found.iter().any(|e| e.contains(refusal)), "{found:?}");
            assert!(
                found.iter().any(|e| e.contains("without 'label'")),
                "{found:?}"
            );
        }

        /// A token wraps a private key only with a scheme that carries one,
        /// whether a step made the key or the token held it. A backend that
        /// sees the encoding checks its length itself.
        #[test]
        fn refuses_a_scheme_for_symmetric_keys_around_a_private_key() {
            let wrapped = |provider: &str, algorithm: &str, scheme: &str| {
                messages(&format!(
                    r#"
version: "0.3"
name: "Wrap"
roles: {{}}
backends:
  token:
    provider: {provider}
materials:
  held:
    type: backend_key
    backend: token
    id: held
    algorithm: {algorithm}
sections:
  main:
    steps:
      make:
        action: generate_key
        backend: token
        with:
          algorithm: {algorithm}
          label: made
        creates: made
      wrap_made:
        action: wrap_key
        backend: token
        reads:
          key_to_wrap: "${{artifact.made}}"
          wrapping_key: "${{artifact.kek}}"
        with:
          scheme: {scheme}
        creates: made_wrapped
      wrap_held:
        action: wrap_key
        backend: token
        reads:
          key_to_wrap: "${{artifact.held}}"
          wrapping_key: "${{artifact.kek}}"
        with:
          scheme: {scheme}
        creates: held_wrapped
"#
                ))
                .into_iter()
                .filter(|message| message.contains("wraps only AES keys"))
                .collect::<Vec<_>>()
            };
            for (scheme, instead) in [
                ("AES-128-KW", "AES-128-KWP"),
                ("AES-256-KW", "AES-256-KWP"),
                ("RSA-OAEP-SHA256", "RSA-AES-KEY-WRAP-SHA256"),
            ] {
                let refusal = |step: &str, key: &str| {
                    format!(
                        "Step '{step}' wraps '{key}', an Ed25519 key, with {scheme} on backend \
                         'token', and provider 'pkcs11' wraps only AES keys with it; set \
                         'scheme' to '{instead}'"
                    )
                };
                assert_eq!(
                    wrapped("pkcs11", "Ed25519", scheme),
                    [refusal("wrap_made", "made"), refusal("wrap_held", "held")]
                );
                assert_eq!(wrapped("pkcs11", "Ed25519", instead), Vec::<String>::new());
                assert_eq!(wrapped("pkcs11", "AES-256", scheme), Vec::<String>::new());
                assert_eq!(wrapped("openssl", "Ed25519", scheme), Vec::<String>::new());
            }
        }

        /// A step that uses a key after the step deleting it is refused, a
        /// second deletion included. Its public half stays readable.
        #[test]
        fn refuses_using_a_key_after_its_deletion() {
            let yaml = ceremony(DECLARED, "        backend: token")
                + "      retire:\n        action: delete_key\n        backend: token\n        \
                   reads: \"${artifact.signing_key}\"\n";
            let used_later = yaml.clone()
                + "      sign_again:\n        action: sign_data\n        backend: token\n        \
                   reads:\n          key: \"${artifact.signing_key}\"\n          data: \
                   \"${artifact.manifest}\"\n"
                + "      retire_again:\n        action: delete_key\n        backend: token\n        \
                   reads: \"${artifact.signing_key}\"\n";
            assert_eq!(
                messages(&used_later),
                [
                    "Step 'sign_again' reads 'signing_key', which step 'retire' deletes before it",
                    "Step 'retire_again' reads 'signing_key', which step 'retire' deletes before it",
                ]
            );

            let public_half = yaml
                + "      seal:\n        action: encrypt_data\n        backend: software\n        \
                   reads:\n          recipient: \"${artifact.signing_key.public}\"\n          \
                   data: \"${artifact.manifest}\"\n";
            assert_eq!(messages(&public_half), Vec::<String>::new());
        }

        /// The ceremony attesting `signing_key`, with `roots` declared as a
        /// material of `roots_type`.
        fn attested(roots_type: &str) -> String {
            replaced(
                &(ceremony(DECLARED, "        backend: token") + &attest_step("attest", "token")),
                "materials:\n",
                &format!("materials:\n  roots:\n    type: {roots_type}\n    path: \"roots.pem\"\n"),
            )
        }

        /// A `verify_attestation` step checking what `attest` made.
        const VERIFY: &str = "      check:\n        action: verify_attestation\n        reads:\n \
                              \x20         attestation: \"${artifact.attest_attestation}\"\n \
                              \x20         key: \"${artifact.signing_key}\"\n \
                              \x20         roots: \"${artifact.roots}\"\n        with:\n \
                              \x20         require:\n            authentication: [per_use]\n";

        fn unverified_warnings(yaml: &str) -> Vec<String> {
            resolve(yaml, None)
                .warnings
                .iter()
                .map(ToString::to_string)
                .filter(|warning| warning.contains("'verify_attestation'"))
                .collect()
        }

        /// An attestation is a claim until a step checks it.
        #[test]
        fn an_attestation_no_step_verifies_is_warned() {
            let unchecked = attested("certificates");
            let [warning] = unverified_warnings(&unchecked).try_into().unwrap();
            assert!(
                warning.contains("'attest'") && warning.contains("'attest_attestation'"),
                "{warning}"
            );
            let checked = unchecked + VERIFY;
            assert_eq!(messages(&checked), Vec::<String>::new());
            assert_eq!(unverified_warnings(&checked), Vec::<String>::new());
        }

        /// Roots are certificates, one or several, and nothing else.
        #[test]
        fn verify_attestation_takes_certificates_as_roots() {
            assert_eq!(
                messages(&(attested("certificate") + VERIFY)),
                Vec::<String>::new()
            );
            let bytes = messages(&(attested("bytes") + VERIFY));
            assert!(bytes.iter().any(|m| m.contains("'roots'")), "{bytes:?}");
        }

        /// A step is refused on a backend whose provider lacks what its
        /// action needs on the path the step takes, and passes where one of
        /// the action's alternatives is there.
        #[test]
        fn refuses_a_step_its_provider_cannot_run() {
            let steps = r#"      split:
        action: split_secret
        backend: token
        with:
          threshold: 2
          shares: 3
        reads:
          key: "${artifact.signing_key}"
        creates: shares
      open:
        action: decrypt_data
        backend: token
        reads:
          encrypted_data: "${artifact.manifest}"
          decryption_key: "${artifact.signing_key}"
        creates: opened
"#;
            let yaml = on_card(DECLARED, "token") + steps;
            let refused: Vec<String> = messages(&yaml)
                .into_iter()
                .filter(|m| m.contains("cannot"))
                .collect();
            assert_eq!(
                refused,
                [
                    "Step 'split' runs split_secret on backend 'token', and provider 'yubikey' \
                     cannot draw random bytes",
                    "Step 'split' runs split_secret on backend 'token', and provider 'yubikey' \
                     cannot wrap and unwrap keys",
                ]
            );

            // The mock stands in for every provider and has every capability.
            let mock = ceremony(DECLARED, "        backend: token") + steps;
            assert!(
                messages(&mock).iter().all(|m| !m.contains("cannot")),
                "{:?}",
                messages(&mock)
            );
        }

        /// A key a step makes on the card, then signs with.
        const MADE_ON_CARD: &str = r#"
version: "0.3"
name: "Made on the card"
roles: {}
backends:
  token:
    provider: yubikey
credentials:
  token_admin:
    backend: token
    grants: [manage_keys, manage_device]
    source: factory_default
materials:
  manifest:
    type: bytes
    path: "manifest.txt"
sections:
  main:
    steps:
      admin:
        action: authenticate
        backend: token
        reads:
          credential: "${credential.token_admin}"
      make:
        action: generate_key
        backend: token
        with:
          algorithm: ECDSA-P256
          slot: "9a"
        creates: key
      sign:
        action: sign_data
        backend: token
        reads:
          key: "${artifact.key}"
          data: "${artifact.manifest}"
        creates: signature
"#;

        /// [`MADE_ON_CARD`] with its management key from `source`, written
        /// as YAML.
        fn admin_from(source: &str) -> String {
            replaced(MADE_ON_CARD, "source: factory_default", source)
        }

        /// A card generates a key only once a step opened an admin session
        /// on it; `rite check` names the credential to authenticate with.
        #[test]
        fn a_key_is_generated_on_a_card_only_in_an_admin_session() {
            assert_eq!(messages(MADE_ON_CARD), Vec::<String>::new());
            let without_session = replaced(
                MADE_ON_CARD,
                "      admin:\n        action: authenticate\n        backend: token\n        \
                 reads:\n          credential: \"${credential.token_admin}\"\n",
                "",
            );
            let found = messages(&without_session);
            assert!(
                found.iter().any(|m| m.contains(
                    "Step 'make' needs a session granting manage_keys on backend 'token'"
                ) && m
                    .contains("'authenticate' step with '${credential.token_admin}'")),
                "{found:?}"
            );
            let undeclared = replaced(
                &without_session,
                "credentials:\n  token_admin:\n    backend: token\n    grants: [manage_keys, \
                 manage_device]\n    source: factory_default\n",
                "",
            );
            let found = messages(&undeclared);
            assert!(
                found
                    .iter()
                    .any(|m| m.contains("with a credential of 'token' that grants manage_keys")),
                "{found:?}"
            );
        }

        /// A protected management key is released by the PIN, so its
        /// `authenticate` unlocks the card's keys too; the factory key does
        /// not.
        #[test]
        fn a_protected_management_key_unlocks_the_card_too() {
            let protected = replaced(
                &admin_from("source:\n      protected_by: \"${credential.token_pin}\""),
                "credentials:\n",
                "credentials:\n  token_pin:\n    backend: token\n    grants: [use_keys]\n    \
                 source: entered\n",
            );
            assert_eq!(pin_warnings(&protected), Vec::<String>::new());
            assert_eq!(pin_warnings(MADE_ON_CARD).len(), 1);
        }

        #[test]
        fn a_protected_credential_is_released_by_a_user_credential_of_its_backend() {
            let with_pin = |pin: &str| {
                replaced(
                    &admin_from("source:\n      protected_by: \"${credential.token_pin}\""),
                    "credentials:\n",
                    &format!("credentials:\n  token_pin:\n{pin}"),
                )
            };
            for (yaml, reason) in [
                (
                    admin_from("source:\n      protected_by: token_pin"),
                    "which is not a reference",
                ),
                (
                    admin_from("source:\n      protected_by: \"${credential.token_pin}\""),
                    "which the ceremony does not declare",
                ),
                (
                    with_pin("    backend: spare\n    grants: [use_keys]\n    source: entered\n"),
                    "a credential of backend 'spare', not 'token'",
                ),
                (
                    with_pin(
                        "    backend: token\n    grants: [manage_keys]\n    source: \
                         factory_default\n",
                    ),
                    "which grants [manage_keys] and is factory_default",
                ),
            ] {
                let found = messages(&yaml);
                assert!(
                    found
                        .iter()
                        .any(|m| m.contains("Credential 'token_admin' is protected by")
                            && m.contains(reason)),
                    "{reason}: {found:?}"
                );
            }
        }

        /// A held credential's value comes from an artifact the step reads;
        /// no other credential takes one.
        #[test]
        fn a_held_credential_and_only_a_held_one_is_given_a_value() {
            let read_value = |yaml: &str| {
                replaced(
                    &replaced(
                        yaml,
                        "      admin:\n",
                        "      type_key:\n        action: enter_secret\n        with:\n          \
                         message: \"Management key\"\n        creates: admin_key\n      admin:\n",
                    ),
                    "          credential: \"${credential.token_admin}\"\n",
                    "          credential: \"${credential.token_admin}\"\n          \
                     value: \"${artifact.admin_key}\"\n",
                )
            };
            let held = admin_from("source: held");
            assert_eq!(messages(&read_value(&held)), Vec::<String>::new());
            let found = messages(&held);
            assert!(
                found
                    .iter()
                    .any(|m| m.contains("'token_admin', which is held: give its value")),
                "{found:?}"
            );
            let found = messages(&read_value(MADE_ON_CARD));
            assert!(
                found
                    .iter()
                    .any(|m| m.contains("gives a value for 'token_admin'")
                        && m.contains("'factory_default'")),
                "{found:?}"
            );
        }

        /// Rite authenticates as admin on a YubiKey only, so a `piv` card
        /// generates no key in a ceremony.
        #[test]
        fn an_admin_credential_of_another_provider_is_refused() {
            let on_piv = replaced(MADE_ON_CARD, "provider: yubikey", "provider: piv");
            let found = messages(&on_piv);
            assert!(
                found.iter().any(|m| m
                    .contains("'token_admin' declares 'grants: [manage_keys, manage_device]'")
                    && m.contains("(provider 'piv')")),
                "{found:?}"
            );
            let without_session = replaced(
                &on_piv,
                "      admin:\n        action: authenticate\n        backend: token\n        \
                 reads:\n          credential: \"${credential.token_admin}\"\n",
                "",
            );
            let found = messages(&without_session);
            assert!(
                found.iter().any(|m| m.contains(
                    "Step 'make' needs a session granting manage_keys on backend 'token'"
                ) && m.contains("Rite opens none on a 'piv' backend")),
                "{found:?}"
            );
            assert!(
                !found
                    .iter()
                    .any(|m| m.contains("add an 'authenticate' step")),
                "{found:?}"
            );
        }

        /// [`MADE_ON_CARD`] with `policy` under the generation's `with`.
        fn made_with_policy(policy: &str) -> String {
            replaced(
                MADE_ON_CARD,
                "algorithm: ECDSA-P256\n",
                &format!("algorithm: ECDSA-P256\n          policy:\n{policy}"),
            )
        }

        /// An access value is a promise the backend keeps (D8): a YubiKey has
        /// no time window for its PIN and no session for its touch, and a
        /// software key keeps no value at all, `never` included.
        #[test]
        fn an_access_value_the_backend_cannot_enforce_is_refused() {
            let accepted = made_with_policy(
                "            authentication: per_use\n            presence: cached\n",
            );
            assert_eq!(messages(&accepted), Vec::<String>::new());
            for (policy, refused) in [
                (
                    "            authentication: cached\n",
                    "'authentication: cached'",
                ),
                (
                    "            presence: per_session\n",
                    "'presence: per_session'",
                ),
            ] {
                let found = messages(&made_with_policy(policy));
                assert!(
                    found.iter().any(|m| m.contains("Step 'make' asks for")
                        && m.contains(refused)
                        && m.contains("(provider 'yubikey') cannot enforce")),
                    "{refused}: {found:?}"
                );
            }
            let software = replaced(
                &made_with_policy("            authentication: never\n"),
                "        action: generate_key\n        backend: token\n",
                "        action: generate_key\n        backend: software\n",
            );
            let software = replaced(
                &software,
                "backends:\n",
                "backends:\n  software:\n    provider: openssl\n",
            );
            let found = messages(&software);
            assert!(
                found.iter().any(|m| m.contains("'authentication: never'")
                    && m.contains("(provider 'openssl') cannot enforce")),
                "{found:?}"
            );
        }

        /// A key made on a PIV device has the card's attributes, so a
        /// declared value the card cannot keep is refused rather than
        /// recorded as the key's. A software key may have any of them.
        #[test]
        fn a_key_policy_a_piv_key_cannot_have_is_refused() {
            assert_eq!(messages(MADE_ON_CARD), Vec::<String>::new());
            for policy in [
                "            extractable: true\n",
                "            extractable: false\n",
                "            extractable: ${param.ext}\n",
                "            sensitive: false\n",
                "            persistent: true\n",
                "            wrap_with_trusted_only: true\n",
                "            usages: [sign, verify]\n",
            ] {
                let field = policy.trim().split(':').next().unwrap_or_default();
                let found = messages(&made_with_policy(policy));
                assert!(
                    found.iter().any(|m| m.starts_with(&format!(
                        "Step 'make' sets '{field}' in its key policy, but a key on backend \
                         'token' (provider 'yubikey')"
                    ))),
                    "{policy}: {found:?}"
                );
            }
            let every = messages(&made_with_policy(
                "            extractable: true\n            sensitive: false\n            usages: [sign]\n",
            ));
            assert_eq!(
                every
                    .iter()
                    .filter(|m| m.contains("in its key policy"))
                    .count(),
                3,
                "{every:?}"
            );
            let on_piv = replaced(
                &made_with_policy("            extractable: true\n"),
                "    provider: yubikey\n",
                "    provider: piv\n",
            );
            assert!(
                messages(&on_piv)
                    .iter()
                    .any(|m| m.contains("sets 'extractable'") && m.contains("(provider 'piv')")),
                "{:?}",
                messages(&on_piv)
            );
            let software = replaced(
                &made_with_policy("            extractable: true\n            usages: [sign]\n"),
                "        action: generate_key\n        backend: token\n",
                "        action: generate_key\n        backend: software\n",
            );
            let software = replaced(
                &software,
                "backends:\n",
                "backends:\n  software:\n    provider: openssl\n",
            );
            let found = messages(&software);
            assert!(
                !found.iter().any(|m| m.contains("in its key policy")),
                "{found:?}"
            );
        }

        /// A `serial` is a number or a string of digits; anything else is
        /// refused before the run, not by opening the first card found.
        #[test]
        fn a_serial_that_is_not_a_serial_number_is_refused() {
            for serial in ["32456360", "\"32456360\""] {
                let named = replaced(
                    MADE_ON_CARD,
                    "    provider: yubikey\n",
                    &format!("    provider: yubikey\n    serial: {serial}\n"),
                );
                assert_eq!(messages(&named), Vec::<String>::new(), "{serial}");
            }
            for serial in ["\"YK-32456360\"", "true", "-1", "4294967296", "\"\""] {
                let named = replaced(
                    MADE_ON_CARD,
                    "    provider: yubikey\n",
                    &format!("    provider: yubikey\n    serial: {serial}\n"),
                );
                let found = messages(&named);
                assert!(
                    found
                        .iter()
                        .any(|m| m.starts_with("Backend 'token': 'serial' must be")
                            && m.ends_with(&format!("and is '{}'", serial.trim_matches('"')))),
                    "{serial}: {found:?}"
                );
            }
            let software = replaced(
                MADE_ON_CARD,
                "backends:\n",
                "backends:\n  software:\n    provider: openssl\n    serial: \"A1B2C3\"\n",
            );
            let found = messages(&software);
            assert!(!found.iter().any(|m| m.contains("'serial'")), "{found:?}");
        }

        /// Only `generate_key` sets a key's access policy, and to a value
        /// `rite check` can hold to what the backend enforces.
        #[test]
        fn an_access_policy_outside_generation_or_by_expression_is_refused() {
            let imported = replaced(
                &made_with_policy("            authentication: per_use\n"),
                "        action: generate_key\n",
                "        action: import_key\n        reads:\n          key_material: \
                 \"${artifact.manifest}\"\n",
            );
            let found = messages(&imported);
            assert!(
                found
                    .iter()
                    .any(|m| m.contains("'with.policy' has no 'authentication' field")),
                "{found:?}"
            );
            let expressed =
                made_with_policy("            authentication: \"${artifact.manifest}\"\n");
            let found = messages(&expressed);
            assert!(
                found
                    .iter()
                    .any(|m| m.contains("Step 'make' gives 'authentication' as an expression")),
                "{found:?}"
            );
            let whole = replaced(
                MADE_ON_CARD,
                "algorithm: ECDSA-P256\n",
                "algorithm: ECDSA-P256\n          policy: \"${artifact.manifest}\"\n",
            );
            let found = messages(&whole);
            assert!(
                found
                    .iter()
                    .any(|m| m.contains("Step 'make' gives 'policy' as an expression")),
                "{found:?}"
            );
        }

        /// A PIV device holds no symmetric key, so `rite check` refuses an
        /// access policy on one, as the mock does at run time.
        #[test]
        fn an_access_policy_on_a_symmetric_key_is_refused() {
            let aes = replaced(
                &made_with_policy("            authentication: per_use\n"),
                "algorithm: ECDSA-P256\n",
                "algorithm: AES-256\n",
            );
            let found = messages(&aes);
            assert!(
                found.iter().any(
                    |m| m.contains("'authentication: per_use'") && m.contains("cannot enforce")
                ),
                "{found:?}"
            );
        }

        /// The PIN warnings follow the declared authentication, not the
        /// slot's default: `per_use` spends the PIN at each use, `never`
        /// needs none.
        #[test]
        fn the_declared_authentication_places_the_pin_steps() {
            let twice = |policy: &str| {
                pin_before(
                    &(made_with_policy(policy)
                        + "      sign_again:\n        action: sign_data\n        backend: token\n        \
                           reads:\n          key: \"${artifact.key}\"\n          data: \
                           \"${artifact.manifest}\"\n        creates: second_signature\n"),
                    "sign",
                    "token",
                )
            };
            let warning = only_pin_warning(&twice("            authentication: per_use\n"));
            assert!(warning.contains("'sign_again'"), "{warning}");
            assert_eq!(
                pin_warnings(&twice("            authentication: per_session\n")),
                Vec::<String>::new()
            );
            assert_eq!(
                pin_warnings(&made_with_policy("            authentication: never\n")),
                Vec::<String>::new()
            );
        }

        /// A key a step made on the card needs the PIN as much as one it
        /// held, but not to check a signature against its public half.
        #[test]
        fn a_key_made_on_the_card_is_warned_too() {
            let yaml = MADE_ON_CARD.to_string()
                + r#"      check:
        action: verify_signature
        reads:
          key: "${artifact.key}"
          data: "${artifact.manifest}"
          signature: "${artifact.signature}"
"#;
            let warning = only_pin_warning(&yaml);
            assert!(
                warning.contains("'sign'") && warning.contains("'key'"),
                "{warning}"
            );
        }

        /// A key `generate_key` made has its slot's default PIN policy: 9C
        /// spends the PIN on each use, 9E needs none, 9A and 9D once.
        #[test]
        fn a_key_made_on_the_card_has_its_slot_policy() {
            let twice = MADE_ON_CARD.to_string()
                + r#"      sign_again:
        action: sign_data
        backend: token
        reads:
          key: "${artifact.key}"
          data: "${artifact.manifest}"
        creates: second_signature
"#;
            let in_slot = |yaml: &str, slot: &str| {
                replaced(yaml, "slot: \"9a\"", &format!("slot: \"{slot}\""))
            };
            let unlocked = pin_before(&twice, "sign", "token");

            let warning = only_pin_warning(&in_slot(&unlocked, "9c"));
            assert!(
                warning.contains("'sign_again'") && warning.contains("'key'"),
                "{warning}"
            );
            assert_eq!(pin_warnings(&unlocked), Vec::<String>::new());
            assert_eq!(
                pin_warnings(&in_slot(&unlocked, "9d")),
                Vec::<String>::new()
            );
            // Without a PIN step, a 9E key is not warned and a 9A key is,
            // at each use.
            assert_eq!(
                pin_warnings(&in_slot(&twice, "piv:9e")),
                Vec::<String>::new()
            );
            assert_eq!(pin_warnings(&twice).len(), 2);
        }

        /// Generating never replaces a key, so the ceremony names the slot,
        /// and one that is free as far as the ceremony says.
        #[test]
        fn a_key_made_on_the_card_names_a_free_slot() {
            assert_eq!(messages(MADE_ON_CARD), Vec::<String>::new());

            let unplaced = messages(&replaced(MADE_ON_CARD, "          slot: \"9a\"\n", ""));
            assert!(
                unplaced
                    .iter()
                    .any(|m| m.contains("'make'") && m.contains("without 'slot'")),
                "{unplaced:?}"
            );

            for unknown in ["zz", "9C", "f9", "96"] {
                let found = messages(&replaced(
                    MADE_ON_CARD,
                    "slot: \"9a\"",
                    &format!("slot: \"{unknown}\""),
                ));
                assert!(
                    found.iter().any(|m| m.contains("must be a PIV slot")),
                    "{unknown}: {found:?}"
                );
            }

            // The two spellings of a slot are one slot.
            let twice = MADE_ON_CARD.to_string()
                + "      make_again:\n        action: generate_key\n        backend: token\n        \
                   with: { algorithm: ECDSA-P256, slot: \"piv:9a\" }\n";
            let found = messages(&twice);
            assert!(
                found
                    .iter()
                    .any(|m| m.contains("'make_again'") && m.contains("step 'make'")),
                "{found:?}"
            );
            assert_eq!(
                messages(&replaced(&twice, "piv:9a", "9d")),
                Vec::<String>::new()
            );

            let held = replaced(
                MADE_ON_CARD,
                "materials:\n",
                "materials:\n  old_key:\n    type: backend_key\n    backend: token\n    id: \
                 \"piv:9a\"\n    algorithm: ECDSA-P256\n",
            );
            let found = messages(&held);
            assert!(
                found
                    .iter()
                    .any(|m| m.contains("'make'") && m.contains("material 'old_key'")),
                "{found:?}"
            );

            // Deleting the key frees its slot, on a provider that deletes.
            let retired = replaced(
                &replaced(&held, "provider: yubikey", "provider: mock"),
                "      make:\n",
                "      retire:\n        action: delete_key\n        backend: token\n        \
                 reads: ${artifact.old_key}\n      make:\n",
            );
            let found = messages(&retired);
            assert!(!found.iter().any(|m| m.contains("in slot")), "{found:?}");
        }

        /// A key read on the wrong backend has its error, not the warning too.
        #[test]
        fn a_key_read_on_another_backend_is_not_also_warned() {
            let result = resolve(&on_card(DECLARED, "software"), None);
            assert!(result.is_err());
            assert_eq!(pin_warnings_of(&result), Vec::<String>::new());
        }

        #[test]
        fn a_pin_step_on_a_software_backend_is_refused() {
            let yaml = pin_before(
                &ceremony(DECLARED, "        backend: token"),
                "sign",
                "software",
            );
            let found = messages(&yaml);
            assert!(
                found.iter().any(|m| m.contains("Credential 'software_pin'")
                    && m.contains("(provider 'openssl')")),
                "{found:?}"
            );
        }

        #[test]
        fn a_credential_of_another_backend_is_refused() {
            let yaml = replaced(
                &pin_before(&on_card(DECLARED, "token"), "sign", "token"),
                "        action: authenticate\n        backend: token\n",
                "        action: authenticate\n        backend: software\n",
            );
            let found = messages(&yaml);
            assert!(
                found.iter().any(|m| m.contains("'unlock_sign'")
                    && m.contains("reads 'token_pin', which belongs to backend 'token'")
                    && m.contains("runs on backend 'software'")),
                "{found:?}"
            );
        }

        /// The model has every grant and source; Rite authenticates with a
        /// user credential its holder types or an admin credential it can
        /// reach, and says so for the rest.
        #[test]
        fn a_credential_rite_cannot_present_yet_is_refused() {
            let yaml = pin_before(&on_card(DECLARED, "token"), "sign", "token");
            for (from, to, field) in [
                (
                    "grants: [use_keys]",
                    "grants: [manage_keys]",
                    "'grants: [manage_keys]'",
                ),
                (
                    "grants: [use_keys]",
                    "grants: [unblock]",
                    "'grants: [unblock]'",
                ),
                (
                    "grants: [use_keys]",
                    "grants: [use_keys, manage_keys]",
                    "'grants: [manage_keys, use_keys]'",
                ),
                (
                    "source: entered",
                    "source: factory_default",
                    "'source: factory_default'",
                ),
                ("source: entered", "source: held", "'source: held'"),
                (
                    "source: entered",
                    "source: on_device",
                    "'source: on_device'",
                ),
                (
                    "source: entered",
                    "source: out_of_band",
                    "'source: out_of_band'",
                ),
            ] {
                let found = messages(&replaced(&yaml, from, to));
                assert!(
                    found.iter().any(|m| m.contains("'token_pin'")
                        && m.contains(field)
                        && m.contains("does not support")),
                    "{to}: {found:?}"
                );
            }
        }

        #[test]
        fn a_credential_of_an_undeclared_backend_is_refused() {
            let yaml = replaced(
                &pin_before(&on_card(DECLARED, "token"), "sign", "token"),
                "  token_pin:\n    backend: token\n",
                "  token_pin:\n    backend: spare\n",
            );
            let found = messages(&yaml);
            assert!(
                found.iter().any(|m| m.contains("Credential 'token_pin'")
                    && m.contains("undeclared backend 'spare'")),
                "{found:?}"
            );
        }

        /// A software backend takes no PIN, so it has no credential, even
        /// one no step reads.
        #[test]
        fn a_credential_of_a_backend_without_pin_is_refused() {
            let yaml = replaced(
                &on_card(DECLARED, "token"),
                "materials:\n",
                "credentials:\n  soft_pin:\n    backend: software\n    grants: [use_keys]\n    \
                 source: entered\nmaterials:\n",
            );
            let found = messages(&yaml);
            assert!(
                found.iter().any(|m| m.contains("Credential 'soft_pin'")
                    && m.contains("on backend 'software' (provider 'openssl')")),
                "{found:?}"
            );
        }

        /// A credential is declared once, under `credentials:`, and read
        /// as `${credential.<id>}`.
        #[test]
        fn a_credential_is_read_by_its_own_reference() {
            let yaml = pin_before(&on_card(DECLARED, "token"), "sign", "token");
            let result = resolve(&yaml, None);
            assert!(!result.is_err(), "unexpected errors: {:?}", result.errors);
            let ceremony = result.into_result().unwrap();
            let credential = ceremony
                .credentials
                .get(&rite_model::CredentialId::new("token_pin"))
                .expect("the credential is declared");
            assert_eq!(credential.backend, "token");
            assert_eq!(
                credential.grants,
                rite_model::CredentialGrants::one(rite_model::CredentialGrant::UseKeys)
            );

            let unknown = messages(&replaced(
                &yaml,
                "${credential.token_pin}",
                "${credential.spare_pin}",
            ));
            assert!(
                unknown
                    .iter()
                    .any(|m| m.contains("Unknown credential 'spare_pin'")),
                "{unknown:?}"
            );
            let property = messages(&replaced(
                &yaml,
                "${credential.token_pin}",
                "${credential.token_pin.value}",
            ));
            assert!(
                property
                    .iter()
                    .any(|m| m.contains("a credential has no properties")),
                "{property:?}"
            );
            // A credential is no artifact, and an artifact no credential.
            let as_artifact = messages(&replaced(
                &yaml,
                "${credential.token_pin}",
                "${artifact.manifest}",
            ));
            assert!(
                as_artifact.iter().any(|m| m.contains("'unlock_sign'")),
                "{as_artifact:?}"
            );
        }

        /// Both fields Rite cannot present yet are named at once.
        #[test]
        fn an_unsupported_credential_names_its_grant_and_source() {
            let yaml = replaced(
                &pin_before(&on_card(DECLARED, "token"), "sign", "token"),
                "grants: [use_keys]",
                "grants: [manage_keys]",
            );
            let found = messages(&yaml);
            assert!(
                found
                    .iter()
                    .any(|m| m.contains("'grants: [manage_keys]' with 'source: entered'")),
                "{found:?}"
            );
        }

        #[test]
        fn resolves_to_the_key_its_backend_holds() {
            let yaml = ceremony(
                &format!("{DECLARED}\n    expect_key: \"sha256:{}\"", "ab".repeat(32)),
                "        backend: token",
            );
            let result = resolve(&yaml, None);
            assert!(!result.is_err(), "unexpected errors: {:?}", result.errors);
            let ceremony = result.into_result().unwrap();
            let key = ceremony
                .materials
                .get(&MaterialId::new("signing_key"))
                .unwrap();
            let MaterialKind::BackendKey(rite_model::HeldKey {
                backend,
                key_id,
                algorithm,
                expect_key,
            }) = &key.kind
            else {
                panic!("{:?}", key.kind);
            };
            assert_eq!(backend, "token");
            assert_eq!(key_id.as_str(), "piv:9c");
            assert_eq!(*algorithm, KeyAlgorithm::EcdsaP256);
            assert_eq!(
                expect_key.as_ref().map(ToString::to_string),
                Some(format!("sha256:{}", "ab".repeat(32)))
            );
            assert_eq!(key.kind.type_name(), "backend_key");
        }

        #[test]
        fn names_every_field_a_held_key_is_missing() {
            let yaml = ceremony(
                "    type: backend_key\n    id: \"piv:9c\"",
                "        backend: token",
            );
            let found = messages(&yaml);
            for field in ["backend", "algorithm"] {
                assert!(
                    found
                        .iter()
                        .any(|m| m.ends_with(&format!("material 'signing_key' requires '{field}'"))),
                    "{field}: {found:?}"
                );
            }
        }

        #[test]
        fn refuses_a_field_of_another_type() {
            let yaml = ceremony(
                &format!("{DECLARED}\n    path: \"key.pem\""),
                "        backend: token",
            );
            let found = messages(&yaml);
            assert!(
                found
                    .iter()
                    .any(|m| m.contains("material 'signing_key' has no 'path' field")),
                "{found:?}"
            );

            let file = ceremony(
                "    type: public_key\n    path: \"key.pem\"\n    algorithm: ECDSA-P256",
                "        backend: token",
            );
            let found = messages(&file);
            assert!(
                found
                    .iter()
                    .any(|m| m.contains("material 'signing_key' has no 'algorithm' field")),
                "{found:?}"
            );
        }

        /// The conversion refuses what the editor schema refuses, for a
        /// reader that skips the schema.
        #[test]
        fn the_conversion_refuses_what_the_schema_refuses() {
            let read = |yaml: &str| {
                serde_json::from_str::<crate::schema::Material>(yaml)
                    .map(|_| ())
                    .unwrap_err()
                    .to_string()
            };
            let missing = read(r#"{"type": "backend_key", "id": "piv:9c"}"#);
            assert!(
                missing.contains("needs 'backend', 'algorithm'"),
                "{missing}"
            );
            let path = read(
                r#"{"type": "backend_key", "backend": "token", "id": "piv:9c",
                    "algorithm": "ECDSA-P256", "path": "key.pem"}"#,
            );
            assert!(path.contains("is read from its backend"), "{path}");
            let file = read(r#"{"type": "public_key", "algorithm": "ECDSA-P256"}"#);
            assert!(file.contains("are for a 'backend_key' one"), "{file}");
            let physical = read(r#"{"type": "physical", "backend": "token"}"#);
            assert!(
                physical.contains("declare a key a backend holds"),
                "{physical}"
            );
        }

        #[test]
        fn refuses_a_backend_the_ceremony_does_not_declare() {
            let yaml = ceremony(
                &DECLARED.replace("backend: token", "backend: hsm"),
                "        backend: token",
            );
            let result = resolve(&yaml, None);
            assert!(result.errors.iter().any(|e| matches!(
                e,
                ResolveError::MaterialUndeclaredBackend { material, backend }
                    if material.as_str() == "signing_key" && backend == "hsm"
            )));
        }

        #[test]
        fn refuses_a_step_on_another_backend_than_the_one_holding_the_key() {
            let elsewhere = messages(&ceremony(DECLARED, "        backend: software"));
            assert!(
                elsewhere.iter().any(|m| m
                    == "Step 'sign' reads 'signing_key', which belongs to backend 'token', but \
                        runs on backend 'software'"),
                "{elsewhere:?}"
            );

            let nowhere = messages(&ceremony(DECLARED, ""));
            assert!(
                nowhere
                    .iter()
                    .any(|m| m.ends_with("but names no backend: add 'backend: token'")),
                "{nowhere:?}"
            );
        }

        /// Sealing to a held key, or checking a signature against it, uses
        /// only its public half, which any backend can.
        #[test]
        fn a_step_using_only_the_public_half_runs_anywhere() {
            let yaml = ceremony(DECLARED, "        backend: token").replace(
                r#"      sign:
        action: sign_data
        backend: token
        reads:
          key: "${artifact.signing_key}"
          data: "${artifact.manifest}"
        creates: signature"#,
                r#"      seal:
        action: encrypt_data
        backend: software
        reads:
          recipient: "${artifact.signing_key}"
          data: "${artifact.manifest}"
        creates: sealed"#,
            );
            assert!(yaml.contains("action: encrypt_data"));
            let result = resolve(&yaml, None);
            assert!(!result.is_err(), "unexpected errors: {:?}", result.errors);
            // Its `.public`, read as content, is the public half too.
            let content = yaml.replace(
                r#"data: "${artifact.manifest}""#,
                r#"data: "${artifact.signing_key.public}""#,
            );
            assert!(content.contains("signing_key.public"));
            let result = resolve(&content, None);
            assert!(!result.is_err(), "unexpected errors: {:?}", result.errors);
        }

        /// Each refusal points at what the author has to change: the
        /// material for its backend, the step for where it runs and what it
        /// creates.
        #[test]
        fn each_refusal_underlines_its_declaration() {
            let underlined = |yaml: &str, says: &str| {
                let (_, _, diags) = analyze_str(yaml);
                let diag = diags
                    .iter()
                    .find(|d| d.message.contains(says))
                    .unwrap_or_else(|| panic!("no '{says}' in {diags:?}"));
                span_text(yaml, diag.span.expect("a span")).to_string()
            };
            let undeclared = ceremony(
                &DECLARED.replace("backend: token", "backend: hsm"),
                "        backend: token",
            );
            assert_eq!(
                underlined(&undeclared, "undeclared backend 'hsm'"),
                "signing_key"
            );
            let elsewhere = ceremony(DECLARED, "        backend: software");
            assert_eq!(underlined(&elsewhere, "but runs on backend"), "sign");
            let named = ceremony(DECLARED, "        backend: token")
                .replace("creates: signature", "creates: manifest");
            assert_eq!(underlined(&named, "the name of a material"), "sign");
        }

        /// Not only for held keys: a reader looks a name up as a material
        /// first, so an artifact under a material's name is never read.
        #[test]
        fn refuses_an_artifact_named_as_a_material() {
            let yaml = ceremony(DECLARED, "        backend: token")
                .replace("creates: signature", "creates: manifest");
            let result = resolve(&yaml, None);
            assert!(result.errors.iter().any(|e| matches!(
                e,
                ResolveError::ArtifactNamesMaterial { step, artifact }
                    if step.as_str() == "sign" && artifact.as_str() == "manifest"
            )));
        }

        /// The ceremony with `signing_key` on a PKCS#11 token, signed with
        /// on the token.
        fn on_token(material: &str) -> String {
            replaced(
                &ceremony(material, "        backend: token"),
                "    provider: mock",
                "    provider: pkcs11\n    module: /usr/lib/softhsm/libsofthsm2.so",
            )
        }

        const ON_TOKEN: &str = r#"    type: backend_key
    backend: token
    id: "ca-root"
    algorithm: ECDSA-P256"#;

        /// A token keeps its private keys from anyone not logged in with a
        /// session granting `use_keys`, so using one before is an error,
        /// where a PIV slot's policy may need no PIN.
        #[test]
        fn a_token_key_used_before_any_login_is_refused() {
            let yaml = on_token(ON_TOKEN);
            let found = messages(&yaml);
            assert!(
                found.iter().any(|m| m.contains("Step 'sign'")
                    && m.contains("granting use_keys on backend 'token'")),
                "{found:?}"
            );
            let unlocked = pin_before(&yaml, "sign", "token");
            assert_eq!(messages(&unlocked), Vec::<String>::new());
            assert_eq!(pin_warnings(&unlocked), Vec::<String>::new());
        }

        /// A token stays logged in, and answers a second login without
        /// checking the PIN, so the second one is refused.
        #[test]
        fn refuses_a_second_login_on_a_token() {
            let once = pin_before(&on_token(ON_TOKEN), "sign", "token");
            assert_eq!(messages(&once), Vec::<String>::new());
            let twice = pin_before(&once, "unlock_sign", "token");
            let result = resolve(&twice, None);
            assert!(
                result.errors.iter().any(|e| matches!(
                    e,
                    ResolveError::SecondLogin { step, backend, first }
                        if step.as_str() == "unlock_sign"
                            && backend == "token"
                            && first.as_str() == "unlock_unlock_sign"
                )),
                "{:?}",
                result.errors
            );

            // A card verifies its PIN again, which a key in slot 9C needs.
            let on_card = pin_before(
                &pin_before(&on_card(DECLARED, "token"), "sign", "token"),
                "unlock_sign",
                "token",
            );
            assert_eq!(messages(&on_card), Vec::<String>::new());
        }

        /// `on_token(ON_TOKEN)` with a `generate_key` step `make` on the
        /// token before signing, with `with` as its parameters.
        fn generating_on_token(with: &str) -> String {
            let generating = pin_before(
                &replaced(
                    &on_token(ON_TOKEN),
                    "      sign:\n",
                    &format!(
                        "      make:\n        action: generate_key\n        backend: token\n        \
                         with: {{ algorithm: ECDSA-P256{with} }}\n        creates: ca_key\n      \
                         sign:\n"
                    ),
                ),
                "make",
                "token",
            );
            // A SoftHSM user PIN manages keys too.
            replaced(
                &generating,
                "grants: [use_keys]",
                "grants: [manage_keys, use_keys]",
            )
        }

        /// A generated key goes where its backend names keys: a token
        /// takes a label, always, and no slot, and refuses a label it holds,
        /// from a key the ceremony declares or from an earlier step.
        #[test]
        fn places_a_generated_key_as_a_token_names_keys() {
            assert_eq!(
                messages(&generating_on_token(", label: root-2026")),
                Vec::<String>::new()
            );

            let unnamed = messages(&generating_on_token(""));
            assert!(
                unnamed.iter().any(|e| e.contains("without 'label'")),
                "{unnamed:?}"
            );

            let slot = messages(&generating_on_token(", label: root-2026, slot: \"9c\""));
            assert!(
                slot.iter()
                    .any(|e| e.contains("'slot'") && e.contains("pkcs11")),
                "{slot:?}"
            );

            let held = messages(&generating_on_token(", label: ca-root"));
            assert!(
                held.iter()
                    .any(|e| e.contains("'ca-root'") && e.contains("material 'signing_key'")),
                "{held:?}"
            );

            let twice = replaced(
                &generating_on_token(", label: root-2026"),
                "      sign:\n",
                "      make_again:\n        action: generate_key\n        backend: token\n        \
                 with: { algorithm: ECDSA-P256, label: root-2026 }\n      sign:\n",
            );
            let found = messages(&twice);
            assert!(
                found
                    .iter()
                    .any(|e| e.contains("'make_again'") && e.contains("step 'make'")),
                "{found:?}"
            );
        }

        /// The run has a held key from the first step that reads it, and
        /// evaluates `with` before that.
        #[test]
        fn a_with_value_uses_a_held_key_only_after_a_step_reads_it() {
            let ceremony = |steps: &str| {
                messages(&format!(
                    r#"
version: "0.3"
name: "Held key"
roles: {{}}
backends:
  token:
    provider: mock
materials:
  signing_key:
    type: backend_key
    backend: token
    id: "piv:9c"
    algorithm: ECDSA-P256
  manifest:
    type: bytes
    path: "manifest.txt"
sections:
  main:
    steps:
{steps}"#
                ))
            };
            let sign = r#"      sign:
        action: sign_data
        backend: token
        reads:
          key: "${artifact.signing_key}"
          data: "${artifact.manifest}"
        creates: signature
"#;
            let show = r#"      show:
        action: confirm
        with:
          message: "Key ${artifact.signing_key.public | sha256 | hex}"
"#;
            assert_eq!(ceremony(&format!("{sign}{show}")), Vec::<String>::new());
            let refused = ceremony(&format!("{show}{sign}"));
            assert_eq!(refused.len(), 1, "{refused:?}");
            assert!(
                refused
                    .iter()
                    .all(|m| m.contains("'show' uses 'signing_key' in 'with'")),
                "{refused:?}"
            );
        }

        /// A token holds symmetric keys, and a card only key pairs. What
        /// pins a held key is what names its kind.
        #[test]
        fn a_held_symmetric_key_is_on_a_token_and_pinned_by_its_check_value() {
            let recovery = |provider: &str, algorithm: &str, pin: &str| {
                messages(&format!(
                    r#"
version: "0.3"
name: "Recovery"
roles: {{}}
backends:
  token:
    provider: {provider}
materials:
  kek:
    type: backend_key
    backend: token
    id: "piv:9d"
    algorithm: {algorithm}
    expect_key: "{pin}"
sections:
  main:
    steps:
      ready:
        action: confirm
        with:
          message: "Ready?"
"#
                ))
            };
            let fingerprint = format!("sha256:{}", "ab".repeat(32));
            assert_eq!(
                recovery("mock", "AES-256", "cmac-aes:763cbc"),
                Vec::<String>::new()
            );
            assert_eq!(
                recovery("mock", "RSA-2048", &fingerprint),
                Vec::<String>::new()
            );
            for (provider, algorithm, pin, expected) in [
                (
                    "openssl",
                    "AES-256",
                    "cmac-aes:763cbc",
                    "holds no symmetric key before",
                ),
                (
                    "yubikey",
                    "AES-256",
                    "cmac-aes:763cbc",
                    "holds no symmetric key before",
                ),
                (
                    "mock",
                    "AES-256",
                    fingerprint.as_str(),
                    "cannot name an AES-256 key",
                ),
                (
                    "mock",
                    "RSA-2048",
                    "cmac-aes:763cbc",
                    "cannot name an RSA-2048 key",
                ),
                (
                    "mock",
                    "AES-256",
                    "763cbc",
                    "'expect_key' must name the key",
                ),
            ] {
                let found = recovery(provider, algorithm, pin);
                assert!(
                    matches!(found.as_slice(), [one] if one.contains(expected)),
                    "{provider} {algorithm} {pin}: {found:?}"
                );
            }
        }

        /// A wrapped key brought as a file says which scheme wrapped it, and
        /// the check holds the unwrapping key and the token to it.
        #[test]
        fn a_wrapped_key_file_declares_its_scheme() {
            let restore = |material: &str, kek: &str| {
                messages(&format!(
                    r#"
version: "0.3"
name: "Recovery"
roles: {{}}
backends:
  token:
    provider: pkcs11
    module: "/usr/lib/softhsm/libsofthsm2.so"
credentials:
  pin:
    backend: token
    grants: [manage_keys, use_keys]
    source: entered
materials:
  kek:
    type: backend_key
    backend: token
    id: kek
    algorithm: {kek}
  backup:
{material}
sections:
  main:
    steps:
      unlock:
        action: authenticate
        backend: token
        reads:
          credential: "${{credential.pin}}"
      restore:
        action: unwrap_key
        backend: token
        reads:
          unwrapping_key: "${{artifact.kek}}"
          wrapped_data: "${{artifact.backup}}"
        with:
          algorithm: ECDSA-P256
          label: restored
        creates: restored
"#
                ))
            };
            let wrapped = |scheme: &str| {
                format!("    type: wrapped_key\n    scheme: {scheme}\n    path: backup.bin")
            };
            assert_eq!(
                restore(&wrapped("AES-256-KWP"), "AES-256"),
                Vec::<String>::new()
            );
            assert_eq!(
                restore(&wrapped("RSA-AES-KEY-WRAP-SHA256"), "RSA-2048"),
                Vec::<String>::new()
            );
            for (material, kek, expected) in [
                (
                    "    type: wrapped_key\n    path: backup.bin".to_string(),
                    "AES-256",
                    "scheme",
                ),
                (wrapped("AES-512-KWP"), "AES-256", "needs 'scheme'"),
                (
                    "    type: private_key\n    scheme: AES-256-KWP\n    path: backup.bin"
                        .to_string(),
                    "AES-256",
                    "scheme",
                ),
                (wrapped("AES-256-KWP"), "AES-128", "does not run under one"),
                (wrapped("AES-256-KWP"), "RSA-2048", "does not run under one"),
                (wrapped("CMS-AES-256-GCM"), "AES-256", "CMS container"),
            ] {
                let found = restore(&material, kek);
                assert!(
                    found.iter().any(|e| e.contains(expected)),
                    "{material} {kek}: {found:?}"
                );
            }
        }

        /// A token wraps its keys itself: no container, an unwrap that says
        /// what comes out, a label for each key that arrives, and an import
        /// of AES keys only.
        #[test]
        fn a_token_wraps_and_takes_in_keys_its_own_way() {
            let with = |step: &str| {
                messages(&replaced(
                    &replaced(
                        &generating_on_token(
                            ", label: root-2026, policy: { extractable: true, usages: [sign, wrap, unwrap] }",
                        ),
                        "with: { algorithm: ECDSA-P256",
                        "with: { algorithm: RSA-2048",
                    ),
                    "      sign:\n",
                    &format!("{step}      sign:\n"),
                ))
            };
            let wrap = |scheme: &str| {
                with(&format!(
                    "      wrap:\n        action: wrap_key\n        backend: token\n        \
                     reads: {{ key_to_wrap: \"${{artifact.ca_key}}\", wrapping_key: \
                     \"${{artifact.ca_key}}\" }}\n        with: {{ {scheme} }}\n        \
                     creates: wrapped\n"
                ))
            };
            assert_eq!(
                wrap("scheme: RSA-AES-KEY-WRAP-SHA256"),
                Vec::<String>::new()
            );
            for scheme in ["", "scheme: CMS-AES-256-GCM"] {
                let found = wrap(scheme);
                assert!(
                    found
                        .iter()
                        .any(|e| e.contains("'wrap'") && e.contains("AES-256-KWP")),
                    "{found:?}"
                );
            }

            let unwrap = |parameters: &str| {
                with(&format!(
                    "      wrap:\n        action: wrap_key\n        backend: token\n        \
                     reads: {{ key_to_wrap: \"${{artifact.ca_key}}\", wrapping_key: \
                     \"${{artifact.ca_key}}\" }}\n        with: {{ scheme: \
                     RSA-AES-KEY-WRAP-SHA256 }}\n        creates: wrapped\n      \
                     restore:\n        action: unwrap_key\n        backend: token\n        \
                     reads: {{ unwrapping_key: \"${{artifact.ca_key}}\", wrapped_data: \
                     \"${{artifact.wrapped}}\" }}\n        with: {{ {parameters} }}\n        \
                     creates: restored\n"
                ))
            };
            assert_eq!(
                unwrap("algorithm: ECDSA-P256, label: back"),
                Vec::<String>::new()
            );
            // A key deleted frees its label, as in a recovery drill.
            let drill = |delete: &str| {
                with(&format!(
                    "      wrap:\n        action: wrap_key\n        backend: token\n        \
                     reads: {{ key_to_wrap: \"${{artifact.ca_key}}\", wrapping_key: \
                     \"${{artifact.ca_key}}\" }}\n        with: {{ scheme: \
                     RSA-AES-KEY-WRAP-SHA256 }}\n        creates: wrapped\n{delete}      \
                     import:\n        action: import_key\n        backend: token\n        \
                     reads: {{ key_material: \"${{artifact.wrapped}}\" }}\n        with: {{ \
                     algorithm: AES-256, label: root-2026 }}\n"
                ))
            };
            let taken = |found: &[String]| found.iter().any(|e| e.contains("already uses it"));
            assert!(taken(&drill("")));
            let found = drill(
                "      delete:\n        action: delete_key\n        backend: token\n        \
                 reads: \"${artifact.ca_key}\"\n",
            );
            assert!(!taken(&found), "{found:?}");

            // What a step sealed in a container does not open on the token.
            let container = with(
                "      wrap:\n        action: wrap_key\n        backend: token\n        reads: { \
                 key_to_wrap: \"${artifact.ca_key}\", wrapping_key: \"${artifact.ca_key}\" \
                 }\n        creates: wrapped\n      restore:\n        action: unwrap_key\n        \
                 backend: token\n        reads: { unwrapping_key: \"${artifact.ca_key}\", \
                 wrapped_data: \"${artifact.wrapped}\" }\n        with: { algorithm: \
                 ECDSA-P256, label: back }\n        creates: restored\n",
            );
            assert!(
                container
                    .iter()
                    .any(|e| e.contains("'restore'") && e.contains("CMS container")),
                "{container:?}"
            );

            for (parameters, expected) in [
                ("label: back", "without 'algorithm'"),
                ("algorithm: ECDSA-P256", "without 'label'"),
                ("algorithm: ECDSA-P256, label: root-2026", "step 'make'"),
            ] {
                let found = unwrap(parameters);
                assert!(found.iter().any(|e| e.contains(expected)), "{found:?}");
            }
        }

        /// A token's user login covers every use of its keys in the run:
        /// `per_session`, and no other access policy.
        #[test]
        fn a_token_takes_per_session_authentication_only() {
            let with = |policy: &str| {
                messages(&generating_on_token(&format!(
                    ", label: root-2026, policy: {{ {policy} }}"
                )))
            };
            assert_eq!(with("authentication: per_session"), Vec::<String>::new());
            for refused in ["authentication: per_use", "presence: never"] {
                let found = with(refused);
                assert!(
                    found
                        .iter()
                        .any(|e| e.contains(refused) && e.contains("cannot enforce")),
                    "{found:?}"
                );
            }
        }

        /// A software backend keeps no name for a key and has no slots, so
        /// it takes neither.
        #[test]
        fn refuses_a_slot_or_a_label_on_a_software_backend() {
            let on_software = |with: &str| {
                replaced(
                    &generating_on_token(with),
                    "      make:\n        action: generate_key\n        backend: token\n",
                    "      make:\n        action: generate_key\n        backend: software\n",
                )
            };
            assert_eq!(messages(&on_software("")), Vec::<String>::new());
            let slot = messages(&on_software(", slot: \"9c\""));
            assert!(
                slot.iter()
                    .any(|e| e.contains("'slot'") && e.contains("openssl")),
                "{slot:?}"
            );
            let label = messages(&on_software(", label: root-2026"));
            assert!(
                label
                    .iter()
                    .any(|e| e.contains("'label'") && e.contains("openssl")),
                "{label:?}"
            );
        }

        /// Two backends on one token share its login, so the token is
        /// declared once.
        #[test]
        fn refuses_two_backends_on_one_token() {
            let one = on_token(ON_TOKEN);
            let token =
                "  token:\n    provider: pkcs11\n    module: /usr/lib/softhsm/libsofthsm2.so\n";
            let spare = |extra: &str| {
                replaced(
                    &one,
                    token,
                    &format!(
                        "{token}  spare:\n    provider: pkcs11\n    module: \
                         /usr/lib/softhsm/libsofthsm2.so\n{extra}"
                    ),
                )
            };
            let shared = |ceremony: &str| {
                messages(ceremony)
                    .iter()
                    .any(|e| e.contains("'spare'") && e.contains("same PKCS#11 token"))
            };
            assert!(shared(&spare("")));
            assert!(!shared(&spare("    token_label: spare\n")));
            assert!(!shared(&replaced(
                &spare(""),
                "  spare:\n    provider: pkcs11\n    module: /usr/lib/softhsm/libsofthsm2.so\n",
                "  spare:\n    provider: pkcs11\n    module: /usr/lib/other.so\n",
            )));
        }

        /// A token whose security officer generates and deletes and whose
        /// user signs, as a `NetHSM`'s: the officer's session ends before the
        /// user logs in.
        const OFFICER_THEN_USER: &str = r#"
version: "0.3"
name: "Generate as SO, sign as user"
roles: {}
backends:
  hsm:
    provider: pkcs11
    module: /usr/lib/softhsm/libsofthsm2.so
  card:
    provider: yubikey
credentials:
  hsm_admin:
    backend: hsm
    grants: [manage_keys]
    login: so
    principal: admin
    source: entered
  hsm_operator:
    backend: hsm
    grants: [use_keys]
    principal: operator
    source: entered
materials:
  manifest:
    type: bytes
    path: "manifest.txt"
sections:
  main:
    steps:
      admin_in:
        action: authenticate
        backend: hsm
        reads:
          credential: "${credential.hsm_admin}"
      make:
        action: generate_key
        backend: hsm
        with: { algorithm: ECDSA-P256, label: ca }
        creates: key
      admin_out:
        action: end_session
        backend: hsm
        reads:
          credential: "${credential.hsm_admin}"
      operator_in:
        action: authenticate
        backend: hsm
        reads:
          credential: "${credential.hsm_operator}"
      sign:
        action: sign_data
        backend: hsm
        reads:
          key: "${artifact.key}"
          data: "${artifact.manifest}"
        creates: signature
"#;

        /// The steps of [`OFFICER_THEN_USER`] that end the officer's
        /// session and log the user in.
        const HANDOVER: &str = "      admin_out:\n        action: end_session\n        backend: \
                                hsm\n        reads:\n          credential: \
                                \"${credential.hsm_admin}\"\n      operator_in:\n        action: \
                                authenticate\n        backend: hsm\n        reads:\n          \
                                credential: \"${credential.hsm_operator}\"\n";

        fn warnings(yaml: &str) -> Vec<String> {
            resolve(yaml, None)
                .warnings
                .iter()
                .map(ToString::to_string)
                .collect()
        }

        /// The officer exports the public key it generated: reading the
        /// public half needs no session that uses keys.
        #[test]
        fn the_officer_exports_a_public_key_without_using_keys() {
            let export = replaced(
                OFFICER_THEN_USER,
                "      admin_out:\n",
                "      export:\n        action: export_public\n        backend: hsm\n        \
                 reads: \"${artifact.key}\"\n        creates: key_pub\n      admin_out:\n",
            );
            assert_eq!(messages(&export), Vec::<String>::new());
        }

        /// Each step runs in a session granting what it needs, and the
        /// officer's session ends before the user's opens.
        #[test]
        fn a_token_follows_its_sessions_through_the_steps() {
            assert_eq!(messages(OFFICER_THEN_USER), Vec::<String>::new());
            assert_eq!(warnings(OFFICER_THEN_USER), Vec::<String>::new());

            let no_end = replaced(
                OFFICER_THEN_USER,
                "      admin_out:\n        action: end_session\n        backend: hsm\n        \
                 reads:\n          credential: \"${credential.hsm_admin}\"\n",
                "",
            );
            let found = messages(&no_end);
            assert!(
                found.iter().any(|m| m.contains("Step 'operator_in'")
                    && m.contains("login of step 'admin_in' is open")
                    && m.contains("'end_session'")),
                "{found:?}"
            );

            // The user signs, and does not generate.
            let as_user = replaced(
                &replaced(OFFICER_THEN_USER, HANDOVER, ""),
                "credential: \"${credential.hsm_admin}\"",
                "credential: \"${credential.hsm_operator}\"",
            );
            let found = messages(&as_user);
            assert!(
                found.iter().any(|m| m.contains(
                    "Step 'make' needs a session granting \
                                                  manage_keys"
                ) && m.contains("'${credential.hsm_admin}'")),
                "{found:?}"
            );

            // The officer generates, and does not sign.
            let found = messages(&replaced(OFFICER_THEN_USER, HANDOVER, ""));
            assert!(
                found.iter().any(|m| m.contains(
                    "Step 'sign' needs a session granting \
                                                  use_keys"
                ) && m.contains("'${credential.hsm_operator}'")),
                "{found:?}"
            );

            // Deleting needs the officer too.
            let deleting = replaced(
                OFFICER_THEN_USER,
                "        creates: signature\n",
                "        creates: signature\n      drop:\n        action: delete_key\n        \
                 backend: hsm\n        reads: \"${artifact.key}\"\n",
            );
            let found = messages(&deleting);
            assert!(
                found.iter().any(|m| m.contains(
                    "Step 'drop' needs a session granting \
                                                  manage_keys"
                )),
                "{found:?}"
            );
        }

        /// A login people make out of band is not Rite's, so a login Rite
        /// makes after it is no second login; left open past its last use,
        /// it is warned of.
        #[test]
        fn a_login_out_of_band_is_followed_and_warned_of_when_left_open() {
            let outside = replaced(
                &replaced(
                    OFFICER_THEN_USER,
                    "    principal: admin\n    source: entered\n",
                    "    principal: admin\n    source: out_of_band\n",
                ),
                "      admin_out:\n        action: end_session\n        backend: hsm\n        \
                 reads:\n          credential: \"${credential.hsm_admin}\"\n",
                "",
            );
            assert_eq!(messages(&outside), Vec::<String>::new());
            let found = warnings(&outside);
            assert!(
                found.iter().any(|w| w.contains("'hsm_admin'")
                    && w.contains("still open at step 'sign'")
                    && w.contains("last use at step 'make'")),
                "{found:?}"
            );
        }

        /// `end_session` ends a session open on its device, on a device
        /// where Rite can end one.
        #[test]
        fn a_session_is_ended_only_once_open_and_where_it_can_end() {
            let twice = replaced(
                OFFICER_THEN_USER,
                "      operator_in:\n",
                "      again:\n        action: end_session\n        backend: hsm\n        reads:\n  \
                 \x20       credential: \"${credential.hsm_admin}\"\n      operator_in:\n",
            );
            let found = messages(&twice);
            assert!(
                found.iter().any(
                    |m| m.contains("Step 'again' ends the session of 'hsm_admin'")
                        && m.contains("none is open")
                ),
                "{found:?}"
            );

            let on_card = replaced(
                OFFICER_THEN_USER,
                "materials:\n",
                "  card_pin:\n    backend: card\n    grants: [use_keys]\n    source: entered\n\
                 materials:\n",
            );
            let on_card = replaced(
                &on_card,
                "        creates: signature\n",
                "        creates: signature\n      pin_in:\n        action: authenticate\n        \
                 backend: card\n        reads:\n          credential: \"${credential.card_pin}\"\n\
                 \x20     pin_out:\n        action: end_session\n        backend: card\n        \
                 reads:\n          credential: \"${credential.card_pin}\"\n",
            );
            let found = messages(&on_card);
            assert!(
                found.iter().any(
                    |m| m.contains("Step 'pin_out' ends a session on backend 'card'")
                        && m.contains("'yubikey' device keeps it")
                ),
                "{found:?}"
            );
        }

        /// A token may take no label longer than its own, 32 bytes.
        #[test]
        fn a_long_label_on_a_token_is_warned() {
            assert!(
                !warnings(OFFICER_THEN_USER)
                    .iter()
                    .any(|w| w.contains("bytes"))
            );
            let long = replaced(
                OFFICER_THEN_USER,
                "label: ca }",
                "label: root-ca-2026-with-a-long-descriptive-name }",
            );
            let found = warnings(&long);
            assert!(
                found.iter().any(|w| w.contains("step 'make'")
                    && w.contains("with 41 bytes")
                    && w.contains("32 bytes at most")),
                "{found:?}"
            );
        }

        /// `grants` lists each grant once; `login` is for a device with
        /// more than one login; `principal` names someone.
        #[test]
        fn a_credential_declares_its_grants_login_and_principal_plainly() {
            for (from, to, expected) in [
                (
                    "grants: [use_keys]",
                    "grants: []",
                    "'hsm_operator' declares 'grants' with no grant",
                ),
                (
                    "grants: [use_keys]",
                    "grants: [use_keys, use_keys]",
                    "or with one twice",
                ),
                (
                    "principal: operator",
                    "principal: \"\"",
                    "'hsm_operator' declares an empty 'principal'",
                ),
            ] {
                let found = messages(&replaced(OFFICER_THEN_USER, from, to));
                assert!(
                    found.iter().any(|m| m.contains(expected)),
                    "{to}: {found:?}"
                );
            }
            let found = messages(&replaced(
                OFFICER_THEN_USER,
                "materials:\n",
                "  card_pin:\n    backend: card\n    grants: [use_keys]\n    login: user\n    \
                 source: entered\nmaterials:\n",
            ));
            assert!(
                found
                    .iter()
                    .any(|m| m.contains("'card_pin' declares 'login'")
                        && m.contains("(provider 'yubikey') has one login type")),
                "{found:?}"
            );
        }

        /// A token makes a private key only for a logged-in user, so
        /// generating one before any login is an error naming the
        /// credential to log in with.
        #[test]
        fn refuses_generating_on_a_token_before_a_login() {
            let generating = replaced(
                &on_token(ON_TOKEN),
                "      sign:\n",
                "      make:\n        action: generate_key\n        backend: token\n        \
                 with:\n          algorithm: ECDSA-P256\n        creates: ca_key\n      sign:\n",
            );
            let declared = replaced(
                &generating,
                "materials:\n",
                "credentials:\n  token_pin:\n    backend: token\n    grants: [manage_keys, \
                 use_keys]\n    source: entered\nmaterials:\n",
            );
            let found = messages(&declared);
            assert!(
                found.iter().any(|e| e.contains("'make'")
                    && e.contains("granting manage_keys")
                    && e.contains("'${credential.token_pin}'")),
                "{found:?}"
            );
            let after = pin_before(&declared, "make", "token");
            assert!(
                !messages(&after).iter().any(|e| e.contains("granting")),
                "{:?}",
                messages(&after)
            );
        }
    }

    mod oral_readback {
        use super::*;

        fn ceremony(steps: &str) -> String {
            format!(
                r#"version: "0.3"
name: "Readback Test"
backends:
  soft: {{ provider: openssl }}
roles:
  op: {{ name: "Operator" }}
parameters:
  serial: {{ type: string }}
sections:
  main:
    role: "${{role.op}}"
    steps:
{steps}
"#
            )
        }

        fn error_diags(yaml: &str) -> Vec<(Option<String>, String)> {
            let (_, _, diags) = analyze_str(yaml);
            diags
                .into_iter()
                .filter(|d| d.severity == Severity::Error)
                .map(|d| (d.span.map(|s| span_text(yaml, s).to_string()), d.message))
                .collect()
        }

        #[test]
        fn accepts_bytes_with_digest_kcv_and_literal_or_param_text() {
            let yaml = ceremony(
                r#"      gen_key:
        action: generate_key
        backend: soft
        with:
          algorithm: ECDSA-P256
        creates: kp
      gen_kek:
        action: generate_key
        backend: soft
        with:
          algorithm: AES-256
        creates: kek
      read_pub:
        action: oral_readback
        reads:
          value: "${artifact.kp.public}"
        with:
          digest: sha256
          format: hex
          characters: 32
      read_kcv:
        action: oral_readback
        reads:
          value: "${artifact.kek.kcv}"
        with:
          format: hex
      read_serial:
        action: oral_readback
        with:
          value: "RITE-USB-0007"
          format: nato
      read_param:
        action: oral_readback
        with:
          value: "${param.serial}"
          format: nato"#,
            );
            assert_eq!(error_diags(&yaml), Vec::<(Option<String>, String)>::new());
        }

        fn single_error(yaml: &str) -> (Option<String>, String) {
            let errs = error_diags(yaml);
            let mut iter = errs.into_iter();
            let first = iter.next().expect("expected one error diagnostic");
            assert!(iter.next().is_none(), "expected only one error diagnostic");
            first
        }

        #[test]
        fn requires_either_reads_value_or_with_value_with_distinct_messages() {
            let neither = ceremony(
                r"      empty:
        action: oral_readback
        with:
          format: hex",
            );
            let (span, msg) = single_error(&neither);
            assert_eq!(span.as_deref(), Some("empty"));
            assert!(
                msg.contains("requires either 'reads.value' or 'with.value'"),
                "{msg}"
            );

            let both = ceremony(
                r#"      gen_key:
        action: generate_key
        backend: soft
        with:
          algorithm: ECDSA-P256
        creates: kp
      both:
        action: oral_readback
        reads:
          value: "${artifact.kp.public}"
        with:
          value: "ABC""#,
            );
            let (span, msg) = single_error(&both);
            assert_eq!(span.as_deref(), Some("both"));
            assert!(
                msg.contains("cannot take both 'reads.value' and 'with.value'"),
                "{msg}"
            );
        }

        #[test]
        fn digest_with_with_value_reports_a_single_error() {
            let yaml = ceremony(
                r#"      bad_digest:
        action: oral_readback
        with:
          value: "ABC"
          digest: sha256"#,
            );
            let (span, msg) = single_error(&yaml);
            assert_eq!(span.as_deref(), Some("bad_digest"));
            assert!(
                msg.contains("'with.digest' applies only when 'oral_readback' reads 'value'"),
                "{msg}"
            );
        }

        #[test]
        fn refuses_artifact_references_in_with_value() {
            let yaml = ceremony(
                r#"      gen_key:
        action: generate_key
        backend: soft
        with:
          algorithm: ECDSA-P256
        creates: kp
      bad:
        action: oral_readback
        with:
          value: "${artifact.kp.public | sha256 | hex}""#,
            );
            let (span, msg) = single_error(&yaml);
            assert_eq!(span.as_deref(), Some("bad"));
            assert!(msg.contains("reads.value"), "{msg}");
        }

        #[test]
        fn refuses_secrets_and_bare_backend_keys_in_reads_value() {
            let secret = ceremony(
                r#"      enter:
        action: enter_secret
        with:
          message: "PIN"
        creates: pin
      bad_secret:
        action: oral_readback
        reads:
          value: "${artifact.pin}"
        with:
          digest: sha256"#,
            );
            let (span, msg) = single_error(&secret);
            assert_eq!(span.as_deref(), Some("bad_secret"));
            assert!(msg.contains("pin") && msg.contains("secret"), "{msg}");

            let bare_key = ceremony(
                r#"      gen_key:
        action: generate_key
        backend: soft
        with:
          algorithm: ECDSA-P256
        creates: kp
      bad_key:
        action: oral_readback
        reads:
          value: "${artifact.kp}""#,
            );
            let (span, msg) = single_error(&bare_key);
            assert_eq!(span.as_deref(), Some("bad_key"));
            assert!(msg.contains("kp") && msg.contains("backend_key"), "{msg}");
        }

        #[test]
        fn refuses_byte_formats_digest_and_bad_characters_on_text() {
            let yaml = ceremony(
                r#"      enter_txt:
        action: enter_value
        with:
          message: "Label"
        creates: label
      hex_on_literal:
        action: oral_readback
        with:
          value: "ABC"
          format: hex
      hex_on_param:
        action: oral_readback
        with:
          value: "${param.serial}"
          format: hex
      digest_on_text_artifact:
        action: oral_readback
        reads:
          value: "${artifact.label}"
        with:
          digest: sha256
          format: base32
      too_long:
        action: oral_readback
        with:
          value: "AB"
          characters: 5
      bad_char:
        action: oral_readback
        with:
          value: "AB@C"
          format: nato"#,
            );
            let errs = error_diags(&yaml);
            assert!(
                errs.iter().any(|(span, m)| {
                    span.as_deref() == Some("hex_on_literal") && m.contains("applies to bytes")
                }),
                "{errs:?}"
            );
            assert!(
                errs.iter().any(|(span, m)| {
                    span.as_deref() == Some("hex_on_param") && m.contains("applies to bytes")
                }),
                "{errs:?}"
            );
            assert!(
                errs.iter().any(|(span, m)| {
                    span.as_deref() == Some("digest_on_text_artifact")
                        && m.contains("binary artifacts")
                }),
                "{errs:?}"
            );
            assert!(
                errs.iter().any(|(span, m)| {
                    span.as_deref() == Some("digest_on_text_artifact")
                        && m.contains("applies to bytes")
                }),
                "{errs:?}"
            );
            assert!(
                errs.iter().any(|(span, m)| {
                    span.as_deref() == Some("too_long") && m.contains("exceeds")
                }),
                "{errs:?}"
            );
            assert!(
                errs.iter().any(|(span, m)| {
                    span.as_deref() == Some("bad_char")
                        && m.contains("NATO phonetic")
                        && !m.contains('@')
                }),
                "{errs:?}"
            );
        }
    }
}
