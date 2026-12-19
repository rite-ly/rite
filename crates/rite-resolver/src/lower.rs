//! YAML lowering: parse the Node tree, extract source spans, and deserialize ceremony types.

use crate::diagnostic::{
    Diagnostic, FieldSpan, ReferenceContext, ReferenceEntry, ReferenceTarget, Severity, Span,
    SpanMap, UnparsedExpression,
};
use crate::error::ResolveError;
use crate::schema::Ceremony;
use marked_yaml::Node;
use marked_yaml::types::{MarkedMappingNode, MarkedScalarNode};
use rite_model::expression::{Expression, RefType};
use rite_model::validate::{Anchor, Keyword, Pointer};
use rite_model::{ArtifactId, CredentialId, ParamId, RoleId, SectionId, StepId};
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// Maximum nesting depth accepted in ceremony YAML.
///
/// Real ceremony files nest a handful of levels; 64 is far beyond any
/// legitimate document while keeping every recursive walk over the tree
/// (deserialization, scalar coercion, expression parsing) bounded to a
/// stack depth that cannot overflow.
pub(crate) const MAX_YAML_DEPTH: usize = 64;

/// Parse ceremony YAML, build a `SpanMap`, and return structured diagnostics.
///
/// Always returns whatever spans could be collected even if deserialization fails.
/// Where the schema refuses part of the definition, the ceremony returned is the
/// rest of it, for resolution to report its own errors on; an error diagnostic
/// says the definition is refused.
pub(crate) fn lower_ceremony(
    path: Option<&Path>,
    yaml: &str,
) -> (Option<Ceremony>, SpanMap, Vec<Diagnostic>) {
    let mut diags = Vec::new();

    // Step A: parse YAML into a Node tree.
    // A quoted scalar is a string in YAML, so it is never read as a number
    // or a boolean.
    let options = marked_yaml::LoaderOptions::default().prevent_coercion(true);
    let node = match marked_yaml::parse_yaml_with_options(0, yaml, options) {
        Ok(n) => n,
        Err(load_err) => {
            diags.push(load_error_to_diagnostic(path, &load_err));
            return (None, SpanMap::default(), diags);
        }
    };

    // Reject pathological nesting before any recursive walk over the tree.
    // `from_node` (Step C), `typed_json`, and the expression parsing
    // downstream all recurse over this structure; a crafted file with hundreds
    // of nested sequences/mappings would otherwise overflow the stack and
    // abort the process — fatal for `rite-ls`, which re-parses on every
    // keystroke. The check itself recurses, but stops descending at the cap,
    // so its own depth is bounded.
    //
    // Residual limit: `marked_yaml::parse_yaml` above also recurses while
    // building the node tree. Flow-style nesting is stopped by the scanner's
    // own recursion limit (~255 levels, reported as a normal `ScanError`),
    // but block-style nesting only overflows around ~600 levels on a 2 MiB
    // thread stack — an upstream limit this guard runs too late to prevent.
    if exceeds_max_depth(&node, 0) {
        diags.push(Diagnostic {
            path: path.map(Path::to_owned),
            span: None,
            severity: Severity::Error,
            message: format!("YAML nesting exceeds the maximum depth of {MAX_YAML_DEPTH} levels"),
        });
        return (None, SpanMap::default(), diags);
    }

    // Step B: walk spans; always runs, even if Step C fails.
    let source = Source::new(yaml);
    let span_map = Lowerer::new(&source).walk(&node);

    diags.extend(hidden_characters(path, &source, &node));

    // The whole definition against its schema, which reports every key the
    // reader would drop and every field missing, each where it is.
    let (schema_diags, refused_at) = check_document(path, &source, &node);
    let refused = !schema_diags.is_empty();
    diags.extend(schema_diags);

    // Step C: serde deserialization from the same Node tree. Where the
    // schema refused the definition, it has said why, so the reader's own
    // error would repeat it. The reader then reads what the schema did not
    // refuse, so that the rest of the definition still resolves and its
    // errors are found with these: first without each refused value, then,
    // if a field it needs is among them, without each part holding one.
    //
    // An ID the schema refused is never read, since no ID type holds it: the
    // entry it names, or the field holding it, is left out from the start.
    let node = if refused_at.ids.is_empty() {
        node
    } else {
        without(&node, refused_at.ids)
    };
    let read = |node: &Node| {
        marked_yaml::from_node::<Ceremony>(node).map(|mut c| {
            type_json_scalars(&mut c, node);
            c.source_digest = rite_model::Sha256Digest::of(yaml.as_bytes());
            c
        })
    };
    let ceremony_opt = match read(&node) {
        Ok(c) => {
            diags.extend(number_diagnostics(path, &c, &span_map));
            Some(c)
        }
        Err(_) if refused => read(&without(&node, refused_at.values))
            .or_else(|_| read(&without(&node, refused_at.parts)))
            .ok(),
        Err(from_node_err) => {
            let span = from_node_err.start_mark().map(|m| Span {
                line: m.line(),
                column: m.column(),
                length: None,
            });
            diags.push(Diagnostic {
                path: path.map(Path::to_owned),
                span,
                severity: Severity::Error,
                message: from_node_err.to_string(),
            });
            None
        }
    };

    (ceremony_opt, span_map, diags)
}

/// Walks the YAML node tree once and accumulates the [`SpanMap`] used by the LSP
/// to enrich diagnostics with source locations and to power go-to-definition.
///
/// Owning `source` and `span_map` together avoids the parameter sprawl that
/// grows every time we add a new walked field.
struct Lowerer<'src> {
    source: &'src Source<'src>,
    span_map: SpanMap,
}

impl<'src> Lowerer<'src> {
    fn new(source: &'src Source<'src>) -> Self {
        Self {
            source,
            span_map: SpanMap::default(),
        }
    }

    /// The keys of the mapping under `field`, each with its span.
    fn key_spans(&self, mapping: &MarkedMappingNode, field: &str) -> Vec<(String, Span)> {
        mapping
            .get_mapping(field)
            .into_iter()
            .flat_map(|map| map.iter())
            .filter_map(|(key, _)| Some((key.as_str().to_string(), self.scalar_to_span(key)?)))
            .collect()
    }

    fn walk(mut self, node: &Node) -> SpanMap {
        let Some(mapping) = node.as_mapping() else {
            return self.span_map;
        };

        // Sections: mapping where keys are section IDs; each section contains nested steps.
        // A section, or anything else, whose ID is not one is left out: the
        // schema check reports it, and the reader leaves it out too.
        if let Some(sections_map) = mapping.get_mapping("sections") {
            for (section_id_scalar, section_node) in sections_map.iter() {
                let Some(section_id) = id::<SectionId>(section_id_scalar.as_str()) else {
                    continue;
                };
                if let Some(span) = self.scalar_to_span(section_id_scalar) {
                    self.span_map.sections.insert(section_id.clone(), span);
                }

                let Some(section_map) = section_node.as_mapping() else {
                    continue;
                };

                let section_context = ReferenceContext::Section(section_id);
                if let Some(val) = section_map.get_scalar("act") {
                    let act = id(val.as_str()).map(ReferenceTarget::Act);
                    self.push_reference(val, act, &section_context);
                }
                if let Some(val) = section_map.get_scalar("role") {
                    let role = id(extract_role_id(val.as_str())).map(ReferenceTarget::Role);
                    self.push_reference(val, role, &section_context);
                }
                if let Some(desc) = section_map.get_scalar("description") {
                    self.scan_expression_refs(desc, &section_context);
                }

                if let Some(steps_map) = section_map.get_mapping("steps") {
                    for (step_id_scalar, step_node) in steps_map.iter() {
                        self.walk_step(step_id_scalar, step_node);
                    }
                }
            }
        }

        // Roles: mapping where keys are role IDs.
        for (key, span) in self.key_spans(mapping, "roles") {
            if let Some(role) = id(&key) {
                self.span_map.roles.insert(role, span);
            }
        }

        // Acts: sequence of mappings, each with an "id" scalar.
        if let Some(acts_seq) = mapping.get_sequence("acts") {
            for act_node in acts_seq.iter() {
                if let Some(act_map) = act_node.as_mapping()
                    && let Some(id_scalar) = act_map.get_scalar("id")
                    && let Some(act) = id(id_scalar.as_str())
                    && let Some(span) = node_to_span(act_node)
                {
                    self.span_map.acts.insert(act, span);
                }
            }
        }

        // Parameters, materials and credentials: mappings keyed by ID.
        for (key, span) in self.key_spans(mapping, "parameters") {
            if let Some(param) = id(&key) {
                self.span_map.params.insert(param, span);
            }
        }
        for (key, span) in self.key_spans(mapping, "materials") {
            if let Some(material) = id(&key) {
                self.span_map.materials.insert(material, span);
            }
        }
        for (key, span) in self.key_spans(mapping, "credentials") {
            if let Some(credential) = id(&key) {
                self.span_map.credentials.insert(credential, span);
            }
        }

        // Backends: mapping where keys are backend names.
        if let Some(backends_map) = mapping.get_mapping("backends") {
            for (key_scalar, backend_node) in backends_map.iter() {
                if let Some(span) = self.scalar_to_span(key_scalar) {
                    self.span_map
                        .backends
                        .insert(key_scalar.as_str().to_string(), span);
                }
                if let Some(backend_map) = backend_node.as_mapping() {
                    self.record_enum_value(backend_map, "provider");
                }
            }
        }

        // Outputs: mapping where keys are output IDs.
        if let Some(outputs_map) = mapping.get_mapping("output") {
            for (key_scalar, _) in outputs_map.iter() {
                if let Some(output) = id(key_scalar.as_str())
                    && let Some(span) = self.scalar_to_span(key_scalar)
                {
                    self.span_map.outputs.insert(output, span);
                }
            }
        }

        self.span_map
    }

    fn walk_step(&mut self, step_id_scalar: &MarkedScalarNode, step_node: &Node) {
        let Some(step_id) = id::<StepId>(step_id_scalar.as_str()) else {
            return;
        };
        if let Some(span) = self.scalar_to_span(step_id_scalar) {
            self.span_map.steps.insert(step_id.clone(), span);
        }

        let Some(step_map) = step_node.as_mapping() else {
            return;
        };

        self.record_enum_value(step_map, "action");

        let step_context = ReferenceContext::Step(step_id);
        if let Some(val) = step_map.get_scalar("role") {
            let role = id(extract_role_id(val.as_str())).map(ReferenceTarget::Role);
            self.push_reference(val, role, &step_context);
        }
        if let Some(val) = step_map.get_scalar("backend") {
            let backend = ReferenceTarget::Backend(val.as_str().to_string());
            self.push_reference(val, Some(backend), &step_context);
        }
        if let Some(val) = step_map.get_scalar("creates") {
            let artifact = id::<ArtifactId>(extract_artifact_name(val.as_str()));
            if let Some(artifact) = &artifact
                && let Some(span) = self.scalar_to_span(val)
            {
                self.span_map.artifacts.insert(artifact.clone(), span);
            }
            let target = artifact.map(ReferenceTarget::Artifact);
            self.push_reference(val, target, &step_context);
        }
        if let Some(reads_node) = step_map.get_node("reads") {
            self.walk_reads(reads_node, &step_context);
        }
        if let Some(desc) = step_map.get_scalar("description") {
            self.scan_expression_refs(desc, &step_context);
        }
        if let Some(with_map) = step_map.get_mapping("with") {
            for (_, val_node) in with_map.iter() {
                if let Some(scalar) = val_node.as_scalar() {
                    self.scan_expression_refs(scalar, &step_context);
                }
            }
        }
        if let Some((key, with_node)) = step_map.iter().find(|(key, _)| key.as_str() == "with") {
            let mut fields = HashMap::new();
            self.record_fields(&mut fields, Pointer::root(), Some(key), with_node);
            self.span_map
                .with_fields
                .insert(StepId::new(step_id_scalar.as_str()), fields);
        }
    }

    /// Record the key and value span of `node` and of everything under it,
    /// by JSON pointer. The depth guard has run, so the recursion is bounded.
    fn record_fields(
        &self,
        fields: &mut HashMap<Pointer, FieldSpan>,
        at: Pointer,
        key: Option<&MarkedScalarNode>,
        node: &Node,
    ) {
        let value = match node.as_scalar() {
            Some(scalar) => self.scalar_to_span(scalar),
            None => node_to_span(node),
        };
        if let Some(map) = node.as_mapping() {
            for (child_key, child) in map.iter() {
                self.record_fields(fields, at.join(child_key.as_str()), Some(child_key), child);
            }
        } else if let Some(items) = node.as_sequence() {
            for (index, child) in items.iter().enumerate() {
                self.record_fields(fields, at.join(&index.to_string()), None, child);
            }
        }
        let key = key.and_then(|key| self.scalar_to_span(key));
        fields.insert(at, FieldSpan { key, value });
    }

    fn walk_reads(&mut self, reads_node: &Node, step_context: &ReferenceContext) {
        if let Some(scalar) = reads_node.as_scalar() {
            // Single artifact reference: `reads: "${artifact.x}"`.
            self.push_reference(scalar, read_target(scalar.as_str()), step_context);
        } else if let Some(reads_map) = reads_node.as_mapping() {
            // Named inputs: `reads: { key_to_wrap: "...", wrapping_key: "..." }`,
            // where a value is one reference or a list of them.
            for (_, val_node) in reads_map.iter() {
                let mut push = |scalar: &MarkedScalarNode| {
                    self.push_reference(scalar, read_target(scalar.as_str()), step_context);
                };
                if let Some(scalar) = val_node.as_scalar() {
                    push(scalar);
                } else if let Some(seq) = val_node.as_sequence() {
                    for scalar in seq.iter().filter_map(Node::as_scalar) {
                        push(scalar);
                    }
                }
            }
        }
    }

    /// Scan a scalar value for `${...}` occurrences.
    ///
    /// An occurrence that parses and names a declaration gets a `ReferenceEntry`
    /// so the LSP can navigate to it. One that does not parse gets an
    /// `UnparsedExpression` instead, so the resolver's diagnostic about it can
    /// underline the occurrence. Nested property paths like
    /// `${artifact.keypair.private}` parse but get neither: handle them at the
    /// expression-parser level when richer go-to-definition is needed.
    #[allow(clippy::arithmetic_side_effects)]
    fn scan_expression_refs(&mut self, scalar: &MarkedScalarNode, context: &ReferenceContext) {
        let Some(base) = self.scalar_to_span(scalar) else {
            return;
        };
        let text = scalar.as_str();
        let mut search_from = 0;
        while let Some(rel_start) = text.get(search_from..).and_then(|s| s.find("${")) {
            let abs_start = search_from + rel_start;
            let after_open = abs_start + 2; // skip "${"
            let end = match text.get(after_open..).and_then(|s| s.find('}')) {
                Some(close_offset) => after_open + close_offset + 1,
                // Nothing closes it, so the occurrence runs to the end.
                None => text.len(),
            };
            let Some(value) = text.get(abs_start..end) else {
                break;
            };
            // Spans count characters; `abs_start` and `end` are bytes.
            let span = Span {
                line: base.line,
                column: base.column + text.get(..abs_start).map_or(0, |t| t.chars().count()),
                length: Some(value.chars().count()),
            };

            // The parse already worked out the namespace, the name, and whether
            // a property follows. Reading them off the `Reference` keeps this
            // walker and the parser agreeing on what a reference is.
            match rite_model::expression::parse_expression(value) {
                None => self.span_map.unparsed_expressions.push(UnparsedExpression {
                    span,
                    context: context.clone(),
                    value: value.to_string(),
                }),
                Some(Expression::Reference(reference)) if reference.property.is_none() => {
                    let name = reference.name.as_str();
                    let target = match reference.ref_type {
                        RefType::Param => ReferenceTarget::Param(ParamId::new(name)),
                        RefType::Role => ReferenceTarget::Role(RoleId::new(name)),
                        RefType::Artifact => ReferenceTarget::Artifact(ArtifactId::new(name)),
                        RefType::Credential => ReferenceTarget::Credential(CredentialId::new(name)),
                    };
                    self.span_map.references.push(ReferenceEntry {
                        span,
                        target,
                        context: context.clone(),
                        value: value.to_string(),
                    });
                }
                // A property path or a pipeline: it parses, but the editor
                // cannot jump anywhere from it on its own.
                Some(_) => {}
            }

            search_from = end;
        }
    }

    /// Push a reference entry for a scalar value node (for fields like `role:`,
    /// `backend:`, `act:`, `creates:`, `reads:`). A value that names no ID
    /// points nowhere, and is kept with the unparsed expressions so that the
    /// error about it can still underline it.
    fn push_reference(
        &mut self,
        val: &MarkedScalarNode,
        target: Option<ReferenceTarget>,
        context: &ReferenceContext,
    ) {
        let Some(span) = self.scalar_to_span(val) else {
            return;
        };
        let context = context.clone();
        let value = val.as_str().to_string();
        match target {
            Some(target) => self.span_map.references.push(ReferenceEntry {
                span,
                target,
                context,
                value,
            }),
            None => self.span_map.unparsed_expressions.push(UnparsedExpression {
                span,
                context,
                value,
            }),
        }
    }

    /// Build a `Span` for a scalar value, with column at the first content character
    /// and length covering the scalar text.
    ///
    /// Record the value span of a mapping entry whose value picks from a
    /// fixed enum (currently `action:` and `provider:`). Silently skips
    /// if the key is absent or the value is not a scalar.
    fn record_enum_value(&mut self, map: &marked_yaml::types::MarkedMappingNode, key: &str) {
        if let Some(scalar) = map.get_scalar(key)
            && let Some(span) = self.scalar_to_span(scalar)
        {
            self.span_map.enum_values.push(span);
        }
    }

    /// For quoted scalars `marked_yaml` places the START marker at the opening quote,
    /// but `scalar.as_str()` returns the content without the quotes, so we shift the
    /// column by 1 when the source character is `"` or `'`. This keeps character
    /// offsets within `as_str()` aligned with the source for both quoted and
    /// unquoted scalars.
    fn scalar_to_span(&self, scalar: &MarkedScalarNode) -> Option<Span> {
        scalar_span(self.source, scalar)
    }
}

/// The YAML text, by line, to read the character at a marker.
struct Source<'a> {
    lines: Vec<&'a str>,
}

impl<'a> Source<'a> {
    fn new(yaml: &'a str) -> Self {
        Self {
            lines: yaml.lines().collect(),
        }
    }

    /// The character at a 1-indexed line and column, as a marker counts them.
    fn char_at(&self, line: usize, column: usize) -> Option<char> {
        self.lines
            .get(line.checked_sub(1)?)?
            .chars()
            .nth(column.checked_sub(1)?)
    }
}

/// The span of `scalar`'s text in the source, from its first content character.
fn scalar_span(source: &Source, scalar: &MarkedScalarNode) -> Option<Span> {
    let m = scalar.span().start()?;
    let is_quoted = source
        .char_at(m.line(), m.column())
        .is_some_and(|c| c == '"' || c == '\'');
    let column = if is_quoted {
        m.column().saturating_add(1)
    } else {
        m.column()
    };
    Some(Span {
        line: m.line(),
        column,
        length: Some(scalar.as_str().chars().count()),
    })
}

/// Whether a definition may not hold `c`: a control other than tab and
/// line feed, or a bidirectional embedding, override or isolate.
///
/// A control can move the cursor or rewrite the screen where the text is
/// shown. A bidirectional override shows text in another order than it is
/// read. Either can make a reviewer approve a definition that does not say
/// what it shows. The left-to-right, right-to-left and Arabic letter marks
/// are accepted: right-to-left text needs them, and they only place the
/// punctuation and spaces next to them. Terminal output still escapes them,
/// with the rest: see `rite_runtime::terminal`.
fn is_hidden(c: char) -> bool {
    match c {
        '\t' | '\n' => false,
        '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => true,
        c => c.is_control(),
    }
}

/// An error for each line of `source` holding a hidden character, comments
/// included, and for each value or key in `node` that an escape such as
/// `"\e"` gives one. See [`is_hidden`].
fn hidden_characters(path: Option<&Path>, source: &Source, node: &Node) -> Vec<Diagnostic> {
    let diagnostic = |span: Span, c: char| Diagnostic {
        path: path.map(Path::to_owned),
        span: Some(span),
        severity: Severity::Error,
        message: format!(
            "U+{:04X} is not accepted in a definition: a control or bidirectional character \
             can make text show differently from what it is",
            u32::from(c)
        ),
    };
    let mut lines = HashSet::new();
    let mut diags = Vec::new();
    for (index, line) in source.lines.iter().enumerate() {
        if let Some((column, c)) = line.chars().enumerate().find(|(_, c)| is_hidden(*c)) {
            let line = index.saturating_add(1);
            lines.insert(line);
            let column = column.saturating_add(1);
            let span = Span {
                line,
                column,
                length: Some(1),
            };
            diags.push(diagnostic(span, c));
        }
    }
    each_scalar(node, &mut |scalar| {
        if let Some(c) = scalar.as_str().chars().find(|c| is_hidden(*c))
            && let Some(span) = scalar_span(source, scalar)
            && !lines.contains(&span.line)
        {
            diags.push(diagnostic(span, c));
        }
    });
    diags.sort_by_key(|diag| diag.span.map(|span| (span.line, span.column)));
    diags
}

/// Call `visit` on every key and scalar value in `node`. The recursion is
/// bounded by [`exceeds_max_depth`], checked before.
fn each_scalar(node: &Node, visit: &mut impl FnMut(&MarkedScalarNode)) {
    if let Some(scalar) = node.as_scalar() {
        visit(scalar);
    } else if let Some(map) = node.as_mapping() {
        for (key, value) in map.iter() {
            visit(key);
            each_scalar(value, visit);
        }
    } else if let Some(items) = node.as_sequence() {
        for item in items.iter() {
            each_scalar(item, visit);
        }
    }
}

/// What the schema refused in a definition, by where it is.
#[derive(Default)]
struct Refused {
    /// Each value the schema does not take, and each object missing a field
    /// it requires that has no field the schema refused: removing the value
    /// leaves the rest as it is, and an object missing a field is left to
    /// the reader. An unknown key is not here, since the reader drops it.
    values: Vec<Pointer>,
    /// Each ID the schema refused: an entry whose key is not one, and a
    /// field whose value is not one. No ID type holds them, so they are
    /// never read.
    ids: Vec<Pointer>,
    /// The step, section, role, parameter, material, output, backend or
    /// duty holding each of them.
    parts: Vec<Pointer>,
}

/// Every way the definition in `node` fails the ceremony schema, each
/// pointing at the key or value it is about, in the order they are written,
/// and what the schema refused there.
fn check_document(path: Option<&Path>, source: &Source, node: &Node) -> (Vec<Diagnostic>, Refused) {
    let diagnostic = |span, message| Diagnostic {
        path: path.map(Path::to_owned),
        span,
        severity: Severity::Error,
        message,
    };
    let check = match crate::document::ceremony_check() {
        Ok(check) => check,
        Err(error) => {
            return (
                vec![diagnostic(None, error.to_string())],
                Refused::default(),
            );
        }
    };
    let mut document = typed_json(node);
    crate::document::normalize(&mut document);
    let mut reported = HashSet::new();
    let mut refused = Refused::default();
    let identifier = Pointer::parse("/$defs/Identifier");
    let mut diags: Vec<Diagnostic> = check
        .validate(&document)
        .into_iter()
        .filter_map(|violation| {
            let (place, within) = crate::document::place(&violation.instance_path);
            let at = &violation.instance_path;
            match violation.keyword {
                Keyword::AdditionalProperties { .. } => {}
                Keyword::PropertyNames { ref name } => {
                    refused.ids.push(at.join(name));
                }
                _ if violation.schema_path.starts_with(&identifier) => {
                    refused.ids.push(at.clone());
                    refused.parts.push(part(at, &within));
                }
                Keyword::Required { .. } => {
                    refused.parts.push(part(at, &within));
                }
                _ => {
                    refused.values.push(at.clone());
                    refused.parts.push(part(at, &within));
                }
            }
            let message = check.message_in(&document, &violation, &place, &within);
            let (at, anchor) = violation.anchor();
            let span = span_at(source, node, &at, anchor);
            // Two keywords can say the same thing about one entry.
            let key = (message.clone(), span.map(|span| (span.line, span.column)));
            reported.insert(key).then(|| diagnostic(span, message))
        })
        .collect();
    diags.sort_by_key(|diag| diag.span.map(|span| (span.line, span.column)));
    (diags, refused)
}

/// The part of the definition holding `at`, where `at` is at `within` in it.
/// Where that is the definition itself, an entry of one of its lists, such
/// as an act, is the part: the definition is never left out.
fn part(at: &Pointer, within: &Pointer) -> Pointer {
    let segments = at.segments();
    let mut length = segments.len().saturating_sub(within.segments().len());
    if length == 0
        && let [_, index, _, ..] = segments
        && index.parse::<usize>().is_ok()
    {
        length = 2;
    }
    segments
        .get(..length)
        .unwrap_or_default()
        .iter()
        .fold(Pointer::root(), |pointer, segment| pointer.join(segment))
}

/// `node` without the entries at `refused`. The definition itself is never
/// removed, and an entry of a list is removed after those that follow it, so
/// that each index still names what it did.
fn without(node: &Node, mut refused: Vec<Pointer>) -> Node {
    let order = |pointer: &Pointer| {
        pointer
            .segments()
            .iter()
            .map(|segment| (segment.parse::<usize>().ok(), segment.clone()))
            .collect::<Vec<_>>()
    };
    refused.sort_by_key(|pointer| std::cmp::Reverse(order(pointer)));
    let mut node = node.clone();
    for pointer in &refused {
        if let Some((last, parents)) = pointer.segments().split_last() {
            remove(&mut node, parents, last);
        }
    }
    node
}

/// Remove the entry `last` of the map or list at `parents` in `node`, if it
/// is there.
fn remove(node: &mut Node, parents: &[String], last: &str) {
    let mut current = node;
    for segment in parents {
        let next = if current.as_mapping().is_some() {
            current
                .as_mapping_mut()
                .and_then(|map| map.get_mut(&MarkedScalarNode::from(segment.as_str())))
        } else {
            current
                .as_sequence_mut()
                .and_then(|items| items.get_mut(segment.parse::<usize>().ok()?))
        };
        let Some(next) = next else {
            return;
        };
        current = next;
    }
    if let Some(map) = current.as_mapping_mut() {
        map.remove(&MarkedScalarNode::from(last));
    } else if let (Some(items), Ok(index)) = (current.as_sequence_mut(), last.parse::<usize>())
        && index < items.len()
    {
        items.remove(index);
    }
}

/// The span of the key or the value at `at` in `node`.
///
/// Where `at` names nothing written, as an empty `reads:` the check reads in
/// for one left out, it is the key of the nearest entry that is written.
fn span_at(source: &Source, node: &Node, at: &Pointer, anchor: Anchor) -> Option<Span> {
    let mut segments = at.segments();
    let mut anchor = anchor;
    loop {
        if let Some(span) = locate(source, node, segments, anchor) {
            return Some(span);
        }
        segments = segments.split_last()?.1;
        anchor = Anchor::Key;
    }
}

/// The span of the key or the value the path `segments` leads to in `node`,
/// if it is written. A map or a list as a value is shown by its key, since
/// it starts on the next line, and so is a key with nothing after it; an
/// entry of a list has no key, so its first key is used, and so is the
/// document's.
fn locate(source: &Source, node: &Node, segments: &[String], anchor: Anchor) -> Option<Span> {
    let mut current = node;
    let mut key = None;
    for segment in segments {
        if let Some(map) = current.as_mapping() {
            let (entry_key, value) = map.iter().find(|(k, _)| k.as_str() == segment)?;
            key = Some(entry_key);
            current = value;
        } else {
            current = current.as_sequence()?.get(segment.parse::<usize>().ok()?)?;
            key = None;
        }
    }
    let key_span = key.and_then(|key| scalar_span(source, key));
    let first_key = || {
        current
            .as_mapping()
            .and_then(|map| map.iter().next())
            .and_then(|(key, _)| scalar_span(source, key))
    };
    let value = || match current.as_scalar() {
        Some(scalar) if !scalar.as_str().is_empty() => scalar_span(source, scalar),
        Some(_) | None => key_span
            .or_else(first_key)
            .or_else(|| node_to_span(current)),
    };
    if anchor == Anchor::Key {
        key_span.or_else(value)
    } else {
        value()
    }
}

/// Check whether the node tree nests deeper than [`MAX_YAML_DEPTH`].
///
/// Returns as soon as the cap is hit, so the recursion here is bounded to
/// `MAX_YAML_DEPTH` frames regardless of input.
fn exceeds_max_depth(node: &Node, depth: usize) -> bool {
    if depth >= MAX_YAML_DEPTH {
        return true;
    }
    let child_depth = depth.saturating_add(1);
    if let Some(map) = node.as_mapping() {
        map.iter().any(|(_, v)| exceeds_max_depth(v, child_depth))
    } else if let Some(seq) = node.as_sequence() {
        seq.iter().any(|v| exceeds_max_depth(v, child_depth))
    } else {
        false
    }
}

/// Extract a plain role ID from either `"${role.id}"` expression syntax or a bare ID.
fn extract_role_id(raw: &str) -> &str {
    raw.strip_prefix("${role.")
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(raw)
}

/// What a `reads:` value names: a credential for `${credential.x}`, an
/// artifact otherwise. A property, as in `${credential.x.value}` or
/// `${artifact.shares.share_1}`, is left out: the reference is to `x` or
/// `shares`. Nothing, when the name is not an ID.
fn read_target(raw: &str) -> Option<ReferenceTarget> {
    fn without_property(path: &str) -> &str {
        path.split_once('.').map_or(path, |(name, _)| name)
    }
    if let Some(path) = raw
        .strip_prefix("${credential.")
        .and_then(|s| s.strip_suffix('}'))
    {
        return id(without_property(path)).map(ReferenceTarget::Credential);
    }
    id(without_property(extract_artifact_name(raw))).map(ReferenceTarget::Artifact)
}

/// The ID `raw` names, if it is one.
fn id<T: for<'a> TryFrom<&'a str>>(raw: &str) -> Option<T> {
    T::try_from(raw).ok()
}

/// Extract a plain artifact name from either `"${artifact.name}"` syntax or a bare name.
fn extract_artifact_name(raw: &str) -> &str {
    raw.strip_prefix("${artifact.")
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(raw)
}

fn node_to_span(node: &Node) -> Option<Span> {
    node.span().start().map(|m| Span {
        line: m.line(),
        column: m.column(),
        length: None,
    })
}

fn load_error_to_diagnostic(path: Option<&Path>, err: &marked_yaml::LoadError) -> Diagnostic {
    let location = extract_load_error_location(err);
    Diagnostic {
        path: path.map(Path::to_owned),
        span: location.map(|(line, column)| Span {
            line,
            column,
            length: None,
        }),
        severity: Severity::Error,
        message: err.to_string(),
    }
}

fn extract_load_error_location(err: &marked_yaml::LoadError) -> Option<(usize, usize)> {
    use marked_yaml::LoadError;
    match err {
        LoadError::TopLevelMustBeMapping(m)
        | LoadError::TopLevelMustBeSequence(m)
        | LoadError::UnexpectedAnchor(m)
        | LoadError::MappingKeyMustBeScalar(m)
        | LoadError::UnexpectedTag(m)
        | LoadError::ScanError(m, _) => Some((m.line(), m.column())),
        LoadError::DuplicateKey(_) => None,
    }
}

/// Give the `serde_json::Value` fields of a ceremony their YAML types.
///
/// `marked-yaml` deserializes every scalar into a `Value` as a string. The
/// node tree still knows which scalars were quoted, so these fields are
/// rebuilt from it: a plain scalar takes its YAML core schema type and a
/// quoted one stays a string, as YAML says. `"0042"` is text and `0042` a
/// number.
fn type_json_scalars(ceremony: &mut Ceremony, node: &Node) {
    let Some(root) = node.as_mapping() else {
        return;
    };
    for (section_id, section_node) in root
        .get_mapping("sections")
        .into_iter()
        .flat_map(|m| m.iter())
    {
        let Some(section) = ceremony.sections.get_mut(section_id.as_str()) else {
            continue;
        };
        let steps = section_node
            .as_mapping()
            .and_then(|m| m.get_mapping("steps"));
        for (step_id, step_node) in steps.into_iter().flat_map(|m| m.iter()) {
            let (Some(step), Some(fields)) = (
                section.steps.get_mut(step_id.as_str()),
                step_node.as_mapping(),
            ) else {
                continue;
            };
            // `with:` or `reads:` with nothing after it, or `~`, is YAML's
            // null: a step that gives no parameters, or reads nothing, as one
            // without the key.
            if let Some(with) = fields.get_node("with") {
                let typed = typed_json(with);
                step.with = (!typed.is_null()).then_some(typed);
            }
            if let Some(reads) = fields.get_node("reads") {
                let typed = typed_json(reads);
                step.reads = (!typed.is_null()).then_some(typed);
            }
        }
    }
    for (name, param_node) in root
        .get_mapping("parameters")
        .into_iter()
        .flat_map(|m| m.iter())
    {
        let default = param_node.as_mapping().and_then(|m| m.get_node("default"));
        if let (Some(param), Some(default)) = (ceremony.parameters.get_mut(name.as_str()), default)
        {
            param.default = Some(typed_json(default));
        }
    }
}

/// A node as JSON, each plain scalar typed by the YAML core schema.
///
/// The depth guard in `lower_ceremony` has rejected trees nested past
/// [`MAX_YAML_DEPTH`], so the recursion is bounded.
pub(crate) fn typed_json(node: &Node) -> serde_json::Value {
    if let Some(scalar) = node.as_scalar() {
        let text = scalar.as_str();
        let typed = if !scalar.may_coerce() {
            None
        } else if text.is_empty() {
            // A key with nothing after it.
            Some(serde_json::Value::Null)
        } else {
            coerce_scalar(text)
        };
        typed.unwrap_or_else(|| serde_json::Value::String(text.to_string()))
    } else if let Some(map) = node.as_mapping() {
        serde_json::Value::Object(
            map.iter()
                .map(|(key, value)| (key.as_str().to_string(), typed_json(value)))
                .collect(),
        )
    } else if let Some(items) = node.as_sequence() {
        serde_json::Value::Array(items.iter().map(typed_json).collect())
    } else {
        serde_json::Value::Null
    }
}

/// Errors for numbers in step values and parameter defaults that the
/// transcript cannot record: a number there reaches the transcript, which
/// holds integers within `±(2^53 - 1)` only.
fn number_diagnostics(
    path: Option<&Path>,
    ceremony: &Ceremony,
    spans: &SpanMap,
) -> Vec<Diagnostic> {
    let mut diags = Vec::new();
    let mut check = |value: &serde_json::Value, what: String, span: Option<Span>| {
        if let Err(e) = rite_model::check_numbers(value) {
            diags.push(Diagnostic {
                path: path.map(Path::to_owned),
                span,
                severity: Severity::Error,
                message: format!("{what}: {e}; numbers are integers within ±(2^53 - 1)"),
            });
        }
    };
    for section in ceremony.sections.values() {
        for (name, step) in &section.steps {
            let span = spans.steps.get(&StepId::new(name)).copied();
            if let Some(with) = &step.with {
                check(with, format!("step '{name}' `with`"), span);
            }
            if let Some(reads) = &step.reads {
                check(reads, format!("step '{name}' `reads`"), span);
            }
        }
    }
    let mut params: Vec<_> = ceremony.parameters.iter().collect();
    params.sort_by_key(|(name, _)| *name);
    for (name, param) in params {
        if let Some(default) = &param.default {
            let span = spans.params.get(&ParamId::new(name)).copied();
            check(default, format!("parameter '{name}' default"), span);
        }
    }
    diags
}

/// Try to coerce a YAML scalar string to its typed JSON equivalent.
/// Follows YAML 1.2 core schema rules.
fn coerce_scalar(s: &str) -> Option<serde_json::Value> {
    if matches!(s, "null" | "Null" | "NULL" | "~") {
        return Some(serde_json::Value::Null);
    }
    if matches!(s, "true" | "True" | "TRUE") {
        return Some(serde_json::Value::Bool(true));
    }
    if matches!(s, "false" | "False" | "FALSE") {
        return Some(serde_json::Value::Bool(false));
    }
    if let Ok(n) = s.parse::<i64>() {
        return Some(serde_json::Value::Number(n.into()));
    }
    if let Ok(f) = s.parse::<f64>()
        && let Some(n) = serde_json::Number::from_f64(f)
    {
        return Some(serde_json::Value::Number(n));
    }
    None
}

/// The error a diagnostic found while reading the definition is, for a
/// caller that reports errors rather than diagnostics.
pub(crate) fn diagnostic_to_resolve_error(d: Diagnostic) -> ResolveError {
    ResolveError::Definition {
        message: d.message,
        location: d.span.map(|s| (s.line, s.column)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_helpers::{annotate, span_text};
    use rite_model::{MaterialId, OutputId};

    #[test]
    fn declaration_spans_cover_full_identifier() {
        // This test verifies that every declaration span carries the token length so
        // that editors underline the full identifier, not just the first character.
        let yaml = r#"
version: "0.3"
name: "Test"
roles:
  alice: {}
parameters:
  my_param:
    type: text
sections:
  main:
    steps:
      my_step:
        action: confirm
"#;
        let (_, span_map, _) = lower_ceremony(None, yaml);

        let alice = *span_map
            .roles
            .get(&RoleId::new("alice"))
            .expect("alice role span");
        assert_eq!(
            annotate(yaml, alice),
            "  alice: {}\n  ^^^^^",
            "role span must cover the full identifier"
        );

        let my_param = *span_map
            .params
            .get(&ParamId::new("my_param"))
            .expect("my_param span");
        assert_eq!(
            annotate(yaml, my_param),
            "  my_param:\n  ^^^^^^^^",
            "parameter span must cover the full identifier"
        );

        let main = *span_map
            .sections
            .get(&SectionId::new("main"))
            .expect("main section span");
        assert_eq!(
            annotate(yaml, main),
            "  main:\n  ^^^^",
            "section span must cover the full identifier"
        );

        let my_step = *span_map
            .steps
            .get(&StepId::new("my_step"))
            .expect("my_step span");
        assert_eq!(
            annotate(yaml, my_step),
            "      my_step:\n      ^^^^^^^",
            "step span must cover the full identifier"
        );
    }

    #[test]
    fn numbers_the_transcript_cannot_record_are_errors() {
        let yaml = r#"
version: "0.3"
name: "Test"
roles:
  alice: {}
parameters:
  serial:
    type: integer
    default: 9007199254740992
sections:
  main:
    role: ${role.alice}
    steps:
      ratio:
        action: attest
        with:
          statement: "ok"
          weight: 1.5
      fine:
        action: attest
        with:
          statement: "ok"
          count: 9007199254740991
"#;
        let (_, _, diags) = lower_ceremony(None, yaml);
        let errors: Vec<(&str, &str)> = diags
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .map(|d| {
                let span = d.span.expect("a span");
                (d.message.as_str(), span_text(yaml, span))
            })
            .collect();
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(
            errors.iter().any(|(m, at)| m.contains("step 'ratio'")
                && m.contains("not an integer")
                && *at == "ratio"),
            "{errors:?}"
        );
        assert!(
            errors.iter().any(|(m, at)| m.contains("parameter 'serial'")
                && m.contains("beyond")
                && *at == "serial"),
            "{errors:?}"
        );
    }

    #[test]
    fn a_declared_id_must_be_one_a_reference_can_name() {
        let yaml = r#"
version: "0.3"
name: "Test"
acts:
  - id: act-one
roles:
  lead-officer: {}
sections:
  setup:
    steps:
      gen key:
        action: confirm
        creates: my.key
"#;
        let found = errors(yaml);
        let message = |text: &str| {
            found
                .iter()
                .find_map(|(at, message)| (at == text).then(|| message.clone()))
                .unwrap_or_else(|| panic!("nothing underlines '{text}': {found:?}"))
        };
        for text in ["act-one", "lead-officer", "gen key", "my.key"] {
            assert!(
                message(text).ends_with(&format!("found '{text}'")),
                "{found:?}"
            );
        }
        assert!(message("lead-officer").starts_with("'roles': an ID must"));
        assert!(message("gen key").starts_with("'steps' in section 'setup': "));
    }

    /// An act whose ID is refused is left out, and the rest of the
    /// definition still resolves, so its own errors are found too.
    #[test]
    fn a_refused_act_id_leaves_the_rest_readable() {
        let yaml = r#"
version: "0.3"
name: "Test"
acts:
  - id: act-one
roles:
  officer: {}
sections:
  s:
    steps:
      st:
        action: confirm
"#;
        let (ceremony, _, diags) = lower_ceremony(None, yaml);
        let ceremony = ceremony.expect("the rest of the definition reads");
        assert!(ceremony.acts.is_empty());
        assert!(ceremony.sections.contains_key("s"));
        assert_eq!(
            diags
                .iter()
                .filter(|d| d.severity == Severity::Error)
                .count(),
            1,
            "{diags:?}"
        );
    }

    #[test]
    fn a_backend_name_is_an_id() {
        let yaml = r#"
version: "0.3"
name: "Test"
backends:
  root_ca:
    provider: mock
  root-ca:
    provider: mock
roles: {}
sections: {}
"#;
        let found = errors(yaml);
        let [(at, message)] = found.as_slice() else {
            panic!("{found:?}");
        };
        assert_eq!(at, "root-ca");
        assert!(message.starts_with("'backends': an ID must"), "{message}");
    }

    #[test]
    fn a_control_or_bidi_override_is_refused_wherever_it_is() {
        let yaml = "version: \"0.3\"\n\
                    name: \"red \\e[31m\"\n\
                    # looks harmless \u{202e} but is not\n\
                    roles: {}\n\
                    sections: {}\n\
                    description: \"tab\\tand line\\nare fine\"\n";
        let found = errors(yaml);
        let [(escaped, first), (comment, second)] = found.as_slice() else {
            panic!("{found:?}");
        };
        assert!(escaped.starts_with("red \\e"), "{escaped}");
        assert!(first.starts_with("U+001B is not accepted"), "{first}");
        assert_eq!(comment, "\u{202e}");
        assert!(second.starts_with("U+202E is not accepted"), "{second}");
    }

    /// Right-to-left text uses the directional marks, and a file saved on
    /// Windows ends its lines with a carriage return.
    #[test]
    fn directional_marks_and_crlf_line_ends_are_accepted() {
        let yaml = "version: \"0.3\"\r\nname: \"\u{5e9}\u{5dc}\u{5d5}\u{5dd}\u{200f}!\"\r\n\
                    roles: {}\r\nsections: {}\r\n";
        assert_eq!(errors(yaml), []);
    }

    #[test]
    fn unknown_top_level_key_warning_covers_full_key() {
        let yaml = r#"
version: "0.3"
name: "Test"
roles: {}
sections: {}
unknown_key: value
"#;
        let (_, _, diags) = lower_ceremony(None, yaml);
        let warning = diags
            .iter()
            .find(|d| d.message.contains("unknown_key"))
            .expect("should have unknown key warning");
        let span = warning.span.expect("warning must have a span");
        assert_eq!(
            annotate(yaml, span),
            "unknown_key: value\n^^^^^^^^^^^",
            "unknown key warning must cover the full key name"
        );
    }

    #[test]
    fn expression_param_ref_span_covers_full_expression() {
        let yaml = r#"
version: "0.3"
name: "Test"
roles: {}
parameters:
  x:
    type: text
sections:
  main:
    steps:
      my_step:
        action: confirm
        description: "${param.x}"
"#;
        let (_, span_map, _) = lower_ceremony(None, yaml);

        let entry = span_map
            .references
            .iter()
            .find(|e| matches!(&e.target, ReferenceTarget::Param(id) if id.as_str() == "x"))
            .expect("should have a reference entry for param 'x'");

        assert_eq!(
            span_text(yaml, entry.span),
            "${param.x}",
            "expression span must cover the full ${{...}} token"
        );
        assert_eq!(entry.span.length, Some(10));
    }

    #[test]
    fn material_declaration_span_covers_full_identifier() {
        let yaml = r#"
version: "0.3"
name: "Test"
roles: {}
sections: {}
materials:
  my_material:
    type: bytes
"#;
        let (_, span_map, _) = lower_ceremony(None, yaml);
        let span = *span_map
            .materials
            .get(&MaterialId::new("my_material"))
            .expect("my_material span");
        assert_eq!(
            annotate(yaml, span),
            "  my_material:\n  ^^^^^^^^^^^",
            "material span must cover the full identifier"
        );
    }

    #[test]
    fn backend_declaration_span_covers_full_identifier() {
        let yaml = r#"
version: "0.3"
name: "Test"
roles: {}
sections: {}
backends:
  ssl:
    provider: openssl
"#;
        let (_, span_map, _) = lower_ceremony(None, yaml);
        let span = *span_map.backends.get("ssl").expect("ssl backend span");
        assert_eq!(
            annotate(yaml, span),
            "  ssl:\n  ^^^",
            "backend span must cover the full identifier"
        );
    }

    #[test]
    fn output_declaration_span_covers_full_identifier() {
        let yaml = r#"
version: "0.3"
name: "Test"
roles: {}
sections: {}
output:
  signed_cert:
    type: artifact
"#;
        let (_, span_map, _) = lower_ceremony(None, yaml);
        let span = *span_map
            .outputs
            .get(&OutputId::new("signed_cert"))
            .expect("signed_cert output span");
        assert_eq!(
            annotate(yaml, span),
            "  signed_cert:\n  ^^^^^^^^^^^",
            "output span must cover the full identifier"
        );
    }

    #[test]
    fn quoted_declaration_key_span_skips_opening_quote() {
        // Regression: quoted YAML keys used to mis-report column at the `"`,
        // making the underlined slice include the opening quote and miss the
        // last character of the identifier.
        let yaml = "
version: \"0.2\"
name: \"Test\"
roles:
  \"alice\": {}
sections: {}
";
        let (_, span_map, _) = lower_ceremony(None, yaml);
        let span = *span_map
            .roles
            .get(&RoleId::new("alice"))
            .expect("alice role span");
        assert_eq!(
            span_text(yaml, span),
            "alice",
            "quoted role key span must underline the identifier, not the opening quote"
        );
    }

    #[test]
    fn role_field_unquoted_value_records_reference_with_full_span() {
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
"#;
        let (_, span_map, _) = lower_ceremony(None, yaml);
        let entry = span_map
            .references
            .iter()
            .find(|e| matches!(&e.target, ReferenceTarget::Role(id) if id.as_str() == "alice"))
            .expect("should have a Role reference for alice");
        assert_eq!(span_text(yaml, entry.span), "${role.alice}");
        assert_eq!(entry.value, "${role.alice}");
    }

    #[test]
    fn an_expression_that_does_not_parse_is_recorded_with_its_full_span() {
        // `material` is not a namespace: a material is read as `${artifact.x}`.
        // The occurrence points at no declaration, so it is kept for the
        // resolver's diagnostic to underline rather than as a reference.
        let yaml = r#"
version: "0.3"
name: "Test"
roles: {}
materials:
  my_material:
    type: bytes
sections:
  main:
    steps:
      my_step:
        action: confirm
        description: "see ${material.my_material} for details"
"#;
        let (_, span_map, _) = lower_ceremony(None, yaml);
        assert!(
            !span_map
                .references
                .iter()
                .any(|e| matches!(&e.target, ReferenceTarget::Material(_))),
            "a material expression names no navigable target"
        );
        let entry = span_map
            .unparsed_expressions
            .first()
            .expect("should have an unparsed expression entry");
        assert_eq!(span_text(yaml, entry.span), "${material.my_material}");
        assert_eq!(entry.value, "${material.my_material}");
    }

    #[test]
    fn an_expression_that_parses_is_not_recorded_as_unparsed() {
        let yaml = r#"
version: "0.3"
name: "Test"
roles: {}
parameters:
  region:
    type: string
sections:
  main:
    steps:
      my_step:
        action: confirm
        description: "operating in ${param.region} today"
"#;
        let (_, span_map, _) = lower_ceremony(None, yaml);
        assert!(span_map.unparsed_expressions.is_empty());
        assert!(
            span_map.references.iter().any(
                |e| matches!(&e.target, ReferenceTarget::Param(id) if id.as_str() == "region")
            )
        );
    }

    #[test]
    fn unterminated_expression_does_not_panic() {
        let yaml = r#"
version: "0.3"
name: "Test"
roles: {}
sections:
  main:
    steps:
      my_step:
        action: confirm
        description: "${param.x"
"#;
        let (_, span_map, _) = lower_ceremony(None, yaml);
        assert!(
            !span_map
                .references
                .iter()
                .any(|e| matches!(e.target, ReferenceTarget::Param(_))),
            "unterminated expression must not produce a reference entry"
        );
    }

    #[test]
    fn creates_field_records_artifact_reference_and_artifact_span() {
        let yaml = r#"
version: "0.3"
name: "Test"
roles: {}
sections:
  main:
    steps:
      gen_step:
        action: confirm
        creates: "${artifact.keypair}"
"#;
        let (_, span_map, _) = lower_ceremony(None, yaml);

        // Reference entry recorded against the step.
        let entry = span_map
            .references
            .iter()
            .find(
                |e| matches!(&e.target, ReferenceTarget::Artifact(id) if id.as_str() == "keypair"),
            )
            .expect("should have an Artifact reference for keypair");
        assert_eq!(span_text(yaml, entry.span), "${artifact.keypair}");

        // Artifact span is recorded so `ArtifactNotOutput` warnings can underline it.
        let artifact_span = *span_map
            .artifacts
            .get(&ArtifactId::new("keypair"))
            .expect("keypair artifact span");
        assert_eq!(span_text(yaml, artifact_span), "${artifact.keypair}");
    }

    #[test]
    fn reads_named_inputs_record_artifact_references() {
        let yaml = r#"
version: "0.3"
name: "Test"
roles: {}
sections:
  main:
    steps:
      use_step:
        action: confirm
        reads:
          first: "${artifact.alpha}"
          second: "${artifact.beta}"
"#;
        let (_, span_map, _) = lower_ceremony(None, yaml);
        let names: Vec<&str> = span_map
            .references
            .iter()
            .filter_map(|e| match &e.target {
                ReferenceTarget::Artifact(id) => Some(id.as_str()),
                _ => None,
            })
            .collect();
        assert!(names.contains(&"alpha"));
        assert!(names.contains(&"beta"));
    }

    #[test]
    fn reads_string_form_records_artifact_reference() {
        let yaml = r#"
version: "0.3"
name: "Test"
roles: {}
sections:
  main:
    steps:
      use_step:
        action: confirm
        reads: "${artifact.alpha}"
"#;
        let (_, span_map, _) = lower_ceremony(None, yaml);
        let entry = span_map
            .references
            .iter()
            .find(|e| matches!(&e.target, ReferenceTarget::Artifact(id) if id.as_str() == "alpha"))
            .expect("should record a single artifact reference for string-form reads");
        assert_eq!(span_text(yaml, entry.span), "${artifact.alpha}");
    }

    #[test]
    fn expression_artifact_ref_in_description_is_recorded() {
        let yaml = r#"
version: "0.3"
name: "Test"
roles: {}
sections:
  main:
    steps:
      my_step:
        action: confirm
        description: "uses ${artifact.foo}"
"#;
        let (_, span_map, _) = lower_ceremony(None, yaml);
        let entry = span_map
            .references
            .iter()
            .find(|e| matches!(&e.target, ReferenceTarget::Artifact(id) if id.as_str() == "foo"))
            .expect("scan_expression_refs must now handle the `artifact` prefix");
        assert_eq!(span_text(yaml, entry.span), "${artifact.foo}");
    }

    const MINIMAL_CEREMONY: &str = r#"
version: "0.3"
name: "Test Ceremony"
roles: {}
sections: {}
"#;

    #[test]
    fn parses_minimal_ceremony() {
        let (ceremony, _, diags) = lower_ceremony(None, MINIMAL_CEREMONY);
        let ceremony = ceremony.expect("should parse");
        assert_eq!(ceremony.version, "0.3");
        assert_eq!(ceremony.name, "Test Ceremony");
        assert!(diags.iter().all(|d| d.severity != Severity::Error));
    }

    #[test]
    fn parses_step_with_params() {
        let yaml = r#"
version: "0.3"
name: "Test"
roles: {}
sections:
  test_section:
    name: "Test Section"
    steps:
      test_step:
        action: confirm
        with:
          message: "Are you sure?"
"#;
        let (ceremony, _, _) = lower_ceremony(None, yaml);
        let ceremony = ceremony.expect("should parse");
        let section = ceremony
            .sections
            .get("test_section")
            .expect("section exists");
        assert_eq!(section.steps.len(), 1);
        assert!(section.steps.contains_key("test_step"));
        assert!(
            section
                .steps
                .get("test_step")
                .expect("test_step should exist")
                .with
                .is_some()
        );
    }

    /// An empty `with:` is YAML's null, a step with no parameters; a quoted
    /// empty string is not null, and is left for the schema to refuse.
    #[test]
    fn an_empty_with_is_no_block() {
        let yaml = r#"
version: "0.3"
name: "Test"
roles: {}
sections:
  s:
    steps:
      empty:
        action: confirm
        with:
      tilde:
        action: confirm
        with: ~
      quoted:
        action: confirm
        with: ""
"#;
        let (ceremony, _, _) = lower_ceremony(None, yaml);
        let ceremony = ceremony.expect("should parse");
        let steps = &ceremony.sections.get("s").unwrap().steps;
        assert_eq!(steps.get("empty").unwrap().with, None);
        assert_eq!(steps.get("tilde").unwrap().with, None);
        assert_eq!(
            steps.get("quoted").unwrap().with,
            Some(serde_json::json!(""))
        );
    }

    /// The same rule in the typed fields of the DSL: a quoted `"true"` is a
    /// string, so a field that takes a boolean refuses it.
    #[test]
    fn a_quoted_value_in_a_typed_field_is_refused() {
        let yaml = r#"
version: "0.3"
name: "Test"
roles: {}
sections:
  s:
    steps:
      step:
        action: confirm
        silent: "true"
"#;
        let (_, _, diags) = lower_ceremony(None, yaml);
        let errors: Vec<&str> = diags
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .map(|d| d.message.as_str())
            .collect();
        assert_eq!(
            errors,
            ["'silent' in step 'step' must be true or false, found 'true'"]
        );

        let plain = yaml.replace("silent: \"true\"", "silent: true");
        let (ceremony, _, _) = lower_ceremony(None, &plain);
        assert!(ceremony.is_some());
    }

    /// A quoted scalar is a string, whatever it looks like; a plain one takes
    /// its YAML type.
    #[test]
    fn a_quoted_value_stays_a_string() {
        let yaml = r#"
version: "0.3"
name: "Test"
roles: {}
parameters:
  pin: { type: string, default: "0042" }
sections:
  s:
    steps:
      step:
        action: check_value
        with:
          actual: "0042"
          expected: '1'
          message: "true"
          sensitive: true
          nested: { count: 7, label: "7", list: [1, "1", ~] }
        reads:
          n: 5
"#;
        let (ceremony, _, _) = lower_ceremony(None, yaml);
        let ceremony = ceremony.expect("should parse");
        let step = &ceremony
            .sections
            .get("s")
            .unwrap()
            .steps
            .get("step")
            .unwrap();
        assert_eq!(
            step.with,
            Some(serde_json::json!({
                "actual": "0042",
                "expected": "1",
                "message": "true",
                "sensitive": true,
                "nested": { "count": 7, "label": "7", "list": [1, "1", null] },
            }))
        );
        assert_eq!(step.reads, Some(serde_json::json!({ "n": 5 })));
        assert_eq!(
            ceremony.parameters.get("pin").unwrap().default,
            Some(serde_json::json!("0042"))
        );
    }

    #[test]
    fn reports_yaml_errors_with_location() {
        let yaml = r#"
version: "0.3"
name: "Test"
  bad_indent
"#;
        let (ceremony, _, diags) = lower_ceremony(None, yaml);
        assert!(ceremony.is_none(), "should fail to parse");
        let has_error = diags.iter().any(|d| d.severity == Severity::Error);
        assert!(has_error, "should have error diagnostic");
        let has_location = diags.iter().any(|d| d.span.is_some());
        assert!(has_location, "should have location info");
    }

    #[test]
    fn extracts_step_spans() {
        let yaml = r#"
version: "0.3"
name: "Test"
roles: {}
sections:
  main:
    name: Main
    steps:
      step_one:
        action: confirm
"#;
        let (_, span_map, _) = lower_ceremony(None, yaml);
        let step_id = StepId::new("step_one");
        assert!(
            span_map.steps.contains_key(&step_id),
            "step_one should be in span map"
        );
        let span = span_map
            .steps
            .get(&step_id)
            .expect("step_one should be in span map");
        assert!(span.line > 0, "span line should be set");
    }

    /// Ceremony YAML with a flow sequence nested `depth` levels under `with:`.
    fn ceremony_with_nested_payload(depth: usize) -> String {
        let nested = format!("{}0{}", "[".repeat(depth), "]".repeat(depth));
        format!(
            "version: \"0.2\"\n\
             name: \"Test\"\n\
             roles: {{}}\n\
             sections:\n\
            \x20 main:\n\
            \x20   steps:\n\
            \x20     s1:\n\
            \x20       action: confirm\n\
            \x20       with:\n\
            \x20         payload: {nested}\n"
        )
    }

    #[test]
    fn deeply_nested_flow_yaml_is_rejected_with_diagnostic() {
        // 150 levels: beyond our cap (64) but within the marked-yaml scanner's
        // own flow recursion limit (~255), so parsing succeeds and our depth
        // guard must reject the tree instead of letting the recursive walks
        // overflow the stack.
        let yaml = ceremony_with_nested_payload(150);
        let (ceremony, _, diags) = lower_ceremony(None, &yaml);
        assert!(ceremony.is_none(), "deeply nested ceremony must not parse");
        let error = diags
            .iter()
            .find(|d| d.severity == Severity::Error)
            .expect("should have an error diagnostic");
        assert!(
            error.message.contains("nesting exceeds"),
            "diagnostic should mention the depth limit: {}",
            error.message
        );
    }

    #[test]
    fn deeply_nested_block_yaml_is_rejected_with_diagnostic() {
        // Block-style mappings nested 150 levels; the scanner's flow recursion
        // limit does not apply to block style, so the depth guard is the only
        // thing standing between this input and the recursive walks.
        let mut yaml = String::from(
            "version: \"0.2\"\nname: \"Test\"\nroles: {}\nsections:\n  main:\n    steps:\n      s1:\n        action: confirm\n        with:\n",
        );
        for i in 0..150 {
            yaml.push_str(&" ".repeat(10 + i));
            yaml.push_str("k:\n");
        }
        yaml.push_str(&" ".repeat(160));
        yaml.push_str("leaf: 0\n");

        let (ceremony, _, diags) = lower_ceremony(None, &yaml);
        assert!(ceremony.is_none(), "deeply nested ceremony must not parse");
        assert!(
            diags
                .iter()
                .any(|d| d.severity == Severity::Error && d.message.contains("nesting exceeds")),
            "should have a depth-limit error diagnostic"
        );
    }

    #[test]
    fn moderate_nesting_is_accepted() {
        let yaml = ceremony_with_nested_payload(10);
        let (ceremony, _, diags) = lower_ceremony(None, &yaml);
        assert!(ceremony.is_some(), "10 levels of nesting must parse");
        assert!(diags.iter().all(|d| d.severity != Severity::Error));
    }

    fn errors(yaml: &str) -> Vec<(String, String)> {
        let (_, _, diags) = lower_ceremony(None, yaml);
        diags
            .into_iter()
            .filter(|d| d.severity == Severity::Error)
            .map(|d| {
                let text = d
                    .span
                    .map(|span| crate::test_helpers::span_text(yaml, span).to_string())
                    .unwrap_or_default();
                (text, d.message)
            })
            .collect()
    }

    /// A key the reader would drop is refused wherever it is, and the
    /// diagnostic underlines it.
    #[test]
    fn an_unknown_key_is_refused_at_every_level() {
        let yaml = r#"
version: "0.3"
name: "Test"
unknown_key: value
roles:
  admin: { persn: Alice }
sections:
  main:
    rol: admin
    steps:
      ask:
        action: confirm
        silnt: true
"#;
        assert_eq!(
            errors(yaml),
            [
                (
                    "unknown_key".to_string(),
                    "the ceremony has no 'unknown_key' field. Accepted: acts, after, backends, \
                     credentials, description, materials, name, output, parameters, prerequisites, roles, \
                     sections, version"
                        .to_string()
                ),
                (
                    "persn".to_string(),
                    "role 'admin' has no 'persn' field. Accepted: name, person".to_string()
                ),
                (
                    "rol".to_string(),
                    "section 'main' has no 'rol' field. Accepted: act, description, name, \
                     role, steps"
                        .to_string()
                ),
                (
                    "silnt".to_string(),
                    "step 'ask' has no 'silnt' field. Accepted: action, backend, creates, \
                     description, preconditions, reads, retry, role, silent, with"
                        .to_string()
                ),
            ]
        );
    }

    /// A field the reader takes as text takes a plain scalar of any type, as
    /// YAML writes it unquoted.
    #[test]
    fn a_text_field_takes_any_scalar() {
        let yaml = r"
version: 0.3
name: 2026
roles: {}
sections: {}
";
        assert_eq!(errors(yaml), []);
    }

    /// A key with nothing after it is YAML's null, which no field outside
    /// `with:` takes, and the diagnostic underlines the key.
    #[test]
    fn an_empty_value_is_refused_at_its_key() {
        let yaml = r"
version: 0.3
name: Test
roles:
  admin:
    name:
sections: {}
";
        assert_eq!(
            errors(yaml),
            [(
                "name".to_string(),
                "'name' in role 'admin' must be text, found null".to_string()
            )]
        );
    }

    /// A field missing from the definition itself points at where it
    /// starts, and two places saying the same thing are both reported.
    #[test]
    fn every_error_has_a_place_and_none_hides_another() {
        let yaml = r"
name: Test
roles: {}
backends:
  ssl: { provider: openssl }
sections:
  one:
    steps:
      gen: { action: generate_key, creates: a, with: { algorithm: RSA-4096 } }
  two:
    steps:
      gen: { action: generate_key, creates: b, with: { algorithm: RSA-4096 } }
";
        let (_, _, diags) = lower_ceremony(None, yaml);
        let found: Vec<(Option<usize>, &str)> = diags
            .iter()
            .map(|d| (d.span.map(|span| span.line), d.message.as_str()))
            .collect();
        let backend =
            "step 'gen': action 'generate_key' requires a backend; add a 'backend:' field";
        assert_eq!(
            found,
            [
                (Some(2), "the ceremony requires 'version'"),
                (Some(9), backend),
                (Some(12), backend),
            ]
        );
    }

    /// A quoted quantity is read as a number, so it is held to the range of
    /// one.
    #[test]
    fn a_quoted_quantity_is_held_to_its_range() {
        let material = |quantity: &str| {
            format!(
                "version: \"0.3\"\nname: Test\nroles: {{}}\nsections: {{}}\nmaterials:\n  \
                 stick: {{ type: physical, quantity: \"{quantity}\" }}\n"
            )
        };
        assert_eq!(errors(&material("4294967295")), []);
        assert_eq!(errors(&material("0007")), []);
        assert_eq!(errors(&material("4294967296")).len(), 1);
        assert_eq!(errors(&material("99999999999")).len(), 1);
    }

    fn with_steps(steps: &str) -> String {
        format!(
            r#"
version: "0.3"
name: "Test"
roles: {{}}
backends:
  ssl: {{ provider: openssl }}
sections:
  main:
    steps:
{steps}"#
        )
    }

    /// What an action asks of its step is checked with the rest of the
    /// definition: its backend, its `reads:` inputs, and a `with:` field
    /// that needs one of them.
    #[test]
    fn a_step_is_held_to_what_its_action_asks() {
        let yaml = with_steps(
            r#"      gen:
        action: generate_key
        creates: k
        with: { algorithm: RSA-4096 }
      wrap:
        action: wrap_key
        backend: ssl
        reads:
          key_to_wrap: ${artifact.k}
          passprhase: ${artifact.k}
        with: { expect_recipient: abc }
      combine:
        action: combine_shares
        backend: ssl
        reads: { shares: ["${artifact.a}"] }
      unwrap:
        action: unwrap_key
        backend: ssl
"#,
        );
        assert_eq!(
            errors(&yaml),
            [
                (
                    "gen".to_string(),
                    "step 'gen': action 'generate_key' requires a backend; add a 'backend:' \
                     field"
                        .to_string()
                ),
                (
                    "reads".to_string(),
                    "step 'wrap': 'reads' must name exactly one of 'wrapping_key', 'recipient'"
                        .to_string()
                ),
                (
                    "reads".to_string(),
                    "step 'wrap': 'with.expect_recipient' applies only when 'wrap_key' reads \
                     'recipient', which this step does not"
                        .to_string()
                ),
                (
                    "passprhase".to_string(),
                    "'reads' in step 'wrap' has no 'passprhase' field. Accepted: key_to_wrap, \
                     recipient, wrapping_key"
                        .to_string()
                ),
                (
                    "shares".to_string(),
                    "'reads.shares' in step 'combine' needs at least 2 entries".to_string()
                ),
                (
                    "unwrap".to_string(),
                    "'reads' in step 'unwrap' requires 'unwrapping_key'".to_string()
                ),
                (
                    "unwrap".to_string(),
                    "'reads' in step 'unwrap' requires 'wrapped_data'".to_string()
                ),
            ]
        );
    }

    /// A rule that needs a `with:` field reads it only from a map, so a
    /// block of another type gives no error here. The resolver reports it.
    #[test]
    fn a_with_rule_reads_only_a_map() {
        let yaml = with_steps(
            r#"      wrap:
        action: wrap_key
        backend: ssl
        reads: { key_to_wrap: "${artifact.a}", wrapping_key: "${artifact.b}" }
        with: oops
"#,
        );
        assert_eq!(errors(&yaml), []);
    }

    /// An input takes one reference or a list as its action says, and an
    /// optional input may be named or not.
    #[test]
    fn a_reads_input_has_the_shape_its_action_takes() {
        let yaml = with_steps(
            r#"      combine:
        action: combine_shares
        backend: ssl
        reads: { shares: "${artifact.a}" }
      split:
        action: split_secret
        backend: ssl
        reads: { secret: ["${artifact.a}"] }
        with: { shares: 3, threshold: 2 }
      import:
        action: import_key
        backend: ssl
        reads: { key_material: "${artifact.a}" }
        with: { algorithm: RSA-4096 }
"#,
        );
        assert_eq!(
            errors(&yaml),
            [
                (
                    "${artifact.a}".to_string(),
                    "'reads.shares' in step 'combine' must be a list, found '${artifact.a}'"
                        .to_string()
                ),
                (
                    "secret".to_string(),
                    "'reads.secret' in step 'split' must be a string".to_string()
                ),
            ]
        );
    }
}
