//! AST to IR resolution.
//!
//! This module transforms a parsed ceremony (`schema::Ceremony`, AST) and optional
//! instance inputs into a resolved ceremony (`rite_model::Ceremony`, IR) ready for execution.

use crate::CeremonyInputs;
use crate::diagnostic::ReferenceContext;
use crate::error::{ResolveError, ResolveResult, ResolveWarning};
use crate::schema;
use indexmap::IndexMap;
use rite_model::expression::RefType;
use rite_model::expression::{
    ExprError, ExprValue, Expression, Reference, parse_expr_value, parse_expression_detailed,
};
use rite_model::validate::{Anchor, Pointer, Values};
use rite_model::{
    Accepts, ActionType, ArtifactKind, BackendUsage, DutyType, FileKind, Format, KeyUse,
    ParameterType, ReadsContract,
};
use rite_model::{
    Act, ActId, ArtifactId, ArtifactRef, Ceremony, Credential, CredentialId, Material, MaterialId,
    MaterialKind, MaterialSource, Metadata, NamedInput, Output, OutputId, ParamId, Parameter,
    PostCeremonyDuty, RetryPolicy, Role, RoleId, Section, SectionId, Step, StepId, StepInputs,
    SymbolTable,
};
use rite_sdk::{Capability, KeyAlgorithm};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Schema versions this resolver understands.
///
/// Only the current version is read. A ceremony written against an earlier one
/// fails here, during resolution, which is before any key exists; that is the
/// loud failure a compatibility table would otherwise be working around.
///
/// When adding support for a new schema version, add its string here and branch the
/// resolution logic in `resolve_ceremony` as needed. Older versions may need a separate
/// resolution path if they differ structurally.
const SUPPORTED_VERSIONS: &[&str] = &["0.3"];

/// Resolve a ceremony and optional external inputs into IR.
pub(crate) fn resolve_ceremony(
    ceremony: schema::Ceremony,
    inputs: Option<&CeremonyInputs>,
) -> ResolveResult<Ceremony> {
    if !SUPPORTED_VERSIONS.contains(&ceremony.version.as_str()) {
        return ResolveResult::err(ResolveError::UnsupportedVersion {
            version: ceremony.version,
            supported: SUPPORTED_VERSIONS.join(", "),
        });
    }

    let mut ctx = ResolveContext::new();

    // Phase 1: Register all declarations (build symbol tables)
    ctx.register_roles(&ceremony.roles);
    ctx.register_acts(&ceremony.acts);
    ctx.register_sections(&ceremony.sections);
    ctx.register_parameters(&ceremony.parameters);
    ctx.register_materials(&ceremony.materials);
    ctx.validate_held_keys(&ceremony.backends);
    ctx.check_backend_serials(&ceremony.backends);
    ctx.register_credentials(&ceremony.credentials, &ceremony.backends);
    ctx.register_outputs(&ceremony.output);

    // Phase 2: Resolve external inputs
    if let Some(inputs) = inputs {
        ctx.resolve_input_roles(inputs);
        ctx.resolve_input_parameters(&ceremony.parameters, inputs);
        ctx.resolve_input_materials(&ceremony.materials, inputs);
    } else {
        // No inputs - use defaults for parameters
        ctx.apply_parameter_defaults(&ceremony.parameters);
    }

    // Phase 3: Resolve steps and build execution plan
    let mut execution_plan = ctx.resolve_steps(&ceremony);

    // Phase 4: Validate artifact ordering
    ctx.validate_artifact_ordering(&execution_plan, &ceremony.materials);
    ctx.check_held_keys_in_with(&execution_plan);
    for error in crate::sizes::check_sizes(&mut execution_plan) {
        ctx.add_error(ResolveError::InvalidWithValue {
            step: error.step,
            action: error.action,
            message: error.message,
        });
    }
    for (step, message) in crate::certificates::check_issuer_validity(&execution_plan)
        .into_iter()
        .chain(crate::certificates::check_profiles(&execution_plan))
    {
        ctx.add_error(ResolveError::InvalidWithValue {
            step,
            action: ActionType::IssueCertificate,
            message,
        });
    }
    ctx.check_sessions(&execution_plan, &ceremony.backends);
    ctx.check_credential_values(&execution_plan);
    ctx.check_access_policies(&execution_plan, &ceremony.backends);
    ctx.check_piv_key_policies(&execution_plan, &ceremony.backends);
    ctx.check_backend_capabilities(&execution_plan, &ceremony.backends);
    ctx.check_key_slots(&execution_plan, &ceremony.backends);
    ctx.check_key_names(&execution_plan, &ceremony.backends);
    ctx.check_shared_tokens(&ceremony.backends);
    ctx.check_reads_after_deletion(&execution_plan);
    ctx.check_attestations_verified(&execution_plan);
    ctx.validate_output_kinds(&execution_plan);
    ctx.validate_input_kinds(&execution_plan);

    // Phase 5: Resolve post-ceremony duties
    let after = ctx.resolve_duties(&ceremony.after);

    // Backends come from ceremony YAML only (no instance overrides)
    let backends = ceremony.backends.clone();

    // Check for errors
    if !ctx.errors.is_empty() {
        return ResolveResult::errors(ctx.errors);
    }

    // Build the resolved ceremony IR
    let resolved = Ceremony {
        metadata: Metadata {
            name: ceremony.name,
            description: ceremony.description,
        },
        roles: ctx.roles,
        acts: ctx.acts,
        sections: ctx.sections,
        parameters: ctx.parameters,
        materials: ctx.materials,
        credentials: ctx.credentials,
        prerequisites: ceremony.prerequisites,
        outputs: ctx.outputs,
        backends,
        execution_plan,
        after,
        source_digest: ceremony.source_digest,
    };

    let mut result = ResolveResult::ok(resolved);
    result.warnings = ctx.warnings;
    result
}

/// Context for resolution, accumulating symbol tables and errors.
struct ResolveContext {
    // Symbol tables (IR types)
    roles: SymbolTable<RoleId, Role>,
    acts: SymbolTable<ActId, Act>,
    sections: SymbolTable<SectionId, Section>,
    parameters: SymbolTable<ParamId, Parameter>,
    materials: SymbolTable<MaterialId, Material>,
    credentials: SymbolTable<CredentialId, Credential>,
    outputs: SymbolTable<OutputId, Output>,

    // For artifact tracking
    produced_artifacts: HashMap<ArtifactId, StepId>,

    // Error accumulation
    errors: Vec<ResolveError>,
    warnings: Vec<ResolveWarning>,
}

impl ResolveContext {
    fn new() -> Self {
        Self {
            roles: SymbolTable::new(),
            acts: SymbolTable::new(),
            sections: SymbolTable::new(),
            parameters: SymbolTable::new(),
            materials: SymbolTable::new(),
            credentials: SymbolTable::new(),
            outputs: SymbolTable::new(),
            produced_artifacts: HashMap::new(),
            errors: Vec::new(),
            warnings: Vec::new(),
        }
    }

    fn add_error(&mut self, error: ResolveError) {
        self.errors.push(error);
    }

    // Phase 1: Registration
    fn register_roles(&mut self, roles: &IndexMap<String, schema::RoleDefinition>) {
        for (id_str, role) in roles {
            let id = RoleId::new(id_str);
            let name = role
                .name
                .clone()
                .unwrap_or_else(|| rite_model::derive_role_name(id_str));
            let resolved = Role {
                id: id.clone(),
                name,
                role_type: rite_model::role_type(id_str).to_string(),
                person: role.person.clone(),
            };
            if self.roles.insert(id.clone(), resolved).is_err() {
                self.add_error(ResolveError::DuplicateRole(id));
            }
        }
    }

    fn resolve_input_roles(&mut self, inputs: &CeremonyInputs) {
        for (name, person) in &inputs.roles {
            let declared = name
                .parse::<RoleId>()
                .ok()
                .and_then(|id| self.roles.get_mut(&id));
            if let Some(role) = declared {
                role.person = Some(person.clone());
            } else {
                self.warnings
                    .push(ResolveWarning::UnknownRoleInInputs { role: name.clone() });
            }
        }
    }

    fn register_acts(&mut self, acts: &[schema::Act]) {
        for act in acts {
            let id = ActId::new(&act.id);
            let resolved = Act {
                id: id.clone(),
                name: act.name.clone(),
                description: act.description.clone(),
            };
            if self.acts.insert(id.clone(), resolved).is_err() {
                self.add_error(ResolveError::DuplicateAct(id));
            }
        }
    }

    fn register_sections(&mut self, sections: &IndexMap<String, schema::SectionBody>) {
        for (id_str, section) in sections {
            let id = SectionId::new(id_str);

            // Resolve act reference if present
            let act = section.act.as_ref().map(|name| {
                let act_id = ActId::new(name);
                if !self.acts.contains(&act_id) {
                    self.add_error(ResolveError::UnknownAct {
                        act: act_id.clone(),
                        section: id.clone(),
                    });
                }
                act_id
            });

            // Resolve default role if present
            let default_role = section
                .role
                .as_ref()
                .and_then(|r| self.resolve_role_ref(r, &ReferenceContext::Section(id.clone())));

            let resolved = Section {
                id: id.clone(),
                act,
                name: section.name.clone(),
                description: section.description.clone(),
                default_role,
            };

            if self.sections.insert(id.clone(), resolved).is_err() {
                self.add_error(ResolveError::DuplicateSection(id));
            }
        }
    }

    fn register_parameters(&mut self, parameters: &HashMap<String, schema::Parameter>) {
        for (name, param) in parameters {
            let id = ParamId::new(name);
            let resolved = Parameter {
                id: id.clone(),
                declared_type: param.param_type.clone(),
                value: serde_json::Value::Null, // Filled in Phase 2
                description: param.description.clone(),
            };
            if self.parameters.insert(id.clone(), resolved).is_err() {
                self.add_error(ResolveError::DuplicateParam(id));
            }
        }
    }

    fn register_materials(&mut self, materials: &HashMap<String, schema::Material>) {
        for (name, material) in materials {
            let id = MaterialId::new(name);
            let kind = match material {
                schema::Material::File {
                    kind, scheme, path, ..
                } => {
                    let source = path
                        .as_ref()
                        .map(|p| MaterialSource::File { file: p.clone() });
                    MaterialKind::File {
                        kind: *kind,
                        scheme: *scheme,
                        source,
                    }
                }
                schema::Material::Physical {
                    quantity,
                    identifier,
                    ..
                } => MaterialKind::Physical {
                    identifier: identifier.clone(),
                    quantity: *quantity,
                },
                schema::Material::BackendKey {
                    backend,
                    id: key_id,
                    algorithm,
                    expect_key,
                    ..
                } => MaterialKind::BackendKey(rite_model::HeldKey {
                    backend: backend.clone(),
                    key_id: rite_model::KeyId::new(key_id),
                    algorithm: *algorithm,
                    expect_key: expect_key.clone(),
                }),
            };
            let resolved = Material {
                id: id.clone(),
                kind,
                title: material.title().map(String::from),
                description: material.description().map(String::from),
            };
            if self.materials.insert(id.clone(), resolved).is_err() {
                self.add_error(ResolveError::DuplicateMaterial(id));
            }
        }
    }

    /// A key a backend holds names a backend the ceremony declares, which can
    /// hold a key of its algorithm, and is pinned by what names such a key.
    fn validate_held_keys(&mut self, backends: &HashMap<String, rite_sdk::BackendConfig>) {
        for (id, material) in self.materials.iter() {
            let MaterialKind::BackendKey(key) = &material.kind else {
                continue;
            };
            if !backends.contains_key(&key.backend) {
                self.errors.push(ResolveError::MaterialUndeclaredBackend {
                    material: id.clone(),
                    backend: key.backend.clone(),
                });
            }
            if key.algorithm.is_symmetric()
                && let Some(config) = backends.get(&key.backend)
                && !config.provider.holds_symmetric_keys()
            {
                self.errors.push(ResolveError::SymmetricHeldKey {
                    material: id.clone(),
                    backend: key.backend.clone(),
                    provider: config.provider,
                    algorithm: key.algorithm,
                });
            }
            if let Some(expected) = &key.expect_key
                && !expected.names_a(key.algorithm)
            {
                self.errors.push(ResolveError::HeldKeyIdentity {
                    material: id.clone(),
                    expected: expected.clone(),
                    algorithm: key.algorithm,
                });
            }
        }
    }

    /// Registers each credential, refusing one of an undeclared backend,
    /// one Rite cannot present on its backend, or a protected one nothing
    /// valid releases.
    fn register_credentials(
        &mut self,
        credentials: &IndexMap<String, schema::CredentialDeclaration>,
        backends: &HashMap<String, rite_sdk::BackendConfig>,
    ) {
        // Protected credentials whose reference did not read.
        let mut unread: HashSet<CredentialId> = HashSet::new();
        for (name, declared) in credentials {
            let id = CredentialId::new(name);
            // An unreadable reference is reported here, and the credential
            // then names itself: with an error, no ceremony is built from it.
            let source = declared.source.clone().map(|written| {
                credential_reference(&written).unwrap_or_else(|reason| {
                    self.errors.push(ResolveError::InvalidProtectedBy {
                        credential: id.clone(),
                        written: written.clone(),
                        reason,
                    });
                    unread.insert(id.clone());
                    id.clone()
                })
            });
            let grants = rite_model::CredentialGrants::new(declared.grants.iter().copied())
                .unwrap_or_else(|| {
                    self.errors.push(ResolveError::InvalidGrants {
                        credential: id.clone(),
                    });
                    rite_model::CredentialGrants::one(rite_model::CredentialGrant::UseKeys)
                });
            if declared
                .principal
                .as_deref()
                .is_some_and(|principal| principal.trim().is_empty())
            {
                self.errors.push(ResolveError::EmptyPrincipal {
                    credential: id.clone(),
                });
            }
            let credential = Credential {
                id,
                title: declared.title.clone(),
                description: declared.description.clone(),
                backend: declared.backend.clone(),
                grants,
                login: declared.login,
                principal: declared.principal.clone(),
                source,
            };
            self.check_credential_backend(&credential, backends);
            // The keys of a map are distinct, so the insert always succeeds.
            let _ = self.credentials.insert(credential.id.clone(), credential);
        }
        // Every credential is registered, so a protected one can name one
        // declared after it.
        let protected: Vec<(CredentialId, String, CredentialId)> = self
            .credentials
            .iter()
            .filter(|(id, _)| !unread.contains(*id))
            .filter_map(|(id, credential)| {
                let by = credential.protected_by()?;
                Some((id.clone(), credential.backend.clone(), by.clone()))
            })
            .collect();
        for (id, backend, by) in protected {
            let reason = match self.credentials.get(&by) {
                None => "which the ceremony does not declare".to_string(),
                Some(releasing) if releasing.backend != backend => format!(
                    "a credential of backend '{}', not '{backend}'",
                    releasing.backend
                ),
                Some(releasing) if !releasing.releases_protected() => {
                    format!(
                        "which grants {} and is {}: a protected credential is released by one \
                         its holder types that grants use_keys, the device's PIN",
                        releasing.grants, releasing.source
                    )
                }
                Some(_) => continue,
            };
            self.errors.push(ResolveError::InvalidProtectedBy {
                credential: id,
                written: format!("${{credential.{by}}}"),
                reason,
            });
        }
    }

    /// A credential's backend is declared, and Rite can present the
    /// credential on it.
    fn check_credential_backend(
        &mut self,
        credential: &Credential,
        backends: &HashMap<String, rite_sdk::BackendConfig>,
    ) {
        match backends
            .get(&credential.backend)
            .map(|config| config.provider)
        {
            None => self.errors.push(ResolveError::CredentialUndeclaredBackend {
                credential: credential.id.clone(),
                backend: credential.backend.clone(),
            }),
            Some(provider)
                if credential.login.is_some() && !rite_model::has_login_types(provider) =>
            {
                self.errors.push(ResolveError::LoginTypeUnsupported {
                    credential: credential.id.clone(),
                    backend: credential.backend.clone(),
                    provider,
                });
            }
            Some(provider)
                if !rite_model::supports_credential(
                    provider,
                    &credential.grants,
                    credential.login,
                    &credential.source,
                ) =>
            {
                self.errors.push(ResolveError::UnsupportedCredential {
                    credential: credential.id.clone(),
                    grants: credential.grants.clone(),
                    value_source: credential.source.as_str(),
                    backend: credential.backend.clone(),
                    provider,
                });
            }
            Some(_) => {}
        }
    }

    fn register_outputs(&mut self, outputs: &HashMap<String, schema::OutputDeclaration>) {
        for (name, output) in outputs {
            let id = OutputId::new(name);
            if let Err(e) = rite_model::validate_component(name) {
                self.add_error(ResolveError::UnsafeOutputId {
                    id: id.clone(),
                    reason: e.to_string(),
                });
                continue;
            }
            let resolved = Output {
                id: id.clone(),
                kind: output.artifact_type,
                description: output.description.clone(),
            };
            if self.outputs.insert(id.clone(), resolved).is_err() {
                self.add_error(ResolveError::DuplicateOutput(id));
            }
        }
    }

    // Phase 2: Input Resolution
    fn resolve_input_parameters(
        &mut self,
        declarations: &HashMap<String, schema::Parameter>,
        inputs: &CeremonyInputs,
    ) {
        for (name, decl) in declarations {
            let id = ParamId::new(name);

            let value = if let Some(v) = inputs.parameters.get(name) {
                let Some(coerced) = self.coerce_input_param_value(&id, &decl.param_type, v) else {
                    continue;
                };
                coerced
            } else if let Some(default) = &decl.default {
                default.clone()
            } else {
                self.add_error(ResolveError::RequiredParamMissing(id.clone()));
                continue;
            };

            if let Some(param) = self.parameters.get_mut(&id) {
                param.value = value;
            }
        }
    }

    fn coerce_input_param_value(
        &mut self,
        id: &ParamId,
        expected: &ParameterType,
        value: &serde_json::Value,
    ) -> Option<serde_json::Value> {
        match expected {
            // CLI/env/prompt inputs are commonly strings. Coerce them to declared scalar types
            // so users can pass --param threshold=5 and --param enabled=true naturally.
            ParameterType::Integer => {
                let number = if value.is_i64() || value.is_u64() {
                    Some(value.clone())
                } else if let Some(s) = value.as_str() {
                    s.parse::<i64>()
                        .map(serde_json::Value::from)
                        .or_else(|_| s.parse::<u64>().map(serde_json::Value::from))
                        .ok()
                } else {
                    None
                };
                if let Some(number) = number {
                    if rite_model::check_numbers(&number).is_err() {
                        self.add_error(ResolveError::ParamOutOfRange {
                            param: id.clone(),
                            value: number.to_string(),
                        });
                        return None;
                    }
                    return Some(number);
                }
                self.add_error(ResolveError::ParamTypeMismatch {
                    param: id.clone(),
                    expected: expected.clone(),
                    got: value_type_name(value).to_string(),
                });
                None
            }
            ParameterType::Boolean => {
                if value.is_boolean() {
                    return Some(value.clone());
                }
                if let Some(s) = value.as_str() {
                    if s.eq_ignore_ascii_case("true") {
                        return Some(serde_json::Value::Bool(true));
                    }
                    if s.eq_ignore_ascii_case("false") {
                        return Some(serde_json::Value::Bool(false));
                    }
                }
                self.add_error(ResolveError::ParamTypeMismatch {
                    param: id.clone(),
                    expected: expected.clone(),
                    got: value_type_name(value).to_string(),
                });
                None
            }
            ParameterType::String => {
                if value.is_string() {
                    return Some(value.clone());
                }
                self.add_error(ResolveError::ParamTypeMismatch {
                    param: id.clone(),
                    expected: expected.clone(),
                    got: value_type_name(value).to_string(),
                });
                None
            }
            ParameterType::Date => {
                if let Some(s) = value.as_str() {
                    if is_valid_date(s) {
                        return Some(value.clone());
                    }
                    self.add_error(ResolveError::InvalidDateFormat {
                        param: id.clone(),
                        value: s.to_string(),
                    });
                    return None;
                }
                self.add_error(ResolveError::ParamTypeMismatch {
                    param: id.clone(),
                    expected: expected.clone(),
                    got: value_type_name(value).to_string(),
                });
                None
            }
            // Unknown future variant; accept any value rather than failing.
            _ => Some(value.clone()),
        }
    }

    fn resolve_input_materials(
        &mut self,
        declarations: &HashMap<String, schema::Material>,
        inputs: &CeremonyInputs,
    ) {
        for (name, material) in declarations {
            let id = MaterialId::new(name);

            if let Some(source) = inputs.materials.get(name) {
                if let Some(resolved) = self.materials.get_mut(&id) {
                    match (&mut resolved.kind, source) {
                        (MaterialKind::File { source: s, .. }, MaterialSource::File { .. }) => {
                            *s = Some(source.clone());
                        }
                        (
                            MaterialKind::Physical { identifier, .. },
                            MaterialSource::Identifier { identifier: id_str },
                        ) => {
                            *identifier = Some(id_str.clone());
                        }
                        _ => {
                            self.add_error(ResolveError::MaterialSourceMismatch { material: id });
                        }
                    }
                }
            } else if material.is_file() && material.path().is_none() {
                self.add_error(ResolveError::RequiredMaterialMissing(id));
            }
        }
    }

    fn apply_parameter_defaults(&mut self, declarations: &HashMap<String, schema::Parameter>) {
        for (name, decl) in declarations {
            let id = ParamId::new(name);
            if let Some(default) = &decl.default
                && let Some(param) = self.parameters.get_mut(&id)
            {
                param.value = default.clone();
            }
        }
    }

    // Phase 3: Step Resolution
    fn resolve_steps(&mut self, ceremony: &schema::Ceremony) -> Vec<Step> {
        let mut steps = Vec::new();
        let mut seen_step_ids = HashSet::new();
        let has_multiple_acts = !self.acts.is_empty();

        // Act order for label numbering (computed once, cheap).
        let act_order: Vec<ActId> = ceremony.acts.iter().map(|a| ActId::new(&a.id)).collect();
        let mut act_step_counters: HashMap<Option<ActId>, usize> = HashMap::new();

        for (section_id_str, section) in &ceremony.sections {
            let section_id = SectionId::new(section_id_str);
            let act_id = self.sections.get(&section_id).and_then(|s| s.act.clone());

            for (step_id_str, step) in &section.steps {
                let id = StepId::new(step_id_str);

                // Cross-section duplicate step ID check (within-section duplicates are
                // caught by the YAML parser as DuplicateKey errors).
                if !seen_step_ids.insert(step_id_str.clone()) {
                    self.add_error(ResolveError::DuplicateStep(id));
                    continue;
                }

                // Compute step label inline: single pass over sections/steps.
                let step_count = act_step_counters.entry(act_id.clone()).or_insert(0);
                #[allow(clippy::arithmetic_side_effects)]
                {
                    *step_count += 1;
                }
                let act_number = match &act_id {
                    Some(id) => act_order.iter().position(|a| a == id).map_or(1, |i| {
                        #[allow(clippy::arithmetic_side_effects)]
                        {
                            i + 1
                        }
                    }),
                    None => {
                        if act_order.is_empty() {
                            1
                        } else {
                            #[allow(clippy::arithmetic_side_effects)]
                            {
                                act_order.len() + 1
                            }
                        }
                    }
                };
                let step_label = if has_multiple_acts {
                    format!("{act_number}.{step_count}")
                } else {
                    step_count.to_string()
                };

                // Resolve role (from step or section default)
                let role = if let Some(role_ref) = &step.role {
                    self.resolve_role_ref(role_ref, &ReferenceContext::Step(id.clone()))
                } else {
                    self.sections
                        .get(&section_id)
                        .and_then(|s| s.default_role.clone())
                };

                let (reads, reads_resolved) = self.resolve_inputs(step.reads.as_ref(), &id);

                let creates = self.resolve_creates(step.creates.as_deref(), &id);

                let with_json = step
                    .with
                    .clone()
                    .unwrap_or_else(|| serde_json::Value::Object(serde_json::Map::new()));
                self.validate_expressions(&with_json, &id, "with");
                let with = parse_expr_value(&with_json);

                let description = step.description.as_ref().map(|desc| {
                    let desc = serde_json::Value::String(desc.clone());
                    self.validate_expressions(&desc, &id, "description");
                    parse_expr_value(&desc)
                });

                let retry = self.resolve_retry(&id, step);

                let resolved = Step {
                    id: id.clone(),
                    step_label,
                    section: section_id.clone(),
                    action: step.action,
                    backend: step.backend.clone(),
                    role,
                    preconditions: step.preconditions.clone(),
                    with,
                    reads,
                    reads_resolved,
                    creates,
                    description,
                    silent: step.silent,
                    retry,
                };

                self.validate_step_backend(&id, step, ceremony);
                self.validate_step_with(&id, step.action, &with_json, &resolved.with);

                steps.push(resolved);
            }
        }

        steps
    }

    /// What each step names under `creates:` against what it makes, and each
    /// output's declared kind against the same.
    ///
    /// The step's definition decides what it makes, so a mismatch is found
    /// here rather than at the end of the step that writes the file. Where
    /// the definition leaves a choice, as an `enter_value` whose `format:` is
    /// an expression, the output passes if any choice fits; the write checks
    /// the one made.
    fn validate_output_kinds(&mut self, execution_plan: &[Step]) {
        for step in execution_plan {
            let Some(created) = &step.creates else {
                continue;
            };
            let makes = step_makes(step);
            if makes.is_empty() {
                self.add_error(ResolveError::CreatesNothing {
                    step: step.id.clone(),
                    artifact: created.clone(),
                    action: step.action,
                });
                continue;
            }
            let id = OutputId::new(created.as_str());
            let Some(output) = self.outputs.get(&id) else {
                continue;
            };
            let declared = output.kind;
            // A symmetric key has no public half, so it is written as
            // nothing. Only a literal algorithm is known here; a key a backend
            // keeps without exporting its public half is found when the
            // output is written.
            if declared == FileKind::PublicKey
                && let Some(algorithm) = literal_algorithm(step).filter(|a| a.is_symmetric())
            {
                self.add_error(ResolveError::SymmetricKeyOutput {
                    output: id,
                    step: step.id.clone(),
                    algorithm,
                });
                continue;
            }
            if !makes.iter().any(|kind| kind.written_as() == Some(declared)) {
                self.add_error(ResolveError::OutputKindMismatch {
                    output: id,
                    declared,
                    step: step.id.clone(),
                    action: step.action,
                    makes,
                });
            }
        }
    }

    /// What each step reads against what its action takes there.
    ///
    /// An artifact's kind is known from the material that declares it or the
    /// step that makes it. A reference is refused only when no kind it may
    /// have is taken. Where the definition leaves the kind open, or the value
    /// decides, as bytes that may parse as a key, the step that reads it
    /// finds out.
    fn validate_input_kinds(&mut self, execution_plan: &[Step]) {
        let mut made: HashMap<ArtifactId, Made> = HashMap::new();
        for step in execution_plan {
            let contract = step.action.spec().reads;
            for (input, reference, accepts) in read_inputs(step, &contract) {
                if let Some(algorithm) = self.key_algorithm(reference, &made) {
                    let public = reads_only_public_half(reference, accepts)
                        || (reference.property().is_none()
                            && step.action == ActionType::ExportPublic);
                    let error = if public && algorithm.is_symmetric() {
                        Some(ResolveError::SymmetricKeyRead {
                            step: step.id.clone(),
                            action: step.action,
                            artifact: reference.artifact_id().to_string(),
                            algorithm,
                        })
                    } else if accepts.key_use == KeyUse::Sign
                        && algorithm.default_sign_algorithm().is_none()
                    {
                        Some(ResolveError::KeyCannotSign {
                            step: step.id.clone(),
                            action: step.action,
                            artifact: reference.artifact_id().to_string(),
                            algorithm,
                        })
                    } else if reference.property() == Some("kcv") && !algorithm.is_symmetric() {
                        Some(ResolveError::AsymmetricKeyCheckValue {
                            step: step.id.clone(),
                            action: step.action,
                            artifact: reference.artifact_id().to_string(),
                            algorithm,
                        })
                    } else {
                        None
                    };
                    if let Some(error) = error {
                        self.add_error(error);
                        continue;
                    }
                }
                let Some(kinds) = self.kinds_of(reference, &made) else {
                    continue;
                };
                let Some(kinds) = through_property(&kinds, reference.property(), accepts) else {
                    self.add_error(ResolveError::UnknownProperty {
                        step: step.id.clone(),
                        action: step.action,
                        artifact: reference.artifact_id().to_string(),
                        property: reference.property().unwrap_or_default().to_string(),
                        kinds,
                    });
                    continue;
                };
                if kinds.iter().any(|kind| accepts.may_take(*kind)) {
                    continue;
                }
                self.add_error(ResolveError::InputKindMismatch {
                    step: step.id.clone(),
                    action: step.action,
                    input: input.map(str::to_string),
                    artifact: reference.display_name(),
                    kinds,
                    accepts,
                });
            }
            if step.action == ActionType::OralReadback {
                self.check_oral_readback(step, &made);
            }
            if let Some(created) = &step.creates {
                made.insert(
                    created.clone(),
                    Made {
                        kinds: step_makes(step),
                        algorithm: literal_algorithm(step),
                    },
                );
            }
        }
    }

    /// Semantic checks specific to `oral_readback`:
    /// - `with.value` may hold only literals and `${param.*}` references;
    ///   artifacts belong in `reads.value`.
    /// - A value that is text, from `with.value` or a text artifact, refuses
    ///   `digest` and the byte formats (`hex`, `base32`).
    fn check_oral_readback(&mut self, step: &Step, made: &HashMap<ArtifactId, Made>) {
        let with_value = step.with.get("value");
        if let Some(value) = with_value {
            let mut disallowed = Vec::new();
            collect_non_param_refs(value, &mut disallowed);
            for ref_type in disallowed {
                let message = if ref_type == RefType::Artifact {
                    "'with.value' accepts only literals and parameters; pass artifacts through \
                     'reads.value'"
                        .to_string()
                } else {
                    "'with.value' accepts only literals and parameters".to_string()
                };
                self.add_error(ResolveError::InvalidWithValue {
                    step: step.id.clone(),
                    action: step.action,
                    message,
                });
            }
        }

        let reads_text = step
            .reads_resolved
            .as_ref()
            .and_then(|inputs| inputs.get("value"))
            .and_then(|reference| {
                let kinds = self.kinds_of(reference, made)?;
                through_property(
                    &kinds,
                    reference.property(),
                    step.action
                        .spec()
                        .reads
                        .input("value")
                        .unwrap_or(Accepts::kinds(&[])),
                )
            })
            .is_some_and(|kinds| kinds == [ArtifactKind::File(FileKind::Text)]);
        if !reads_text && with_value.is_none() {
            return;
        }
        // `with.digest` without `reads.value` is already refused by the schema.
        if reads_text && step.with.get("digest").is_some() {
            self.add_error(ResolveError::InvalidWithValue {
                step: step.id.clone(),
                action: step.action,
                message: "'digest' applies only to binary artifacts, not text".to_string(),
            });
        }
        if let Some(format) = step
            .with
            .get("format")
            .and_then(ExprValue::as_literal_string)
            .and_then(|s| s.parse::<rite_model::ReadbackFormat>().ok())
            && matches!(
                format,
                rite_model::ReadbackFormat::Hex | rite_model::ReadbackFormat::Base32
            )
        {
            self.add_error(ResolveError::InvalidWithValue {
                step: step.id.clone(),
                action: step.action,
                message: format!(
                    "'format: {format}' applies to bytes, not text; use 'format: nato' for \
                     text, or pass an artifact through 'reads.value'"
                ),
            });
        }
    }

    /// The algorithm of the key a reference names, when it is known: a held
    /// key's declared algorithm, or the literal one the step that made it
    /// names.
    fn key_algorithm(
        &self,
        reference: &ArtifactRef,
        made: &HashMap<ArtifactId, Made>,
    ) -> Option<KeyAlgorithm> {
        match reference {
            ArtifactRef::Material { id, .. } => match &self.materials.get(id)?.kind {
                MaterialKind::BackendKey(key) => Some(key.algorithm),
                _ => None,
            },
            ArtifactRef::Produced { id, .. } => made.get(id)?.algorithm,
            ArtifactRef::Credential { .. } => None,
        }
    }

    /// What the artifact a reference names may be, from the material that
    /// declares it or what the step before made, before any property.
    ///
    /// `None` where nothing is known: an artifact no earlier step makes,
    /// which the ordering check reports.
    fn kinds_of(
        &self,
        reference: &ArtifactRef,
        made: &HashMap<ArtifactId, Made>,
    ) -> Option<Vec<ArtifactKind>> {
        let kinds = match reference {
            ArtifactRef::Material { id, .. } => vec![self.materials.get(id)?.kind.artifact_kind()],
            ArtifactRef::Produced { id, .. } => made.get(id)?.kinds.clone(),
            ArtifactRef::Credential { .. } => vec![ArtifactKind::Credential],
        };
        (!kinds.is_empty()).then_some(kinds)
    }

    fn validate_step_backend(
        &mut self,
        id: &StepId,
        step: &schema::StepBody,
        ceremony: &schema::Ceremony,
    ) {
        if step.backend.is_some() && step.action.spec().backend == BackendUsage::Unused {
            self.warnings
                .push(ResolveWarning::UnusedBackend { step: id.clone() });
        }
        if let Some(backend_name) = &step.backend
            && !ceremony.backends.contains_key(backend_name)
        {
            self.add_error(ResolveError::UndeclaredBackend {
                step: id.clone(),
                backend: backend_name.clone(),
            });
        }
    }

    /// Lower the DSL `retry:` value to a [`RetryPolicy`]. A zero attempt
    /// budget is rejected with a diagnostic and treated as `Never`.
    fn resolve_retry(&mut self, id: &StepId, step: &schema::StepBody) -> RetryPolicy {
        match &step.retry {
            None => RetryPolicy::Prompt,
            Some(schema::RetrySpec::Never) => RetryPolicy::Never,
            Some(schema::RetrySpec::Attempts { attempts }) => {
                if *attempts == 0 {
                    self.add_error(ResolveError::InvalidRetryAttempts { step: id.clone() });
                    RetryPolicy::Never
                } else {
                    RetryPolicy::MaxAttempts(*attempts)
                }
            }
        }
    }

    /// Check a step's `with:` block against its action's schema.
    ///
    /// The block is checked as written, where an expression is a string. A
    /// violation at or below a value still carrying an expression is
    /// dropped: that value belongs to run time and is checked when the step
    /// runs. A misspelled key whose value is an expression is still reported,
    /// since the key is known now.
    ///
    /// The rules over several values that a schema cannot say run on every
    /// block, whatever the schema found, and read only the values whose
    /// shape they need.
    fn validate_step_with(
        &mut self,
        id: &StepId,
        action: ActionType,
        raw: &serde_json::Value,
        with: &rite_model::expression::ExprValue,
    ) {
        let check = match rite_model::validate::params_check(action) {
            Ok(check) => check,
            Err(error) => {
                self.add_error(ResolveError::SchemaViolation {
                    step: id.clone(),
                    field: Pointer::root(),
                    anchor: Anchor::Key,
                    keyword: "$schema".to_string(),
                    message: error.to_string(),
                });
                return;
            }
        };
        let mut reported = HashSet::new();
        for violation in check.validate(raw) {
            if is_deferred(with, &violation.instance_path) {
                continue;
            }
            let message = check.message(action, raw, &violation, Values::Shown);
            // Two keywords can say the same thing about one entry.
            if !reported.insert(message.clone()) {
                continue;
            }
            let (field, anchor) = violation.anchor();
            self.add_error(ResolveError::SchemaViolation {
                step: id.clone(),
                field,
                anchor,
                keyword: violation.keyword.name().to_string(),
                message,
            });
        }
        self.validate_step_cross_field(id, action, with, &mut reported);
    }

    /// Check the literal `with:` values against the rules over several
    /// values, which a schema cannot say.
    ///
    /// Values still carrying an expression have nothing to check yet, so the
    /// literal projection is what gets inspected and an absent field is never
    /// reported. A rule the schema also says, already in `reported`, is
    /// reported once.
    fn validate_step_cross_field(
        &mut self,
        id: &StepId,
        action: ActionType,
        with: &rite_model::expression::ExprValue,
        reported: &mut HashSet<String>,
    ) {
        let Some(literal) = rite_model::expression::literal_expr_value(with) else {
            return;
        };
        for error in rite_model::params::cross_field(action, &literal) {
            if !reported.insert(error.message.clone()) {
                continue;
            }
            self.add_error(ResolveError::InvalidWithValue {
                step: id.clone(),
                action,
                message: error.message,
            });
        }
    }

    /// Resolve a step's `creates:` value to the artifact id it declares, and
    /// record which step produces it.
    ///
    /// An id that is not a portable filename is rejected: ids name the files in
    /// the run directory.
    fn resolve_creates(&mut self, creates: Option<&str>, step: &StepId) -> Option<ArtifactId> {
        let artifact_id = ArtifactId::new(creates?);
        if let Err(e) = rite_model::validate_component(artifact_id.as_str()) {
            self.add_error(ResolveError::UnsafeArtifactId {
                id: artifact_id,
                reason: e.to_string(),
            });
            return None;
        }
        if self
            .materials
            .contains(&MaterialId::new(artifact_id.as_str()))
        {
            // A reader would get the material: it is looked up first.
            self.add_error(ResolveError::ArtifactNamesMaterial {
                step: step.clone(),
                artifact: artifact_id.clone(),
            });
        }
        self.produced_artifacts
            .insert(artifact_id.clone(), step.clone());
        Some(artifact_id)
    }

    /// Report a scalar that should have held a reference and did not.
    fn add_reference_error(
        &mut self,
        context: &ReferenceContext,
        field: &str,
        value: &str,
        failure: ReferenceFailure,
    ) {
        let context = context.clone();
        let field = field.to_string();
        let value = value.to_string();
        self.add_error(match failure {
            ReferenceFailure::Unparsed(reason) => ResolveError::InvalidReferenceSyntax {
                context,
                field,
                value,
                reason,
            },
            ReferenceFailure::Computed => ResolveError::ExpectedReference {
                context,
                field,
                value,
            },
        });
    }

    /// Report every `${...}` in a step value that does not parse.
    ///
    /// `${` always opens an expression, so an occurrence that does not parse is
    /// kept as the literal text an author typed and handed to the action as if
    /// they meant it. A `path:` of `${paramm.out}` writes a file named exactly
    /// that. Reporting here is the difference between a typo `rite check`
    /// catches and a step that runs with the wrong value.
    fn validate_expressions(&mut self, value: &serde_json::Value, step: &StepId, field: &str) {
        self.validate_expressions_at(value, step, field, 0);
    }

    /// Depth-tracking worker for [`Self::validate_expressions`].
    ///
    /// The cap mirrors the one `lower_ceremony` enforces on ceremony YAML, so a
    /// value that came through the parser never reaches it. It bounds the walk
    /// for a caller that builds a `schema::Ceremony` directly.
    fn validate_expressions_at(
        &mut self,
        value: &serde_json::Value,
        step: &StepId,
        field: &str,
        depth: usize,
    ) {
        if depth >= crate::lower::MAX_YAML_DEPTH {
            return;
        }
        let child_depth = depth.saturating_add(1);
        match value {
            serde_json::Value::String(s) => {
                for invalid in rite_model::expression::find_invalid_expressions(s) {
                    self.add_reference_error(
                        &ReferenceContext::Step(step.clone()),
                        field,
                        &invalid.text,
                        ReferenceFailure::Unparsed(invalid.reason),
                    );
                }
            }
            serde_json::Value::Object(map) => {
                for (key, child) in map {
                    self.validate_expressions_at(
                        child,
                        step,
                        &format!("{field}.{key}"),
                        child_depth,
                    );
                }
            }
            serde_json::Value::Array(items) => {
                for (index, child) in items.iter().enumerate() {
                    self.validate_expressions_at(
                        child,
                        step,
                        &format!("{field}[{index}]"),
                        child_depth,
                    );
                }
            }
            serde_json::Value::Number(_) | serde_json::Value::Bool(_) | serde_json::Value::Null => {
            }
        }
    }

    fn resolve_role_ref(&mut self, role_ref: &str, context: &ReferenceContext) -> Option<RoleId> {
        let reference = match require_reference(role_ref) {
            Ok(reference) => reference,
            Err(failure) => {
                self.add_reference_error(context, "role", role_ref, failure);
                return None;
            }
        };

        if reference.ref_type != RefType::Role {
            self.add_error(ResolveError::ReferenceTypeMismatch {
                context: context.clone(),
                field: "role".to_string(),
                expected: RefType::Role,
                actual: reference.ref_type,
                value: role_ref.to_string(),
            });
            return None;
        }

        let id = RoleId::new(&reference.name);
        if !self.roles.contains(&id) {
            self.add_error(ResolveError::UnknownRole {
                role: id.clone(),
                context: context.clone(),
            });
            return None;
        }
        Some(id)
    }

    /// Resolve input references from step YAML.
    ///
    /// Returns both:
    /// - `Vec<ArtifactRef>` for ordering validation (all referenced artifacts)
    /// - `Option<StepInputs>` for handler access (structured for Single vs Named)
    fn resolve_inputs(
        &mut self,
        reads: Option<&serde_json::Value>,
        step_id: &StepId,
    ) -> (Vec<ArtifactRef>, Option<StepInputs>) {
        let Some(reads) = reads else {
            return (vec![], None);
        };

        match reads {
            serde_json::Value::String(s) => {
                // Single input: reads: "${artifact.keypair}"
                if let Some(artifact_ref) = self.resolve_artifact_ref(s, step_id, "reads") {
                    let typed = StepInputs::Single(artifact_ref.clone());
                    (vec![artifact_ref], Some(typed))
                } else {
                    (vec![], None)
                }
            }
            serde_json::Value::Object(map) => {
                // Named inputs: reads: { key_to_wrap: "...", wrapping_key: "..." }
                // A value is one reference or a list of them; whether the
                // action takes the shape given is the contract's check.
                let mut refs = Vec::new();
                let mut named = HashMap::new();

                for (key, value) in map {
                    let field = format!("reads.{key}");
                    match value {
                        serde_json::Value::String(s) => {
                            if let Some(artifact_ref) =
                                self.resolve_artifact_ref(s, step_id, &field)
                            {
                                refs.push(artifact_ref.clone());
                                named.insert(key.clone(), NamedInput::One(artifact_ref));
                            }
                        }
                        serde_json::Value::Array(items) => {
                            let mut many = Vec::with_capacity(items.len());
                            for (i, item) in items.iter().enumerate() {
                                let field = format!("{field}[{i}]");
                                let Some(s) = item.as_str() else {
                                    self.add_error(ResolveError::ReadsInputNotAString {
                                        context: ReferenceContext::Step(step_id.clone()),
                                        field,
                                        found: value_type_name(item),
                                    });
                                    continue;
                                };
                                if let Some(artifact_ref) =
                                    self.resolve_artifact_ref(s, step_id, &field)
                                {
                                    refs.push(artifact_ref.clone());
                                    many.push(artifact_ref);
                                }
                            }
                            named.insert(key.clone(), NamedInput::Many(many));
                        }
                        other => {
                            self.add_error(ResolveError::ReadsInputNotAString {
                                context: ReferenceContext::Step(step_id.clone()),
                                field,
                                found: value_type_name(other),
                            });
                        }
                    }
                }

                let typed = if named.is_empty() {
                    None
                } else {
                    Some(StepInputs::Named(named))
                };

                (refs, typed)
            }
            other => {
                self.add_error(ResolveError::ReadsNotAReferenceOrMap {
                    context: ReferenceContext::Step(step_id.clone()),
                    found: value_type_name(other),
                });
                (vec![], None)
            }
        }
    }

    fn resolve_artifact_ref(
        &mut self,
        ref_str: &str,
        step_id: &StepId,
        field: &str,
    ) -> Option<ArtifactRef> {
        let reference = match require_reference(ref_str) {
            Ok(reference) => reference,
            Err(failure) => {
                self.add_reference_error(
                    &ReferenceContext::Step(step_id.clone()),
                    field,
                    ref_str,
                    failure,
                );
                return None;
            }
        };

        if reference.ref_type == RefType::Credential {
            let id = CredentialId::new(&reference.name);
            if !self.credentials.contains(&id) {
                self.add_error(ResolveError::UnknownCredential {
                    credential: id,
                    context: ReferenceContext::Step(step_id.clone()),
                });
                return None;
            }
            if let Some(property) = reference.property {
                self.add_error(ResolveError::CredentialProperty {
                    step: step_id.clone(),
                    credential: id,
                    property,
                });
                return None;
            }
            return Some(ArtifactRef::Credential { id });
        }
        if reference.ref_type != RefType::Artifact {
            self.add_error(ResolveError::ReferenceTypeMismatch {
                context: ReferenceContext::Step(step_id.clone()),
                field: field.to_string(),
                expected: RefType::Artifact,
                actual: reference.ref_type,
                value: ref_str.to_string(),
            });
            return None;
        }

        let material_id = MaterialId::new(&reference.name);
        if self.materials.contains(&material_id) {
            return Some(ArtifactRef::Material {
                id: material_id,
                property: reference.property,
            });
        }

        Some(ArtifactRef::Produced {
            id: ArtifactId::new(&reference.name),
            property: reference.property,
        })
    }

    /// The `slot` of each generated key. A device with slots may require one,
    /// and another refuses it. Generating never replaces a key, so a slot that
    /// an earlier step or a declared key uses is refused until a step deletes
    /// that key. A slot given by an expression is left to the card, and a
    /// value that is no PIV slot to the check of `with`.
    fn check_key_slots(
        &mut self,
        execution_plan: &[Step],
        backends: &HashMap<String, rite_sdk::BackendConfig>,
    ) {
        // Slots, each on the backend that has it.
        let mut taken: TakenPlaces<(&str, rite_sdk::PivSlot)> = TakenPlaces::new();
        for (id, material) in self.materials.iter() {
            if let MaterialKind::BackendKey(key) = &material.kind
                && backends
                    .get(&key.backend)
                    .is_some_and(|config| config.provider.takes_slot())
                && let Some(slot) = rite_sdk::PivSlot::from_hint(key.key_id.as_str())
            {
                taken.take(
                    (key.backend.as_str(), slot),
                    Some(ArtifactId::new(id.as_str())),
                    format!("material '{id}'"),
                );
            }
        }
        for step in execution_plan {
            taken.free_deleted(step);
            if step.action != ActionType::GenerateKey {
                continue;
            }
            let Some(backend) = step.backend.as_deref() else {
                continue;
            };
            let Some(provider) = backends.get(backend).map(|config| config.provider) else {
                continue;
            };
            let Some(value) = step.with.get("slot") else {
                if provider.needs_slot() {
                    self.errors.push(ResolveError::SlotMissing {
                        step: step.id.clone(),
                        backend: backend.to_string(),
                    });
                }
                continue;
            };
            if !provider.takes_slot() {
                self.errors.push(ResolveError::SlotRefused {
                    step: step.id.clone(),
                    backend: backend.to_string(),
                    provider,
                });
                continue;
            }
            let Some(name) = value.as_literal_string() else {
                continue;
            };
            let Some(slot) = rite_sdk::PivSlot::from_hint(name) else {
                continue;
            };
            let by = format!("step '{}'", step.id);
            if let Some(earlier) = taken.take((backend, slot), step.creates.clone(), by) {
                self.errors.push(ResolveError::SlotTaken {
                    step: step.id.clone(),
                    backend: backend.to_string(),
                    slot: name.to_string(),
                    by: earlier,
                });
            }
        }
    }

    /// The label a new key gets: always on a device that keeps it, and for a
    /// generated key only there. A token refuses a label it already holds, from an
    /// earlier step or a key the ceremony says it holds. Labels given by an
    /// expression are left to the token.
    fn check_key_names(
        &mut self,
        execution_plan: &[Step],
        backends: &HashMap<String, rite_sdk::BackendConfig>,
    ) {
        // Labels, each on the backend that keeps it.
        let mut taken: TakenPlaces<(String, String)> = TakenPlaces::new();
        for (id, material) in self.materials.iter() {
            if let MaterialKind::BackendKey(key) = &material.kind
                && backends
                    .get(&key.backend)
                    .is_some_and(|config| config.provider.takes_label())
            {
                taken.take(
                    (key.backend.clone(), key.key_id.as_str().to_string()),
                    Some(ArtifactId::new(id.as_str())),
                    format!("material '{id}'"),
                );
            }
        }
        for step in execution_plan {
            taken.free_deleted(step);
            if !matches!(
                step.action,
                ActionType::GenerateKey | ActionType::ImportKey | ActionType::UnwrapKey
            ) {
                continue;
            }
            let Some(backend) = step.backend.as_deref() else {
                continue;
            };
            let Some(provider) = backends.get(backend).map(|config| config.provider) else {
                continue;
            };
            let Some(label) = step.with.get("label") else {
                if provider.needs_label() {
                    self.errors.push(ResolveError::LabelMissing {
                        step: step.id.clone(),
                        backend: backend.to_string(),
                    });
                }
                continue;
            };
            if !provider.takes_label() {
                if step.action == ActionType::GenerateKey {
                    self.errors.push(ResolveError::LabelRefused {
                        step: step.id.clone(),
                        backend: backend.to_string(),
                        provider,
                    });
                }
                continue;
            }
            let Some(label) = label.as_literal_string() else {
                continue;
            };
            if provider == rite_sdk::Provider::Pkcs11 && label.len() > PKCS11_LABEL_BYTES {
                self.warnings.push(ResolveWarning::LongLabel {
                    step: step.id.clone(),
                    backend: backend.to_string(),
                    length: label.len(),
                });
            }
            let by = format!("step '{}'", step.id);
            let place = (backend.to_string(), label.to_string());
            if let Some(earlier) = taken.take(place, step.creates.clone(), by) {
                self.errors.push(ResolveError::LabelTaken {
                    step: step.id.clone(),
                    backend: backend.to_string(),
                    label: label.to_string(),
                    by: earlier,
                });
            }
        }
    }

    /// Two PKCS#11 backends that name one token: the token keeps one login
    /// for the process, so a login through either is a login through both.
    /// A token is its module and the label and serial that pick it.
    fn check_shared_tokens(&mut self, backends: &HashMap<String, rite_sdk::BackendConfig>) {
        let field = |config: &rite_sdk::BackendConfig, name: &str| {
            config.extra.get(name)?.as_str().map(str::to_string)
        };
        let mut names: Vec<_> = backends
            .iter()
            .filter(|(_, config)| config.provider == rite_sdk::Provider::Pkcs11)
            .collect();
        names.sort_by_key(|(name, _)| *name);
        let mut seen = BTreeMap::new();
        for (name, config) in names {
            let token = (
                field(config, "module"),
                field(config, "token_label"),
                field(config, "serial"),
            );
            if let Some(first) = seen.insert(token, name) {
                self.errors.push(ResolveError::SharedToken {
                    first: first.clone(),
                    second: name.clone(),
                });
            }
        }
    }

    /// Refuse a step whose backend's provider lacks a capability its action
    /// needs, as `attest_key` on a backend that does not attest, and a
    /// step its key store cannot run: `delete_key` or `import_key` where it
    /// does not delete or import, a container around a key that stays on the
    /// device, or an unwrap that does not say what comes out.
    ///
    /// The provider answers without a device, so this holds for every build;
    /// whether the device itself offers a capability is asked when it is
    /// bound. A dry run swaps in the mock, which has them all, so only this
    /// check stops a rehearsal passing a step the real run would fail.
    fn check_backend_capabilities(
        &mut self,
        execution_plan: &[Step],
        backends: &HashMap<String, rite_sdk::BackendConfig>,
    ) {
        for step in execution_plan {
            let Some(backend) = step.backend.as_deref() else {
                continue;
            };
            let Some(config) = backends.get(backend) else {
                continue;
            };
            let provider = config.provider;
            if step.action == ActionType::UnwrapKey {
                self.check_unwrapping_key(step, execution_plan);
            }
            for needs in step.backend_needs() {
                if !needs.iter().any(|&need| provider.can(need)) {
                    self.errors.push(ResolveError::BackendLacksCapability {
                        step: step.id.clone(),
                        action: step.action,
                        backend: backend.to_string(),
                        provider,
                        needs,
                    });
                }
            }
            // Support inside the key store capability, which a provider
            // states on its own until capabilities carry it.
            if !provider.can(Capability::KeyStore) {
                continue;
            }
            match step.action {
                ActionType::DeleteKey if !provider.deletes_keys() => {
                    self.errors.push(ResolveError::BackendCannotDeleteKeys {
                        step: step.id.clone(),
                        backend: backend.to_string(),
                        provider,
                    });
                }
                ActionType::ImportKey if !provider.imports_keys() => {
                    self.errors.push(ResolveError::BackendCannotImportKeys {
                        step: step.id.clone(),
                        backend: backend.to_string(),
                        provider,
                    });
                }
                ActionType::ImportKey if !provider.imports_private_keys() => {
                    if let Some(algorithm) = literal_algorithm(step)
                        && !algorithm.is_symmetric()
                    {
                        self.errors.push(ResolveError::PrivateKeyImportRefused {
                            step: step.id.clone(),
                            backend: backend.to_string(),
                            provider,
                            algorithm,
                        });
                    }
                }
                ActionType::WrapKey if provider.wraps_on_device() => {
                    if let Some(scheme) = container_scheme(step) {
                        self.errors.push(ResolveError::ContainerOnDevice {
                            step: step.id.clone(),
                            backend: backend.to_string(),
                            provider,
                            scheme,
                        });
                    }
                    self.check_scheme_carries_key(step, execution_plan, backend, provider);
                }
                ActionType::UnwrapKey if provider.wraps_on_device() => {
                    if step.with.get("algorithm").is_none() {
                        self.errors.push(ResolveError::UnwrapAlgorithmMissing {
                            step: step.id.clone(),
                            backend: backend.to_string(),
                            provider,
                        });
                    }
                    if let Some(reference) = named_input(step, "wrapped_data")
                        && self
                            .wrapped_scheme(reference, execution_plan)
                            .is_some_and(rite_sdk::WrapScheme::is_self_describing)
                    {
                        self.errors.push(ResolveError::ContainerUnwrapOnDevice {
                            step: step.id.clone(),
                            backend: backend.to_string(),
                            provider,
                            input: reference.artifact_id().to_string(),
                        });
                    }
                }
                _ => {}
            }
        }
    }

    /// Refuse a `wrap_key` step that wraps a private key on a device with a
    /// scheme the device runs for symmetric keys only. A scheme or an
    /// algorithm given by an expression is left to the run.
    fn check_scheme_carries_key(
        &mut self,
        step: &Step,
        execution_plan: &[Step],
        backend: &str,
        provider: rite_sdk::Provider,
    ) {
        let Some((scheme, instead)) = wrap_scheme(step)
            .and_then(|scheme| Some((scheme, scheme.on_device_private_key_alternative()?)))
        else {
            return;
        };
        let Some(reference) = named_input(step, "key_to_wrap") else {
            return;
        };
        let algorithm = self.planned_algorithm(reference, execution_plan);
        if let Some(algorithm) = algorithm.filter(|algorithm| !algorithm.is_symmetric()) {
            self.errors.push(ResolveError::SchemeForSymmetricKeys {
                step: step.id.clone(),
                artifact: reference.artifact_id().to_string(),
                algorithm,
                scheme,
                backend: backend.to_string(),
                provider,
                instead,
            });
        }
    }

    /// Refuse an `unwrap_key` step whose key is not one the wrapped key's
    /// scheme runs under. A scheme or an algorithm the file does not give is
    /// left to the run.
    fn check_unwrapping_key(&mut self, step: &Step, execution_plan: &[Step]) {
        let (Some(wrapped), Some(key)) = (
            named_input(step, "wrapped_data"),
            named_input(step, "unwrapping_key"),
        ) else {
            return;
        };
        let (Some(scheme), Some(algorithm)) = (
            self.wrapped_scheme(wrapped, execution_plan),
            self.planned_algorithm(key, execution_plan),
        ) else {
            return;
        };
        if !scheme.unwraps_under(algorithm) {
            self.errors.push(ResolveError::UnwrappingKeyMismatch {
                step: step.id.clone(),
                input: wrapped.artifact_id().to_string(),
                scheme,
                key: key.artifact_id().to_string(),
                algorithm,
            });
        }
    }

    /// The algorithm of the key a reference names, as its material or the
    /// step that makes it declares.
    fn planned_algorithm(
        &self,
        reference: &ArtifactRef,
        execution_plan: &[Step],
    ) -> Option<KeyAlgorithm> {
        match reference {
            ArtifactRef::Produced { id, .. } => execution_plan
                .iter()
                .find(|made| made.creates.as_ref() == Some(id))
                .and_then(literal_algorithm),
            _ => self.key_algorithm(reference, &HashMap::new()),
        }
    }

    /// The scheme of a wrapped key: what its material declares, or what the
    /// step that wrapped it names.
    fn wrapped_scheme(
        &self,
        reference: &ArtifactRef,
        execution_plan: &[Step],
    ) -> Option<rite_sdk::WrapScheme> {
        match reference {
            ArtifactRef::Material { id, .. } => match &self.materials.get(id)?.kind {
                MaterialKind::File { scheme, .. } => *scheme,
                _ => None,
            },
            ArtifactRef::Produced { id, .. } => execution_plan
                .iter()
                .find(|made| {
                    made.action == ActionType::WrapKey && made.creates.as_ref() == Some(id)
                })
                .and_then(wrap_scheme),
            ArtifactRef::Credential { .. } => None,
        }
    }

    /// Refuse a step that uses a key an earlier `delete_key` step deleted.
    /// The run would fail there, after a deletion it cannot undo. Its public
    /// half stays readable: the artifact carries it.
    fn check_reads_after_deletion(&mut self, execution_plan: &[Step]) {
        let mut deleted: HashMap<ArtifactId, StepId> = HashMap::new();
        for step in execution_plan {
            for (_, reference, accepts) in read_inputs(step, &step.action.spec().reads) {
                if let Some(deleted_by) = deleted.get(&reference.artifact_id())
                    && !reads_only_public_half(reference, accepts)
                {
                    self.errors.push(ResolveError::ReadsDeletedKey {
                        step: step.id.clone(),
                        artifact: reference.artifact_id(),
                        deleted_by: deleted_by.clone(),
                    });
                }
                if step.action == ActionType::DeleteKey {
                    deleted.insert(reference.artifact_id(), step.id.clone());
                }
            }
        }
    }

    /// Warn about an attestation a step creates and no `verify_attestation`
    /// step checks.
    fn check_attestations_verified(&mut self, execution_plan: &[Step]) {
        let verified: HashSet<&ArtifactId> = execution_plan
            .iter()
            .filter(|step| step.action == ActionType::VerifyAttestation)
            .filter_map(|step| match step.reads_resolved.as_ref()? {
                StepInputs::Named(inputs) => match inputs.get("attestation")? {
                    NamedInput::One(ArtifactRef::Produced { id, .. }) => Some(id),
                    _ => None,
                },
                StepInputs::Single(_) => None,
            })
            .collect();
        for step in execution_plan {
            if step.action == ActionType::AttestKey
                && let Some(created) = &step.creates
                && !verified.contains(created)
            {
                self.warnings.push(ResolveWarning::AttestationNotVerified {
                    step: step.id.clone(),
                    attestation: created.clone(),
                });
            }
        }
    }

    /// Follow the sessions credentials open on each backend through the
    /// `authenticate` and `end_session` steps, and check each step against
    /// them.
    ///
    /// On a device that keeps its keys behind a login:
    ///
    /// - A step that generates, imports, deletes or exports a key needs a
    ///   session granting `manage_keys`, and is refused before one.
    /// - On a PKCS#11 token, a step that uses a key's private half needs a
    ///   session granting `use_keys`, and is refused before one. On a PIV
    ///   card it is a warning: a slot whose PIN policy is `never` needs no
    ///   PIN, and the policy is not known until the card is read. So is a
    ///   key in a slot whose default policy is `always` (9C) used a second
    ///   time after one login. A key is one the device held before the run
    ///   or one a step made on it; a key `generate_key` made has its slot's
    ///   default.
    /// - A PKCS#11 token holds one login at a time, and answers a second
    ///   without checking its PIN: a second login Rite makes before an
    ///   `end_session` is refused. A login made out of band is not Rite's,
    ///   and does not count.
    /// - `end_session` ends a session open on its backend, on a device where
    ///   Rite can end one, or one made out of band.
    ///
    /// Warns of a session that grants more than `use_keys`, on a device
    /// where it can end, left open after a later step needed another.
    fn check_sessions(
        &mut self,
        execution_plan: &[Step],
        backends: &HashMap<String, rite_sdk::BackendConfig>,
    ) {
        use rite_model::CredentialGrant;
        let provider = |name: &str| backends.get(name).map(|config| config.provider);
        let takes_pin = |name: &str| provider(name).is_some_and(rite_sdk::Provider::takes_pin);
        let mut errors = Vec::new();
        let mut warnings = Vec::new();
        // Keys a step made on a device that takes a PIN, by artifact, with
        // the PIN policy when the step shows it.
        let mut made_on: HashMap<&str, (&str, Option<rite_sdk::PivPinPolicy>)> = HashMap::new();
        let mut sessions = Sessions::default();
        // `always` keys used since their device's last PIN step.
        let mut spent: HashSet<(&str, &str)> = HashSet::new();
        for step in execution_plan {
            let Some(backend) = step.backend.as_deref() else {
                continue;
            };
            let on = provider(backend);
            match step.action {
                ActionType::Authenticate => {
                    let Some(credential) = self.authenticated_credential(step) else {
                        sessions.unknown.insert(backend);
                        continue;
                    };
                    // The PIN that releases a protected credential is
                    // verified too.
                    let releasing = credential
                        .protected_by()
                        .and_then(|by| self.credentials.get(by));
                    let opened: Vec<&Credential> =
                        std::iter::once(credential).chain(releasing).collect();
                    if opened
                        .iter()
                        .any(|opened| opened.grants.contains(CredentialGrant::UseKeys))
                    {
                        spent.retain(|(holder, _)| *holder != backend);
                    }
                    errors.extend(sessions.open(
                        step,
                        backend,
                        on.is_some_and(rite_model::one_login_at_a_time),
                        opened,
                    ));
                    continue;
                }
                ActionType::EndSession => {
                    let Some(credential) = self.authenticated_credential(step) else {
                        continue;
                    };
                    if let Some(provider) = on
                        && credential.rite_logs_in()
                        && !rite_model::ends_sessions(provider)
                    {
                        errors.push(ResolveError::EndSessionUnsupported {
                            step: step.id.clone(),
                            backend: backend.to_string(),
                            provider,
                        });
                    }
                    errors.extend(sessions.end(step, backend, credential));
                    continue;
                }
                _ => {}
            }

            let held = held_keys_used_privately(&self.materials, step)
                .into_iter()
                .filter(|(_, key)| key.backend == backend && takes_pin(&key.backend))
                .map(|(id, key)| {
                    let policy = rite_sdk::PivSlot::from_hint(key.key_id.as_str())
                        .map(rite_sdk::PivSlot::default_pin_policy);
                    (id.as_str(), key.backend.as_str(), policy)
                });
            let made = reads_privately(step)
                .filter_map(|reference| match reference {
                    ArtifactRef::Produced { id, .. } => made_on.get_key_value(id.as_str()),
                    ArtifactRef::Material { .. } | ArtifactRef::Credential { .. } => None,
                })
                .filter(|(_, (holder, _))| *holder == backend)
                .map(|(id, (holder, policy))| (*id, *holder, *policy));
            let used: Vec<_> = held.chain(made).collect();
            let mut needs = Vec::new();
            if step.action.spec().manages_keys {
                needs.push(CredentialGrant::ManageKeys);
            }
            if !used.is_empty() {
                needs.push(CredentialGrant::UseKeys);
            }

            if let Some(provider) = on.filter(|provider| rite_model::enforces_grants(*provider)) {
                errors.extend(self.grant_errors(step, backend, provider, &needs, &sessions));
            }
            if !on.is_some_and(rite_model::one_login_at_a_time) {
                let unlocked = sessions.granted(backend, CredentialGrant::UseKeys);
                warnings.extend(pin_warnings(step, &used, unlocked, &mut spent));
            }
            sessions.used(step, backend, &needs);
            if let Some(created) = &step.creates
                && takes_pin(backend)
                && step_makes(step).contains(&ArtifactKind::BackendKey)
            {
                made_on.insert(created.as_str(), (backend, generated_pin_policy(step, on)));
            }
        }
        warnings.extend(
            sessions.left_open(|backend| provider(backend).is_some_and(rite_model::ends_sessions)),
        );
        self.errors.extend(errors);
        self.warnings.extend(warnings);
    }

    /// The errors for each grant `step` `needs` on `backend` that no open
    /// session grants. Using a key is checked only on a token: a PIV slot may
    /// need no PIN, which [`pin_warnings`] says.
    fn grant_errors(
        &self,
        step: &Step,
        backend: &str,
        provider: rite_sdk::Provider,
        needs: &[rite_model::CredentialGrant],
        sessions: &Sessions<'_>,
    ) -> Vec<ResolveError> {
        needs
            .iter()
            .copied()
            .filter(|grant| {
                *grant == rite_model::CredentialGrant::ManageKeys
                    || rite_model::one_login_at_a_time(provider)
            })
            .filter(|grant| !sessions.granted(backend, *grant))
            .map(|grant| {
                if rite_model::can_grant(provider, grant) {
                    ResolveError::GrantRequired {
                        step: step.id.clone(),
                        backend: backend.to_string(),
                        grant,
                        credential: self.only_credential(backend, grant),
                    }
                } else {
                    ResolveError::GrantUnavailable {
                        step: step.id.clone(),
                        backend: backend.to_string(),
                        provider,
                        grant,
                    }
                }
            })
            .collect()
    }

    /// The credential an `authenticate` or `end_session` step reads, once
    /// resolved.
    fn authenticated_credential(&self, step: &Step) -> Option<&Credential> {
        match step.reads_resolved.as_ref()?.get("credential")? {
            ArtifactRef::Credential { id } => self.credentials.get(id),
            ArtifactRef::Material { .. } | ArtifactRef::Produced { .. } => None,
        }
    }

    /// An `authenticate` step gives a value exactly when its credential is
    /// held.
    fn check_credential_values(&mut self, execution_plan: &[Step]) {
        for step in execution_plan {
            if step.action != ActionType::Authenticate {
                continue;
            }
            let Some(credential) = self.authenticated_credential(step) else {
                continue;
            };
            let gives_value = step
                .reads_resolved
                .as_ref()
                .is_some_and(|inputs| inputs.get("value").is_some());
            let error = match (
                credential.source == rite_model::CredentialSource::Held,
                gives_value,
            ) {
                (true, false) => ResolveError::HeldCredentialWithoutValue {
                    step: step.id.clone(),
                    credential: credential.id.clone(),
                },
                (false, true) => ResolveError::ValueForUnheldCredential {
                    step: step.id.clone(),
                    credential: credential.id.clone(),
                    value_source: credential.source.as_str(),
                },
                _ => continue,
            };
            self.errors.push(error);
        }
    }

    /// The credential of `backend` that grants `grant`, when the ceremony
    /// declares exactly one, to name it in an error.
    fn only_credential(
        &self,
        backend: &str,
        grant: rite_model::CredentialGrant,
    ) -> Option<CredentialId> {
        let mut declared = self.credentials.iter().filter(|(_, credential)| {
            credential.backend == backend && credential.grants.contains(grant)
        });
        match (declared.next(), declared.next()) {
            (Some((only, _)), None) => Some(only.clone()),
            _ => None,
        }
    }

    /// A key's access policy is set by `generate_key`, to values its backend
    /// enforces (D8): an explicit value is a promise, `never` included. The
    /// other actions refuse the fields in their schema.
    fn check_access_policies(
        &mut self,
        execution_plan: &[Step],
        backends: &HashMap<String, rite_sdk::BackendConfig>,
    ) {
        for step in execution_plan {
            if step.action != ActionType::GenerateKey {
                continue;
            }
            if let Some(field) = access_by_expression(step) {
                self.errors.push(ResolveError::AccessByExpression {
                    step: step.id.clone(),
                    field,
                });
            }
            let Some((backend, provider)) = step
                .backend
                .as_deref()
                .and_then(|name| backends.get(name).map(|config| (name, config.provider)))
            else {
                continue;
            };
            // A PIV device holds no symmetric key, so it gives one no policy.
            let symmetric = step
                .with
                .get("algorithm")
                .and_then(ExprValue::as_literal_string)
                .and_then(|name| name.parse::<rite_sdk::KeyAlgorithm>().ok())
                .is_some_and(rite_sdk::KeyAlgorithm::is_symmetric);
            let declared = declared_access(step);
            for axis in rite_sdk::AccessAxis::ALL {
                let Some(value) = declared.get(axis) else {
                    continue;
                };
                if symmetric || !rite_model::enforces_access(provider, axis, value) {
                    self.errors.push(ResolveError::UnenforceableAccess {
                        step: step.id.clone(),
                        axis,
                        value,
                        backend: backend.to_string(),
                        provider,
                    });
                }
            }
        }
    }

    /// A PIV backend opens the device its `serial` names. A value that is
    /// not a serial number would otherwise surface when the backend is first
    /// used, mid-ceremony. Other providers read no `serial`, and one that
    /// does may give it another form, so only PIV backends are checked.
    fn check_backend_serials(&mut self, backends: &HashMap<String, rite_sdk::BackendConfig>) {
        let mut names: Vec<&String> = backends
            .iter()
            .filter(|(_, config)| {
                matches!(
                    config.provider,
                    rite_sdk::Provider::Piv | rite_sdk::Provider::Yubikey
                )
            })
            .map(|(name, _)| name)
            .collect();
        names.sort();
        for name in names {
            if let Err(error) = backends[name].serial() {
                self.errors.push(ResolveError::InvalidSerial {
                    backend: name.clone(),
                    error,
                });
            }
        }
    }

    /// A key generated on a PIV device has the card's attributes, whatever
    /// the step declares: refuse every key policy field the slot fixes, so the
    /// transcript never records a declared value as the key's. A field set by
    /// an expression is refused too, as the card allows one value only.
    fn check_piv_key_policies(
        &mut self,
        execution_plan: &[Step],
        backends: &HashMap<String, rite_sdk::BackendConfig>,
    ) {
        for step in execution_plan {
            if step.action != ActionType::GenerateKey {
                continue;
            }
            let Some((backend, provider)) = step
                .backend
                .as_deref()
                .and_then(|name| backends.get(name).map(|config| (name, config.provider)))
            else {
                continue;
            };
            if !matches!(
                provider,
                rite_sdk::Provider::Piv | rite_sdk::Provider::Yubikey
            ) {
                continue;
            }
            let Some(policy) = step.with.get("policy") else {
                continue;
            };
            for field in PIV_FIXED_POLICY_FIELDS {
                if policy.get(field).is_some() {
                    self.errors.push(ResolveError::UnkeptKeyPolicy {
                        step: step.id.clone(),
                        field,
                        backend: backend.to_string(),
                        provider,
                    });
                }
            }
        }
    }

    // Phase 4: Artifact Ordering Validation
    fn validate_artifact_ordering(
        &mut self,
        execution_plan: &[Step],
        materials: &HashMap<String, schema::Material>,
    ) {
        let mut available: HashSet<String> = materials.keys().cloned().collect();
        for step in execution_plan {
            for (reference, _) in reads_held(step) {
                let holder = match reference {
                    ArtifactRef::Material { id, .. } => match self.materials.get(id) {
                        Some(Material {
                            kind: MaterialKind::BackendKey(key),
                            ..
                        }) => Some(&key.backend),
                        _ => None,
                    },
                    ArtifactRef::Credential { id } => self
                        .credentials
                        .get(id)
                        .map(|credential| &credential.backend),
                    ArtifactRef::Produced { .. } => None,
                };
                if let Some(holder) = holder
                    && step.backend.as_ref() != Some(holder)
                {
                    self.errors.push(ResolveError::ReadOnOtherBackend {
                        step: step.id.clone(),
                        read: reference.display_name(),
                        holder: holder.clone(),
                        used: step.backend.clone(),
                    });
                }
            }
            for input in &step.reads {
                if let ArtifactRef::Produced { id, .. } = input
                    && !available.contains(id.as_str())
                {
                    if let Some(producing_step) = self.produced_artifacts.get(id) {
                        self.add_error(ResolveError::ArtifactUsedBeforeProduced {
                            artifact: id.clone(),
                            used_in: step.id.clone(),
                            produced_in: producing_step.clone(),
                        });
                    } else {
                        self.add_error(ResolveError::ArtifactNeverProduced {
                            artifact: id.clone(),
                            step: step.id.clone(),
                        });
                    }
                }
            }

            if let Some(artifact_id) = &step.creates {
                available.insert(artifact_id.as_str().to_string());
            }
        }
    }

    /// Refuse a `with` value that takes something from a held key no earlier
    /// step reads. The run reads the key from its backend at the first step
    /// that has it in `reads`, after that step's `with` is evaluated.
    fn check_held_keys_in_with(&mut self, execution_plan: &[Step]) {
        let mut bound: HashSet<&MaterialId> = HashSet::new();
        for step in execution_plan {
            let mut unbound: Vec<MaterialId> = Vec::new();
            for_each_reference(&step.with, &mut |reference| {
                let id = MaterialId::new(&reference.name);
                if reference.ref_type == RefType::Artifact
                    && self
                        .materials
                        .get(&id)
                        .is_some_and(|m| matches!(m.kind, MaterialKind::BackendKey(_)))
                    && !bound.contains(&id)
                    && !unbound.contains(&id)
                {
                    unbound.push(id);
                }
            });
            for key in unbound {
                self.errors.push(ResolveError::HeldKeyNotYetRead {
                    step: step.id.clone(),
                    key,
                });
            }
            bound.extend(step.reads.iter().filter_map(|input| match input {
                ArtifactRef::Material { id, .. } => Some(id),
                ArtifactRef::Produced { .. } | ArtifactRef::Credential { .. } => None,
            }));
        }
    }

    // Phase 5: Duty Resolution
    fn resolve_duties(
        &mut self,
        duties: &IndexMap<String, schema::PostCeremonyDutyBody>,
    ) -> Vec<PostCeremonyDuty> {
        let mut resolved = Vec::new();

        for (id, duty) in duties {
            if duty.kind == DutyType::Custom && duty.description.is_none() {
                self.add_error(ResolveError::CustomDutyMissingDescription {
                    duty_id: id.clone(),
                });
            }

            let role = duty
                .role
                .as_ref()
                .and_then(|r| self.resolve_plain_role_ref(r, id));

            resolved.push(PostCeremonyDuty {
                id: id.clone(),
                kind: duty.kind.clone(),
                role,
                description: duty.description.clone(),
                items: duty.items.clone(),
                recipient: duty.recipient.clone(),
                location: duty.location.clone(),
            });
        }

        resolved
    }

    /// Resolve a plain role ID (not `${role.x}` syntax) to a `RoleId`.
    fn resolve_plain_role_ref(&mut self, role_id: &str, duty_id: &str) -> Option<RoleId> {
        let id = RoleId::new(role_id);
        if self.roles.contains(&id) {
            Some(id)
        } else {
            self.add_error(ResolveError::DutyUnknownRole {
                role: id,
                duty_id: duty_id.to_string(),
            });
            None
        }
    }
}

/// Collect every non-`Param` reference type occurring inside `value`.
fn collect_non_param_refs(value: &ExprValue, out: &mut Vec<RefType>) {
    for_each_reference(value, &mut |reference| {
        if reference.ref_type != RefType::Param && !out.contains(&reference.ref_type) {
            out.push(reference.ref_type);
        }
    });
}

/// Call `visit` with every reference inside `value`.
fn for_each_reference<'a>(value: &'a ExprValue, visit: &mut dyn FnMut(&'a Reference)) {
    fn from_expr<'a>(expr: &'a Expression, visit: &mut dyn FnMut(&'a Reference)) {
        match expr {
            Expression::Reference(reference) => visit(reference),
            Expression::Literal(_) => {}
            Expression::Pipeline { source, stages } => {
                from_expr(source, visit);
                for arg in stages.iter().flat_map(|stage| &stage.args) {
                    from_expr(arg, visit);
                }
            }
        }
    }

    match value {
        ExprValue::Literal(_) => {}
        ExprValue::Expr(expr) => from_expr(expr, visit),
        ExprValue::Interpolated(parts) => {
            for part in parts {
                if let rite_model::expression::StringPart::Expr(expr) = part {
                    from_expr(expr, visit);
                }
            }
        }
        ExprValue::Array(items) => {
            for item in items {
                for_each_reference(item, visit);
            }
        }
        ExprValue::Object(map) => {
            for item in map.values() {
                for_each_reference(item, visit);
            }
        }
    }
}

/// The credential a `${credential.<id>}` reference names, or why the text
/// is not one.
fn credential_reference(written: &str) -> Result<CredentialId, String> {
    let reference = require_reference(written).map_err(|failure| match failure {
        ReferenceFailure::Unparsed(error) => format!("which is not a reference: {error}"),
        ReferenceFailure::Computed => "which computes a value: write '${credential.<id>}'".into(),
    })?;
    if reference.ref_type != RefType::Credential {
        return Err(format!(
            "which is a {} reference: write '${{credential.<id>}}'",
            reference.ref_type
        ));
    }
    if reference.property.is_some() {
        return Err("a credential has no properties: write '${credential.<id>}'".to_string());
    }
    Ok(CredentialId::new(&reference.name))
}

/// The label length every PKCS#11 token takes, in bytes: the size of the
/// token's own label in `CK_TOKEN_INFO`. PKCS#11 gives no way to ask a token
/// for its limit on a key's label, and some keep to this one (`NetHSM`), failing
/// even a search with a longer label.
const PKCS11_LABEL_BYTES: usize = 32;

/// The warnings for the keys `step` uses on a PIV card, each as (key, its
/// backend, its slot's PIN policy when known): a key used with no PIN
/// entered (`unlocked` false), or a key whose policy is `always` used again
/// since the last PIN, which `spent` follows.
fn pin_warnings<'a>(
    step: &Step,
    used: &[(&'a str, &'a str, Option<rite_sdk::PivPinPolicy>)],
    unlocked: bool,
    spent: &mut HashSet<(&'a str, &'a str)>,
) -> Vec<ResolveWarning> {
    let mut warnings = Vec::new();
    for &(key, holder, policy) in used {
        let warning = if policy == Some(rite_sdk::PivPinPolicy::Never) {
            continue;
        } else if !unlocked {
            ResolveWarning::HeldKeyWithoutPin {
                step: step.id.clone(),
                key: key.to_string(),
                backend: holder.to_string(),
            }
        } else if policy == Some(rite_sdk::PivPinPolicy::Always) && !spent.insert((holder, key)) {
            ResolveWarning::PinSpentBySlot {
                step: step.id.clone(),
                key: key.to_string(),
                backend: holder.to_string(),
            }
        } else {
            continue;
        };
        warnings.push(warning);
    }
    warnings
}

/// The sessions open on each backend at a point of the run, as
/// `check_sessions` follows them.
#[derive(Default)]
struct Sessions<'a> {
    /// The open sessions, by backend.
    open: BTreeMap<&'a str, Vec<OpenSession<'a>>>,
    /// Backends an `authenticate` step opened with a credential that did not
    /// resolve: what it grants is unknown, and the error is reported already.
    unknown: HashSet<&'a str>,
}

impl<'a> Sessions<'a> {
    /// `step` opens a session on `backend` with each of `credentials`,
    /// replacing one each already had. On a device that holds
    /// `one_login_at_a_time`, a login Rite makes while another of its own
    /// is open is refused.
    fn open(
        &mut self,
        step: &'a Step,
        backend: &'a str,
        one_login_at_a_time: bool,
        credentials: Vec<&'a Credential>,
    ) -> Option<ResolveError> {
        let sessions = self.open.entry(backend).or_default();
        let mut refused = None;
        for credential in credentials {
            if one_login_at_a_time
                && credential.rite_logs_in()
                && let Some(first) = sessions
                    .iter()
                    .find(|session| session.credential.rite_logs_in())
            {
                refused.get_or_insert_with(|| ResolveError::SecondLogin {
                    step: step.id.clone(),
                    backend: backend.to_string(),
                    first: first.opened_by.clone(),
                });
            }
            sessions.retain(|session| session.credential.id != credential.id);
            sessions.push(OpenSession {
                credential,
                opened_by: &step.id,
                last_use: &step.id,
                idle_since: None,
            });
        }
        refused
    }

    /// `step` ends the session of `credential` on `backend`, or is refused
    /// when none is open. A logout ends every login Rite made there.
    fn end(
        &mut self,
        step: &Step,
        backend: &'a str,
        credential: &Credential,
    ) -> Option<ResolveError> {
        let sessions = self.open.entry(backend).or_default();
        let was_open = sessions
            .iter()
            .any(|session| session.credential.id == credential.id);
        if credential.rite_logs_in() {
            sessions.retain(|session| !session.credential.rite_logs_in());
        } else {
            sessions.retain(|session| session.credential.id != credential.id);
        }
        (!was_open && !self.unknown.contains(backend)).then(|| ResolveError::EndWithoutSession {
            step: step.id.clone(),
            credential: credential.id.clone(),
            backend: backend.to_string(),
        })
    }

    /// Whether a session open on `backend` grants `grant`.
    fn granted(&self, backend: &str, grant: rite_model::CredentialGrant) -> bool {
        self.unknown.contains(backend)
            || self.open.get(backend).is_some_and(|sessions| {
                sessions
                    .iter()
                    .any(|session| session.credential.grants.contains(grant))
            })
    }

    /// `step` on `backend` needed `needs`: the sessions that grant one were
    /// used, and the others sat idle.
    fn used(&mut self, step: &'a Step, backend: &str, needs: &[rite_model::CredentialGrant]) {
        if needs.is_empty() {
            return;
        }
        for session in self.open.get_mut(backend).into_iter().flatten() {
            if needs
                .iter()
                .any(|grant| session.credential.grants.contains(*grant))
            {
                session.last_use = &step.id;
                session.idle_since = None;
            } else if session.idle_since.is_none() {
                session.idle_since = Some(&step.id);
            }
        }
    }

    /// A warning for each session still open that grants more than
    /// `use_keys` and sat idle after its last use, on a backend that
    /// `ends` sessions.
    fn left_open(&self, ends: impl Fn(&str) -> bool) -> Vec<ResolveWarning> {
        self.open
            .iter()
            .filter(|(backend, _)| ends(backend))
            .flat_map(|(backend, sessions)| {
                sessions.iter().filter_map(move |session| {
                    let idle_since = session.idle_since?;
                    session.credential.grants_beyond_use().then(|| {
                        ResolveWarning::SessionLeftOpen {
                            credential: session.credential.id.clone(),
                            backend: (*backend).to_string(),
                            last_use: session.last_use.clone(),
                            idle_since: idle_since.clone(),
                        }
                    })
                })
            })
            .collect()
    }
}

/// A session open on a backend.
struct OpenSession<'a> {
    /// The credential that opened it.
    credential: &'a Credential,
    /// The step that opened it.
    opened_by: &'a StepId,
    /// The last step that needed what it grants, or the one that opened it.
    last_use: &'a StepId,
    /// The first step since its last use that needed something it does not
    /// grant.
    idle_since: Option<&'a StepId>,
}

/// The keys a backend held before the run whose private half `step` uses,
/// with the material each is.
fn held_keys_used_privately<'a>(
    materials: &'a SymbolTable<MaterialId, Material>,
    step: &'a Step,
) -> Vec<(&'a MaterialId, &'a rite_model::HeldKey)> {
    reads_privately(step)
        .filter_map(|reference| match reference {
            ArtifactRef::Material { id, .. } => match materials.get(id) {
                Some(Material {
                    kind: MaterialKind::BackendKey(key),
                    ..
                }) => Some((id, key)),
                _ => None,
            },
            ArtifactRef::Produced { .. } | ArtifactRef::Credential { .. } => None,
        })
        .collect()
}

/// The references `step` reads as a key a backend holds, used or named: all
/// but those it reads only the public half of.
fn reads_held(step: &Step) -> impl Iterator<Item = (&ArtifactRef, Accepts)> {
    read_inputs(step, &step.action.spec().reads)
        .into_iter()
        .filter(|(_, reference, accepts)| !reads_only_public_half(reference, *accepts))
        .map(|(_, reference, accepts)| (reference, accepts))
}

/// The references `step` reads whose private half it may use, which a device
/// may lock behind a PIN: those it reads as a held key, except those it names
/// to its device without using.
fn reads_privately(step: &Step) -> impl Iterator<Item = &ArtifactRef> {
    reads_held(step)
        .filter(|(_, accepts)| accepts.key_use != KeyUse::Named)
        .map(|(reference, _)| reference)
}

/// What a reference is once its property is read, or `None` when no kind the
/// artifact may have has that property.
///
/// A property is the kind's own ([`ArtifactKind::property`]), or `public`
/// read by an input that reads a public key from whatever it is given, where
/// it names what that input reads anyway.
fn through_property(
    kinds: &[ArtifactKind],
    property: Option<&str>,
    accepts: Accepts,
) -> Option<Vec<ArtifactKind>> {
    let Some(property) = property else {
        return Some(kinds.to_vec());
    };
    let owned: Vec<ArtifactKind> = kinds
        .iter()
        .filter_map(|kind| kind.property(property))
        .collect();
    if !owned.is_empty() {
        Some(owned)
    } else if property == "public" && accepts.reads_public_key() {
        Some(kinds.to_vec())
    } else {
        None
    }
}

/// The key policy fields a PIV slot fixes: its key never leaves the card,
/// the card never reveals it, it stays in its slot, and the slot decides what
/// it may do.
const PIV_FIXED_POLICY_FIELDS: [&str; 5] = [
    "extractable",
    "sensitive",
    "persistent",
    "wrap_with_trusted_only",
    "usages",
];

/// The access policy a step's `with.policy` writes, from the values written
/// as literals.
fn declared_access(step: &Step) -> rite_sdk::AccessPolicy {
    let written = |axis: rite_sdk::AccessAxis| {
        let literal = step
            .with
            .get("policy")?
            .get(axis.as_str())?
            .as_literal_string()?;
        serde_json::from_value(serde_json::Value::from(literal)).ok()
    };
    rite_sdk::AccessPolicy {
        authentication: written(rite_sdk::AccessAxis::Authentication),
        presence: written(rite_sdk::AccessAxis::Presence),
    }
}

/// The places keys take on their backends, a slot or a label, each with what
/// took it: a step or a material.
struct TakenPlaces<P> {
    by: HashMap<P, String>,
    /// The place of each key, to free it when a step deletes the key.
    of_key: HashMap<ArtifactId, P>,
}

impl<P: Clone + Eq + std::hash::Hash> TakenPlaces<P> {
    fn new() -> Self {
        Self {
            by: HashMap::new(),
            of_key: HashMap::new(),
        }
    }

    /// Record that `by` puts `key` in `place`. Returns what already held it.
    fn take(&mut self, place: P, key: Option<ArtifactId>, by: String) -> Option<String> {
        if let Some(key) = key {
            self.of_key.insert(key, place.clone());
        }
        self.by.insert(place, by)
    }

    /// Free the place of each key `step` deletes, if it is a `delete_key`.
    fn free_deleted(&mut self, step: &Step) {
        if step.action != ActionType::DeleteKey {
            return;
        }
        for (_, key, _) in read_inputs(step, &step.action.spec().reads) {
            if let Some(place) = self.of_key.remove(&key.artifact_id()) {
                self.by.remove(&place);
            }
        }
    }
}

/// The field of a step's `with` that gives its access policy as an
/// expression, if one does: `policy` itself, or one of its axes.
fn access_by_expression(step: &Step) -> Option<&'static str> {
    let expressed =
        |value: &ExprValue| matches!(value, ExprValue::Expr(_) | ExprValue::Interpolated(_));
    let policy = step.with.get("policy")?;
    if expressed(policy) {
        return Some("policy");
    }
    rite_sdk::AccessAxis::ALL
        .into_iter()
        .find(|axis| policy.get(axis.as_str()).is_some_and(expressed))
        .map(rite_sdk::AccessAxis::as_str)
}

/// The PIN policy of the key a `generate_key` step makes on a device of
/// `provider` that takes a PIN: the declared `authentication`, or else the
/// device's default, a PKCS#11 login or a PIV slot's. `None` for another
/// action, or a slot left out or given by an expression.
fn generated_pin_policy(
    step: &Step,
    provider: Option<rite_sdk::Provider>,
) -> Option<rite_sdk::PivPinPolicy> {
    if step.action != ActionType::GenerateKey {
        return None;
    }
    if let Some(declared) = declared_access(step).authentication {
        return declared.to_pin_policy();
    }
    if provider == Some(rite_sdk::Provider::Pkcs11) {
        return Some(rite_sdk::PivPinPolicy::Once);
    }
    let slot = rite_sdk::PivSlot::from_hint(step.with.get("slot")?.as_literal_string()?)?;
    Some(slot.default_pin_policy())
}

/// Whether a step reads only the public half of the key `reference` names,
/// which any backend can, rather than asking the key's backend to use the
/// private half: its `.public`, or the key itself read by an input that
/// reads a public key from whatever it is given, such as a recipient.
fn reads_only_public_half(reference: &ArtifactRef, accepts: Accepts) -> bool {
    match reference.property() {
        Some(property) => property == "public",
        None => accepts.reads_public_key(),
    }
}

/// Interpret a scalar that must hold exactly one reference.
///
/// The fields that name a single thing (`role:`, `reads:`, `creates:`, `act:`)
/// take a reference and nothing else: a pipeline computes a value, and a value
/// has no name to resolve.
///
/// Returns the reference, or which of the two ways the scalar is not one.
fn require_reference(s: &str) -> Result<Reference, ReferenceFailure> {
    match parse_expression_detailed(s) {
        Ok(Expression::Reference(reference)) => Ok(reference),
        Ok(_) => Err(ReferenceFailure::Computed),
        Err(error) => Err(ReferenceFailure::Unparsed(error)),
    }
}

/// Why a scalar that must hold one reference does not.
enum ReferenceFailure {
    /// It is not an expression at all.
    Unparsed(ExprError),
    /// It is an expression, but one that computes a value rather than naming
    /// something to look up.
    Computed,
}

/// Return a short type name for a JSON value (used in type mismatch errors).
fn value_type_name(value: &serde_json::Value) -> &'static str {
    match value {
        serde_json::Value::String(_) => "string",
        serde_json::Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::Bool(_) => "boolean",
        serde_json::Value::Null => "null",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

/// Validate a YYYY-MM-DD date string.
///
/// Checks structure, numeric ranges, and basic month-length rules (including leap years).
#[allow(clippy::arithmetic_side_effects)]
fn is_valid_date(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 10 || bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return false;
    }
    let (Some(year), Some(month), Some(day)) = (
        s.get(..4).and_then(|v| v.parse::<u32>().ok()),
        s.get(5..7).and_then(|v| v.parse::<u32>().ok()),
        s.get(8..10).and_then(|v| v.parse::<u32>().ok()),
    ) else {
        return false;
    };
    if !(1..=12).contains(&month) || day < 1 {
        return false;
    }
    let max_day = match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    day <= max_day
}

/// Whether the entry at `at` in a `with:` block is, or sits inside, a value
/// still carrying an expression: an `Expr` or `Interpolated` node on the way
/// down in the lowered block. Decided from the parse, never by looking for
/// `${` in a string.
fn is_deferred(with: &rite_model::expression::ExprValue, at: &Pointer) -> bool {
    use rite_model::expression::ExprValue;
    let mut node = with;
    for segment in at.segments() {
        node = match node {
            ExprValue::Expr(_) | ExprValue::Interpolated(_) => return true,
            ExprValue::Object(map) => match map.get(segment) {
                Some(child) => child,
                None => return false,
            },
            ExprValue::Array(items) => {
                match segment.parse::<usize>().ok().and_then(|i| items.get(i)) {
                    Some(child) => child,
                    None => return false,
                }
            }
            ExprValue::Literal(_) => return false,
        };
    }
    match node {
        ExprValue::Expr(_) | ExprValue::Interpolated(_) => true,
        // A string holding `${` is an expression that failed to parse, which
        // has its own error; the DSL has no other way to write `${`.
        ExprValue::Literal(rite_model::expression::Literal::String(text)) => text.contains("${"),
        ExprValue::Literal(_) | ExprValue::Object(_) | ExprValue::Array(_) => false,
    }
}

/// Each reference a step reads, with the input that reads it (none for a
/// lone reference) and what that input takes. An input the action does not
/// have is left out: the schema reports it.
fn read_inputs<'s>(
    step: &'s Step,
    contract: &ReadsContract,
) -> Vec<(Option<&'s str>, &'s ArtifactRef, Accepts)> {
    match &step.reads_resolved {
        None => Vec::new(),
        Some(StepInputs::Single(reference)) => contract
            .single
            .map(|accepts| vec![(None, reference, accepts)])
            .unwrap_or_default(),
        Some(StepInputs::Named(named)) => named
            .iter()
            .filter_map(|(name, input)| Some((name, input, contract.input(name)?)))
            .flat_map(|(name, input, accepts)| {
                input
                    .refs()
                    .iter()
                    .map(move |reference| (Some(name.as_str()), reference, accepts))
            })
            .collect(),
    }
}

/// The scheme of a `wrap_key` step. A scheme given by an expression is left to
/// the run.
fn wrap_scheme(step: &Step) -> Option<rite_sdk::WrapScheme> {
    match step.with.get("scheme") {
        None => Some(rite_sdk::WrapScheme::default()),
        Some(value) => value.as_literal_string()?.parse().ok(),
    }
}

/// The scheme of a `wrap_key` step, when it is a container's.
fn container_scheme(step: &Step) -> Option<rite_sdk::WrapScheme> {
    wrap_scheme(step).filter(|scheme| scheme.is_self_describing())
}

/// The reference a step reads as the input `name`.
fn named_input<'a>(step: &'a Step, name: &str) -> Option<&'a ArtifactRef> {
    read_inputs(step, &step.action.spec().reads)
        .into_iter()
        .find(|(input, _, _)| *input == Some(name))
        .map(|(_, reference, _)| reference)
}

/// The algorithm a step that makes a backend key names, when it is written
/// as a literal.
fn literal_algorithm(step: &Step) -> Option<KeyAlgorithm> {
    if !step
        .action
        .spec()
        .creates
        .contains(&ArtifactKind::BackendKey)
    {
        return None;
    }
    step.with
        .get("algorithm")?
        .as_literal_string()?
        .parse()
        .ok()
}

/// What an earlier step made, as far as its definition tells.
struct Made {
    kinds: Vec<ArtifactKind>,
    /// The key's algorithm, when the step names a literal one.
    algorithm: Option<KeyAlgorithm>,
}

/// What a step makes, as far as its definition tells: what its action may
/// create, narrowed where a literal `with:` value decides among them.
///
/// `enter_value` keeps the bytes a value stands for when its `format:` is an
/// encoding (hex, base64), and the text typed otherwise.
fn step_makes(step: &Step) -> Vec<ArtifactKind> {
    let creates = step.action.spec().creates;
    if step.action != ActionType::EnterValue {
        return creates.to_vec();
    }
    let format = match step.with.get("format") {
        None => None,
        Some(value) => match value
            .as_literal_string()
            .and_then(|s| serde_json::from_value::<Format>(serde_json::Value::from(s)).ok())
        {
            Some(format) => Some(format),
            // An expression, or a value the schema check reports.
            None => return creates.to_vec(),
        },
    };
    let kind = if format.is_some_and(Format::is_encoding) {
        FileKind::Bytes
    } else {
        FileKind::Text
    };
    vec![ArtifactKind::File(kind)]
}

#[cfg(test)]
mod tests {
    /// The schema violations reported on one step, as their messages.
    fn schema_messages(errors: &[ResolveError], at: &str) -> Vec<String> {
        errors
            .iter()
            .filter_map(|e| match e {
                ResolveError::SchemaViolation { step, message, .. } if step.as_str() == at => {
                    Some(message.clone())
                }
                _ => None,
            })
            .collect()
    }

    use super::*;
    use crate::schema::{PostCeremonyDutyBody, RoleDefinition, SectionBody, StepBody};
    use rite_model::{ActionType, BackendConfig};

    fn minimal_ceremony() -> schema::Ceremony {
        let mut sections = IndexMap::new();
        sections.insert("main".to_string(), empty_section());
        schema::Ceremony {
            version: "0.3".to_string(),
            name: "Test".to_string(),
            description: None,
            backends: HashMap::new(),
            roles: IndexMap::new(),
            acts: vec![],
            sections,
            parameters: HashMap::new(),
            materials: HashMap::new(),
            credentials: IndexMap::new(),
            prerequisites: vec![],
            output: HashMap::new(),
            after: IndexMap::new(),
            source_digest: rite_model::Sha256Digest::of(b"test"),
        }
    }

    fn empty_section() -> SectionBody {
        SectionBody {
            act: None,
            name: None,
            description: None,
            role: None,
            steps: IndexMap::new(),
        }
    }

    fn make_step_body() -> StepBody {
        StepBody {
            action: ActionType::Confirm,
            backend: None,
            with: None,
            role: None,
            preconditions: vec![],
            creates: None,
            reads: None,
            description: None,
            silent: false,
            retry: None,
        }
    }

    fn resolve_step_with_retry(retry: Option<schema::RetrySpec>) -> ResolveResult<Ceremony> {
        let mut ceremony = minimal_ceremony();
        let mut step = make_step_body();
        step.action = ActionType::Attest;
        step.with = Some(serde_json::json!({ "statement": "x" }));
        step.retry = retry;
        ceremony
            .sections
            .get_mut("main")
            .unwrap()
            .steps
            .insert("work".to_string(), step);
        resolve_ceremony(ceremony, None)
    }

    fn resolved_retry(retry: Option<schema::RetrySpec>) -> RetryPolicy {
        let resolved = resolve_step_with_retry(retry)
            .into_result()
            .expect("ceremony resolves");
        resolved
            .execution_plan
            .iter()
            .find(|s| s.id.as_str() == "work")
            .expect("work step")
            .retry
    }

    #[test]
    fn retry_absent_defaults_to_prompt() {
        assert_eq!(resolved_retry(None), RetryPolicy::Prompt);
    }

    #[test]
    fn retry_never_lowers_to_never() {
        assert_eq!(
            resolved_retry(Some(schema::RetrySpec::Never)),
            RetryPolicy::Never
        );
    }

    #[test]
    fn retry_attempts_lowers_to_max_attempts() {
        let spec = schema::RetrySpec::Attempts { attempts: 3 };
        assert_eq!(resolved_retry(Some(spec)), RetryPolicy::MaxAttempts(3));
    }

    #[test]
    fn retry_attempts_zero_is_rejected() {
        let result = resolve_step_with_retry(Some(schema::RetrySpec::Attempts { attempts: 0 }));
        assert!(
            result
                .errors
                .iter()
                .any(|e| matches!(e, ResolveError::InvalidRetryAttempts { step } if step.as_str() == "work")),
            "expected InvalidRetryAttempts: {:?}",
            result.errors
        );
    }

    #[test]
    fn retry_never_parses_from_yaml() {
        // The untagged `RetrySpec` accepts the bare keyword form.
        let yaml = r#"
version: "0.3"
name: "T"
roles:
  p:
    person: "A"
sections:
  main:
    role: ${role.p}
    steps:
      work:
        action: attest
        retry: never
        with:
          statement: "x"
"#;
        let resolved = crate::resolve(yaml, None).into_result().expect("resolves");
        let step = resolved
            .execution_plan
            .iter()
            .find(|s| s.id.as_str() == "work")
            .expect("work step");
        assert_eq!(step.retry, RetryPolicy::Never);
    }

    #[test]
    fn retry_attempts_parses_from_yaml_flow_map() {
        let yaml = r#"
version: "0.3"
name: "T"
roles:
  p:
    person: "A"
sections:
  main:
    role: ${role.p}
    steps:
      work:
        action: attest
        retry: {attempts: 4}
        with:
          statement: "x"
"#;
        let resolved = crate::resolve(yaml, None).into_result().expect("resolves");
        let step = resolved
            .execution_plan
            .iter()
            .find(|s| s.id.as_str() == "work")
            .expect("work step");
        assert_eq!(step.retry, RetryPolicy::MaxAttempts(4));
    }

    #[test]
    fn resolves_empty_ceremony() {
        let ceremony = minimal_ceremony();
        let result = resolve_ceremony(ceremony, None);
        assert!(result.is_ok(), "Errors: {:?}", result.errors);
    }

    #[test]
    fn rejects_creates_naming_a_windows_device() {
        // An ID cannot leave the run directory, but it can still name a
        // device on Windows.
        let mut ceremony = minimal_ceremony();
        let mut step = make_step_body();
        step.creates = Some("CON".to_string());
        ceremony
            .sections
            .get_mut("main")
            .unwrap()
            .steps
            .insert("gen".to_string(), step);

        let result = resolve_ceremony(ceremony, None);
        assert!(result.is_err());
        assert!(
            result
                .errors
                .iter()
                .any(|e| matches!(e, ResolveError::UnsafeArtifactId { .. })),
            "expected UnsafeArtifactId, got {:?}",
            result.errors
        );
    }

    #[test]
    fn rejects_output_id_naming_a_windows_device() {
        let mut ceremony = minimal_ceremony();
        ceremony.output.insert(
            "nul".to_string(),
            schema::OutputDeclaration {
                artifact_type: rite_model::FileKind::PublicKey,
                description: None,
            },
        );

        let result = resolve_ceremony(ceremony, None);
        assert!(result.is_err());
        assert!(
            result
                .errors
                .iter()
                .any(|e| matches!(e, ResolveError::UnsafeOutputId { .. })),
            "expected UnsafeOutputId, got {:?}",
            result.errors
        );
    }

    #[test]
    fn coerces_string_integer_input_to_json_integer() {
        let mut ceremony = minimal_ceremony();
        ceremony.parameters.insert(
            "threshold".to_string(),
            schema::Parameter {
                param_type: ParameterType::Integer,
                description: None,
                default: None,
            },
        );

        let mut inputs = CeremonyInputs::default();
        inputs
            .parameters
            .insert("threshold".to_string(), serde_json::json!("5"));

        let result = resolve_ceremony(ceremony, Some(&inputs));
        assert!(result.is_ok(), "Errors: {:?}", result.errors);
        let resolved = result.into_result().expect("ceremony resolves");
        let threshold = resolved
            .parameters
            .get(&ParamId::new("threshold"))
            .expect("threshold exists");
        assert_eq!(threshold.value, serde_json::json!(5));
    }

    #[test]
    fn refuses_an_integer_input_beyond_the_transcript_range() {
        let mut ceremony = minimal_ceremony();
        ceremony.parameters.insert(
            "serial".to_string(),
            schema::Parameter {
                param_type: ParameterType::Integer,
                description: None,
                default: None,
            },
        );

        let mut inputs = CeremonyInputs::default();
        inputs.parameters.insert(
            "serial".to_string(),
            serde_json::json!("12345678901234567890"),
        );

        let result = resolve_ceremony(ceremony, Some(&inputs));
        assert!(
            result
                .errors
                .iter()
                .any(|e| matches!(e, ResolveError::ParamOutOfRange { .. })),
            "Errors: {:?}",
            result.errors
        );
    }

    #[test]
    fn coerces_string_boolean_input_to_json_boolean() {
        let mut ceremony = minimal_ceremony();
        ceremony.parameters.insert(
            "enabled".to_string(),
            schema::Parameter {
                param_type: ParameterType::Boolean,
                description: None,
                default: None,
            },
        );

        let mut inputs = CeremonyInputs::default();
        inputs
            .parameters
            .insert("enabled".to_string(), serde_json::json!("TRUE"));

        let result = resolve_ceremony(ceremony, Some(&inputs));
        assert!(result.is_ok(), "Errors: {:?}", result.errors);
        let resolved = result.into_result().expect("ceremony resolves");
        let enabled = resolved
            .parameters
            .get(&ParamId::new("enabled"))
            .expect("enabled exists");
        assert_eq!(enabled.value, serde_json::json!(true));
    }

    #[test]
    fn detects_duplicate_step_ids() {
        let mut ceremony = minimal_ceremony();
        // Same step ID in two different sections; caught by the resolver.
        ceremony
            .sections
            .insert("other".to_string(), empty_section());
        ceremony
            .sections
            .get_mut("main")
            .unwrap()
            .steps
            .insert("step1".to_string(), make_step_body());
        ceremony
            .sections
            .get_mut("other")
            .unwrap()
            .steps
            .insert("step1".to_string(), make_step_body());

        let result = resolve_ceremony(ceremony, None);
        assert!(result.is_err());
        assert!(result.errors.iter().any(|e| matches!(
            e,
            ResolveError::DuplicateStep(id) if id.as_str() == "step1"
        )));
    }

    #[test]
    fn resolves_artifact_ordering() {
        let mut ceremony = minimal_ceremony();
        ceremony.sections.clear();

        let mut step_a = make_step_body();
        step_a.action = ActionType::EnterValue;
        step_a.with = Some(serde_json::json!({ "message": "The value" }));
        step_a.creates = Some("my_artifact".to_string());
        let mut section_a = empty_section();
        section_a.steps.insert("step1".to_string(), step_a);

        let mut step_b = make_step_body();
        step_b.reads = Some(serde_json::json!("${artifact.my_artifact}"));
        let mut section_b = empty_section();
        section_b.steps.insert("step2".to_string(), step_b);

        ceremony.sections.insert("section_a".to_string(), section_a);
        ceremony.sections.insert("section_b".to_string(), section_b);

        let result = resolve_ceremony(ceremony, None);
        assert!(result.is_ok(), "Errors: {:?}", result.errors);
    }

    #[test]
    fn creates_on_an_action_that_makes_nothing_is_an_error() {
        let mut ceremony = minimal_ceremony();
        let mut step = make_step_body();
        step.creates = Some("answer".to_string());
        ceremony
            .sections
            .values_mut()
            .next()
            .expect("a section")
            .steps
            .insert("ready".to_string(), step);

        let result = resolve_ceremony(ceremony, None);
        assert!(
            result
                .errors
                .iter()
                .any(|e| matches!(e, ResolveError::CreatesNothing { step, .. } if step.as_str() == "ready")),
            "Errors: {:?}",
            result.errors
        );
    }

    #[test]
    fn detects_artifact_used_before_produced() {
        let mut ceremony = minimal_ceremony();
        ceremony.sections.clear();

        // step in section_a uses artifact (executed first)
        let mut step_a = make_step_body();
        step_a.reads = Some(serde_json::json!("${artifact.my_artifact}"));
        let mut section_a = empty_section();
        section_a.steps.insert("step1".to_string(), step_a);

        // step in section_b produces artifact (executed second)
        let mut step_b = make_step_body();
        step_b.creates = Some("my_artifact".to_string());
        let mut section_b = empty_section();
        section_b.steps.insert("step2".to_string(), step_b);

        ceremony.sections.insert("section_a".to_string(), section_a);
        ceremony.sections.insert("section_b".to_string(), section_b);

        let result = resolve_ceremony(ceremony, None);
        assert!(result.is_err());
        assert!(
            result
                .errors
                .iter()
                .any(|e| matches!(e, ResolveError::ArtifactUsedBeforeProduced { .. }))
        );
    }

    #[test]
    fn resolves_duties() {
        let mut ceremony = minimal_ceremony();
        ceremony.after.insert(
            "duty_01".to_string(),
            PostCeremonyDutyBody {
                kind: DutyType::ReturnToVault,
                role: None,
                description: None,
                items: vec![],
                recipient: None,
                location: None,
            },
        );
        ceremony.after.insert(
            "return_media".to_string(),
            PostCeremonyDutyBody {
                kind: DutyType::DistributeMedia,
                role: None,
                description: None,
                items: vec!["USB drive to Alice".to_string()],
                recipient: None,
                location: None,
            },
        );

        let result = resolve_ceremony(ceremony, None);
        assert!(result.is_ok(), "Errors: {:?}", result.errors);
        let resolved = result.into_result().unwrap();
        assert_eq!(resolved.after.len(), 2);
        assert_eq!(
            resolved.after.first().expect("should have first duty").id,
            "duty_01"
        );
        assert_eq!(
            resolved.after.get(1).expect("should have second duty").id,
            "return_media"
        );
    }

    #[test]
    fn errors_on_custom_duty_missing_description() {
        let mut ceremony = minimal_ceremony();
        ceremony.after.insert(
            "my_duty".to_string(),
            PostCeremonyDutyBody {
                kind: DutyType::Custom,
                role: None,
                description: None,
                items: vec![],
                recipient: None,
                location: None,
            },
        );

        let result = resolve_ceremony(ceremony, None);
        assert!(result.is_err());
        assert!(result.errors.iter().any(|e| matches!(
            e,
            ResolveError::CustomDutyMissingDescription { duty_id } if duty_id == "my_duty"
        )));
    }

    #[test]
    fn errors_on_duty_with_unknown_role() {
        let mut ceremony = minimal_ceremony();
        ceremony.after.insert(
            "my_duty".to_string(),
            PostCeremonyDutyBody {
                kind: DutyType::ReturnToVault,
                role: Some("nonexistent_role".to_string()),
                description: None,
                items: vec![],
                recipient: None,
                location: None,
            },
        );

        let result = resolve_ceremony(ceremony, None);
        assert!(result.is_err());
        assert!(result.errors.iter().any(|e| matches!(
            e,
            ResolveError::DutyUnknownRole { role, duty_id }
                if role.as_str() == "nonexistent_role" && duty_id == "my_duty"
        )));
    }

    #[test]
    fn resolves_role_type_and_derived_name() {
        let mut ceremony = minimal_ceremony();
        ceremony.roles = {
            let mut m = IndexMap::new();
            m.insert(
                "witness__1".to_string(),
                RoleDefinition {
                    name: None,
                    person: None,
                },
            );
            m.insert(
                "hsm_operator__primary".to_string(),
                RoleDefinition {
                    name: None,
                    person: None,
                },
            );
            m.insert(
                "ceremony_admin".to_string(),
                RoleDefinition {
                    name: None,
                    person: None,
                },
            );
            m
        };

        let result = resolve_ceremony(ceremony, None);
        assert!(result.is_ok(), "Errors: {:?}", result.errors);
        let resolved = result.into_result().unwrap();

        let w1 = resolved.roles.get(&RoleId::new("witness__1")).unwrap();
        assert_eq!(w1.role_type, "witness");
        assert_eq!(w1.name, "Witness 1");

        let op = resolved
            .roles
            .get(&RoleId::new("hsm_operator__primary"))
            .unwrap();
        assert_eq!(op.role_type, "hsm_operator");
        assert_eq!(op.name, "Hsm Operator Primary");

        let admin = resolved.roles.get(&RoleId::new("ceremony_admin")).unwrap();
        assert_eq!(admin.role_type, "ceremony_admin");
        assert_eq!(admin.name, "Ceremony Admin");
    }

    #[test]
    fn explicit_name_overrides_derived() {
        let mut ceremony = minimal_ceremony();
        ceremony.roles = {
            let mut m = IndexMap::new();
            m.insert(
                "witness__1".to_string(),
                RoleDefinition {
                    name: Some("First Witness".to_string()),
                    person: None,
                },
            );
            m
        };

        let result = resolve_ceremony(ceremony, None);
        let resolved = result.into_result().unwrap();
        let role = resolved.roles.get(&RoleId::new("witness__1")).unwrap();
        assert_eq!(role.name, "First Witness");
        assert_eq!(role.role_type, "witness");
    }

    #[test]
    fn person_from_ceremony_yaml() {
        let mut ceremony = minimal_ceremony();
        ceremony.roles = {
            let mut m = IndexMap::new();
            m.insert(
                "ceremony_admin".to_string(),
                RoleDefinition {
                    name: Some("Ceremony Administrator".to_string()),
                    person: Some("Alice Smith".to_string()),
                },
            );
            m
        };

        let result = resolve_ceremony(ceremony, None);
        let resolved = result.into_result().unwrap();
        let role = resolved.roles.get(&RoleId::new("ceremony_admin")).unwrap();
        assert_eq!(role.person, Some("Alice Smith".to_string()));
    }

    #[test]
    fn inputs_override_person() {
        let mut ceremony = minimal_ceremony();
        ceremony.roles = {
            let mut m = IndexMap::new();
            m.insert(
                "witness__1".to_string(),
                RoleDefinition {
                    name: None,
                    person: Some("Default Witness".to_string()),
                },
            );
            m
        };

        let inputs = CeremonyInputs {
            roles: {
                let mut m = HashMap::new();
                m.insert("witness__1".to_string(), "Jane Doe".to_string());
                m
            },
            ..Default::default()
        };

        let result = resolve_ceremony(ceremony, Some(&inputs));
        let resolved = result.into_result().unwrap();
        let role = resolved.roles.get(&RoleId::new("witness__1")).unwrap();
        assert_eq!(role.person, Some("Jane Doe".to_string()));
    }

    #[test]
    fn inputs_add_person_when_ceremony_has_none() {
        let mut ceremony = minimal_ceremony();
        ceremony.roles = {
            let mut m = IndexMap::new();
            m.insert(
                "operator".to_string(),
                RoleDefinition {
                    name: None,
                    person: None,
                },
            );
            m
        };

        let inputs = CeremonyInputs {
            roles: {
                let mut m = HashMap::new();
                m.insert("operator".to_string(), "Bob Jones".to_string());
                m
            },
            ..Default::default()
        };

        let result = resolve_ceremony(ceremony, Some(&inputs));
        let resolved = result.into_result().unwrap();
        let role = resolved.roles.get(&RoleId::new("operator")).unwrap();
        assert_eq!(role.person, Some("Bob Jones".to_string()));
    }

    #[test]
    fn unknown_input_role_produces_warning() {
        let ceremony = minimal_ceremony();

        let inputs = CeremonyInputs {
            roles: {
                let mut m = HashMap::new();
                m.insert("nonexistent".to_string(), "Ghost".to_string());
                m
            },
            ..Default::default()
        };

        let result = resolve_ceremony(ceremony, Some(&inputs));
        assert!(
            result.is_ok(),
            "Should succeed with a warning, not an error"
        );
        assert!(result.warnings.iter().any(|w| matches!(
            w,
            ResolveWarning::UnknownRoleInInputs { role }
                if role.as_str() == "nonexistent"
        )));
    }

    #[test]
    fn resolves_duty_role_reference() {
        let mut ceremony = minimal_ceremony();
        ceremony.roles = {
            let mut m = IndexMap::new();
            m.insert(
                "admin".to_string(),
                RoleDefinition {
                    name: Some("Administrator".to_string()),
                    person: None,
                },
            );
            m
        };
        ceremony.after.insert(
            "vault_return".to_string(),
            PostCeremonyDutyBody {
                kind: DutyType::ReturnToVault,
                role: Some("admin".to_string()),
                description: None,
                items: vec![],
                recipient: None,
                location: None,
            },
        );

        let result = resolve_ceremony(ceremony, None);
        assert!(result.is_ok(), "Errors: {:?}", result.errors);
        let resolved = result.into_result().unwrap();
        assert_eq!(
            resolved.after.first().expect("should have first duty").role,
            Some(RoleId::new("admin"))
        );
    }

    #[test]
    fn warns_on_backend_field_for_local_action() {
        let mut ceremony = minimal_ceremony();
        ceremony.backends.insert(
            "ssl".to_string(),
            BackendConfig {
                provider: rite_model::Provider::Openssl,
                extra: serde_json::json!({}),
            },
        );
        let mut step = make_step_body();
        step.action = ActionType::Confirm;
        step.backend = Some("ssl".to_string());
        ceremony
            .sections
            .get_mut("main")
            .unwrap()
            .steps
            .insert("confirm_step".to_string(), step);

        let result = resolve_ceremony(ceremony, None);
        assert!(result.is_ok(), "Errors: {:?}", result.errors);
        assert!(result.warnings.iter().any(|w| matches!(
            w,
            ResolveWarning::UnusedBackend { step } if step.as_str() == "confirm_step"
        )));
    }

    #[test]
    fn errors_on_missing_required_with_field() {
        let mut ceremony = minimal_ceremony();
        let mut step = make_step_body();
        step.action = ActionType::CheckValue;
        // with: block is missing "actual" and "expected"
        ceremony
            .sections
            .get_mut("main")
            .unwrap()
            .steps
            .insert("chk".to_string(), step);

        let result = resolve_ceremony(ceremony, None);
        assert!(result.is_err());
        let missing = schema_messages(&result.errors, "chk");
        assert!(
            missing.contains(&"action 'check_value' requires 'with.actual'".to_string()),
            "{missing:?}"
        );
        assert!(
            missing.contains(&"action 'check_value' requires 'with.expected'".to_string()),
            "{missing:?}"
        );
    }

    #[test]
    fn no_missing_with_field_error_when_fields_provided() {
        let mut ceremony = minimal_ceremony();
        let mut step = make_step_body();
        step.action = ActionType::CheckValue;
        step.with = Some(serde_json::json!({ "actual": "a", "expected": "b" }));
        ceremony
            .sections
            .get_mut("main")
            .unwrap()
            .steps
            .insert("chk".to_string(), step);

        let result = resolve_ceremony(ceremony, None);
        assert!(schema_messages(&result.errors, "chk").is_empty());
    }

    /// Resolve a `wrap_key` step reading exactly the given inputs.
    /// Serde ignores a key it does not know, so an unreported one is dropped
    /// in silence and the step does something other than what its author
    /// wrote. A typo and a field that no longer exists fail the same way.
    #[test]
    fn errors_on_a_with_key_the_action_does_not_have() {
        for (action, with) in [
            // A typo.
            (
                ActionType::WrapKey,
                serde_json::json!({ "expect_recipent": "sha256:00" }),
            ),
            // A field that used to exist and now means something else.
            (
                ActionType::GenerateKey,
                serde_json::json!({ "key_usage": ["key_cert_sign"] }),
            ),
            // A field belonging to a different action.
            (
                ActionType::Confirm,
                serde_json::json!({ "statement": "I observed it" }),
            ),
        ] {
            let mut ceremony = minimal_ceremony();
            let mut step = make_step_body();
            step.action = action;
            step.with = Some(with.clone());
            ceremony
                .sections
                .get_mut("main")
                .unwrap()
                .steps
                .insert("s".to_string(), step);

            let result = resolve_ceremony(ceremony, None);
            let messages = schema_messages(&result.errors, "s");
            let [message] = messages.as_slice() else {
                panic!("{action} accepted {with}: {:?}", result.errors);
            };
            assert!(
                message.contains("Accepted: ") && !message.ends_with("Accepted: "),
                "the message lists what the action does accept: {message}"
            );
        }
    }

    /// A key whose value is an expression is still a key, and the projection
    /// cannot see into it, so the check has to read names rather than values.
    #[test]
    fn catches_an_unknown_key_even_where_its_value_is_deferred() {
        let mut ceremony = minimal_ceremony();
        let mut step = make_step_body();
        step.action = ActionType::GenerateKey;
        step.with = Some(serde_json::json!({ "algorythm": "${param.algo}" }));
        ceremony
            .sections
            .get_mut("main")
            .unwrap()
            .steps
            .insert("gen".to_string(), step);

        let result = resolve_ceremony(ceremony, None);
        assert_eq!(
            schema_messages(&result.errors, "gen"),
            [
                "action 'generate_key' has no 'algorythm' parameter. Accepted: algorithm, label, \
                 policy, slot"
            ],
            "{:?}",
            result.errors
        );
    }

    /// Values wrong in every build are the resolver's to reject, so that a
    /// `rite check` and an editor linking no backend both report them.
    #[test]
    fn errors_on_a_with_value_outside_the_action_vocabulary() {
        let mut ceremony = minimal_ceremony();
        let mut step = make_step_body();
        step.action = ActionType::GenerateKey;
        step.with = Some(serde_json::json!({ "algorithm": "RSA-9999" }));
        ceremony
            .sections
            .get_mut("main")
            .unwrap()
            .steps
            .insert("gen".to_string(), step);

        let result = resolve_ceremony(ceremony, None);
        assert!(result.is_err());
        let messages = schema_messages(&result.errors, "gen");
        let [message] = messages.as_slice() else {
            panic!("expected one schema violation, got {:?}", result.errors);
        };
        assert!(message.contains("must be one of: RSA-2048"), "{message}");
        assert!(
            message.contains("'with.algorithm'"),
            "the message names the field it is about: {message}"
        );
    }

    /// A field written as an expression is absent from the literal projection,
    /// and must never be reported as wrong or as missing.
    #[test]
    fn accepts_a_with_value_deferred_to_run_time() {
        let mut ceremony = minimal_ceremony();
        let mut step = make_step_body();
        step.action = ActionType::GenerateKey;
        step.with = Some(serde_json::json!({ "algorithm": "${param.algo}" }));
        ceremony
            .sections
            .get_mut("main")
            .unwrap()
            .steps
            .insert("gen".to_string(), step);

        let result = resolve_ceremony(ceremony, None);
        assert!(
            !result
                .errors
                .iter()
                .any(|e| matches!(e, ResolveError::InvalidWithValue { .. })),
            "{:?}",
            result.errors
        );
    }

    /// A share shown as a phrase would stop the run at the step, after the
    /// split; the check finds it from the step that made the artifact.
    #[test]
    fn a_share_is_not_shown_as_a_phrase() {
        let mut ceremony = minimal_ceremony();
        let step = |action, with, reads, creates: Option<&str>| {
            let mut body = make_step_body();
            body.action = action;
            body.with = Some(with);
            body.reads = reads;
            body.creates = creates.map(str::to_string);
            body
        };
        let steps = &mut ceremony.sections.get_mut("main").unwrap().steps;
        steps.insert(
            "type_the_phrase".to_string(),
            step(
                ActionType::EnterSecret,
                serde_json::json!({ "message": "Phrase", "format": "bip39" }),
                None,
                Some("phrase"),
            ),
        );
        steps.insert(
            "split".to_string(),
            step(
                ActionType::SplitSecret,
                serde_json::json!({ "threshold": 2, "shares": 3 }),
                Some(serde_json::json!({ "secret": "${artifact.phrase}" })),
                Some("shares"),
            ),
        );
        for (id, value) in [
            ("show_a_share", "${artifact.shares.share_1}"),
            ("show_the_phrase", "${artifact.phrase}"),
        ] {
            steps.insert(
                id.to_string(),
                step(
                    ActionType::Reveal,
                    serde_json::json!({ "message": "Words", "format": "bip39" }),
                    Some(serde_json::json!({ "value": value })),
                    None,
                ),
            );
        }

        let result = resolve_ceremony(ceremony, None);
        let refused: Vec<&str> = result
            .errors
            .iter()
            .filter_map(|e| match e {
                ResolveError::InvalidWithValue { step, message, .. }
                    if message.contains("is a share") =>
                {
                    Some(step.as_str())
                }
                _ => None,
            })
            .collect();
        assert_eq!(refused, ["show_a_share"], "{:?}", result.errors);
    }

    /// A split's set read where one share is taken would fail at its step,
    /// maybe after other shares left; a typed-back share is one already.
    #[test]
    fn a_whole_share_set_is_not_read_as_one_share() {
        let yaml = r#"
version: "0.3"
name: "T"
roles:
  p:
    person: "A"
sections:
  main:
    role: ${role.p}
    steps:
      type_the_phrase:
        action: enter_secret
        with: { message: "Phrase", format: bip39 }
        creates: phrase
      split:
        action: split_secret
        reads: { secret: "${artifact.phrase}" }
        with: { threshold: 2, shares: 3 }
        creates: shares
      type_a_share:
        action: enter_share
        with: { message: "A share", length: 35 }
        creates: typed
      show_the_set:
        action: reveal
        reads: { value: "${artifact.shares}" }
        with: { message: "Share" }
      show_one:
        action: reveal
        reads: { value: "${artifact.shares.share_1}" }
        with: { message: "Share" }
      show_typed:
        action: reveal
        reads: { value: "${artifact.typed}" }
        with: { message: "Share" }
      seal_the_set:
        action: encrypt_data
        reads: { data: "${artifact.shares}", recipient: "${artifact.phrase}" }
        creates: sealed
      combine_the_set:
        action: combine_shares
        reads: { shares: ["${artifact.shares}", "${artifact.typed}"] }
        creates: one
      combine_named:
        action: combine_shares
        reads: { shares: ["${artifact.shares.share_2}", "${artifact.typed}"] }
        creates: two
"#;
        let result = crate::resolve(yaml, None);
        let refused: Vec<(&str, String)> = result
            .errors
            .iter()
            .filter_map(|e| match e {
                ResolveError::InputKindMismatch { step, .. } => {
                    Some((step.as_str(), e.to_string()))
                }
                _ => None,
            })
            .collect();
        let steps: Vec<&str> = refused.iter().map(|(step, _)| *step).collect();
        assert_eq!(
            steps,
            ["show_the_set", "seal_the_set", "combine_the_set"],
            "{:?}",
            result.errors
        );
        for (_, message) in &refused {
            assert!(
                message.ends_with("but 'shares' is 'shares'; name one share, as 'shares.share_1'"),
                "{message}"
            );
        }
    }

    #[test]
    fn a_share_s_length_is_checked_before_the_run() {
        let mut ceremony = minimal_ceremony();
        let step = |action, with, reads, creates: Option<&str>| {
            let mut body = make_step_body();
            body.action = action;
            body.with = Some(with);
            body.reads = reads;
            body.creates = creates.map(str::to_string);
            body
        };
        let steps = &mut ceremony.sections.get_mut("main").unwrap().steps;
        steps.insert(
            "split".to_string(),
            step(
                ActionType::SplitSecret,
                serde_json::json!({ "threshold": 2, "shares": 3 }),
                Some(serde_json::json!({ "secret": "${material.secret}" })),
                Some("shares"),
            ),
        );
        steps.insert(
            "type_short".to_string(),
            step(
                ActionType::EnterShare,
                serde_json::json!({ "message": "Share", "length": 3 }),
                None,
                Some("short"),
            ),
        );
        steps.insert(
            "type_worn".to_string(),
            step(
                ActionType::EnterShare,
                serde_json::json!({ "message": "Share", "length": 35 }),
                None,
                Some("worn"),
            ),
        );
        for (id, value, length) in [
            ("show_split_short", "${artifact.shares.share_1}", 3),
            ("show_split", "${artifact.shares.share_2}", 35),
            ("show_split_other", "${artifact.shares.share_3}", 32),
            ("show_worn_other", "${artifact.worn}", 32),
            ("show_worn", "${artifact.worn}", 35),
        ] {
            steps.insert(
                id.to_string(),
                step(
                    ActionType::Reveal,
                    serde_json::json!({ "message": "Share", "length": length }),
                    Some(serde_json::json!({ "value": value })),
                    None,
                ),
            );
        }

        let result = resolve_ceremony(ceremony, None);
        let mut refused: Vec<&str> = result
            .errors
            .iter()
            .filter_map(|e| match e {
                ResolveError::InvalidWithValue { step, message, .. }
                | ResolveError::SchemaViolation { step, message, .. }
                    if message.contains("header bytes") || message.contains("every sheet") =>
                {
                    Some(step.as_str())
                }
                _ => None,
            })
            .collect();
        refused.sort_unstable();
        assert_eq!(
            refused,
            [
                "show_split_other",
                "show_split_short",
                "show_worn_other",
                "type_short"
            ],
            "{:?}",
            result.errors
        );
    }

    #[test]
    fn detects_undeclared_backend() {
        let mut ceremony = minimal_ceremony();
        let mut step = make_step_body();
        step.action = ActionType::GenerateKey;
        step.backend = Some("nonexistent".to_string());
        ceremony
            .sections
            .get_mut("main")
            .unwrap()
            .steps
            .insert("gen".to_string(), step);

        let result = resolve_ceremony(ceremony, None);
        assert!(result.is_err());
        assert!(result.errors.iter().any(|e| matches!(
            e,
            ResolveError::UndeclaredBackend { step, backend }
                if step.as_str() == "gen" && backend == "nonexistent"
        )));
    }

    #[test]
    fn accepts_declared_backend() {
        let mut ceremony = minimal_ceremony();
        ceremony.backends.insert(
            "ssl".to_string(),
            BackendConfig {
                provider: rite_model::Provider::Openssl,
                extra: serde_json::json!({}),
            },
        );
        let mut step = make_step_body();
        step.action = ActionType::GenerateKey;
        step.backend = Some("ssl".to_string());
        ceremony
            .sections
            .get_mut("main")
            .unwrap()
            .steps
            .insert("gen".to_string(), step);

        let result = resolve_ceremony(ceremony, None);
        assert!(result.is_ok(), "Errors: {:?}", result.errors);
    }

    /// A `combine_shares` step with the given `reads:` value, after a
    /// 2-of-5 split that makes `shares`, so the references resolve.
    fn resolve_combine_with_reads(reads: serde_json::Value) -> ResolveResult<Ceremony> {
        let mut ceremony = minimal_ceremony();
        let steps = &mut ceremony.sections.get_mut("main").unwrap().steps;
        let mut enter = make_step_body();
        enter.action = ActionType::EnterSecret;
        enter.with = Some(serde_json::json!({ "message": "Phrase", "format": "bip39" }));
        enter.creates = Some("phrase".to_string());
        steps.insert("enter".to_string(), enter);
        let mut split = make_step_body();
        split.action = ActionType::SplitSecret;
        split.with = Some(serde_json::json!({ "threshold": 2, "shares": 5 }));
        split.reads = Some(serde_json::json!({ "secret": "${artifact.phrase}" }));
        split.creates = Some("shares".to_string());
        steps.insert("split".to_string(), split);
        let mut step = make_step_body();
        step.action = ActionType::CombineShares;
        step.reads = Some(reads);
        ceremony
            .sections
            .get_mut("main")
            .unwrap()
            .steps
            .insert("combine".to_string(), step);
        resolve_ceremony(ceremony, None)
    }

    /// Which shares are present is the ceremony's business, and they reach
    /// the handler in the order written.
    #[test]
    fn combine_shares_reads_its_shares_in_the_order_written() {
        use serde_json::json;
        let result = resolve_combine_with_reads(json!({
            "shares": ["${artifact.shares.share_5}", "${artifact.shares.share_2}"]
        }));
        assert!(result.errors.is_empty(), "{:?}", result.errors);
        let ceremony = result.value.expect("resolves");
        let step = ceremony
            .execution_plan
            .iter()
            .find(|s| s.id.as_str() == "combine")
            .unwrap();
        let inputs = step.reads_resolved.as_ref().unwrap();
        let shares = inputs.get_many("shares").unwrap();
        let properties: Vec<Option<&str>> = shares.iter().map(ArtifactRef::property).collect();
        assert_eq!(properties, [Some("share_5"), Some("share_2")]);
        assert!(
            inputs.get("shares").is_none(),
            "a list is not one reference"
        );
    }
}
