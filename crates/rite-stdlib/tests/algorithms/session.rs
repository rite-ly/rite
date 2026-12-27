//! One run's worth of state: a backend, the artifacts so far, and the steps
//! that act on them.
//!
//! Each case gets a fresh session, so no case can see a key another made.
//! A case's steps form a ceremony, and they meet what a ceremony's would, in
//! the same order:
//!
//! 1. `rite check`'s validation. Before a step runs, the steps so far and
//!    this one are written out as a ceremony, with every artifact the case
//!    put in place as a material, and validated as `rite check` validates a
//!    file. An error there is a refusal at [`Stage::Check`]: what an operator
//!    is told before anything runs.
//! 2. The step itself, as the resolver planned it, through the executor's own
//!    step path: the handler it looks up, its params evaluated and checked, the
//!    backend it names. What the matrix leaves out is the run around the steps:
//!    the operator, the transcript file and the outputs written to disk.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use rite_model::{ActionType, ArtifactId, FileKind, Step, StepFact};
use rite_resolver::Severity;
use rite_runtime::{Action, ArtifactValue, BackendRegistry, Response, test_support::StepRunner};
use rite_sdk::WrapScheme;
use rite_stdlib::{
    AuthenticateAction, DeleteKeyAction, EndSessionAction, GenerateKeyAction, ImportKeyAction,
    UnwrapKeyAction, WrapKeyAction,
};
use secrecy::SecretString;
use serde_json::{Value, json};

use crate::keys::TestKey;
use crate::outcome::Stage;
use crate::target::{Credential, Grant, OPENSSL, Target, Token};

/// One session at a time on a token: the module keeps one login for the
/// process, and a backend finalizes the module when it is dropped.
static TURN: Mutex<()> = Mutex::new(());

/// The AES-256 key that carries the committed private keys onto a token. It
/// protects nothing, as they do not.
const CARRIER: [u8; 32] = [0x5a; 32];

/// The input of a step that reads one artifact and gives it no name.
const WHOLE: &str = "";

/// A refusal: where it happened, and what it said.
pub type Refused = (Stage, String);

/// Where a case's key comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// `import_key` of the committed key, whose public half is a file the
    /// checks read independently of Rite.
    Imported,
    /// `generate_key` of a key of that type, as most ceremonies make theirs.
    /// Its public half is the one Rite exports, and it never leaves the
    /// backend.
    Generated,
}

impl Source {
    pub fn name(self) -> &'static str {
        match self {
            Source::Imported => "imported",
            Source::Generated => "generated",
        }
    }
}

/// Who runs a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    /// The step names the backend, as every key operation must.
    Backend,
    /// The step names none, as `verify_signature` over evidence from
    /// elsewhere usually does: the check runs in software.
    Software,
}

impl Via {
    pub fn name(self) -> &'static str {
        match self {
            Via::Backend => "through the backend",
            Via::Software => "in software",
        }
    }
}

pub struct Session {
    target: &'static Target,
    runner: StepRunner,
    /// The facts of the steps that put the case's keys in place, and those of
    /// the steps the case is about.
    setup: Vec<StepFact>,
    facts: Vec<StepFact>,
    /// The artifacts the case put in place, which the ceremony declares as
    /// materials of these kinds.
    materials: BTreeMap<String, (FileKind, Option<WrapScheme>)>,
    /// The steps so far, as the ceremony writes them.
    steps: Vec<(String, Value)>,
    /// Those of them `rite check` refused.
    refused: Vec<String>,
    /// What the last step that failed said, for a clean-up that fails after it.
    last_error: Option<String>,
    /// The keys the token keeps, which the session deletes when it ends.
    kept: Vec<String>,
    /// Whose session is open on the token, once the steps so far have run.
    logged_in: Option<&'static Credential>,
    /// The logins and logouts planned, with the PIN each types, until a step
    /// runs on the token. A login is slow, and some cases run no step there.
    pending: Vec<(Step, Option<&'static str>)>,
    /// Held for as long as a token is open. Fields drop in this order, so the
    /// token closes before the next session gets its turn.
    _turn: Option<MutexGuard<'static, ()>>,
}

impl Session {
    /// A session whose steps run on `target`.
    pub fn on(target: &'static Target) -> Self {
        // A case that failed holding the turn poisons it, and leaves the
        // token usable.
        let turn = target
            .token
            .map(|_| TURN.lock().unwrap_or_else(PoisonError::into_inner));
        let mut backends = BackendRegistry::with_factory(rite_stdlib::stdlib_backend_factory());
        for (name, declaration) in target.declarations() {
            let config = serde_json::from_value(declaration).expect("a backend declaration");
            backends.declare(name.to_string(), config);
        }
        Self {
            target,
            runner: StepRunner::new(rite_stdlib::default_registry(), backends),
            setup: Vec::new(),
            facts: Vec::new(),
            materials: BTreeMap::new(),
            steps: Vec::new(),
            refused: Vec::new(),
            last_error: None,
            kept: Vec::new(),
            logged_in: None,
            pending: Vec::new(),
            _turn: turn,
        }
    }

    /// Make `value` available to later steps as `id`, as a material: bytes
    /// the ceremony reads from a file.
    pub fn add(&mut self, id: &str, value: ArtifactValue) {
        self.materials
            .insert(id.to_string(), (FileKind::Bytes, None));
        self.runner.add_material(ArtifactId::new(id), value);
    }

    /// Make a file's `bytes` available as `id`, a material the ceremony
    /// declares as `kind`, wrapped with `scheme` for a wrapped key, loaded as
    /// the runner loads one. A file that is not that is refused at
    /// [`Stage::Load`].
    pub fn add_file(
        &mut self,
        id: &str,
        (kind, scheme): (FileKind, Option<WrapScheme>),
        bytes: Vec<u8>,
    ) -> Result<(), Refused> {
        let value =
            rite_runtime::file_material(kind, scheme, bytes).map_err(|e| (Stage::Load, e))?;
        self.materials.insert(id.to_string(), (kind, scheme));
        self.runner.add_material(ArtifactId::new(id), value);
        Ok(())
    }

    /// Put `value` in the place of the artifact `id`: what a later step reads
    /// when the bytes changed since. The ceremony stays as it is.
    pub fn replace(&mut self, id: &str, value: ArtifactValue) {
        assert!(self.runner.artifact(&ArtifactId::new(id)).is_some());
        self.runner.add_material(ArtifactId::new(id), value);
    }

    /// The backend the steps name.
    pub fn target(&self) -> &'static Target {
        self.target
    }

    /// The facts the case's own steps recorded.
    pub fn facts(&self) -> &[StepFact] {
        &self.facts
    }

    /// The facts recorded by the steps that put the case's keys in place.
    pub fn setup_facts(&self) -> &[StepFact] {
        &self.setup
    }

    pub fn artifact(&self, id: &str) -> &ArtifactValue {
        self.runner
            .artifact(&ArtifactId::new(id))
            .unwrap_or_else(|| panic!("no artifact `{id}` in this session"))
    }

    /// Put `key` into the backend as `id`, the way a ceremony's `import_key`
    /// step does: its algorithm by name, the usages it needs for wrapping, and
    /// `extractable` when it is to be wrapped.
    pub fn import(&mut self, key: TestKey, id: &str, extractable: bool) -> Result<(), Refused> {
        self.import_for(key, id, key.usages(), extractable)
    }

    /// [`Session::import`] with the usages a step other than wrapping needs.
    /// A refusal by the step is at [`Stage::Import`].
    pub fn import_for(
        &mut self,
        key: TestKey,
        id: &str,
        usages: &[&str],
        extractable: bool,
    ) -> Result<(), Refused> {
        let imported = if self.target.carries(key) {
            self.carry(key, id, usages, extractable)
        } else {
            let backend = self.target;
            self.import_bytes(backend, key, key.private(), id, usages, extractable)
        };
        imported.map_err(at(Stage::Import))
    }

    /// `import_key` of `bytes`, a key of `key`'s type, into `backend`.
    fn import_bytes(
        &mut self,
        backend: &'static Target,
        key: TestKey,
        bytes: Vec<u8>,
        id: &str,
        usages: &[&str],
        extractable: bool,
    ) -> Result<(), Refused> {
        let material = format!("{id}_material");
        self.add(&material, ArtifactValue::Bytes(bytes));
        let params = key_params(backend, key, Some(id), usages, extractable);
        self.set_up(
            backend,
            &ImportKeyAction,
            id,
            &[("key_material", &material)],
            &params,
        )
    }

    /// Put `key`'s private half on the token. A token takes none in the clear,
    /// so OpenSSL wraps it under an AES key they both hold, and the token
    /// unwraps it.
    ///
    /// A key Rite does not take is refused by the import into OpenSSL, as it
    /// is on that target. A key whose public half the token does not learn is
    /// held without the usages of that half, which the token would refuse.
    fn carry(
        &mut self,
        key: TestKey,
        id: &str,
        usages: &[&str],
        extractable: bool,
    ) -> Result<(), Refused> {
        let token = self.target;
        let outside = format!("{id}_outside");
        self.import_bytes(&OPENSSL, key, key.private(), &outside, usages, true)?;
        if self.runner.artifact(&ArtifactId::new("carrier")).is_none() {
            for (backend, id) in [(&OPENSSL, "carrier_outside"), (token, "carrier")] {
                let usages = &["wrap", "unwrap"];
                self.import_bytes(backend, TestKey::Aes256, CARRIER.into(), id, usages, false)?;
            }
        }
        let carried = format!("{id}_carried");
        self.set_up(
            &OPENSSL,
            &WrapKeyAction,
            &carried,
            &[
                ("key_to_wrap", &outside),
                ("wrapping_key", "carrier_outside"),
            ],
            &json!({ "scheme": "AES-256-KWP" }),
        )
        .unwrap_or_else(|e| panic!("OpenSSL wraps {}: {e:?}", key.stem()));
        let held: Vec<&str> = usages
            .iter()
            .copied()
            .filter(|usage| !key.is_known_by_label() || !matches!(*usage, "wrap" | "verify"))
            .collect();
        let params = key_params(token, key, Some(id), &held, extractable);
        self.set_up(
            token,
            &UnwrapKeyAction,
            id,
            &[("unwrapping_key", "carrier"), ("wrapped_data", &carried)],
            &params,
        )
    }

    /// Plan the steps that leave a session granting `grant` open on the token:
    /// none if one is, and otherwise the end of the open one, as a token holds
    /// one login at a time, and a login.
    fn plan_login(&mut self, token: Token, grant: Grant) -> Result<(), Refused> {
        let credential = token.credential(grant);
        let open = self.logged_in.replace(credential);
        if open.is_some_and(|open| open.id == credential.id) {
            return Ok(());
        }
        if let Some(open) = open {
            self.plan_session_step(&EndSessionAction, "log_out", open)?;
        }
        self.plan_session_step(&AuthenticateAction, "log_in", credential)
    }

    fn plan_session_step(
        &mut self,
        action: &dyn Action,
        name: &str,
        credential: &'static Credential,
    ) -> Result<(), Refused> {
        let reads = [("credential", format!("${{credential.{}}}", credential.id))];
        let step = self
            .check(Some(self.target), action, name, &reads, &json!({}))
            .map_err(|(at, e)| (at, format!("{name} as {}: {e}", credential.id)))?;
        let pin = (action.action_type() == ActionType::Authenticate).then_some(credential.pin);
        self.pending.push((step, pin));
        Ok(())
    }

    /// Hold a key of `key`'s type as `id`, from `source`, for the step under
    /// test to use rather than to wrap.
    pub fn hold(
        &mut self,
        source: Source,
        key: TestKey,
        id: &str,
        usages: &[&str],
    ) -> Result<(), Refused> {
        match source {
            Source::Imported => self.import_for(key, id, usages, false),
            Source::Generated => self.generate(key, id, usages),
        }
    }

    /// Generate a key of `key`'s type as `id`, the way a ceremony's
    /// `generate_key` step does. A refusal by the step is at
    /// [`Stage::Generate`].
    pub fn generate(&mut self, key: TestKey, id: &str, usages: &[&str]) -> Result<(), Refused> {
        // Only a token takes a label from this step.
        let label = self.target.token.map(|_| fresh_label(id));
        let fixed = self.target.token.and_then(|token| token.fixed_usages(key));
        let params = key_params(
            self.target,
            key,
            label.as_deref(),
            fixed.unwrap_or(usages),
            false,
        );
        self.set_up(self.target, &GenerateKeyAction, id, &[], &params)
            .map_err(at(Stage::Generate))?;
        if self.target.token.is_some_and(Token::keeps_keys) {
            self.kept.push(id.to_string());
        }
        Ok(())
    }

    /// Run the step of `action`'s type on the backend as `produces`, reading
    /// `inputs` (name, artifact) and leaving what it produces under `produces`.
    pub fn run(
        &mut self,
        action: &dyn Action,
        produces: &str,
        inputs: &[(&str, &str)],
        params: &Value,
    ) -> Result<(), Refused> {
        self.run_via(Via::Backend, action, produces, inputs, params)
    }

    /// [`Session::run`], choosing who runs the step.
    pub fn run_via(
        &mut self,
        via: Via,
        action: &dyn Action,
        produces: &str,
        inputs: &[(&str, &str)],
        params: &Value,
    ) -> Result<(), Refused> {
        let backend = match via {
            Via::Backend => Some(self.target),
            Via::Software => None,
        };
        let ran = self.run_step(backend, Grant::UseKeys, action, produces, inputs, params);
        self.note(ran)
    }

    /// Run a step that puts a key in place on `backend`. Its facts are kept
    /// apart from those of the case's own steps.
    fn set_up(
        &mut self,
        backend: &'static Target,
        action: &dyn Action,
        produces: &str,
        inputs: &[(&str, &str)],
        params: &Value,
    ) -> Result<(), Refused> {
        let before = self.facts.len();
        let grant = Grant::ManageKeys;
        let ran = self.run_step(Some(backend), grant, action, produces, inputs, params);
        self.setup.extend(self.facts.drain(before..));
        self.note(ran)
    }

    fn note(&mut self, ran: Result<(), Refused>) -> Result<(), Refused> {
        if let Err((_, error)) = &ran {
            self.last_error = Some(error.clone());
        }
        ran
    }

    /// Run a step, in a session granting `grant` where it runs on a token.
    fn run_step(
        &mut self,
        backend: Option<&'static Target>,
        grant: Grant,
        action: &dyn Action,
        produces: &str,
        inputs: &[(&str, &str)],
        params: &Value,
    ) -> Result<(), Refused> {
        let reads: Vec<(&str, String)> = inputs
            .iter()
            .map(|(name, id)| (*name, format!("${{artifact.{id}}}")))
            .collect();
        let token = backend.and_then(|backend| backend.token);
        if let Some(token) = token {
            self.plan_login(token, grant)?;
        }
        let step = self.check(backend, action, produces, &reads, params)?;
        if token.is_some() {
            for (session_step, pin) in std::mem::take(&mut self.pending) {
                if let Some(pin) = pin {
                    let pin = SecretString::from(pin);
                    self.runner.enqueue_response(Response::Secret(pin));
                }
                self.runner
                    .run(&session_step)
                    .map_err(|e| (Stage::Step, format!("{}: {e}", session_step.id)))?;
            }
        }
        let before = self.runner.facts().len();
        let ran = self.runner.run(&step);
        // Kept for a step that failed too: a refusal must record no operation.
        let recorded = self.runner.facts().iter().skip(before).cloned();
        self.facts.extend(recorded);
        ran.map_err(|e| (Stage::Step, e.to_string()))
    }

    /// Validate the ceremony the steps so far and this one make, as `rite
    /// check` does, and return this step as the resolver planned it. The step
    /// joins the ceremony either way, so a later step is checked against the
    /// ones before it. `reads` gives each input as the ceremony writes it.
    fn check(
        &mut self,
        backend: Option<&'static Target>,
        action: &dyn Action,
        produces: &str,
        reads: &[(&str, String)],
        params: &Value,
    ) -> Result<Step, Refused> {
        let mut declared = serde_json::Map::new();
        declared.insert("action".into(), json!(action.action_type()));
        // An action that makes nothing names no artifact; `produces` then
        // names only the step.
        if !action.action_type().spec().creates.is_empty() {
            declared.insert("creates".into(), json!(produces));
        }
        declared.insert("with".into(), params.clone());
        // Nobody is there to say whether to try again.
        declared.insert("retry".into(), json!("never"));
        if let Some(backend) = backend {
            declared.insert("backend".into(), json!(backend.name));
        }
        if let [(WHOLE, reference)] = reads {
            declared.insert("reads".into(), json!(reference));
        } else if !reads.is_empty() {
            let reads: serde_json::Map<_, _> = reads
                .iter()
                .map(|(name, reference)| ((*name).to_string(), json!(reference)))
                .collect();
            declared.insert("reads".into(), reads.into());
        }
        let declared = Value::Object(declared);
        // Numbered, because the map the ceremony is written from sorts its
        // keys, and the steps must stay in the order they run.
        let number = self.steps.len().checked_add(1).expect("a few steps");
        let id = format!("step_{number:02}_{produces}");
        self.steps.push((id.clone(), declared));

        let ceremony = self.ceremony();
        let (resolved, _, diagnostics) = rite_resolver::analyze_str(&ceremony.to_string());
        let errors: Vec<String> = diagnostics
            .into_iter()
            .filter(|d| d.severity == Severity::Error)
            .map(|d| d.message)
            .collect();
        if !errors.is_empty() {
            self.refused.push(id);
            return Err((Stage::Check, errors.join("\n  ")));
        }
        let ceremony = resolved.expect("a ceremony with no errors resolves");
        for (_, credential) in ceremony.credentials.iter() {
            self.runner.add_credential(credential.clone());
        }
        Ok(ceremony
            .execution_plan
            .into_iter()
            .find(|step| step.id.as_str() == id)
            .expect("the plan holds the step just added"))
    }

    /// The ceremony so far. JSON is YAML, so it goes to the resolver as is.
    fn ceremony(&self) -> Value {
        let materials: serde_json::Map<String, Value> = self
            .materials
            .iter()
            .map(|(id, (kind, scheme))| {
                let path = format!("{id}.bin");
                let declared = match scheme {
                    Some(scheme) => {
                        json!({ "type": kind.as_str(), "path": path, "scheme": scheme.as_str() })
                    }
                    None => json!({ "type": kind.as_str(), "path": path }),
                };
                (id.clone(), declared)
            })
            .collect();
        let steps: serde_json::Map<String, Value> = self.steps.iter().cloned().collect();
        json!({
            "version": "0.3",
            "name": "An algorithm matrix case",
            "backends": self.target.declarations(),
            "credentials": self.target.credentials(),
            "materials": materials,
            "roles": { "operator": { "name": "Operator" } },
            "sections": {
                "case": {
                    "name": "The case",
                    "role": "${role.operator}",
                    "steps": steps,
                },
            },
        })
    }
}

/// A session that made keys the token keeps deletes them, whether its case
/// passed or not.
impl Drop for Session {
    fn drop(&mut self) {
        // A refused step would have the deletion refused with it.
        let refused = std::mem::take(&mut self.refused);
        self.steps.retain(|(id, _)| !refused.contains(id));
        let before = self.last_error.take();
        for id in std::mem::take(&mut self.kept) {
            let inputs = [(WHOLE, id.as_str())];
            let deleted = self.set_up(
                self.target,
                &DeleteKeyAction,
                &format!("delete_{id}"),
                &inputs,
                &json!({}),
            );
            // A second panic would end the process, and hide the first.
            if let Err((_, error)) = deleted
                && !std::thread::panicking()
            {
                let before = before.as_deref().unwrap_or("nothing failed before");
                panic!(
                    "a key stays on {}: {error}\n  before that: {before}",
                    self.target.name
                );
            }
        }
    }
}

/// A label no other case and no earlier run gave a key.
fn fresh_label(id: &str) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("a clock after 1970");
    format!("{id}-{}", now.as_nanos())
}

/// The params of a step that puts a key of `key`'s type on `backend`. On a token the key goes with the session that made it, so a run
/// leaves nothing behind.
fn key_params(
    backend: &Target,
    key: TestKey,
    label: Option<&str>,
    usages: &[&str],
    extractable: bool,
) -> Value {
    let mut params = json!({
        "algorithm": key.algorithm_name(),
        "policy": {
            "usages": usages,
            "extractable": extractable,
            "persistent": backend.token.is_none(),
        },
    });
    if let (Some(label), Some(params)) = (label, params.as_object_mut()) {
        params.insert("label".into(), json!(label));
    }
    params
}

/// A refusal by a step that is part of setting up a case, not the step under
/// test, moved to `stage`. A refusal by `rite check` stays one.
fn at(stage: Stage) -> impl Fn(Refused) -> Refused {
    move |(found, error)| match found {
        Stage::Step => (stage, error),
        other => (other, error),
    }
}
