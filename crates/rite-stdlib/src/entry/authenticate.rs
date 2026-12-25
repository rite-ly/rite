//! `authenticate` and `end_session` actions: a credential opens a session on a
//! backend for the steps that follow, until a step ends it.

use rite_model::params::{AuthenticateParams, EndSessionParams};
use rite_model::{
    ActionType, ArtifactRef, Credential, CredentialSource, Format, Prompt, Provider, ValidatorSpec,
    supports_credential,
};
use rite_runtime::{
    Action, ActionError, HandlerContext, Icon, Reporter, Response, StepInfo, StepResult,
    parse_params, resolve_artifact_bytes,
};
use rite_sdk::{
    Backend, BackendError, LoginState, LoginType, ManagementKey, PinDefaults, PinLengthBounds,
    Presented, TriesLeft, YubikeyBackend,
};
use secrecy::{ExposeSecret, SecretString};
use serde_json::json;

/// Open a session on a backend with one of its credentials.
///
/// A credential its holder types is a PIN: a PIV card's, or a PKCS#11
/// token's user or security officer PIN. One presented on the device, on a
/// PIN pad or a PED, is asked for there when Rite logs in. The device stays
/// logged in for later steps on the same backend until an `end_session`, the
/// end of the run, a reset or a removal, or a PIV key whose PIN policy is
/// `always` is used once. A `YubiKey`'s management key is the factory
/// default, a value held in an artifact, or one the card releases after the
/// PIN, which then unlocks the device too. A login made out of band is made
/// by people outside Rite: the step guides it, asks whether it succeeded, and
/// records what they say was presented.
///
/// The transcript records the credential, what it grants, the login type
/// and principal it declares, where its value came from, how many PIN tries
/// the device had left where it says, and for a management key its
/// algorithm and whether it is still the default; never a value or its
/// length.
pub struct AuthenticateAction;

impl Action for AuthenticateAction {
    fn action_type(&self) -> ActionType {
        ActionType::Authenticate
    }

    fn execute(
        &self,
        step: &StepInfo,
        ctx: &HandlerContext,
        params: &serde_json::Value,
        reporter: &mut Reporter<'_>,
        backend: Option<&mut dyn Backend>,
    ) -> Result<StepResult, ActionError> {
        let typed: AuthenticateParams = parse_params(params)?;
        let credential = credential_input(step, ctx, "authenticate")?;
        let shown = credential.display_name();
        let backend =
            backend.ok_or_else(|| ActionError::Failed("authenticate requires a backend".into()))?;
        let backend_name = backend.name().to_string();
        check_credential(credential, &backend_name)?;
        if let Some(message) = typed.message {
            reporter.log(Icon::Info, message)?;
        }

        let admin = format!("Admin session open on '{backend_name}' with '{shown}'");
        let summary = match &credential.source {
            CredentialSource::Entered => {
                log_in(backend, credential, Presentation::Typed, reporter)?;
                logged_in(&backend_name, credential)
            }
            CredentialSource::OnDevice => {
                log_in(backend, credential, Presentation::OnDevice, reporter)?;
                logged_in(&backend_name, credential)
            }
            CredentialSource::OutOfBand => {
                confirm_out_of_band_login(&backend_name, credential, reporter)?;
                format!("Login of '{shown}' on '{backend_name}' made out of band")
            }
            CredentialSource::FactoryDefault => {
                open_admin_session(backend, credential, ManagementKey::FactoryDefault, reporter)?;
                admin
            }
            CredentialSource::Held => {
                let reference = step.required_named_input("value", "authenticate")?;
                let value = resolve_artifact_bytes(
                    ctx.artifacts,
                    &reference.artifact_id(),
                    reference.property(),
                )
                .map_err(|e| {
                    ActionError::Failed(format!(
                        "Cannot read the value of '{shown}' from '{}': {e}",
                        reference.display_name()
                    ))
                })?;
                open_admin_session(backend, credential, ManagementKey::Value(value), reporter)?;
                admin
            }
            CredentialSource::ProtectedBy(by) => {
                let releasing = ctx.credentials.get(by).ok_or_else(|| {
                    ActionError::Failed(format!(
                        "'{}' is protected by '{by}', which the ceremony does not declare",
                        credential.id
                    ))
                })?;
                check_credential(releasing, &backend_name)?;
                if !releasing.releases_protected() {
                    return Err(ActionError::Failed(format!(
                        "'{}' is protected by '{by}', which is not a PIN its holder types",
                        credential.id
                    )));
                }
                log_in(backend, releasing, Presentation::Typed, reporter)?;
                open_admin_session(backend, credential, ManagementKey::Protected, reporter)?;
                admin
            }
        };
        Ok(StepResult::completed(summary))
    }
}

/// End a session a credential opened on a backend.
///
/// Rite logs out of a session it opened, which on a PKCS#11 token ends every
/// login of the run. People end a login they made out of band, on the device
/// or in its vendor tool; the step asks until they say it has ended, and
/// records what they say was done. Ending a session not open succeeds: the
/// device is where the step leads.
pub struct EndSessionAction;

impl Action for EndSessionAction {
    fn action_type(&self) -> ActionType {
        ActionType::EndSession
    }

    fn execute(
        &self,
        step: &StepInfo,
        ctx: &HandlerContext,
        params: &serde_json::Value,
        reporter: &mut Reporter<'_>,
        backend: Option<&mut dyn Backend>,
    ) -> Result<StepResult, ActionError> {
        let typed: EndSessionParams = parse_params(params)?;
        let credential = credential_input(step, ctx, "end_session")?;
        let shown = credential.display_name();
        let backend =
            backend.ok_or_else(|| ActionError::Failed("end_session requires a backend".into()))?;
        let backend_name = backend.name().to_string();
        check_credential(credential, &backend_name)?;
        if let Some(message) = typed.message {
            reporter.log(Icon::Info, message)?;
        }
        let mut inputs = recorded(credential);
        if credential.source == CredentialSource::OutOfBand {
            reporter.log(
                Icon::Info,
                format!(
                    "End the session of '{shown}' on '{backend_name}' outside Rite, on the \
                     device or with its vendor tool"
                ),
            )?;
            while !ask(reporter, format!("Has the session of '{shown}' ended?"))? {
                reporter.log(
                    Icon::Warning,
                    "The session must end before the ceremony goes on. End it, or abort.",
                )?;
            }
            inputs.insert("done".into(), json!(describe_presented(reporter, "ended")?));
        } else {
            let login = backend.as_login_mut().ok_or_else(|| {
                ActionError::Failed(format!("backend '{backend_name}' has no login to end"))
            })?;
            login.logout()?;
            reporter.log(Icon::Checkmark, format!("Logged out of '{backend_name}'"))?;
        }
        reporter.backend_operation("end_session", inputs.into(), json!({}), None)?;
        Ok(StepResult::completed(format!(
            "Session of '{shown}' on '{backend_name}' ended"
        )))
    }
}

/// The summary of a login Rite made.
fn logged_in(backend: &str, credential: &Credential) -> String {
    let shown = credential.display_name();
    match credential.login_type() {
        LoginType::User => format!("Backend '{backend}' unlocked with '{shown}'"),
        LoginType::SecurityOfficer => {
            format!("Security officer logged in to '{backend}' with '{shown}'")
        }
    }
}

/// The credential a step reads as `credential`.
fn credential_input<'a>(
    step: &StepInfo,
    ctx: &'a HandlerContext,
    action: &'static str,
) -> Result<&'a Credential, ActionError> {
    let reference = step.required_named_input("credential", action)?;
    let found = match reference {
        ArtifactRef::Credential { id } => ctx.credentials.get(id),
        ArtifactRef::Material { .. } | ArtifactRef::Produced { .. } => None,
    };
    found.ok_or_else(|| {
        ActionError::Failed(format!(
            "{action} input 'credential' ('{}') must be a credential, as \
             '${{credential.<id>}}'",
            reference.display_name()
        ))
    })
}

/// Refuses a credential of another backend, or one Rite cannot present
/// yet. `rite check` refuses both first; this holds for a caller that
/// skipped it.
fn check_credential(credential: &Credential, backend: &str) -> Result<(), ActionError> {
    let name = &credential.id;
    if credential.backend != backend {
        return Err(ActionError::Failed(format!(
            "'{name}' is a credential of backend '{}', and this step runs on '{backend}'",
            credential.backend
        )));
    }
    // The backend's own capabilities refuse the rest: a PIN on a device
    // with none, a management key on a device that is not a YubiKey.
    if !Provider::ALL.iter().any(|provider| {
        supports_credential(
            *provider,
            &credential.grants,
            credential.login,
            &credential.source,
        )
    }) {
        return Err(ActionError::Failed(format!(
            "'{name}' declares 'grants: {}' with 'source: {}', which Rite does not support yet",
            credential.grants,
            credential.source.as_str()
        )));
    }
    Ok(())
}

/// What an `authenticate` or `end_session` record says of the credential,
/// before what the device reported.
fn recorded(credential: &Credential) -> serde_json::Map<String, serde_json::Value> {
    let mut inputs = serde_json::Map::new();
    inputs.insert("credential".into(), json!(credential.id));
    inputs.insert("grants".into(), json!(credential.grants));
    if let Some(login) = credential.login {
        inputs.insert("login".into(), json!(login));
    }
    if let Some(principal) = &credential.principal {
        inputs.insert("principal".into(), json!(principal));
    }
    inputs.insert("source".into(), json!(credential.source));
    inputs
}

/// How a credential Rite logs in with reaches the device.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Presentation {
    /// Its holder types it into Rite.
    Typed,
    /// Its holder presents it on the device, a PIN pad or a PED, once Rite
    /// asks the device to log in.
    OnDevice,
}

/// Log in with a credential, typed into Rite or presented on the device,
/// and record the authentication.
fn log_in(
    backend: &mut dyn Backend,
    credential: &Credential,
    presentation: Presentation,
    reporter: &mut Reporter<'_>,
) -> Result<(), ActionError> {
    let backend_name = backend.name().to_string();
    let name = credential.display_name();
    let login_type = credential.login_type();
    let login = backend.as_login_mut().ok_or_else(|| {
        ActionError::Failed(format!(
            "backend '{backend_name}' takes no PIN: it has no user to log in as"
        ))
    })?;
    // Read before the PIN is asked, so a warning at the last try comes
    // before that try is spent.
    let state = login.login_state(login_type)?;
    warn_of_state(state, name, reporter)?;
    let report = match presentation {
        Presentation::Typed => {
            let pin = enter_pin(state.pin_length, name, reporter)?;
            let report = login.login(
                login_type,
                Presented::Secret(pin.expose_secret().as_bytes()),
            )?;
            reporter.log(Icon::Checkmark, "PIN verified")?;
            report
        }
        Presentation::OnDevice => {
            reporter.log(
                Icon::Info,
                format!("Present '{name}' on the device of '{backend_name}' when it asks"),
            )?;
            let report = login.login(login_type, Presented::OnDevice)?;
            reporter.log(Icon::Checkmark, "The device accepted the credential")?;
            report
        }
    };

    let mut inputs = recorded(credential);
    match state.tries {
        TriesLeft::Exactly(retries) => {
            inputs.insert("retries_before".into(), json!(retries));
        }
        TriesLeft::Low => {
            inputs.insert("retries_low".into(), json!(true));
        }
        TriesLeft::Unknown => {}
    }
    // The PIN is verified by now: a card that cannot say whether it is the
    // factory value has not failed the step.
    let defaults = match backend
        .as_yubikey_mut()
        .map(|yubikey| yubikey.pin_defaults())
    {
        None => PinDefaults::default(),
        Some(Ok(defaults)) => defaults,
        Some(Err(error)) => {
            reporter.log(
                Icon::Warning,
                format!("The card did not say whether its PIN is the factory value: {error}"),
            )?;
            PinDefaults::default()
        }
    };
    warn_of_defaults(defaults, name, reporter)?;
    let mut outputs = serde_json::Map::new();
    if let Some(principal) = report.principal {
        outputs.insert("principal".into(), principal.into());
    }
    if let Some(pin) = defaults.pin {
        outputs.insert("pin_is_default".into(), pin.into());
    }
    if let Some(puk) = defaults.puk {
        outputs.insert("puk_is_default".into(), puk.into());
    }
    reporter.backend_operation("authenticate", inputs.into(), outputs.into(), None)?;
    Ok(())
}

/// Guide a login people make outside Rite, ask whether it succeeded, and
/// record what they say was presented.
///
/// A "no" fails the step as a login not yet made, which the operator may
/// retry. Rite cannot see the login: the first step that needs the session
/// confirms it.
fn confirm_out_of_band_login(
    backend: &str,
    credential: &Credential,
    reporter: &mut Reporter<'_>,
) -> Result<(), ActionError> {
    let shown = credential.display_name();
    reporter.log(
        Icon::Info,
        format!(
            "Log in to '{backend}' with '{shown}' outside Rite, on the device or with its \
             vendor tool"
        ),
    )?;
    if !ask(reporter, format!("Did the login of '{shown}' succeed?"))? {
        return Err(BackendError::AuthRequired.into());
    }
    let mut inputs = recorded(credential);
    inputs.insert(
        "presented".into(),
        json!(describe_presented(reporter, "logged in")?),
    );
    reporter.backend_operation("authenticate", inputs.into(), json!({}), None)?;
    Ok(())
}

/// Ask a yes or no question.
fn ask(reporter: &mut Reporter<'_>, question: String) -> Result<bool, ActionError> {
    Ok(matches!(
        reporter.prompt(&Prompt::Confirm {
            question,
            default: None,
        })?,
        Response::Bool(true)
    ))
}

/// Ask what people did outside Rite: who `done` it, and the cards, keys or
/// tokens they used.
fn describe_presented(reporter: &mut Reporter<'_>, done: &str) -> Result<String, ActionError> {
    let response = reporter.prompt(&Prompt::Text {
        label: format!("Who {done}, and which cards, keys or tokens were used?"),
        validator: ValidatorSpec::Format {
            format: Format::Text,
            min_length: Some(1),
            max_length: None,
        },
    })?;
    match response {
        Response::Text(text) => Ok(text),
        _ => Err(ActionError::Failed(
            "expected a text response for what was presented".to_string(),
        )),
    }
}

/// Warn of what the device says of its PIN before it is entered: a last try,
/// a wrong entry since the last login, a PIN it wants changed.
fn warn_of_state(
    state: LoginState,
    name: &str,
    reporter: &mut Reporter<'_>,
) -> Result<(), ActionError> {
    // 0 comes only from a card that reads a verified PIN so; a blocked PIN
    // is `PinBlocked` from `login_state`.
    match state.tries {
        TriesLeft::Exactly(1) => reporter.log(
            Icon::Warning,
            "Only 1 PIN attempt remaining. The device locks the PIN on failure.",
        )?,
        TriesLeft::Low => reporter.log(
            Icon::Warning,
            "The device reports a low PIN retry count after a wrong PIN, but not how many \
             tries remain.",
        )?,
        TriesLeft::Exactly(_) | TriesLeft::Unknown => {}
    }
    if state.must_change {
        reporter.log(
            Icon::Warning,
            format!(
                "The device requires '{name}' to be changed before use and may refuse login \
                 until the PIN is changed."
            ),
        )?;
    }
    Ok(())
}

/// Warn that the PIN or the PUK is still the factory value, which anyone
/// holding the card can enter.
fn warn_of_defaults(
    defaults: PinDefaults,
    name: &str,
    reporter: &mut Reporter<'_>,
) -> Result<(), ActionError> {
    if defaults.pin == Some(true) {
        reporter.log(
            Icon::Warning,
            format!("'{name}' is still the factory PIN: anyone holding the card can use its keys"),
        )?;
    }
    if defaults.puk == Some(true) {
        reporter.log(
            Icon::Warning,
            "The card's PUK is still the factory value: anyone holding the card can reset its PIN",
        )?;
    }
    Ok(())
}

/// Authenticate with a management key, and record what the card reports
/// of it.
fn open_admin_session(
    backend: &mut dyn Backend,
    credential: &Credential,
    key: ManagementKey<'_>,
    reporter: &mut Reporter<'_>,
) -> Result<(), ActionError> {
    let backend_name = backend.name().to_string();
    let yubikey: &mut dyn YubikeyBackend = backend.as_yubikey_mut().ok_or_else(|| {
        ActionError::Failed(format!(
            "backend '{backend_name}' has no management key Rite can authenticate with: it \
             is not a YubiKey"
        ))
    })?;
    let session = yubikey.authenticate_management(key)?;
    reporter.log(
        Icon::Checkmark,
        format!("Management key of '{backend_name}' accepted"),
    )?;
    reporter.backend_operation(
        "authenticate",
        recorded(credential).into(),
        json!({
            "algorithm": session.algorithm,
            "is_default": session.is_default,
        }),
        None,
    )?;
    Ok(())
}

/// Ask for the device's PIN until one of a length it accepts is entered.
///
/// The length is checked here so a slip costs a retype rather than one of
/// the device's few tries. The prompt counts characters and the device
/// counts bytes, so a PIN with a character outside ASCII can pass the one
/// and fail the other: it is asked again.
fn enter_pin(
    bounds: Option<PinLengthBounds>,
    name: &str,
    reporter: &mut Reporter<'_>,
) -> Result<SecretString, ActionError> {
    let label = match bounds {
        Some(bounds) => format!(
            "Enter the PIN of '{name}' ({} to {} characters)",
            bounds.min(),
            bounds.max()
        ),
        None => format!("Enter the PIN of '{name}'"),
    };
    loop {
        let response = reporter.prompt(&Prompt::Secret {
            label: label.clone(),
            validator: ValidatorSpec::Format {
                format: Format::Text,
                min_length: Some(bounds.map_or(1, PinLengthBounds::min)),
                max_length: bounds.map(PinLengthBounds::max),
            },
        })?;
        let Response::Secret(pin) = response else {
            return Err(ActionError::Failed(
                "expected a secret response for the PIN".to_string(),
            ));
        };
        let length = pin.expose_secret().len();
        let Some(bounds) = bounds.filter(|bounds| !bounds.contains(length)) else {
            return Ok(pin);
        };
        reporter.log(
            Icon::Warning,
            format!(
                "The PIN is {length} bytes, but the device accepts {} to {} bytes. Nothing \
                 was sent to the device. Enter the PIN again.",
                bounds.min(),
                bounds.max()
            ),
        )?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rite_model::{
        CredentialGrant, CredentialGrants, CredentialId, CredentialSource, NamedInput, StepFact,
        StepId, StepInputs,
    };
    use rite_runtime::ArtifactValue;
    use rite_runtime::test_support::ReporterHarness;
    use rite_sdk::{
        BackendError, LoginBackend, LoginReport, ManagementKeyAlgorithm, ManagementSession,
        PivBackend, PivDeviceInfo, PivSlotInfo,
    };
    use secrecy::SecretBox;
    use secrecy::SecretString;
    use std::collections::HashMap;

    /// The management key [`Card`] accepts when a step holds it.
    const HELD_KEY: &[u8; 24] = b"held-management-key-24b!";

    /// A `YubiKey` that accepts one PIN and one management key, and counts
    /// what reaches it.
    struct Card {
        pin: &'static [u8],
        retries: u32,
        verified: bool,
        sent: u32,
        /// How the management key was presented, once the card accepted it.
        admin: Option<&'static str>,
    }

    impl Card {
        fn new() -> Self {
            Self {
                pin: b"123456",
                retries: 3,
                verified: false,
                sent: 0,
                admin: None,
            }
        }
    }

    impl Backend for Card {
        fn name(&self) -> &'static str {
            "token"
        }
        fn provider(&self) -> &'static str {
            "stub"
        }
        fn fingerprint(&self) -> String {
            "stub".to_string()
        }
        rite_sdk::backend_capabilities!(
            as_login_mut: LoginBackend,
            as_piv_mut: PivBackend,
            as_yubikey_mut: YubikeyBackend,
        );
    }

    impl LoginBackend for Card {
        fn login_state(&mut self, login: LoginType) -> Result<LoginState, BackendError> {
            login.only_user()?;
            Ok(LoginState::piv(self.pin_retries()?))
        }
        fn login(
            &mut self,
            login: LoginType,
            presented: Presented<'_>,
        ) -> Result<LoginReport, BackendError> {
            login.only_user()?;
            self.verify_pin(presented.secret()?)?;
            Ok(LoginReport::default())
        }
        fn logout(&mut self) -> Result<(), BackendError> {
            Err(BackendError::UnsupportedOperation("a card".to_string()))
        }
    }

    impl YubikeyBackend for Card {
        fn authenticate_management(
            &mut self,
            key: ManagementKey<'_>,
        ) -> Result<ManagementSession, BackendError> {
            let presented = match key {
                ManagementKey::FactoryDefault => "factory_default",
                ManagementKey::Value(value) if value == HELD_KEY => "held",
                ManagementKey::Protected if self.verified => "protected",
                ManagementKey::Protected => return Err(BackendError::PinRequired),
                ManagementKey::Value(_) => return Err(BackendError::ManagementKeyRequired),
            };
            self.admin = Some(presented);
            Ok(ManagementSession {
                algorithm: ManagementKeyAlgorithm::Aes192,
                is_default: Some(presented == "factory_default"),
            })
        }
        /// A card whose PIN is still the factory one, and its PUK changed.
        fn pin_defaults(&self) -> Result<PinDefaults, BackendError> {
            Ok(PinDefaults {
                pin: Some(true),
                puk: Some(false),
            })
        }
        fn change_management_key(
            &mut self,
            _current: &[u8],
            _new: &[u8],
        ) -> Result<(), BackendError> {
            Ok(())
        }
        fn slot_metadata(
            &self,
            _slot: rite_sdk::PivSlot,
        ) -> Result<rite_sdk::YubikeySlotMetadata, BackendError> {
            Err(BackendError::UnsupportedOperation("stub".to_string()))
        }
        fn block_puk(&mut self) -> Result<(), BackendError> {
            Ok(())
        }
    }

    impl PivBackend for Card {
        fn list_slots(&self) -> Result<Vec<PivSlotInfo>, BackendError> {
            Ok(Vec::new())
        }
        fn verify_pin(&mut self, pin: &[u8]) -> Result<(), BackendError> {
            self.sent = self.sent.saturating_add(1);
            if pin == self.pin {
                self.verified = true;
                Ok(())
            } else {
                self.retries = self.retries.saturating_sub(1);
                Err(BackendError::PinFailed(Some(self.retries)))
            }
        }
        fn change_pin(&mut self, _current: &[u8], _new: &[u8]) -> Result<(), BackendError> {
            Ok(())
        }
        fn pin_retries(&mut self) -> Result<u32, BackendError> {
            Ok(self.retries)
        }
        fn unblock_pin(&mut self, _puk: &[u8], _new: &[u8]) -> Result<(), BackendError> {
            Ok(())
        }
        fn device_info(&self) -> Result<PivDeviceInfo, BackendError> {
            Ok(PivDeviceInfo {
                serial: None,
                firmware_version: None,
                form_factor: None,
            })
        }
    }

    /// The PIN of backend `token`, typed by its holder.
    fn card_pin() -> Credential {
        Credential {
            id: CredentialId::new("card_pin"),
            title: Some("Signer's PIN".to_string()),
            description: None,
            backend: "token".to_string(),
            grants: CredentialGrants::one(CredentialGrant::UseKeys),
            login: None,
            principal: None,
            source: CredentialSource::Entered,
        }
    }

    fn run(
        card: &mut dyn Backend,
        pin: &str,
        harness: &mut ReporterHarness,
    ) -> Result<StepResult, ActionError> {
        run_with(card, card_pin(), pin, harness)
    }

    fn run_with(
        card: &mut dyn Backend,
        credential: Credential,
        pin: &str,
        harness: &mut ReporterHarness,
    ) -> Result<StepResult, ActionError> {
        harness.enqueue_response(Response::Secret(SecretString::from(pin.to_string())));
        let id = credential.id.clone();
        run_step(card, vec![credential], &id, None, harness)
    }

    /// Run an `authenticate` step on `card` that reads `credential`, among
    /// `credentials`, and `value` when given.
    fn run_step(
        card: &mut dyn Backend,
        credentials: Vec<Credential>,
        credential: &CredentialId,
        value: Option<&[u8]>,
        harness: &mut ReporterHarness,
    ) -> Result<StepResult, ActionError> {
        let credentials: HashMap<_, _> = credentials
            .into_iter()
            .map(|credential| (credential.id.clone(), credential))
            .collect();
        let artifacts = value
            .map(|value| {
                HashMap::from([(
                    rite_model::ArtifactId::new("admin_key"),
                    ArtifactValue::Secret(SecretBox::new(Box::new(value.to_vec()))),
                )])
            })
            .unwrap_or_default();
        let (params, roles, materials) = (HashMap::new(), HashMap::new(), HashMap::new());
        let ctx = HandlerContext {
            params: &params,
            artifacts: &artifacts,
            roles: &roles,
            materials: &materials,
            credentials: &credentials,
            rehearsal_anchors: &[],
        };
        let mut inputs = HashMap::from([(
            "credential".to_string(),
            NamedInput::One(ArtifactRef::Credential {
                id: credential.clone(),
            }),
        )]);
        if value.is_some() {
            inputs.insert(
                "value".to_string(),
                NamedInput::One(ArtifactRef::Produced {
                    id: rite_model::ArtifactId::new("admin_key"),
                    property: None,
                }),
            );
        }
        let step = StepInfo::new(
            StepId::new("unlock"),
            None,
            Some("token".to_string()),
            None,
            Some(StepInputs::Named(inputs)),
        );
        let mut reporter = harness.reporter(StepId::new("unlock"));
        AuthenticateAction.execute(&step, &ctx, &json!({}), &mut reporter, Some(card))
    }

    /// The management key of backend `token`, from `source`.
    fn card_admin(source: CredentialSource) -> Credential {
        Credential {
            id: CredentialId::new("card_admin"),
            title: None,
            description: None,
            backend: "token".to_string(),
            grants: CredentialGrants::new([
                CredentialGrant::ManageKeys,
                CredentialGrant::ManageDevice,
            ])
            .expect("two grants"),
            login: None,
            principal: None,
            source,
        }
    }

    /// The `authenticate` operations a step recorded, inputs and outputs.
    fn operations(harness: &ReporterHarness) -> Vec<(serde_json::Value, serde_json::Value)> {
        harness
            .facts()
            .iter()
            .filter_map(|fact| match fact {
                StepFact::BackendOperation {
                    kind,
                    inputs,
                    outputs,
                    ..
                } if kind == "authenticate" => Some((inputs.clone(), outputs.clone())),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn the_factory_management_key_opens_an_admin_session_and_records_what_the_card_says() {
        let mut card = Card::new();
        let mut harness = ReporterHarness::new();
        let admin = card_admin(CredentialSource::FactoryDefault);
        let result = run_step(
            &mut card,
            vec![admin],
            &CredentialId::new("card_admin"),
            None,
            &mut harness,
        )
        .expect("the factory key is accepted");
        assert_eq!(card.admin, Some("factory_default"));
        assert!(!card.verified, "no PIN was asked");
        assert!(format!("{:?}", result.outcome).contains("Admin session"));
        assert_eq!(
            operations(&harness),
            [(
                json!({
                    "credential": "card_admin",
                    "grants": ["manage_keys", "manage_device"],
                    "source": "factory_default",
                }),
                json!({"algorithm": "aes192", "is_default": true}),
            )]
        );
    }

    #[test]
    fn a_held_management_key_comes_from_its_artifact_and_is_never_recorded() {
        let mut card = Card::new();
        let mut harness = ReporterHarness::new();
        let admin = card_admin(CredentialSource::Held);
        run_step(
            &mut card,
            vec![admin.clone()],
            &admin.id,
            Some(HELD_KEY),
            &mut harness,
        )
        .expect("the held key is accepted");
        assert_eq!(card.admin, Some("held"));
        let recorded = serde_json::to_string(harness.facts()).unwrap();
        assert!(!recorded.contains("held-management"), "{recorded}");

        let mut harness = ReporterHarness::new();
        let error = run_step(
            &mut Card::new(),
            vec![admin.clone()],
            &admin.id,
            None,
            &mut harness,
        )
        .unwrap_err();
        assert!(error.to_string().contains("value"), "{error}");
    }

    /// The PIN is asked first and recorded as its own authentication; the
    /// card then releases the management key.
    #[test]
    fn a_protected_management_key_asks_for_the_pin_that_releases_it() {
        let mut card = Card::new();
        let mut harness = ReporterHarness::new();
        harness.enqueue_response(Response::Secret(SecretString::from("123456")));
        let admin = card_admin(CredentialSource::ProtectedBy(CredentialId::new("card_pin")));
        run_step(
            &mut card,
            vec![card_pin(), admin.clone()],
            &admin.id,
            None,
            &mut harness,
        )
        .expect("the PIN releases the key");
        assert!(card.verified);
        assert_eq!(card.admin, Some("protected"));
        let [(pin, _), (admin, _)] = operations(&harness).try_into().expect("two operations");
        assert_eq!(pin.get("credential"), Some(&json!("card_pin")));
        assert_eq!(admin.get("credential"), Some(&json!("card_admin")));
        assert_eq!(
            admin.get("source"),
            Some(&json!({"protected_by": "card_pin"}))
        );
    }

    #[test]
    fn the_device_is_left_verified_and_the_entry_recorded_without_the_pin() {
        let mut card = Card::new();
        let mut harness = ReporterHarness::new();
        let result = run(&mut card, "123456", &mut harness).expect("the right PIN unlocks");

        assert!(card.verified, "nothing after the VERIFY may clear it");
        // The operator is shown the credential's title; the transcript keeps
        // its name.
        assert!(
            format!("{:?}", result.outcome).contains("Signer's PIN"),
            "{:?}",
            result.outcome
        );
        let [(operation, _)] = operations(&harness).try_into().expect("one operation");
        assert_eq!(
            operation,
            json!({
                "credential": "card_pin",
                "grants": ["use_keys"],
                "source": "entered",
                "retries_before": 3,
            })
        );
        let recorded = serde_json::to_string(harness.facts()).unwrap();
        assert!(!recorded.contains("123456"), "{recorded}");
    }

    /// A factory PIN is worth a warning: anyone holding the card knows it.
    /// The transcript records what the card said of both.
    #[test]
    fn a_factory_pin_is_warned_and_recorded() {
        let mut card = Card::new();
        let mut harness = ReporterHarness::new();
        run(&mut card, "123456", &mut harness).expect("the right PIN unlocks");
        let logged = harness.logged().join("\n");
        assert!(logged.contains("still the factory PIN"), "{logged}");
        assert!(!logged.contains("PUK"), "{logged}");
        let [(_, outputs)] = operations(&harness).try_into().expect("one operation");
        assert_eq!(
            outputs,
            json!({"pin_is_default": true, "puk_is_default": false})
        );
    }

    #[test]
    fn a_wrong_pin_fails_the_attempt_with_the_tries_left() {
        let mut card = Card::new();
        let mut harness = ReporterHarness::new();
        let error = run(&mut card, "654321", &mut harness).unwrap_err();
        assert!(
            matches!(
                error,
                ActionError::Backend(BackendError::PinFailed(Some(2)))
            ),
            "{error:?}"
        );
        assert!(error.retriability().is_retriable());
        assert!(
            !harness
                .facts()
                .iter()
                .any(|fact| matches!(fact, StepFact::BackendOperation { .. })),
            "a failed entry performs nothing a retry would repeat"
        );
    }

    #[test]
    fn a_pin_of_the_wrong_byte_length_is_asked_again_and_never_reaches_the_card() {
        let mut card = Card::new();
        let mut harness = ReporterHarness::new();
        // Six characters, but twelve bytes; then the right PIN.
        harness.enqueue_response(Response::Secret(SecretString::from("éééééé")));
        run(&mut card, "123456", &mut harness).expect("the second entry unlocks");
        assert_eq!(
            card.sent, 1,
            "only the PIN of the right length reached the card"
        );
        assert_eq!(card.retries, 3);
        assert!(card.verified);
    }

    #[test]
    fn a_credential_of_another_backend_is_refused_before_the_prompt() {
        let mut card = Card::new();
        let mut harness = ReporterHarness::new();
        let other = Credential {
            backend: "spare".to_string(),
            ..card_pin()
        };
        let error = run_with(&mut card, other, "123456", &mut harness).unwrap_err();
        assert!(error.to_string().contains("backend 'spare'"), "{error}");
        assert_eq!(card.sent, 0);
    }

    #[test]
    fn a_credential_rite_cannot_present_yet_is_refused() {
        let mut card = Card::new();
        let mut harness = ReporterHarness::new();
        let admin = Credential {
            grants: CredentialGrants::one(CredentialGrant::Unblock),
            source: CredentialSource::FactoryDefault,
            ..card_pin()
        };
        let error = run_with(&mut card, admin, "123456", &mut harness).unwrap_err();
        assert!(error.to_string().contains("does not support"), "{error}");
        assert_eq!(card.sent, 0);
        assert_eq!(card.admin, None);
    }

    /// A PKCS#11 token: a user PIN `1234` and a security officer PIN
    /// `5678`, both of 4 to 255 bytes, a count it does not give, one login at
    /// a time, and a PIN pad when `pad` is set.
    struct Token {
        tries: TriesLeft,
        logged_in: Option<LoginType>,
        principal: Option<String>,
        pad: bool,
    }

    impl Token {
        fn new(tries: TriesLeft) -> Self {
            Self {
                tries,
                logged_in: None,
                principal: None,
                pad: false,
            }
        }
    }

    impl Backend for Token {
        fn name(&self) -> &'static str {
            "token"
        }
        fn provider(&self) -> &'static str {
            "stub"
        }
        fn fingerprint(&self) -> String {
            "stub".to_string()
        }
        rite_sdk::backend_capabilities!(as_login_mut: LoginBackend);
    }

    impl LoginBackend for Token {
        fn login_state(&mut self, _login: LoginType) -> Result<LoginState, BackendError> {
            Ok(LoginState {
                pin_length: PinLengthBounds::new(4, 255),
                tries: self.tries,
                must_change: false,
            })
        }
        fn login(
            &mut self,
            login: LoginType,
            presented: Presented<'_>,
        ) -> Result<LoginReport, BackendError> {
            if self.logged_in.is_some() {
                return Err(BackendError::AlreadyLoggedIn);
            }
            let accepted = match presented {
                Presented::OnDevice => self.pad,
                Presented::Secret(pin) => {
                    pin == match login {
                        LoginType::User => b"1234",
                        LoginType::SecurityOfficer => b"5678",
                    }
                }
            };
            if !accepted {
                return Err(BackendError::PinFailed(None));
            }
            self.logged_in = Some(login);
            Ok(LoginReport {
                principal: self.principal.clone(),
            })
        }
        fn logout(&mut self) -> Result<(), BackendError> {
            self.logged_in = None;
            Ok(())
        }
    }

    /// A token's own bounds replace a PIV card's, and the transcript says
    /// what the token said of its tries, which is no count.
    #[test]
    fn a_token_takes_a_pin_of_its_own_length_and_records_no_count() {
        let mut token = Token::new(TriesLeft::Unknown);
        let mut harness = ReporterHarness::new();
        run(&mut token, "1234", &mut harness).expect("a 4-byte PIN logs in");
        assert_eq!(token.logged_in, Some(LoginType::User));
        let [(inputs, outputs)] = operations(&harness).try_into().expect("one operation");
        assert_eq!(
            inputs,
            json!({"credential": "card_pin", "grants": ["use_keys"], "source": "entered"})
        );
        assert_eq!(outputs, json!({}));
    }

    /// A token that saw a wrong PIN says only that tries are low: the
    /// operator is warned, and the record says so.
    #[test]
    fn a_low_count_is_warned_and_recorded() {
        let mut token = Token::new(TriesLeft::Low);
        let mut harness = ReporterHarness::new();
        run(&mut token, "1234", &mut harness).expect("the right PIN logs in");
        let logged = harness.logged().join("\n");
        assert!(logged.contains("low PIN retry count"), "{logged}");
        let [(inputs, _)] = operations(&harness).try_into().expect("one operation");
        assert_eq!(inputs.get("retries_low"), Some(&json!(true)));
        assert_eq!(inputs.get("retries_before"), None);
    }

    /// A token's final try is a count of one, warned as a card's is.
    #[test]
    fn a_final_try_is_warned() {
        let mut token = Token::new(TriesLeft::Exactly(1));
        let mut harness = ReporterHarness::new();
        run(&mut token, "1234", &mut harness).expect("the right PIN logs in");
        let logged = harness.logged().join("\n");
        assert!(logged.contains("Only 1 PIN attempt remaining"), "{logged}");
    }

    /// A device that names who logged in has it recorded.
    #[test]
    fn a_principal_the_device_names_is_recorded() {
        let mut token = Token::new(TriesLeft::Unknown);
        token.principal = Some("ceremony-operator".to_string());
        let mut harness = ReporterHarness::new();
        run(&mut token, "1234", &mut harness).expect("the right PIN logs in");
        let [(_, outputs)] = operations(&harness).try_into().expect("one operation");
        assert_eq!(outputs, json!({"principal": "ceremony-operator"}));
    }

    /// A second login checked nothing, so the step fails and records no
    /// authentication.
    #[test]
    fn a_login_the_device_did_not_check_fails_the_step() {
        let mut token = Token::new(TriesLeft::Unknown);
        token.logged_in = Some(LoginType::User);
        let mut harness = ReporterHarness::new();
        let error = run(&mut token, "0000", &mut harness).unwrap_err();
        assert!(
            matches!(error, ActionError::Backend(BackendError::AlreadyLoggedIn)),
            "{error:?}"
        );
        assert!(!error.retriability().is_retriable());
        assert!(operations(&harness).is_empty());
    }

    #[test]
    fn a_backend_with_no_pin_is_refused() {
        struct Software;
        impl Backend for Software {
            fn name(&self) -> &'static str {
                "token"
            }
            fn provider(&self) -> &'static str {
                "stub"
            }
            fn fingerprint(&self) -> String {
                "stub".to_string()
            }
            rite_sdk::backend_capabilities!();
        }
        let mut harness = ReporterHarness::new();
        let error = run(&mut Software, "123456", &mut harness).unwrap_err();
        assert!(error.to_string().contains("takes no PIN"), "{error}");
    }

    /// The security officer of `token`, from `source`.
    fn token_so(source: CredentialSource) -> Credential {
        Credential {
            id: CredentialId::new("token_so"),
            title: None,
            description: None,
            backend: "token".to_string(),
            grants: CredentialGrants::one(CredentialGrant::ManageKeys),
            login: Some(LoginType::SecurityOfficer),
            principal: Some("admin".to_string()),
            source,
        }
    }

    /// Run an `end_session` step on `backend` for `credential`.
    fn end(
        backend: &mut dyn Backend,
        credential: Credential,
        harness: &mut ReporterHarness,
    ) -> Result<StepResult, ActionError> {
        let id = credential.id.clone();
        let credentials = HashMap::from([(id.clone(), credential)]);
        let (params, artifacts, roles, materials) = (
            HashMap::new(),
            HashMap::new(),
            HashMap::new(),
            HashMap::new(),
        );
        let ctx = HandlerContext {
            params: &params,
            artifacts: &artifacts,
            roles: &roles,
            materials: &materials,
            credentials: &credentials,
            rehearsal_anchors: &[],
        };
        let inputs = HashMap::from([(
            "credential".to_string(),
            NamedInput::One(ArtifactRef::Credential { id }),
        )]);
        let step = StepInfo::new(
            StepId::new("lock"),
            None,
            Some("token".to_string()),
            None,
            Some(StepInputs::Named(inputs)),
        );
        let mut reporter = harness.reporter(StepId::new("lock"));
        EndSessionAction.execute(&step, &ctx, &json!({}), &mut reporter, Some(backend))
    }

    /// The security officer logs in with its own PIN, and the record says
    /// which login and principal the ceremony declared.
    #[test]
    fn the_security_officer_logs_in_with_its_own_pin() {
        let mut token = Token::new(TriesLeft::Unknown);
        let mut harness = ReporterHarness::new();
        let so = token_so(CredentialSource::Entered);
        let result = run_with(&mut token, so, "5678", &mut harness).expect("the SO PIN");
        assert_eq!(token.logged_in, Some(LoginType::SecurityOfficer));
        assert!(format!("{:?}", result.outcome).contains("Security officer"));
        let [(inputs, _)] = operations(&harness).try_into().expect("one operation");
        assert_eq!(
            inputs,
            json!({
                "credential": "token_so",
                "grants": ["manage_keys"],
                "login": "so",
                "principal": "admin",
                "source": "entered",
            })
        );
    }

    /// A credential presented on the device asks for nothing, and Rite sends
    /// the device no PIN.
    #[test]
    fn a_credential_on_the_device_is_asked_for_there() {
        let mut token = Token::new(TriesLeft::Unknown);
        token.pad = true;
        let mut harness = ReporterHarness::new();
        let so = token_so(CredentialSource::OnDevice);
        let id = so.id.clone();
        run_step(&mut token, vec![so], &id, None, &mut harness).expect("the pad accepts");
        assert_eq!(token.logged_in, Some(LoginType::SecurityOfficer));
        assert!(harness.logged().join("\n").contains("on the device"));
    }

    /// A login made out of band is confirmed and described by people, and
    /// Rite sends the device nothing. A "no" fails the step as a login not
    /// made yet, which may be retried.
    #[test]
    fn a_login_out_of_band_is_confirmed_and_described() {
        let mut token = Token::new(TriesLeft::Unknown);
        let so = token_so(CredentialSource::OutOfBand);
        let id = so.id.clone();

        let mut harness = ReporterHarness::new();
        harness.enqueue_response(Response::Bool(true));
        harness.enqueue_response(Response::Text("cards 2, 5 and 7".to_string()));
        run_step(&mut token, vec![so.clone()], &id, None, &mut harness).expect("people say yes");
        assert_eq!(token.logged_in, None, "Rite logged in to nothing");
        let [(inputs, _)] = operations(&harness).try_into().expect("one operation");
        assert_eq!(inputs.get("presented"), Some(&json!("cards 2, 5 and 7")));
        assert_eq!(inputs.get("source"), Some(&json!("out_of_band")));

        let mut harness = ReporterHarness::new();
        harness.enqueue_response(Response::Bool(false));
        let error = run_step(&mut token, vec![so], &id, None, &mut harness).unwrap_err();
        assert!(error.retriability().is_retriable(), "{error:?}");
        assert!(operations(&harness).is_empty());
    }

    /// `end_session` logs out of a session Rite opened, and asks people to
    /// end one they made out of band until they say it has ended.
    #[test]
    fn a_session_ends_by_logout_or_by_people() {
        let mut token = Token::new(TriesLeft::Unknown);
        token.logged_in = Some(LoginType::SecurityOfficer);
        let mut harness = ReporterHarness::new();
        end(
            &mut token,
            token_so(CredentialSource::Entered),
            &mut harness,
        )
        .expect("a logout");
        assert_eq!(token.logged_in, None);

        let mut harness = ReporterHarness::new();
        harness.enqueue_response(Response::Bool(false));
        harness.enqueue_response(Response::Bool(true));
        harness.enqueue_response(Response::Text("set offline with cards 2 and 5".to_string()));
        end(
            &mut token,
            token_so(CredentialSource::OutOfBand),
            &mut harness,
        )
        .expect("people end it");
        assert!(harness.logged().join("\n").contains("must end"));
        let ended: Vec<_> = harness
            .facts()
            .iter()
            .filter_map(|fact| match fact {
                StepFact::BackendOperation { kind, inputs, .. } if kind == "end_session" => {
                    Some(inputs.clone())
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            ended.first().and_then(|inputs| inputs.get("done")),
            Some(&json!("set offline with cards 2 and 5"))
        );
    }

    /// A PIV card keeps its PIN verified: ending its session fails the step.
    #[test]
    fn a_card_cannot_end_its_session() {
        let mut harness = ReporterHarness::new();
        let error = end(&mut Card::new(), card_pin(), &mut harness).unwrap_err();
        assert!(
            matches!(
                error,
                ActionError::Backend(BackendError::UnsupportedOperation(_))
            ),
            "{error:?}"
        );
    }
}
