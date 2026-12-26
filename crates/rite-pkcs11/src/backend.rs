//! PKCS#11 backend.
//!
//! A session against a module the operator names: what token this is, what it
//! can do, logging in and out as its user or its security officer, and the
//! keys it holds (see `keys.rs` for generation, signing and deletion).

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::mechanism::MechanismType;
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::{Slot, TokenInfo};
use cryptoki::types::AuthPin;
use rite_sdk::{
    Backend, BackendError, KemBackend, KeyAgreementBackend, KeyDecryptBackend, KeyId,
    KeySecurityAttributes, KeyStoreBackend, KeyTransportBackend, KeyUsages, LoginBackend,
    LoginReport, LoginState, LoginType, PinLengthBounds, Pkcs11Backend, Pkcs11Mechanism,
    Pkcs11TokenFlags, Pkcs11TokenInfo, Presented, RandomBackend, Sha256Digest, SignBackend,
    TriesLeft, backend_capabilities,
};
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

use crate::config::Pkcs11Config;
use crate::error::{backend_error, login_error};
use crate::objects::the_key;

/// A logged-in or anonymous session against one PKCS#11 token.
///
/// The session sits behind a `Mutex` for the reason `PivCardBackend`'s device
/// does: `Backend` is `Send + Sync`, and a PKCS#11 session is neither. That is
/// not an accident of this crate. A session is a single-threaded conversation
/// with a token, and the specification says as much; the mutex is where that
/// meets a trait built for backends that can be shared.
pub struct Pkcs11TokenBackend {
    name: String,
    slot: Slot,
    session: Mutex<Session>,
    /// What the token offers, read once: a token does not change it.
    mechanisms: OnceLock<Vec<MechanismType>>,
    /// Set once the token has shown that its padded key wrap is RFC 5649.
    padded_wrap_checked: OnceLock<()>,
    /// The token's identity, fixed when the backend opened it. Its state
    /// changes, so `token_info` reads the token again.
    fingerprint: String,
    // Last: fields drop in declaration order, so the session is closed before
    // the module can be finalized.
    module: Module,
}

/// The modules this process has initialized, by canonical path.
///
/// `C_Initialize` and `C_Finalize` act on the whole process, not on one
/// context: a second `C_Initialize` fails until `C_Finalize`, and `C_Finalize`
/// ends every session opened through the module. Backends on the same module
/// therefore share one initialization, made by the first and finalized after
/// the last. They also share its login state, which PKCS#11 keeps per
/// application: a login through one backend logs in the others.
///
/// This assumes nothing else in the process initializes these modules.
static MODULES: Mutex<BTreeMap<String, LoadedModule>> = Mutex::new(BTreeMap::new());

/// A module this process loaded and initialized.
struct LoadedModule {
    context: Pkcs11,
    /// The digest of the file when it was loaded.
    digest: Sha256Digest,
    /// How many backends use it.
    users: usize,
}

/// Lock [`MODULES`].
///
/// Nothing panics while the lock is held, so a poisoned map is still accurate.
fn modules() -> MutexGuard<'static, BTreeMap<String, LoadedModule>> {
    MODULES.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One backend's use of an initialized module.
///
/// cryptoki leaves `C_Finalize` to the caller. Without it the module stays
/// initialized until it is unloaded, and a module the system keeps loaded
/// refuses the next `C_Initialize` in the same process.
struct Module {
    /// The key in [`MODULES`].
    key: String,
    context: Pkcs11,
    /// The digest of the module file, which identifies it in the
    /// fingerprint instead of its path.
    digest: Sha256Digest,
}

impl Module {
    /// Load and initialize the module at `path` for the backend `backend`,
    /// or share the initialization another backend made.
    ///
    /// The file is hashed before it is loaded, and refused when `pinned`
    /// names another digest: loading a module runs its code. The loader opens
    /// the path again after the hash, so a file replaced between the two is
    /// not caught, and the libraries the module loads in turn are not hashed.
    fn open(
        path: &str,
        pinned: Option<&Sha256Digest>,
        backend: &str,
    ) -> Result<Self, BackendError> {
        // A bare library name is found by the loader's own search, which
        // need not be the file hashed here.
        if std::path::Path::new(path).components().nth(1).is_none() {
            return Err(BackendError::Configuration(format!(
                "backend '{backend}': the PKCS#11 module is a file path, not a library name \
                 for the loader to search for"
            )));
        }
        // Two spellings of one library load one module.
        let canonical = std::fs::canonicalize(path).map_err(|e| {
            BackendError::Configuration(format!(
                "backend '{backend}': the PKCS#11 module cannot be found: {e}"
            ))
        })?;
        let key = canonical.to_string_lossy().into_owned();

        let mut modules = modules();
        let digest = match modules.get(&key) {
            Some(loaded) => loaded.digest.clone(),
            None => std::fs::File::open(&canonical)
                .and_then(Sha256Digest::of_reader)
                .map_err(|e| {
                    BackendError::Configuration(format!(
                        "backend '{backend}': the PKCS#11 module cannot be read: {e}"
                    ))
                })?,
        };
        if let Some(pinned) = pinned
            && *pinned != digest
        {
            return Err(BackendError::OperationNotPermitted(format!(
                "backend '{backend}': the PKCS#11 module has digest {digest}, and the ceremony \
                 pins {pinned}; it was not loaded"
            )));
        }

        let loaded = match modules.entry(key.clone()) {
            Entry::Occupied(occupied) => {
                let loaded = occupied.into_mut();
                loaded.users = loaded.users.saturating_add(1);
                loaded
            }
            Entry::Vacant(vacant) => {
                let context = Pkcs11::new(&canonical).map_err(|e| {
                    BackendError::Configuration(format!(
                        "backend '{backend}': the PKCS#11 module cannot be loaded: {e}"
                    ))
                })?;
                context
                    .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
                    .map_err(|e| BackendError::Configuration(format!("initialize module: {e}")))?;
                vacant.insert(LoadedModule {
                    context,
                    digest: digest.clone(),
                    users: 1,
                })
            }
        };
        Ok(Self {
            key,
            context: loaded.context.clone(),
            digest,
        })
    }
}

impl Drop for Module {
    fn drop(&mut self) {
        let mut modules = modules();
        // The checks stay quiet while the thread unwinds: a second panic
        // there aborts the process and hides the first.
        let unwinding = std::thread::panicking();
        let Some(loaded) = modules.get_mut(&self.key) else {
            debug_assert!(unwinding, "{} is not in the module map", self.key);
            return;
        };
        debug_assert!(
            loaded.users > 0 || unwinding,
            "{} has no users to drop",
            self.key
        );
        loaded.users = loaded.users.saturating_sub(1);
        if loaded.users == 0 {
            modules.remove(&self.key);
            // Under the lock, so no other backend initializes the module
            // between the last user leaving and the finalize. Nothing can
            // act on a failure here: no backend uses the module any more.
            let _ = self.context.clone().finalize();
        }
    }
}

impl std::fmt::Debug for Pkcs11TokenBackend {
    /// Names the backend and the token, and nothing about the session: a
    /// PKCS#11 session handle says nothing a reader can act on.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pkcs11TokenBackend")
            .field("name", &self.name)
            .field("token", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

impl Pkcs11TokenBackend {
    /// Open a session against the token named by `config`.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError::Configuration`] if the module cannot be found
    /// or loaded, or more than one token fits the configuration;
    /// [`BackendError::OperationNotPermitted`] if the module's digest is not
    /// the one the configuration pins; [`BackendError::TokenNotPresent`] if
    /// no token fits; and the mapped token error if the session cannot be
    /// opened.
    pub fn try_new(name: &str, config: &Pkcs11Config) -> Result<Self, BackendError> {
        // From here an early return gives the module back.
        let module = Module::open(&config.module, config.module_digest.as_ref(), name)?;

        let (slot, info) = find_slot(
            &module.context,
            config.token_label.as_deref(),
            config.token_serial.as_deref(),
        )?;
        let token = token_info(&info);
        let hardware_slot = module
            .context
            .get_slot_info(slot)
            .map_err(|e| backend_error("slot info", &e))?
            .hardware_slot();
        // A write-protected token refuses a read-write session, and can
        // still sign and report.
        let session = if token.flags.contains(Pkcs11TokenFlags::WRITE_PROTECTED) {
            module.context.open_ro_session(slot)
        } else {
            module.context.open_rw_session(slot)
        }
        .map_err(|e| backend_error("open session", &e))?;

        Ok(Self {
            name: name.to_string(),
            slot,
            session: Mutex::new(session),
            mechanisms: OnceLock::new(),
            padded_wrap_checked: OnceLock::new(),
            fingerprint: fingerprint(&token, hardware_slot, &module.digest),
            module,
        })
    }

    /// Lock the session; see [`rite_sdk::lock_device`].
    pub(crate) fn session(&self) -> Result<MutexGuard<'_, Session>, BackendError> {
        rite_sdk::lock_device(&self.session)
    }

    /// Another session on the token, closed when dropped. Read-only, which a
    /// write-protected token takes too.
    pub(crate) fn open_session(&self) -> Result<Session, cryptoki::error::Error> {
        self.module.context.open_ro_session(self.slot)
    }

    /// The mechanisms the token offers.
    pub(crate) fn mechanism_types(&self) -> Result<&[MechanismType], BackendError> {
        if let Some(offered) = self.mechanisms.get() {
            return Ok(offered);
        }
        let offered = self
            .module
            .context
            .get_mechanism_list(self.slot)
            .map_err(|e| backend_error("list mechanisms", &e))?;
        Ok(self.mechanisms.get_or_init(|| offered))
    }

    /// Run `check` until it has passed once: whether the token's padded key
    /// wrap is RFC 5649. A failure is not kept, since a login can cure it.
    pub(crate) fn padded_wrap_checked(
        &self,
        check: impl FnOnce() -> Result<(), BackendError>,
    ) -> Result<(), BackendError> {
        if self.padded_wrap_checked.get().is_none() {
            check()?;
            self.padded_wrap_checked.get_or_init(|| ());
        }
        Ok(())
    }

    /// Refuse an operation whose mechanism the token does not offer, by name:
    /// what a token answers itself is a bare `CKR_MECHANISM_INVALID`.
    /// `purpose` completes "which Rite needs to".
    pub(crate) fn require_mechanism(
        &self,
        mechanism: MechanismType,
        purpose: &str,
    ) -> Result<(), BackendError> {
        if self.mechanism_types()?.contains(&mechanism) {
            return Ok(());
        }
        Err(BackendError::UnsupportedAlgorithm(format!(
            "the token does not offer {mechanism}, which Rite needs to {purpose}"
        )))
    }
}

/// Find the one key object of `class` whose `CKA_LABEL` is `key_id`, and
/// whose `CKA_ID` is `id` when one is given, or `None` when the token holds
/// no such object.
///
/// A `KeyId` on this backend is the label, which is what an operator sees
/// in the vendor's own tooling. A handle would be shorter but is only valid
/// for the life of the session.
///
/// # Errors
///
/// Returns [`BackendError::AmbiguousKey`] when more than one object of
/// `class` carries the label: a token prepared elsewhere can hold two, and
/// using either would be a guess.
pub(crate) fn find_key(
    session: &Session,
    key_id: &KeyId,
    class: KeyClass,
    id: Option<&[u8]>,
) -> Result<Option<ObjectHandle>, BackendError> {
    let mut template = vec![
        Attribute::Label(key_id.as_str().as_bytes().to_vec()),
        Attribute::Class(class.object_class()),
    ];
    if let Some(id) = id {
        template.push(Attribute::Id(id.to_vec()));
    }
    let found = session
        .find_objects(&template)
        .map_err(|e| backend_error("find objects", &e))?;
    match found.as_slice() {
        [] => Ok(None),
        [handle] => Ok(Some(*handle)),
        handles => {
            let ids = handles
                .iter()
                .filter_map(|handle| object_id(session, *handle))
                .map(|id| base16ct::lower::encode_string(&id))
                .collect::<Vec<_>>();
            let ids = if ids.is_empty() {
                String::new()
            } else {
                format!(", with CKA_ID {}", ids.join(", "))
            };
            Err(BackendError::AmbiguousKey(format!(
                "{} {} objects are labelled '{}'{ids}",
                handles.len(),
                class.name(),
                key_id.as_str()
            )))
        }
    }
}

/// What one key object reported: the attributes the token returned, and
/// the usages among them it permits and refuses.
pub(crate) struct ObjectReport {
    pub(crate) attributes: Vec<Attribute>,
    pub(crate) permitted: KeyUsages,
    pub(crate) refused: KeyUsages,
}

/// Read `wanted` and the usage attributes of `class` from `handle`.
pub(crate) fn read_key_attributes(
    session: &Session,
    handle: ObjectHandle,
    class: KeyClass,
    wanted: &[AttributeType],
) -> Result<ObjectReport, BackendError> {
    let query: Vec<AttributeType> = wanted
        .iter()
        .copied()
        .chain(class.usage_attributes().map(|(attribute, _, _)| attribute))
        .chain([AttributeType::KeyType])
        .collect();
    // `get_attributes` leaves out an attribute the token did not return, so
    // what comes back is what the token reported.
    let attributes = session
        .get_attributes(handle, &query)
        .map_err(|e| backend_error("read attributes", &e))?;
    let mut report = ObjectReport {
        attributes: Vec::new(),
        permitted: KeyUsages::empty(),
        refused: KeyUsages::empty(),
    };
    for attribute in &attributes {
        match usage_of(attribute) {
            Some((true, usage)) => report.permitted |= usage,
            Some((false, usage)) => report.refused |= usage,
            None => {}
        }
    }
    if class != KeyClass::Public {
        let kem = attributes
            .iter()
            .any(|attribute| matches!(attribute, Attribute::KeyType(KeyType::ML_KEM)));
        // No other type of key decapsulates, and a token older than PKCS#11
        // 3.2 does not know the attribute.
        match kem.then(|| decapsulates(session, handle)) {
            Some(Some(true)) => report.permitted |= KeyUsages::DECAPSULATE,
            Some(None) => {}
            Some(Some(false)) | None => report.refused |= KeyUsages::DECAPSULATE,
        }
    }
    report.attributes = attributes;
    Ok(report)
}

/// `CKA_DECAPSULATE` of an ML-KEM private key, when the token reports it.
fn decapsulates(session: &Session, handle: ObjectHandle) -> Option<bool> {
    session
        .get_attributes(handle, &[AttributeType::Decapsulate])
        .ok()?
        .into_iter()
        .find_map(|attribute| match attribute {
            Attribute::Decapsulate(set) => Some(set),
            _ => None,
        })
}

/// What the public half of the private key labelled `key_id`, with the
/// `CKA_ID` `id`, reports, or `None` when the token holds no public object
/// for it.
fn public_half_report(
    session: &Session,
    key_id: &KeyId,
    id: Option<&[u8]>,
) -> Result<Option<ObjectReport>, BackendError> {
    let Some(public) = find_key(session, key_id, KeyClass::Public, id)? else {
        return Ok(None);
    };
    read_key_attributes(session, public, KeyClass::Public, &[]).map(Some)
}

/// The public object of the pair whose private key is `private`, labelled
/// `key_id`: the one with the same label and `CKA_ID`.
pub(crate) fn public_object(
    session: &Session,
    key_id: &KeyId,
    private: ObjectHandle,
) -> Result<Option<ObjectHandle>, BackendError> {
    let id = object_id(session, private);
    find_key(session, key_id, KeyClass::Public, id.as_deref())
}

/// The `CKA_ID` of `handle`, when the token holds a non-empty one.
pub(crate) fn object_id(session: &Session, handle: ObjectHandle) -> Option<Vec<u8>> {
    let attributes = session.get_attributes(handle, &[AttributeType::Id]).ok()?;
    attributes
        .into_iter()
        .find_map(|attribute| match attribute {
            Attribute::Id(id) if !id.is_empty() => Some(id),
            _ => None,
        })
}

/// A usage attribute: its type, the usage it grants, and how it is written.
type UsageAttribute = (AttributeType, KeyUsages, fn(bool) -> Attribute);

/// The usage attributes. `CKA_DECAPSULATE` is not among them: only an ML-KEM
/// key has it, on a token of PKCS#11 3.2.
const USAGE_ATTRIBUTES: [UsageAttribute; 7] = [
    (AttributeType::Sign, KeyUsages::SIGN, Attribute::Sign),
    (AttributeType::Verify, KeyUsages::VERIFY, Attribute::Verify),
    (
        AttributeType::Encrypt,
        KeyUsages::ENCRYPT,
        Attribute::Encrypt,
    ),
    (
        AttributeType::Decrypt,
        KeyUsages::DECRYPT,
        Attribute::Decrypt,
    ),
    (AttributeType::Wrap, KeyUsages::WRAP, Attribute::Wrap),
    (AttributeType::Unwrap, KeyUsages::UNWRAP, Attribute::Unwrap),
    (AttributeType::Derive, KeyUsages::DERIVE, Attribute::Derive),
];

/// A usage attribute's value and the usage it grants, or `None` for any
/// other attribute.
pub(crate) fn usage_of(attribute: &Attribute) -> Option<(bool, KeyUsages)> {
    Some(match attribute {
        Attribute::Sign(v) => (*v, KeyUsages::SIGN),
        Attribute::Verify(v) => (*v, KeyUsages::VERIFY),
        Attribute::Encrypt(v) => (*v, KeyUsages::ENCRYPT),
        Attribute::Decrypt(v) => (*v, KeyUsages::DECRYPT),
        Attribute::Wrap(v) => (*v, KeyUsages::WRAP),
        Attribute::Unwrap(v) => (*v, KeyUsages::UNWRAP),
        Attribute::Derive(v) => (*v, KeyUsages::DERIVE),
        _ => return None,
    })
}

/// The classes of key object a label can name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyClass {
    Private,
    Public,
    Secret,
}

impl KeyClass {
    pub(crate) fn object_class(self) -> ObjectClass {
        match self {
            KeyClass::Private => ObjectClass::PRIVATE_KEY,
            KeyClass::Public => ObjectClass::PUBLIC_KEY,
            KeyClass::Secret => ObjectClass::SECRET_KEY,
        }
    }

    /// The name an operator reads in a message.
    fn name(self) -> &'static str {
        match self {
            KeyClass::Private => "private-key",
            KeyClass::Public => "public-key",
            KeyClass::Secret => "secret-key",
        }
    }

    /// The usages PKCS#11 defines on this class.
    ///
    /// A key pair splits them: the private object signs, decrypts, unwraps
    /// and derives, the public object verifies, encrypts and wraps. Asking
    /// an object for an attribute its class does not define fails the whole
    /// query on a strict token.
    pub(crate) fn usages(self) -> KeyUsages {
        match self {
            KeyClass::Private => {
                KeyUsages::SIGN | KeyUsages::DECRYPT | KeyUsages::UNWRAP | KeyUsages::DERIVE
            }
            KeyClass::Public => KeyUsages::VERIFY | KeyUsages::ENCRYPT | KeyUsages::WRAP,
            KeyClass::Secret => KeyUsages::all(),
        }
    }

    /// The attributes that hold [`usages`](Self::usages).
    pub(crate) fn usage_attributes(self) -> impl Iterator<Item = UsageAttribute> {
        USAGE_ATTRIBUTES
            .into_iter()
            .filter(move |(_, usage, _)| self.usages().contains(*usage))
    }
}

impl Backend for Pkcs11TokenBackend {
    fn name(&self) -> &str {
        &self.name
    }

    fn provider(&self) -> &'static str {
        "pkcs11"
    }

    fn wraps_on_device(&self) -> bool {
        true
    }

    fn fingerprint(&self) -> String {
        self.fingerprint.clone()
    }

    backend_capabilities!(
        /// Reports token identity, mechanisms and key attributes.
        as_pkcs11_mut: Pkcs11Backend,
        /// Logs in as the token's user.
        as_login_mut: LoginBackend,
        /// Generates, imports, lists and destroys keys on the token.
        as_keystore_mut: KeyStoreBackend,
        /// Signs with a private key on the token.
        as_sign_mut: SignBackend,
        /// Wraps and unwraps keys, and protects data keys.
        as_transport_mut: KeyTransportBackend,
        /// Decrypts a data key encrypted to an RSA key on the token.
        as_key_decrypt_mut: KeyDecryptBackend,
        /// Agrees a secret with an EC key on the token.
        as_agreement_mut: KeyAgreementBackend,
        /// Recovers a secret encapsulated to an ML-KEM key on the token.
        as_kem_mut: KemBackend,
        /// Draws from the token's random number generator.
        as_random_mut: RandomBackend,
    );
}

impl Pkcs11Backend for Pkcs11TokenBackend {
    fn token_info(&self) -> Result<Pkcs11TokenInfo, BackendError> {
        let info = self
            .module
            .context
            .get_token_info(self.slot)
            .map_err(|e| backend_error("token info", &e))?;
        Ok(token_info(&info))
    }

    fn key_security_attributes(
        &self,
        key_id: &KeyId,
    ) -> Result<KeySecurityAttributes, BackendError> {
        // One guard for the whole read, so the objects it finds are the
        // objects it reads.
        let session = self.session()?;

        let (handle, class) = the_key(&session, key_id)?;
        let key = read_key_attributes(
            &session,
            handle,
            class,
            &[
                AttributeType::AlwaysSensitive,
                AttributeType::NeverExtractable,
                AttributeType::Sensitive,
                AttributeType::Extractable,
                AttributeType::WrapWithTrusted,
                AttributeType::Local,
            ],
        )?;
        let id = object_id(&session, handle);
        let mut record = KeySecurityAttributes {
            always_sensitive: None,
            never_extractable: None,
            sensitive: None,
            extractable: None,
            wrap_with_trusted_only: None,
            local: None,
            object_id: id.as_deref().map(base16ct::lower::encode_string),
            usages: key.permitted,
            refused_usages: key.refused,
        };

        // The public half of a key pair holds the public-key usages. It is
        // the public object under the label with the private key's `CKA_ID`,
        // which tools set on both halves; a public key left under the same
        // label by another generation is not it. With none, several, or one
        // the token will not read, the public usages stay unreported: the
        // private key's own record does not depend on them. A token that is
        // gone is the answer, as everywhere.
        if class == KeyClass::Private {
            match public_half_report(&session, key_id, id.as_deref()) {
                Ok(Some(public)) => {
                    record.usages |= public.permitted;
                    record.refused_usages |= public.refused;
                }
                Err(BackendError::TokenNotPresent) => return Err(BackendError::TokenNotPresent),
                Ok(None) | Err(_) => {}
            }
        }

        for attribute in key.attributes {
            match attribute {
                Attribute::AlwaysSensitive(v) => record.always_sensitive = Some(v),
                Attribute::NeverExtractable(v) => record.never_extractable = Some(v),
                Attribute::Sensitive(v) => record.sensitive = Some(v),
                Attribute::Extractable(v) => record.extractable = Some(v),
                Attribute::WrapWithTrusted(v) => record.wrap_with_trusted_only = Some(v),
                Attribute::Local(v) => record.local = Some(v),
                _ => {}
            }
        }
        Ok(record)
    }

    fn supported_mechanisms(&self) -> Result<Vec<Pkcs11Mechanism>, BackendError> {
        let mechanisms = self
            .module
            .context
            .get_mechanism_list(self.slot)
            .map_err(|e| backend_error("list mechanisms", &e))?;
        Ok(mechanisms.into_iter().map(mechanism_name).collect())
    }
}

impl LoginBackend for Pkcs11TokenBackend {
    fn login_state(&mut self, login: LoginType) -> Result<LoginState, BackendError> {
        login_state(&self.token_info()?, login)
    }

    fn login(
        &mut self,
        login: LoginType,
        presented: Presented<'_>,
    ) -> Result<LoginReport, BackendError> {
        let pin = match presented {
            Presented::Secret(pin) => Some(AuthPin::from(
                std::str::from_utf8(pin)
                    .map_err(|_| BackendError::InvalidData("PIN is not valid UTF-8".to_string()))?
                    .to_string(),
            )),
            // A null PIN sends the token to its own path, a PIN pad or a PED,
            // which only a token that reports one has.
            Presented::OnDevice => {
                let flags = self.token_info()?.flags;
                if !flags.contains(Pkcs11TokenFlags::PROTECTED_AUTHENTICATION_PATH) {
                    return Err(BackendError::UnsupportedOperation(
                        "the token has no PIN pad or other path of its own to ask for the \
                         credential; declare it 'source: entered'"
                            .to_string(),
                    ));
                }
                None
            }
        };
        let user_type = match login {
            LoginType::User => UserType::User,
            LoginType::SecurityOfficer => UserType::So,
        };
        self.session()?
            .login(user_type, pin.as_ref())
            .map_err(|e| login_error(&e))?;
        Ok(LoginReport::default())
    }

    fn logout(&mut self) -> Result<(), BackendError> {
        match self.session()?.logout() {
            // Not logged in is where a logout leads.
            Ok(())
            | Err(cryptoki::error::Error::Pkcs11(cryptoki::error::RvError::UserNotLoggedIn, _)) => {
                Ok(())
            }
            Err(e) => Err(backend_error("logout", &e)),
        }
    }
}

/// What the token's flags say of the PIN of `login`.
///
/// PKCS#11 gives no count of tries. A final try is one, and a low count is
/// all the token says after a wrong entry. Only the user PIN can be missing:
/// the security officer's is set when the token is initialized.
fn login_state(info: &Pkcs11TokenInfo, login: LoginType) -> Result<LoginState, BackendError> {
    let flags = info.flags;
    let [locked, final_try, count_low, to_be_changed] = match login {
        LoginType::User => {
            if !flags.contains(Pkcs11TokenFlags::USER_PIN_INITIALIZED) {
                return Err(BackendError::UserPinNotInitialized);
            }
            [
                Pkcs11TokenFlags::USER_PIN_LOCKED,
                Pkcs11TokenFlags::USER_PIN_FINAL_TRY,
                Pkcs11TokenFlags::USER_PIN_COUNT_LOW,
                Pkcs11TokenFlags::USER_PIN_TO_BE_CHANGED,
            ]
        }
        LoginType::SecurityOfficer => [
            Pkcs11TokenFlags::SO_PIN_LOCKED,
            Pkcs11TokenFlags::SO_PIN_FINAL_TRY,
            Pkcs11TokenFlags::SO_PIN_COUNT_LOW,
            Pkcs11TokenFlags::SO_PIN_TO_BE_CHANGED,
        ],
    };
    if flags.contains(locked) {
        return Err(BackendError::PinBlocked);
    }
    let tries = if flags.contains(final_try) {
        TriesLeft::Exactly(1)
    } else if flags.contains(count_low) {
        TriesLeft::Low
    } else {
        TriesLeft::Unknown
    };
    Ok(LoginState {
        pin_length: info.pin_length,
        tries,
        must_change: flags.contains(to_be_changed),
    })
}

/// Find the slot holding the token labelled `token_label` with the serial
/// `token_serial`, each when given, or the only initialized token when
/// neither is.
///
/// An uninitialized token holds no keys, and a module can present one in a
/// free slot: `SoftHSM` always does. It is never the token a ceremony means.
///
/// A missing token is [`BackendError::TokenNotPresent`] whether it was named
/// or not: inserting it is the remedy either way. Two tokens that both fit
/// are refused, since choosing one would be a guess about which device the
/// ceremony meant.
fn find_slot(
    context: &Pkcs11,
    token_label: Option<&str>,
    token_serial: Option<&str>,
) -> Result<(Slot, TokenInfo), BackendError> {
    let slots = context
        .get_slots_with_token()
        .map_err(|e| backend_error("list slots", &e))?;
    let mut tokens = Vec::with_capacity(slots.len());
    let mut unreadable = 0_usize;
    for slot in slots {
        // A token pulled since the list was made cannot be read. It may be
        // the token sought, or a second one that fits, so it is counted.
        let Ok(info) = context.get_token_info(slot) else {
            unreadable = unreadable.saturating_add(1);
            continue;
        };
        if info.token_initialized() {
            tokens.push((slot, info));
        }
    }

    let matching: Vec<&(Slot, TokenInfo)> = tokens
        .iter()
        .filter(|(_, info)| {
            token_label.is_none_or(|wanted| info.label().trim() == wanted)
                && token_serial.is_none_or(|wanted| info.serial_number().trim() == wanted)
        })
        .collect();
    let wanted: Vec<String> = [
        token_label.map(|label| format!("labelled '{label}'")),
        token_serial.map(|serial| format!("with serial '{serial}'")),
    ]
    .into_iter()
    .flatten()
    .collect();
    match matching.as_slice() {
        [] => Err(BackendError::TokenNotPresent),
        // An unread slot might hold another token that fits, so the one found
        // cannot be shown to be the only one. Reading them all again may.
        [_] if unreadable > 0 => Err(BackendError::HardwareFailure(format!(
            "{unreadable} slot(s) could not be read, so the token found cannot be shown to be \
             the only one that fits"
        ))),
        [found] => Ok((*found).clone()),
        several if wanted.is_empty() => Err(BackendError::Configuration(format!(
            "{} tokens are present ({}); name one with its label or serial",
            several.len(),
            several
                .iter()
                .map(|(_, info)| format!("'{}'", info.label().trim()))
                .collect::<Vec<_>>()
                .join(", ")
        ))),
        several => Err(BackendError::Configuration(format!(
            "{} tokens are {}",
            several.len(),
            wanted.join(" and ")
        ))),
    }
}

/// The fingerprint of a token: its label, serial and firmware, whether its
/// slot claims to be hardware, and the digest of the module that reached it.
///
/// The label and serial are free text, so each is escaped: a label holding
/// `+serial=` cannot pass for another field.
fn fingerprint(token: &Pkcs11TokenInfo, hardware_slot: bool, module: &Sha256Digest) -> String {
    format!(
        "pkcs11-token={}+serial={}+firmware={}+hardware-slot={hardware_slot}+module={module}",
        escape(&token.label),
        escape(&token.serial),
        token.firmware_version
    )
}

/// `value` with `%`, `+` and `=` percent-encoded.
fn escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '%' => escaped.push_str("%25"),
            '+' => escaped.push_str("%2B"),
            '=' => escaped.push_str("%3D"),
            c => escaped.push(c),
        }
    }
    escaped
}

/// The name of `mechanism`: its `CKM_*` name from the specification, or its
/// value in hex for one the specification does not name, such as a vendor's.
fn mechanism_name(mechanism: MechanismType) -> Pkcs11Mechanism {
    let name = mechanism.to_string();
    if name.starts_with("CKM_") {
        Pkcs11Mechanism::new(name)
    } else {
        Pkcs11Mechanism::new(format!("0x{:08x}", *mechanism))
    }
}

/// The token's identity, capability flags, PIN state and PIN lengths.
fn token_info(info: &TokenInfo) -> Pkcs11TokenInfo {
    let mut flags = Pkcs11TokenFlags::empty();
    flags.set(Pkcs11TokenFlags::LOGIN_REQUIRED, info.login_required());
    flags.set(
        Pkcs11TokenFlags::USER_PIN_INITIALIZED,
        info.user_pin_initialized(),
    );
    flags.set(
        Pkcs11TokenFlags::TOKEN_INITIALIZED,
        info.token_initialized(),
    );
    flags.set(Pkcs11TokenFlags::WRITE_PROTECTED, info.write_protected());
    flags.set(
        Pkcs11TokenFlags::USER_PIN_COUNT_LOW,
        info.user_pin_count_low(),
    );
    flags.set(
        Pkcs11TokenFlags::USER_PIN_FINAL_TRY,
        info.user_pin_final_try(),
    );
    flags.set(Pkcs11TokenFlags::USER_PIN_LOCKED, info.user_pin_locked());
    flags.set(
        Pkcs11TokenFlags::USER_PIN_TO_BE_CHANGED,
        info.user_pin_to_be_changed(),
    );
    flags.set(Pkcs11TokenFlags::SO_PIN_COUNT_LOW, info.so_pin_count_low());
    flags.set(Pkcs11TokenFlags::SO_PIN_FINAL_TRY, info.so_pin_final_try());
    flags.set(Pkcs11TokenFlags::SO_PIN_LOCKED, info.so_pin_locked());
    flags.set(
        Pkcs11TokenFlags::SO_PIN_TO_BE_CHANGED,
        info.so_pin_to_be_changed(),
    );
    flags.set(
        Pkcs11TokenFlags::PROTECTED_AUTHENTICATION_PATH,
        info.protected_authentication_path(),
    );

    Pkcs11TokenInfo {
        label: info.label().trim().to_string(),
        manufacturer: info.manufacturer_id().trim().to_string(),
        model: info.model().trim().to_string(),
        serial: info.serial_number().trim().to_string(),
        firmware_version: info.firmware_version().to_string(),
        flags,
        pin_length: PinLengthBounds::new(info.min_pin_length(), info.max_pin_length()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A name from the specification is kept, so it reads the same as the
    /// token vendor's documentation and survives a new release of the
    /// binding.
    #[test]
    fn names_a_mechanism_as_the_specification_does() {
        assert_eq!(mechanism_name(MechanismType::ECDSA).as_str(), "CKM_ECDSA");
    }

    /// A label that spells another field is escaped, so the fingerprint
    /// still reads as one token.
    #[test]
    fn a_label_cannot_pass_for_another_field() {
        let token = Pkcs11TokenInfo {
            label: "ca+serial=X".to_string(),
            manufacturer: String::new(),
            model: String::new(),
            serial: "6a3f".to_string(),
            firmware_version: "2.7".to_string(),
            flags: Pkcs11TokenFlags::empty(),
            pin_length: None,
        };
        let module = Sha256Digest::of(b"module");
        assert_eq!(
            fingerprint(&token, false, &module),
            format!(
                "pkcs11-token=ca%2Bserial%3DX+serial=6a3f+firmware=2.7+hardware-slot=false\
                 +module={module}"
            )
        );
        assert_eq!(escape("100%"), "100%25");
    }

    fn token_with(flags: Pkcs11TokenFlags) -> Pkcs11TokenInfo {
        Pkcs11TokenInfo {
            label: "ca".to_string(),
            manufacturer: String::new(),
            model: String::new(),
            serial: "6a3f".to_string(),
            firmware_version: "2.7".to_string(),
            flags: flags | Pkcs11TokenFlags::USER_PIN_INITIALIZED,
            pin_length: PinLengthBounds::new(4, 255),
        }
    }

    /// PKCS#11 counts no tries: a final try is one, a low count stays low,
    /// and a token that says neither is not read as having many.
    #[test]
    fn the_pin_flags_say_how_many_tries_are_left() {
        let tries =
            |flags| login_state(&token_with(flags), LoginType::User).map(|state| state.tries);
        assert_eq!(
            tries(Pkcs11TokenFlags::empty()).ok(),
            Some(TriesLeft::Unknown)
        );
        assert_eq!(
            tries(Pkcs11TokenFlags::USER_PIN_COUNT_LOW).ok(),
            Some(TriesLeft::Low)
        );
        assert_eq!(
            tries(Pkcs11TokenFlags::USER_PIN_COUNT_LOW | Pkcs11TokenFlags::USER_PIN_FINAL_TRY).ok(),
            Some(TriesLeft::Exactly(1))
        );
        let state = login_state(
            &token_with(Pkcs11TokenFlags::USER_PIN_TO_BE_CHANGED),
            LoginType::User,
        )
        .expect("a PIN to change still logs in");
        assert!(state.must_change);
        assert_eq!(state.pin_length, PinLengthBounds::new(4, 255));
    }

    /// A locked PIN or a token with none is refused before anything is
    /// asked.
    #[test]
    fn a_locked_or_missing_pin_is_refused_before_the_prompt() {
        assert!(matches!(
            login_state(
                &token_with(Pkcs11TokenFlags::USER_PIN_LOCKED),
                LoginType::User
            ),
            Err(BackendError::PinBlocked)
        ));
        let mut token = token_with(Pkcs11TokenFlags::empty());
        token.flags = Pkcs11TokenFlags::TOKEN_INITIALIZED;
        assert!(matches!(
            login_state(&token, LoginType::User),
            Err(BackendError::UserPinNotInitialized)
        ));
    }

    /// The security officer's PIN has flags of its own, and a token with no
    /// user PIN yet still lets the security officer in: setting it is the
    /// officer's job.
    #[test]
    fn the_security_officer_reads_its_own_flags() {
        let so = |flags| login_state(&token_with(flags), LoginType::SecurityOfficer);
        assert_eq!(
            so(Pkcs11TokenFlags::USER_PIN_FINAL_TRY)
                .map(|state| state.tries)
                .ok(),
            Some(TriesLeft::Unknown)
        );
        assert_eq!(
            so(Pkcs11TokenFlags::SO_PIN_FINAL_TRY)
                .map(|state| state.tries)
                .ok(),
            Some(TriesLeft::Exactly(1))
        );
        assert!(matches!(
            so(Pkcs11TokenFlags::SO_PIN_LOCKED),
            Err(BackendError::PinBlocked)
        ));
        assert!(so(Pkcs11TokenFlags::USER_PIN_LOCKED).is_ok());
        assert!(so(Pkcs11TokenFlags::SO_PIN_TO_BE_CHANGED).is_ok_and(|state| state.must_change));
        let mut token = token_with(Pkcs11TokenFlags::empty());
        token.flags = Pkcs11TokenFlags::TOKEN_INITIALIZED;
        assert!(login_state(&token, LoginType::SecurityOfficer).is_ok());
    }

    /// A vendor mechanism has no name to give, and its value identifies it.
    #[test]
    fn names_a_vendor_mechanism_by_its_value() {
        let vendor = MechanismType::new_vendor_defined(0x8000_0001).expect("a vendor value");
        assert_eq!(mechanism_name(vendor).as_str(), "0x80000001");
    }
}
