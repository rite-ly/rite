//! What a PKCS#11 return value means to a ceremony.
//!
//! The runner decides from a [`BackendError`] whether a step may be retried,
//! and whether it asks for a PIN, so each return value is placed by what
//! the operator can do about it rather than reported as a hardware failure.

use cryptoki::error::{Error, RvError};
use rite_sdk::BackendError;

/// The [`BackendError`] for `error`, raised by `operation`.
///
/// `operation` names the call for the variants that carry a message, such as
/// `"sign"` or `"read attributes"`.
pub(crate) fn backend_error(operation: &str, error: &Error) -> BackendError {
    let Error::Pkcs11(rv, _) = error else {
        // A conversion inside the binding, not an answer from the token:
        // retrying the step gives the same result.
        return BackendError::Other(format!("{operation}: {error}"));
    };
    let detail = || format!("{operation}: {rv}");
    match rv {
        // A PIN of the wrong length or characters is refused without being
        // checked, so no try was spent; either way the operator enters it
        // again.
        RvError::PinIncorrect | RvError::PinLenRange | RvError::PinInvalid => {
            BackendError::PinFailed(None)
        }
        RvError::PinLocked => BackendError::PinBlocked,
        RvError::PinExpired => BackendError::OperationNotPermitted(format!(
            "{operation}: the user PIN has expired and must be changed with the token vendor's \
             tools"
        )),
        RvError::UserPinNotInitialized => BackendError::UserPinNotInitialized,
        RvError::UserNotLoggedIn => BackendError::PinRequired,
        RvError::UserAlreadyLoggedIn => BackendError::AlreadyLoggedIn,
        // A security officer session is open, and the user cannot log in
        // until it ends.
        RvError::UserAnotherAlreadyLoggedIn => BackendError::OperationNotPermitted(format!(
            "{operation}: another user type is logged in to the token"
        )),

        // The token or its session is gone, and reopening it is the remedy.
        // Until the runtime can reopen a backend, a retry meets the same
        // closed session; the variant is the one reopening will act on.
        RvError::DeviceRemoved
        | RvError::TokenNotPresent
        | RvError::SessionHandleInvalid
        | RvError::SessionClosed => BackendError::TokenNotPresent,

        RvError::KeyHandleInvalid | RvError::ObjectHandleInvalid => {
            BackendError::ObjectNotFound(detail())
        }
        RvError::DeviceMemory => BackendError::CapacityExceeded,
        RvError::AttributeReadOnly => BackendError::AttributeReadOnly(detail()),

        // The token will not do this with this key or template, however
        // often it is asked: a FIPS token refusing an extractable key, a key
        // without the usage, a read-only token.
        RvError::TemplateIncomplete
        | RvError::TemplateInconsistent
        | RvError::AttributeTypeInvalid
        | RvError::AttributeValueInvalid
        | RvError::KeyFunctionNotPermitted
        | RvError::KeyTypeInconsistent
        | RvError::KeyUnextractable
        | RvError::KeyNotWrappable
        | RvError::ActionProhibited
        | RvError::TokenWriteProtected
        | RvError::SessionReadOnly => BackendError::OperationNotPermitted(detail()),

        RvError::MechanismInvalid
        | RvError::MechanismParamInvalid
        | RvError::CurveNotSupported
        | RvError::KeySizeRange => BackendError::UnsupportedAlgorithm(detail()),
        RvError::FunctionNotSupported => BackendError::UnsupportedOperation(detail()),
        RvError::DataInvalid | RvError::DataLenRange => BackendError::InvalidData(detail()),
        // A user type this backend never sends.
        RvError::UserTypeInvalid | RvError::UserTooManyTypes => BackendError::Other(detail()),

        // `RvError` is the binding's type, with a variant for every return
        // value in the specification. The rest are device faults or states
        // this backend does not create; retrying is the operator's call.
        _ => BackendError::HardwareFailure(detail()),
    }
}

/// The [`BackendError`] for `error`, raised by `C_Login`.
///
/// Rite sends only `CKU_SO` and `CKU_USER`, which every token has, so
/// `CKR_USER_TYPE_INVALID` in answer is a refused credential: a module may
/// report a wrong passphrase so. It is a failed login, entered again.
///
/// `CKR_FUNCTION_CANCELED` is a person cancelling the entry on the token's
/// own path, a PIN pad or a PED.
pub(crate) fn login_error(error: &Error) -> BackendError {
    match error {
        Error::Pkcs11(RvError::UserTypeInvalid, _) => BackendError::PinFailed(None),
        Error::Pkcs11(RvError::FunctionCanceled, _) => BackendError::LoginCancelled,
        other => backend_error("login", other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptoki::context::Function;
    use rite_sdk::Retriability;

    fn from(rv: RvError) -> BackendError {
        backend_error("test", &Error::Pkcs11(rv, Function::Login))
    }

    /// The PKCS#11 answer to a second login is not a check of the PIN, so
    /// it must never read as success, and a retry cannot change it.
    #[test]
    fn a_second_login_is_not_a_verified_pin() {
        let error = from(RvError::UserAlreadyLoggedIn);
        assert!(matches!(error, BackendError::AlreadyLoggedIn), "{error:?}");
        assert_eq!(error.retriability(), Retriability::Fatal);
    }

    /// A module may answer a wrong passphrase with `CKR_USER_TYPE_INVALID`
    /// at login, which is then entered again; elsewhere the code is not a
    /// login's and stays fatal.
    #[test]
    fn an_invalid_user_type_at_login_is_a_wrong_pin() {
        let error = login_error(&Error::Pkcs11(RvError::UserTypeInvalid, Function::Login));
        assert!(matches!(error, BackendError::PinFailed(None)), "{error:?}");
        assert_eq!(error.retriability(), Retriability::Transient);
        let error = login_error(&Error::Pkcs11(RvError::PinIncorrect, Function::Login));
        assert!(matches!(error, BackendError::PinFailed(None)), "{error:?}");
        assert!(matches!(
            from(RvError::UserTypeInvalid),
            BackendError::Other(_)
        ));
    }

    /// A login cancelled on the token's PIN pad is not a hardware failure,
    /// and may be tried again.
    #[test]
    fn a_login_cancelled_on_the_device_is_retried() {
        let error = login_error(&Error::Pkcs11(RvError::FunctionCanceled, Function::Login));
        assert!(matches!(error, BackendError::LoginCancelled), "{error:?}");
        assert_eq!(error.retriability(), Retriability::Transient);
    }

    /// A wrong PIN may be entered again, including one the token refused for
    /// its length; a locked or expired one may not. PKCS#11 gives no count,
    /// and none is invented.
    #[test]
    fn a_wrong_pin_is_retried_and_a_locked_one_is_not() {
        for rv in [
            RvError::PinIncorrect,
            RvError::PinLenRange,
            RvError::PinInvalid,
        ] {
            let error = from(rv);
            assert!(matches!(error, BackendError::PinFailed(None)), "{rv:?}");
            assert_eq!(error.retriability(), Retriability::Transient, "{rv:?}");
        }
        for rv in [RvError::PinLocked, RvError::PinExpired] {
            assert_eq!(from(rv).retriability(), Retriability::Fatal, "{rv:?}");
        }
    }

    /// An operation before the login asks for the PIN, which is how the
    /// runner knows to point at the authentication step.
    #[test]
    fn an_operation_without_a_login_asks_for_the_pin() {
        assert!(matches!(
            from(RvError::UserNotLoggedIn),
            BackendError::PinRequired
        ));
    }

    /// Every way a token or its session disappears is the one variant the
    /// reconnect path reopens on.
    #[test]
    fn a_vanished_token_or_session_is_token_not_present() {
        for rv in [
            RvError::DeviceRemoved,
            RvError::TokenNotPresent,
            RvError::SessionHandleInvalid,
            RvError::SessionClosed,
        ] {
            assert!(matches!(from(rv), BackendError::TokenNotPresent), "{rv:?}");
        }
    }

    /// A template the token refuses stays refused, so the step stops rather
    /// than offering a retry.
    #[test]
    fn a_refused_template_is_fatal() {
        for rv in [
            RvError::TemplateInconsistent,
            RvError::AttributeValueInvalid,
            RvError::KeyFunctionNotPermitted,
            RvError::TokenWriteProtected,
        ] {
            let error = from(rv);
            assert!(
                matches!(error, BackendError::OperationNotPermitted(_)),
                "{rv:?}: {error:?}"
            );
            assert_eq!(error.retriability(), Retriability::Fatal, "{rv:?}");
        }
    }

    /// A message names the operation, so the operator knows which call the
    /// token refused.
    #[test]
    fn a_message_names_the_operation() {
        let error = backend_error(
            "sign",
            &Error::Pkcs11(RvError::MechanismInvalid, Function::SignInit),
        );
        assert!(error.to_string().contains("sign: "), "{error}");
    }
}
