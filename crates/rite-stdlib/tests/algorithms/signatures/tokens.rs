//! Where a token differs from the signature rows.

use super::model::{SignCase, Verify};
use crate::limits::{Limit, NO_IMPORT, NO_ML_DSA, NOT_EXPORTED, UNKNOWN_KEY_TYPE, limit};
use crate::outcome::{Stage, Why};
use crate::session::{Source, Via};
use crate::shape::Shape;
use crate::target::Token::{BouncyHsm, NetHsm, SoftHsm};
use Stage::{Check, Generate, Import, Step};
use Why::Unsupported;

/// What `sign_data` refuses.
#[rustfmt::skip]
pub const SIGNS: &[Limit<SignCase>] = &[
    limit(&[SoftHsm], |c| c.source == Source::Imported && c.key.is_post_quantum(), (Unsupported, Import, UNKNOWN_KEY_TYPE)),
    limit(&[NetHsm], |c| c.source == Source::Imported && c.key.is_supported(), (Unsupported, Import, NO_IMPORT)),
    limit(&[SoftHsm, NetHsm], |c| c.source == Source::Generated && c.key.is_ml_dsa(), (Unsupported, Generate, NO_ML_DSA)),
];

/// What `verify_signature` refuses of the signatures a token made, given the
/// key that signed.
#[rustfmt::skip]
pub const VERIFY_BACK: &[Limit<SignCase>] = &[
    limit(&[SoftHsm, BouncyHsm], |c| c.source == Source::Imported && c.key.is_known_by_label(), (Unsupported, Step, NOT_EXPORTED)),
];

/// A signature from elsewhere, as one test verifies it.
pub struct Verifying {
    pub via: Via,
    pub shape: Shape,
    /// What the row expects.
    pub expect: Verify,
}

/// What `verify_signature` refuses of the signatures made elsewhere.
#[rustfmt::skip]
pub const VERIFIES: &[Limit<Verifying>] = &[
    limit(&[NetHsm], |v| v.shape == Shape::Keypair, (Unsupported, Import, NO_IMPORT)),
    limit(&[SoftHsm, BouncyHsm, NetHsm], |v| v.via == Via::Backend && v.expect.runs(), (Unsupported, Check, "provider 'pkcs11' cannot verify signatures")),
    limit(&[SoftHsm, BouncyHsm], |v| v.shape == Shape::Keypair, (Unsupported, Step, NOT_EXPORTED)),
];
