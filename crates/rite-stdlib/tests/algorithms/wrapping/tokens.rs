//! Where a token differs from the wrapping rows.

use rite_sdk::WrapScheme;

use super::model::{Fixture, Path, Payload, Read, WriteCase, WriteStep};
use crate::keys::TestKey;
use crate::limits::{
    Limit, NO_IMPORT, NO_ML_DSA, NO_ML_KEM, NOT_EXPORTED, UNKNOWN_KEY_TYPE, limit,
};
use crate::outcome::{Stage, Why};
use crate::session::Source;
use crate::shape::Shape;
use crate::target::Token::{BouncyHsm, NetHsm, SoftHsm};
use Stage::{Check, Generate, Import, Step};
use Why::{Refused, Unsupported};

/// A private key arrives on a token by an unwrap, which gives no public half
/// for these types. A container names its recipient by that half.
const NO_PUBLIC_HALF: &str = "a key with no public half";

/// `SoftHSM` runs RSA-OAEP with SHA-1 only.
const SHA1_ONLY: &str = "the token refuses these mechanism parameters";

/// What each write step refuses.
#[rustfmt::skip]
pub const WRITES: &[Limit<WriteCase>] = &[
    limit(&[SoftHsm], |c| c.path == HELD && c.key.is_post_quantum(), (Unsupported, Import, UNKNOWN_KEY_TYPE)),
    limit(&[NetHsm], |c| holds_imported(c.path) && c.key.is_supported(), (Unsupported, Import, NO_IMPORT)),
    limit(&[NetHsm], |c| c.path == GENERATED && c.key.is_symmetric(), (Unsupported, Generate, "generate a key: The requested function could not be performed")),
    limit(&[SoftHsm, NetHsm], |c| c.path == GENERATED && c.key.is_ml_dsa(), (Unsupported, Generate, NO_ML_DSA)),
    limit(&[SoftHsm, NetHsm], |c| c.path == GENERATED && c.key.is_ml_kem(), (Unsupported, Generate, NO_ML_KEM)),
    // The key to wrap is imported after the one that wraps it.
    limit(&[NetHsm], |c| c.step == WriteStep::WrapKey && !holds_imported(c.path), (Unsupported, Import, NO_IMPORT)),
    // A container is written around the key in the clear.
    limit(&[SoftHsm, BouncyHsm], |c| c.step == WriteStep::WrapKey && c.scheme.is_none() && c.expect.default.runs(), (Refused, Check, "a container Rite would need the key in the clear to write")),
    // The raw mechanisms.
    limit(&[SoftHsm, BouncyHsm], |c| (is_aes_kw(c) || is(c, WrapScheme::RsaOaepSha256)) && c.payload != Payload::Aes256, (Refused, Check, "wraps only AES keys with it")),
    limit(&[BouncyHsm], is_aes_kw, (Unsupported, Step, "does not offer CKM_AES_KEY_WRAP,")),
    limit(&[SoftHsm], |c| is_aes_kw(c) && c.key == TestKey::Aes128 && c.scheme == Some("AES-256-KW"), (Refused, Step, "AES-256-KW runs under AES-256")),
    limit(&[SoftHsm], |c| is(c, WrapScheme::RsaOaepSha256) || is(c, WrapScheme::RsaAesKeyWrapSha256), (Unsupported, Step, SHA1_ONLY)),
    // encrypt_data.
    limit(&[BouncyHsm], |c| c.step == WriteStep::EncryptData && c.key == TestKey::Aes256, (Unsupported, Step, "does not offer CKM_AES_KEY_WRAP,")),
    limit(&[SoftHsm, BouncyHsm], |c| c.step == WriteStep::EncryptData && c.path == Path::Recipient(Shape::Keypair), (Unsupported, Step, NOT_EXPORTED)),
];

/// What a token wrote or was sent, and does not open.
#[rustfmt::skip]
pub const READ_BACK: &[Limit<WriteCase>] = &[
    limit(&[NetHsm], |c| c.path != Path::GeneratedRecipient, (Unsupported, Import, NO_IMPORT)),
    limit(&[NetHsm], |c| !c.key.is_rsa(), (Unsupported, Step, "does not offer CKM_ECDH1_DERIVE")),
    limit(&[SoftHsm], |c| c.step == WriteStep::WrapKey && c.payload == Payload::Aes256, (Unsupported, Step, "the token does not report the length of this AES key")),
    limit(&[SoftHsm], |c| c.step == WriteStep::EncryptData && c.key.is_rsa(), (Unsupported, Step, SHA1_ONLY)),
    limit(&[SoftHsm, BouncyHsm], |c| c.step == WriteStep::EncryptData && !c.path.is_generated() && c.key.is_known_by_label(), (Unsupported, Step, NO_PUBLIC_HALF)),
];

/// What `unwrap_key` refuses of the containers written elsewhere.
#[rustfmt::skip]
pub const UNWRAPS: &[Limit<Fixture>] = &[
    limit(&[NetHsm], |f| f.unwrap_key.default.runs() || f.opened_with == TestKey::Aes128, (Unsupported, Import, NO_IMPORT)),
    limit(&[SoftHsm], |f| f.opened_with.is_post_quantum(), (Unsupported, Import, UNKNOWN_KEY_TYPE)),
    limit(&[SoftHsm, BouncyHsm], |f| f.unwrap_key.default.runs(), (Refused, Check, "does not open the CMS container it is")),
];

/// What `decrypt_data` refuses of them.
#[rustfmt::skip]
pub const DECRYPTS: &[Limit<Fixture>] = &[
    limit(&[NetHsm], |f| f.decrypt_data.default.runs(), (Unsupported, Import, NO_IMPORT)),
    limit(&[SoftHsm], |f| f.opened_with.is_post_quantum(), (Unsupported, Import, UNKNOWN_KEY_TYPE)),
    limit(&[SoftHsm], |f| opens(f) && f.opened_with.is_rsa(), (Unsupported, Step, SHA1_ONLY)),
    limit(&[BouncyHsm], |f| opens(f) && f.opened_with.is_symmetric(), (Unsupported, Step, "does not offer CKM_AES_KEY_WRAP,")),
    limit(&[SoftHsm, BouncyHsm], |f| opens(f) && f.opened_with.is_known_by_label(), (Unsupported, Step, NO_PUBLIC_HALF)),
    // Refused on `openssl` too, later: once the recipient is compared with the
    // key, or the key is used.
    limit(&[SoftHsm, BouncyHsm], |f| f.name == "kari-p-256-compressed-recipient", (Unsupported, Step, NO_PUBLIC_HALF)),
    limit(&[BouncyHsm], |f| f.name == "kemri-ml-kem-768", (Unsupported, Step, NO_PUBLIC_HALF)),
];

const HELD: Path = Path::Held(Source::Imported);
const GENERATED: Path = Path::Held(Source::Generated);

/// Whether the step's key is one the case imported.
fn holds_imported(path: Path) -> bool {
    path == HELD || path == Path::Recipient(Shape::Keypair)
}

fn is(case: &WriteCase, scheme: WrapScheme) -> bool {
    case.scheme.and_then(|name| name.parse().ok()) == Some(scheme)
}

fn is_aes_kw(case: &WriteCase) -> bool {
    is(case, WrapScheme::Aes128Kw) || is(case, WrapScheme::Aes256Kw)
}

fn opens(fixture: &Fixture) -> bool {
    matches!(fixture.decrypt_data.default, Read::Opens)
}
