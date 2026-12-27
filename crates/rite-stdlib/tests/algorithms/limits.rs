//! Where a token differs from the rows.
//!
//! A row states what Rite does on the `openssl` backend. A token does what the
//! row says too, unless a limit in its family's `tokens.rs` says how the case
//! is refused there. A limit is tested as strictly as a row: a token that
//! starts to do what a limit rules out fails the case.

use crate::outcome::{Refusal, Stage, Why};
use crate::target::{TARGETS, Target, Token};

/// How `SoftHSM`, which knows no ML-DSA or ML-KEM, refuses to unwrap one.
pub const UNKNOWN_KEY_TYPE: &str = "unwrap: An invalid value was specified";
pub const NO_ML_DSA: &str = "does not offer CKM_ML_DSA_KEY_PAIR_GEN";
pub const NO_ML_KEM: &str = "does not offer CKM_ML_KEM_KEY_PAIR_GEN";

/// How a `NetHSM` refuses `import_key`. It takes no AES key, so none can carry
/// a private key onto it either.
pub const NO_IMPORT: &str = "import the key: An invalid value was specified";

/// How a step refuses a key pair as a public key. A private key arrives on a
/// token by an unwrap, which gives a public half for RSA only.
pub const NOT_EXPORTED: &str = "is held by a backend that does not export it";

/// Cases that some tokens refuse, and how.
pub struct Limit<C> {
    pub tokens: &'static [Token],
    pub applies: fn(&C) -> bool,
    pub refusal: (Why, Refusal),
}

pub const fn limit<C>(
    tokens: &'static [Token],
    applies: fn(&C) -> bool,
    (why, at, says): (Why, Stage, &'static str),
) -> Limit<C> {
    Limit {
        tokens,
        applies,
        refusal: (why, Refusal { at, says }),
    }
}

/// How `target` refuses `case`, if a limit says it does. The first that
/// applies is the one the ceremony meets, so a table lists its limits in the
/// order a case can meet them.
pub fn refusal<C>(limits: &[Limit<C>], target: &Target, case: &C) -> Option<(Why, Refusal)> {
    let token = target.token?;
    first(limits, token, case).map(|(_, limit)| limit.refusal)
}

/// What `target` does with `case`: what its `row` expects, or the refusal of a
/// limit, as the outcome `fails` makes of it.
pub fn expected<C, E>(
    limits: &[Limit<C>],
    target: &Target,
    case: &C,
    row: E,
    fails: fn(Why, Refusal) -> E,
) -> E {
    refusal(limits, target, case).map_or(row, |(why, refusal)| fails(why, refusal))
}

fn first<'l, C>(limits: &'l [Limit<C>], token: Token, case: &C) -> Option<(usize, &'l Limit<C>)> {
    limits
        .iter()
        .enumerate()
        .find(|(_, limit)| limit.tokens.contains(&token) && (limit.applies)(case))
}

/// The limits of `table` that no case meets on a token they name: a row that
/// went away, or a limit behind another.
pub fn never_met<C>(table: &str, limits: &[Limit<C>], cases: &[C]) -> Vec<String> {
    let mut unmet = Vec::new();
    for token in TARGETS.iter().filter_map(|target| target.token) {
        let met: Vec<usize> = cases
            .iter()
            .filter_map(|case| first(limits, token, case).map(|(index, _)| index))
            .collect();
        for (index, limit) in limits.iter().enumerate() {
            if limit.tokens.contains(&token) && !met.contains(&index) {
                let says = limit.refusal.1.says;
                unmet.push(format!("{table} on {token:?}: \"{says}\""));
            }
        }
    }
    unmet
}
