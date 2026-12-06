//! What the plan fixes of each artifact's size before the run.
//!
//! A size travels along `reads:`: a phrase typed as 24 words is 32 bytes, its
//! shares 35, and the secret they combine into 32 again. Where a step fixes
//! it, a `reveal` is sized from it: a `length:` given is compared with it, and
//! one left out is filled in, so the sheet `rite script` prints and the check
//! the run makes both have it. A material, an opened container and anything
//! an expression decides break the chain; there the author's `length:` is the
//! only source.

use std::collections::{HashMap, HashSet};

use rite_model::expression::{ExprValue, Literal};
use rite_model::{
    ActionType, ArtifactId, ArtifactKind, ArtifactRef, Format, RevealFormat, SharingScheme, Step,
    StepId, bip39,
};
use rite_sdk::KeyAlgorithm;

/// A refusal of one step, by its place in the plan.
pub(crate) struct SizeError {
    /// The step.
    pub(crate) step: StepId,
    /// Its action.
    pub(crate) action: ActionType,
    /// Why, completing "Step 'x' (action): ...".
    pub(crate) message: String,
}

/// The bytes an artifact is known to hold, and the step that fixed them.
#[derive(Clone)]
struct Size {
    bytes: u64,
    from: StepId,
}

/// Follow sizes through `plan` in order, checking each `reveal`'s `length:`
/// against what is known and filling it in where it is left out, and each
/// `combine_shares`' shares against each other.
pub(crate) fn check_sizes(plan: &mut [Step]) -> Vec<SizeError> {
    let header = header_len();
    let mut sizes: HashMap<ArtifactId, Size> = HashMap::new();
    let mut shares: HashSet<ArtifactId> = HashSet::new();
    let mut errors = Vec::new();

    for step in plan.iter_mut() {
        let (id, action) = (step.id.clone(), step.action);
        let mut refuse = |message: String| {
            errors.push(SizeError {
                step: id.clone(),
                action,
                message,
            });
        };
        let made = match step.action {
            ActionType::Reveal => {
                if let Some(message) = reveal(step, &mut sizes, &shares) {
                    refuse(message);
                }
                None
            }
            ActionType::EnterSecret | ActionType::EnterValue => entered(step),
            // A length no share has is refused by the schema.
            ActionType::EnterShare => literal_length(step).filter(|&n| n > header),
            ActionType::GenerateKey | ActionType::ImportKey | ActionType::UnwrapKey => step
                .with
                .get("algorithm")
                .and_then(ExprValue::as_literal_string)
                .and_then(|name| name.parse::<KeyAlgorithm>().ok())
                .and_then(KeyAlgorithm::key_bytes)
                .and_then(|n| u64::try_from(n).ok()),
            ActionType::SplitSecret => ["secret", "key"]
                .into_iter()
                .find_map(|input| size_of(input_ref(step, input)?, &sizes))
                .map(|size| size.bytes.saturating_add(header)),
            ActionType::CombineShares => match combined(step, &sizes) {
                Ok(size) => size.map(|bytes| bytes.saturating_sub(header)),
                Err(message) => {
                    refuse(message);
                    None
                }
            },
            _ => None,
        };
        // A later step may create an ID again: what was known of the
        // earlier artifact does not carry over.
        if let Some(created) = &step.creates {
            if step
                .action
                .spec()
                .creates
                .iter()
                .any(|kind| matches!(kind, ArtifactKind::Shares | ArtifactKind::Share))
            {
                shares.insert(created.clone());
            } else {
                shares.remove(created);
            }
            match made {
                Some(bytes) => {
                    sizes.insert(
                        created.clone(),
                        Size {
                            bytes,
                            from: step.id.clone(),
                        },
                    );
                }
                None => {
                    sizes.remove(created);
                }
            }
        }
    }
    errors
}

/// A share's header, in bytes.
fn header_len() -> u64 {
    u64::try_from(SharingScheme::RiteSssV1.header_len()).unwrap_or(u64::MAX)
}

/// The size a reference reads: the artifact's, or one share's of a set, every
/// share being the size of the set's. Another property has a size of its own,
/// not followed.
fn size_of<'a>(reference: &ArtifactRef, sizes: &'a HashMap<ArtifactId, Size>) -> Option<&'a Size> {
    let ArtifactRef::Produced { id, property } = reference else {
        return None;
    };
    match property.as_deref() {
        None => sizes.get(id),
        Some(property) if rite_model::share_index(property).is_some() => sizes.get(id),
        Some(_) => None,
    }
}

/// The one reference a step reads under `input`.
fn input_ref<'s>(step: &'s Step, input: &str) -> Option<&'s ArtifactRef> {
    step.reads_resolved.as_ref()?.get(input)
}

/// A step's `length:`, when it is written as a number.
fn literal_length(step: &Step) -> Option<u64> {
    step.with
        .get("length")?
        .as_literal_integer()
        .and_then(|n| u64::try_from(n).ok())
}

/// The bytes a value typed in holds, when its format and `length:` fix them:
/// an encoding, or digits and letters, one byte each. Text in general is
/// characters, which UTF-8 does not fix the bytes of.
fn entered(step: &Step) -> Option<u64> {
    let length = literal_length(step)?;
    let format = match step.with.get("format") {
        None => Format::Text,
        Some(value) => value.as_literal_string()?.parse::<Format>().ok()?,
    };
    if let Some(rows) = format.rows() {
        u64::try_from(rows.bytes_for(usize::try_from(length).ok()?)).ok()
    } else if format.is_encoding() || matches!(format, Format::Digits | Format::Alphanumeric) {
        Some(length)
    } else {
        None
    }
}

/// "'length' is 3; a share is its secret plus 3 header bytes, ...".
fn too_short(length: u64) -> String {
    let header = header_len();
    format!(
        "'length' is {length}; a share is its secret plus {header} header bytes, so it is \
         longer than {header}"
    )
}

/// What a `reveal` says of its value that cannot hold, or `None`. A value
/// whose size is known gets its `length:`, in the format's unit, when the
/// step leaves it out; a `length:` given for a value of unknown size is the
/// size from here on, for the steps after.
fn reveal(
    step: &mut Step,
    sizes: &mut HashMap<ArtifactId, Size>,
    shares: &HashSet<ArtifactId>,
) -> Option<String> {
    let reference = input_ref(step, "value")?.clone();
    let value = reference.artifact_id();
    let is_share = shares.contains(&value);
    let given_format = step.with.get("format");
    let format = match given_format {
        None => Some(RevealFormat::Paper32),
        Some(name) => name
            .as_literal_string()
            .and_then(|name| name.parse::<RevealFormat>().ok()),
    };
    let shown = reference.display_name();
    if is_share && let Some(format) = format.filter(|format| format.is_words()) {
        return Some(format!(
            "'{shown}' is a share, written in paper32 or hex; 'format: {format}' is for the \
             secret the shares combine into"
        ));
    }
    let length = literal_length(step);
    if is_share
        && let Some(length) = length
        && length <= header_len()
    {
        return Some(too_short(length));
    }
    let format = format?;
    let known = size_of(&reference, sizes).cloned();
    // No length makes a phrase of a size BIP-39 has no phrase for.
    if let Some(size) = &known
        && format.is_words()
        && !usize::try_from(size.bytes).is_ok_and(bip39::is_entropy_len)
    {
        return Some(format!(
            "'{shown}' is {} bytes, as step '{}' fixes it, and a {format} phrase holds 16 to 32 \
             bytes in steps of 4",
            size.bytes, size.from
        ));
    }
    match (known, length) {
        (Some(size), Some(length)) => {
            let expected = shown_length(format, size.bytes)?;
            (expected != length).then(|| {
                let same = if is_share {
                    "; a share is the same size on every sheet"
                } else {
                    ""
                };
                format!(
                    "'{shown}' is {expected} {} in {format}, as step '{}' fixes it, and this \
                     step says length: {length}{same}",
                    format.unit(),
                    size.from
                )
            })
        }
        (Some(size), None) => {
            let length = shown_length(format, size.bytes)?;
            // A length an expression gives is checked at run time.
            if let ExprValue::Object(with) = &mut step.with
                && !with.contains_key("length")
            {
                with.insert(
                    "length".to_string(),
                    ExprValue::Literal(Literal::Integer(i64::try_from(length).ok()?)),
                );
            }
            None
        }
        (None, Some(length)) => {
            let bytes = u64::try_from(format.bytes_for(usize::try_from(length).ok()?)).ok()?;
            // A property such as a key's check value has a size of its own.
            let whole = matches!(&reference, ArtifactRef::Produced { property, .. }
                if property.as_deref().is_none_or(|p| rite_model::share_index(p).is_some()));
            if whole {
                sizes.insert(
                    value,
                    Size {
                        bytes,
                        from: step.id.clone(),
                    },
                );
            }
            None
        }
        (None, None) => None,
    }
}

/// A value of `bytes` bytes in `format`'s unit.
fn shown_length(format: RevealFormat, bytes: u64) -> Option<u64> {
    u64::try_from(format.length_of(usize::try_from(bytes).ok()?)).ok()
}

/// The size of the shares a `combine_shares` reads, when one of them has a
/// known size; refused when two known sizes differ, since a set's shares are
/// all one size.
fn combined(step: &Step, sizes: &HashMap<ArtifactId, Size>) -> Result<Option<u64>, String> {
    let Some(refs) = step
        .reads_resolved
        .as_ref()
        .and_then(|inputs| inputs.get_many("shares"))
    else {
        return Ok(None);
    };
    let mut first: Option<(&ArtifactRef, &Size)> = None;
    for reference in refs {
        let Some(size) = size_of(reference, sizes) else {
            continue;
        };
        if size.bytes <= header_len() {
            return Err(format!(
                "'{}' is {} bytes, as step '{}' fixes it; a share is its secret plus {} header \
                 bytes, so it is longer than {}",
                reference.display_name(),
                size.bytes,
                size.from,
                header_len(),
                header_len()
            ));
        }
        match first {
            None => first = Some((reference, size)),
            Some((other, known)) if known.bytes != size.bytes => {
                return Err(format!(
                    "'{}' is {} bytes, as step '{}' fixes it, and '{}' is {}, as step '{}' \
                     does; the shares of one secret are all one size",
                    other.display_name(),
                    known.bytes,
                    known.from,
                    reference.display_name(),
                    size.bytes,
                    size.from
                ));
            }
            Some(_) => {}
        }
    }
    Ok(first.map(|(_, size)| size.bytes))
}

#[cfg(test)]
mod tests {
    use crate::resolve;

    /// A ceremony with a mock backend and these steps.
    fn ceremony(steps: &str) -> String {
        ceremony_with("", steps)
    }

    /// A ceremony with a mock backend, the top-level keys `head` and these
    /// steps.
    fn ceremony_with(head: &str, steps: &str) -> String {
        format!(
            r#"
version: "0.3"
name: "Sizes"
roles: {{}}
backends:
  token:
    provider: mock
{head}sections:
  main:
    steps:
{steps}"#
        )
    }

    /// Typing a 24-word phrase and splitting it 2-of-3, then `more`.
    fn split_phrase(more: &str) -> String {
        ceremony(&format!(
            r#"      type:
        action: enter_secret
        with:
          message: "Phrase"
          format: bip39
          length: 24
        creates: phrase
      split:
        action: split_secret
        backend: token
        with:
          threshold: 2
          shares: 3
        reads:
          secret: "${{artifact.phrase}}"
        creates: shares
{more}"#
        ))
    }

    /// The refusals of `yaml`, as messages.
    fn refused(yaml: &str) -> Vec<String> {
        resolve(yaml, None)
            .errors
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// The `length:` the resolved step `id` carries.
    fn length_of(yaml: &str, id: &str) -> Option<i64> {
        let ceremony = resolve(yaml, None).into_result().expect("resolves");
        let step = ceremony
            .execution_plan
            .iter()
            .find(|step| step.id.as_str() == id)
            .expect("step");
        step.with.get("length")?.as_literal_integer()
    }

    /// A phrase's 32 bytes make 35-byte shares, which combine into 32 bytes
    /// again, 24 words: each sheet is sized without a `length:`.
    #[test]
    fn a_reveal_is_sized_from_the_steps_before_it() {
        let yaml = split_phrase(
            r#"      show_share:
        action: reveal
        with:
          message: "Share"
        reads:
          value: "${artifact.shares.share_1}"
      combine:
        action: combine_shares
        reads:
          shares:
            - "${artifact.shares.share_1}"
            - "${artifact.shares.share_2}"
        creates: recovered
      show_phrase:
        action: reveal
        with:
          message: "Phrase"
          format: bip39
        reads:
          value: "${artifact.recovered}"
"#,
        );
        assert_eq!(length_of(&yaml, "show_share"), Some(35));
        assert_eq!(length_of(&yaml, "show_phrase"), Some(24));
    }

    /// A `length:` given is compared with the size the plan fixes.
    #[test]
    fn a_length_other_than_the_known_size_is_refused() {
        let yaml = split_phrase(
            r#"      show_share:
        action: reveal
        with:
          message: "Share"
          length: 32
        reads:
          value: "${artifact.shares.share_1}"
"#,
        );
        assert_eq!(
            refused(&yaml),
            [
                "Step 'show_share': action 'reveal': 'shares.share_1' is 35 \
                 bytes in paper32, as step 'split' fixes it, and this step says length: 32; a \
                 share is the same size on every sheet"
            ]
        );
    }

    /// A split key's shares are its bytes and the header; a value shown as a
    /// phrase must be a size a phrase holds.
    #[test]
    fn a_key_s_size_follows_its_algorithm() {
        let yaml = ceremony(
            r#"      make:
        action: generate_key
        backend: token
        with:
          algorithm: AES-128
        creates: key
      split:
        action: split_secret
        backend: token
        with:
          threshold: 2
          shares: 2
        reads:
          key: "${artifact.key}"
        creates: shares
      show:
        action: reveal
        with:
          message: "Share"
          format: hex
        reads:
          value: "${artifact.shares.share_2}"
"#,
        );
        assert_eq!(length_of(&yaml, "show"), Some(19));

        let yaml = ceremony(
            r#"      type:
        action: enter_secret
        with:
          message: "Seed"
          format: hex
          length: 17
        creates: seed
      show:
        action: reveal
        with:
          message: "Seed"
          format: bip39
        reads:
          value: "${artifact.seed}"
"#,
        );
        assert_eq!(
            refused(&yaml),
            ["Step 'show': action 'reveal': 'seed' is 17 bytes, as step \
                 'type' fixes it, and a bip39 phrase holds 16 to 32 bytes in steps of 4"]
        );
    }

    /// Shares typed in at two lengths are not one secret's.
    #[test]
    fn shares_of_two_sizes_are_not_combined() {
        let yaml = ceremony(
            r#"      first:
        action: enter_share
        with:
          message: "First"
          length: 35
        creates: first
      second:
        action: enter_share
        with:
          message: "Second"
          length: 19
        creates: second
      combine:
        action: combine_shares
        reads:
          shares:
            - "${artifact.first}"
            - "${artifact.second}"
        creates: recovered
"#,
        );
        assert_eq!(
            refused(&yaml),
            [
                "Step 'combine': action 'combine_shares': 'first' is 35 bytes, \
                 as step 'first' fixes it, and 'second' is 19, as step 'second' does; the \
                 shares of one secret are all one size"
            ]
        );
    }

    /// Splitting a 32-byte AES key: `split` makes 35-byte shares, then `more`.
    fn split_key(make: &str, more: &str) -> String {
        ceremony(&format!(
            r#"{make}      split:
        action: split_secret
        backend: token
        with:
          threshold: 2
          shares: 2
        reads:
          key: "${{artifact.kek}}"
        creates: shares
{more}"#
        ))
    }

    const MAKE_KEK: &str = r"      make:
        action: generate_key
        backend: token
        with:
          algorithm: AES-256
          policy: { sensitive: false, extractable: true }
        creates: kek
";

    const SHOW_SHARE: &str = r#"      show:
        action: reveal
        with:
          message: "Share"
        reads:
          value: "${artifact.shares.share_1}"
"#;

    /// A key's check value has a size of its own: showing it does not
    /// change the key's.
    #[test]
    fn a_property_shown_leaves_its_artifact_s_size() {
        let make = format!(
            r#"{MAKE_KEK}      show_kcv:
        action: reveal
        with:
          message: "Check value"
          format: hex
          length: 3
        reads:
          value: "${{artifact.kek.kcv}}"
"#
        );
        assert_eq!(length_of(&split_key(&make, SHOW_SHARE), "show"), Some(35));
    }

    /// An imported AES key's size follows its algorithm, as a generated one.
    #[test]
    fn an_imported_key_s_size_follows_its_algorithm() {
        let yaml = ceremony_with(
            "materials:\n  raw:\n    type: secret\n    path: key.bin\n",
            &format!(
                r#"      make:
        action: import_key
        backend: token
        reads:
          key_material: "${{artifact.raw}}"
        with:
          algorithm: AES-256
          policy: {{ sensitive: false, extractable: true }}
        creates: kek
      split:
        action: split_secret
        backend: token
        with:
          threshold: 2
          shares: 2
        reads:
          key: "${{artifact.kek}}"
        creates: shares
{SHOW_SHARE}"#
            ),
        );
        assert_eq!(length_of(&yaml, "show"), Some(35));
    }

    /// An ID created again is a new artifact: nothing known of the earlier
    /// one carries over, its size or its being a share.
    #[test]
    fn an_artifact_created_again_starts_unknown() {
        let yaml = ceremony(
            r#"      first:
        action: enter_secret
        with:
          message: "First"
          format: hex
          length: 32
        creates: secret
      second:
        action: enter_secret
        with:
          message: "Second"
        creates: secret
      show:
        action: reveal
        with:
          message: "Second"
        reads:
          value: "${artifact.secret}"
"#,
        );
        assert_eq!(length_of(&yaml, "show"), None);

        let yaml = ceremony(
            r#"      old:
        action: enter_share
        with:
          message: "Old share"
          length: 35
        creates: item
      new:
        action: enter_secret
        with:
          message: "Phrase"
          format: bip39
          length: 24
        creates: item
      show:
        action: reveal
        with:
          message: "Phrase"
          format: bip39
        reads:
          value: "${artifact.item}"
"#,
        );
        assert_eq!(length_of(&yaml, "show"), Some(24));
    }

    /// A `length:` an expression gives is left for the run to check.
    #[test]
    fn a_length_by_expression_is_kept() {
        let yaml = ceremony_with(
            "parameters:\n  n: { type: integer }\n",
            &format!(
                r#"{MAKE_KEK}      split:
        action: split_secret
        backend: token
        with:
          threshold: 2
          shares: 2
        reads:
          key: "${{artifact.kek}}"
        creates: shares
      show:
        action: reveal
        with:
          message: "Share"
          length: "${{param.n}}"
        reads:
          value: "${{artifact.shares.share_1}}"
"#
            ),
        );
        let ceremony = resolve(&yaml, None).into_result().expect("resolves");
        let show = ceremony
            .execution_plan
            .iter()
            .find(|step| step.id.as_str() == "show")
            .expect("step");
        let length = show.with.get("length").expect("length");
        assert_eq!(length.as_literal_integer(), None, "{length:?}");
    }

    /// A phrase holds 16 to 32 bytes in steps of 4, whatever `length:` says:
    /// 31 bytes would round up to 24 words.
    #[test]
    fn a_phrase_of_a_size_bip39_lacks_is_refused_with_a_length() {
        let yaml = ceremony(
            r#"      type:
        action: enter_secret
        with:
          message: "Seed"
          format: hex
          length: 31
        creates: seed
      show:
        action: reveal
        with:
          message: "Seed"
          format: bip39
          length: 24
        reads:
          value: "${artifact.seed}"
"#,
        );
        assert_eq!(
            refused(&yaml),
            ["Step 'show': action 'reveal': 'seed' is 31 bytes, as step \
                 'type' fixes it, and a bip39 phrase holds 16 to 32 bytes in steps of 4"]
        );
    }

    /// A share holds at least one byte after its header.
    #[test]
    fn a_share_no_longer_than_its_header_is_not_combined() {
        let yaml = ceremony(
            r#"      first:
        action: enter_secret
        with:
          message: "First"
          format: hex
          length: 3
        creates: first
      second:
        action: enter_secret
        with:
          message: "Second"
          format: hex
          length: 3
        creates: second
      combine:
        action: combine_shares
        reads:
          shares:
            - "${artifact.first}"
            - "${artifact.second}"
        creates: recovered
"#,
        );
        assert_eq!(
            refused(&yaml),
            [
                "Step 'combine': action 'combine_shares': 'first' is 3 bytes, as step 'first' \
                 fixes it; a share is its secret plus 3 header bytes, so it is longer than 3"
            ]
        );
    }
}
