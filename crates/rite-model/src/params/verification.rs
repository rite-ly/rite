//! Params for the verification actions.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::types::Vocabulary;

/// The `with` block of `clock_check`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct ClockCheckParams {
    /// Shown above the time.
    #[serde(default)]
    pub message: Option<String>,
}

/// The `with` block of `confirm`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct ConfirmParams {
    /// The question the person answers.
    #[serde(default)]
    pub message: Option<String>,
}

/// Display format for the `oral_readback` action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
#[non_exhaustive]
pub enum ReadbackFormat {
    /// NATO phonetic alphabet. Also written `nato`.
    ///
    /// Default for text values. On bytes, spells the uppercase hexadecimal
    /// digits.
    NatoPhonetic,
    /// Uppercase hexadecimal pairs, grouped in four bytes. Default for bytes.
    Hex,
    /// RFC 4648 unpadded uppercase Base32, grouped in four characters.
    Base32,
}

crate::types::vocabulary!(ReadbackFormat {
    NatoPhonetic => "nato_phonetic" | "nato",
    Hex => "hex",
    Base32 => "base32",
});

impl std::fmt::Display for ReadbackFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<ReadbackFormat> for String {
    fn from(format: ReadbackFormat) -> Self {
        format.as_str().to_string()
    }
}

impl TryFrom<String> for ReadbackFormat {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl std::str::FromStr for ReadbackFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_name(s).ok_or_else(|| {
            format!(
                "unknown readback format '{s}': expected {}",
                crate::types::either(Self::ALL.iter().map(|format| format.as_str()))
            )
        })
    }
}

impl JsonSchema for ReadbackFormat {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "ReadbackFormat".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        Self::names_schema()
    }
}

/// Hash algorithm applied by `oral_readback` before encoding bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
#[non_exhaustive]
pub enum ReadbackDigest {
    /// SHA-256 digest of the read bytes.
    Sha256,
}

crate::types::vocabulary!(ReadbackDigest {
    Sha256 => "sha256",
});

impl ReadbackDigest {
    /// Compute the digest of `bytes`.
    #[must_use]
    pub fn hash_bytes(self, bytes: &[u8]) -> Vec<u8> {
        match self {
            ReadbackDigest::Sha256 => crate::Sha256Digest::of(bytes).to_bytes().to_vec(),
        }
    }
}

impl std::fmt::Display for ReadbackDigest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<ReadbackDigest> for String {
    fn from(digest: ReadbackDigest) -> Self {
        digest.as_str().to_string()
    }
}

impl TryFrom<String> for ReadbackDigest {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl std::str::FromStr for ReadbackDigest {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_name(s).ok_or_else(|| {
            format!(
                "unknown readback digest '{s}': expected {}",
                crate::types::either(Self::ALL.iter().map(|digest| digest.as_str()))
            )
        })
    }
}

impl JsonSchema for ReadbackDigest {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "ReadbackDigest".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        Self::names_schema()
    }
}

/// The NATO phonetic word for `ch`, case ignored, or `None` if `ch` has no
/// spoken form.
fn nato_word(ch: char) -> Option<&'static str> {
    Some(match ch.to_ascii_uppercase() {
        'A' => "Alpha",
        'B' => "Bravo",
        'C' => "Charlie",
        'D' => "Delta",
        'E' => "Echo",
        'F' => "Foxtrot",
        'G' => "Golf",
        'H' => "Hotel",
        'I' => "India",
        'J' => "Juliet",
        'K' => "Kilo",
        'L' => "Lima",
        'M' => "Mike",
        'N' => "November",
        'O' => "Oscar",
        'P' => "Papa",
        'Q' => "Quebec",
        'R' => "Romeo",
        'S' => "Sierra",
        'T' => "Tango",
        'U' => "Uniform",
        'V' => "Victor",
        'W' => "Whiskey",
        'X' => "X-ray",
        'Y' => "Yankee",
        'Z' => "Zulu",
        '0' => "Zero",
        '1' => "One",
        '2' => "Two",
        '3' => "Three",
        '4' => "Four",
        '5' => "Five",
        '6' => "Six",
        '7' => "Seven",
        '8' => "Eight",
        '9' => "Nine",
        '-' => "Dash",
        '.' => "Point",
        '/' => "Slash",
        '_' => "Underscore",
        ' ' => "Space",
        _ => return None,
    })
}

/// Spell `text` in the NATO phonetic alphabet, failing on the first character
/// that has no spoken form rather than silently dropping it.
///
/// ```
/// use rite_model::params::nato_spell;
///
/// assert_eq!(
///     nato_spell("A1-b").unwrap(),
///     "Alpha (A), One (1), Dash (-), lowercase Bravo (b)"
/// );
/// assert_eq!(nato_spell("A@"), Err('@'));
/// ```
///
/// # Errors
///
/// Returns the offending character if any character in `text` cannot be
/// spelled.
pub fn nato_spell(text: &str) -> Result<String, char> {
    use std::fmt::Write as _;

    let mut out = String::new();
    for (i, ch) in text.chars().enumerate() {
        let word = nato_word(ch).ok_or(ch)?;
        if i > 0 {
            out.push_str(", ");
        }
        let case = if ch.is_ascii_lowercase() {
            "lowercase "
        } else {
            ""
        };
        let _ = write!(out, "{case}{word} ({ch})");
    }
    Ok(out)
}

/// Format an ungrouped symbol string for display in `format`.
///
/// `Hex` groups pairs of hex digits separated by a space, with a double space
/// every four pairs (eight hex digits). `Base32` groups four characters per
/// block. `NatoPhonetic` spells each character via [`nato_spell`].
///
/// ```
/// use rite_model::params::{ReadbackFormat, format_readback};
///
/// assert_eq!(format_readback(ReadbackFormat::Hex, "4142434445").unwrap(), "41 42 43 44  45");
/// assert_eq!(format_readback(ReadbackFormat::Base32, "MZXW6Y").unwrap(), "MZXW 6Y");
/// ```
///
/// # Errors
///
/// Returns the offending character when `format` is [`ReadbackFormat::NatoPhonetic`]
/// and `symbols` contains a character with no spoken form.
pub fn format_readback(format: ReadbackFormat, symbols: &str) -> Result<String, char> {
    match format {
        ReadbackFormat::Hex => {
            let chars: Vec<char> = symbols.chars().collect();
            let pairs: Vec<String> = chars
                .chunks(2)
                .map(|pair| pair.iter().collect::<String>())
                .collect();
            Ok(pairs
                .chunks(4)
                .map(|group| group.join(" "))
                .collect::<Vec<_>>()
                .join("  "))
        }
        ReadbackFormat::Base32 => {
            let chars: Vec<char> = symbols.chars().collect();
            Ok(chars
                .chunks(4)
                .map(|group| group.iter().collect::<String>())
                .collect::<Vec<_>>()
                .join(" "))
        }
        ReadbackFormat::NatoPhonetic => nato_spell(symbols),
    }
}

/// The `with` block of `oral_readback`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct OralReadbackParams {
    /// A prompt shown before the value is read aloud.
    #[serde(default)]
    pub message: Option<String>,
    /// A text value (literal or run parameter) to read aloud. Mutually
    /// exclusive with `reads.value`; artifacts must be passed through
    /// `reads.value`.
    #[serde(default)]
    pub value: Option<String>,
    /// Hash the read bytes with this algorithm before encoding. Applies only
    /// to binary artifacts read through `reads.value`.
    #[serde(default)]
    pub digest: Option<ReadbackDigest>,
    /// The format used to display the value. Defaults to `hex` for bytes and
    /// `nato_phonetic` for text.
    #[serde(default)]
    pub format: Option<ReadbackFormat>,
    /// The number of symbols to read aloud from the start of the encoded
    /// value, excluding grouping spaces. Must be at least 1 and no longer than
    /// the encoded value.
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub characters: Option<u32>,
}

/// The `with` block of `check_value`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct CheckValueParams {
    /// The value to compare with `expected`.
    pub actual: String,
    /// The value that `actual` must match.
    pub expected: String,
    /// A description of the check, shown with its result.
    #[serde(default)]
    pub message: Option<String>,
    /// Whether to hide the compared values when they do not match.
    #[serde(default)]
    pub sensitive: bool,
}

/// The `with` block of `machine_info`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct MachineInfoParams {
    /// Whether to record a hash of the machine ID. Defaults to `true`.
    #[serde(default = "default_true")]
    pub include_machine_id: bool,
    /// Whether to record the processor model. Defaults to `true`.
    #[serde(default = "default_true")]
    pub include_cpu: bool,
    /// Whether to record the operating system and kernel versions. Defaults to
    /// `true`.
    #[serde(default = "default_true")]
    pub include_os: bool,
    /// Whether to record the machine's memory protections: RAM encryption,
    /// IOMMU DMA protection, and zeroing of freed pages. Defaults to `true`.
    #[serde(default = "default_true")]
    pub include_security_features: bool,
    /// Shown to the operator when the step starts.
    #[serde(default)]
    pub message: Option<String>,
}

fn default_true() -> bool {
    true
}

impl Default for MachineInfoParams {
    fn default() -> Self {
        Self {
            include_machine_id: true,
            include_cpu: true,
            include_os: true,
            include_security_features: true,
            message: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nato_phonetic_names_letters_digits_and_punctuation() {
        assert_eq!(
            nato_spell("A1-._ /").unwrap(),
            "Alpha (A), One (1), Dash (-), Point (.), Underscore (_), Space ( ), Slash (/)"
        );
    }

    #[test]
    fn nato_phonetic_marks_lowercase_letters() {
        assert_eq!(nato_spell("Ab").unwrap(), "Alpha (A), lowercase Bravo (b)");
    }

    #[test]
    fn nato_phonetic_refuses_unspellable_characters() {
        assert_eq!(nato_spell("AB@C"), Err('@'));
    }

    #[test]
    fn format_readback_groups_hex_and_base32() {
        assert_eq!(
            format_readback(ReadbackFormat::Hex, "414243444546").unwrap(),
            "41 42 43 44  45 46"
        );
        assert_eq!(
            format_readback(ReadbackFormat::Hex, "41424").unwrap(),
            "41 42 4"
        );
        assert_eq!(
            format_readback(ReadbackFormat::Base32, "MZXW6YTBOI").unwrap(),
            "MZXW 6YTB OI"
        );
    }
}
