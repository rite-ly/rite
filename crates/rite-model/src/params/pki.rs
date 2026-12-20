//! Params for the certificate actions.

use std::fmt;
use std::str::FromStr;

use jiff::SignedDuration;
use jiff::civil::DateTime;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::extensions::{AltName, CertificateExtensions};
use crate::CertProfile;

/// The `with` block of `generate_csr`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct GenerateCsrParams {
    /// The certificate subject, written as an RFC 4514 name such as
    /// `CN=example.com,O=Acme,C=US`.
    pub subject: String,
    /// Subject alternative names to request, such as `DNS:example.com`,
    /// `IP:192.0.2.1`, `email:admin@example.com` or `URI:https://example.com`.
    #[serde(default)]
    pub san: Option<Vec<AltName>>,
}

/// The `with` block of `issue_certificate`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct IssueCertificateParams {
    /// The certificate profile, which writes the extensions its standard
    /// fixes. Defaults to `end_entity`.
    //
    // The least privileged shape is the default.
    #[serde(default = "end_entity")]
    pub profile: CertProfile,
    /// The certificate's validity period in days, counted from `not_before`.
    /// RFC 5280 counts `notAfter` inside the period, so the certificate ends
    /// one second before the last day is over. Defaults to 3650 days when
    /// `not_after` is not given. Exclusive with `not_after`.
    #[serde(default)]
    pub validity_days: Option<u32>,
    /// The end of validity, such as `2036-12-31T23:59:59Z`. Exclusive with
    /// `validity_days`. `9999-12-31T23:59:59Z` is the RFC 5280 value for a
    /// certificate with no well-defined expiration.
    #[serde(default)]
    pub not_after: Option<CertificateTime>,
    /// The start of validity. Defaults to the time of signing. It may be up
    /// to one day before signing, and no earlier.
    #[serde(default)]
    pub not_before: Option<CertificateTime>,
    /// Allow the certificate to end after its issuer certificate. Without
    /// it, a step whose `not_after` falls after the issuer's is refused
    /// before the key signs. Needs `reads.issuer_cert`.
    #[serde(default)]
    pub outlive_issuer: bool,
    /// The issuer's common name when the step does not read an issuer
    /// certificate. It is taken as written, not as an RFC 4514 string: a
    /// comma or a backslash is part of the name. Refused together with an
    /// issuer certificate.
    #[serde(default)]
    pub issuer_cn: Option<String>,
    /// The extensions the step writes. Each entry replaces the profile's
    /// entry of the same name, and the rest of the profile stays.
    #[serde(default)]
    pub extensions: CertificateExtensions,
}

fn end_entity() -> CertProfile {
    CertProfile::EndEntity
}

/// The validity, in days, of a certificate whose step gives no end.
pub const DEFAULT_VALIDITY_DAYS: u32 = 3650;

/// The seconds in a day, as certificate validity counts them: UTC has no
/// leap seconds in X.509 times.
pub const SECONDS_PER_DAY: u64 = 86_400;

impl Default for IssueCertificateParams {
    fn default() -> Self {
        Self {
            profile: end_entity(),
            validity_days: None,
            not_after: None,
            not_before: None,
            outlive_issuer: false,
            issuer_cn: None,
            extensions: CertificateExtensions::default(),
        }
    }
}

/// A bound of a certificate's validity: a UTC time to the second, written as
/// RFC 3339 with a `Z` suffix and no fraction, as in `2036-12-31T23:59:59Z`.
///
/// X.509 records validity to the second (RFC 5280 section 4.1.2.5), so a
/// fraction or an offset would name a time the certificate cannot hold, or
/// spell one it can in a second way. Parsing refuses both. The range is the
/// years 1970 to 9999: the certificate encoder counts from the Unix epoch, and
/// `9999-12-31T23:59:59Z` is the latest time X.509 can write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CertificateTime(DateTime);

/// The first time a certificate can hold.
const UNIX_EPOCH: DateTime = jiff::civil::date(1970, 1, 1).at(0, 0, 0, 0);

impl CertificateTime {
    /// The latest time X.509 can write, which RFC 5280 section 4.1.2.5
    /// gives a certificate with no well-defined expiration.
    pub const NO_EXPIRATION: Self = Self(jiff::civil::date(9999, 12, 31).at(23, 59, 59, 0));

    /// Seconds since `1970-01-01T00:00:00Z`.
    #[must_use]
    pub fn unix_seconds(self) -> u64 {
        // The range starts at the epoch, so the difference is never negative.
        self.0
            .duration_since(UNIX_EPOCH)
            .as_secs()
            .try_into()
            .unwrap_or(0)
    }

    /// The time `seconds` after `1970-01-01T00:00:00Z`, if a certificate can
    /// hold it.
    #[must_use]
    pub fn from_unix_seconds(seconds: u64) -> Option<Self> {
        let seconds = i64::try_from(seconds).ok()?;
        let time = UNIX_EPOCH
            .checked_add(SignedDuration::from_secs(seconds))
            .ok()?;
        (time <= Self::NO_EXPIRATION.0).then_some(Self(time))
    }
}

impl fmt::Display for CertificateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}Z", self.0)
    }
}

/// A string that is not a certificate time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateTimeError {
    /// Not written as `YYYY-MM-DDTHH:MM:SSZ`.
    Form(String),
    /// Written that way, but not a time a certificate can hold.
    Value(String),
}

impl fmt::Display for CertificateTimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Form(s) => write!(
                f,
                "'{s}' is not a UTC time to the second, written as YYYY-MM-DDTHH:MM:SSZ"
            ),
            Self::Value(s) => write!(
                f,
                "'{s}' is not a valid time between 1970-01-01T00:00:00Z and \
                 9999-12-31T23:59:59Z"
            ),
        }
    }
}

impl std::error::Error for CertificateTimeError {}

/// `YYYY-MM-DDTHH:MM:SSZ`, checked by position: a digit where the form has
/// one, and the separators where it has them.
fn has_certificate_time_form(s: &str) -> bool {
    const FORM: &[u8] = b"dddd-dd-ddTdd:dd:ddZ";
    s.len() == FORM.len()
        && s.bytes().zip(FORM).all(|(byte, form)| match form {
            b'd' => byte.is_ascii_digit(),
            _ => byte == *form,
        })
}

impl FromStr for CertificateTime {
    type Err = CertificateTimeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if !has_certificate_time_form(s) {
            return Err(CertificateTimeError::Form(s.to_string()));
        }
        s.strip_suffix('Z')
            .and_then(|civil| civil.parse::<DateTime>().ok())
            .filter(|time| *time >= UNIX_EPOCH)
            .map(Self)
            // The parser reads a leap second, 23:59:60, as 23:59:59. A time
            // that does not write back as given is refused, so the
            // certificate holds the time the step wrote.
            .filter(|time| time.to_string() == s)
            .ok_or_else(|| CertificateTimeError::Value(s.to_string()))
    }
}

impl TryFrom<String> for CertificateTime {
    type Error = CertificateTimeError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<CertificateTime> for String {
    fn from(time: CertificateTime) -> Self {
        time.to_string()
    }
}

impl JsonSchema for CertificateTime {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "CertificateTime".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": "A UTC time to the second, such as 2036-12-31T23:59:59Z.",
            "type": "string",
            "pattern": r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$",
        })
    }
}

/// The rules over an `issue_certificate` block that its schema cannot say.
pub(super) fn issue_certificate_rules(with: &serde_json::Value) -> Vec<super::ParamError> {
    let mut errors = Vec::new();
    let mut time = |field: &str| {
        let value = with.get(field)?.as_str()?;
        match value.parse::<CertificateTime>() {
            Ok(time) => Some(time),
            // The schema's pattern reports a value of the wrong form.
            Err(CertificateTimeError::Form(_)) => None,
            Err(error) => {
                errors.push(super::ParamError {
                    message: format!("'{field}': {error}"),
                });
                None
            }
        }
    };
    let not_before = time("not_before");
    let not_after = time("not_after");
    if with.get("not_after").is_some() && with.get("validity_days").is_some() {
        errors.push(super::ParamError {
            message: "'not_after' and 'validity_days' both set the end of validity; give one"
                .to_string(),
        });
    }
    if let (Some(not_before), Some(not_after)) = (not_before, not_after)
        && not_after <= not_before
    {
        errors.push(super::ParamError {
            message: "'not_after' is not after 'not_before'".to_string(),
        });
    }
    // The literal entries, when they all read: the schema reports one that
    // does not.
    if let Some(extensions) = with
        .get("extensions")
        .and_then(|value| serde_json::from_value::<CertificateExtensions>(value.clone()).ok())
    {
        errors.extend(
            extensions
                .problems()
                .into_iter()
                .map(|message| super::ParamError {
                    message: format!("in 'extensions', {message}"),
                }),
        );
    }
    errors
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_certificate_time_has_one_written_form() {
        for good in [
            "1970-01-01T00:00:00Z",
            "2036-12-31T23:59:59Z",
            "9999-12-31T23:59:59Z",
        ] {
            let time: CertificateTime = good.parse().unwrap();
            assert_eq!(time.to_string(), good);
        }
        for form in [
            "2036-12-31",
            "2036-12-31T23:59:59",
            "2036-12-31T23:59:59.5Z",
            "2036-12-31T23:59:59+00:00",
            "2036-12-31t23:59:59z",
        ] {
            assert!(
                matches!(
                    form.parse::<CertificateTime>(),
                    Err(CertificateTimeError::Form(_))
                ),
                "{form}"
            );
        }
        for value in [
            "1969-12-31T23:59:59Z",
            "2036-02-30T00:00:00Z",
            "2036-12-31T24:00:00Z",
            "2036-12-31T23:59:60Z",
        ] {
            assert!(
                matches!(
                    value.parse::<CertificateTime>(),
                    Err(CertificateTimeError::Value(_))
                ),
                "{value}"
            );
        }
    }

    #[test]
    fn a_certificate_time_counts_seconds_from_the_epoch() {
        let time: CertificateTime = "2000-01-01T00:00:00Z".parse().unwrap();
        assert_eq!(time.unix_seconds(), 946_684_800);
        assert_eq!(CertificateTime::from_unix_seconds(946_684_800), Some(time));
        let last = CertificateTime::NO_EXPIRATION.unix_seconds();
        assert_eq!(
            CertificateTime::from_unix_seconds(last),
            Some(CertificateTime::NO_EXPIRATION)
        );
        assert_eq!(CertificateTime::from_unix_seconds(last + 1), None);
    }

    #[test]
    fn issue_certificate_rules_compare_the_bounds() {
        let messages = |with| {
            issue_certificate_rules(&with)
                .into_iter()
                .map(|e| e.message)
                .collect::<Vec<_>>()
        };
        assert!(messages(serde_json::json!({ "not_after": "2036-12-31T23:59:59Z" })).is_empty());
        assert_eq!(
            messages(serde_json::json!({
                "not_after": "2036-12-31T23:59:59Z",
                "validity_days": 365,
            })),
            ["'not_after' and 'validity_days' both set the end of validity; give one"]
        );
        assert_eq!(
            messages(serde_json::json!({
                "not_before": "2036-12-31T23:59:59Z",
                "not_after": "2036-12-31T23:59:59Z",
            })),
            ["'not_after' is not after 'not_before'"]
        );
        assert_eq!(
            messages(serde_json::json!({ "not_after": "2036-02-30T00:00:00Z" })),
            [
                "'not_after': '2036-02-30T00:00:00Z' is not a valid time between \
              1970-01-01T00:00:00Z and 9999-12-31T23:59:59Z"
            ]
        );
        // The schema reports the form.
        assert!(messages(serde_json::json!({ "not_after": "2036-12-31" })).is_empty());
        assert_eq!(
            messages(serde_json::json!({
                "extensions": { "basic_constraints": { "ca": false, "path_len": 0 } },
            })),
            [
                "in 'extensions', 'basic_constraints.path_len' is only for a CA: set 'ca: true' \
              or remove it (RFC 5280 section 4.2.1.9)"
            ]
        );
    }
}
