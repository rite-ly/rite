//! The validity period of an issued certificate.

use rite_model::params::{
    CertificateTime, DEFAULT_VALIDITY_DAYS, IssueCertificateParams, SECONDS_PER_DAY as DAY,
};
use x509_cert::der::{self, DateTime};
use x509_cert::time::{Time, Validity};

/// The bounds a step asks for, checked against the time of signing and the
/// issuer certificate's end, in seconds since the Unix epoch.
///
/// `now` is the time of signing. `issuer_not_after` is the issuer
/// certificate's notAfter, or `None` when the step reads no issuer
/// certificate. Each refusal names the field to change.
pub(super) fn bounds(
    params: &IssueCertificateParams,
    now: u64,
    issuer_not_after: Option<u64>,
) -> Result<(u64, u64), String> {
    if params.outlive_issuer && issuer_not_after.is_none() {
        return Err(
            "'outlive_issuer' needs reads.issuer_cert: without an issuer \
                    certificate there is no end to outlive"
                .to_string(),
        );
    }
    let not_before = match params.not_before {
        Some(time) => {
            let not_before = time.unix_seconds();
            if not_before.saturating_add(DAY) < now {
                return Err(format!(
                    "'not_before' {time} is more than one day before signing, at {}",
                    written(now)
                ));
            }
            not_before
        }
        None => now,
    };
    let not_after = match (params.not_after, params.validity_days) {
        (Some(_), Some(_)) => {
            return Err(
                "'not_after' and 'validity_days' both set the end of validity; give one"
                    .to_string(),
            );
        }
        (Some(time), None) => time.unix_seconds(),
        (None, days) => {
            // RFC 5280 counts notAfter inside the validity period, so a
            // period of N days ends one second before N days have passed.
            let days = u64::from(days.unwrap_or(DEFAULT_VALIDITY_DAYS));
            not_before
                .checked_add(days.saturating_mul(DAY))
                .map(|end| end.saturating_sub(1))
                .filter(|end| *end <= CertificateTime::NO_EXPIRATION.unix_seconds())
                .ok_or_else(|| {
                    format!(
                        "'validity_days' {days} ends after {}, the latest time a \
                         certificate can hold",
                        CertificateTime::NO_EXPIRATION
                    )
                })?
        }
    };
    if not_after <= now {
        return Err(format!(
            "the certificate would end at {}, before signing at {}",
            written(not_after),
            written(now)
        ));
    }
    if not_after <= not_before {
        return Err(format!(
            "the certificate would end at {}, not after its start at {}",
            written(not_after),
            written(not_before)
        ));
    }
    if let Some(issuer_end) = issuer_not_after
        && not_after > issuer_end
        && !params.outlive_issuer
    {
        return Err(format!(
            "the certificate would end at {}, after its issuer certificate ends at {}. \
             Set 'not_after' no later than that, or 'outlive_issuer: true' to issue it anyway",
            written(not_after),
            written(issuer_end)
        ));
    }
    Ok((not_before, not_after))
}

/// The certificate's `Validity`, `UTCTime` through 2049 and `GeneralizedTime`
/// after, as RFC 5280 section 4.1.2.5 asks.
pub(super) fn validity(not_before: u64, not_after: u64) -> Result<Validity, der::Error> {
    let time = |seconds| {
        DateTime::from_unix_duration(std::time::Duration::from_secs(seconds)).map(Time::from)
    };
    Ok(Validity::new(time(not_before)?, time(not_after)?))
}

/// `seconds` as a certificate time, for a message.
fn written(seconds: u64) -> String {
    CertificateTime::from_unix_seconds(seconds)
        .map_or_else(|| format!("{seconds} seconds"), |time| time.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000; // 2027-01-15T08:00:00Z

    fn params(with: serde_json::Value) -> IssueCertificateParams {
        serde_json::from_value(with).unwrap()
    }

    fn seconds(time: &str) -> u64 {
        time.parse::<CertificateTime>().unwrap().unix_seconds()
    }

    #[test]
    fn validity_defaults_to_ten_years_from_signing() {
        let (start, end) = bounds(&params(serde_json::json!({})), NOW, None).unwrap();
        assert_eq!((start, end), (NOW, NOW + 3650 * DAY - 1));
    }

    #[test]
    fn validity_days_count_from_not_before() {
        let with = serde_json::json!({ "not_before": "2027-01-15T00:00:00Z", "validity_days": 2 });
        let (start, end) = bounds(&params(with), NOW, None).unwrap();
        assert_eq!(start, seconds("2027-01-15T00:00:00Z"));
        assert_eq!(end, seconds("2027-01-16T23:59:59Z"));
    }

    #[test]
    fn not_before_goes_back_one_day_at_most() {
        let ok = serde_json::json!({ "not_before": "2027-01-14T08:00:00Z" });
        assert!(bounds(&params(ok), NOW, None).is_ok());
        let early = serde_json::json!({ "not_before": "2027-01-14T07:59:59Z" });
        let error = bounds(&params(early), NOW, None).unwrap_err();
        assert!(
            error.contains("more than one day before signing"),
            "{error}"
        );
    }

    #[test]
    fn a_certificate_does_not_outlive_its_issuer_unless_asked() {
        let issuer_end = seconds("2030-01-01T00:00:00Z");
        let same = serde_json::json!({ "not_after": "2030-01-01T00:00:00Z" });
        assert!(bounds(&params(same), NOW, Some(issuer_end)).is_ok());
        let later = serde_json::json!({ "not_after": "2030-01-01T00:00:01Z" });
        let error = bounds(&params(later), NOW, Some(issuer_end)).unwrap_err();
        assert!(
            error.contains("after its issuer certificate ends at 2030-01-01T00:00:00Z"),
            "{error}"
        );
        let asked =
            serde_json::json!({ "not_after": "2030-01-01T00:00:01Z", "outlive_issuer": true });
        assert!(bounds(&params(asked), NOW, Some(issuer_end)).is_ok());
    }

    #[test]
    fn outlive_issuer_needs_an_issuer_certificate() {
        let with = serde_json::json!({ "outlive_issuer": true });
        let error = bounds(&params(with), NOW, None).unwrap_err();
        assert!(error.contains("needs reads.issuer_cert"), "{error}");
    }

    #[test]
    fn a_certificate_ends_after_signing_and_after_its_start() {
        let past = serde_json::json!({ "not_after": "2027-01-15T07:59:59Z" });
        assert!(
            bounds(&params(past), NOW, None)
                .unwrap_err()
                .contains("before signing")
        );
        let backwards = serde_json::json!({
            "not_before": "2027-02-01T00:00:00Z",
            "not_after": "2027-01-20T00:00:00Z",
        });
        assert!(
            bounds(&params(backwards), NOW, None)
                .unwrap_err()
                .contains("not after its start")
        );
    }

    #[test]
    fn validity_days_cannot_run_past_the_last_certificate_time() {
        let with = serde_json::json!({ "not_before": "9999-12-31T00:00:00Z", "validity_days": 2 });
        let error = bounds(&params(with), seconds("9999-12-31T00:00:00Z"), None).unwrap_err();
        assert!(
            error.contains("the latest time a certificate can hold"),
            "{error}"
        );
    }

    #[test]
    fn times_through_2049_are_utc_time_and_later_ones_generalized() {
        let v = validity(
            seconds("2049-12-31T23:59:59Z"),
            seconds("2050-01-01T00:00:00Z"),
        )
        .unwrap();
        assert!(matches!(v.not_before, Time::UtcTime(_)));
        assert!(matches!(v.not_after, Time::GeneralTime(_)));
        let forever = validity(NOW, CertificateTime::NO_EXPIRATION.unix_seconds()).unwrap();
        assert_eq!(forever.not_after, Time::INFINITY);
    }
}
