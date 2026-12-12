//! Certificates `issue_certificate` would refuse, found before the run.
//!
//! The step refuses a certificate that breaks its profile, and one that ends
//! after its issuer certificate unless the step sets `outlive_issuer`. Where
//! the step's literal values already show the refusal, `rite check` reports
//! it rather than let the run stop at that step.

use std::collections::HashMap;

use rite_model::expression::ExprValue;
use rite_model::expression::literal_expr_value;
use rite_model::params::{
    CertificateExtensions, CertificateTime, DEFAULT_VALIDITY_DAYS, Issuance, Issuer,
    SECONDS_PER_DAY,
};
use rite_model::{ActionType, ArtifactId, ArtifactRef, CertProfile, Step, StepId};

/// The steps whose literal values break their profile, each with the reason.
pub(crate) fn check_profiles(plan: &[Step]) -> Vec<(StepId, String)> {
    plan.iter()
        .filter(|step| step.action == ActionType::IssueCertificate)
        .flat_map(|step| {
            let problems = literal_profile(step).map_or_else(Vec::new, |(profile, extensions)| {
                let issuer = if issuer_cert(step).is_some() {
                    Issuer::Certificate(None)
                } else if step.with.get("issuer_cn").is_some() {
                    Issuer::Named
                } else {
                    Issuer::SelfSigned
                };
                // The subject key is in the CSR, which the plan does not
                // read. Only the usages of a TLS server depend on it, and no
                // rule checks them.
                let extensions =
                    CertificateExtensions::of_profile(profile, false).with(&extensions);
                profile.problems(&Issuance {
                    period: period(step),
                    ..Issuance::new(&extensions, issuer)
                })
            });
            problems
                .into_iter()
                .map(|problem| (step.id.clone(), problem))
        })
        .collect()
}

/// A step's profile and `extensions`, when both are literal. An entry that
/// is an expression may replace a profile entry in a way the plan does not
/// know, so then nothing is checked.
fn literal_profile(step: &Step) -> Option<(CertProfile, CertificateExtensions)> {
    let profile = match step.with.get("profile") {
        None => CertProfile::EndEntity,
        Some(profile) => profile.as_literal_string()?.parse().ok()?,
    };
    let extensions = match step.with.get("extensions") {
        None => CertificateExtensions::default(),
        // Literal all the way down: a projection would leave out a nested
        // expression and could make an entry look empty.
        Some(given) if is_literal(given) => {
            serde_json::from_value(literal_expr_value(given)?).ok()?
        }
        Some(_) => return None,
    };
    Some((profile, extensions))
}

/// Where a certificate's validity ends, as far as the plan fixes it.
#[derive(Clone, Copy)]
enum End {
    /// At this time.
    At(CertificateTime),
    /// This many days after the step signs.
    AfterSigning(u64),
}

/// The steps that would sign a certificate outliving its issuer, or that
/// set `outlive_issuer` with no issuer certificate, each with the reason.
pub(crate) fn check_issuer_validity(plan: &[Step]) -> Vec<(StepId, String)> {
    let mut ends: HashMap<&ArtifactId, (&StepId, End)> = HashMap::new();
    let mut errors = Vec::new();
    for step in plan
        .iter()
        .filter(|step| step.action == ActionType::IssueCertificate)
    {
        let outlive = step.with.get("outlive_issuer");
        match issuer_cert(step) {
            None if outlive.and_then(ExprValue::as_literal_bool) == Some(true) => errors.push((
                step.id.clone(),
                "'outlive_issuer' needs reads.issuer_cert: without an issuer certificate \
                 there is no end to outlive"
                    .to_string(),
            )),
            Some(ArtifactRef::Produced { id, .. })
                if outlive.is_none_or(|value| value.as_literal_bool() == Some(false)) =>
            {
                if let (Some((issuer_step, issuer_end)), Some(end)) = (ends.get(id), end(step))
                    && let Some(message) = outlives(end, *issuer_end, issuer_step)
                {
                    errors.push((step.id.clone(), message));
                }
            }
            _ => {}
        }
        if let (Some(created), Some(end)) = (&step.creates, end(step)) {
            ends.insert(created, (&step.id, end));
        }
    }
    errors
}

/// Whether `value` holds no expression at any depth.
fn is_literal(value: &ExprValue) -> bool {
    match value {
        ExprValue::Literal(_) => true,
        ExprValue::Expr(_) | ExprValue::Interpolated(_) => false,
        ExprValue::Object(entries) => entries.values().all(is_literal),
        ExprValue::Array(items) => items.iter().all(is_literal),
    }
}

/// The length of the validity period in seconds, when literal values fix
/// it: `validity_days` days, or the span of two literal bounds with notAfter
/// counted inside it (RFC 5280).
fn period(step: &Step) -> Option<u64> {
    let time = |field| -> Option<CertificateTime> {
        step.with.get(field)?.as_literal_string()?.parse().ok()
    };
    if step.with.get("not_after").is_some() {
        return Some(
            time("not_after")?
                .unix_seconds()
                .saturating_sub(time("not_before")?.unix_seconds())
                .saturating_add(1),
        );
    }
    Some(validity_days(step)?.saturating_mul(SECONDS_PER_DAY))
}

/// The issuer certificate the step reads, if it reads one.
fn issuer_cert(step: &Step) -> Option<&ArtifactRef> {
    step.reads_resolved
        .as_ref()
        .and_then(|inputs| inputs.get("issuer_cert"))
}

/// The step's validity in days when it gives no `not_after`: its literal
/// `validity_days`, or the default. `None` for a value from an expression.
fn validity_days(step: &Step) -> Option<u64> {
    match step.with.get("validity_days") {
        None => Some(u64::from(DEFAULT_VALIDITY_DAYS)),
        Some(days) => u64::try_from(days.as_literal_integer()?).ok(),
    }
}

/// The end a step's literal values fix. A `not_before` moves the start of a
/// relative validity to a time the plan does not compare, and an expression
/// fixes nothing until the run.
fn end(step: &Step) -> Option<End> {
    if let Some(not_after) = step.with.get("not_after") {
        return not_after.as_literal_string()?.parse().ok().map(End::At);
    }
    if step.with.get("not_before").is_some() {
        return None;
    }
    validity_days(step).map(End::AfterSigning)
}

/// Why a certificate ending at `end` outlives an issuer certificate ending
/// at `issuer_end`, if the plan shows it does.
fn outlives(end: End, issuer_end: End, issuer_step: &StepId) -> Option<String> {
    match (end, issuer_end) {
        (End::At(end), End::At(issuer_end)) if end > issuer_end => Some(format!(
            "the certificate would end at {end}, after its issuer certificate from step \
             '{issuer_step}' ends at {issuer_end}. Set 'not_after' no later than that, or \
             'outlive_issuer: true' to issue it anyway"
        )),
        // The issuer is signed first, so as many days from a later signing
        // end later.
        (End::AfterSigning(days), End::AfterSigning(issuer_days)) if days >= issuer_days => {
            Some(format!(
                "the certificate is signed after its issuer certificate from step \
                 '{issuer_step}', so its {days} days would end after the issuer's \
                 {issuer_days}. Give it fewer days, or 'outlive_issuer: true' to issue it \
                 anyway"
            ))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use crate::analyze_str;

    /// A root issued by `root` and a certificate issued under it by `leaf`,
    /// with the given `with:` lines for each.
    fn chain(root_with: &str, leaf_with: &str) -> String {
        format!(
            r#"
version: "0.3"
name: "Test"
roles:
  alice: {{}}
backends:
  soft:
    provider: openssl
sections:
  main:
    role: "${{role.alice}}"
    steps:
      key:
        action: generate_key
        backend: soft
        creates: key
        with:
          algorithm: ECDSA-P256
      csr:
        action: generate_csr
        backend: soft
        reads:
          signing_key: "${{artifact.key}}"
        creates: csr
        with:
          subject: "CN=Root"
      root:
        action: issue_certificate
        backend: soft
        reads:
          signing_key: "${{artifact.key}}"
          csr: "${{artifact.csr}}"
        creates: root_cert
        with:
          profile: root_ca
{root_with}
      leaf:
        action: issue_certificate
        backend: soft
        reads:
          signing_key: "${{artifact.key}}"
          csr: "${{artifact.csr}}"
          issuer_cert: "${{artifact.root_cert}}"
        with:
          profile: end_entity
{leaf_with}
"#
        )
    }

    fn errors(root_with: &str, leaf_with: &str) -> Vec<String> {
        let (_, _, diags) = analyze_str(&chain(root_with, leaf_with));
        // Every diagnostic, so a fixture that is wrong elsewhere shows.
        diags.into_iter().map(|d| d.message).collect()
    }

    #[test]
    fn a_certificate_ending_after_its_issuer_is_refused() {
        let found = errors(
            "          not_after: \"2036-12-31T23:59:59Z\"",
            "          not_after: \"2037-01-01T00:00:00Z\"",
        );
        assert_eq!(
            found,
            [
                "Step 'leaf': action 'issue_certificate': the certificate would end at \
              2037-01-01T00:00:00Z, after its issuer certificate from step 'root' ends at \
              2036-12-31T23:59:59Z. Set 'not_after' no later than that, or \
              'outlive_issuer: true' to issue it anyway"
            ]
        );
        let at_the_end = errors(
            "          not_after: \"2036-12-31T23:59:59Z\"",
            "          not_after: \"2036-12-31T23:59:59Z\"",
        );
        assert!(at_the_end.is_empty(), "{at_the_end:?}");
    }

    /// The issuer signs first, so the same number of days ends later.
    #[test]
    fn as_many_days_as_the_issuer_are_refused() {
        let found = errors("", "");
        let [message] = found.as_slice() else {
            panic!("{found:?}");
        };
        assert!(
            message.contains("its 3650 days would end after the issuer's 3650"),
            "{message}"
        );
        assert!(errors("          validity_days: 7300", "").is_empty());
    }

    #[test]
    fn outlive_issuer_allows_it() {
        let found = errors("", "          outlive_issuer: true");
        assert!(found.is_empty(), "{found:?}");
        let refused = errors("", "          outlive_issuer: false");
        assert_eq!(refused.len(), 1, "{refused:?}");
    }

    /// An end the plan does not fix, or fixes against another start, is left
    /// to the run.
    #[test]
    fn ends_the_plan_cannot_compare_are_left_to_the_run() {
        for (root, leaf) in [
            ("          not_after: \"2036-12-31T23:59:59Z\"", ""),
            ("", "          not_after: \"2099-12-31T23:59:59Z\""),
            (
                "          not_before: \"2027-01-01T00:00:00Z\"",
                "          validity_days: 9000",
            ),
        ] {
            let found = errors(root, leaf);
            assert!(found.is_empty(), "{root} / {leaf}: {found:?}");
        }
    }

    #[test]
    fn outlive_issuer_without_an_issuer_certificate_is_refused() {
        let found = errors(
            "          outlive_issuer: true",
            "          validity_days: 1",
        );
        assert_eq!(
            found,
            [
                "Step 'root': action 'issue_certificate': 'outlive_issuer' needs \
              reads.issuer_cert: without an issuer certificate there is no end to outlive"
            ]
        );
    }

    /// One `issue_certificate` step with the given `reads:` and `with:`
    /// lines, after a root certificate it may read.
    fn issuing(reads: &str, with: &str) -> Vec<String> {
        let yaml = chain("", "          validity_days: 1").replace(
            "      leaf:",
            &format!(
                r#"      step:
        action: issue_certificate
        backend: soft
        reads:
          signing_key: "${{artifact.key}}"
          csr: "${{artifact.csr}}"
{reads}
        with:
{with}
      leaf:"#
            ),
        );
        let (_, _, diags) = analyze_str(&format!(
            "{yaml}parameters:\n  crl:\n    type: string\n    default: http://crl.example/root.crl\n"
        ));
        diags.into_iter().map(|d| d.message).collect()
    }

    #[test]
    fn a_step_breaking_its_profile_is_refused() {
        for (reads, with, expected) in [
            (
                "",
                "          profile: sub_ca",
                "profile sub_ca needs reads.issuer_cert",
            ),
            (
                "          issuer_cert: \"${artifact.root_cert}\"",
                "          profile: root_ca",
                "profile root_ca signs itself",
            ),
            (
                "          issuer_cert: \"${artifact.root_cert}\"",
                "          profile: tls_server\n          extensions:\n            extended_key_usage: [client_auth]",
                "profile tls_server needs 'server_auth'",
            ),
            (
                "",
                "          profile: cabf_tls_root",
                "a root is valid for 2922 to 9132 days, and this one for 1",
            ),
            (
                "          issuer_cert: \"${artifact.root_cert}\"",
                "          profile: cabf_tls_sub_ca\n          extensions:\n            crl_distribution_points: [\"http://crl.example/root.crl\"]",
                "profile cabf_tls_sub_ca: needs 'certificate_policies'",
            ),
        ] {
            let with = format!("{with}\n          validity_days: 1");
            let found = issuing(reads, &with);
            assert!(
                matches!(found.as_slice(), [only] if only.contains(expected)),
                "{with}: {found:?}"
            );
        }
    }

    /// A value from a parameter is unknown until the run, so an entry
    /// holding one is not taken for an empty one.
    #[test]
    fn an_entry_from_a_parameter_is_left_to_the_run() {
        let found = issuing(
            "          issuer_cert: \"${artifact.root_cert}\"",
            "          profile: sub_ca\n          validity_days: 1\n          extensions:\n            authority_info_access:\n              ca_issuers: [\"${param.crl}\"]",
        );
        assert!(found.is_empty(), "{found:?}");
    }
}
