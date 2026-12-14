//! Offline checks that each issued certificate carries the serial drawn for
//! it from the ceremony entropy source.
//!
//! `issue_certificate` records two facts about one serial: the `entropy_drawn`
//! value, which `verify_entropy` re-derives from the seed, and the serial read
//! back from the signed certificate, in the step's `backend_operation`. Re-
//! deriving the first proves nothing about the certificate unless the two
//! agree, so this module compares them, and compares the drawn value with the
//! certificate file too when the run directory holds it.
//!
//! The values are compared as numbers. DER writes an INTEGER in its fewest
//! octets, so a 16-byte draw that starts with a zero octet is shorter in the
//! certificate.

use std::path::Path;

use rite_model::{CERT_SERIAL_PURPOSE, StepFact, StepId};
use rite_runtime::path_draws;
use rite_sdk::CertificateDer;

use crate::verify::read_artifact;

/// What was concluded about one issued certificate.
#[derive(Debug)]
pub struct SerialCheck {
    /// Step that issued the certificate.
    pub step: String,
    /// Outcome of the comparison.
    pub status: SerialStatus,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SerialStatus {
    /// The drawn serial equals the recorded one, and the certificate file's
    /// when it is present.
    Matched {
        /// Whether the certificate file was read and compared as well.
        file_compared: bool,
    },
    /// The certificate's serial is not the drawn value, or none was drawn.
    Mismatch {
        /// What disagrees.
        detail: String,
    },
    /// Nothing holds the certificate's serial: it did not read back when it
    /// was issued, which failed the step, and its file is not present.
    Unchecked,
}

impl SerialStatus {
    /// Whether this outcome fails verification.
    #[must_use]
    pub fn failed(&self) -> bool {
        matches!(self, SerialStatus::Mismatch { .. })
    }
}

impl SerialCheck {
    /// One line for the verifier's output.
    #[must_use]
    pub fn describe(&self) -> String {
        match &self.status {
            SerialStatus::Matched {
                file_compared: true,
            } => format!(
                "{}: ok (the certificate carries the serial drawn from the entropy source)",
                self.step
            ),
            SerialStatus::Matched {
                file_compared: false,
            } => format!(
                "{}: ok (the recorded serial is the one drawn from the entropy source; \
                 certificate file not present)",
                self.step
            ),
            SerialStatus::Mismatch { detail } => format!("{}: MISMATCH: {detail}", self.step),
            SerialStatus::Unchecked => format!(
                "{}: unchecked (the certificate did not read back and its file is not present)",
                self.step
            ),
        }
    }

    /// Whether this check failed verification.
    #[must_use]
    pub fn failed(&self) -> bool {
        self.status.failed()
    }
}

/// Check every certificate the transcript records as issued.
///
/// Without a run directory, only the transcript's two records of the serial
/// are compared.
#[must_use]
pub fn check_serials(dir: Option<&Path>, facts: &[&StepFact]) -> Vec<SerialCheck> {
    facts
        .iter()
        .filter_map(|fact| match fact {
            StepFact::BackendOperation {
                step,
                kind,
                outputs,
                ..
            } if kind == "issue_certificate" => Some(SerialCheck {
                step: step.as_str().to_string(),
                status: check_one(dir, facts, step, outputs),
            }),
            _ => None,
        })
        .collect()
}

fn check_one(
    dir: Option<&Path>,
    facts: &[&StepFact],
    step: &StepId,
    outputs: &serde_json::Value,
) -> SerialStatus {
    let Some(drawn) = drawn_serial(facts, step) else {
        return mismatch("no serial was drawn from the entropy source for this step");
    };
    let Some(drawn) = number_from_hex(drawn) else {
        return mismatch("the drawn serial is not hex");
    };

    let recorded = outputs.get("serial");
    match recorded {
        Some(recorded) => match recorded.as_str().and_then(number_from_hex) {
            None => return mismatch("the recorded serial is not hex"),
            Some(recorded) if recorded != drawn => {
                return mismatch("the recorded serial is not the drawn value");
            }
            Some(_) => {}
        },
        // A certificate that did not read back records an error in place of
        // the serial; the file, when present, can still be compared.
        None if outputs.get("read_back_error").is_some() => {}
        None => return mismatch("the operation records no serial"),
    }

    match dir
        .and_then(|dir| certificate_file(dir, facts, step))
        .transpose()
    {
        Err(detail) => mismatch(&detail),
        Ok(Some(serial)) if serial != drawn => {
            mismatch("the certificate's serial is not the drawn value")
        }
        Ok(Some(_)) => SerialStatus::Matched {
            file_compared: true,
        },
        Ok(None) if recorded.is_some() => SerialStatus::Matched {
            file_compared: false,
        },
        Ok(None) => SerialStatus::Unchecked,
    }
}

/// The hex value `step` drew for its serial.
fn drawn_serial<'a>(facts: &[&'a StepFact], step: &StepId) -> Option<&'a str> {
    facts.iter().find_map(|fact| match fact {
        StepFact::EntropyDrawn { path, value, .. }
            if path_draws(path, step, CERT_SERIAL_PURPOSE) =>
        {
            Some(value.as_str())
        }
        _ => None,
    })
}

/// The serial of the certificate file `step` wrote, as a number, if it wrote
/// one that is present.
///
/// Whether the file matches its recorded digest is the artifact check's
/// business; this one reads what is there.
fn certificate_file(
    dir: &Path,
    facts: &[&StepFact],
    step: &StepId,
) -> Option<Result<Vec<u8>, String>> {
    let file = facts.iter().find_map(|fact| match fact {
        StepFact::ArtifactWritten {
            step: written_by,
            file,
            ..
        } if written_by == step => Some(file.as_str()),
        _ => None,
    })?;
    let bytes = read_artifact(dir, file)?;
    Some(
        CertificateDer::from_key_material(&bytes)
            .and_then(|certificate| certificate.serial_number())
            .map(without_leading_zeros)
            .map_err(|e| format!("the certificate file does not read: {e}")),
    )
}

/// An unsigned number written in hex, without its leading zero octets, so two
/// encodings of one number compare equal.
fn number_from_hex(text: &str) -> Option<Vec<u8>> {
    base16ct::mixed::decode_vec(text)
        .ok()
        .map(without_leading_zeros)
}

fn without_leading_zeros(mut octets: Vec<u8>) -> Vec<u8> {
    let start = octets
        .iter()
        .position(|&octet| octet != 0)
        .unwrap_or(octets.len());
    octets.drain(..start);
    octets
}

fn mismatch(detail: &str) -> SerialStatus {
    SerialStatus::Mismatch {
        detail: detail.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rite_model::StepId;
    use serde_json::json;

    fn drawn(step: &str, value: &str) -> StepFact {
        StepFact::EntropyDrawn {
            step: StepId::new(step),
            path: format!("0/{step}/cert-serial"),
            value: value.to_string(),
        }
    }

    fn issued(step: &str, outputs: &serde_json::Value) -> StepFact {
        serde_json::from_value(json!({
            "type": "backend_operation",
            "step": step,
            "backend": "openssl",
            "kind": "issue_certificate",
            "inputs": {},
            "outputs": outputs,
        }))
        .expect("a backend_operation fact")
    }

    /// The status of the one certificate `facts` record as issued.
    fn status(facts: &[StepFact]) -> SerialStatus {
        let facts: Vec<&StepFact> = facts.iter().collect();
        let mut checks = check_serials(None, &facts).into_iter();
        let check = checks.next().expect("one issued certificate");
        assert!(checks.next().is_none(), "one issued certificate");
        check.status
    }

    #[test]
    fn a_serial_equal_to_the_draw_passes() {
        let status = status(&[
            drawn("issue", "8a0102030405060708090a0b0c0d0e0f"),
            issued(
                "issue",
                &json!({ "serial": "8a0102030405060708090a0b0c0d0e0f" }),
            ),
        ]);
        assert_eq!(
            status,
            SerialStatus::Matched {
                file_compared: false
            }
        );
    }

    #[test]
    fn leading_zero_octets_are_not_part_of_the_number() {
        // DER drops the leading zero octets of a draw that starts with them.
        let status = status(&[
            drawn("issue", "0000aa0102030405060708090a0b0c0d"),
            issued(
                "issue",
                &json!({ "serial": "aa0102030405060708090a0b0c0d" }),
            ),
        ]);
        assert!(!status.failed());
    }

    #[test]
    fn a_serial_other_than_the_draw_fails() {
        let status = status(&[
            drawn("issue", "8a0102030405060708090a0b0c0d0e0f"),
            issued(
                "issue",
                &json!({ "serial": "8a0102030405060708090a0b0c0d0e10" }),
            ),
        ]);
        assert!(status.failed());
    }

    #[test]
    fn a_certificate_without_a_draw_fails() {
        let status = status(&[issued("issue", &json!({ "serial": "01" }))]);
        assert!(status.failed());
    }

    #[test]
    fn a_draw_from_another_step_does_not_count() {
        let status = status(&[
            drawn("other", "01"),
            issued("issue", &json!({ "serial": "01" })),
        ]);
        assert!(status.failed());
    }

    #[test]
    fn a_certificate_that_did_not_read_back_is_unchecked() {
        let status = status(&[
            drawn("issue", "01"),
            issued("issue", &json!({ "read_back_error": "does not parse" })),
        ]);
        assert_eq!(status, SerialStatus::Unchecked);
        assert!(!status.failed());
    }

    #[test]
    fn a_record_with_neither_a_serial_nor_a_read_back_error_fails() {
        let status = status(&[drawn("issue", "01"), issued("issue", &json!({}))]);
        assert!(status.failed());
    }

    #[test]
    fn a_recorded_serial_that_is_not_text_fails() {
        let status = status(&[
            drawn("issue", "01"),
            issued(
                "issue",
                &json!({ "serial": 1, "read_back_error": "does not parse" }),
            ),
        ]);
        assert!(status.failed());
    }
}
