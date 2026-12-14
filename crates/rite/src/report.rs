//! `rite report`: generate an HTML post-ceremony report from a transcript.

use clap::Args as ClapArgs;
use std::path::{Path, PathBuf};

use crate::common::{BrandingArgs, ThemeArg, build_branding_or_exit, write_document};
use rite_render::report::{
    ReportEntry, ReportRunMeta, ReportWithheld, build_report_data_from_entries,
};
use rite_runtime::read_verified_transcript;

#[derive(ClapArgs, Debug)]
pub struct Args {
    /// Transcript file, run output directory, or evidence bundle
    ///
    /// Accepts a `transcript.jsonl` file, or a directory that contains one: the
    /// output directory of `rite run`, a bundle from `rite bundle create`, or a
    /// disclosure from `rite bundle disclose`.
    pub transcript: PathBuf,
    /// Output path (`-` for stdout)
    ///
    /// Defaults to `report.html` next to the transcript.
    #[arg(long, short)]
    pub output: Option<PathBuf>,
    /// Document theme
    #[arg(long, value_enum, default_value_t = ThemeArg::default())]
    pub theme: ThemeArg,
    #[command(flatten)]
    pub branding: BrandingArgs,
}

pub fn run(args: &Args) {
    let jsonl_path = resolve_transcript_path(&args.transcript);

    let loaded = match read_verified_transcript(&jsonl_path) {
        Ok(loaded) => loaded,
        Err(err) => {
            eoutln!(
                "rite report: could not read transcript at {}: {}",
                jsonl_path.display(),
                &err,
            );
            std::process::exit(1);
        }
    };

    let mut data =
        build_report_data_from_entries(ordered_entries(&loaded), loaded.fingerprint.as_str());
    data.run_meta = ReportRunMeta {
        producer: Some(loaded.header.producer.clone()),
        run_id: Some(loaded.header.run_id.clone()),
        dry_run: loaded.header.dry_run,
    };
    data.withheld = withheld(&loaded);
    let branding = build_branding_or_exit(&args.branding);
    let html =
        rite_render::render_report(&data, &branding, args.theme.into()).unwrap_or_else(|e| {
            eoutln!("rite report: failed to render report: {e}");
            std::process::exit(2);
        });

    let default = jsonl_path.with_file_name("report.html");
    write_document(&html, args.output.as_deref(), &default);
}

/// Merge disclosed facts and withheld lines back into their original
/// transcript line order, so the report places redaction marks where each
/// withheld fact was recorded.
fn ordered_entries(loaded: &rite_runtime::LoadedTranscript) -> Vec<ReportEntry<'_>> {
    let mut positioned: Vec<(usize, ReportEntry<'_>)> =
        Vec::with_capacity(loaded.facts.len().saturating_add(loaded.withheld.len()));
    for timed in &loaded.facts {
        positioned.push((
            timed.line,
            ReportEntry::Fact {
                at: timed.at,
                fact: &timed.fact,
            },
        ));
    }
    for line in &loaded.withheld {
        let level = loaded
            .header
            .levels
            .iter()
            .find(|(_, declared)| **declared == line.level)
            .map_or_else(|| line.level.to_string(), |(name, _)| name.clone());
        positioned.push((line.line, ReportEntry::Withheld { level }));
    }
    positioned.sort_by_key(|(line, _)| *line);
    positioned.into_iter().map(|(_, entry)| entry).collect()
}

/// What a disclosed transcript withholds, by count and by level name, or
/// `None` for a complete one.
fn withheld(loaded: &rite_runtime::LoadedTranscript) -> Option<ReportWithheld> {
    if loaded.withheld.is_empty() {
        return None;
    }
    let levels: std::collections::BTreeSet<_> =
        loaded.withheld.iter().map(|line| line.level).collect();
    let name = |level: rite_model::Level| {
        loaded
            .header
            .levels
            .iter()
            .find(|(_, declared)| **declared == level)
            .map_or_else(|| level.to_string(), |(name, _)| name.clone())
    };
    Some(ReportWithheld {
        facts: loaded.withheld.len(),
        levels: levels.into_iter().map(name).collect(),
    })
}

/// Accept either the JSONL file directly or the parent output directory.
fn resolve_transcript_path(input: &Path) -> PathBuf {
    if input.is_dir() {
        input.join("transcript.jsonl")
    } else {
        input.to_path_buf()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rite_model::{RoleId, StepFact};
    use rite_runtime::test_support::{ceremony_started, write_transcript};
    use rite_runtime::{disclose_transcript, verify_jsonl};

    #[test]
    fn a_disclosure_states_what_it_withholds() {
        let tmp = tempfile::tempdir().expect("tempdir");
        write_transcript(
            tmp.path(),
            &[
                ceremony_started("Report test"),
                StepFact::RoleAssigned {
                    role: RoleId::new("operator"),
                    person: "Alice".to_string(),
                },
                StepFact::CeremonyCompleted {},
            ],
        )
        .expect("transcript");
        let complete = std::fs::read_to_string(tmp.path().join("transcript.jsonl")).expect("read");
        assert_eq!(withheld(&verify_jsonl(&complete).expect("verify")), None);

        let public = disclose_transcript(&complete, rite_model::Level::PUBLIC).expect("disclose");
        let verified_public = verify_jsonl(&public).expect("verify");
        assert_eq!(
            withheld(&verified_public),
            Some(ReportWithheld {
                facts: 1,
                levels: vec!["confidential".to_string()],
            })
        );

        // `ordered_entries` places the withheld RoleAssigned between CeremonyStarted
        // and CeremonyCompleted in original transcript line order.
        let entries = ordered_entries(&verified_public);
        let [first, second, third] = entries.as_slice() else {
            panic!("expected 3 entries, got {}", entries.len());
        };
        assert!(matches!(
            first,
            ReportEntry::Fact {
                fact: StepFact::CeremonyStarted { .. },
                ..
            }
        ));
        assert!(matches!(
            second,
            ReportEntry::Withheld { level } if level == "confidential"
        ));
        assert!(matches!(
            third,
            ReportEntry::Fact {
                fact: StepFact::CeremonyCompleted {},
                ..
            }
        ));
    }
}
