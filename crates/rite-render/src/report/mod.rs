//! Post-ceremony report data from a verified [`StepFact`] transcript.
//!
//! [`data`] performs pure data extraction (`StepFact` stream + transcript
//! fingerprint → [`ReportData`]). The HTML rendering lives in the crate's
//! shared template engine; see [`crate::render_report`].
//!
//! [`StepFact`]: rite_model::transcript::StepFact

pub mod data;

pub use data::{
    KeyOrigin, ReportArtifact, ReportBackend, ReportData, ReportDeviation, ReportEntry, ReportKey,
    ReportMaterial, ReportMeasurement, ReportParam, ReportRole, ReportRunMeta, ReportStatus,
    ReportStep, ReportStepEvent, ReportWithheld, WithheldGroup, build_report_data,
    build_report_data_from_entries,
};
