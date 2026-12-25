//! Standard action library for Rite ceremonies.
//!
//! This crate provides the built-in action implementations:
//!
//! - **Verification**: `clock_check`, `confirm`, `check_value`, `oral_readback`, `machine_info`
//! - **Entry**: `enter_value`, `enter_secret`
//! - **Attestation**: `attest`
//! - **Crypto**: `generate_key`, `export_public`, `delete_key`, `wrap_key`, `unwrap_key`,
//!   `sign_data`, `verify_signature`
//! - **PKI**: `generate_csr`, `issue_certificate`
//! - **Sharing**: `split_secret`, `combine_shares`, `reveal`, `enter_share`
//!
//! # Backend integration
//!
//! All crypto and PKI actions require a backend; there are no software
//! fallbacks. For dry-run mode, configure a `MockBackend` in your
//! ceremony YAML.
//!
//! # Features
//!
//! - `verification`: verification actions (requires `subtle`, `sysinfo`)
//! - `attestation`: the `attest` statement, `attest_key`, and with `openssl`
//!   `verify_attestation`
//! - `crypto`: crypto actions (`generate_key`, `export_public`, `delete_key`, `wrap_key`,
//!   `unwrap_key`, `sign_data`, `verify_signature`)
//! - `pki`: PKI actions (`generate_csr`, `issue_certificate`; requires `x509-cert`, `signature`)
//! - `piv`: PIV smart-card actions (`piv_read_certificate`; requires PC/SC)
//! - `yubikey`: the `YubiKey` backend, which `attest_key` reaches (implies `piv`; requires PC/SC)
//! - `default`: all features enabled except the hardware backends (`piv`, `yubikey`)
//!
//! # Usage
//!
//! ```
//! use rite_stdlib::default_registry;
//!
//! let registry = default_registry();
//! ```
//!
//! # Stability
//!
//! Internal crate. This is an implementation detail of the `rite` CLI, with no
//! stable API and no semver guarantees across releases. Build against the
//! public `rite-sdk`, `rite-model`, or `rite-resolver` crates instead.

#![warn(missing_docs)]

pub mod backend;
mod params;
pub mod signatures;

#[cfg(feature = "attestation")]
pub mod attestation;
#[cfg(feature = "crypto")]
pub mod crypto;
pub mod entropy;
pub mod entry;
#[cfg(feature = "piv")]
pub mod piv;
#[cfg(feature = "pki")]
pub mod pki;
pub mod sharing;
#[cfg(feature = "verification")]
pub mod verification;

use std::sync::Arc;

use rite_runtime::{ActionRegistry, BackendFactory};

pub use backend::{
    MockBackend, check_backend_config, create_backend, default_backend_factory, is_built,
    rehearsal_anchors,
};

#[cfg(all(feature = "attestation", feature = "openssl"))]
pub use attestation::VerifyAttestationAction;
#[cfg(feature = "attestation")]
pub use attestation::{AttestAction, AttestKeyAction};
#[cfg(feature = "crypto")]
pub use crypto::{
    DecryptDataAction, DeleteKeyAction, EncryptDataAction, ExportPublicAction, GenerateKeyAction,
    ImportKeyAction, SignDataAction, UnwrapKeyAction, VerifySignatureAction, WrapKeyAction,
};
pub use entropy::GatherEntropyAction;
pub use entry::{AuthenticateAction, EndSessionAction, EnterSecretAction, EnterValueAction};
#[cfg(feature = "piv")]
pub use piv::PivReadCertificateAction;
#[cfg(feature = "pki")]
pub use pki::{GenerateCsrAction, IssueCertificateAction};
pub use sharing::{CombineSharesAction, EnterShareAction, RevealAction, SplitSecretAction};
#[cfg(feature = "verification")]
pub use verification::{
    CheckValueAction, ClockCheckAction, ConfirmAction, HostInfoScope, MachineInfoAction,
    OralReadbackAction, detect_platform, gather_environment, gather_host_info, network_snapshot,
    probe_report,
};

/// Create a new action registry with all standard-library actions registered.
#[must_use]
pub fn default_registry() -> ActionRegistry {
    let mut registry = ActionRegistry::new();
    register_stdlib(&mut registry);
    registry
}

/// Register all standard-library actions into an existing registry.
#[allow(unused_variables)]
pub fn register_stdlib(registry: &mut ActionRegistry) {
    #[cfg(feature = "verification")]
    {
        registry.register(Arc::new(ClockCheckAction));
        registry.register(Arc::new(ConfirmAction));
        registry.register(Arc::new(CheckValueAction));
        registry.register(Arc::new(OralReadbackAction));
        registry.register(Arc::new(MachineInfoAction));
    }

    #[cfg(feature = "attestation")]
    {
        registry.register(Arc::new(AttestAction));
        registry.register(Arc::new(AttestKeyAction));
        #[cfg(feature = "openssl")]
        registry.register(Arc::new(VerifyAttestationAction));
    }

    // Human-entropy gathering and typed entry have no optional dependencies,
    // so they are always available rather than gated behind a feature.
    registry.register(Arc::new(GatherEntropyAction));
    registry.register(Arc::new(EnterValueAction));
    registry.register(Arc::new(EnterSecretAction));
    // The PIN goes to whichever backend the step names, through a trait the
    // SDK defines, so it needs no device crate.
    registry.register(Arc::new(AuthenticateAction));
    registry.register(Arc::new(EndSessionAction));

    // The arithmetic is dependency-free and the randomness comes from
    // whichever backend the step names, so sharing needs no feature either.
    registry.register(Arc::new(SplitSecretAction));
    registry.register(Arc::new(RevealAction));
    registry.register(Arc::new(CombineSharesAction));
    registry.register(Arc::new(EnterShareAction));

    #[cfg(feature = "crypto")]
    {
        registry.register(Arc::new(GenerateKeyAction));
        registry.register(Arc::new(ImportKeyAction));
        registry.register(Arc::new(ExportPublicAction));
        registry.register(Arc::new(DeleteKeyAction));
        registry.register(Arc::new(WrapKeyAction));
        registry.register(Arc::new(UnwrapKeyAction));
        registry.register(Arc::new(EncryptDataAction));
        registry.register(Arc::new(DecryptDataAction));
        registry.register(Arc::new(SignDataAction));
        registry.register(Arc::new(VerifySignatureAction));
    }

    #[cfg(feature = "pki")]
    {
        registry.register(Arc::new(GenerateCsrAction));
        registry.register(Arc::new(IssueCertificateAction));
    }

    #[cfg(feature = "piv")]
    {
        registry.register(Arc::new(PivReadCertificateAction));
    }
}

/// Build the default [`BackendFactory`] closure.
///
/// Wraps [`default_backend_factory`] for convenience.
pub fn stdlib_backend_factory() -> BackendFactory {
    default_backend_factory()
}
