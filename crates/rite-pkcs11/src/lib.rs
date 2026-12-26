//! PKCS#11 backend for Rite ceremonies.
//!
//! # Scope
//!
//! A session against a vendor module: it reports what the token is, what
//! mechanisms it offers, and what a key it holds is permitted to do; it logs
//! in as the token's user, generates, imports and destroys keys, signs, and
//! moves keys and data keys in and out under other keys. The token does the
//! cryptography: this crate implements none.
//!
//! The reason to build it in this order is that the wrapping model rests on
//! claims about PKCS#11 that nothing in this workspace could test: that
//! `C_WrapKey` refuses a non-extractable key, that its output is raw mechanism
//! bytes rather than a CMS structure, and that `CKA_WRAP` gates wrapping. The
//! tests under `tests/` answer those against a real token, so the claims
//! become measurements before the transcript format freezes around them.
//!
//! # Stability
//!
//! Internal crate. This is an implementation detail of the `rite` CLI, with no
//! stable API and no semver guarantees across releases. Build against the
//! public `rite-sdk`, `rite-model`, or `rite-resolver` crates instead.

#![warn(missing_docs)]

mod backend;
mod config;
mod error;
mod keys;
mod objects;
mod transport;

pub use backend::Pkcs11TokenBackend;
pub use config::Pkcs11Config;
