//! Foundation types and shared algorithms for metal-ccsds.
//!
//! Layer 0 of metal-ccsds. Specification: `docs/standards/common-link-features.md`,
//! `docs/02-design-rules.md`, and `docs/03-api-model.md`.
//!
//! # Codec-facing tier
//!
//! The items of this crate that exist for the metal-ccsds codec and engine crates and that an
//! integrator does not need are its **codec-facing tier** (GEN-082). It is the modules [`bits`]
//! and [`container`], whose items a minor release may change incompatibly, and the traits that
//! only an metal-ccsds crate implements, to which a minor release may add a required item and which
//! no one implements outside the metal-ccsds crates (unsupported): [`format::FrameFormat`],
//! [`format::PhysicalChannel`], [`writer::FramePlan`], [`writer::FinishPlan`],
//! [`writer::VariablePlan`], [`stream::Delimiter`], and [`stream::StreamFrame`]. Every other
//! public item is integrator-facing, and GEN-080 applies to it in full. The metal-ccsds crates are
//! released at one version and each depends on the others at exactly that version, so that a
//! change of the codec-facing tier cannot break a build that uses only integrator-facing items.
//!
//! `no_std`, no allocation, no `unsafe`, and no panics on any input (GEN-010, GEN-020, GEN-070).
#![no_std]
#![forbid(unsafe_code)]
// Coverage runs exclude test modules (VER-024); `coverage_nightly` is set by cargo-llvm-cov.
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]
#![cfg_attr(docsrs, feature(doc_auto_cfg))]

pub mod anomaly;
pub mod bits;
pub mod checked;
pub mod container;
pub mod cop;
pub mod counter;
pub mod crc;
pub mod engine;
pub mod error;
pub mod field;
pub mod finishing;
pub mod format;
pub mod ids;
pub mod integrity;
mod kernel;
pub mod layout;
pub mod lookup;
pub mod mode;
pub mod ocf;
pub mod oid;
pub mod output;
pub mod plain;
pub mod security;
pub mod stream;
pub mod time;
pub mod writer;

pub use anomaly::{Anomaly, AnomalySet};
pub use checked::{Check, CheckBytes, Checked, Rejection};
pub use cop::{BypassFlag, ControlCommandFlag, CopFrameKind};
pub use error::{Error, ErrorDetail, ErrorKind, FieldId, Result};
pub use format::{FrameFormat, PhysicalChannel};
pub use mode::{DecodeMode, Lenient};
pub use output::OutputBuffer;
pub use plain::{Plain, SecuritySlices};

/// Compiles and runs the examples in `README.md` as doctests; not part of the API.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
