//! CCSDS 301.0-B-4 Time Code Formats (CUC, CDS, CCS, ASCII).
//!
//! Layer 1 of metal-ccsds. Specification: `docs/standards/time-codes.md`.
//!
//! No operation reads a clock or a time zone (TIME-004). CUC Level 1 is TAI-based with no leap
//! seconds (TIME-014); CDS and CCS are UTC-based, and leap-second handling is the caller's
//! responsibility (TIME-022).
//!
//! # Features
//!
//! None by default (GEN-005).
//!
//! `no_std`, no allocation, no `unsafe`, and no panics on any input (GEN-010, GEN-020,
//! GEN-070).
#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]
#![cfg_attr(docsrs, feature(doc_auto_cfg))]

pub mod anomaly;
pub mod ascii;
pub mod calendar;
pub mod ccs;
pub mod cds;
pub mod code;
pub mod convert;
pub mod cuc;
mod cuc_kernel;
pub mod field;
pub mod pfield;
mod util;

pub use anomaly::TimeAnomaly;
pub use ascii::{
    AsciiFormat, AsciiOptions, AsciiSubset, AsciiTime, Fraction, MAX_ASCII_LEN, MAX_FRACTION_DIGITS,
};
pub use calendar::{CalendarDate, Day, Hour, Minute, Month, Second, Year};
pub use ccs::{Ccs, CcsFormat, CcsValue, CcsVariation};
pub use cds::{
    Cds, CdsDayLen, CdsEpoch, CdsFormat, CdsSubMs, CdsValue, Micros, MsOfDay, Picos, SubMillis,
};
pub use code::{
    Agency, AgencyFormat, Decoded, TimeCode, TimeFormat, decode_implicit, decode_implicit_lenient,
    decode_with_pfield, decode_with_pfield_lenient,
};
pub use convert::UtcInstant;
pub use cuc::{Cuc, CucEpoch, CucFormat, CucValue};
pub use pfield::{PField, PFieldTail, ReservedPField, TimeCodeId};

/// Compiles and runs the examples in `README.md` as doctests; not part of the API.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
