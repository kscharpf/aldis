//! CCSDS 133.1-B-3 Encapsulation Packet Protocol codec.
//!
//! Layer 1 of metal-ccsds. Specification: `docs/standards/encapsulation-packet.md`.
//!
//! Unlike the Space Packet, the Packet Length field holds the **total** packet length,
//! header included (133.1 §4.1.2.8.2); the API exposes it unchanged.
//!
//! metal-ccsds embeds no SANA registry: the valid EPI and extended-EPI sets (133.1 §4.1.2.3.3,
//! §4.1.2.6.4, §5 Table 5-1) are managed parameters the caller supplies in an [`EppConfig`]
//! (EPP-010; M1 D4, OI-06).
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
pub mod config;
pub mod field;
pub mod header;
pub mod view;
pub mod writer;

pub use anomaly::EppAnomaly;
pub use config::{CheckedDataLen, DataUnit, EpiSet, EppConfig, ExtendedEpiSet};
pub use header::{
    EncapsulationFields, EncapsulationHeader, Epi, EpiExtension, HeaderLen, HeaderSize, UserDefined,
};
pub use view::{EncapsulationPacket, ValidatedEncapsulationPacket};
pub use writer::{EncapsulationWriter, encode, idle};

/// Compiles and runs the examples in `README.md` as doctests; not part of the API.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
