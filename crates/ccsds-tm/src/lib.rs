//! CCSDS 132.0-B-3 TM Space Data Link Protocol frame codec.
//!
//! Layer 1 of metal-ccsds. Specification: `docs/standards/tm-frame.md`.
//!
//! The OCF is returned as an [`Ocf`](ccsds_core::ocf::Ocf); a Type-1 Report (CLCW) is decoded
//! with `ccsds-tc` (CMN-011, M2 plan D7).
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
mod checked;
pub mod config;
pub mod field;
pub mod format;
pub mod header;
mod security;
pub mod view;
pub mod writer;

pub use anomaly::TmAnomaly;
pub use config::{
    DataFieldContent, MAX_FRAME_LEN, NoSdls, TmMasterChannelConfig, TmPhysicalChannelConfig,
    TmVirtualChannelConfig, security_layout,
};
pub use format::TmFormat;
pub use header::{
    DataFieldStatus, FirstHeaderPointer, FshLen, McFrameCount, PacketOffset, PacketPointer,
    SegmentLengthId, TmPrimaryHeader, VcFrameCount,
};
pub use view::{TmFrame, UncheckedTmFrame};
pub use writer::{
    TmFrameContent, TmFrameFields, TmFrameWriter, TmPlan, encode, encode_oid, encode_oid_galois,
};

/// Compiles and runs the examples in `README.md` as doctests; not part of the API.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
