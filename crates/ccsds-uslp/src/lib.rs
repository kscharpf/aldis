//! CCSDS 732.1-B-3 Unified Space Data Link Protocol frame codec.
//!
//! Layer 1 of metal-ccsds. Specification: `docs/standards/uslp-frame.md`.
//!
//! The Frame Length field holds the frame length minus one (732.1 §4.1.2.7); the API works in
//! total lengths and converts at the wire (GEN-053). The OCF is returned as an
//! [`Ocf`](ccsds_core::ocf::Ocf); a Type-1 Report (CLCW) is decoded with `ccsds-tc` (CMN-011,
//! M2 plan D7), and so is a TFDZ of COP-1 control commands (USLP-013, M2 plan D8). USLP-011,
//! which keeps truncated and non-truncated frames out of one C&S data unit, is a sending rule of
//! the multiplexing engine (M4).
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
pub mod checked;
pub mod config;
pub mod delimit;
pub mod field;
pub mod format;
pub mod header;
mod security;
pub mod stream;
pub mod tfdf;
pub mod truncated;
pub mod upid;
pub mod view;
pub mod writer;

pub use anomaly::UslpAnomaly;
pub use checked::{Reason, check_frame};
pub use config::{
    MapConfig, OcfUse, PhysicalChannelConfig, SecurityScope, TransferFrameType, TruncatedFrameLen,
    VcConfig, VcParams, VcTable,
};
pub use delimit::{Delimited, FrameDelimiter, next_frame};
pub use format::UslpFormat;
pub use header::{
    ChannelFields, FrameKind, MAX_FRAME_LEN, OID_VC, OID_VCID, PRIMARY_HEADER_LEN,
    SourceOrDestination, TRUNCATED_HEADER_LEN, UslpMapId, UslpPrimaryHeader, UslpSpacecraftId,
    UslpVcId, VcfCount, VcfCountLen,
};
pub use stream::{DiscardReason, FrameStream, IntakeItem, LenientFrameStream, UslpIntake};
pub use tfdf::{
    ConstructionRule, FIXED_TFDF_HEADER_LEN, FirstHeaderPointer, LastValidOctet, POINTER_NONE,
    PacketField, TfdfHeader, TfdzOffset, TfdzRule,
};
pub use truncated::UslpTruncatedFrame;
pub use upid::{UnassignedUpid, Upid};
pub use view::{UslpFrame, UslpFullFrame};
pub use writer::{
    FrameContent, FrameFields, UslpFrameWriter, UslpPlan, encode, encode_oid, encode_oid_galois,
    encode_truncated,
};

/// Compiles and runs the examples in `README.md` as doctests; not part of the API.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
