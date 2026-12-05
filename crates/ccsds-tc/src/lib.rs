//! CCSDS 232.0-B-4 TC Space Data Link Protocol frame codec and CLCW.
//!
//! Layer 1 of metal-ccsds. Specification: `docs/standards/tc-frame.md`.
//!
//! The Frame Length field holds the frame length minus one (232.0 §4.1.2.7); the API works in
//! total lengths and converts at the wire (GEN-053).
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
pub mod clcw;
pub mod config;
pub mod control;
pub mod delimit;
pub mod field;
pub mod format;
pub mod header;
mod security;
pub mod stream;
pub mod view;
pub mod writer;

pub use anomaly::TcAnomaly;
pub use checked::{Reason, check_frame};
pub use clcw::{Clcw, ClcwStatus, CopInEffect, FarmBCounter};
pub use config::{MapConfig, PhysicalChannelConfig, SegmentHeaderUse, VcConfig, VcTable};
pub use control::{ControlCommand, ControlOctets};
pub use delimit::{Delimited, FrameDelimiter, next_frame};
pub use format::TcFormat;
pub use header::{
    FrameFields, FrameType, MAX_FRAME_LEN, MIN_FRAME_LEN, PRIMARY_HEADER_LEN, SEGMENT_HEADER_LEN,
    SegmentHeader, SequenceFlags, TcFrameHeader, TcMapId, TcSpacecraftId, TcVcId,
};
pub use stream::{DiscardReason, FrameStream, IntakeItem, LenientFrameStream, TcIntake};
pub use view::TcFrame;
pub use writer::{FrameData, TcFrameWriter, TcPlan, encode};

/// Compiles and runs the examples in `README.md` as doctests; not part of the API.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
