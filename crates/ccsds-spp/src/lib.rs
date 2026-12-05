//! CCSDS 133.0-B-2 Space Packet Protocol codec.
//!
//! Layer 1 of metal-ccsds. Specification: `docs/standards/space-packet.md`.
//!
//! The Packet Data Length field holds the data field length minus one (133.0 §4.1.3.5); the API
//! works in data field and total packet lengths and converts at the wire.
//!
//! # Features
//!
//! None by default (GEN-005).
//!
//! - `time`: the typed time secondary header, `SecondaryHeaderLayout::Time` with
//!   `TimeHeaderLayout`, whose Time Code Field is decoded with `ccsds-time` (133.0 §4.1.4.2.2,
//!   SPP-008). Without it a secondary header is opaque octets (133.0 §4.1.4.2.1, SPP-007), and
//!   the crate does not depend on `ccsds-time`.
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
pub mod idle;
mod kernel;
pub mod octet;
pub mod secondary;
pub mod segment;
pub mod sequence;
pub mod view;
pub mod writer;

pub use anomaly::SppAnomaly;
pub use config::{PacketData, SppConfig};
pub use header::{
    MAX_PACKET_LEN, MIN_PACKET_LEN, PRIMARY_HEADER_LEN, PacketFields, PacketType, SequenceFlags,
    SpacePacketHeader,
};
pub use idle::IdlePacket;
pub use octet::OctetStringEncoder;
#[cfg(feature = "time")]
pub use secondary::TimeHeaderLayout;
pub use secondary::{SecondaryHeaderLayout, SplitPacket};
pub use segment::{
    Discard, Discarded, Outcome, Reassembler, ReassemblerState, Segmenter, SegmenterState, Status,
};
pub use sequence::{SequenceCounter, SequenceTracker, Tracked};
pub use view::SpacePacket;
pub use writer::{SpacePacketWriter, encode};

/// Compiles and runs the examples in `README.md` as doctests; not part of the API.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
