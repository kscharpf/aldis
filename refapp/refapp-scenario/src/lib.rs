//! Scenario values and node interface of the metal-ccsds reference application.
//!
//! Specification: `docs/reference-application.md`. The values in [`generated`] come from
//! `refapp/scenario/scenario.json`, the one language-neutral scenario file (APP-107); the
//! [`node`] module defines the step contract every node implements (APP-090).
//!
//! `no_std`, because the flight node uses it (APP-102).
#![no_std]
#![forbid(unsafe_code)]

pub mod generated;
pub mod node;
pub mod table;
pub mod variant;

pub use metal_ccsds::core::crc::Crc16;
pub use metal_ccsds::core::ids::Apid;
pub use metal_ccsds::core::time::Duration;
pub use metal_ccsds::core::time::Instant;
pub use node::{Delivered, LinkUnit, Node, Output, StepInput};
pub use table::{TableId, TableLength};
pub use variant::Variant;
