//! Facade crate re-exporting the metal-ccsds crates behind feature flags.
//!
//! Specification: `docs/01-architecture.md` §2 and `docs/profiles/rust.md` §2. No features are
//! enabled by default, and the facade builds with none for a `no_std` target (GEN-005). Each
//! crate feature re-exports one crate as a module of the same name; a mission enables only the
//! standards it uses, so it compiles and qualifies only those crates (GEN-002, GEN-003).
//!
//! # Features
//!
//! | Feature | Re-exports | Standard | Requirements |
//! |---|---|---|---|
//! | `core` | `metal_ccsds::core` (`ccsds-core`): errors, bit fields, identifiers, CRC, counters, security hooks | Common link features, `docs/standards/common-link-features.md` | CMN-001…CMN-041, and the GEN and API requirements `ccsds-core` implements |
//! | `time` | `metal_ccsds::time` (`ccsds-time`): CUC, CDS, CCS, and ASCII time codes, conversions | 301.0 §3 | TIME-001…TIME-034 |
//! | `spp` | `metal_ccsds::spp` (`ccsds-spp`): Space Packet codec; a secondary header is opaque octets | 133.0 §3.4, §4.1–4.3, §5.2 | SPP-001…SPP-007, SPP-009…SPP-013 |
//! | `spp-time` | `spp` and `time`, and turns on the `time` feature of `ccsds-spp`: the typed time secondary header, `metal_ccsds::spp::TimeHeaderLayout` | 133.0 §4.1.4.2.2 | SPP-008 |
//! | `epp` | `metal_ccsds::epp` (`ccsds-epp`): Encapsulation Packet codec | 133.1 §4.1–4.3, §5 | EPP-001…EPP-012 |
//! | `tm` | `metal_ccsds::tm` (`ccsds-tm`): TM Transfer Frames | 132.0 | TM-001…TM-011 |
//! | `tc` | `metal_ccsds::tc` (`ccsds-tc`): TC Transfer Frames, CLCW | 232.0 | TC-001…TC-031 |
//! | `aos` | `metal_ccsds::aos` (`ccsds-aos`): AOS Transfer Frames | 732.0 | AOS-001…AOS-020 |
//! | `uslp` | `metal_ccsds::uslp` (`ccsds-uslp`): USLP Transfer Frames, truncated frames, delimiting, validation | 732.1 | USLP-001…USLP-017 |
//! | `sync` | `metal_ccsds::sync` (`ccsds-sync`): ASM attach, pseudo-randomizer, ASM search engine | 131.0 §9, §10 | SYNC-001…SYNC-020 |
//! | `sdls` | `metal_ccsds::sdls` (`ccsds-sdls`): SDLS Security Header/Trailer, SA table, AAD masking, `ApplySecurity`/`ProcessSecurity`, pluggable AEAD | 355.0-B-2 | API-070…API-075 |
//! | `link` | `metal_ccsds::link` (`ccsds-link`): sending and receiving engines | `docs/04-engines.md` | LNK-001…LNK-082 |
//! | `cop1` | `metal_ccsds::cop1` (`ccsds-cop1`): FOP-1 and FARM-1 | 232.1 | COP-001…COP-041 |
//! | `spp`, `epp`, `tm`, `tc`, `aos`, `uslp` with `link` or `cop1` | The same feature of `ccsds-link`, and of `ccsds-cop1` for `uslp`: the engines of that standard | — | GEN-008 |
//! | `full` | Every crate above and `spp-time`; the engine features follow from the codec features | — | — |
//!
//! Requirement GEN-008: `spp`, `epp`, `tm`, `aos`, `tc`, and `uslp` also enable the same-named
//! feature of `ccsds-link` when `link` is enabled, and `uslp` that of `ccsds-cop1` when `cop1`
//! is enabled (weak dependency features, so they enable neither crate): `link` with `tm` has
//! the TM engines, and `cop1` has `Fop1` and `Farm1` (`ccsds-tc` is always a dependency of
//! `ccsds-cop1`). No engine is built for a standard that is not selected.
//!
//! Requirement GEN-009: the packet engines of `ccsds-link` build with `spp`, `epp`, or both, so
//! `features = ["link", "tm", "spp"]` has `PacketGenerator<Tm>` and `PacketExtractor<Tm>`, and
//! `epp` alone has them too. USLP fills a fixed-length data field with an Encapsulation Idle
//! Packet (LNK-013, LNK-063), so `features = ["link", "uslp", "spp"]` gives no
//! `PacketGenerator<Uslp>` or `PacketExtractor<Uslp>`: add `epp`. The `MapSegmenter` and the
//! `MapReassembler` over USLP serve only variable-length frames and need `spp` alone.
//!
//! `spp` alone keeps `ccsds-time` out of the build; `spp-time` brings it in only for the time
//! secondary header (GEN-002).
#![no_std]
#![forbid(unsafe_code)]

/// AOS Space Data Link Protocol frames (732.0; AOS-001…AOS-020). Feature `aos`.
#[cfg(feature = "aos")]
pub use ccsds_aos as aos;
/// COP-1: FOP-1 and FARM-1 (232.1; COP-001…COP-041). Feature `cop1`.
#[cfg(feature = "cop1")]
pub use ccsds_cop1 as cop1;
/// Foundation types and shared algorithms (common link features; CMN-001…CMN-041). Feature
/// `core`.
#[cfg(feature = "core")]
pub use ccsds_core as core;
/// Output buffer abstraction for write-only caller memory (API-061, CABI-022, GEN-071). Feature
/// `core`.
#[cfg(feature = "core")]
pub use ccsds_core::OutputBuffer;
/// Encapsulation Packet Protocol (133.1 §4.1–4.3, §5; EPP-001…EPP-012). Feature `epp`.
#[cfg(feature = "epp")]
pub use ccsds_epp as epp;
/// Sending and receiving engines (`docs/04-engines.md`; LNK-001…LNK-082). Feature `link`.
#[cfg(feature = "link")]
pub use ccsds_link as link;
/// Space Data Link Security Protocol (355.0-B-2; API-070…API-075). Feature `sdls`.
#[cfg(feature = "sdls")]
pub use ccsds_sdls as sdls;
/// Space Packet Protocol (133.0 §3.4, §4.1–4.3, §5.2; SPP-001…SPP-013). Feature `spp`; the
/// time secondary header (133.0 §4.1.4.2.2, SPP-008) also needs feature `spp-time`.
#[cfg(feature = "spp")]
pub use ccsds_spp as spp;
/// TM synchronization: ASM, CADU, pseudo-randomizer (131.0 §9, §10; SYNC-001…SYNC-020).
/// Feature `sync`.
#[cfg(feature = "sync")]
pub use ccsds_sync as sync;
/// TC Space Data Link Protocol frames and the CLCW (232.0; TC-001…TC-031). Feature `tc`.
#[cfg(feature = "tc")]
pub use ccsds_tc as tc;
/// Time Code Formats (301.0 §3; TIME-001…TIME-034). Feature `time`.
#[cfg(feature = "time")]
pub use ccsds_time as time;
/// TM Space Data Link Protocol frames (132.0; TM-001…TM-011). Feature `tm`.
#[cfg(feature = "tm")]
pub use ccsds_tm as tm;
/// Unified Space Data Link Protocol frames (732.1; USLP-001…USLP-017). Feature `uslp`.
#[cfg(feature = "uslp")]
pub use ccsds_uslp as uslp;

/// Compiles and runs the example in `README.md` as a doctest; not part of the API. The example
/// uses the modules `core` and `spp`.
#[cfg(all(doctest, feature = "core", feature = "spp"))]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
