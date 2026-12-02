//! C ABI of the `ChannelMux` (LNK-030…LNK-036, LNK-076, LNK-082, LNK-003, CABI-030…032, CABI-040;
//! M4 plan D4, WP-7c).
//!
//! The engine is one opaque handle (`aldis_channel_mux_t`) in the pattern of the generation and
//! receiving engines of [`crate::link`]: the caller declares the typed
//! storage, `_init` places the engine of the protocol named in the configuration in it, and every
//! input is one `_step` call that returns the actions of the input in a fixed-capacity actions
//! struct. The octets of a frame go to the caller's `out` area and the action holds the
//! `aldis_range_t` of the frame and of its Security Header, data field, and Security Trailer
//! (API-061, LNK-035). The status is a read-only call (API-056); the engine has no timer, so
//! `_step` takes no time (API-053). A failed call leaves the engine as it was and writes no
//! actions (API-058).
//!
//! **Protocol.** The first member of the configuration names the protocol (`protocol`, an
//! `ALDIS_LINK_PROTOCOL_*` constant): TM, AOS, or USLP with fixed-length frames. TC is
//! `ALDIS_ERR_INVALID_CONFIG` on `link_protocol`. `protocol` is the tag of the configuration: a
//! member is read only by the protocols its doc names, and a member of another protocol may hold
//! any value (CABI-040; OI-92). Only the first `vc_count` entries of `vcs` are read.
//!
//! **Capacities.** The engine serves `ALDIS_LINK_MAX_VIRTUAL_CHANNELS` VCs of frames of at most
//! `ALDIS_LINK_MAX_FRAME_OCTETS` octets (CABI-030); it is built in place (`crate::handle::place`,
//! OI-91), so its field slots are not on the stack.

use core::fmt::Debug;

#[cfg(feature = "aos")]
use aldis::aos::{
    AosEdition, AosPhysicalChannelConfig, AosVirtualChannelConfig, DataFieldContent as AosContent,
};
use aldis::core::ids::{MapId, SpacecraftId, VcId};
use aldis::core::layout::OCF_LEN;
use aldis::core::security::SecurityLayout;
use aldis::core::{Error, ErrorKind, Result, field};
use aldis::link::common::Qos;
#[cfg(feature = "aos")]
use aldis::link::mux::AosChannel;
#[cfg(feature = "aos")]
use aldis::link::mux::AosVc;
#[cfg(feature = "tm")]
use aldis::link::mux::TmChannel;
#[cfg(feature = "tm")]
use aldis::link::mux::TmOffer;
#[cfg(feature = "tm")]
use aldis::link::mux::TmVc;
#[cfg(feature = "uslp")]
use aldis::link::mux::UslpChannel;
#[cfg(feature = "uslp")]
use aldis::link::mux::UslpOffer;
#[cfg(feature = "uslp")]
use aldis::link::mux::UslpVc;
use aldis::link::mux::{
    CHANNEL_MUX_MAX_ACTIONS, ChannelMux, ChannelMuxBuffers, ChannelMuxConfig, ChannelMuxHead, Cop,
    FrameClass, Fsh, MAX_FSH_DATA, MuxActions, MuxInput, MuxOutput, MuxProtocol, MuxStatus, Offer,
    Scope, VcConfig,
};
use aldis::link::policy::{MuxPolicy, Weight};
#[cfg(feature = "aos")]
use aldis::link::protocol::Aos;
use aldis::link::protocol::Route;
#[cfg(feature = "tm")]
use aldis::link::protocol::Tm;
#[cfg(feature = "uslp")]
use aldis::link::protocol::Uslp;
#[cfg(feature = "tm")]
use aldis::tm::{
    DataFieldContent, FirstHeaderPointer, TmPhysicalChannelConfig, TmVirtualChannelConfig,
};
#[cfg(feature = "uslp")]
use aldis::uslp::{
    OcfUse, PhysicalChannelConfig as UslpPhysical, SecurityScope, SourceOrDestination,
    TransferFrameType, VcConfig as UslpVcConfig, VcParams, VcfCountLen,
};

use super::common::range;
use super::common::{aldis_link_content, aldis_link_scope};
use crate::abi::{self, Out, flag};
use crate::capacities::{ALDIS_LINK_MAX_FRAME_OCTETS, ALDIS_LINK_MAX_VIRTUAL_CHANNELS};
use crate::handle::{self, InPlace, Storage};
#[cfg(feature = "aos")]
use crate::link::aos_params;
use crate::link::{
    aldis_link_channel_t, aldis_link_occupancy_t, aldis_link_protocol, protocol, protocol_tag, qos,
    unsupported_protocol,
};
use crate::mirror::{mirror, parse};
use crate::range::aldis_range_t;

/// The frame capacity of the engine: `ALDIS_LINK_MAX_FRAME_OCTETS` (CABI-030).
const F: usize = ALDIS_LINK_MAX_FRAME_OCTETS;
/// The VC capacity of the engine: `ALDIS_LINK_MAX_VIRTUAL_CHANNELS` (CABI-030).
const V: usize = ALDIS_LINK_MAX_VIRTUAL_CHANNELS;

/// The most actions one `aldis_channel_mux_step` returns (LNK-074): a frame and the notice that
/// its Insert Zone repeats the frame before.
pub const ALDIS_CHANNEL_MUX_MAX_ACTIONS: usize = 2;

const _: () = assert!(ALDIS_CHANNEL_MUX_MAX_ACTIONS == CHANNEL_MUX_MAX_ACTIONS);

/// 64-bit words of one `aldis_channel_mux_t` (CABI-031): the tag and the largest of the engines
/// of TM, AOS, and USLP at the build capacities; the build fails when it outgrows it.
pub const ALDIS_CHANNEL_MUX_WORDS: usize = 2548;

const _: () =
    assert!(size_of::<crate::handle::Slot<ChannelMuxState>>() <= ALDIS_CHANNEL_MUX_WORDS * 8);

type Mx<P> = ChannelMux<P, V, F>;

handle::engine_enum! {
    /// The `ChannelMux` of the protocol chosen at `aldis_channel_mux_init` (LNK-001).
    #[expect(
        dead_code,
        reason = "the variants are written in place by the init function, not constructed"
    )]
    // The variants differ in size only when there are several (a subset has fewer, GEN-009).
    #[cfg_attr(
        all(feature = "tm", feature = "aos", feature = "uslp"),
        expect(
            clippy::large_enum_variant,
            reason = "the variants are written in place by the init function; the storage holds the largest"
        )
    )]
    pub(crate) enum ChannelMuxState {
        /// TM.
        #[cfg(feature = "tm")]
        Tm(Mx<Tm>) = protocol_tag(aldis_link_protocol::ALDIS_LINK_PROTOCOL_TM),
        /// AOS.
        #[cfg(feature = "aos")]
        Aos(Mx<Aos>) = protocol_tag(aldis_link_protocol::ALDIS_LINK_PROTOCOL_AOS),
        /// USLP.
        #[cfg(feature = "uslp")]
        Uslp(Mx<Uslp>) = protocol_tag(aldis_link_protocol::ALDIS_LINK_PROTOCOL_USLP),
    }
}

/// The multiplexing policy of a `ChannelMux` (LNK-031).
///
/// A `uint32_t` field is one of the enumerators below; the type itself is not a field type of
/// the header (OI-57 convention 2; CABI-010).
///
/// cbindgen:prefix-with-name=false
/// cbindgen:rename-all=None
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    non_camel_case_types,
    reason = "the variants are the C constants (OI-57 convention 2)"
)]
pub enum aldis_link_mux_policy {
    /// The offered VC with the highest priority; priorities are unique.
    ALDIS_LINK_MUX_POLICY_FIXED_PRIORITY = 0,
    /// The next offered VC after the one served last, in ascending VCID order.
    ALDIS_LINK_MUX_POLICY_ROUND_ROBIN = 1,
    /// Each VC gets up to its weight of consecutive selections per cycle.
    ALDIS_LINK_MUX_POLICY_WEIGHTED_ROUND_ROBIN = 2,
}
mirror!(pub aldis_link_mux_policy: u32 {
    ALDIS_LINK_MUX_POLICY_FIXED_PRIORITY,
    ALDIS_LINK_MUX_POLICY_ROUND_ROBIN,
    ALDIS_LINK_MUX_POLICY_WEIGHTED_ROUND_ROBIN
});

/// Whether a frame carries the data of a VC or only idle data (LNK-030).
///
/// A `uint32_t` field is one of the enumerators below; the type itself is not a field type of
/// the header (OI-57 convention 2; CABI-010).
///
/// cbindgen:prefix-with-name=false
/// cbindgen:rename-all=None
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    non_camel_case_types,
    reason = "the variants are the C constants (OI-57 convention 2)"
)]
pub enum aldis_link_frame_class {
    /// A frame of the field a VC offered.
    ALDIS_LINK_FRAME_CLASS_DATA = 0,
    /// An Only Idle Data frame (LNK-030).
    ALDIS_LINK_FRAME_CLASS_OID = 1,
}
mirror!(pub aldis_link_frame_class: u32 {
    ALDIS_LINK_FRAME_CLASS_DATA,
    ALDIS_LINK_FRAME_CLASS_OID
});

/// The kind of an `aldis_channel_mux_input_t` (LNK-030, LNK-033, LNK-034, LNK-076, LNK-003;
/// API-057).
///
/// A `uint32_t` field is one of the enumerators below; the type itself is not a field type of
/// the header (OI-57 convention 2; CABI-010).
///
/// cbindgen:prefix-with-name=false
/// cbindgen:rename-all=None
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    non_camel_case_types,
    reason = "the variants are the C constants (OI-57 convention 2)"
)]
pub enum aldis_channel_mux_input {
    /// A data field for the VC `vc_id` (`data`; LNK-076).
    ALDIS_CHANNEL_MUX_INPUT_OFFER = 0,
    /// Replace the OCF slot of `scope` (`ocf`; LNK-033).
    ALDIS_CHANNEL_MUX_INPUT_SET_OCF = 1,
    /// Replace the Secondary Header slot of `scope` (`data`; TM, LNK-033).
    ALDIS_CHANNEL_MUX_INPUT_SET_FSH = 2,
    /// Replace the Insert Zone slot (`data`; AOS, USLP; LNK-034).
    ALDIS_CHANNEL_MUX_INPUT_SET_INSERT = 3,
    /// Build the next frame in `out` (LNK-030).
    ALDIS_CHANNEL_MUX_INPUT_OPPORTUNITY = 4,
    /// Replace the configuration (`config`) between data units (LNK-003). The protocol cannot
    /// change.
    ALDIS_CHANNEL_MUX_INPUT_RECONFIGURE = 5,
}
mirror!(pub aldis_channel_mux_input: u32 {
    ALDIS_CHANNEL_MUX_INPUT_OFFER,
    ALDIS_CHANNEL_MUX_INPUT_SET_OCF,
    ALDIS_CHANNEL_MUX_INPUT_SET_FSH,
    ALDIS_CHANNEL_MUX_INPUT_SET_INSERT,
    ALDIS_CHANNEL_MUX_INPUT_OPPORTUNITY,
    ALDIS_CHANNEL_MUX_INPUT_RECONFIGURE
});

/// The kind of an `aldis_channel_mux_action_t` (API-057).
///
/// A `uint32_t` field is one of the enumerators below; the type itself is not a field type of
/// the header (OI-57 convention 2; CABI-010).
///
/// cbindgen:prefix-with-name=false
/// cbindgen:rename-all=None
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    non_camel_case_types,
    reason = "the variants are the C constants (OI-57 convention 2)"
)]
pub enum aldis_channel_mux_action {
    /// The next frame, in `out` (LNK-030).
    ALDIS_CHANNEL_MUX_ACTION_TRANSMIT = 0,
    /// The Insert Zone holds the value of the frame before (LNK-034).
    ALDIS_CHANNEL_MUX_ACTION_INSERT_SDU_REPEATED = 1,
    /// A reconfiguration discarded `octets` (LNK-003).
    ALDIS_CHANNEL_MUX_ACTION_DISCARDED = 2,
}
mirror!(pub aldis_channel_mux_action: u32 {
    ALDIS_CHANNEL_MUX_ACTION_TRANSMIT,
    ALDIS_CHANNEL_MUX_ACTION_INSERT_SDU_REPEATED,
    ALDIS_CHANNEL_MUX_ACTION_DISCARDED
});

/// A `ChannelMux` in caller storage: the caller declares an object of this type, and the pointer
/// to it is the handle (LNK-030, CABI-031, CABI-032). The words are the library's.
#[repr(C)]
pub struct aldis_channel_mux_t {
    /// The slot of [`handle`]: the tag, then the state.
    pub words: [u64; ALDIS_CHANNEL_MUX_WORDS],
}

impl Storage for aldis_channel_mux_t {
    type State = ChannelMuxState;
    const MAGIC: u32 = 0x414C_434D; // "ALCM"
}

/// The most octets of a Secondary Header's data (132.0 §4.1.3.2.3, Table 5-2).
pub const ALDIS_CHANNEL_MUX_MAX_FSH_DATA: usize = 63;

const _: () = assert!(ALDIS_CHANNEL_MUX_MAX_FSH_DATA == MAX_FSH_DATA);

/// One virtual channel of a `ChannelMux` (132.0 §5.4 Table 5-3; 732.0 §5.4 Table 5-3; 732.1
/// §5.4 Table 5-3; LNK-031, LNK-033, LNK-035, LNK-076, LNK-082).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct aldis_channel_mux_vc_t {
    /// The VCID: 0 to 7 for TM, 0 to 63 for AOS and USLP. A VC is listed once.
    pub vc_id: u8,
    /// The priority under fixed priority (LNK-031); the priorities of the VCs are unique then.
    pub priority: u8,
    /// The weight under weighted round robin, at least 1 (LNK-031).
    pub weight: u16,
    /// The octets of the VC's Security Header, at most 64 (API-071; LNK-035).
    pub sec_header_len: usize,
    /// The octets of the VC's Security Trailer, at most 65 535 (API-071; LNK-035).
    pub sec_trailer_len: usize,
    /// TM: `ALDIS_LINK_CONTENT_PACKETS` or `ALDIS_LINK_CONTENT_VCA` (LNK-082), which sets the
    /// data field status of the frames. Read as a constant for every protocol, used by TM.
    pub role: u32,
    /// TM, AOS: 1 when every frame of the VC has an OCF, with the value `ocf_init` until
    /// `SET_OCF` replaces it (LNK-033), else 0.
    pub ocf: u8,
    /// TM, AOS: the initial OCF as a big-endian word.
    pub ocf_init: u32,
    /// TM: the data octets of the Secondary Header, 1 to 63, initially `fsh_init`; 0 for none
    /// (LNK-033).
    pub fsh_len: u8,
    /// TM: the initial Secondary Header data; the first `fsh_len` octets.
    pub fsh_init: [u8; ALDIS_CHANNEL_MUX_MAX_FSH_DATA],
    /// USLP: the MAP ID of the frames, 0 to 15 (732.1 §4.1.2.5).
    pub uslp_map: u8,
    /// USLP: `ALDIS_LINK_QOS_*` of an offered field that names no route (732.1 §4.1.2.8).
    pub uslp_qos: u32,
    /// USLP: the VCF Count Length of sequence-controlled frames, 0 to 7 octets (732.1 §4.1.2.11).
    pub uslp_vcf_len_sc: u8,
    /// USLP: the VCF Count Length of expedited frames, 0 to 7 octets.
    pub uslp_vcf_len_exp: u8,
    /// USLP: 1 when COP-1 is in effect on the VC (732.1 Table 5-3), so an offer may carry the
    /// COP block (LNK-076); needs a sequence-controlled VCF Count Length above 0.
    pub uslp_cop: u8,
}

impl Default for aldis_channel_mux_vc_t {
    fn default() -> Self {
        Self {
            vc_id: 0,
            priority: 0,
            weight: 1,
            sec_header_len: 0,
            sec_trailer_len: 0,
            role: 0,
            ocf: 0,
            ocf_init: 0,
            fsh_len: 0,
            fsh_init: [0; ALDIS_CHANNEL_MUX_MAX_FSH_DATA],
            uslp_map: 0,
            uslp_qos: 0,
            uslp_vcf_len_sc: 0,
            uslp_vcf_len_exp: 0,
            uslp_cop: 0,
        }
    }
}

/// The managed parameters of a `ChannelMux` (132.0 §5.2; 732.0 §5.2; 732.1 §5.2, §5.3;
/// LNK-030…LNK-035, LNK-078).
///
/// Zero-initialize the struct before setting members: a member that the chosen `protocol` does not
/// read is ignored (OI-92).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct aldis_channel_mux_config_t {
    /// `ALDIS_LINK_PROTOCOL_*`: TM, AOS, or USLP.
    pub protocol: u32,
    /// The Spacecraft Identifier: 10 bits for TM and AOS (8 bits in the AOS Issue 4 edition), 16
    /// bits for USLP.
    pub scid: u16,
    /// The octets of every frame, at most `ALDIS_LINK_MAX_FRAME_OCTETS`.
    pub frame_len: usize,
    /// 1 when frames carry a FECF, else 0.
    pub fecf: u8,
    /// `ALDIS_LINK_MUX_POLICY_*` (LNK-031).
    pub policy: u32,
    /// AOS, USLP: the octets of the Insert Zone, 0 for none (LNK-034).
    pub insert_zone_len: usize,
    /// AOS, USLP: the octet the Insert Zone holds until `SET_INSERT` (LNK-034).
    pub insert_idle_pattern: u8,
    /// TM: the VC dedicated to OID frames, one of `vcs` (LNK-030).
    pub tm_oid_vc: u8,
    /// TM, USLP: 1 when every frame of the master channel has an OCF, with the value
    /// `mc_ocf_init` until `SET_OCF` replaces it (LNK-033, OI-76), else 0.
    pub mc_ocf: u8,
    /// TM, USLP: the initial OCF of the master channel as a big-endian word.
    pub mc_ocf_init: u32,
    /// TM: the data octets of the master channel's Secondary Header, 1 to 63; 0 for none.
    pub mc_fsh_len: u8,
    /// TM: the initial Secondary Header data of the master channel; the first `mc_fsh_len`
    /// octets.
    pub mc_fsh_init: [u8; ALDIS_CHANNEL_MUX_MAX_FSH_DATA],
    /// AOS: `ALDIS_AOS_EDITION_*` (AOS-001); 0 is Issue 5.
    pub aos_edition: u8,
    /// AOS: 1 when frames have an FHEC, which the caller computes (LNK-035), else 0.
    pub aos_fhec: u8,
    /// AOS: 1 when the VC Frame Count Cycle is in use (732.0 §4.1.2.5.5), else 0.
    pub aos_cycle_in_use: u8,
    /// USLP: 1 when the SCID is the destination of the frames, 0 for the source (732.1
    /// §4.1.2.3.3).
    pub uslp_destination: u8,
    /// USLP: the VCF Count Length of VCID 63, the OID frames, 0 to 7 octets (LNK-032).
    pub uslp_oid_vcf_len: u8,
    /// The number of entries of `vcs`, at most `ALDIS_LINK_MAX_VIRTUAL_CHANNELS`.
    pub vc_count: usize,
    /// The virtual channels; those from `vc_count` on are not read.
    pub vcs: [aldis_channel_mux_vc_t; ALDIS_LINK_MAX_VIRTUAL_CHANNELS],
}

impl Default for aldis_channel_mux_config_t {
    fn default() -> Self {
        Self {
            protocol: 0,
            scid: 0,
            frame_len: 0,
            fecf: 0,
            policy: 0,
            insert_zone_len: 0,
            insert_idle_pattern: 0,
            tm_oid_vc: 0,
            mc_ocf: 0,
            mc_ocf_init: 0,
            mc_fsh_len: 0,
            mc_fsh_init: [0; ALDIS_CHANNEL_MUX_MAX_FSH_DATA],
            aos_edition: 0,
            aos_fhec: 0,
            aos_cycle_in_use: 0,
            uslp_destination: 0,
            uslp_oid_vcf_len: 0,
            vc_count: 0,
            vcs: [aldis_channel_mux_vc_t::default(); ALDIS_LINK_MAX_VIRTUAL_CHANNELS],
        }
    }
}

/// One input of a `ChannelMux` (API-057, CABI-040). A field that the kind does not use is
/// ignored.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct aldis_channel_mux_input_t {
    /// `ALDIS_CHANNEL_MUX_INPUT_*`.
    pub kind: u32,
    /// For `OFFER`, `SET_FSH`, and `SET_INSERT`: the octets, read once and copied (API-060).
    /// `data` is checked on every kind and must not overlap the storage or `out`: `NULL` only
    /// with `data_len` 0. An offered field has the data field length of the VC (LNK-076).
    pub data: *const u8,
    /// The octets at `data`.
    pub data_len: usize,
    /// For `OFFER`: the VCID of the field. For `SET_OCF` and `SET_FSH` with the scope
    /// `ALDIS_LINK_SCOPE_VIRTUAL_CHANNEL`: the VCID of the slot.
    pub vc_id: u8,
    /// For `SET_OCF` and `SET_FSH`: `ALDIS_LINK_SCOPE_*`.
    pub scope: u32,
    /// For `SET_OCF`: the new OCF as a big-endian word.
    pub ocf: u32,
    /// For `OFFER`: 1 when `pointer` is the First Header Pointer of a TM frame header, else 0
    /// (required on a TM VC of Packets, refused on a VC of `VCA_SDU`s, ignored by AOS and USLP).
    pub pointer_present: u8,
    /// For `OFFER`: the raw First Header Pointer (TM).
    pub pointer: u16,
    /// For `OFFER`: 1 when the field names its MAP and `QoS` (USLP), else 0.
    pub route_present: u8,
    /// For `OFFER` with a route: the MAP ID, which must be the VC's.
    pub map_id: u8,
    /// For `OFFER` with a route: `ALDIS_LINK_QOS_*`.
    pub qos: u32,
    /// For `OFFER`: 1 when the field carries a COP-1 block (a USLP VC with COP-1 in effect;
    /// LNK-076), else 0.
    pub cop_present: u8,
    /// For `OFFER` with a COP block: the VCF Count of a Type-AD frame (the Frame Sequence
    /// Number); unused when `cop_bypass` is 1.
    pub cop_vcf_count: u64,
    /// For `OFFER` with a COP block: the Bypass/Sequence Control Flag, 0 or 1.
    pub cop_bypass: u8,
    /// For `OFFER` with a COP block: the Protocol Control Command Flag, 0 or 1 (1 needs
    /// `cop_bypass` 1: 732.1 Table 4-1).
    pub cop_protocol_control: u8,
    /// For `RECONFIGURE`: the new configuration.
    pub config: aldis_channel_mux_config_t,
}

/// One action of a `ChannelMux` (API-057, API-061). A field that the kind does not use is 0.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct aldis_channel_mux_action_t {
    /// `ALDIS_CHANNEL_MUX_ACTION_*`.
    pub kind: u32,
    /// For `TRANSMIT`: `ALDIS_LINK_FRAME_CLASS_*`.
    pub class: u32,
    /// For `TRANSMIT`: the VCID of the frame.
    pub vc_id: u8,
    /// For `TRANSMIT`: the whole frame in `out`; the Security Header and Trailer, the FHEC, and
    /// the FECF are zero octets for the caller to fill (LNK-035).
    pub frame: aldis_range_t,
    /// For `TRANSMIT`: the Security Header (empty if the VC has none).
    pub security_header: aldis_range_t,
    /// For `TRANSMIT`: the data field, which the SDLS hook protects.
    pub data: aldis_range_t,
    /// For `TRANSMIT`: the Security Trailer.
    pub security_trailer: aldis_range_t,
    /// For `DISCARDED`: the octets discarded.
    pub octets: usize,
}

/// The actions of one input of a `ChannelMux`.
///
/// Requirements: LNK-030, LNK-074, CABI-040; docs/04-engines.md §4.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct aldis_channel_mux_actions_t {
    /// The number of actions in `items`, at most `ALDIS_CHANNEL_MUX_MAX_ACTIONS`.
    pub count: usize,
    /// The actions; those from `count` on are zero.
    pub items: [aldis_channel_mux_action_t; ALDIS_CHANNEL_MUX_MAX_ACTIONS],
}

/// A read-only snapshot of a `ChannelMux` (API-056, LNK-002).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct aldis_channel_mux_status_t {
    /// Frames built, OID frames included.
    pub frames_out: u64,
    /// OID frames built.
    pub oid_frames: u64,
    /// Fields accepted.
    pub offers: u64,
    /// Fields refused as invalid.
    pub refused: u64,
    /// Fields refused with `ALDIS_ERR_WOULD_BLOCK` (LNK-076).
    pub would_block: u64,
    /// Frames whose Insert Zone repeated the slot (LNK-034).
    pub insert_repeated: u64,
    /// Octets discarded by a reconfiguration (LNK-003).
    pub discarded_octets: u64,
    /// The offered fields.
    pub slots: aldis_link_occupancy_t,
}

/// The OCF of a big-endian word.
const fn ocf_octets(word: u32) -> [u8; OCF_LEN] {
    word.to_be_bytes()
}

/// The initial OCF of a slot: `Some` when `present` is 1.
fn initial_ocf(present: u8, word: u32) -> Result<Option<[u8; OCF_LEN]>> {
    Ok(flag(present)?.then(|| ocf_octets(word)))
}

/// The initial Secondary Header data of `len` octets of `init`; none for 0 (LNK-033).
///
/// # Errors
/// `InvalidConfig` (`fsh_len`) above 63 octets.
fn initial_fsh(len: u8, init: &[u8; MAX_FSH_DATA]) -> Result<Option<Fsh>> {
    if len == 0 {
        return Ok(None);
    }
    let data = init
        .get(..usize::from(len))
        .ok_or(Error::new(ErrorKind::InvalidConfig).with_field(field::FSH_LEN))?;
    Fsh::new(data).map(Some)
}

fn policy(value: u32) -> Result<MuxPolicy> {
    Ok(match parse::<aldis_link_mux_policy>(value)? {
        aldis_link_mux_policy::ALDIS_LINK_MUX_POLICY_FIXED_PRIORITY => MuxPolicy::FixedPriority,
        aldis_link_mux_policy::ALDIS_LINK_MUX_POLICY_ROUND_ROBIN => MuxPolicy::RoundRobin,
        aldis_link_mux_policy::ALDIS_LINK_MUX_POLICY_WEIGHTED_ROUND_ROBIN => {
            MuxPolicy::WeightedRoundRobin
        }
    })
}

/// The AOS edition of the configuration `c` (AOS-001).
///
/// # Errors
/// `InvalidField` for an `aos_edition` that is no `ALDIS_AOS_EDITION_*` constant.
#[cfg(feature = "aos")]
fn aos_edition(c: &aldis_channel_mux_config_t) -> Result<AosEdition> {
    let channel = aldis_link_channel_t {
        aos_edition: c.aos_edition,
        ..aldis_link_channel_t::default()
    };
    Ok(aos_params(&channel)?.edition)
}

/// A protocol of the `ChannelMux` in the C ABI: its configuration from the flat struct.
trait MxProtocol: MuxProtocol {
    /// The members of a VC that the protocol reads before it has the identifiers of the VC and
    /// the channel: the codec's configuration of the VC is built from them and those (D6 of the
    /// M6 plan keeps the order in which the members are refused).
    type Members: Copy + Debug;

    /// The channel parameters of `c`.
    fn channel(c: &aldis_channel_mux_config_t) -> Result<Self::Channel>;

    /// The protocol's members of the VC `vc`.
    fn members(vc: &aldis_channel_mux_vc_t) -> Result<Self::Members>;

    /// The parameters of the VC `id` of the channel `channel` with the Security Header and
    /// Trailer lengths `security`: the codec's configuration of the VC with the engine's extras.
    ///
    /// # Errors
    /// What the codec's constructors refuse of the VC: for AOS, VCID 63, the OID VC.
    fn vc_params(
        channel: &Self::Channel,
        id: Self::Vc,
        security: SecurityLayout,
        members: Self::Members,
    ) -> Result<Self::VcParams>;

    /// The metadata of an offer from the members of the flat input: those the protocol has.
    ///
    /// # Errors
    /// `InvalidField` for a member the protocol's frames cannot have (LNK-076): the route
    /// (`map_id`) or the COP-1 block (`cop_in_effect`) of a TM or AOS offer.
    fn offer_meta(flat: FlatOffer) -> Result<Self::OfferMeta>;
}

/// The members of the flat input of an offer, whichever protocol reads it.
#[derive(Debug, Clone, Copy)]
struct FlatOffer {
    pointer: Option<u16>,
    route: Option<Route>,
    cop: Option<Cop>,
}

impl FlatOffer {
    /// `InvalidField` for a route or a COP-1 block, for a protocol that has neither.
    const fn refuse_route_and_cop(self) -> Result<()> {
        if self.route.is_some() {
            Err(Error::new(ErrorKind::InvalidField).with_field(field::MAP_ID))
        } else if self.cop.is_some() {
            Err(Error::new(ErrorKind::InvalidField).with_field(field::COP_IN_EFFECT))
        } else {
            Ok(())
        }
    }
}

/// The members of a TM VC.
#[derive(Debug, Clone, Copy)]
#[cfg(feature = "tm")]
struct TmMembers {
    content: DataFieldContent,
    ocf: Option<[u8; OCF_LEN]>,
    fsh: Option<Fsh>,
}

#[cfg(feature = "tm")]
impl MxProtocol for Tm {
    type Members = TmMembers;

    fn channel(c: &aldis_channel_mux_config_t) -> Result<TmChannel> {
        let scid = SpacecraftId::<10>::try_from(c.scid)?;
        let oid_vc = VcId::<3>::try_from(c.tm_oid_vc)?;
        let physical = TmPhysicalChannelConfig::new(c.frame_len, flag(c.fecf)?)?;
        let mut channel = TmChannel::new(physical, scid, oid_vc);
        channel.mc_ocf = initial_ocf(c.mc_ocf, c.mc_ocf_init)?;
        channel.mc_fsh = initial_fsh(c.mc_fsh_len, &c.mc_fsh_init)?;
        Ok(channel)
    }

    fn members(vc: &aldis_channel_mux_vc_t) -> Result<TmMembers> {
        let content = match parse::<aldis_link_content>(vc.role)? {
            aldis_link_content::ALDIS_LINK_CONTENT_PACKETS => DataFieldContent::Packets,
            aldis_link_content::ALDIS_LINK_CONTENT_VCA => DataFieldContent::VcaSdu,
            aldis_link_content::ALDIS_LINK_CONTENT_BITSTREAM
            | aldis_link_content::ALDIS_LINK_CONTENT_UNSERVED => {
                return Err(
                    Error::new(ErrorKind::InvalidConfig).with_field(field::DATA_FIELD_CONTENT)
                );
            }
        };
        Ok(TmMembers {
            content,
            ocf: initial_ocf(vc.ocf, vc.ocf_init)?,
            fsh: initial_fsh(vc.fsh_len, &vc.fsh_init)?,
        })
    }

    fn vc_params(
        _: &TmChannel,
        id: VcId<3>,
        security: SecurityLayout,
        members: TmMembers,
    ) -> Result<TmVc> {
        let mut config = TmVirtualChannelConfig::new(id, members.content).with_security(security);
        if members.ocf.is_some() {
            config = config.with_ocf();
        }
        if let Some(fsh) = members.fsh {
            config = config.with_fsh(fsh.fsh_len().ok_or(fsh_len_error())?);
        }
        let mut params = TmVc::new(config);
        if let Some(ocf) = members.ocf {
            params = params.with_initial_ocf(ocf)?;
        }
        if let Some(fsh) = members.fsh {
            params = params.with_initial_fsh(fsh)?;
        }
        Ok(params)
    }

    fn offer_meta(flat: FlatOffer) -> Result<TmOffer> {
        flat.refuse_route_and_cop()?;
        Ok(TmOffer {
            pointer: flat.pointer.map(FirstHeaderPointer::try_from).transpose()?,
        })
    }
}

/// `InvalidConfig` (`fsh_len`).
const fn fsh_len_error() -> Error {
    Error::new(ErrorKind::InvalidConfig).with_field(field::FSH_LEN)
}

/// The members of an AOS VC.
#[derive(Debug, Clone, Copy)]
#[cfg(feature = "aos")]
struct AosMembers {
    content: AosContent,
    ocf: Option<[u8; OCF_LEN]>,
}

#[cfg(feature = "aos")]
impl MxProtocol for Aos {
    type Members = AosMembers;

    fn channel(c: &aldis_channel_mux_config_t) -> Result<AosChannel> {
        let scid = SpacecraftId::<10>::try_from(c.scid)?;
        let edition = aos_edition(c)?;
        let fhec = flag(c.aos_fhec)?;
        let cycle_in_use = flag(c.aos_cycle_in_use)?;
        let physical = AosPhysicalChannelConfig::new(
            c.frame_len,
            fhec,
            c.insert_zone_len,
            flag(c.fecf)?,
            edition,
        );
        let physical = match physical {
            Ok(physical) => physical,
            Err(e) => {
                // The channel's own checks came before the frame's: the SCID of the edition,
                // then the OID VCID (D6 of the M6 plan).
                if scid.get() > edition.max_scid() {
                    return Err(
                        Error::new(ErrorKind::InvalidConfig).with_field(field::SPACECRAFT_ID)
                    );
                }
                return Err(oid_vc_listed(c).err().unwrap_or(e));
            }
        };
        AosChannel::new(physical, scid, cycle_in_use)
    }

    fn members(vc: &aldis_channel_mux_vc_t) -> Result<AosMembers> {
        // The mux takes any role for AOS.
        let content = match parse::<aldis_link_content>(vc.role)? {
            aldis_link_content::ALDIS_LINK_CONTENT_PACKETS => AosContent::Mpdu,
            aldis_link_content::ALDIS_LINK_CONTENT_VCA => AosContent::VcaSdu,
            aldis_link_content::ALDIS_LINK_CONTENT_BITSTREAM => AosContent::Bpdu,
            // The mux has no "unserved" VC; its frames then carry whatever is offered.
            aldis_link_content::ALDIS_LINK_CONTENT_UNSERVED => AosContent::IdleData,
        };
        Ok(AosMembers {
            content,
            ocf: initial_ocf(vc.ocf, vc.ocf_init)?,
        })
    }

    fn vc_params(
        channel: &AosChannel,
        id: VcId<6>,
        security: SecurityLayout,
        members: AosMembers,
    ) -> Result<AosVc> {
        // The content comes from the VC's `role`; the mux does not read it.
        let mut config = AosVirtualChannelConfig::new(channel.scid(), id, members.content)?
            .with_security(security);
        if members.ocf.is_some() {
            config = config.with_ocf();
        }
        let params = AosVc::new(config);
        match members.ocf {
            Some(ocf) => params.with_initial_ocf(ocf),
            None => Ok(params),
        }
    }

    fn offer_meta(flat: FlatOffer) -> Result<()> {
        flat.refuse_route_and_cop()
    }
}

/// The members of a USLP VC.
#[derive(Debug, Clone, Copy)]
#[cfg(feature = "uslp")]
struct UslpMembers {
    map: MapId<4>,
    qos: Qos,
    vcf_len_sc: VcfCountLen,
    vcf_len_exp: VcfCountLen,
    cop: bool,
}

#[cfg(feature = "uslp")]
impl MxProtocol for Uslp {
    type Members = UslpMembers;

    fn channel(c: &aldis_channel_mux_config_t) -> Result<UslpChannel> {
        let scid = SpacecraftId::<16>::try_from(c.scid)?;
        let source_or_destination = SourceOrDestination::from_bit(flag(c.uslp_destination)?);
        let oid_vcf_len = VcfCountLen::new(c.uslp_oid_vcf_len)?;
        let mc_ocf = initial_ocf(c.mc_ocf, c.mc_ocf_init)?;
        let physical = UslpPhysical::new(
            TransferFrameType::Fixed,
            c.frame_len,
            c.insert_zone_len,
            flag(c.fecf)?,
        )
        .map_err(|e| oid_vc_listed(c).err().unwrap_or(e))?;
        UslpChannel::new(physical, scid, source_or_destination, oid_vcf_len, mc_ocf)
    }

    fn members(vc: &aldis_channel_mux_vc_t) -> Result<UslpMembers> {
        let members = UslpMembers {
            map: MapId::<4>::try_from(vc.uslp_map)?,
            qos: qos(vc.uslp_qos)?,
            vcf_len_sc: VcfCountLen::new(vc.uslp_vcf_len_sc)?,
            vcf_len_exp: VcfCountLen::new(vc.uslp_vcf_len_exp)?,
            cop: flag(vc.uslp_cop)?,
        };
        // The first check of `UslpVc::new`, which the identifiers of the VC come after.
        UslpVc::check_count_len(members.cop, members.vcf_len_sc)?;
        Ok(members)
    }

    fn vc_params(
        channel: &UslpChannel,
        id: VcId<6>,
        security: SecurityLayout,
        members: UslpMembers,
    ) -> Result<UslpVc> {
        let mut params = VcParams::new(TransferFrameType::Fixed);
        params.vcf_count_len_sequence = members.vcf_len_sc;
        params.vcf_count_len_expedited = members.vcf_len_exp;
        params.security = SecurityScope::Vc(security);
        // "Inclusion of OCF Required" of the master channel is that of every VC (732.1
        // §4.1.5.3).
        if <Self as MuxProtocol>::mc_ocf(channel).is_some() {
            params.ocf = OcfUse::Required;
        }
        let config = UslpVcConfig::new(channel.scid, id, params)?;
        UslpVc::new(config, members.map, members.qos, members.cop)
    }

    fn offer_meta(flat: FlatOffer) -> Result<UslpOffer> {
        Ok(UslpOffer {
            route: flat.route,
            cop: flat.cop,
        })
    }
}

/// A VC of `c` as it was read, before the channel is: the members of the protocol, the VC, and
/// the policy's parameters.
#[derive(Debug, Clone, Copy)]
struct RawVc<P: MxProtocol> {
    members: P::Members,
    id: P::Vc,
    priority: u8,
    weight: Weight,
    security: SecurityLayout,
}

/// The VC `vc` as it was read: its members, then its identifier, weight, and Security Header and
/// Trailer lengths, in the order in which they are refused (LNK-031, LNK-035).
fn mx_read<P: MxProtocol>(vc: &aldis_channel_mux_vc_t) -> Result<RawVc<P>> {
    let members = P::members(vc)?;
    Ok(RawVc {
        members,
        id: P::Vc::try_from(vc.vc_id)?,
        priority: vc.priority,
        weight: Weight::new(vc.weight)?,
        security: SecurityLayout::new(vc.sec_header_len, vc.sec_trailer_len)?,
    })
}

/// The VC `raw` of the channel `channel` in the protocol `P`.
fn mx_vc<P: MxProtocol>(channel: &P::Channel, raw: &RawVc<P>) -> Result<VcConfig<P>> {
    let params = P::vc_params(channel, raw.id, raw.security, raw.members)?;
    Ok(VcConfig::<P>::new(params)
        .with_priority(raw.priority)
        .with_weight(raw.weight))
}

/// `InvalidConfig` (`vc_id`) when VCID 63, the OID VC, is listed on an AOS or USLP channel: the
/// error those protocols gave before the frame's length, which now comes from the physical
/// channel's constructor (D6 of the M6 plan).
#[cfg(any(feature = "aos", feature = "uslp"))]
fn oid_vc_listed(c: &aldis_channel_mux_config_t) -> Result<()> {
    if c.vcs.iter().take(c.vc_count).any(|vc| vc.vc_id == 63) {
        Err(Error::new(ErrorKind::InvalidConfig).with_field(field::VC_ID))
    } else {
        Ok(())
    }
}

/// The mux configuration of `c` for the protocol `P`.
fn mx_config<P: MxProtocol>(c: &aldis_channel_mux_config_t) -> Result<ChannelMuxConfig<P, V>> {
    // Only the first `vc_count` entries are read, and no staging `[VcConfig<P>; V]` array is
    // allocated on the stack (VER-011). The refusals keep their order (D6 of the M6 plan): those
    // of every entry's members first, then the channel's, the policy's, the capacity's, and last
    // those of building the entries.
    for vc in c.vcs.iter().take(c.vc_count) {
        let _ = mx_read::<P>(vc)?;
    }
    let channel = P::channel(c)?;
    let policy = policy(c.policy)?;
    if c.vc_count > V {
        return Err(Error::new(ErrorKind::CapacityExceeded).with_field(field::CAPACITY));
    }
    for vc in c.vcs.iter().take(c.vc_count) {
        let raw = mx_read::<P>(vc)?;
        let _ = mx_vc::<P>(&channel, &raw)?;
    }
    let mut config = ChannelMuxConfig::<P, V>::try_from_iter(
        channel,
        policy,
        c.vcs.iter().take(c.vc_count).map(|vc| {
            let raw = mx_read::<P>(vc)?;
            mx_vc::<P>(&channel, &raw)
        }),
    )?;
    if c.insert_zone_len > 0 {
        config.set_insert_zone_fill(c.insert_idle_pattern)?;
    }
    Ok(config)
}

#[expect(
    unsafe_code,
    reason = "the layout of an engine built in place (GEN-071)"
)]
// SAFETY: `head` and `bufs` are the only fields of the engine, and the offsets are `offset_of!`;
// the buffers are plain octets and integers, valid when zeroed.
unsafe impl<P: MuxProtocol, const NV: usize, const NF: usize> InPlace for ChannelMux<P, NV, NF> {
    type Head = ChannelMuxHead<P, NV>;
    type Buffers = ChannelMuxBuffers<NV, NF>;
    const HEAD_OFFSET: usize = <Self>::HEAD_OFFSET;
    const BUFFERS_OFFSET: usize = <Self>::BUFFERS_OFFSET;

    /// The zeroed Insert Zone slot starts at the idle pattern of the configuration (LNK-034).
    fn finish_place(&mut self) {
        self.place_slots();
    }
}

/// The scope of an input that names one (LNK-033).
///
/// # Errors
/// `UnknownChannel` for a VCID that the protocol's identifier cannot hold, which names no VC the
/// engine has (LNK-033).
fn scope<P: MxProtocol>(input: &aldis_channel_mux_input_t) -> Result<Scope<P::Vc>> {
    Ok(match parse::<aldis_link_scope>(input.scope)? {
        aldis_link_scope::ALDIS_LINK_SCOPE_MASTER_CHANNEL => Scope::Mc,
        aldis_link_scope::ALDIS_LINK_SCOPE_VIRTUAL_CHANNEL => Scope::Vc(
            P::Vc::try_from(input.vc_id).map_err(|_| Error::new(ErrorKind::UnknownChannel))?,
        ),
    })
}

/// The members of the offer in `input` (LNK-076).
fn flat_offer(input: &aldis_channel_mux_input_t) -> Result<FlatOffer> {
    let pointer = flag(input.pointer_present)?.then_some(input.pointer);
    let route = if flag(input.route_present)? {
        Some(Route {
            map: MapId::<4>::try_from(input.map_id)?,
            qos: qos(input.qos)?,
        })
    } else {
        None
    };
    let cop = if flag(input.cop_present)? {
        Some(Cop::new(
            input.cop_vcf_count,
            aldis::core::BypassFlag::from_bit(flag(input.cop_bypass)?),
            aldis::core::ControlCommandFlag::from_bit(flag(input.cop_protocol_control)?),
        )?)
    } else {
        None
    };
    Ok(FlatOffer {
        pointer,
        route,
        cop,
    })
}

/// The offered field of `input`, with `data` as its octets (LNK-076).
///
/// A member the protocol has not is refused here, but only for a VC that is configured: for
/// another VC the engine says `UnknownChannel`, as it does for any offer.
fn offer<'a, P: MxProtocol>(
    engine: &mut Mx<P>,
    input: &aldis_channel_mux_input_t,
    data: &'a [u8],
) -> Result<Offer<'a, P>> {
    let flat = flat_offer(input)?;
    // A VCID the protocol's identifier cannot hold names no configured VC, as for any offer.
    let Ok(vc) = P::Vc::try_from(input.vc_id) else {
        return Err(engine.refuse(Error::new(ErrorKind::UnknownChannel)));
    };
    let meta = match P::offer_meta(flat) {
        Ok(meta) => meta,
        Err(e)
            if engine
                .config()
                .field_len(input.vc_id, Qos::SequenceControlled)
                .is_some() =>
        {
            return Err(engine.refuse(e));
        }
        Err(_) => P::OfferMeta::default(),
    };
    Ok(Offer {
        vc,
        field: data,
        meta,
    })
}

/// The C form of an action of the mux.
fn mx_action<P: MxProtocol>(output: &MuxOutput<P>) -> aldis_channel_mux_action_t {
    match output {
        MuxOutput::Transmit(t) => aldis_channel_mux_action_t {
            kind: ALDIS_CHANNEL_MUX_ACTION_TRANSMIT,
            class: match t.class {
                FrameClass::Data => ALDIS_LINK_FRAME_CLASS_DATA,
                FrameClass::Oid => ALDIS_LINK_FRAME_CLASS_OID,
            },
            vc_id: t.vc.into(),
            frame: range(t.frame),
            security_header: range(t.security_header),
            data: range(t.data),
            security_trailer: range(t.security_trailer),
            octets: 0,
        },
        MuxOutput::InsertSduRepeated => aldis_channel_mux_action_t {
            kind: ALDIS_CHANNEL_MUX_ACTION_INSERT_SDU_REPEATED,
            ..aldis_channel_mux_action_t::default()
        },
        MuxOutput::Discarded { octets } => aldis_channel_mux_action_t {
            kind: ALDIS_CHANNEL_MUX_ACTION_DISCARDED,
            octets: *octets,
            ..aldis_channel_mux_action_t::default()
        },
    }
}

/// One step of `engine`, in the protocol `P` (API-057): the actions in their C form.
fn mx_run<P: MxProtocol>(
    engine: &mut Mx<P>,
    input: &aldis_channel_mux_input_t,
    data: &[u8],
    area: &mut crate::abi::UninitBuf<'_>,
) -> Result<aldis_channel_mux_actions_t> {
    let list: MuxActions<P> = match parse::<aldis_channel_mux_input>(input.kind)? {
        aldis_channel_mux_input::ALDIS_CHANNEL_MUX_INPUT_OFFER => {
            let offered = offer(engine, input, data)?;
            engine.step(MuxInput::Offer(offered), area)?
        }
        aldis_channel_mux_input::ALDIS_CHANNEL_MUX_INPUT_SET_OCF => engine.step(
            MuxInput::SetOcf {
                scope: scope::<P>(input)?,
                ocf: ocf_octets(input.ocf),
            },
            area,
        )?,
        aldis_channel_mux_input::ALDIS_CHANNEL_MUX_INPUT_SET_FSH => engine.step(
            MuxInput::SetFsh {
                scope: scope::<P>(input)?,
                data,
            },
            area,
        )?,
        aldis_channel_mux_input::ALDIS_CHANNEL_MUX_INPUT_SET_INSERT => {
            engine.step(MuxInput::SetInsert(data), area)?
        }
        aldis_channel_mux_input::ALDIS_CHANNEL_MUX_INPUT_OPPORTUNITY => {
            engine.step(MuxInput::Opportunity, area)?
        }
        aldis_channel_mux_input::ALDIS_CHANNEL_MUX_INPUT_RECONFIGURE => {
            engine.step(MuxInput::Reconfigure(mx_config::<P>(&input.config)?), area)?
        }
    };
    let mut result = aldis_channel_mux_actions_t::default();
    for (slot, output) in result.items.iter_mut().zip(list.iter()) {
        *slot = mx_action(output);
    }
    // `list` holds at most `CHANNEL_MUX_MAX_ACTIONS` actions, the length of `items`.
    result.count = list.len();
    Ok(result)
}

impl ChannelMuxState {
    /// One step: the input is parsed once into the engine's type (CABI-040).
    fn step(
        &mut self,
        input: &aldis_channel_mux_input_t,
        data: &[u8],
        area: &mut crate::abi::UninitBuf<'_>,
    ) -> Result<aldis_channel_mux_actions_t> {
        let reconfigure = parse::<aldis_channel_mux_input>(input.kind)?
            == aldis_channel_mux_input::ALDIS_CHANNEL_MUX_INPUT_RECONFIGURE;
        // A reconfiguration keeps the protocol of the engine (LNK-003).
        let same = |want: aldis_link_protocol| {
            protocol(&aldis_link_channel_t {
                protocol: input.config.protocol,
                ..aldis_link_channel_t::default()
            })
            .map(|p| p == want)
        };
        match self {
            #[cfg(feature = "tm")]
            Self::Tm(e) => {
                if reconfigure && !same(aldis_link_protocol::ALDIS_LINK_PROTOCOL_TM)? {
                    return Err(unsupported_protocol());
                }
                mx_run(e, input, data, area)
            }
            #[cfg(feature = "aos")]
            Self::Aos(e) => {
                if reconfigure && !same(aldis_link_protocol::ALDIS_LINK_PROTOCOL_AOS)? {
                    return Err(unsupported_protocol());
                }
                mx_run(e, input, data, area)
            }
            #[cfg(feature = "uslp")]
            Self::Uslp(e) => {
                if reconfigure && !same(aldis_link_protocol::ALDIS_LINK_PROTOCOL_USLP)? {
                    return Err(unsupported_protocol());
                }
                mx_run(e, input, data, area)
            }
        }
    }

    const fn status(&self) -> MuxStatus {
        match self {
            #[cfg(feature = "tm")]
            Self::Tm(e) => *e.status(),
            #[cfg(feature = "aos")]
            Self::Aos(e) => *e.status(),
            #[cfg(feature = "uslp")]
            Self::Uslp(e) => *e.status(),
        }
    }
}

/// Builds the engine of the protocol `P` from `cfg` in `storage`. Not inlined: each protocol's head
/// is a temporary of its own call, so the stack of `aldis_channel_mux_init` holds the largest one,
/// not the sum of the three (VER-011).
///
/// # Safety
/// As for `handle::init_with`.
#[expect(unsafe_code, reason = "initializes caller storage in place (GEN-071)")]
#[inline(never)]
unsafe fn mx_init<P: MxProtocol>(
    storage: *mut aldis_channel_mux_t,
    cfg: &aldis_channel_mux_config_t,
) -> Result<()>
where
    ChannelMuxState: handle::Variant<Mx<P>>,
{
    let head = Mx::<P>::new_head(mx_config::<P>(cfg)?)?;
    // SAFETY: forwarded from the caller.
    unsafe { handle::init_variant::<_, Mx<P>>(storage, head) }
}

/// Places a `ChannelMux` with no field offered in `storage` (LNK-030, LNK-036; CABI-031,
/// CABI-032).
///
/// # Errors
/// `ALDIS_ERR_INVALID_FIELD` for `NULL` or misaligned `storage` or `cfg`, a flag that is not 0
/// or 1, or a constant that is none; `ALDIS_ERR_INVALID_CONFIG` (`link_protocol`) for TC,
/// (`vc_id`) for a VC listed twice or the OID VC where it is not dedicated, (`vc_priority`) for
/// equal priorities under fixed priority, (`vc_weight`) for a weight of 0, (`frame_len`) for a
/// frame that leaves a VC no data field or a TM frame above 4 095 octets, (`ocf_flag`,
/// `fsh_len`) for an MC and a VC that both have an OCF or a Secondary Header or a Secondary
/// Header outside 1 to 63 octets, (`insert_zone_len`), (`vcf_count_len`), (`spacecraft_id`)
/// for an AOS Issue 4 SCID above 255, (`data_field_content`) for a TM role other than
/// `PACKETS` and `VCA`, (`security_header_len`, `security_trailer_len`) above the limits;
/// `ALDIS_ERR_OUT_OF_RANGE` (`spacecraft_id`, `vc_id`, `map_id`); `ALDIS_ERR_CAPACITY_EXCEEDED`
/// (`capacity`) for more than `ALDIS_LINK_MAX_VIRTUAL_CHANNELS` VCs, (`frame_len`) for a frame
/// above `ALDIS_LINK_MAX_FRAME_OCTETS`.
///
/// # Safety
/// `storage` is valid for writes of one `aldis_channel_mux_t` and outlives its use; `cfg` is
/// valid for a read; `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aldis_channel_mux_init(
    storage: *mut aldis_channel_mux_t,
    cfg: *const aldis_channel_mux_config_t,
    err: *mut crate::aldis_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `cfg` is valid for shared reads as `# Safety` states; `abi::as_ref_disjoint`
        // checks NULL, alignment, and overlap with `storage`.
        let cfg = unsafe {
            abi::as_ref_disjoint(
                cfg,
                &[(storage.cast::<u8>(), size_of::<aldis_channel_mux_t>())],
            )
        }?;
        match parse::<aldis_link_protocol>(cfg.protocol)? {
            #[cfg(feature = "tm")]
            aldis_link_protocol::ALDIS_LINK_PROTOCOL_TM => {
                // SAFETY: `storage` is valid for writes as `# Safety` states; `mx_init` checks
                // NULL and alignment.
                unsafe { mx_init::<Tm>(storage, cfg) }
            }
            #[cfg(not(feature = "tm"))]
            aldis_link_protocol::ALDIS_LINK_PROTOCOL_TM => Err(unsupported_protocol()),
            #[cfg(feature = "aos")]
            aldis_link_protocol::ALDIS_LINK_PROTOCOL_AOS => {
                // SAFETY: `storage` is valid for writes as `# Safety` states; `mx_init` checks
                // NULL and alignment.
                unsafe { mx_init::<Aos>(storage, cfg) }
            }
            #[cfg(not(feature = "aos"))]
            aldis_link_protocol::ALDIS_LINK_PROTOCOL_AOS => Err(unsupported_protocol()),
            #[cfg(feature = "uslp")]
            aldis_link_protocol::ALDIS_LINK_PROTOCOL_USLP => {
                // SAFETY: `storage` is valid for writes as `# Safety` states; `mx_init` checks
                // NULL and alignment.
                unsafe { mx_init::<Uslp>(storage, cfg) }
            }
            #[cfg(not(feature = "uslp"))]
            aldis_link_protocol::ALDIS_LINK_PROTOCOL_USLP => Err(unsupported_protocol()),
            aldis_link_protocol::ALDIS_LINK_PROTOCOL_TC => Err(unsupported_protocol()),
        }
    })
}

/// The engine behind `h`.
///
/// # Safety
/// As for `handle::get`.
#[expect(unsafe_code, reason = "checks a caller handle (CABI-032, GEN-071)")]
unsafe fn mx_engine(h: *mut aldis_channel_mux_t) -> Result<handle::Handle<ChannelMuxState>> {
    // SAFETY: forwarded from the caller.
    unsafe { handle::get(h) }
}

handle::step_io!(
    aldis_channel_mux_t,
    aldis_channel_mux_input_t,
    aldis_channel_mux_actions_t
);

impl handle::Step for aldis_channel_mux_t {
    fn step(
        state: &mut ChannelMuxState,
        input: &aldis_channel_mux_input_t,
        data: &[u8],
        area: &mut crate::abi::UninitBuf<'_>,
        actions: Out<'_, aldis_channel_mux_actions_t>,
    ) -> Result<()> {
        actions.set(state.step(input, data, area)?);
        Ok(())
    }
}

/// Runs one input of the `ChannelMux` (API-057, CABI-040).
///
/// The octets of the frame of `OPPORTUNITY` go to `out`, which must hold at least the frame
/// length of the configuration (LNK-075).
///
/// # Errors
/// `ALDIS_ERR_INVALID_HANDLE`; `ALDIS_ERR_INVALID_FIELD` for a CABI-022 violation or a flag or
/// constant that is none; for `OFFER`: `ALDIS_ERR_UNKNOWN_CHANNEL` (also `map_id`),
/// `ALDIS_ERR_INVALID_FIELD` (`first_header_pointer`, `map_id`, `cop_in_effect`, `qos`,
/// `protocol_control_command_flag`), `ALDIS_ERR_OUT_OF_RANGE` (`vcf_count`),
/// `ALDIS_ERR_LENGTH_MISMATCH` (`field_len`), `ALDIS_ERR_WOULD_BLOCK` (LNK-076); for `SET_OCF`
/// and `SET_FSH`: `ALDIS_ERR_UNKNOWN_CHANNEL`, `ALDIS_ERR_INVALID_FIELD` (`ocf_flag`,
/// `fsh_flag`), `ALDIS_ERR_LENGTH_MISMATCH` (`fsh_len`); for `SET_INSERT`:
/// `ALDIS_ERR_INVALID_FIELD`, `ALDIS_ERR_LENGTH_MISMATCH` (`insert_zone_len`); for
/// `OPPORTUNITY`: `ALDIS_ERR_BUFFER_TOO_SMALL`; for `RECONFIGURE`: as `aldis_channel_mux_init`,
/// and `ALDIS_ERR_INVALID_CONFIG` (`link_protocol`) for another protocol. The engine is
/// unchanged and `actions` is not written.
///
/// # Safety
/// `h` is a handle from `aldis_channel_mux_init` whose storage is still valid, or detectably
/// invalid storage; `input` is valid for a read, and its `data` for `data_len` octets; `out` is
/// valid for `out_cap` octets of writes (it may be `NULL` when `out_cap` is 0); `actions` is
/// valid for one write; `err` is `NULL` or valid for one write. No other thread uses the
/// storage (CABI-050).
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aldis_channel_mux_step(
    h: *mut aldis_channel_mux_t,
    input: *const aldis_channel_mux_input_t,
    out: *mut u8,
    out_cap: usize,
    actions: *mut aldis_channel_mux_actions_t,
    err: *mut crate::aldis_error_detail_t,
) -> u32 {
    // SAFETY: every pointer is valid as `# Safety` states; `handle` checks them.
    unsafe { handle::step::<aldis_channel_mux_t>(h, input, out, out_cap, actions, err) }
}

/// Reads the counters and the occupancy of the `ChannelMux` (API-056, LNK-002). It changes
/// nothing.
///
/// # Errors
/// `ALDIS_ERR_INVALID_HANDLE`; `ALDIS_ERR_INVALID_FIELD` for a CABI-022 violation.
///
/// # Safety
/// As for [`aldis_channel_mux_step`]; `status` is valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aldis_channel_mux_status(
    h: *mut aldis_channel_mux_t,
    status: *mut aldis_channel_mux_status_t,
    err: *mut crate::aldis_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `h` is a valid or detectably invalid handle as `# Safety` states.
        let h = unsafe { mx_engine(h) }?;
        // SAFETY: `status` is valid for one write as `# Safety` states; `abi::out_disjoint` checks
        // NULL, alignment, and overlap with storage.
        let status = unsafe { abi::out_disjoint(status, &[h.range()]) }?;
        let s = h.read(ChannelMuxState::status);
        status.set(aldis_channel_mux_status_t {
            frames_out: s.frames_out.get(),
            oid_frames: s.oid_frames.get(),
            offers: s.offers.get(),
            refused: s.refused.get(),
            would_block: s.would_block.get(),
            insert_repeated: s.insert_repeated.get(),
            discarded_octets: s.discarded_octets.get(),
            slots: s.slots.into(),
        });
        Ok(())
    })
}

/// Releases the storage: later calls on it fail with `ALDIS_ERR_INVALID_HANDLE` (CABI-032). An
/// invalid handle is ignored.
///
/// # Safety
/// As for [`aldis_channel_mux_step`].
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aldis_channel_mux_deinit(h: *mut aldis_channel_mux_t) {
    // SAFETY: forwarded from the caller; `handle::deinit` checks the tag.
    unsafe { handle::deinit(h) }
}

#[cfg(all(test, feature = "aos"))]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn the_role_of_an_aos_vc_gives_the_content_of_its_codec_configuration() {
        // req: LNK-078, CABI-040, RS-020
        let cases = [
            (
                crate::link::common::ALDIS_LINK_CONTENT_PACKETS,
                AosContent::Mpdu,
            ),
            (
                crate::link::common::ALDIS_LINK_CONTENT_VCA,
                AosContent::VcaSdu,
            ),
            (
                crate::link::common::ALDIS_LINK_CONTENT_BITSTREAM,
                AosContent::Bpdu,
            ),
            (
                crate::link::common::ALDIS_LINK_CONTENT_UNSERVED,
                AosContent::IdleData,
            ),
        ];
        let physical =
            AosPhysicalChannelConfig::new(28, false, 0, true, AosEdition::Issue5).unwrap();
        let aos_channel =
            AosChannel::new(physical, SpacecraftId::<10>::try_from(421).unwrap(), false).unwrap();
        for (role, content) in cases {
            let vc = aldis_channel_mux_vc_t {
                vc_id: 1,
                role,
                ..aldis_channel_mux_vc_t::default()
            };
            let members = <Aos as MxProtocol>::members(&vc).unwrap();
            let params = <Aos as MxProtocol>::vc_params(
                &aos_channel,
                VcId::<6>::try_from(1).unwrap(),
                SecurityLayout::NONE,
                members,
            )
            .unwrap();
            assert_eq!(params.config().content(), content, "{role}");
        }
    }
}
