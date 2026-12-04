//! C ABI of the `PacketExtractor` (LNK-050…LNK-054, LNK-077, LNK-003, CABI-030…032, CABI-040;
//! M4 plan D4, WP-7b).
//!
//! One opaque handle (`ccsds_packet_extractor_t`) in the pattern of [`crate::link`]: the caller
//! declares the typed storage, `_init` places the engine of the protocol named in the
//! configuration in it, and every input is one `_step` call that returns the actions of the
//! input in a fixed-capacity actions struct. The octets of a delivered part go to the caller's
//! `out` area and the action holds their `ccsds_range_t` (API-061). The status is a read-only
//! call (API-056); there is no callback. A failed call leaves the engine as it was and writes no
//! actions (API-058).
//!
//! **Protocol.** The first member of the configuration names the protocol (`protocol`, an
//! `CCSDS_LINK_PROTOCOL_*` constant): TM, AOS, or USLP. The configuration holds the
//! `ccsds_link_channel_t` of the generators; its `vc_id` is not read, because the extractor
//! serves the data fields the receiver delivers for one VC. The extractor holds an assembly
//! buffer of `CCSDS_LINK_PACKET_QUEUE_OCTETS` octets and takes a data field of
//! `CCSDS_LINK_MAX_FRAME_OCTETS` at most (CABI-030).

use metal_ccsds::core::Result;
use metal_ccsds::link::extractor::{
    EXTRACTOR_MAX_ACTIONS, ExtractionError, ExtractorActions, ExtractorInput, ExtractorOutput,
    FieldIn, PacketExtractor, PacketExtractorBuffers, PacketExtractorConfig, PacketExtractorHead,
};
use metal_ccsds::link::protocol::PacketProtocolConfig;

use super::common::{fill_actions, range};
use crate::abi::{self, Out, flag};
use crate::capacities::{CCSDS_LINK_MAX_FRAME_OCTETS, CCSDS_LINK_PACKET_QUEUE_OCTETS};
use crate::handle::{self, Storage};
#[cfg(feature = "aos")]
use crate::link::aos_params;
#[cfg(all(feature = "uslp", feature = "epp"))]
use crate::link::uslp_params;
use crate::link::{
    ccsds_link_channel_t, ccsds_link_occupancy_t, ccsds_link_protocol, protocol,
    unsupported_protocol, valid_pvns,
};
use crate::mirror::{mirror, parse};
use crate::range::ccsds_range_t;

/// The data field capacity of the extractor: `CCSDS_LINK_MAX_FRAME_OCTETS` (CABI-030).
const D: usize = CCSDS_LINK_MAX_FRAME_OCTETS;
/// The assembly buffer of the extractor: `CCSDS_LINK_PACKET_QUEUE_OCTETS` (CABI-030).
const M: usize = CCSDS_LINK_PACKET_QUEUE_OCTETS;

/// The most actions one `ccsds_packet_extractor_step` returns (LNK-074): a run of packets, an
/// incomplete packet, a discard, and an error.
pub const CCSDS_PACKET_EXTRACTOR_MAX_ACTIONS: usize = 4;
const _: () = assert!(CCSDS_PACKET_EXTRACTOR_MAX_ACTIONS == EXTRACTOR_MAX_ACTIONS);

/// 64-bit words of one `ccsds_packet_extractor_t` (CABI-031): the tag and the engine at the build
/// capacities; the build fails when it outgrows it.
pub const CCSDS_PACKET_EXTRACTOR_WORDS: usize = 1042;
const _: () = assert!(
    size_of::<crate::handle::Slot<PacketExtractorState>>() <= CCSDS_PACKET_EXTRACTOR_WORDS * 8
);

/// The `PacketExtractor` of the protocol chosen at `ccsds_packet_extractor_init` (LNK-001).
pub(crate) type PacketExtractorState = PacketExtractor<M, D>;

/// The kind of an `ccsds_packet_extractor_input_t` (LNK-060…LNK-064, LNK-003; API-057).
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
pub enum ccsds_packet_extractor_input {
    /// A data field of the VC (`data`, `header_pointer`, `gap`): LNK-060.
    CCSDS_PACKET_EXTRACTOR_INPUT_DATA_FIELD = 0,
    /// Replace the configuration (`config`) between data units, discarding the packet in
    /// progress (LNK-003). The protocol cannot change.
    CCSDS_PACKET_EXTRACTOR_INPUT_RECONFIGURE = 1,
}
mirror!(pub ccsds_packet_extractor_input: u32 {
    CCSDS_PACKET_EXTRACTOR_INPUT_DATA_FIELD,
    CCSDS_PACKET_EXTRACTOR_INPUT_RECONFIGURE
});

/// The kind of an `ccsds_packet_extractor_action_t` (API-057).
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
pub enum ccsds_packet_extractor_action {
    /// Complete packets, one after the other in `out` (LNK-060).
    CCSDS_PACKET_EXTRACTOR_ACTION_PACKETS = 0,
    /// A partial packet flagged incomplete, in `out` (LNK-061).
    CCSDS_PACKET_EXTRACTOR_ACTION_INCOMPLETE_PACKET = 1,
    /// The partial packet was discarded: `octets` (LNK-061, LNK-003).
    CCSDS_PACKET_EXTRACTOR_ACTION_DISCARDED = 2,
    /// An extraction error (`error`; LNK-061, LNK-062).
    CCSDS_PACKET_EXTRACTOR_ACTION_ERROR = 3,
}
mirror!(pub ccsds_packet_extractor_action: u32 {
    CCSDS_PACKET_EXTRACTOR_ACTION_PACKETS,
    CCSDS_PACKET_EXTRACTOR_ACTION_INCOMPLETE_PACKET,
    CCSDS_PACKET_EXTRACTOR_ACTION_DISCARDED,
    CCSDS_PACKET_EXTRACTOR_ACTION_ERROR
});

/// An extraction error of a `PacketExtractor` (LNK-061, LNK-062; docs/04-engines.md §5).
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
pub enum ccsds_packet_extractor_error {
    /// A packet is longer than the Maximum Packet Length.
    CCSDS_PACKET_EXTRACTOR_ERROR_PACKET_TOO_LONG = 0,
    /// A packet's PVN is not in the valid set.
    CCSDS_PACKET_EXTRACTOR_ERROR_INVALID_PVN = 1,
    /// The length fields disagree with the First Header Pointer, or a length field is invalid.
    CCSDS_PACKET_EXTRACTOR_ERROR_LENGTH_INCONSISTENT = 2,
}
mirror!(pub ccsds_packet_extractor_error: u32 {
    CCSDS_PACKET_EXTRACTOR_ERROR_PACKET_TOO_LONG,
    CCSDS_PACKET_EXTRACTOR_ERROR_INVALID_PVN,
    CCSDS_PACKET_EXTRACTOR_ERROR_LENGTH_INCONSISTENT
});

/// A `PacketExtractor` in caller storage: the caller declares an object of this type, and the
/// pointer to it is the handle (LNK-060, CABI-031, CABI-032). The words are the library's.
#[repr(C)]
pub struct ccsds_packet_extractor_t {
    /// The slot of [`handle`]: the tag, then the state.
    pub words: [u64; CCSDS_PACKET_EXTRACTOR_WORDS],
}

impl Storage for ccsds_packet_extractor_t {
    type State = PacketExtractorState;
    const MAGIC: u32 = 0x414C_5045; // "ALPE"
}

/// The managed parameters of a `PacketExtractor` (132.0 §5.4 Table 5-4; 732.0 §5.5 Table 5-4;
/// 732.1 §5.6 Table 5-5; LNK-060…LNK-063).
///
/// Zero-initialize the struct before setting members: a member that the chosen `protocol` does not
/// read is ignored (OI-92).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_packet_extractor_config_t {
    /// The protocol (TM, AOS, or USLP) and its parameters; `vc_id` is not read.
    pub channel: ccsds_link_channel_t,
    /// 1 when Space Packets (PVN 0) are valid, else 0.
    pub space_packets: u8,
    /// 1 when Encapsulation Packets (PVN 7) are valid, else 0. At least one of the two is 1.
    pub encapsulation_packets: u8,
    /// The longest packet in octets, at least 1 and at most `CCSDS_LINK_PACKET_QUEUE_OCTETS`.
    pub max_packet_len: usize,
    /// 1 to deliver partial packets flagged incomplete (LNK-061), else 0.
    pub deliver_incomplete: u8,
    /// 1 to deliver idle packets (LNK-063), else 0.
    pub deliver_idle: u8,
}

/// One input of a `PacketExtractor` (API-057, CABI-040). A field that the kind does not use is
/// ignored.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ccsds_packet_extractor_input_t {
    /// `CCSDS_PACKET_EXTRACTOR_INPUT_*`.
    pub kind: u32,
    /// For `DATA_FIELD`: the data field as the `FrameReceiver` delivers it, read once and copied
    /// (API-060). `data` is checked on every kind and must not overlap the storage or `out`:
    /// `NULL` only with `data_len` 0.
    pub data: *const u8,
    /// The octets at `data`.
    pub data_len: usize,
    /// For `DATA_FIELD`: 1 when `header_pointer` is the First Header Pointer of the TM frame
    /// header (TM only; AOS and USLP carry it in `data`), else 0.
    pub header_pointer_present: u8,
    /// For `DATA_FIELD`: the First Header Pointer of the TM frame header.
    pub header_pointer: u16,
    /// For `DATA_FIELD`: 1 when a frame gap was flagged on this field (LNK-051, LNK-061).
    pub gap: u8,
    /// For `RECONFIGURE`: the new configuration.
    pub config: ccsds_packet_extractor_config_t,
}

/// One action of a `PacketExtractor` (API-057, API-061). A field that the kind does not use is
/// 0.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_packet_extractor_action_t {
    /// `CCSDS_PACKET_EXTRACTOR_ACTION_*`.
    pub kind: u32,
    /// For `PACKETS`: where the run of complete packets is in `out`, each as long as its own
    /// length field says; for `INCOMPLETE_PACKET`: where the packet is.
    pub packets: ccsds_range_t,
    /// For `PACKETS`: how many packets the run holds.
    pub count: usize,
    /// For `INCOMPLETE_PACKET`: the Packet Version Number in the header.
    pub pvn: u8,
    /// For `DISCARDED`: the octets of the partial packet.
    pub octets: usize,
    /// For `ERROR`: `CCSDS_PACKET_EXTRACTOR_ERROR_*`.
    pub error: u32,
}

/// The actions of one input of a `PacketExtractor`.
///
/// Requirements: LNK-050, LNK-060, LNK-074, CABI-040; docs/04-engines.md §4.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_packet_extractor_actions_t {
    /// The number of actions in `items`, at most `CCSDS_PACKET_EXTRACTOR_MAX_ACTIONS`.
    pub count: usize,
    /// The actions; those from `count` on are zero.
    pub items: [ccsds_packet_extractor_action_t; CCSDS_PACKET_EXTRACTOR_MAX_ACTIONS],
}

/// A read-only snapshot of a `PacketExtractor` (API-056, LNK-002).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_packet_extractor_status_t {
    /// Data fields taken.
    pub fields_in: u64,
    /// Packets returned, incomplete ones included.
    pub packets_out: u64,
    /// Packets returned flagged incomplete.
    pub incomplete_out: u64,
    /// Idle packets seen, whether delivered or dropped (LNK-063).
    pub idle_packets: u64,
    /// Octets of partial packets discarded (LNK-061).
    pub discarded_octets: u64,
    /// Fields flagged with a frame gap (LNK-051).
    pub gaps: u64,
    /// Extraction errors `PacketTooLong` (LNK-062).
    pub packet_too_long: u64,
    /// Extraction errors `InvalidPvn` (LNK-062).
    pub invalid_pvn: u64,
    /// Extraction errors `LengthInconsistent` (LNK-061).
    pub length_inconsistent: u64,
    /// The assembly buffer: the octets of the packet in progress.
    pub assembly: ccsds_link_occupancy_t,
}

/// The `PacketExtractor` configuration of `c`.
fn pe_config(c: &ccsds_packet_extractor_config_t) -> Result<PacketExtractorConfig> {
    use metal_ccsds::link::extractor::{IdlePackets, IncompletePackets};
    let proto = match protocol(&c.channel)? {
        #[cfg(feature = "tm")]
        ccsds_link_protocol::CCSDS_LINK_PROTOCOL_TM => PacketProtocolConfig::Tm,
        #[cfg(not(feature = "tm"))]
        ccsds_link_protocol::CCSDS_LINK_PROTOCOL_TM => return Err(unsupported_protocol()),
        #[cfg(feature = "aos")]
        ccsds_link_protocol::CCSDS_LINK_PROTOCOL_AOS => {
            PacketProtocolConfig::Aos(aos_params(&c.channel)?)
        }
        #[cfg(not(feature = "aos"))]
        ccsds_link_protocol::CCSDS_LINK_PROTOCOL_AOS => return Err(unsupported_protocol()),
        #[cfg(all(feature = "uslp", feature = "epp"))]
        ccsds_link_protocol::CCSDS_LINK_PROTOCOL_USLP => {
            PacketProtocolConfig::Uslp(uslp_params(&c.channel)?)
        }
        #[cfg(not(all(feature = "uslp", feature = "epp")))]
        ccsds_link_protocol::CCSDS_LINK_PROTOCOL_USLP => return Err(unsupported_protocol()),
        ccsds_link_protocol::CCSDS_LINK_PROTOCOL_TC => return Err(unsupported_protocol()),
    };
    let incomplete = if flag(c.deliver_incomplete)? {
        IncompletePackets::Deliver
    } else {
        IncompletePackets::Discard
    };
    let idle = if flag(c.deliver_idle)? {
        IdlePackets::Deliver
    } else {
        IdlePackets::Drop
    };
    Ok(PacketExtractorConfig::new(
        proto,
        valid_pvns(c.space_packets, c.encapsulation_packets)?,
        c.max_packet_len,
    )?
    .with_delivery(incomplete, idle))
}

// SAFETY: `head` and `bufs` are the only fields of `PacketExtractor`, offsets come from
// `offset_of!`, and `PacketExtractorBuffers` is plain octet arrays, valid when zeroed (OI-91).
handle::impl_in_place!(unsafe <const NM: usize, const ND: usize> PacketExtractor<NM, ND> {
    Head = PacketExtractorHead;
    Buffers = PacketExtractorBuffers<NM>;
});

/// One step of `engine` (API-057).
fn pe_run(
    engine: &mut PacketExtractorState,
    input: &ccsds_packet_extractor_input_t,
    data: &[u8],
    area: &mut crate::abi::UninitBuf<'_>,
) -> Result<ExtractorActions> {
    let input = match parse::<ccsds_packet_extractor_input>(input.kind)? {
        ccsds_packet_extractor_input::CCSDS_PACKET_EXTRACTOR_INPUT_DATA_FIELD => {
            ExtractorInput::DataField(FieldIn {
                field: data,
                header_pointer: flag(input.header_pointer_present)?.then_some(input.header_pointer),
                gap: flag(input.gap)?,
            })
        }
        ccsds_packet_extractor_input::CCSDS_PACKET_EXTRACTOR_INPUT_RECONFIGURE => {
            ExtractorInput::Reconfigure(pe_config(&input.config)?)
        }
    };
    engine.step(input, area)
}

fn pe_action(output: &ExtractorOutput) -> ccsds_packet_extractor_action_t {
    match output {
        ExtractorOutput::Packets { run, count } => ccsds_packet_extractor_action_t {
            kind: CCSDS_PACKET_EXTRACTOR_ACTION_PACKETS,
            packets: range(*run),
            count: *count,
            ..ccsds_packet_extractor_action_t::default()
        },
        ExtractorOutput::IncompletePacket { pvn, packet } => ccsds_packet_extractor_action_t {
            kind: CCSDS_PACKET_EXTRACTOR_ACTION_INCOMPLETE_PACKET,
            packets: range(*packet),
            pvn: pvn.get(),
            ..ccsds_packet_extractor_action_t::default()
        },
        ExtractorOutput::Discarded { octets } => ccsds_packet_extractor_action_t {
            kind: CCSDS_PACKET_EXTRACTOR_ACTION_DISCARDED,
            octets: *octets,
            ..ccsds_packet_extractor_action_t::default()
        },
        ExtractorOutput::Error(e) => ccsds_packet_extractor_action_t {
            kind: CCSDS_PACKET_EXTRACTOR_ACTION_ERROR,
            error: match e {
                ExtractionError::PacketTooLong => CCSDS_PACKET_EXTRACTOR_ERROR_PACKET_TOO_LONG,
                ExtractionError::InvalidPvn => CCSDS_PACKET_EXTRACTOR_ERROR_INVALID_PVN,
                ExtractionError::LengthInconsistent => {
                    CCSDS_PACKET_EXTRACTOR_ERROR_LENGTH_INCONSISTENT
                }
            },
            ..ccsds_packet_extractor_action_t::default()
        },
    }
}

/// Places a `PacketExtractor` that has not yet synchronised in `storage` (LNK-060, LNK-061;
/// CABI-031, CABI-032).
///
/// # Errors
/// `CCSDS_ERR_INVALID_FIELD` for `NULL` or misaligned `storage` or `cfg`, a flag that is not 0
/// or 1, or a constant that is none; `CCSDS_ERR_INVALID_CONFIG` (`link_protocol`) for TC,
/// (`valid_pvns`, `max_packet_len`) for a value the configuration relations refuse;
/// `CCSDS_ERR_OUT_OF_RANGE` (`upid`, `map_id`); `CCSDS_ERR_CAPACITY_EXCEEDED`
/// (`max_packet_len`) above the assembly buffer or below the longest packet header.
///
/// # Safety
/// `storage` is valid for writes of one `ccsds_packet_extractor_t` and outlives its use; `cfg`
/// is valid for a read; `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_packet_extractor_init(
    storage: *mut ccsds_packet_extractor_t,
    cfg: *const ccsds_packet_extractor_config_t,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `cfg` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let cfg = unsafe { abi::read(cfg) }?;
        let head = PacketExtractor::<M, D>::new_head(pe_config(&cfg)?)?;
        // SAFETY: `storage` is valid for writes as `# Safety` states; `handle::init_engine` checks
        // NULL and alignment.
        unsafe { handle::init_engine(storage, head) }
    })
}

handle::step_io!(
    ccsds_packet_extractor_t,
    ccsds_packet_extractor_input_t,
    ccsds_packet_extractor_actions_t
);

impl handle::Step for ccsds_packet_extractor_t {
    fn step(
        state: &mut PacketExtractorState,
        input: &ccsds_packet_extractor_input_t,
        data: &[u8],
        area: &mut crate::abi::UninitBuf<'_>,
        actions: Out<'_, ccsds_packet_extractor_actions_t>,
    ) -> Result<()> {
        let list = pe_run(state, input, data, area)?;
        let mut result = ccsds_packet_extractor_actions_t::default();
        result.count = fill_actions(&list, &mut result.items, pe_action);
        actions.set(result);
        Ok(())
    }
}

/// Runs one input of the `PacketExtractor` (API-057, CABI-040).
///
/// The octets of the packets go to `out`, which must hold at least `max_packet_len − 1` plus
/// the octets of the packet zone of the data field (LNK-075).
///
/// # Errors
/// `CCSDS_ERR_INVALID_HANDLE`; `CCSDS_ERR_INVALID_FIELD` for a CABI-022 violation, a flag that
/// is not 0 or 1, a constant that is none, a TM field without a pointer
/// (`first_header_pointer`); `CCSDS_ERR_MALFORMED` (`first_header_pointer`,
/// `fhp_lvo_pointer`) for a pointer outside the zone; `CCSDS_ERR_CAPACITY_EXCEEDED`
/// (`field_len`) for a data field above `CCSDS_LINK_MAX_FRAME_OCTETS`;
/// `CCSDS_ERR_BUFFER_TOO_SMALL` for a short `out`; for `RECONFIGURE`: as
/// `ccsds_packet_extractor_init`, and `CCSDS_ERR_INVALID_CONFIG` (`link_protocol`) for another
/// protocol. The engine is unchanged and `actions` is not written.
///
/// # Safety
/// `h` is a handle from `ccsds_packet_extractor_init` whose storage is still valid, or
/// detectably invalid storage; `input` is valid for a read, and its `data` for `data_len`
/// octets; `out` is valid for `out_cap` octets of writes (it may be `NULL` when `out_cap` is 0);
/// `actions` is valid for one write; `err` is `NULL` or valid for one write. No other thread
/// uses the storage (CABI-050).
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_packet_extractor_step(
    h: *mut ccsds_packet_extractor_t,
    input: *const ccsds_packet_extractor_input_t,
    out: *mut u8,
    out_cap: usize,
    actions: *mut ccsds_packet_extractor_actions_t,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: every pointer is valid as `# Safety` states; `handle` checks them.
    unsafe { handle::step::<ccsds_packet_extractor_t>(h, input, out, out_cap, actions, err) }
}

/// Reads the counters and the occupancy of the `PacketExtractor` (API-056, LNK-002). It changes
/// nothing.
///
/// # Errors
/// `CCSDS_ERR_INVALID_HANDLE`; `CCSDS_ERR_INVALID_FIELD` for a CABI-022 violation.
///
/// # Safety
/// As for [`ccsds_packet_extractor_step`]; `status` is valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_packet_extractor_status(
    h: *mut ccsds_packet_extractor_t,
    status: *mut ccsds_packet_extractor_status_t,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: every pointer is valid as `# Safety` states; `handle::read_out` checks them.
    unsafe {
        handle::read_out(h, status, err, |state| {
            let s = state.status();
            ccsds_packet_extractor_status_t {
                fields_in: s.fields_in.get(),
                packets_out: s.packets_out.get(),
                incomplete_out: s.incomplete_out.get(),
                idle_packets: s.idle_packets.get(),
                discarded_octets: s.discarded_octets.get(),
                gaps: s.gaps.get(),
                packet_too_long: s.packet_too_long.get(),
                invalid_pvn: s.invalid_pvn.get(),
                length_inconsistent: s.length_inconsistent.get(),
                assembly: s.assembly.into(),
            }
        })
    }
}

/// Releases the storage: later calls on it fail with `CCSDS_ERR_INVALID_HANDLE` (CABI-032). An
/// invalid handle is ignored.
///
/// # Safety
/// As for [`ccsds_packet_extractor_step`].
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_packet_extractor_deinit(h: *mut ccsds_packet_extractor_t) {
    // SAFETY: forwarded from the caller; `handle::deinit` checks the tag.
    unsafe { handle::deinit(h) }
}
