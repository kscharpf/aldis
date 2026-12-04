//! C ABI of the `AccessGenerator` (LNK-010…015, LNK-003, CABI-030…032, CABI-040; M4 plan D4, WP-7a).
//!
//! One opaque handle (`ccsds_access_generator_t`) in the pattern of [`crate::link`]: the caller declares the typed
//! storage, `_init` places the engine of the protocol named in the configuration
//! (`ccsds_link_channel_t::protocol`) in it, and every input is one `_step` call that returns
//! the actions of the input in a fixed-capacity actions struct. The octets of a data field go
//! to the caller's `out` area and the action holds their `ccsds_range_t` (API-061). The status
//! is a read-only call (API-056); there is no `poll_*` call and no callback. A failed call
//! leaves the engine as it was and writes no actions (API-058).

use metal_ccsds::core::Result;
use metal_ccsds::core::ids::VcId;
use metal_ccsds::link::access::{
    ACCESS_GENERATOR_MAX_ACTIONS, AccessActions, AccessChannel, AccessGenerator,
    AccessGeneratorBuffers, AccessGeneratorConfig, AccessGeneratorHead, AccessInput, AccessOutput,
};

use super::common::{fill_actions, range};
use crate::abi::{self, Out};
use crate::capacities::CCSDS_LINK_PACKET_QUEUE_OCTETS;
use crate::handle::{self, Storage};
#[cfg(feature = "uslp")]
use crate::link::uslp_params;
use crate::link::{
    RouteFields, ccsds_link_channel_t, ccsds_link_occupancy_t, ccsds_link_protocol, protocol,
    unsupported_protocol,
};
use crate::mirror::{mirror, parse};
use crate::range::ccsds_range_t;

/// The queue capacity of the engine: `CCSDS_LINK_PACKET_QUEUE_OCTETS` (CABI-030).
const Q: usize = CCSDS_LINK_PACKET_QUEUE_OCTETS;

/// The most actions one `ccsds_access_generator_step` returns (LNK-074).
pub const CCSDS_ACCESS_GENERATOR_MAX_ACTIONS: usize = 1;
const _: () = assert!(CCSDS_ACCESS_GENERATOR_MAX_ACTIONS == ACCESS_GENERATOR_MAX_ACTIONS);

/// 64-bit words of one `ccsds_access_generator_t` (CABI-031).
pub const CCSDS_ACCESS_GENERATOR_WORDS: usize = 1039;
const _: () = assert!(
    size_of::<crate::handle::Slot<AccessGeneratorState>>() <= CCSDS_ACCESS_GENERATOR_WORDS * 8
);

/// The `AccessGenerator` of the protocol chosen at `ccsds_access_generator_init` (LNK-001).
pub(crate) type AccessGeneratorState = AccessGenerator<Q>;

/// The kind of an `ccsds_access_generator_input_t` (LNK-020, LNK-003; API-057).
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
pub enum ccsds_access_generator_input {
    /// A whole SDU (`data`): LNK-020.
    CCSDS_ACCESS_GENERATOR_INPUT_SUBMIT_SDU = 0,
    /// Give out the next field (LNK-020).
    CCSDS_ACCESS_GENERATOR_INPUT_RELEASE = 1,
    /// Replace the configuration (`config`) between data units, discarding the queue
    /// (LNK-003). The protocol cannot change.
    CCSDS_ACCESS_GENERATOR_INPUT_RECONFIGURE = 2,
}
mirror!(pub ccsds_access_generator_input: u32 {
    CCSDS_ACCESS_GENERATOR_INPUT_SUBMIT_SDU,
    CCSDS_ACCESS_GENERATOR_INPUT_RELEASE,
    CCSDS_ACCESS_GENERATOR_INPUT_RECONFIGURE
});

/// The kind of an `ccsds_access_generator_action_t` (API-057).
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
pub enum ccsds_access_generator_action {
    /// A data field, in `out` (LNK-020).
    CCSDS_ACCESS_GENERATOR_ACTION_DATA_FIELD = 0,
    /// A reconfiguration discarded `octets` (LNK-003).
    CCSDS_ACCESS_GENERATOR_ACTION_DISCARDED = 1,
}
mirror!(pub ccsds_access_generator_action: u32 {
    CCSDS_ACCESS_GENERATOR_ACTION_DATA_FIELD,
    CCSDS_ACCESS_GENERATOR_ACTION_DISCARDED
});

/// An `AccessGenerator` in caller storage: the caller declares an object of this type, and the
/// pointer to it is the handle (LNK-020, CABI-031, CABI-032). The words are the library's.
#[repr(C)]
pub struct ccsds_access_generator_t {
    /// The slot of [`handle`]: the tag, then the state.
    pub words: [u64; CCSDS_ACCESS_GENERATOR_WORDS],
}

impl Storage for ccsds_access_generator_t {
    type State = AccessGeneratorState;
    const MAGIC: u32 = 0x414C_4147; // "ALAG"
}

/// The managed parameters of an `AccessGenerator` (LNK-020, LNK-078).
///
/// Zero-initialize the struct before setting members: a member that the chosen `protocol` does not
/// read is ignored (OI-92).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_access_generator_config_t {
    /// The protocol and the channel (TM, AOS, or USLP).
    pub channel: ccsds_link_channel_t,
    /// The octets of the data field, header included (TM data field, AOS `VCA_SDU`, USLP
    /// TFDF), whose zone holds 1 to 65 535 octets, and which fits `CCSDS_LINK_PACKET_QUEUE_OCTETS`
    /// with the length of an SDU.
    pub field_len: usize,
    /// The longest SDU: 0 for the zone of the field; TM and AOS take exactly the zone (LNK-020).
    pub max_sdu_len: usize,
    /// The octet that fills the zone after the end of an SDU.
    pub idle_pattern: u8,
}

/// One input of an `AccessGenerator` (API-057, CABI-040). A field that the kind does not use is
/// ignored.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ccsds_access_generator_input_t {
    /// `CCSDS_ACCESS_GENERATOR_INPUT_*`.
    pub kind: u32,
    /// For `SUBMIT_SDU`: the SDU, read once and copied (API-060). `data` is checked on every kind and must not overlap
    /// the storage or `out`: `NULL` only with `data_len` 0.
    pub data: *const u8,
    /// The octets at `data`.
    pub data_len: usize,
    /// For `RECONFIGURE`: the new configuration.
    pub config: ccsds_access_generator_config_t,
}

/// One action of an `AccessGenerator` (API-057, API-061). A field that the kind does not use is
/// 0.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_access_generator_action_t {
    /// `CCSDS_ACCESS_GENERATOR_ACTION_*`.
    pub kind: u32,
    /// For `DATA_FIELD`: the VCID.
    pub vc_id: u8,
    /// For `DATA_FIELD`: where the field is in `out`.
    pub field: ccsds_range_t,
    /// For `DATA_FIELD`: 1 when the field has a Last Valid Octet Pointer (USLP), else 0.
    pub pointer_present: u8,
    /// For `DATA_FIELD` with a pointer: the raw Last Valid Octet Pointer.
    pub pointer: u16,
    /// For `DATA_FIELD`: 1 when the field has a MAP and `QoS` (USLP), else 0.
    pub route_present: u8,
    /// For `DATA_FIELD` with a route: the MAP ID.
    pub map_id: u8,
    /// For `DATA_FIELD` with a route: `CCSDS_LINK_QOS_*`.
    pub qos: u32,
    /// For `DISCARDED`: the octets discarded.
    pub octets: usize,
}

/// The actions of one input of an `AccessGenerator`.
///
/// Requirements: LNK-010, LNK-020, LNK-021, LNK-074, CABI-040; docs/04-engines.md §4.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_access_generator_actions_t {
    /// The number of actions in `items`, at most `CCSDS_ACCESS_GENERATOR_MAX_ACTIONS`.
    pub count: usize,
    /// The actions; those from `count` on are zero.
    pub items: [ccsds_access_generator_action_t; CCSDS_ACCESS_GENERATOR_MAX_ACTIONS],
}

/// A read-only snapshot of an `AccessGenerator` (API-056, LNK-002).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_access_generator_status_t {
    /// SDUs taken.
    pub sdus_in: u64,
    /// Data fields given out.
    pub fields_out: u64,
    /// SDUs refused as invalid (LNK-020).
    pub refused: u64,
    /// SDUs refused with `CCSDS_ERR_WOULD_BLOCK`.
    pub would_block: u64,
    /// Octets discarded by a reconfiguration (LNK-003).
    pub discarded_octets: u64,
    /// The SDU queue.
    pub queue: ccsds_link_occupancy_t,
}

/// The `AccessGenerator` configuration of `c`.
fn ag_config(c: &ccsds_access_generator_config_t) -> Result<AccessGeneratorConfig> {
    let channel = match protocol(&c.channel)? {
        #[cfg(feature = "tm")]
        ccsds_link_protocol::CCSDS_LINK_PROTOCOL_TM => AccessChannel::Tm {
            vc: VcId::<3>::try_from(c.channel.vc_id)?,
        },
        #[cfg(not(feature = "tm"))]
        ccsds_link_protocol::CCSDS_LINK_PROTOCOL_TM => return Err(unsupported_protocol()),
        #[cfg(feature = "aos")]
        ccsds_link_protocol::CCSDS_LINK_PROTOCOL_AOS => AccessChannel::Aos {
            vc: VcId::<6>::try_from(c.channel.vc_id)?,
        },
        #[cfg(not(feature = "aos"))]
        ccsds_link_protocol::CCSDS_LINK_PROTOCOL_AOS => return Err(unsupported_protocol()),
        #[cfg(feature = "uslp")]
        ccsds_link_protocol::CCSDS_LINK_PROTOCOL_USLP => AccessChannel::Uslp {
            vc: VcId::<6>::try_from(c.channel.vc_id)?,
            params: uslp_params(&c.channel)?,
        },
        #[cfg(not(feature = "uslp"))]
        ccsds_link_protocol::CCSDS_LINK_PROTOCOL_USLP => return Err(unsupported_protocol()),
        ccsds_link_protocol::CCSDS_LINK_PROTOCOL_TC => return Err(unsupported_protocol()),
    };
    let mut config = AccessGeneratorConfig::new(channel, c.field_len)?;
    if c.max_sdu_len != 0 {
        config = config.with_max_sdu_len(c.max_sdu_len)?;
    }
    Ok(config.with_idle_pattern(c.idle_pattern))
}

// SAFETY: `head` and `bufs` are the only fields of `AccessGenerator`, offsets come from
// `offset_of!`, and `AccessGeneratorBuffers` is plain octet arrays, valid when zeroed (OI-91).
handle::impl_in_place!(unsafe <const NQ: usize> AccessGenerator<NQ> {
    Head = AccessGeneratorHead;
    Buffers = AccessGeneratorBuffers<NQ>;
});

/// One step of `engine` (API-057).
fn ag_run(
    engine: &mut AccessGeneratorState,
    input: &ccsds_access_generator_input_t,
    data: &[u8],
    area: &mut crate::abi::UninitBuf<'_>,
) -> Result<ccsds_access_generator_actions_t> {
    let input = match parse::<ccsds_access_generator_input>(input.kind)? {
        ccsds_access_generator_input::CCSDS_ACCESS_GENERATOR_INPUT_SUBMIT_SDU => {
            AccessInput::SubmitSdu(data)
        }
        ccsds_access_generator_input::CCSDS_ACCESS_GENERATOR_INPUT_RELEASE => AccessInput::Release,
        ccsds_access_generator_input::CCSDS_ACCESS_GENERATOR_INPUT_RECONFIGURE => {
            AccessInput::Reconfigure(ag_config(&input.config)?)
        }
    };
    let list = engine.step(input, area)?;
    Ok(ag_actions(&list))
}

fn ag_status(engine: &AccessGeneratorState) -> ccsds_access_generator_status_t {
    let s = engine.status();
    ccsds_access_generator_status_t {
        sdus_in: s.sdus_in.get(),
        fields_out: s.fields_out.get(),
        refused: s.refused.get(),
        would_block: s.would_block.get(),
        discarded_octets: s.discarded_octets.get(),
        queue: s.queue.into(),
    }
}

/// The C form of the actions of one step (LNK-020).
fn ag_actions(list: &AccessActions) -> ccsds_access_generator_actions_t {
    let mut result = ccsds_access_generator_actions_t::default();
    result.count = fill_actions(list, &mut result.items, ag_action);
    result
}

fn ag_action(output: &AccessOutput) -> ccsds_access_generator_action_t {
    match output {
        AccessOutput::DataField(f) => {
            let route = RouteFields::from(f.route);
            ccsds_access_generator_action_t {
                kind: CCSDS_ACCESS_GENERATOR_ACTION_DATA_FIELD,
                vc_id: f.vc,
                field: range(f.field),
                pointer_present: u8::from(f.pointer.is_some()),
                pointer: f.pointer.unwrap_or(0),
                route_present: route.present,
                map_id: route.map_id,
                qos: route.qos,
                octets: 0,
            }
        }
        AccessOutput::Discarded { octets } => ccsds_access_generator_action_t {
            kind: CCSDS_ACCESS_GENERATOR_ACTION_DISCARDED,
            octets: *octets,
            ..ccsds_access_generator_action_t::default()
        },
    }
}

/// Places an `AccessGenerator` with an empty queue in `storage` (LNK-020; CABI-031, CABI-032).
///
/// # Errors
/// `CCSDS_ERR_INVALID_FIELD` for `NULL` or misaligned `storage` or `cfg`, or a constant that is
/// none; `CCSDS_ERR_INVALID_CONFIG` (`link_protocol`) for TC, (`field_len`, `max_sdu_len`) for a
/// value LNK-078 refuses; `CCSDS_ERR_OUT_OF_RANGE` (`vc_id`, `upid`, `map_id`);
/// `CCSDS_ERR_CAPACITY_EXCEEDED` (`max_sdu_len`) when the longest SDU and its length do not fit
/// `CCSDS_LINK_PACKET_QUEUE_OCTETS`.
///
/// # Safety
/// `storage` is valid for writes of one `ccsds_access_generator_t` and outlives its use; `cfg`
/// is valid for a read; `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_access_generator_init(
    storage: *mut ccsds_access_generator_t,
    cfg: *const ccsds_access_generator_config_t,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `cfg` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let cfg = unsafe { abi::read(cfg) }?;
        let head = AccessGenerator::<Q>::new_head(ag_config(&cfg)?)?;
        // SAFETY: `storage` is valid for writes as `# Safety` states; `handle::init_engine` checks
        // NULL and alignment.
        unsafe { handle::init_engine(storage, head) }
    })
}

handle::step_io!(
    ccsds_access_generator_t,
    ccsds_access_generator_input_t,
    ccsds_access_generator_actions_t
);

impl handle::Step for ccsds_access_generator_t {
    fn step(
        state: &mut AccessGeneratorState,
        input: &ccsds_access_generator_input_t,
        data: &[u8],
        area: &mut crate::abi::UninitBuf<'_>,
        actions: Out<'_, ccsds_access_generator_actions_t>,
    ) -> Result<()> {
        actions.set(ag_run(state, input, data, area)?);
        Ok(())
    }
}

/// Runs one input of the `AccessGenerator` (API-057, CABI-040). The octets of a data field go
/// to `out`; the generator has no clock.
///
/// # Errors
/// `CCSDS_ERR_INVALID_HANDLE`; `CCSDS_ERR_INVALID_FIELD` for a CABI-022 violation or a constant
/// that is none; for `SUBMIT_SDU` and `RELEASE`: the errors of `AccessGenerator::step`
/// (`CCSDS_ERR_LENGTH_MISMATCH`, `CCSDS_ERR_OUT_OF_RANGE`, `CCSDS_ERR_WOULD_BLOCK`,
/// `CCSDS_ERR_BUFFER_TOO_SMALL`); for `RECONFIGURE`: as `ccsds_access_generator_init`, and
/// `CCSDS_ERR_INVALID_CONFIG` (`link_protocol`) for another protocol. The engine is unchanged
/// and `actions` is not written.
///
/// # Safety
/// `h` is a handle from `ccsds_access_generator_init` whose storage is still valid, or
/// detectably invalid storage; `input` is valid for a read, and its `data` for `data_len`
/// octets; `out` is valid for `out_cap` octets of writes (it may be `NULL` when `out_cap` is 0);
/// `actions` is valid for one write; `err` is `NULL` or valid for one write. No other thread
/// uses the storage (CABI-050).
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_access_generator_step(
    h: *mut ccsds_access_generator_t,
    input: *const ccsds_access_generator_input_t,
    out: *mut u8,
    out_cap: usize,
    actions: *mut ccsds_access_generator_actions_t,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: every pointer is valid as `# Safety` states; `handle` checks them.
    unsafe { handle::step::<ccsds_access_generator_t>(h, input, out, out_cap, actions, err) }
}

/// Reads the counters and the occupancy of the `AccessGenerator` (API-056, LNK-002). It changes
/// nothing.
///
/// # Errors
/// `CCSDS_ERR_INVALID_HANDLE`; `CCSDS_ERR_INVALID_FIELD` for a CABI-022 violation.
///
/// # Safety
/// As for [`ccsds_access_generator_step`]; `status` is valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_access_generator_status(
    h: *mut ccsds_access_generator_t,
    status: *mut ccsds_access_generator_status_t,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: every pointer is valid as `# Safety` states; `handle::read_out` checks them.
    unsafe { handle::read_out(h, status, err, ag_status) }
}

/// Releases the storage: later calls on it fail with `CCSDS_ERR_INVALID_HANDLE` (CABI-032). An
/// invalid handle is ignored.
///
/// # Safety
/// As for [`ccsds_access_generator_step`].
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_access_generator_deinit(h: *mut ccsds_access_generator_t) {
    // SAFETY: forwarded from the caller; `handle::deinit` checks the tag.
    unsafe { handle::deinit(h) }
}
