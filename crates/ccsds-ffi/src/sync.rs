//! C ABI of `ccsds-sync`: the codec functions and the ASM search handle.
//!
//! Requirements: SYNC-001…SYNC-020, CABI-030…032, CABI-040, API-080, API-082 (CCSDS 131.0-B-6
//! §9, §10; M5 plan D3, WP-4).
//!
//! **Codec functions.** [`ccsds_sync_attach`] writes the CADU of a frame, and
//! [`ccsds_sync_randomize`] exclusive-ORs a buffer in place with the sequence the caller selects.
//! The caller randomizes the frame and then attaches the ASM, so the marker is never randomized
//! (SYNC-006). Neither keeps a pointer (API-060).
//!
//! **Handle.** The search engine is one opaque handle (`ccsds_sync_search_t`) in the pattern of
//! the link engines ([`crate::link`]): the caller declares the typed storage, `_init` places
//! the engine in it, every input is one `_step` call that returns the units of the input in a
//! fixed-capacity actions struct, and the status is a read-only call (API-056). The engine has no
//! timer, so `_step` takes no time (API-053). A failed call leaves the engine as it was and
//! writes no actions (API-058).
//!
//! **Choices.** The frame protocol is an `CCSDS_LINK_PROTOCOL_*` constant, as in the link
//! engines: TM, AOS, and USLP (fixed length); TC and a value that is none are
//! `CCSDS_ERR_INVALID_CONFIG` on `sync_protocol`. The randomizer sequence is its length in bits,
//! `CCSDS_SYNC_RANDOMIZER_131071` or `CCSDS_SYNC_RANDOMIZER_255`; any other value is
//! `CCSDS_ERR_INVALID_CONFIG` on `randomizer_sequence` (SYNC-020; OI-83 d).
//!
//! **Capacity.** A chunk is at most `CCSDS_SYNC_MAX_CHUNK_OCTETS` octets and a frame at most
//! `CCSDS_SYNC_MAX_FRAME_OCTETS` (CABI-030); the engine is built in place
//! (`metal_ccsds::sync::AsmSearch`, #240), so its partial-unit storage does not pass through the stack.

use metal_ccsds::core::{Error, ErrorKind, Result, field};
use metal_ccsds::sync::{
    AsmErrors, AsmSearch, AsmSearchBuffers, AsmSearchHead, RandomizerSequence, SearchActions,
    SearchInput, SearchState, SyncConfig, SyncProtocol, attach_asm, max_actions, randomize,
};

use crate::abi::{self, Out};
use crate::capacities::{CCSDS_SYNC_MAX_CHUNK_OCTETS, CCSDS_SYNC_MAX_FRAME_OCTETS};
use crate::handle::{self, InPlace, Storage};
use crate::link::common::range;
use crate::link::{CCSDS_LINK_PROTOCOL_AOS, CCSDS_LINK_PROTOCOL_TM, CCSDS_LINK_PROTOCOL_USLP};
use crate::mirror::{mirror, parse};
use crate::range::ccsds_range_t;

/// The capacities of the engine: `CCSDS_SYNC_MAX_FRAME_OCTETS` and `CCSDS_SYNC_MAX_CHUNK_OCTETS`
/// (CABI-030).
const F: usize = CCSDS_SYNC_MAX_FRAME_OCTETS;
const C: usize = CCSDS_SYNC_MAX_CHUNK_OCTETS;

/// The most units one `ccsds_sync_search_step` returns: ⌈`CCSDS_SYNC_MAX_CHUNK_OCTETS` / 5⌉, the
/// value for a frame of 1 octet (SYNC-013, API-057).
pub const CCSDS_SYNC_SEARCH_MAX_ACTIONS: usize = 52;

const _: () = assert!(CCSDS_SYNC_SEARCH_MAX_ACTIONS == max_actions(C));

/// The randomizer sequence of 131071 bits, h(x) = x^17 + x^14 + 1 (131.0 §10.4.1; SYNC-005): a
/// value of the `randomizer_sequence` argument of [`ccsds_sync_randomize`].
pub const CCSDS_SYNC_RANDOMIZER_131071: u32 = 131_071;

/// The legacy randomizer sequence of 255 bits, h(x) = x^8 + x^7 + x^5 + x^3 + 1 (131.0 §10.4.2;
/// SYNC-020): a value of the `randomizer_sequence` argument of [`ccsds_sync_randomize`].
pub const CCSDS_SYNC_RANDOMIZER_255: u32 = 255;

type Engine = AsmSearch<F, C, CCSDS_SYNC_SEARCH_MAX_ACTIONS>;
type Actions = SearchActions<CCSDS_SYNC_SEARCH_MAX_ACTIONS>;

/// 64-bit words of one `ccsds_sync_search_t` (CABI-031): the tag and the engine at the build
/// capacity; the build fails when the engine outgrows it.
pub const CCSDS_SYNC_SEARCH_WORDS: usize = 8201;

const _: () = assert!(size_of::<handle::Slot<Engine>>() <= CCSDS_SYNC_SEARCH_WORDS * 8);

/// The kind of an `ccsds_sync_search_input_t` (SYNC-015; API-057).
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
pub enum ccsds_sync_search_input {
    /// The next octets of the stream (`data`, at most `CCSDS_SYNC_MAX_CHUNK_OCTETS`), read most
    /// significant bit first (SYNC-007, SYNC-010).
    CCSDS_SYNC_SEARCH_INPUT_CHUNK = 0,
    /// Discard the partial unit and the window and restart the skipped-bit count, keeping the
    /// counters and the configuration (SYNC-015).
    CCSDS_SYNC_SEARCH_INPUT_RESET = 1,
    /// As `RESET`, with the new configuration `config` (SYNC-015).
    CCSDS_SYNC_SEARCH_INPUT_RECONFIGURE = 2,
}
mirror!(pub ccsds_sync_search_input: u32 {
    CCSDS_SYNC_SEARCH_INPUT_CHUNK,
    CCSDS_SYNC_SEARCH_INPUT_RESET,
    CCSDS_SYNC_SEARCH_INPUT_RECONFIGURE
});

/// The kind of an `ccsds_sync_search_action_t` (API-057, API-080).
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
pub enum ccsds_sync_search_action {
    /// A unit found after an ASM, in `out` (SYNC-011).
    CCSDS_SYNC_SEARCH_ACTION_UNIT = 0,
}
mirror!(pub ccsds_sync_search_action: u32 {
    CCSDS_SYNC_SEARCH_ACTION_UNIT
});

/// The state of the search engine, `state` of an `ccsds_sync_search_status_t` (SYNC-012).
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
pub enum ccsds_sync_search_state {
    /// Looking for the ASM (SYNC-007).
    CCSDS_SYNC_SEARCH_STATE_SEARCHING = 0,
    /// Taking the unit that follows a matched ASM (SYNC-009).
    CCSDS_SYNC_SEARCH_STATE_COLLECTING = 1,
}
mirror!(pub ccsds_sync_search_state: u32 {
    CCSDS_SYNC_SEARCH_STATE_SEARCHING,
    CCSDS_SYNC_SEARCH_STATE_COLLECTING
});

/// An ASM search engine in caller storage: the caller declares an object of this type, and the
/// pointer to it is the handle (SYNC-007, CABI-031, CABI-032). The words are the library's.
#[repr(C)]
pub struct ccsds_sync_search_t {
    /// The slot of [`handle`]: the tag, then the state.
    pub words: [u64; CCSDS_SYNC_SEARCH_WORDS],
}

impl Storage for ccsds_sync_search_t {
    type State = Engine;
    const MAGIC: u32 = 0x414C_5353; // "ALSS"
}

/// The configuration of the SYNC functions: the frame protocol, the frame length, and the
/// tolerance of the ASM search.
///
/// Taken by the engine and by the attach function (131.0 §11.1, §11.3, §11.4; SYNC-002, SYNC-016).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_sync_search_config_t {
    /// The frame protocol: `CCSDS_LINK_PROTOCOL_TM`, `_AOS`, or `_USLP` (fixed-length frames).
    pub protocol: u32,
    /// The frame length in octets, without the marker: 1 up to 2048 for TM, 65536 for AOS and
    /// USLP (131.0 §11.3, §11.4).
    pub frame_len: usize,
    /// The tolerated bit errors of the ASM, 0 to 15 (SYNC-007, SYNC-016). A high value raises
    /// the false-lock rate: about 43 % of random windows match at 15 (HZ-SYNC-01).
    /// `ccsds_sync_attach` does not read it.
    pub asm_errors: u32,
}

/// One input of the search engine (API-057, CABI-040). A field that the kind does not use is
/// ignored.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ccsds_sync_search_input_t {
    /// `CCSDS_SYNC_SEARCH_INPUT_*`.
    pub kind: u32,
    /// For `CHUNK`: the octets of the stream, read once (API-060). `data` is checked on every
    /// kind and must not overlap the storage or `out`: `NULL` only with `data_len` 0.
    pub data: *const u8,
    /// The octets at `data`, at most `CCSDS_SYNC_MAX_CHUNK_OCTETS`.
    pub data_len: usize,
    /// For `RECONFIGURE`: the new configuration.
    pub config: ccsds_sync_search_config_t,
}

/// One action of the search engine (API-057, API-061, SYNC-011). A field that the kind does not
/// use is 0.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_sync_search_action_t {
    /// `CCSDS_SYNC_SEARCH_ACTION_*`.
    pub kind: u32,
    /// For `UNIT`: the ASM bits that differed, 0 up to the tolerance.
    pub errors: u32,
    /// For `UNIT`: where the unit (the frame as received, possibly randomized, shifted to an
    /// octet boundary) is in `out`.
    pub unit: ccsds_range_t,
    /// For `UNIT`: the stream bits between the end of the previous unit (or the start or reset
    /// of the stream) and the first bit of the ASM, saturating at `UINT64_MAX`.
    pub skipped_bits: u64,
}

/// The actions of one input of the search engine.
///
/// Requirements: SYNC-011, SYNC-013, CABI-040; docs/04-engines.md §4.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ccsds_sync_search_actions_t {
    /// The number of actions in `items`, at most `CCSDS_SYNC_SEARCH_MAX_ACTIONS`.
    pub count: usize,
    /// The actions; those from `count` on are zero.
    pub items: [ccsds_sync_search_action_t; CCSDS_SYNC_SEARCH_MAX_ACTIONS],
}

/// A read-only snapshot of the search engine (SYNC-015, API-056).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_sync_search_status_t {
    /// Units returned.
    pub units_returned: u64,
    /// The sum of the `skipped_bits` of the units returned, saturating.
    pub skipped_bits_total: u64,
    /// `CCSDS_SYNC_SEARCH_STATE_*`.
    pub state: u32,
    /// The complete octets of the unit being collected; 0 while searching.
    pub partial_octets: usize,
}

/// The frame protocol of the constant `raw` (SYNC-002).
const fn protocol(raw: u32) -> Result<SyncProtocol> {
    match raw {
        CCSDS_LINK_PROTOCOL_TM => Ok(SyncProtocol::Tm),
        CCSDS_LINK_PROTOCOL_AOS => Ok(SyncProtocol::Aos),
        CCSDS_LINK_PROTOCOL_USLP => Ok(SyncProtocol::Uslp),
        _ => Err(Error::new(ErrorKind::InvalidConfig).with_field(field::SYNC_PROTOCOL)),
    }
}

/// The configuration of `c`, checked in the order protocol, frame length, tolerance (OI-83 c).
fn config(c: &ccsds_sync_search_config_t) -> Result<SyncConfig> {
    let p = protocol(c.protocol)?;
    SyncConfig::new(p, c.frame_len, AsmErrors::NONE)?;
    SyncConfig::new(p, c.frame_len, AsmErrors::new(c.asm_errors)?)
}

/// Writes the CADU of a frame: the ASM, then the frame as given (131.0 §9.2.1, §9.1.2 Table 9-1;
/// SYNC-001, SYNC-003, SYNC-006).
///
/// `frame` is the frame as it goes on the channel, randomized by the caller when the channel
/// randomizes (`ccsds_sync_randomize`). `out_len` receives `4 + cfg->frame_len`, the length of
/// the CADU. Nothing is written on error.
///
/// # Errors
/// `CCSDS_ERR_INVALID_CONFIG` (`sync_protocol`, `frame_len`, `asm_errors`) for a configuration
/// that is not valid, in that order; `CCSDS_ERR_LENGTH_MISMATCH` (`frame_len`) when `frame_len`
/// is not `cfg->frame_len`; `CCSDS_ERR_BUFFER_TOO_SMALL` (with `needed`) when `cap` is below the
/// CADU; CABI-022 violations, including `out` overlapping `frame`.
///
/// # Safety
/// `cfg` is valid for a read; `frame` is valid for `frame_len` octets (or `NULL` with 0); `out`
/// is valid for `cap` octets of writes; `out_len` is valid for one write; `err` is `NULL` or
/// valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_sync_attach(
    cfg: *const ccsds_sync_search_config_t,
    frame: *const u8,
    frame_len: usize,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `cfg` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let cfg = unsafe { abi::read(cfg) }?;
        let config = config(&cfg)?;
        // SAFETY: `frame` is valid for reads of `frame_len` octets (or NULL with 0) as `# Safety`
        // states; `abi::bytes` checks NULL and range.
        let input = unsafe { abi::bytes(frame, frame_len) }?;
        // SAFETY: `out` is valid for writes of `cap` octets as `# Safety` states;
        // `abi::bytes_uninit` checks NULL, range, and overlap with `frame`.
        let mut area = unsafe { abi::bytes_uninit(out, cap, &[(frame, frame_len)]) }?;
        // SAFETY: `out_len` is valid for one write as `# Safety` states; `abi::out_disjoint`
        // checks NULL, alignment, and overlap.
        let out_len =
            unsafe { abi::out_disjoint(out_len, &[(frame, frame_len), (out.cast_const(), cap)]) }?;
        out_len.set(attach_asm(&config, input, &mut area)?);
        Ok(())
    })
}

/// Exclusive-ORs the `len` octets at `data` in place with a pseudo-random sequence (131.0 §10;
/// SYNC-004, SYNC-005, SYNC-020).
///
/// One function for both directions: applying it twice restores the buffer. The sequence starts
/// at the first bit of the buffer on every call. `sequence` is the length of the sequence in bits,
/// `CCSDS_SYNC_RANDOMIZER_131071` or `CCSDS_SYNC_RANDOMIZER_255`. A buffer of any length is
/// accepted, including 0.
///
/// # Errors
/// `CCSDS_ERR_INVALID_CONFIG` (`randomizer_sequence`) for another `sequence`; CABI-022
/// violations (`data` `NULL` with `len` above 0, or a range that wraps). The buffer is not
/// changed on error.
///
/// # Safety
/// `data` is valid for reads and writes of `len` octets (or `NULL` with `len` 0); `err` is `NULL`
/// or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_sync_randomize(
    sequence: u32,
    data: *mut u8,
    len: usize,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        let sequence = RandomizerSequence::from_period(sequence)?;
        // SAFETY: `data` is valid for reads and writes of `len` octets (or NULL with 0) as
        // `# Safety` states; `abi::bytes_mut` checks NULL and range.
        let buf = unsafe { abi::bytes_mut(data, len, &[]) }?;
        randomize(sequence, buf);
        Ok(())
    })
}

#[expect(
    unsafe_code,
    reason = "the layout of an engine built in place (GEN-071)"
)]
// SAFETY: `head` and `bufs` are the only fields of the engine, and the offsets are `offset_of!`;
// the buffers are a plain octet array, valid when zeroed.
unsafe impl<const NF: usize, const NC: usize, const NA: usize> InPlace for AsmSearch<NF, NC, NA> {
    type Head = AsmSearchHead;
    type Buffers = AsmSearchBuffers<NF>;
    const HEAD_OFFSET: usize = <Self>::HEAD_OFFSET;
    const BUFFERS_OFFSET: usize = <Self>::BUFFERS_OFFSET;
}

/// One step of `engine` (API-057).
fn run(
    engine: &mut Engine,
    input: &ccsds_sync_search_input_t,
    data: &[u8],
    area: &mut crate::abi::UninitBuf<'_>,
) -> Result<Actions> {
    let input = match parse::<ccsds_sync_search_input>(input.kind)? {
        ccsds_sync_search_input::CCSDS_SYNC_SEARCH_INPUT_CHUNK => SearchInput::Chunk(data),
        ccsds_sync_search_input::CCSDS_SYNC_SEARCH_INPUT_RESET => {
            SearchInput::Reset { config: None }
        }
        ccsds_sync_search_input::CCSDS_SYNC_SEARCH_INPUT_RECONFIGURE => SearchInput::Reset {
            config: Some(config(&input.config)?),
        },
    };
    engine.step(input, area)
}

fn action(a: &metal_ccsds::sync::SearchAction) -> ccsds_sync_search_action_t {
    ccsds_sync_search_action_t {
        kind: CCSDS_SYNC_SEARCH_ACTION_UNIT,
        errors: u32::from(a.errors().get()),
        unit: range(a.unit()),
        skipped_bits: a.skipped_bits(),
    }
}

/// Places an ASM search engine in `storage`, in `Searching` with an empty window (SYNC-007;
/// CABI-031, CABI-032).
///
/// # Errors
/// `CCSDS_ERR_INVALID_FIELD` for `NULL` or misaligned `storage` or `cfg`;
/// `CCSDS_ERR_INVALID_CONFIG` (`sync_protocol`) for a protocol that is not TM, AOS, or USLP,
/// (`frame_len`) for a length of 0 or above the maximum of the protocol, (`asm_errors`) above 15,
/// in that order; `CCSDS_ERR_CAPACITY_EXCEEDED` for a frame above `CCSDS_SYNC_MAX_FRAME_OCTETS`
/// (no valid frame length is).
///
/// # Safety
/// `storage` is valid for writes of one `ccsds_sync_search_t` and outlives its use; `cfg` is
/// valid for a read; `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_sync_search_init(
    storage: *mut ccsds_sync_search_t,
    cfg: *const ccsds_sync_search_config_t,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `cfg` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let cfg = unsafe { abi::read(cfg) }?;
        let head = Engine::new_head(config(&cfg)?)?;
        // SAFETY: `storage` is valid for writes as `# Safety` states; `handle::init_engine` checks
        // NULL and alignment.
        unsafe { handle::init_engine(storage, head) }
    })
}

/// The engine behind `h`.
///
/// # Safety
/// As for `handle::get`.
#[expect(unsafe_code, reason = "checks a caller handle (CABI-032, GEN-071)")]
unsafe fn engine(h: *mut ccsds_sync_search_t) -> Result<handle::Handle<Engine>> {
    // SAFETY: forwarded from the caller.
    unsafe { handle::get(h) }
}

handle::step_io!(
    ccsds_sync_search_t,
    ccsds_sync_search_input_t,
    ccsds_sync_search_actions_t
);

impl handle::Step for ccsds_sync_search_t {
    fn step(
        state: &mut Engine,
        input: &ccsds_sync_search_input_t,
        data: &[u8],
        area: &mut crate::abi::UninitBuf<'_>,
        actions: Out<'_, ccsds_sync_search_actions_t>,
    ) -> Result<()> {
        let list = run(state, input, data, area)?;
        let mut result = ccsds_sync_search_actions_t {
            count: 0,
            items: [ccsds_sync_search_action_t::default(); CCSDS_SYNC_SEARCH_MAX_ACTIONS],
        };
        for (slot, output) in result.items.iter_mut().zip(list.iter()) {
            *slot = action(output);
        }
        // `list` holds at most `CCSDS_SYNC_SEARCH_MAX_ACTIONS` actions, the length of `items`.
        result.count = list.len();
        actions.set(result);
        Ok(())
    }
}

/// Runs one input of the search engine (API-057, CABI-040).
///
/// A `CHUNK` is searched bit by bit; each unit it completes is written to `out`, one after the
/// other from offset 0, and returned as an action. `out` must hold the units the chunk completes:
/// `CCSDS_SYNC_MAX_CHUNK_OCTETS + CCSDS_SYNC_MAX_FRAME_OCTETS` octets fit every chunk (SYNC-014).
///
/// # Errors
/// `CCSDS_ERR_INVALID_HANDLE`; `CCSDS_ERR_INVALID_FIELD` for a CABI-022 violation or a kind that
/// is none; for `CHUNK`: `CCSDS_ERR_OUT_OF_RANGE` (`chunk_len`) above
/// `CCSDS_SYNC_MAX_CHUNK_OCTETS`, `CCSDS_ERR_BUFFER_TOO_SMALL` (with `needed`, the exact octets
/// of the units the chunk completes); for `RECONFIGURE`: as `ccsds_sync_search_init`. The engine
/// is unchanged and `actions` is not written.
///
/// # Safety
/// `h` is a handle from `ccsds_sync_search_init` whose storage is still valid, or detectably
/// invalid storage; `input` is valid for a read, and its `data` for `data_len` octets; `out` is
/// valid for `out_cap` octets of writes (it may be `NULL` when `out_cap` is 0); `actions` is valid
/// for one write; `err` is `NULL` or valid for one write. No other thread uses the storage
/// (CABI-050).
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_sync_search_step(
    h: *mut ccsds_sync_search_t,
    input: *const ccsds_sync_search_input_t,
    out: *mut u8,
    out_cap: usize,
    actions: *mut ccsds_sync_search_actions_t,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: every pointer is valid as `# Safety` states; `handle` checks them.
    unsafe { handle::step::<ccsds_sync_search_t>(h, input, out, out_cap, actions, err) }
}

/// Reads the counters and the state of the search engine (SYNC-015, API-056). It changes
/// nothing.
///
/// # Errors
/// `CCSDS_ERR_INVALID_HANDLE`; `CCSDS_ERR_INVALID_FIELD` for a CABI-022 violation.
///
/// # Safety
/// As for [`ccsds_sync_search_step`]; `status` is valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_sync_search_status(
    h: *mut ccsds_sync_search_t,
    status: *mut ccsds_sync_search_status_t,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `h` is a valid or detectably invalid handle as `# Safety` states.
        let h = unsafe { engine(h) }?;
        // SAFETY: `status` is valid for one write as `# Safety` states; `abi::out_disjoint` checks
        // NULL, alignment, and overlap with storage.
        let status = unsafe { abi::out_disjoint(status, &[h.range()]) }?;
        let s = h.read(Engine::status);
        status.set(ccsds_sync_search_status_t {
            units_returned: s.units_returned(),
            skipped_bits_total: s.skipped_bits_total(),
            state: match s.state() {
                SearchState::Searching => CCSDS_SYNC_SEARCH_STATE_SEARCHING,
                SearchState::Collecting => CCSDS_SYNC_SEARCH_STATE_COLLECTING,
            },
            partial_octets: s.partial_octets(),
        });
        Ok(())
    })
}

/// Releases the storage: later calls on it fail with `CCSDS_ERR_INVALID_HANDLE` (CABI-032). An
/// invalid handle is ignored.
///
/// # Safety
/// As for [`ccsds_sync_search_step`].
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_sync_search_deinit(h: *mut ccsds_sync_search_t) {
    // SAFETY: forwarded from the caller; `handle::deinit` checks the tag.
    unsafe { handle::deinit(h) }
}
