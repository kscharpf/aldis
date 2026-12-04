//! C ABI of the FOP-1 engine in caller-owned storage (232.1 §5; COP-001, COP-010…017,
//! CABI-030…032, CABI-040).
//!
//! The caller declares an `ccsds_fop1_t`, `ccsds_fop1_init` places an engine in it (the pointer to
//! it is the handle), and every input of Table 5-1 is one `ccsds_fop1_step` call that returns the
//! actions of its cell in a fixed-capacity `ccsds_fop1_actions_t`. The frames to transmit go to
//! the caller's `out` area and the actions hold their `ccsds_range_t` (API-061). The deadline of
//! timer T1 and a snapshot of the state are read-only calls (`ccsds_fop1_next_deadline`,
//! `ccsds_fop1_status`); the caller feeds the `TIMEOUT` input when the deadline has passed (API-053).
//! There is no `poll_*` call and no callback (CABI-040).
//!
//! The engine builds TC Transfer Frames (232.0 §4.1, without Segment Header or SDLS) or
//! variable-length USLP Transfer Frames (732.1 §4.1, §4.2.7.3; COP-010, USLP-013, without SDLS)
//! as selected by `ccsds_fop1_config_t::protocol` (`CCSDS_FOP1_PROTOCOL_TC` or
//! `CCSDS_FOP1_PROTOCOL_USLP`). The `Sent_Queue` and the frame size are fixed when the library is
//! built: `CCSDS_FOP1_SENT_QUEUE_FRAMES` and `CCSDS_FOP1_MAX_FRAME_OCTETS` (CABI-030).

use core::num::NonZeroU8;

#[cfg(feature = "uslp")]
use metal_ccsds::cop1::UslpFdu;
use metal_ccsds::cop1::{
    Alert, AlertReason, Directive, DirectiveNotification, Fop1, Fop1Config, Fop1Event, Fop1Format,
    Fop1Head, Fop1Input, Fop1Output, Fop1State as EngineState, Fop1Store, Fop1Target, FrameKind,
    SuspendState, TimeoutType, TransferNotification, fop1_max_actions,
};
use metal_ccsds::core::ids::FrameSeqNum;
#[cfg(feature = "uslp")]
use metal_ccsds::core::security::SecurityLayout;
use metal_ccsds::core::time::{Duration, Instant};
use metal_ccsds::core::{Error, ErrorKind, FieldId, Result, field};
use metal_ccsds::tc::{Clcw, PhysicalChannelConfig, TcFormat, TcSpacecraftId, TcVcId};
#[cfg(feature = "uslp")]
use metal_ccsds::uslp::{
    ConstructionRule, MapConfig, PhysicalChannelConfig as UslpPhysical, TfdfHeader, TfdzRule,
    TransferFrameType, Upid, UslpFormat, UslpMapId, UslpSpacecraftId, UslpVcId,
    VcConfig as UslpVcConfig, VcParams, VcfCountLen,
};

#[cfg(feature = "uslp")]
use crate::abi::invalid_argument;
use crate::abi::{self, Out, flag};
use crate::capacities::{CCSDS_FOP1_MAX_FRAME_OCTETS, CCSDS_FOP1_SENT_QUEUE_FRAMES};
use crate::handle::{self, InPlace, Storage};
use crate::mirror::{mirror, parse};
use crate::range::ccsds_range_t;
#[cfg(feature = "uslp")]
use crate::uslp::{CCSDS_USLP_RULE_NO_SEGMENTATION, CCSDS_USLP_UPID_MAX};

/// The most actions one `ccsds_fop1_step` returns (COP-006): `fop1_max_actions` of the
/// `Sent_Queue` capacity, computed from Table 5-1.
///
/// The header publishes the literal because the array length of
/// `ccsds_fop1_actions_t::items` must be one constant; the assertion below fails the build when
/// it differs from the engine's bound.
pub const CCSDS_FOP1_MAX_ACTIONS: usize = 35;

/// The most USLP MAP IDs one `ccsds_fop1_config_t` may configure (732.1 §4.1.2.5: 4-bit MAP IDs
/// 0 to 15).
pub const CCSDS_FOP1_USLP_MAX_MAPS: usize = 16;

const _: () = assert!(CCSDS_FOP1_MAX_ACTIONS == fop1_max_actions(CCSDS_FOP1_SENT_QUEUE_FRAMES));

/// 64-bit words of one `ccsds_fop1_t` (CABI-031; 232.1 §5).
///
/// The tag and the engine state at `CCSDS_FOP1_SENT_QUEUE_FRAMES` frames of
/// `CCSDS_FOP1_MAX_FRAME_OCTETS` octets; the build fails when the state outgrows it.
pub const CCSDS_FOP1_WORDS: usize = 2315;

/// The TC engine at the build capacities (CABI-030).
type TcEngine = Fop1<
    { CCSDS_FOP1_SENT_QUEUE_FRAMES },
    { CCSDS_FOP1_MAX_FRAME_OCTETS },
    { CCSDS_FOP1_MAX_ACTIONS },
    TcFormat,
>;

/// The USLP engine at the build capacities (CABI-030, USLP-013).
#[cfg(feature = "uslp")]
type UslpEngine = Fop1<
    { CCSDS_FOP1_SENT_QUEUE_FRAMES },
    { CCSDS_FOP1_MAX_FRAME_OCTETS },
    { CCSDS_FOP1_MAX_ACTIONS },
    UslpFormat,
>;

/// The frame protocol of a FOP-1 instance (232.1 §5; COP-010, USLP-013).
///
/// A `uint32_t` field is one of the enumerators below; the type itself is not a field type of the
/// header (OI-57 convention 2; CABI-010).
///
/// cbindgen:prefix-with-name=false
/// cbindgen:rename-all=None
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    non_camel_case_types,
    reason = "the variants are the C constants (OI-57 convention 2)"
)]
pub enum ccsds_fop1_protocol {
    /// TC Transfer Frames (CCSDS 232.0-B-4); the default for zero-initialized configs.
    CCSDS_FOP1_PROTOCOL_TC = 0,
    /// Variable-length USLP Transfer Frames (CCSDS 732.1-B-3; USLP-013).
    CCSDS_FOP1_PROTOCOL_USLP = 1,
}
mirror!(pub ccsds_fop1_protocol: u32 {
    CCSDS_FOP1_PROTOCOL_TC,
    CCSDS_FOP1_PROTOCOL_USLP
});

handle::engine_enum! {
    /// The FOP-1 engine of the protocol chosen at `ccsds_fop1_init` (COP-001, COP-010, USLP-013).
    #[expect(
        dead_code,
        reason = "the variants are written in place by the init function, not constructed"
    )]
    #[cfg_attr(
        feature = "uslp",
        expect(
            clippy::large_enum_variant,
            reason = "no heap in no_std; variants are placed in caller storage via handle::init_variant (CABI-040)"
        )
    )]
    pub(crate) enum Engine {
        /// TC (CCSDS 232.0-B-4).
        Tc(TcEngine) = 0,
        /// USLP (CCSDS 732.1-B-3).
        #[cfg(feature = "uslp")]
        Uslp(UslpEngine) = 1,
    }
}

#[expect(
    unsafe_code,
    reason = "the layout of an engine built in place (GEN-071)"
)]
// SAFETY: the offsets are `Fop1::HEAD_OFFSET` and `Fop1::BUFFERS_OFFSET`, which `ccsds-cop1`
// takes with `offset_of!` from the `repr(C)` layout of the engine, the head and then the
// store, its only fields; the store is plain arrays of octets, valid when zeroed
// (`Fop1Store`). `ccsds_fop1_init` writes the head in place, and `ccsds_fop1_step` decides and
// commits in place, so the 18 KB of the store are never copied (D11, API-058, CABI-040).
unsafe impl<P: Fop1Format> InPlace
    for Fop1<
        { CCSDS_FOP1_SENT_QUEUE_FRAMES },
        { CCSDS_FOP1_MAX_FRAME_OCTETS },
        { CCSDS_FOP1_MAX_ACTIONS },
        P,
    >
{
    type Head = Fop1Head<
        { CCSDS_FOP1_SENT_QUEUE_FRAMES },
        { CCSDS_FOP1_MAX_FRAME_OCTETS },
        { CCSDS_FOP1_MAX_ACTIONS },
        P,
    >;
    type Buffers = Fop1Store<{ CCSDS_FOP1_SENT_QUEUE_FRAMES }, { CCSDS_FOP1_MAX_FRAME_OCTETS }>;
    const HEAD_OFFSET: usize = Self::HEAD_OFFSET;
    const BUFFERS_OFFSET: usize = Self::BUFFERS_OFFSET;
}

/// The kind of an `ccsds_fop1_input_t` (232.1 §5.3.2, Table 5-1; API-057).
///
/// A `uint32_t` argument or field is one of the enumerators below; the type itself is not a
/// field type of the header (OI-57 convention 2; CABI-010).
///
/// cbindgen:prefix-with-name=false
/// cbindgen:rename-all=None
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    non_camel_case_types,
    reason = "the variants are the C constants (OI-57 convention 2)"
)]
pub enum ccsds_fop1_input {
    /// A CLCW arrives (`clcw`): E1 to E15, E101 to E103. A word whose Control Word Type is 1 is
    /// E15 (232.1 §5.3.2.1).
    CCSDS_FOP1_INPUT_CLCW = 0,
    /// Timer T1 may have expired: E16 to E18 and E104 once `now_us` reaches the deadline,
    /// otherwise nothing (API-053).
    CCSDS_FOP1_INPUT_TIMEOUT = 1,
    /// A Request to Transfer FDU of the Sequence-Controlled Service (`handle`, `data`): E19, E20.
    CCSDS_FOP1_INPUT_REQUEST_AD = 2,
    /// A Request to Transfer FDU of the Expedited Service (`handle`, `data`): E21, E22.
    CCSDS_FOP1_INPUT_REQUEST_BD = 3,
    /// A directive (`handle`, `directive`, `value`): E23 to E40.
    CCSDS_FOP1_INPUT_DIRECTIVE = 4,
    /// A directive the caller could not parse (`handle`): E40.
    CCSDS_FOP1_INPUT_INVALID_DIRECTIVE = 5,
    /// The response of the Lower Procedures to the outstanding Transmit Request (`frame_kind`,
    /// `accepted`): E41 to E46.
    CCSDS_FOP1_INPUT_TRANSMIT_DONE = 6,
}
mirror!(pub ccsds_fop1_input: u32 {
    CCSDS_FOP1_INPUT_CLCW,
    CCSDS_FOP1_INPUT_TIMEOUT,
    CCSDS_FOP1_INPUT_REQUEST_AD,
    CCSDS_FOP1_INPUT_REQUEST_BD,
    CCSDS_FOP1_INPUT_DIRECTIVE,
    CCSDS_FOP1_INPUT_INVALID_DIRECTIVE,
    CCSDS_FOP1_INPUT_TRANSMIT_DONE
});

/// The directive of an `CCSDS_FOP1_INPUT_DIRECTIVE` (232.1 §4.2, Table 4-1; COP-015).
///
/// A `uint32_t` argument or field is one of the enumerators below; the type itself is not a
/// field type of the header (OI-57 convention 2; CABI-010).
///
/// cbindgen:prefix-with-name=false
/// cbindgen:rename-all=None
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    non_camel_case_types,
    reason = "the variants are the C constants (OI-57 convention 2)"
)]
pub enum ccsds_fop1_directive {
    /// Initiate AD Service without CLCW Check: E23.
    CCSDS_FOP1_DIRECTIVE_INITIATE_AD_WITHOUT_CLCW_CHECK = 0,
    /// Initiate AD Service with CLCW Check: E24.
    CCSDS_FOP1_DIRECTIVE_INITIATE_AD_WITH_CLCW_CHECK = 1,
    /// Initiate AD Service with Unlock: E25, E26.
    CCSDS_FOP1_DIRECTIVE_INITIATE_AD_WITH_UNLOCK = 2,
    /// Initiate AD Service with Set V(R) (`value` is V*(R), 0 to 255): E27, E28.
    CCSDS_FOP1_DIRECTIVE_INITIATE_AD_WITH_SET_VR = 3,
    /// Terminate AD Service: E29.
    CCSDS_FOP1_DIRECTIVE_TERMINATE_AD = 4,
    /// Resume AD Service: E30 to E34.
    CCSDS_FOP1_DIRECTIVE_RESUME_AD = 5,
    /// Set V(S) (`value` is V*(S), 0 to 255): E35.
    CCSDS_FOP1_DIRECTIVE_SET_VS = 6,
    /// Set the FOP Sliding Window Width K (`value`, 1 to the `Sent_Queue` capacity): E36.
    CCSDS_FOP1_DIRECTIVE_SET_K = 7,
    /// Set `T1_Initial` (`value` in microseconds, at least 1): E37.
    CCSDS_FOP1_DIRECTIVE_SET_T1_INITIAL = 8,
    /// Set `Transmission_Limit` (`value`, 1 to 255): E38.
    CCSDS_FOP1_DIRECTIVE_SET_TRANSMISSION_LIMIT = 9,
    /// Set `Timeout_Type` (`value` is 0 for TT0 or 1 for TT1): E39.
    CCSDS_FOP1_DIRECTIVE_SET_TIMEOUT_TYPE = 10,
}
mirror!(pub ccsds_fop1_directive: u32 {
    CCSDS_FOP1_DIRECTIVE_INITIATE_AD_WITHOUT_CLCW_CHECK,
    CCSDS_FOP1_DIRECTIVE_INITIATE_AD_WITH_CLCW_CHECK,
    CCSDS_FOP1_DIRECTIVE_INITIATE_AD_WITH_UNLOCK,
    CCSDS_FOP1_DIRECTIVE_INITIATE_AD_WITH_SET_VR,
    CCSDS_FOP1_DIRECTIVE_TERMINATE_AD,
    CCSDS_FOP1_DIRECTIVE_RESUME_AD,
    CCSDS_FOP1_DIRECTIVE_SET_VS,
    CCSDS_FOP1_DIRECTIVE_SET_K,
    CCSDS_FOP1_DIRECTIVE_SET_T1_INITIAL,
    CCSDS_FOP1_DIRECTIVE_SET_TRANSMISSION_LIMIT,
    CCSDS_FOP1_DIRECTIVE_SET_TIMEOUT_TYPE
});

/// The kind of frame a transmit request or response names (232.1 §5.1.6).
///
/// A `uint32_t` argument or field is one of the enumerators below; the type itself is not a
/// field type of the header (OI-57 convention 2; CABI-010).
///
/// cbindgen:prefix-with-name=false
/// cbindgen:rename-all=None
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    non_camel_case_types,
    reason = "the variants are the C constants (OI-57 convention 2)"
)]
pub enum ccsds_fop1_frame {
    /// A Type-AD frame (Sequence-Controlled Service).
    CCSDS_FOP1_FRAME_AD = 0,
    /// A Type-BC frame (Control Command).
    CCSDS_FOP1_FRAME_BC = 1,
    /// A Type-BD frame (Expedited Service).
    CCSDS_FOP1_FRAME_BD = 2,
}
mirror!(pub ccsds_fop1_frame: u32 {
    CCSDS_FOP1_FRAME_AD,
    CCSDS_FOP1_FRAME_BC,
    CCSDS_FOP1_FRAME_BD
});

/// The `Timeout_Type` parameter (232.1 §5.1.10.3, Table 7-1).
///
/// A `uint32_t` argument or field is one of the enumerators below; the type itself is not a
/// field type of the header (OI-57 convention 2; CABI-010).
///
/// cbindgen:prefix-with-name=false
/// cbindgen:rename-all=None
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    non_camel_case_types,
    reason = "the variants are the C constants (OI-57 convention 2)"
)]
pub enum ccsds_fop1_timeout {
    /// TT0: an Alert when the transmission limit is reached.
    CCSDS_FOP1_TIMEOUT_TT0 = 0,
    /// TT1: the AD Service is suspended when the transmission limit is reached.
    CCSDS_FOP1_TIMEOUT_TT1 = 1,
}
mirror!(pub ccsds_fop1_timeout: u32 { CCSDS_FOP1_TIMEOUT_TT0, CCSDS_FOP1_TIMEOUT_TT1 });

/// The kind of an `ccsds_fop1_action_t` (232.1 §4, §5.2; API-057, API-083).
///
/// A `uint32_t` field is one of the enumerators below; the type itself is not a field type of the
/// header (OI-57 convention 2; CABI-010).
///
/// cbindgen:prefix-with-name=false
/// cbindgen:rename-all=None
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    non_camel_case_types,
    reason = "the variants are the C constants (OI-57 convention 2)"
)]
pub enum ccsds_fop1_action {
    /// A Transmit Request for Frame: the frame is at `frame` in `out` (`frame_kind`,
    /// `sequence_number`, `retransmission`, `repetitions`).
    CCSDS_FOP1_ACTION_TRANSMIT = 0,
    /// An Abort Request to the Lower Procedures (232.1 §5.2.7 a).
    CCSDS_FOP1_ACTION_ABORT = 1,
    /// A notification of a transfer request (`handle`, `status`).
    CCSDS_FOP1_ACTION_TRANSFER_NOTIFY = 2,
    /// A notification of a directive (`handle`, `status`).
    CCSDS_FOP1_ACTION_DIRECTIVE_NOTIFY = 3,
    /// An Alert (`reason`, `event`, `state`, the state before the event).
    CCSDS_FOP1_ACTION_ALERT = 4,
    /// The Suspend notification (232.1 §4.3.3).
    CCSDS_FOP1_ACTION_SUSPEND = 5,
}
mirror!(pub ccsds_fop1_action: u32 {
    CCSDS_FOP1_ACTION_TRANSMIT,
    CCSDS_FOP1_ACTION_ABORT,
    CCSDS_FOP1_ACTION_TRANSFER_NOTIFY,
    CCSDS_FOP1_ACTION_DIRECTIVE_NOTIFY,
    CCSDS_FOP1_ACTION_ALERT,
    CCSDS_FOP1_ACTION_SUSPEND
});

/// The status of a transfer or directive notification (232.1 §4.2 Table 4-2, §4.4 Table 4-5).
///
/// A `uint32_t` field is one of the enumerators below; the type itself is not a field type of the
/// header (OI-57 convention 2; CABI-010).
///
/// cbindgen:prefix-with-name=false
/// cbindgen:rename-all=None
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    non_camel_case_types,
    reason = "the variants are the C constants (OI-57 convention 2)"
)]
pub enum ccsds_fop1_notice {
    /// The request or directive is accepted.
    CCSDS_FOP1_NOTICE_ACCEPT = 0,
    /// The request or directive is rejected.
    CCSDS_FOP1_NOTICE_REJECT = 1,
    /// Positive confirmation.
    CCSDS_FOP1_NOTICE_POSITIVE_CONFIRM = 2,
    /// Negative confirmation.
    CCSDS_FOP1_NOTICE_NEGATIVE_CONFIRM = 3,
}
mirror!(pub ccsds_fop1_notice: u32 {
    CCSDS_FOP1_NOTICE_ACCEPT,
    CCSDS_FOP1_NOTICE_REJECT,
    CCSDS_FOP1_NOTICE_POSITIVE_CONFIRM,
    CCSDS_FOP1_NOTICE_NEGATIVE_CONFIRM
});

/// The reason of an Alert (232.1 §4.3, Table 4-4; COP-004).
///
/// A `uint32_t` field is one of the enumerators below; the type itself is not a field type of the
/// header (OI-57 convention 2; CABI-010).
///
/// cbindgen:prefix-with-name=false
/// cbindgen:rename-all=None
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    non_camel_case_types,
    reason = "the variants are the C constants (OI-57 convention 2)"
)]
pub enum ccsds_fop1_alert {
    /// The transmission limit is reached for a Type-AD or Type-BC frame.
    CCSDS_FOP1_ALERT_LIMIT = 0,
    /// Timer T1 expired with the transmission limit reached, or in S4 or S5.
    CCSDS_FOP1_ALERT_T1 = 1,
    /// The Lockout Flag is set in the CLCW.
    CCSDS_FOP1_ALERT_LOCKOUT = 2,
    /// Synchronization lost between transmitter and receiver.
    CCSDS_FOP1_ALERT_SYNCH = 3,
    /// An invalid N(R) in the CLCW.
    CCSDS_FOP1_ALERT_NN_R = 4,
    /// An invalid CLCW.
    CCSDS_FOP1_ALERT_CLCW = 5,
    /// A Lower-Layer Interface failure.
    CCSDS_FOP1_ALERT_LLIF = 6,
    /// The AD Service was terminated by the Terminate AD directive.
    CCSDS_FOP1_ALERT_TERM = 7,
}
mirror!(pub ccsds_fop1_alert: u32 {
    CCSDS_FOP1_ALERT_LIMIT,
    CCSDS_FOP1_ALERT_T1,
    CCSDS_FOP1_ALERT_LOCKOUT,
    CCSDS_FOP1_ALERT_SYNCH,
    CCSDS_FOP1_ALERT_NN_R,
    CCSDS_FOP1_ALERT_CLCW,
    CCSDS_FOP1_ALERT_LLIF,
    CCSDS_FOP1_ALERT_TERM
});

/// FOP-1 in caller storage: the caller declares an object of this type, and the pointer to it is
/// the handle (232.1 §5; COP-001, CABI-031, CABI-032).
///
/// The words are the library's: a C caller never reads or writes them.
#[repr(C)]
pub struct ccsds_fop1_t {
    /// The slot of [`handle`]: the tag, then the state.
    pub words: [u64; CCSDS_FOP1_WORDS],
}

impl Storage for ccsds_fop1_t {
    type State = Engine;
    const MAGIC: u32 = 0x414C_4650; // "ALFP"
}

/// The managed parameters of one FOP-1 at start-up (232.1 §7.2 Table 7-1; COP-010, COP-015,
/// COP-016, USLP-013). FOP-1 starts in S6 (Initial).
///
/// Zero-initialize the struct before setting members: `protocol` 0 selects TC and USLP-only
/// fields (`map_count`, `map_ids`) are ignored for TC (OI-92).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_fop1_config_t {
    /// `CCSDS_FOP1_PROTOCOL_TC` (0) or `CCSDS_FOP1_PROTOCOL_USLP` (1).
    pub protocol: u32,
    /// The Spacecraft Identifier: 0 to 1023 for TC (232.0 §4.1.2.5), 0 to 65535 for USLP
    /// (732.1 §4.1.2.2).
    pub scid: u16,
    /// The Virtual Channel Identifier, 0 to 63 (232.0 §4.1.2.6; 732.1 §4.1.2.4).
    pub vc_id: u8,
    /// 1 when the frames carry the Frame Error Control Field, 0 when not (232.0 §4.1.4;
    /// 732.1 §4.1.6).
    pub fecf: u8,
    /// The Maximum Transfer Frame Length, at most `CCSDS_FOP1_MAX_FRAME_OCTETS` octets, the most
    /// that one input writes to `out`.
    pub max_frame_len: usize,
    /// `T1_Initial` in microseconds, at least 1 (232.1 §5.1.9).
    pub t1_initial_us: u64,
    /// `Transmission_Limit`, 1 to 255 (232.1 §5.1.10.2).
    pub transmission_limit: u8,
    /// `CCSDS_FOP1_TIMEOUT_*` (232.1 §5.1.10.3).
    pub timeout_type: u32,
    /// The FOP Sliding Window Width K, 1 to `CCSDS_FOP1_SENT_QUEUE_FRAMES` (232.1 §5.1.12).
    pub sliding_window_k: u8,
    /// The Repetitions value of Type-AD frames, at least 1 (232.0 §2.4.2; 231.0 Annex A3),
    /// passed through on `TRANSMIT` actions (232.1 §5.1.9.3 note 1; COP-016).
    pub ad_repetitions: u8,
    /// The Repetitions value of Type-BC frames, at least 1 (232.0 §2.4.2; 231.0 Annex A3;
    /// COP-016).
    pub bc_repetitions: u8,
    /// For USLP: number of configured MAP IDs in `map_ids`, 1 to `CCSDS_FOP1_USLP_MAX_MAPS`.
    /// Ignored for TC.
    pub map_count: u8,
    /// For USLP: configured MAP IDs (0 to 15), no duplicates; `map_ids[0]` is used for Type-BC
    /// Protocol Control Command frames (732.1 §4.1.2.5). Ignored for TC.
    pub map_ids: [u8; CCSDS_FOP1_USLP_MAX_MAPS],
}

/// One input of FOP-1 (232.1 §5.3.3, Table 5-1 events; API-057, CABI-040). A field that the
/// kind or protocol does not use is ignored.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ccsds_fop1_input_t {
    /// `CCSDS_FOP1_INPUT_*`.
    pub kind: u32,
    /// The handle of a request or directive, chosen by the caller and returned in its
    /// notifications (API-054).
    pub handle: u32,
    /// For `CLCW`: the 32-bit CLCW as received (232.0 §4.2), the most significant octet first.
    pub clcw: u32,
    /// For `DIRECTIVE`: `CCSDS_FOP1_DIRECTIVE_*`.
    pub directive: u32,
    /// For `DIRECTIVE`: the qualifier of the directive. A value outside the range of the
    /// directive makes it E40 (232.1 Table 5-1).
    pub value: u64,
    /// For `TRANSMIT_DONE`: `CCSDS_FOP1_FRAME_*`, the kind of frame the response answers.
    pub frame_kind: u32,
    /// For `TRANSMIT_DONE`: 1 for an Accept Response, 0 for a Reject Response.
    pub accepted: u8,
    /// For USLP `REQUEST_AD` and `REQUEST_BD`: destination MAP ID (0 to 15, must be configured).
    /// Ignored for TC.
    pub map_id: u8,
    /// For USLP `REQUEST_AD` and `REQUEST_BD`: 3-bit TFDZ Construction Rule (`CCSDS_USLP_RULE_*`,
    /// variable-length rules `011` to `111`; 732.1 §4.1.4.2). Ignored for TC.
    pub tfdf_rule: u8,
    /// For USLP `REQUEST_AD` and `REQUEST_BD`: 5-bit user-data UPID (`CCSDS_USLP_UPID_*`, 0 to
    /// 31; 732.1 §4.1.4.2). Ignored for TC.
    pub tfdf_upid: u8,
    /// For `REQUEST_AD` and `REQUEST_BD`: the FDU (TC) or TFDZ (USLP), read once and copied
    /// (API-060); `NULL` only with `data_len` 0.
    pub data: *const u8,
    /// The octets at `data`.
    pub data_len: usize,
}

/// One action of FOP-1 (232.1 §5.2, Table 5-1 actions; API-057, API-061, CABI-040). A field
/// that the kind does not use is 0.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_fop1_action_t {
    /// `CCSDS_FOP1_ACTION_*`.
    pub kind: u32,
    /// For `TRANSMIT`: `CCSDS_FOP1_FRAME_*`.
    pub frame_kind: u32,
    /// For `TRANSMIT`: N(S), V(S) for a Type-AD frame and 0 for the others.
    pub sequence_number: u8,
    /// For `TRANSMIT`: 1 for a retransmission of a master copy, else 0.
    pub retransmission: u8,
    /// For `TRANSMIT`: the configured systematic retransmission value; `1` for a Type-BD frame
    /// (232.0 §2.4.2; 231.0 Annex A3).
    pub repetitions: u8,
    /// For `TRANSMIT`: where the frame is in `out`.
    pub frame: ccsds_range_t,
    /// For `TRANSFER_NOTIFY` and `DIRECTIVE_NOTIFY`: the handle of the request or directive.
    pub handle: u32,
    /// For `TRANSFER_NOTIFY` and `DIRECTIVE_NOTIFY`: `CCSDS_FOP1_NOTICE_*`.
    pub status: u32,
    /// For `ALERT`: `CCSDS_FOP1_ALERT_*`.
    pub reason: u32,
    /// For `ALERT`: the number of the event that caused it, 1 to 46 or 101 to 104.
    pub event: u16,
    /// For `ALERT`: the state before the event, 1 to 6 for S1 to S6.
    pub state: u8,
}

/// The actions of one input, in the order of the cell (232.1 Table 5-1; API-057, COP-006,
/// CABI-040).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ccsds_fop1_actions_t {
    /// The number of actions in `items`, at most `CCSDS_FOP1_MAX_ACTIONS`.
    pub count: usize,
    /// The actions; those from `count` on are zero.
    pub items: [ccsds_fop1_action_t; CCSDS_FOP1_MAX_ACTIONS],
}

impl Default for ccsds_fop1_actions_t {
    fn default() -> Self {
        Self {
            count: 0,
            items: [ccsds_fop1_action_t::default(); CCSDS_FOP1_MAX_ACTIONS],
        }
    }
}

/// A read-only snapshot of FOP-1 (232.1 §5.1; API-056).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_fop1_status_t {
    /// The State variable, 1 to 6 for S1 to S6.
    pub state: u8,
    /// V(S).
    pub v_s: u8,
    /// NN(R).
    pub nn_r: u8,
    /// The FOP Sliding Window Width K.
    pub sliding_window_k: u8,
    /// `Transmission_Limit`.
    pub transmission_limit: u8,
    /// `Transmission_Count`.
    pub transmission_count: u8,
    /// `Suspend_State` SS, 0 to 4.
    pub suspend_state: u8,
    /// 1 when the Type-AD Out flag is Ready, else 0.
    pub ad_out_ready: u8,
    /// 1 when the Type-BC Out flag is Ready, else 0.
    pub bc_out_ready: u8,
    /// 1 when the Type-BD Out flag is Ready, else 0.
    pub bd_out_ready: u8,
    /// 1 when the `Wait_Queue` holds a request, else 0.
    pub wait_queue_occupied: u8,
    /// `CCSDS_FOP1_TIMEOUT_*`.
    pub timeout_type: u32,
    /// The number of frames on the `Sent_Queue`.
    pub sent_queue_len: usize,
    /// `T1_Initial` in microseconds.
    pub t1_initial_us: u64,
}

/// The number of a FOP-1 state: 1 to 6 for S1 to S6 (Table 5-1).
const fn state_number(s: EngineState) -> u8 {
    match s {
        EngineState::Active => 1,
        EngineState::RetransmitWithoutWait => 2,
        EngineState::RetransmitWithWait => 3,
        EngineState::InitializingWithoutBcFrame => 4,
        EngineState::InitializingWithBcFrame => 5,
        EngineState::Initial => 6,
    }
}

/// The number of a FOP-1 event: 1 to 46 or 101 to 104 (Table 5-1). An exhaustive `match`, so a
/// new event cannot be forgotten and no discriminant is converted: the numbers E101 to E104
/// continue after E46 with a gap, which the engine's enum hides in its positions 46 to 49
/// (101 - 46 = 55).
const fn event_number(e: Fop1Event) -> u16 {
    match e {
        Fop1Event::E1 => 1,
        Fop1Event::E2 => 2,
        Fop1Event::E3 => 3,
        Fop1Event::E4 => 4,
        Fop1Event::E5 => 5,
        Fop1Event::E6 => 6,
        Fop1Event::E7 => 7,
        Fop1Event::E8 => 8,
        Fop1Event::E9 => 9,
        Fop1Event::E10 => 10,
        Fop1Event::E11 => 11,
        Fop1Event::E12 => 12,
        Fop1Event::E13 => 13,
        Fop1Event::E14 => 14,
        Fop1Event::E15 => 15,
        Fop1Event::E16 => 16,
        Fop1Event::E17 => 17,
        Fop1Event::E18 => 18,
        Fop1Event::E19 => 19,
        Fop1Event::E20 => 20,
        Fop1Event::E21 => 21,
        Fop1Event::E22 => 22,
        Fop1Event::E23 => 23,
        Fop1Event::E24 => 24,
        Fop1Event::E25 => 25,
        Fop1Event::E26 => 26,
        Fop1Event::E27 => 27,
        Fop1Event::E28 => 28,
        Fop1Event::E29 => 29,
        Fop1Event::E30 => 30,
        Fop1Event::E31 => 31,
        Fop1Event::E32 => 32,
        Fop1Event::E33 => 33,
        Fop1Event::E34 => 34,
        Fop1Event::E35 => 35,
        Fop1Event::E36 => 36,
        Fop1Event::E37 => 37,
        Fop1Event::E38 => 38,
        Fop1Event::E39 => 39,
        Fop1Event::E40 => 40,
        Fop1Event::E41 => 41,
        Fop1Event::E42 => 42,
        Fop1Event::E43 => 43,
        Fop1Event::E44 => 44,
        Fop1Event::E45 => 45,
        Fop1Event::E46 => 46,
        Fop1Event::E101 => 101,
        Fop1Event::E102 => 102,
        Fop1Event::E103 => 103,
        Fop1Event::E104 => 104,
    }
}

/// The C constant of a frame kind.
const fn frame_kind(k: FrameKind) -> u32 {
    match k {
        FrameKind::Ad => CCSDS_FOP1_FRAME_AD,
        FrameKind::Bc => CCSDS_FOP1_FRAME_BC,
        FrameKind::Bd => CCSDS_FOP1_FRAME_BD,
    }
}

/// The engine frame kind of a C constant.
const fn engine_frame_kind(k: ccsds_fop1_frame) -> FrameKind {
    match k {
        ccsds_fop1_frame::CCSDS_FOP1_FRAME_AD => FrameKind::Ad,
        ccsds_fop1_frame::CCSDS_FOP1_FRAME_BC => FrameKind::Bc,
        ccsds_fop1_frame::CCSDS_FOP1_FRAME_BD => FrameKind::Bd,
    }
}

/// The C constant of a transfer notification status.
const fn transfer_status(s: TransferNotification) -> u32 {
    match s {
        TransferNotification::Accept => CCSDS_FOP1_NOTICE_ACCEPT,
        TransferNotification::Reject => CCSDS_FOP1_NOTICE_REJECT,
        TransferNotification::PositiveConfirm => CCSDS_FOP1_NOTICE_POSITIVE_CONFIRM,
        TransferNotification::NegativeConfirm => CCSDS_FOP1_NOTICE_NEGATIVE_CONFIRM,
    }
}

/// The C constant of a directive notification status.
const fn directive_status(s: DirectiveNotification) -> u32 {
    match s {
        DirectiveNotification::Accept => CCSDS_FOP1_NOTICE_ACCEPT,
        DirectiveNotification::Reject => CCSDS_FOP1_NOTICE_REJECT,
        DirectiveNotification::PositiveConfirm => CCSDS_FOP1_NOTICE_POSITIVE_CONFIRM,
        DirectiveNotification::NegativeConfirm => CCSDS_FOP1_NOTICE_NEGATIVE_CONFIRM,
    }
}

/// The C constant of an alert reason.
const fn alert_reason(r: AlertReason) -> u32 {
    match r {
        AlertReason::Limit => CCSDS_FOP1_ALERT_LIMIT,
        AlertReason::T1 => CCSDS_FOP1_ALERT_T1,
        AlertReason::Lockout => CCSDS_FOP1_ALERT_LOCKOUT,
        AlertReason::Synch => CCSDS_FOP1_ALERT_SYNCH,
        AlertReason::NnR => CCSDS_FOP1_ALERT_NN_R,
        AlertReason::Clcw => CCSDS_FOP1_ALERT_CLCW,
        AlertReason::Llif => CCSDS_FOP1_ALERT_LLIF,
        AlertReason::Term => CCSDS_FOP1_ALERT_TERM,
    }
}

/// The C action of an engine output.
fn action(output: &Fop1Output) -> ccsds_fop1_action_t {
    let none = ccsds_fop1_action_t::default();
    match *output {
        Fop1Output::Transmit {
            kind,
            sequence_number,
            retransmission,
            repetitions,
            frame,
        } => ccsds_fop1_action_t {
            kind: CCSDS_FOP1_ACTION_TRANSMIT,
            frame_kind: frame_kind(kind),
            sequence_number: sequence_number.get(),
            retransmission: u8::from(retransmission),
            repetitions: repetitions.get(),
            frame: ccsds_range_t {
                offset: frame.start(),
                len: frame.len(),
            },
            ..none
        },
        Fop1Output::Abort => ccsds_fop1_action_t {
            kind: CCSDS_FOP1_ACTION_ABORT,
            ..none
        },
        Fop1Output::Transfer(n) => ccsds_fop1_action_t {
            kind: CCSDS_FOP1_ACTION_TRANSFER_NOTIFY,
            handle: n.handle,
            status: transfer_status(n.status),
            ..none
        },
        Fop1Output::Directive(n) => ccsds_fop1_action_t {
            kind: CCSDS_FOP1_ACTION_DIRECTIVE_NOTIFY,
            handle: n.handle,
            status: directive_status(n.status),
            ..none
        },
        Fop1Output::Alert(Alert {
            reason,
            event,
            prior_state,
        }) => ccsds_fop1_action_t {
            kind: CCSDS_FOP1_ACTION_ALERT,
            reason: alert_reason(reason),
            event: event_number(event),
            state: state_number(prior_state),
            ..none
        },
        Fop1Output::Suspend => ccsds_fop1_action_t {
            kind: CCSDS_FOP1_ACTION_SUSPEND,
            ..none
        },
    }
}

/// `value` as a `NonZeroU8`, or `InvalidConfig` naming `parameter` for 0 (232.1 §7.2 Table 7-1;
/// COP-015, COP-016).
fn nonzero(value: u8, parameter: FieldId) -> Result<NonZeroU8> {
    NonZeroU8::new(value).ok_or_else(|| Error::new(ErrorKind::InvalidConfig).with_field(parameter))
}

/// Shared COP-1 parameters of `cfg` for any target `P` (232.1 §7.2; COP-015, COP-016).
fn fop1_config<P: Fop1Format>(
    cfg: &ccsds_fop1_config_t,
    target: Fop1Target<P>,
) -> Result<Fop1Config<P>> {
    let timeout_type = match parse::<ccsds_fop1_timeout>(cfg.timeout_type)? {
        ccsds_fop1_timeout::CCSDS_FOP1_TIMEOUT_TT0 => TimeoutType::Tt0,
        ccsds_fop1_timeout::CCSDS_FOP1_TIMEOUT_TT1 => TimeoutType::Tt1,
    };
    Ok(Fop1Config {
        target,
        t1_initial: Duration::from_micros(cfg.t1_initial_us),
        transmission_limit: nonzero(cfg.transmission_limit, field::TRANSMISSION_LIMIT)?,
        timeout_type,
        sliding_window_k: nonzero(cfg.sliding_window_k, field::SLIDING_WINDOW_K)?,
        ad_repetitions: nonzero(cfg.ad_repetitions, field::AD_REPETITIONS)?,
        bc_repetitions: nonzero(cfg.bc_repetitions, field::BC_REPETITIONS)?,
    })
}

/// The TC engine configuration of `cfg` (232.1 §7.2; COP-010, COP-015).
fn config_tc(cfg: &ccsds_fop1_config_t) -> Result<Fop1Config<TcFormat>> {
    let scid = TcSpacecraftId::try_from(cfg.scid)?;
    let vc_id = TcVcId::try_from(cfg.vc_id)?;
    let physical = PhysicalChannelConfig::new(cfg.max_frame_len, flag(cfg.fecf)?)?;
    let target = Fop1Target::tc(scid, vc_id, physical)?;
    fop1_config(cfg, target)
}

/// The USLP engine configuration of `cfg` (732.1 §4.1, §4.2.7.3; COP-010, USLP-013).
#[cfg(feature = "uslp")]
fn config_uslp(cfg: &ccsds_fop1_config_t) -> Result<Fop1Config<UslpFormat>> {
    let scid = UslpSpacecraftId::try_from(cfg.scid)?;
    let vc_id = UslpVcId::try_from(cfg.vc_id)?;
    let physical = UslpPhysical::new(
        TransferFrameType::Variable,
        cfg.max_frame_len,
        0,
        flag(cfg.fecf)?,
    )?;
    let vcf_seq = VcfCountLen::new(1)?;
    let vc = UslpVcConfig::new(
        scid,
        vc_id,
        VcParams {
            vcf_count_len_sequence: vcf_seq,
            ..VcParams::new(TransferFrameType::Variable)
        },
    )?;
    let count = usize::from(cfg.map_count);
    if count > CCSDS_FOP1_USLP_MAX_MAPS {
        return Err(Error::new(ErrorKind::CapacityExceeded).with_field(field::MAP_ID));
    }
    let placeholder = MapConfig::new(
        scid,
        vc_id,
        UslpMapId::try_from(0_u8)?,
        SecurityLayout::NONE,
    );
    let mut maps = [placeholder; CCSDS_FOP1_USLP_MAX_MAPS];
    for (dst, &raw_id) in maps.iter_mut().zip(cfg.map_ids.iter()).take(count) {
        let map_id = UslpMapId::try_from(raw_id)?;
        *dst = MapConfig::new(scid, vc_id, map_id, SecurityLayout::NONE);
    }
    let listed = maps
        .get(..count)
        .ok_or_else(|| Error::new(ErrorKind::CapacityExceeded).with_field(field::MAP_ID))?;
    let target = Fop1Target::uslp(physical, vc, listed)?;
    fop1_config(cfg, target)
}

/// The directive of `kind` with the qualifier `value`, or `None` when the value does not fit its
/// field, which is E40 (232.1 Table 5-1; COP-015).
fn directive(kind: ccsds_fop1_directive, value: u64) -> Option<Directive> {
    let octet = u8::try_from(value).ok();
    Some(match kind {
        ccsds_fop1_directive::CCSDS_FOP1_DIRECTIVE_INITIATE_AD_WITHOUT_CLCW_CHECK => {
            Directive::InitiateAdWithoutClcwCheck
        }
        ccsds_fop1_directive::CCSDS_FOP1_DIRECTIVE_INITIATE_AD_WITH_CLCW_CHECK => {
            Directive::InitiateAdWithClcwCheck
        }
        ccsds_fop1_directive::CCSDS_FOP1_DIRECTIVE_INITIATE_AD_WITH_UNLOCK => {
            Directive::InitiateAdWithUnlock
        }
        ccsds_fop1_directive::CCSDS_FOP1_DIRECTIVE_INITIATE_AD_WITH_SET_VR => {
            Directive::InitiateAdWithSetVr {
                v_r: FrameSeqNum::new(octet?),
            }
        }
        ccsds_fop1_directive::CCSDS_FOP1_DIRECTIVE_TERMINATE_AD => Directive::TerminateAd,
        ccsds_fop1_directive::CCSDS_FOP1_DIRECTIVE_RESUME_AD => Directive::ResumeAd,
        ccsds_fop1_directive::CCSDS_FOP1_DIRECTIVE_SET_VS => Directive::SetVs {
            v_s: FrameSeqNum::new(octet?),
        },
        ccsds_fop1_directive::CCSDS_FOP1_DIRECTIVE_SET_K => Directive::SetSlidingWindowWidth {
            width: NonZeroU8::new(octet?)?,
        },
        ccsds_fop1_directive::CCSDS_FOP1_DIRECTIVE_SET_T1_INITIAL => Directive::SetT1Initial {
            duration: Duration::from_micros(value),
        },
        ccsds_fop1_directive::CCSDS_FOP1_DIRECTIVE_SET_TRANSMISSION_LIMIT => {
            Directive::SetTransmissionLimit {
                limit: NonZeroU8::new(octet?)?,
            }
        }
        ccsds_fop1_directive::CCSDS_FOP1_DIRECTIVE_SET_TIMEOUT_TYPE => Directive::SetTimeoutType {
            timeout_type: match value {
                0 => TimeoutType::Tt0,
                1 => TimeoutType::Tt1,
                _ => return None,
            },
        },
    })
}

/// The engine input of `input` with a protocol-specific FDU constructor (CABI-040: parsed once).
fn engine_input<'a, Fdu>(
    input: &ccsds_fop1_input_t,
    data: &'a [u8],
    make_fdu: impl FnOnce(&ccsds_fop1_input_t, &'a [u8]) -> Result<Fdu>,
) -> Result<Fop1Input<'a, Fdu>> {
    Ok(match parse::<ccsds_fop1_input>(input.kind)? {
        ccsds_fop1_input::CCSDS_FOP1_INPUT_CLCW => match Clcw::decode(input.clcw.to_be_bytes()) {
            Ok(clcw) => Fop1Input::Clcw(clcw),
            // A word that is not a CLCW (Control Word Type 1) is E15 (232.1 §5.3.2.1).
            Err(e) if e.field() == Some(metal_ccsds::tc::field::CONTROL_WORD_TYPE) => {
                Fop1Input::InvalidClcw
            }
            Err(e) => return Err(e),
        },
        ccsds_fop1_input::CCSDS_FOP1_INPUT_TIMEOUT => Fop1Input::Timeout,
        ccsds_fop1_input::CCSDS_FOP1_INPUT_REQUEST_AD => Fop1Input::RequestAd {
            handle: input.handle,
            fdu: make_fdu(input, data)?,
        },
        ccsds_fop1_input::CCSDS_FOP1_INPUT_REQUEST_BD => Fop1Input::RequestBd {
            handle: input.handle,
            fdu: make_fdu(input, data)?,
        },
        ccsds_fop1_input::CCSDS_FOP1_INPUT_DIRECTIVE => {
            let kind = parse::<ccsds_fop1_directive>(input.directive)?;
            match directive(kind, input.value) {
                Some(directive) => Fop1Input::Directive {
                    handle: input.handle,
                    directive,
                },
                None => Fop1Input::InvalidDirective {
                    handle: input.handle,
                },
            }
        }
        ccsds_fop1_input::CCSDS_FOP1_INPUT_INVALID_DIRECTIVE => Fop1Input::InvalidDirective {
            handle: input.handle,
        },
        ccsds_fop1_input::CCSDS_FOP1_INPUT_TRANSMIT_DONE => Fop1Input::TransmitDone {
            kind: engine_frame_kind(parse::<ccsds_fop1_frame>(input.frame_kind)?),
            accepted: flag(input.accepted)?,
        },
    })
}

/// Parses a USLP FDU (MAP ID, 1-octet TFDF Header, and TFDZ) from `input` and `data` (732.1
/// §4.1.4.2; COP-010, USLP-013, RS-020).
#[cfg(feature = "uslp")]
fn uslp_fdu<'a>(input: &ccsds_fop1_input_t, data: &'a [u8]) -> Result<UslpFdu<'a>> {
    let map_id = UslpMapId::try_from(input.map_id)?;
    if input.tfdf_rule > CCSDS_USLP_RULE_NO_SEGMENTATION {
        return Err(invalid_argument());
    }
    let upid = Upid::from_bits(input.tfdf_upid).ok_or(Error::out_of_range(
        metal_ccsds::uslp::field::UPID,
        u64::from(CCSDS_USLP_UPID_MAX),
        u64::from(input.tfdf_upid),
    ))?;
    let tfdf = TfdfHeader {
        rule: TfdzRule::new(ConstructionRule::from_bits(input.tfdf_rule), 0),
        upid,
    };
    Ok(UslpFdu::new(map_id, tfdf, data))
}

/// The number of the suspend state: SS 0 to 4.
const fn suspend_number(s: SuspendState) -> u8 {
    match s {
        SuspendState::NotSuspended => 0,
        SuspendState::Active => 1,
        SuspendState::RetransmitWithoutWait => 2,
        SuspendState::RetransmitWithWait => 3,
        SuspendState::InitializingWithoutBcFrame => 4,
    }
}

/// Builds the TC FOP-1 head and writes it in place into `storage` (VER-011: separate frame from
/// USLP).
///
/// # Safety
/// As for `handle::init_variant`.
#[expect(unsafe_code, reason = "initializes caller storage in place (GEN-071)")]
#[inline(never)]
unsafe fn init_tc(storage: *mut ccsds_fop1_t, cfg: &ccsds_fop1_config_t) -> Result<()> {
    let head = Fop1Head::new(config_tc(cfg)?)?;
    // SAFETY: forwarded from the caller.
    unsafe { handle::init_variant::<_, TcEngine>(storage, head) }
}

/// Builds the USLP FOP-1 head and writes it in place into `storage` (VER-011: separate frame from
/// TC).
///
/// # Safety
/// As for `handle::init_variant`.
#[cfg(feature = "uslp")]
#[expect(unsafe_code, reason = "initializes caller storage in place (GEN-071)")]
#[inline(never)]
unsafe fn init_uslp(storage: *mut ccsds_fop1_t, cfg: &ccsds_fop1_config_t) -> Result<()> {
    let head = Fop1Head::new(config_uslp(cfg)?)?;
    // SAFETY: forwarded from the caller.
    unsafe { handle::init_variant::<_, UslpEngine>(storage, head) }
}

/// Places a FOP-1 in State S6 (Initial) in `storage`, with V(S) = NN(R) = 0, every Out flag
/// Ready, and no timer (232.1 §5.1; COP-001, COP-010, USLP-013, OI-59; CABI-031, CABI-032).
///
/// # Errors
/// `CCSDS_ERR_INVALID_FIELD` for `NULL` or misaligned `storage` or `cfg`, a flag that is not 0 or
/// 1, or a `protocol` or `timeout_type` with no constant; `CCSDS_ERR_OUT_OF_RANGE`
/// (`spacecraft_id`, `vc_id`, `map_id`); `CCSDS_ERR_CAPACITY_EXCEEDED` (`map_id`) for USLP
/// `map_count` above `CCSDS_FOP1_USLP_MAX_MAPS`; `CCSDS_ERR_INVALID_CONFIG` (`link_protocol` if
/// USLP is not enabled in this build, `map_id` for 0 or duplicate USLP MAPs, `max_frame_len`,
/// `sliding_window_k`, `t1_initial`, `transmission_limit`, `ad_repetitions`, `bc_repetitions`)
/// for a value outside its range or a frame length above `CCSDS_FOP1_MAX_FRAME_OCTETS`.
///
/// # Safety
/// `storage` is valid for writes of one `ccsds_fop1_t` and outlives its use; `cfg` is valid for a
/// read; `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_fop1_init(
    storage: *mut ccsds_fop1_t,
    cfg: *const ccsds_fop1_config_t,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `cfg` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let cfg = unsafe { abi::read(cfg) }?;
        match parse::<ccsds_fop1_protocol>(cfg.protocol)? {
            ccsds_fop1_protocol::CCSDS_FOP1_PROTOCOL_TC => {
                // SAFETY: `storage` is valid for writes as `# Safety` states; `handle::init_engine`
                // checks NULL and alignment.
                unsafe { init_tc(storage, &cfg) }
            }
            #[cfg(feature = "uslp")]
            ccsds_fop1_protocol::CCSDS_FOP1_PROTOCOL_USLP => {
                // SAFETY: `storage` is valid for writes as `# Safety` states; `handle::init_engine`
                // checks NULL and alignment.
                unsafe { init_uslp(storage, &cfg) }
            }
            #[cfg(not(feature = "uslp"))]
            ccsds_fop1_protocol::CCSDS_FOP1_PROTOCOL_USLP => {
                Err(Error::new(ErrorKind::InvalidConfig).with_field(field::LINK_PROTOCOL))
            }
        }
    })
}

/// Writes `list` in place into `actions`, zeroing unused slots (CABI-040: the struct is 1.7 KB,
/// too large for the stack twice).
#[expect(
    unsafe_code,
    reason = "writes the actions in place, a struct too large for the stack twice (CABI-040, GEN-071)"
)]
fn write_actions(
    list: &metal_ccsds::cop1::Actions<Fop1Output, { CCSDS_FOP1_MAX_ACTIONS }>,
    actions: &Out<'_, ccsds_fop1_actions_t>,
) {
    let dest = actions.as_ptr();
    // SAFETY: `dest` is non-null, aligned, and valid for writes of `ccsds_fop1_actions_t`.
    let count_ptr = unsafe { &raw mut (*dest).count };
    // SAFETY: `count_ptr` is aligned and valid for writes of `usize`.
    unsafe { count_ptr.write(list.len()) };
    // SAFETY: `dest` is non-null, aligned, and valid for writes of `ccsds_fop1_actions_t`.
    let items = unsafe { &raw mut (*dest).items }.cast::<ccsds_fop1_action_t>();
    // `list` holds at most `CCSDS_FOP1_MAX_ACTIONS` actions, the length of `items`.
    for i in 0..CCSDS_FOP1_MAX_ACTIONS {
        // SAFETY: `i < CCSDS_FOP1_MAX_ACTIONS`, so `items.add(i)` stays within the `items` array.
        let item_ptr = unsafe { items.add(i) };
        let value = list
            .get(i)
            .map_or_else(ccsds_fop1_action_t::default, action);
        // SAFETY: `item_ptr` is aligned and valid for writes of `ccsds_fop1_action_t`.
        unsafe { item_ptr.write(value) };
    }
}

/// Runs one step of a TC FOP-1 engine (VER-011: not inlined so TC and USLP frames do not sum).
#[inline(never)]
fn step_tc(
    engine: &mut TcEngine,
    input: &ccsds_fop1_input_t,
    now: Instant,
    data: &[u8],
    area: &mut crate::abi::UninitBuf<'_>,
    actions: &Out<'_, ccsds_fop1_actions_t>,
) -> Result<()> {
    let input = engine_input(input, data, |_, d| Ok(d))?;
    // Decide and commit in place without moving `Fop1Decision` or `Fop1Actions` across stack
    // frames: an error leaves the state unchanged and writes no actions (API-058, CABI-040,
    // VER-011).
    engine.step_with(input, now, area, |list| write_actions(list, actions))
}

/// Runs one step of a USLP FOP-1 engine (VER-011: not inlined so TC and USLP frames do not sum).
#[cfg(feature = "uslp")]
#[inline(never)]
fn step_uslp(
    engine: &mut UslpEngine,
    input: &ccsds_fop1_input_t,
    now: Instant,
    data: &[u8],
    area: &mut crate::abi::UninitBuf<'_>,
    actions: &Out<'_, ccsds_fop1_actions_t>,
) -> Result<()> {
    let input = engine_input(input, data, uslp_fdu)?;
    engine.step_with(input, now, area, |list| write_actions(list, actions))
}

/// The engine behind `h`.
///
/// # Safety
/// As for `handle::get`.
#[expect(unsafe_code, reason = "checks a caller handle (CABI-032, GEN-071)")]
unsafe fn engine(h: *mut ccsds_fop1_t) -> Result<handle::Handle<Engine>> {
    // SAFETY: forwarded from the caller.
    unsafe { handle::get(h) }
}

handle::step_io!(ccsds_fop1_t, ccsds_fop1_input_t, ccsds_fop1_actions_t);

impl handle::TimedStep for ccsds_fop1_t {
    fn step(
        state: &mut Engine,
        input: &ccsds_fop1_input_t,
        now: Instant,
        data: &[u8],
        area: &mut crate::abi::UninitBuf<'_>,
        actions: Out<'_, ccsds_fop1_actions_t>,
    ) -> Result<()> {
        match state {
            Engine::Tc(e) => step_tc(e, input, now, data, area, &actions),
            #[cfg(feature = "uslp")]
            Engine::Uslp(e) => step_uslp(e, input, now, data, area, &actions),
        }
    }
}

/// Snapshot of a FOP-1 engine of any protocol (232.1 §5.1; API-056).
fn status_of<P: Fop1Format>(
    engine: &Fop1<
        { CCSDS_FOP1_SENT_QUEUE_FRAMES },
        { CCSDS_FOP1_MAX_FRAME_OCTETS },
        { CCSDS_FOP1_MAX_ACTIONS },
        P,
    >,
) -> ccsds_fop1_status_t {
    ccsds_fop1_status_t {
        state: state_number(engine.state()),
        v_s: engine.v_s().get(),
        nn_r: engine.nn_r().get(),
        sliding_window_k: engine.sliding_window_k().get(),
        transmission_limit: engine.transmission_limit().get(),
        transmission_count: engine.transmission_count(),
        suspend_state: suspend_number(engine.suspend_state()),
        ad_out_ready: u8::from(engine.out_flag_ready(FrameKind::Ad)),
        bc_out_ready: u8::from(engine.out_flag_ready(FrameKind::Bc)),
        bd_out_ready: u8::from(engine.out_flag_ready(FrameKind::Bd)),
        wait_queue_occupied: u8::from(engine.wait_queue_occupied()),
        timeout_type: match engine.timeout_type() {
            TimeoutType::Tt0 => CCSDS_FOP1_TIMEOUT_TT0,
            TimeoutType::Tt1 => CCSDS_FOP1_TIMEOUT_TT1,
        },
        sent_queue_len: engine.sent_queue_len(),
        t1_initial_us: engine.t1_initial().as_micros(),
    }
}

/// Applies one input to FOP-1 and returns the actions of its cell (232.1 §5.3, Table 5-1;
/// COP-001, COP-005, COP-006, COP-010…017, CABI-040).
///
/// A frame to transmit is written to `out` from offset 0 and named by a `TRANSMIT` action
/// (API-061); `out_cap` should be the Maximum Transfer Frame Length of the configuration at
/// least. `now_us` is the caller's monotonic clock in microseconds (API-003).
///
/// # Errors
/// `CCSDS_ERR_UNKNOWN_CHANNEL` (`vc_id`) for a CLCW of another Virtual Channel;
/// `CCSDS_ERR_INVALID_FIELD` (`frame_data_field`) for an empty FDU and `CCSDS_ERR_OUT_OF_RANGE`
/// (`frame_len`) for one longer than the frame allows; `CCSDS_ERR_INVALID_STATE` for an input
/// whose cell Table 5-1 marks "Not applicable" (COP-005); `CCSDS_ERR_BUFFER_TOO_SMALL` (with
/// `needed`) if `out_cap` is shorter than the frame to transmit; `CCSDS_ERR_INVALID_HANDLE`;
/// `CCSDS_ERR_INVALID_FIELD` for an input `kind`, directive, or frame kind with no constant, a
/// flag that is not 0 or 1, a CLCW that does not decode, or a CABI-022 violation (`NULL`,
/// misalignment, a wrapping range, or `out` or `actions` overlapping the storage, `input->data`,
/// or each other). On an error the state is unchanged and `actions` is not written (API-058).
///
/// # Safety
/// `h` is a handle from `ccsds_fop1_init` whose storage is still valid, or detectably invalid
/// storage; `input` is valid for a read, and its `data` for `data_len` octets; `out` is valid for
/// `out_cap` octets of writes (it may be `NULL` when `out_cap` is 0); `actions` is valid for one
/// write; `err` is `NULL` or valid for one write. No other thread uses the storage (CABI-050).
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_fop1_step(
    h: *mut ccsds_fop1_t,
    input: *const ccsds_fop1_input_t,
    now_us: u64,
    out: *mut u8,
    out_cap: usize,
    actions: *mut ccsds_fop1_actions_t,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: every pointer is valid as `# Safety` states; `handle` checks them.
    unsafe { handle::step_timed::<ccsds_fop1_t>(h, input, now_us, out, out_cap, actions, err) }
}

/// Reads the deadline of timer T1 (232.1 §5.1.9; COP-013, API-053, CABI-040).
///
/// While the timer runs, `armed` is 1 and `deadline_us` the instant in microseconds at which the
/// caller is to feed the `TIMEOUT` input; otherwise both are 0. It changes nothing.
///
/// # Errors
/// `CCSDS_ERR_INVALID_HANDLE`; `CCSDS_ERR_INVALID_FIELD` for a CABI-022 violation.
///
/// # Safety
/// As for [`ccsds_fop1_step`]; `armed` and `deadline_us` are valid for one write each.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_fop1_next_deadline(
    h: *mut ccsds_fop1_t,
    armed: *mut u8,
    deadline_us: *mut u64,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `h` is a valid or detectably invalid handle as `# Safety` states.
        let h = unsafe { engine(h) }?;
        let range = h.range();
        // SAFETY: `armed` is valid for one write as `# Safety` states; `abi::out_disjoint` checks
        // NULL, alignment, and overlap.
        let armed = unsafe { abi::out_disjoint(armed, &[range]) }?;
        // SAFETY: `deadline_us` is valid for one write as `# Safety` states; `abi::out_disjoint`
        // checks NULL, alignment, and overlap.
        let deadline_us =
            unsafe { abi::out_disjoint(deadline_us, &[range, abi::ptr_range(armed.as_ptr())]) }?;
        let deadline = h.read(|e| match e {
            Engine::Tc(tc) => tc.next_deadline(),
            #[cfg(feature = "uslp")]
            Engine::Uslp(uslp) => uslp.next_deadline(),
        });
        armed.set(u8::from(deadline.is_some()));
        deadline_us.set(deadline.map_or(0, Instant::as_micros));
        Ok(())
    })
}

/// Reads the state of FOP-1 (232.1 §5.1; API-056, CABI-040). It changes nothing.
///
/// # Errors
/// `CCSDS_ERR_INVALID_HANDLE`; `CCSDS_ERR_INVALID_FIELD` for a CABI-022 violation.
///
/// # Safety
/// As for [`ccsds_fop1_step`]; `status` is valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_fop1_status(
    h: *mut ccsds_fop1_t,
    status: *mut ccsds_fop1_status_t,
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
        let snapshot = h.read(|engine| match engine {
            Engine::Tc(tc) => status_of(tc),
            #[cfg(feature = "uslp")]
            Engine::Uslp(uslp) => status_of(uslp),
        });
        status.set(snapshot);
        Ok(())
    })
}

/// Releases the storage: later calls on it fail with `CCSDS_ERR_INVALID_HANDLE` (CABI-032; no
/// clause of 232.1, a library lifecycle call). An invalid handle is ignored.
///
/// # Safety
/// As for [`ccsds_fop1_step`].
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_fop1_deinit(h: *mut ccsds_fop1_t) {
    // SAFETY: forwarded from the caller; `handle::deinit` checks the tag.
    unsafe { handle::deinit(h) }
}
