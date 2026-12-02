//! The `FrameReceiver`: routes the frames of a physical channel (LNK-050…LNK-054, LNK-077,
//! LNK-079…LNK-081, LNK-002, LNK-003, LNK-074, LNK-075; docs/04-engines.md §3.1, §4).
//!
//! It routes each frame to its VC, checks the frame counts, and delivers the frame's parts.
//!
//! The engine serves one master channel of one protocol (TM, TC, AOS, or USLP; LNK-001, v1 has
//! one master channel per receiver, OI-75). It takes only the codec's `Plain` frame
//! ([`PlainFrame`]: `aldis_core::Plain` of the codec's frame), a frame whose FECF
//! the codec has checked (correcting the AOS FHEC) and whose SDLS processing is done:
//! `Received`, the decoded frame, and `Plain` are types, so a frame that skipped a
//! step does not compile (RS-023, LNK-050, API-074). The codec decodes a frame of a VC or MAP
//! that is not configured too, because the receiver must count such a frame and extract its
//! Insert Zone, FSH, and OCF (OI-77). It does not read the codec's view: it reads the fields it
//! needs from the frame's octets itself, since the view of an unconfigured channel is opaque.
//!
//! **What it returns.** In the order of the procedure of the protocol (docs/04-engines.md §4):
//! the gap or discontinuity of the MC and VC counts, the FSH, the Insert SDU, the OCF, then the
//! data field ([`ReceiverOutput::DataField`]) for the VC's extractor, reassembler, or user, or
//! [`ReceiverOutput::FrameDiscarded`] for a frame it rejects. A TC frame is returned whole
//! ([`ReceiverOutput::TcFrame`]) for FARM-1 (LNK-081). The octets of an FSH, an Insert Zone, or
//! a data field are copied to the output area, and the action names the range.
//!
//! **Bounds (LNK-074, LNK-075, API-062).** One input returns at most [`FRAME_RECEIVER_MAX_ACTIONS`]
//! actions, and `Frame` writes at most [`FrameReceiverConfig::area_len`] octets to the output
//! area; a shorter area fails the input with `BufferTooSmall` before any state change. The
//! per-protocol worst cases are argued at [`FRAME_RECEIVER_MAX_ACTIONS`]. `RawFrame` writes the
//! Insert Zone `IN_SDU`, at most the Insert Zone length of the channel; `FrameLoss`,
//! `CallerDiscard`, and `Reconfigure` write nothing.
//!
//! **No state change on a refusal (API-058).** A frame is parsed completely before any count or
//! flag changes, so a frame the receiver refuses (`LengthMismatch`, `Malformed`, `ReservedValue`,
//! `BufferTooSmall`, or an `InvalidField` from a VC whose configuration the frame contradicts)
//! changes nothing but the `refused` counter.

use aldis_core::engine::{Actions, OutRange};
use aldis_core::ids::{MapId, VcId};
use aldis_core::integrity::{StateDigest, StateIntegrity};
use aldis_core::layout::{FrameLayout, FramedBytes, LayoutSpec};
use aldis_core::ocf::Ocf;
use aldis_core::security::SecurityLayout;
use aldis_core::{Error, ErrorKind, Result, field};

use crate::common::Counter;
use crate::protocol::LinkProtocol;

mod kernel;
use kernel::{OutWriter, ReceiverKernel, SlotState, write_raw_insert};

#[cfg(feature = "aos")]
mod aos;
#[cfg(feature = "tc")]
mod tc;
#[cfg(feature = "tm")]
mod tm;
#[cfg(feature = "uslp")]
mod uslp;

#[cfg(feature = "aos")]
pub use aos::{AosChannel, AosContent, AosVc};
#[cfg(feature = "tc")]
pub use tc::{TcChannel, TcVc};
#[cfg(feature = "tm")]
pub use tm::{TmChannel, TmContent, TmVc};
#[cfg(feature = "uslp")]
pub use uslp::{CopInEffect, MapSet, UslpChannel, UslpVc, VcService};

/// The most actions one input of a `FrameReceiver` returns (LNK-074, API-057).
///
/// **Worst case per protocol.** A counter yields a gap or a discontinuity, not both; a frame has
/// one FSH and one OCF, of the MC or of the VC; and a frame ends in one data field or one
/// `FrameDiscarded`, never both.
///
/// - **TM**: the MC count, the VC count, the FSH, the OCF, then `FrameDiscarded` for a frame of
///   a VC that is configured but not served (the VC services deliver the VC's own FSH and OCF
///   there), or the data field for a served VC: 5 either way (OI-77).
/// - **USLP**: the VC count, the Insert SDU, the OCF, then `FrameDiscarded` (a VC that is not
///   served, or an unknown MAP of a known VC) or the data field or the whole frame for the COP:
///   4.
/// - **AOS**: the VC count, the Insert SDU, the OCF, the data field: 4 for a served frame, and
///   the VC count, the Insert SDU, `FrameDiscarded`: 3 for a rejected one (an AOS frame that is
///   rejected extracts no OCF, because the OCF is a VC service).
/// - **TC**: one `TcFrame` or one `FrameDiscarded`: 1.
/// - `FrameLoss`, `CallerDiscard`, `RawFrame`: 1. `Reconfigure`: 0, because a receiver retains no
///   octets.
///
/// 5 is the largest, so the list is a constant that does not depend on any capacity.
pub const FRAME_RECEIVER_MAX_ACTIONS: usize = 5;

/// The actions of one input of a `FrameReceiver` (LNK-074).
pub type ReceiverActions = Actions<ReceiverOutput, FRAME_RECEIVER_MAX_ACTIONS>;

/// Which channel a part of the frame is delivered for.
///
/// The `ocf_service` and `fsh_service` parameters of the master channel (132.0 §3.5–3.9, 732.1
/// §3.11.2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeliveryService {
    /// The part is not delivered.
    None,
    /// The part is delivered for the virtual channel of the frame (`VC_OCF`, `VC_FSH`).
    Vc,
    /// The part is delivered for the master channel (`MC_OCF`, `MC_FSH`), whatever the VC.
    Mc,
}

impl DeliveryService {
    /// The scope the part is delivered for, given the VC of the frame; `None` if it is not
    /// delivered.
    #[cfg_attr(
        not(any(feature = "tm", feature = "uslp")),
        expect(
            dead_code,
            reason = "only TM and USLP deliver a part by its service (GEN-009 subsets)"
        )
    )]
    const fn scope(self, vc: u8) -> Option<ChannelScope> {
        match self {
            Self::None => None,
            Self::Vc => Some(ChannelScope::VirtualChannel(vc)),
            Self::Mc => Some(ChannelScope::MasterChannel),
        }
    }
}

/// The channel an action is about: the master channel or one virtual channel (LNK-051,
/// LNK-053).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChannelScope {
    /// The master channel (the MC Frame Count, the `MC_OCF`, the `MC_FSH`).
    MasterChannel,
    /// A virtual channel (0–7 on TM, 0–63 on TC/AOS/USLP).
    VirtualChannel(u8),
}

/// Why a frame was discarded (LNK-050, LNK-080; docs/04-engines.md §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DiscardReason {
    /// The VC (or, for USLP, the MAP) is not configured.
    UnknownChannel,
    /// The VC is configured, but this engine does not provide its service.
    NotServed,
    /// The FECF did not match (reported by the caller).
    CrcMismatch,
    /// The AOS FHEC could not be corrected (reported by the caller).
    HeaderUncorrectable,
    /// SDLS verification failed (reported by the caller).
    Security,
}

/// The reason a caller discarded a frame before the engine (LNK-080).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CallerDiscardReason {
    /// The FECF did not match.
    CrcMismatch,
    /// The AOS FHEC could not be corrected.
    HeaderUncorrectable,
    /// SDLS verification failed.
    Security,
}

impl From<CallerDiscardReason> for DiscardReason {
    fn from(reason: CallerDiscardReason) -> Self {
        match reason {
            CallerDiscardReason::CrcMismatch => Self::CrcMismatch,
            CallerDiscardReason::HeaderUncorrectable => Self::HeaderUncorrectable,
            CallerDiscardReason::Security => Self::Security,
        }
    }
}

/// A validated, SDLS-processed (`Plain`) frame for [`FrameReceiver`] (LNK-050, RS-023).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlainFrame<'a> {
    /// A TM `Plain` frame.
    #[cfg(feature = "tm")]
    Tm(aldis_core::Plain<aldis_tm::TmFrame<'a>>),
    /// A TC `Plain` frame.
    #[cfg(feature = "tc")]
    Tc(aldis_core::Plain<aldis_tc::TcFrame<'a>>),
    /// An AOS `Plain` frame.
    #[cfg(feature = "aos")]
    Aos(aldis_core::Plain<aldis_aos::AosFrame<'a>>),
    /// A USLP `Plain` frame.
    #[cfg(feature = "uslp")]
    Uslp(aldis_core::Plain<aldis_uslp::UslpFrame<'a>>),
}

impl<'a> PlainFrame<'a> {
    /// The frame protocol of this frame (LNK-001).
    const fn link_protocol(&self) -> LinkProtocol {
        match self {
            #[cfg(feature = "tm")]
            Self::Tm(_) => LinkProtocol::Tm,
            #[cfg(feature = "tc")]
            Self::Tc(_) => LinkProtocol::Tc,
            #[cfg(feature = "aos")]
            Self::Aos(_) => LinkProtocol::Aos,
            #[cfg(feature = "uslp")]
            Self::Uslp(_) => LinkProtocol::Uslp,
        }
    }

    /// The raw octets of the frame.
    fn octets(&self) -> &'a [u8] {
        match self {
            #[cfg(feature = "tm")]
            Self::Tm(f) => f.as_bytes(),
            #[cfg(feature = "tc")]
            Self::Tc(f) => f.octets(),
            #[cfg(feature = "aos")]
            Self::Aos(f) => f.as_bytes(),
            #[cfg(feature = "uslp")]
            Self::Uslp(f) => f.octets(),
        }
    }
}

#[cfg(feature = "tm")]
impl<'a> From<aldis_core::Plain<aldis_tm::TmFrame<'a>>> for PlainFrame<'a> {
    fn from(frame: aldis_core::Plain<aldis_tm::TmFrame<'a>>) -> Self {
        Self::Tm(frame)
    }
}

#[cfg(feature = "tc")]
impl<'a> From<aldis_core::Plain<aldis_tc::TcFrame<'a>>> for PlainFrame<'a> {
    fn from(frame: aldis_core::Plain<aldis_tc::TcFrame<'a>>) -> Self {
        Self::Tc(frame)
    }
}

#[cfg(feature = "aos")]
impl<'a> From<aldis_core::Plain<aldis_aos::AosFrame<'a>>> for PlainFrame<'a> {
    fn from(frame: aldis_core::Plain<aldis_aos::AosFrame<'a>>) -> Self {
        Self::Aos(frame)
    }
}

#[cfg(feature = "uslp")]
impl<'a> From<aldis_core::Plain<aldis_uslp::UslpFrame<'a>>> for PlainFrame<'a> {
    fn from(frame: aldis_core::Plain<aldis_uslp::UslpFrame<'a>>) -> Self {
        Self::Uslp(frame)
    }
}

/// An action of a `FrameReceiver` (API-057; docs/04-engines.md §4–§5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiverOutput {
    /// Frames are missing before this one: the count is ahead of the expected one (LNK-051).
    FrameGap {
        /// The MC or the VC whose count shows the gap.
        scope: ChannelScope,
        /// The number of frames missing.
        missing: u64,
    },
    /// A count that repeats or goes backwards (LNK-051, OI-73).
    CountDiscontinuity {
        /// The MC or the VC whose count shows it.
        scope: ChannelScope,
    },
    /// The frame was rejected (LNK-050, LNK-080). It is the last action of the frame.
    FrameDiscarded {
        /// Why.
        reason: DiscardReason,
        /// The VC of the frame, where the engine read it (not for a frame the caller discarded).
        vc: Option<u8>,
        /// The MAP of the frame (USLP).
        map: Option<MapId<4>>,
    },
    /// The coding sublayer lost frames: the Frame Loss signal the caller supplied applies to the
    /// physical channel and to every VC of the receiver ([`FrameReceiver::vcs`]; LNK-053,
    /// OI-68).
    LossFlag,
    /// The data field of a frame for a VC, for its extractor, reassembler, or user (LNK-050,
    /// LNK-060, LNK-077). The octets are in the output area.
    DataField {
        /// The VC (0–7 on TM, 0–63 on AOS/USLP).
        vc: u8,
        /// Where the data is: TM the data field, AOS the `M_PDU`, the data field, or the valid
        /// bits of a `B_PDU`, USLP the TFDF.
        data: OutRange,
        /// The bits of `data` that are valid, for a `B_PDU` (the rest of the last octet is
        /// zero; LNK-077).
        bit_count: Option<usize>,
        /// The raw 11-bit First Header Pointer of the TM frame header, for a VC that carries
        /// packets (132.0 §4.1.2.7.6; LNK-060).
        pointer: Option<u16>,
        /// A gap or discontinuity was detected for the VC since the last data field delivered
        /// for it (LNK-051, LNK-061).
        gap: bool,
        /// The Replay Flag of the AOS frame (LNK-054).
        replay: Option<bool>,
    },
    /// The OCF of a frame (LNK-053).
    Ocf {
        /// The MC or the VC the OCF belongs to.
        scope: ChannelScope,
        /// The report: a Type-1 Report (CLCW or PLCW) or a Type-2 Report.
        ocf: Ocf,
        /// The Replay Flag of the AOS frame (LNK-054).
        replay: Option<bool>,
    },
    /// The Secondary Header of a TM frame, with its ID octet (LNK-053). The octets are in the
    /// output area.
    FshSdu {
        /// The MC or the VC the FSH belongs to.
        scope: ChannelScope,
        /// Where the octets are.
        sdu: OutRange,
    },
    /// The Insert Zone of an AOS or USLP frame (LNK-053). The octets are in the output area.
    InsertSdu {
        /// Where the octets are.
        sdu: OutRange,
        /// The Replay Flag of the AOS frame; absent for USLP, and for a raw frame, whose header
        /// the caller rejected (LNK-054, LNK-079).
        replay: Option<bool>,
    },
    /// A TC frame, whole, for FARM-1 (LNK-081). The octets are in the output area.
    TcFrame {
        /// The VC (0–63).
        vc: u8,
        /// Where the frame is.
        frame: OutRange,
    },
    /// A USLP frame with the Protocol Control Command Flag set, whole, for the COP (LNK-081). The
    /// octets are in the output area.
    ProtocolControl {
        /// The VC (0–63).
        vc: u8,
        /// Where the frame is.
        frame: OutRange,
    },
}

/// An input of the `FrameReceiver` (docs/04-engines.md §4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiverInput<'a, const V: usize> {
    /// A frame the codec has checked and whose SDLS processing is done (LNK-050, RS-023).
    Frame(PlainFrame<'a>),
    /// The octets of a frame the caller rejected, for the Insert Zone only (LNK-079).
    RawFrame(&'a [u8]),
    /// A frame the caller discarded before the engine (LNK-080).
    CallerDiscard(CallerDiscardReason),
    /// The coding sublayer reports that frames were lost (LNK-053, OI-68).
    FrameLoss,
    /// Replace the configuration (LNK-003, GEN-061): the expected counts restart; no action.
    Reconfigure(FrameReceiverConfig<V>),
}

/// The read-only status of a `FrameReceiver`, for housekeeping telemetry (API-056, LNK-002).
///
/// The counters persist across `Reconfigure`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReceiverStatus {
    /// Frames taken and processed, discarded ones included.
    pub frames_in: Counter,
    /// Raw frames taken (LNK-079).
    pub raw_frames_in: Counter,
    /// Inputs the receiver refused with an error (API-058).
    pub refused: Counter,
    /// `FrameLoss` inputs (LNK-053).
    pub frame_loss: Counter,
    /// Frames discarded as `UnknownChannel` (LNK-050).
    pub unknown_channel: Counter,
    /// Frames discarded as `NotServed` (LNK-050).
    pub not_served: Counter,
    /// Frames the caller discarded for a wrong FECF (LNK-080).
    pub crc_mismatch: Counter,
    /// Frames the caller discarded for an AOS FHEC it could not correct (LNK-080).
    pub header_uncorrectable: Counter,
    /// Frames the caller discarded for a failed SDLS verification (LNK-080).
    pub security: Counter,
    /// OID frames (LNK-052).
    pub oid_frames: Counter,
    /// `FrameGap` actions (LNK-051).
    pub gaps: Counter,
    /// `CountDiscontinuity` actions (LNK-051).
    pub count_discontinuities: Counter,
}

impl ReceiverStatus {
    const ZERO: Self = Self {
        frames_in: Counter::new(),
        raw_frames_in: Counter::new(),
        refused: Counter::new(),
        frame_loss: Counter::new(),
        unknown_channel: Counter::new(),
        not_served: Counter::new(),
        crc_mismatch: Counter::new(),
        header_uncorrectable: Counter::new(),
        security: Counter::new(),
        oid_frames: Counter::new(),
        gaps: Counter::new(),
        count_discontinuities: Counter::new(),
    };
}

/// Protocol-specific parameters of a physical channel served by [`FrameReceiver`] (LNK-001).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReceiverChannel {
    /// TM (132.0 §4.3.3–§4.3.7).
    #[cfg(feature = "tm")]
    Tm(TmChannel),
    /// TC (232.0 §4.4.5–§4.4.7).
    #[cfg(feature = "tc")]
    Tc(TcChannel),
    /// AOS (732.0 §4.3.3–§4.3.7).
    #[cfg(feature = "aos")]
    Aos(AosChannel),
    /// USLP (732.1 §4.3.5–§4.3.11).
    #[cfg(feature = "uslp")]
    Uslp(UslpChannel),
}

impl ReceiverChannel {
    /// The link protocol of this channel (LNK-001, LNK-003).
    #[must_use]
    pub const fn link_protocol(&self) -> LinkProtocol {
        match self {
            #[cfg(feature = "tm")]
            Self::Tm(_) => LinkProtocol::Tm,
            #[cfg(feature = "tc")]
            Self::Tc(_) => LinkProtocol::Tc,
            #[cfg(feature = "aos")]
            Self::Aos(_) => LinkProtocol::Aos,
            #[cfg(feature = "uslp")]
            Self::Uslp(_) => LinkProtocol::Uslp,
        }
    }

    const fn frame_len(&self) -> usize {
        match self {
            #[cfg(feature = "tm")]
            Self::Tm(ch) => ch.physical().frame_len(),
            #[cfg(feature = "tc")]
            Self::Tc(ch) => ch.physical().max_frame_len(),
            #[cfg(feature = "aos")]
            Self::Aos(ch) => ch.physical().frame_len(),
            #[cfg(feature = "uslp")]
            Self::Uslp(ch) => ch.physical().frame_len(),
        }
    }

    const fn fecf(&self) -> bool {
        match self {
            #[cfg(feature = "tm")]
            Self::Tm(ch) => ch.physical().fecf(),
            #[cfg(feature = "tc")]
            Self::Tc(ch) => ch.physical().fecf(),
            #[cfg(feature = "aos")]
            Self::Aos(ch) => ch.physical().fecf(),
            #[cfg(feature = "uslp")]
            Self::Uslp(ch) => ch.physical().fecf(),
        }
    }

    const fn insert_zone_len(&self) -> usize {
        match self {
            #[cfg(feature = "tm")]
            Self::Tm(_) => 0,
            #[cfg(feature = "tc")]
            Self::Tc(_) => 0,
            #[cfg(feature = "aos")]
            Self::Aos(ch) => ch.insert_zone_len(),
            #[cfg(feature = "uslp")]
            Self::Uslp(ch) => ch.insert_zone_len(),
        }
    }

    const fn variable_length(&self) -> bool {
        match self {
            #[cfg(feature = "tm")]
            Self::Tm(_) => false,
            #[cfg(feature = "tc")]
            Self::Tc(_) => true,
            #[cfg(feature = "aos")]
            Self::Aos(_) => false,
            #[cfg(feature = "uslp")]
            Self::Uslp(ch) => ch.is_variable(),
        }
    }

    const fn agrees(&self, vc: u8, params: &ReceiverVcParams) -> bool {
        let _ = vc;
        match (self, params) {
            #[cfg(feature = "tm")]
            (Self::Tm(_), ReceiverVcParams::Tm(p)) => tm::agrees(vc, p),
            #[cfg(feature = "tc")]
            (Self::Tc(_), ReceiverVcParams::Tc(_)) => true,
            #[cfg(feature = "aos")]
            (Self::Aos(_), ReceiverVcParams::Aos(_)) => true,
            #[cfg(feature = "uslp")]
            (Self::Uslp(_), ReceiverVcParams::Uslp(_)) => true,
            #[cfg(any(
                all(feature = "tm", feature = "tc"),
                all(feature = "tm", feature = "aos"),
                all(feature = "tm", feature = "uslp"),
                all(feature = "tc", feature = "aos"),
                all(feature = "tc", feature = "uslp"),
                all(feature = "aos", feature = "uslp")
            ))]
            _ => false,
        }
    }

    const fn fits(&self, frame_len: usize, vc: Option<&ReceiverVcParams>) -> bool {
        let _ = vc;
        match self {
            #[cfg(feature = "tm")]
            Self::Tm(ch) => {
                let p = match vc {
                    Some(ReceiverVcParams::Tm(v)) => Some(v),
                    _ => None,
                };
                tm::fits(frame_len, ch, p)
            }
            #[cfg(feature = "tc")]
            Self::Tc(ch) => tc::fits(frame_len, ch),
            #[cfg(feature = "aos")]
            Self::Aos(ch) => {
                let p = match vc {
                    Some(ReceiverVcParams::Aos(v)) => Some(v),
                    _ => None,
                };
                aos::fits(frame_len, ch, p)
            }
            #[cfg(feature = "uslp")]
            Self::Uslp(ch) => uslp::fits(frame_len, ch),
        }
    }

    fn refuse_unserved(&self, octets: &[u8]) -> Result<()> {
        let _ = octets;
        match self {
            #[cfg(feature = "uslp")]
            Self::Uslp(_) => uslp::refuse_unserved(octets),
            #[cfg(any(feature = "tm", feature = "tc", feature = "aos"))]
            _ => Ok(()),
        }
    }

    fn raw_insert_zone_offset(&self, octets: &[u8]) -> Result<usize> {
        let _ = octets;
        match self {
            #[cfg(feature = "tm")]
            Self::Tm(_) => Err(Error::new(ErrorKind::InvalidConfig).with_field(field::RAW_FRAMES)),
            #[cfg(feature = "tc")]
            Self::Tc(_) => Err(Error::new(ErrorKind::InvalidConfig).with_field(field::RAW_FRAMES)),
            #[cfg(feature = "aos")]
            Self::Aos(ch) => Ok(aos::raw_insert_zone_offset(ch)),
            #[cfg(feature = "uslp")]
            Self::Uslp(_) => uslp::raw_insert_zone_offset(octets),
        }
    }

    fn receive<const V: usize, B: aldis_core::OutputBuffer + ?Sized>(
        &self,
        cx: &mut FrameContext<'_, V, B>,
        frame: &PlainFrame<'_>,
    ) -> Result<()> {
        match (self, frame) {
            #[cfg(feature = "tm")]
            (Self::Tm(ch), PlainFrame::Tm(f)) => tm::receive(cx, ch, f),
            #[cfg(feature = "tc")]
            (Self::Tc(_), PlainFrame::Tc(f)) => tc::receive(cx, f),
            #[cfg(feature = "aos")]
            (Self::Aos(ch), PlainFrame::Aos(f)) => aos::receive(cx, ch, f),
            #[cfg(feature = "uslp")]
            (Self::Uslp(ch), PlainFrame::Uslp(f)) => uslp::receive(cx, ch, f),
            #[cfg(any(
                all(feature = "tm", feature = "tc"),
                all(feature = "tm", feature = "aos"),
                all(feature = "tm", feature = "uslp"),
                all(feature = "tc", feature = "aos"),
                all(feature = "tc", feature = "uslp"),
                all(feature = "aos", feature = "uslp")
            ))]
            _ => Err(Error::new(ErrorKind::InvalidField).with_field(field::LINK_PROTOCOL)),
        }
    }
}

/// Protocol-specific parameters of one VC in a [`FrameReceiver`] (LNK-050).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReceiverVcParams {
    /// TM (132.0 §5 Table 5-2).
    #[cfg(feature = "tm")]
    Tm(TmVc),
    /// TC (232.0 §5).
    #[cfg(feature = "tc")]
    Tc(TcVc),
    /// AOS (732.0 §5 Table 5-2).
    #[cfg(feature = "aos")]
    Aos(AosVc),
    /// USLP (732.1 §5 Table 5-2).
    #[cfg(feature = "uslp")]
    Uslp(UslpVc),
}

impl ReceiverVcParams {
    const fn link_protocol(&self) -> LinkProtocol {
        match self {
            #[cfg(feature = "tm")]
            Self::Tm(_) => LinkProtocol::Tm,
            #[cfg(feature = "tc")]
            Self::Tc(_) => LinkProtocol::Tc,
            #[cfg(feature = "aos")]
            Self::Aos(_) => LinkProtocol::Aos,
            #[cfg(feature = "uslp")]
            Self::Uslp(_) => LinkProtocol::Uslp,
        }
    }
}

/// One virtual channel of a receiver: its identifier and the parameters of its protocol
/// (132.0 §5 Table 5-2; 232.0 §5; 732.0 §5 Table 5-2; 732.1 §5 Table 5-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VcEntry {
    vc: u8,
    params: ReceiverVcParams,
}

impl VcEntry {
    /// A TM VC entry.
    ///
    /// Requirements: LNK-050…LNK-054, LNK-002, LNK-003; docs/04-engines.md §3.1.
    #[cfg(feature = "tm")]
    #[must_use]
    pub const fn tm(vc: VcId<3>, params: TmVc) -> Self {
        Self {
            vc: vc.get(),
            params: ReceiverVcParams::Tm(params),
        }
    }

    /// A TC VC entry.
    ///
    /// Requirements: LNK-050…LNK-054, LNK-002, LNK-003; docs/04-engines.md §3.1.
    #[cfg(feature = "tc")]
    #[must_use]
    pub const fn tc(vc: VcId<6>, params: TcVc) -> Self {
        Self {
            vc: vc.get(),
            params: ReceiverVcParams::Tc(params),
        }
    }

    /// An AOS VC entry.
    ///
    /// Requirements: LNK-050…LNK-054, LNK-002, LNK-003; docs/04-engines.md §3.1.
    #[cfg(feature = "aos")]
    #[must_use]
    pub const fn aos(vc: VcId<6>, params: AosVc) -> Self {
        Self {
            vc: vc.get(),
            params: ReceiverVcParams::Aos(params),
        }
    }

    /// A USLP VC entry.
    ///
    /// Requirements: LNK-050…LNK-054, LNK-002, LNK-003; docs/04-engines.md §3.1.
    #[cfg(feature = "uslp")]
    #[must_use]
    pub const fn uslp(vc: VcId<6>, params: UslpVc) -> Self {
        Self {
            vc: vc.get(),
            params: ReceiverVcParams::Uslp(params),
        }
    }

    /// The VCID (0–7 on TM, 0–63 on TC/AOS/USLP).
    ///
    /// Requirements: LNK-050…LNK-054, LNK-002, LNK-003; docs/04-engines.md §3.1.
    #[must_use]
    pub const fn vc(&self) -> u8 {
        self.vc
    }

    /// The parameters of the VC.
    ///
    /// Requirements: LNK-050…LNK-054, LNK-002, LNK-003; docs/04-engines.md §3.1.
    #[must_use]
    pub const fn params(&self) -> ReceiverVcParams {
        self.params
    }
}

/// The configuration of a `FrameReceiver` (LNK-050, LNK-079; docs/04-engines.md §3.1).
///
/// Built only by [`new`](Self::new) and [`with_raw_frames`](Self::with_raw_frames), which check
/// the relations between the parameters (API-040, RS-020). `V` is the capacity for VC entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameReceiverConfig<const V: usize> {
    channel: ReceiverChannel,
    vcs: [Option<VcEntry>; V],
    raw_frames: bool,
}

impl<const V: usize> FrameReceiverConfig<V> {
    /// The configuration of the physical channel `channel`, whose frames are as long as its
    /// managed parameters say (at most that where the channel's frames vary in length), with or
    /// without a FECF as they say, serving `vcs`. It does not take raw frames (LNK-079).
    ///
    /// # Errors
    /// `InvalidConfig` (`frame_len`) if a frame of that length would have no data field octet
    /// on the channel, or with the OCF and Secondary Header of a VC, or (TC) more than the 1 024
    /// octets of the Maximum Transfer Frame Length (232.0 Tables 5-1 to 5-3); `InvalidConfig`
    /// (`vc_id`) for a VC given twice or an entry whose VC is not the one its parameters are of;
    /// (`link_protocol`) if a VC's protocol differs from the channel's; `CapacityExceeded`
    /// (`vc_id`) for more than `V` VCs.
    pub const fn new(channel: ReceiverChannel, vcs: &[VcEntry]) -> Result<Self> {
        // The channel's constructor has checked that a frame leaves a data field octet.
        let bad_len = Error::new(ErrorKind::InvalidConfig).with_field(field::FRAME_LEN);
        let frame_len = channel.frame_len();
        if vcs.len() > V {
            return Err(Error::new(ErrorKind::CapacityExceeded).with_field(field::VC_ID));
        }
        let proto = channel.link_protocol();
        let mut table = [None; V];
        let mut dst: &mut [Option<VcEntry>] = &mut table;
        let mut rest = vcs;
        // bound: at most `V` iterations (`dst` and `rest` shrink by one each step).
        while let (Some((slot, d_tail)), Some((entry, e_tail))) =
            (dst.split_first_mut(), rest.split_first())
        {
            if !entry.params.link_protocol().eq(proto) {
                return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::LINK_PROTOCOL));
            }
            let mut later = e_tail;
            // bound: at most `V - 1` iterations (`later` shrinks by one each step).
            while let Some((other, l_tail)) = later.split_first() {
                if other.vc == entry.vc {
                    return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::VC_ID));
                }
                later = l_tail;
            }
            if !channel.agrees(entry.vc, &entry.params) {
                return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::VC_ID));
            }
            if !channel.fits(frame_len, Some(&entry.params)) {
                return Err(bad_len);
            }
            *slot = Some(*entry);
            dst = d_tail;
            rest = e_tail;
        }
        Ok(Self {
            channel,
            vcs: table,
            raw_frames: false,
        })
    }

    /// The same configuration with the acceptance of raw frames set (LNK-079; default off).
    ///
    /// # Errors
    /// `InvalidConfig` (`raw_frames`) to turn it on for a protocol or a channel without an
    /// Insert Zone.
    pub const fn with_raw_frames(self, on: bool) -> Result<Self> {
        if on && self.channel.insert_zone_len() == 0 {
            return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::RAW_FRAMES));
        }
        Ok(Self {
            raw_frames: on,
            ..self
        })
    }

    /// The frame length of the physical channel.
    ///
    /// Requirements: LNK-050…LNK-054, LNK-002, LNK-003; docs/04-engines.md §3.1.
    #[must_use]
    pub const fn frame_len(&self) -> usize {
        self.channel.frame_len()
    }

    /// Whether frames carry a FECF.
    ///
    /// Requirements: LNK-050…LNK-054, LNK-002, LNK-003; docs/04-engines.md §3.1.
    #[must_use]
    pub const fn fecf(&self) -> bool {
        self.channel.fecf()
    }

    /// The parameters of the physical channel.
    ///
    /// Requirements: LNK-050…LNK-054, LNK-002, LNK-003; docs/04-engines.md §3.1.
    #[must_use]
    pub const fn channel(&self) -> &ReceiverChannel {
        &self.channel
    }

    /// The configured VCs, in the order they were given.
    ///
    /// Requirements: LNK-050…LNK-054, LNK-002, LNK-003; docs/04-engines.md §3.1.
    pub fn vcs(&self) -> impl Iterator<Item = &VcEntry> {
        self.vcs.iter().flatten()
    }

    /// Whether raw frames are accepted (LNK-079).
    #[must_use]
    pub const fn raw_frames(&self) -> bool {
        self.raw_frames
    }

    /// The output area a `Frame` needs, which is the most it writes (LNK-075): the frame
    /// length. The parts of a frame are disjoint, and a frame delivered whole (TC, USLP
    /// protocol control) is copied once, its Insert Zone being a range of that copy.
    #[must_use]
    pub const fn area_len(&self) -> usize {
        self.frame_len()
    }
}

/// What a count showed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Track {
    /// The next count, or the first one.
    InSequence,
    /// This many frames are missing.
    Gap(u64),
    /// The count repeats or goes backwards.
    Discontinuity,
}

/// Compares `value` with the expected count of a counter of `bits` bits and expects its
/// successor next (CMN-031, LNK-051, OI-73). The first count sets the expectation.
///
/// The distance from the expected count is 0 for the next frame, 1 to half the range minus one
/// frames missing for a gap, and anything else (the same count again, or half the range or
/// more behind) a discontinuity: the classification of [`aldis_core::counter::ModCounter`].
fn advance(expect: &mut Option<u64>, value: u64, bits: u32) -> Track {
    // A 0-bit counter has mask 0 (`checked_shr(64)` returns `None`); all protocol callers pass
    // `bits` in `8..=56`.
    let mask = u64::MAX
        .checked_shr(u64::BITS.saturating_sub(bits))
        .unwrap_or(0);
    let track = match *expect {
        None => Track::InSequence,
        Some(e) => {
            // wrap: modular, forward distance modulo 2^bits (CMN-031, LNK-051)
            let missing = value.wrapping_sub(e) & mask;
            if missing == 0 {
                Track::InSequence
            } else if missing <= (mask >> 1) {
                Track::Gap(missing)
            } else {
                Track::Discontinuity
            }
        }
    };
    // wrap: modular, next expected frame count modulo 2^bits (CMN-031, LNK-051)
    *expect = Some(value.wrapping_add(1) & mask);
    track
}

/// The context of the procedure of one frame: the configuration, the counts, the output area,
/// and the actions so far (LNK-050…LNK-054). Its operations are for the crate.
pub(crate) struct FrameContext<'a, const V: usize, B: aldis_core::OutputBuffer + ?Sized = [u8]> {
    cfg: &'a FrameReceiverConfig<V>,
    slots: &'a mut [SlotState; V],
    kernel: &'a mut ReceiverKernel,
    writer: OutWriter<'a, B>,
    actions: ReceiverActions,
}

impl<const V: usize, B: aldis_core::OutputBuffer + ?Sized> core::fmt::Debug
    for FrameContext<'_, V, B>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FrameContext")
            .field("used", &self.writer.used())
            .field("capacity", &self.writer.capacity())
            .finish_non_exhaustive()
    }
}

impl<const V: usize, B: aldis_core::OutputBuffer + ?Sized> FrameContext<'_, V, B> {
    /// The configuration.
    #[cfg_attr(
        not(any(feature = "tm", feature = "aos", feature = "uslp")),
        expect(
            dead_code,
            reason = "only the frame protocols with counts and an OCF read the configuration (GEN-009 subsets)"
        )
    )]
    pub(crate) const fn cfg(&self) -> &FrameReceiverConfig<V> {
        self.cfg
    }

    /// Position of the configured VC `vc` in `cfg.vcs` / `slots`.
    fn slot_pos(&self, vc: u8) -> Option<usize> {
        self.cfg
            .vcs
            .iter()
            .position(|entry| entry.is_some_and(|e| e.vc == vc))
    }

    /// The parameters of the configured VC `vc`, if any.
    pub(crate) fn params(&self, vc: u8) -> Option<ReceiverVcParams> {
        self.cfg
            .vcs
            .iter()
            .flatten()
            .find(|entry| entry.vc == vc)
            .map(|entry| entry.params)
    }

    /// Adds an action.
    pub(crate) fn push(&mut self, action: ReceiverOutput) -> Result<()> {
        self.actions.push(action)
    }

    /// Copies `octets` to the next free place of the output area.
    pub(crate) fn put(&mut self, octets: &[u8]) -> Result<OutRange> {
        self.writer.put(octets)
    }

    #[cfg(feature = "aos")]
    /// Copies the first `bits` bits of `octets` (LNK-077): the unused bits of the last octet
    /// are zero.
    pub(crate) fn put_bits(&mut self, octets: &[u8], bits: usize) -> Result<OutRange> {
        self.writer.put_bits(octets, bits)
    }

    /// The effect of a count: a `FrameGap` or `CountDiscontinuity` action (LNK-051). Returns
    /// whether one was raised.
    #[cfg_attr(
        not(any(feature = "tm", feature = "aos", feature = "uslp")),
        expect(
            dead_code,
            reason = "TC has no frame-count tracking here (GEN-009 subsets)"
        )
    )]
    fn emit_track(&mut self, track: Track, scope: ChannelScope) -> Result<bool> {
        match track {
            Track::InSequence => Ok(false),
            Track::Gap(missing) => {
                self.push(ReceiverOutput::FrameGap { scope, missing })?;
                Ok(true)
            }
            Track::Discontinuity => {
                self.push(ReceiverOutput::CountDiscontinuity { scope })?;
                Ok(true)
            }
        }
    }

    /// Counts the MC Frame Count of a frame (LNK-051): a `FrameGap` or `CountDiscontinuity`
    /// of the master channel.
    #[cfg_attr(
        not(feature = "tm"),
        expect(
            dead_code,
            reason = "only TM counts the master channel (GEN-009 subsets)"
        )
    )]
    pub(crate) fn count_mc(&mut self, value: u64, bits: u32) -> Result<()> {
        let track = self.kernel.count_mc(value, bits);
        self.emit_track(track, ChannelScope::MasterChannel)
            .map(|_| ())
    }

    /// Counts the VC Frame Count `value` of the configured VC `vc` for the Expedited Service if
    /// `expedited`, else for the Sequence-Controlled Service (LNK-051). Returns whether it
    /// raised an action. A VC that is not configured has no count.
    #[cfg_attr(
        not(any(feature = "tm", feature = "aos", feature = "uslp")),
        expect(dead_code, reason = "TC has no VC Frame Count here (GEN-009 subsets)")
    )]
    pub(crate) fn count_vc(
        &mut self,
        vc: u8,
        expedited: bool,
        value: u64,
        bits: u32,
    ) -> Result<bool> {
        let pos = self.slot_pos(vc);
        let track = self
            .kernel
            .count_vc(self.slots, pos, expedited, value, bits);
        self.emit_track(track, ChannelScope::VirtualChannel(vc))
    }

    #[cfg(feature = "aos")]
    /// Reports a `CountDiscontinuity` of the VC without a count (LNK-051).
    pub(crate) fn discontinuity(&mut self, vc: u8) -> Result<()> {
        let track = self.kernel.record_track(Track::Discontinuity);
        self.emit_track(track, ChannelScope::VirtualChannel(vc))
            .map(|_| ())
    }

    #[cfg(feature = "aos")]
    /// Records that the Cycle Use Flag of the AOS frame is `flag`, and whether it differs from
    /// the last frame of the VC counted (OI-78). The first frame sets it.
    pub(crate) fn change_cycle_use(&mut self, vc: u8, flag: bool) -> bool {
        let pos = self.slot_pos(vc);
        ReceiverKernel::change_cycle_use(self.slots, pos, flag)
    }

    /// Flags the next data field delivered for the VC with a gap (LNK-051).
    #[cfg_attr(
        not(any(feature = "tm", feature = "aos", feature = "uslp")),
        expect(dead_code, reason = "TC has no VC Frame Count here (GEN-009 subsets)")
    )]
    pub(crate) fn mark_gap(&mut self, vc: u8) {
        let pos = self.slot_pos(vc);
        ReceiverKernel::mark_gap(self.slots, pos);
    }

    /// Whether the data field about to be delivered for the VC carries a gap flag; clears it
    /// (LNK-051).
    #[cfg_attr(
        not(any(feature = "tm", feature = "aos", feature = "uslp")),
        expect(dead_code, reason = "TC has no VC Frame Count here (GEN-009 subsets)")
    )]
    pub(crate) fn take_gap(&mut self, vc: u8) -> bool {
        let pos = self.slot_pos(vc);
        ReceiverKernel::take_gap(self.slots, pos)
    }

    /// Counts an OID frame (LNK-052).
    #[cfg_attr(
        not(any(feature = "tm", feature = "aos", feature = "uslp")),
        expect(dead_code, reason = "TC has no OID frames (GEN-009 subsets)")
    )]
    pub(crate) const fn count_oid(&mut self) {
        self.kernel.status.oid_frames.incr();
    }

    /// Discards the frame: counts it under `reason` and returns `FrameDiscarded` (LNK-050).
    pub(crate) fn discard(
        &mut self,
        reason: DiscardReason,
        vc: Option<u8>,
        map: Option<MapId<4>>,
    ) -> Result<()> {
        self.kernel.record_discard(reason);
        self.push(ReceiverOutput::FrameDiscarded { reason, vc, map })
    }

    /// Delivers the FSH (LNK-053).
    #[cfg_attr(
        not(feature = "tm"),
        expect(
            dead_code,
            reason = "only TM has a Frame Secondary Header here (GEN-009 subsets)"
        )
    )]
    pub(crate) fn deliver_fsh(
        &mut self,
        scope: Option<ChannelScope>,
        octets: Option<&[u8]>,
    ) -> Result<()> {
        if let (Some(scope), Some(octets)) = (scope, octets) {
            let sdu = self.put(octets)?;
            self.push(ReceiverOutput::FshSdu { scope, sdu })?;
        }
        Ok(())
    }

    /// Delivers the Insert Zone (LNK-053, LNK-054); nothing for a channel without one.
    #[cfg(any(feature = "aos", feature = "uslp"))]
    pub(crate) fn deliver_insert(&mut self, octets: &[u8], replay: Option<bool>) -> Result<()> {
        if !octets.is_empty() {
            let sdu = self.put(octets)?;
            self.push(ReceiverOutput::InsertSdu { sdu, replay })?;
        }
        Ok(())
    }

    /// Delivers the OCF (LNK-053, LNK-054).
    #[cfg_attr(
        not(any(feature = "tm", feature = "aos", feature = "uslp")),
        expect(dead_code, reason = "TC has no OCF here (GEN-009 subsets)")
    )]
    pub(crate) fn deliver_ocf(
        &mut self,
        scope: Option<ChannelScope>,
        ocf: Option<Ocf>,
        replay: Option<bool>,
    ) -> Result<()> {
        if let (Some(scope), Some(ocf)) = (scope, ocf) {
            self.push(ReceiverOutput::Ocf { scope, ocf, replay })?;
        }
        Ok(())
    }
}

/// The counter of a discard reason.
const fn discard_counter(status: &mut ReceiverStatus, reason: DiscardReason) -> &mut Counter {
    match reason {
        DiscardReason::UnknownChannel => &mut status.unknown_channel,
        DiscardReason::NotServed => &mut status.not_served,
        DiscardReason::CrcMismatch => &mut status.crc_mismatch,
        DiscardReason::HeaderUncorrectable => &mut status.header_uncorrectable,
        DiscardReason::Security => &mut status.security,
    }
}

/// The first `N` octets of `frame`.
///
/// # Errors
/// `LengthMismatch` (`frame_len`) for a shorter frame: the configuration keeps the frame length
/// above the header, so this is the frame of a caller that did not check its length.
#[cfg_attr(
    not(any(feature = "tm", feature = "tc", feature = "uslp")),
    expect(
        dead_code,
        reason = "AOS reads its FHEC-corrected header from Plain<AosFrame> (GEN-009 subsets)"
    )
)]
pub(crate) fn header<const N: usize>(frame: &[u8]) -> Result<[u8; N]> {
    frame
        .first_chunk::<N>()
        .copied()
        .ok_or(Error::new(ErrorKind::LengthMismatch).with_field(field::FRAME_LEN))
}

/// The frame laid out with its parts, for the slices of the fields (CMN-040).
///
/// # Errors
/// `Malformed` (`frame_data_field`) if the other fields leave no data octet (CMN-041); the
/// frame is then not one the channel's codec accepts.
#[cfg_attr(
    not(any(feature = "tm", feature = "aos", feature = "uslp")),
    expect(dead_code, reason = "TC reads no layout here (GEN-009 subsets)")
)]
pub(crate) fn lay_out(frame: &[u8], spec: LayoutSpec) -> Result<FramedBytes<'_>> {
    let layout = FrameLayout::compute(&spec)
        .map_err(|_| Error::new(ErrorKind::Malformed).with_field(field::FRAME_DATA_FIELD))?;
    FramedBytes::new(frame, layout)
}

/// The frame laid out with its parts and SDLS security lengths (355.0 §4.1; CMN-040, API-070).
///
/// # Errors
/// `InvalidConfig` if `security_header_len` or `security_trailer_len` exceeds [`SecurityLayout`]
/// limits; `Malformed` (`frame_data_field`) if the other fields leave no data octet (CMN-041).
#[cfg_attr(
    not(any(feature = "tm", feature = "aos", feature = "uslp")),
    expect(dead_code, reason = "TC reads no layout here (GEN-009 subsets)")
)]
pub(crate) fn lay_out_with_security(
    frame: &[u8],
    mut spec: LayoutSpec,
    security_header_len: usize,
    security_trailer_len: usize,
) -> Result<FramedBytes<'_>> {
    SecurityLayout::new(security_header_len, security_trailer_len).and_then(|security| {
        spec.security = security;
        lay_out(frame, spec)
    })
}

/// The layout of a frame of `frame_len` octets with the given fields and no SDLS.
#[cfg_attr(
    not(any(feature = "tm", feature = "aos", feature = "uslp")),
    expect(dead_code, reason = "TC reads no layout here (GEN-009 subsets)")
)]
pub(crate) const fn spec(
    frame_len: usize,
    primary_header_len: usize,
    insert_or_fsh_len: usize,
    ocf: bool,
    fecf: bool,
) -> LayoutSpec {
    LayoutSpec {
        frame_len,
        primary_header_len,
        secondary_len: insert_or_fsh_len,
        security: SecurityLayout::NONE,
        ocf,
        fecf,
    }
}

/// The OCF in the octets of a frame's OCF part, `None` if the frame has none.
#[cfg_attr(
    not(any(feature = "tm", feature = "aos", feature = "uslp")),
    expect(dead_code, reason = "TC has no OCF here (GEN-009 subsets)")
)]
pub(crate) fn ocf_of(part: &[u8]) -> Option<Ocf> {
    part.first_chunk::<4>().map(|&octets| Ocf::decode(octets))
}

/// The `FrameReceiver` of one master channel (LNK-050…LNK-054).
///
/// `V` is the capacity for VC entries (GEN-011).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameReceiver<const V: usize> {
    config: FrameReceiverConfig<V>,
    slots: [SlotState; V],
    kernel: ReceiverKernel,
}

impl<const V: usize> FrameReceiver<V> {
    /// A receiver that has seen no frame: the first count of each channel sets its expectation
    /// (LNK-051).
    #[must_use]
    pub const fn new(config: FrameReceiverConfig<V>) -> Self {
        Self {
            config,
            slots: [SlotState::EMPTY; V],
            kernel: ReceiverKernel::new(),
        }
    }

    /// The configuration in force.
    ///
    /// Requirements: LNK-050…LNK-054, LNK-002, LNK-003; docs/04-engines.md §3.1.
    #[must_use]
    pub const fn config(&self) -> &FrameReceiverConfig<V> {
        &self.config
    }

    /// The status snapshot: counters (API-056, LNK-002).
    #[must_use]
    pub const fn status(&self) -> &ReceiverStatus {
        &self.kernel.status
    }

    /// The configured VCs, in the order of the configuration: the VCs a `LossFlag` applies to
    /// (LNK-053).
    pub fn vcs(&self) -> impl Iterator<Item = u8> {
        self.config.vcs().map(VcEntry::vc)
    }

    /// Runs one input (API-057). The receiver has no timer (API-053).
    ///
    /// An input that fails leaves the receiver as it was, except for the `refused` counter, and
    /// writes no action (API-058).
    ///
    /// # Errors
    /// - `Frame`: `InvalidField` (`link_protocol`) if the frame's protocol differs from the
    ///   channel's; `LengthMismatch` (`frame_len`) for a frame of another length than the
    ///   channel's (above the maximum, or below the shortest frame, or not the length its
    ///   header gives, where frames vary in length); `BufferTooSmall` if `out` is shorter than
    ///   the frame length (LNK-075); `Malformed` (`frame_data_field`, `bitstream_data_pointer`)
    ///   for a frame whose fields leave no data field or point beyond it; `InvalidField`
    ///   (`bitstream_data_pointer`) for a pointer at the last bit of the zone; `ReservedValue`
    ///   (`protocol_control_command_flag`) for a USLP frame with Bypass 0 and Protocol Control
    ///   Command 1 (732.1 Table 4-1); `InvalidField` (`ocf_flag`, `fsh_flag`) or
    ///   `LengthMismatch` (`fsh_len`) for a TM frame whose OCF or Secondary Header differs from
    ///   the configuration of its VC (132.0 §4.1.2.4.3, §4.1.2.7.2.3).
    /// - `RawFrame`: `InvalidConfig` (`raw_frames`) while the option is off; `LengthMismatch`
    ///   (`frame_len`) for another length than the channel's; `InvalidField` (`vcf_count_len`)
    ///   for a USLP frame whose VCF Count Length is not 0; `BufferTooSmall`.
    /// - `Reconfigure`: `InvalidConfig` (`link_protocol`) if the protocol differs (LNK-003).
    pub fn step(
        &mut self,
        input: ReceiverInput<'_, V>,
        out: &mut (impl aldis_core::OutputBuffer + ?Sized),
    ) -> Result<ReceiverActions> {
        let result = self.run(input, out.as_target());
        if result.is_err() {
            self.kernel.status.refused.incr();
        }
        result
    }

    fn run<B: aldis_core::OutputBuffer + ?Sized>(
        &mut self,
        input: ReceiverInput<'_, V>,
        out: &mut B,
    ) -> Result<ReceiverActions> {
        match input {
            ReceiverInput::Frame(frame) => self.frame(&frame, out),
            ReceiverInput::RawFrame(octets) => self.raw_frame(octets, out),
            ReceiverInput::CallerDiscard(reason) => {
                let reason = DiscardReason::from(reason);
                self.kernel.record_discard(reason);
                Ok(ReceiverActions::one(ReceiverOutput::FrameDiscarded {
                    reason,
                    vc: None,
                    map: None,
                }))
            }
            ReceiverInput::FrameLoss => {
                self.kernel.status.frame_loss.incr();
                Ok(ReceiverActions::one(ReceiverOutput::LossFlag))
            }
            ReceiverInput::Reconfigure(config) => {
                self.config
                    .channel
                    .link_protocol()
                    .check_same(config.channel.link_protocol())?;
                self.slots = [SlotState::EMPTY; V];
                self.config = config;
                self.kernel.mc = None;
                Ok(Actions::new())
            }
        }
    }

    /// The frame length is checked before the frame is read (API-058).
    fn check_frame_len(&self, octets: &[u8]) -> Result<()> {
        let config = &self.config;
        config.channel.refuse_unserved(octets)?;
        let len = octets.len();
        let ok = if config.channel.variable_length() {
            len <= config.frame_len() && config.channel.fits(len, None)
        } else {
            len == config.frame_len()
        };
        if !ok {
            return Err(Error::new(ErrorKind::LengthMismatch).with_field(field::FRAME_LEN));
        }
        Ok(())
    }

    fn frame<B: aldis_core::OutputBuffer + ?Sized>(
        &mut self,
        frame: &PlainFrame<'_>,
        out: &mut B,
    ) -> Result<ReceiverActions> {
        self.config
            .channel
            .link_protocol()
            .check_frame(frame.link_protocol())?;
        self.check_frame_len(frame.octets())?;
        let needed = self.config.area_len();
        if out.capacity() < needed {
            return Err(Error::buffer_too_small(needed));
        }
        let channel = self.config.channel;
        let mut cx = FrameContext {
            cfg: &self.config,
            slots: &mut self.slots,
            kernel: &mut self.kernel,
            writer: OutWriter::new(out),
            actions: Actions::new(),
        };
        channel.receive(&mut cx, frame)?;
        let actions = cx.actions;
        self.kernel.status.frames_in.incr();
        Ok(actions)
    }

    /// LNK-079: the Insert Zone of a frame the caller rejected, at its fixed offset.
    fn raw_frame<B: aldis_core::OutputBuffer + ?Sized>(
        &mut self,
        octets: &[u8],
        out: &mut B,
    ) -> Result<ReceiverActions> {
        if !self.config.raw_frames {
            return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::RAW_FRAMES));
        }
        self.check_frame_len(octets)?;
        let len = self.config.channel.insert_zone_len();
        let start = self.config.channel.raw_insert_zone_offset(octets)?;
        let range = write_raw_insert(octets, start, len, self.config.area_len(), out)?;
        self.kernel.status.raw_frames_in.incr();
        Ok(ReceiverActions::one(ReceiverOutput::InsertSdu {
            sdu: range,
            replay: None,
        }))
    }
}

impl<const V: usize> StateIntegrity for FrameReceiver<V> {
    fn state_digest(&self) -> StateDigest {
        let mut h = self.kernel.hash_prefix(self.config.raw_frames);
        for (entry, slot) in self.config.vcs.iter().zip(self.slots.iter()) {
            ReceiverKernel::hash_slot(&mut h, entry.is_some(), slot);
        }
        self.kernel.finish_digest(h)
    }
}

#[cfg(all(test, feature = "tm", feature = "tc"))]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::{
        FrameContext, FrameReceiver, FrameReceiverConfig, ReceiverChannel, ReceiverStatus, Track,
        VcEntry, advance, header, lay_out, ocf_of, spec,
    };
    use crate::receiver::{TcChannel, TcVc};
    use aldis_core::ErrorKind;
    use aldis_core::counter::{Continuity, ModCounter};
    use aldis_core::ids::VcId;

    #[test]
    fn counts_classify_as_the_core_counter_does() {
        // req: LNK-051, CMN-031
        for prev in 0..=255_u64 {
            for next in 0..=255_u64 {
                let mut expect = Some((prev + 1) & 0xFF);
                let want = match ModCounter::new(8, prev).unwrap().classify(next).unwrap() {
                    Continuity::InSequence => Track::InSequence,
                    Continuity::Gap { missing } => Track::Gap(missing),
                    Continuity::Repeat | Continuity::Backwards => Track::Discontinuity,
                };
                assert_eq!(advance(&mut expect, next, 8), want);
                assert_eq!(expect, Some((next + 1) & 0xFF));
            }
        }
        let mut first = None;
        assert_eq!(advance(&mut first, 9, 56), Track::InSequence);
        assert_eq!(first, Some(10));
    }

    #[test]
    fn the_helpers_refuse_what_the_configuration_keeps_out() {
        // req: GEN-020, RS-020
        assert_eq!(
            header::<7>(&[0; 6]).unwrap_err().kind(),
            ErrorKind::LengthMismatch
        );
        assert_eq!(header::<2>(&[1, 2, 3]), Ok([1, 2]));
        assert!(ocf_of(&[]).is_none() && ocf_of(&[0; 4]).is_some());
        let e = lay_out(&[0; 8], spec(8, 6, 2, true, true)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Malformed);
        assert!(lay_out(&[0; 8], spec(7, 6, 0, false, false)).is_err());
        assert_eq!(
            super::lay_out_with_security(&[0; 8], spec(8, 6, 0, false, false), 65, 0)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidConfig
        );
    }

    #[test]
    fn a_vc_that_is_not_configured_has_no_count_and_no_flag() {
        // req: LNK-051
        struct Sink(usize);
        impl core::fmt::Write for Sink {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                self.0 = self.0.saturating_add(s.len());
                Ok(())
            }
        }
        let config = FrameReceiverConfig::<2>::new(
            ReceiverChannel::Tc(TcChannel::new(
                aldis_tc::PhysicalChannelConfig::new(16, false).unwrap(),
            )),
            &[VcEntry::tc(VcId::<6>::new(1).unwrap(), TcVc::SERVED)],
        )
        .unwrap();
        let mut rx = FrameReceiver::<2>::new(config);
        let mut out = [0u8; 4];
        let mut cx = FrameContext {
            cfg: &rx.config,
            slots: &mut rx.slots,
            kernel: &mut rx.kernel,
            writer: super::OutWriter::new(out.as_mut_slice()),
            actions: super::Actions::new(),
        };
        let other = 2;
        let mut sink = Sink(0);
        assert!(core::fmt::Write::write_fmt(&mut sink, format_args!("{cx:?}")).is_ok());
        assert!(sink.0 > 0);
        assert_eq!(cx.count_vc(other, false, 5, 8), Ok(false));
        #[cfg(feature = "aos")]
        assert!(!cx.change_cycle_use(other, true));
        cx.mark_gap(other);
        assert!(!cx.take_gap(other));
        assert_eq!(
            cx.put(&[0; 5]).unwrap_err().kind(),
            ErrorKind::BufferTooSmall
        );
        assert_eq!(ReceiverStatus::default().frames_in.get(), 0);
    }
}
