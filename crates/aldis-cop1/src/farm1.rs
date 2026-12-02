//! FARM-1 engine (CCSDS 232.1-B-2 §6; COP-002, COP-006, COP-030…COP-036).
//!
//! [`Farm1`] is plain data: the State, the Retransmit Flag, V(R), the FARM-B Counter,
//! (the Lockout and Wait Flags are derived from the State, OI-64) and the physical-layer flags of the CLCW (232.1 §6.1). [`Farm1::step`] is
//! the pure function of API-057: from the state, one [`Farm1Input`], and `now` it returns the
//! next state and the [`Farm1Actions`] of the cell of Table 6-1 ([`FARM1_TABLE`]), in the order
//! the cell lists them. The transition reads the table with an exhaustive `match` and no
//! wildcard arm (COP-003, RS-021); an error leaves the state unchanged (API-058).
//!
//! # Events and inputs
//!
//! | Event | Input |
//! |---|---|
//! | E1, E2 | [`Farm1Input::Frame`] with a Type-AD frame, N(S) = V(R); `buffer_available` selects E1 or E2 (COP-033) |
//! | E3, E4, E5 | [`Farm1Input::Frame`] with a Type-AD frame, N(S) in the positive window, the negative window, or the lockout area (COP-030) |
//! | E6 | [`Farm1Input::Frame`] with a Type-BD frame |
//! | E7, E8 | [`Farm1Input::Frame`] with a Type-BC frame carrying Unlock or Set V(R) (COP-036) |
//! | E9 | [`Farm1Input::InvalidFrame`], and a Type-BC frame that carries neither command (COP-031) |
//! | E10 | [`Farm1Input::BufferReleased`] (COP-033) |
//! | E11 | the query [`Farm1::clcw`], not an input (COP-035) |
//!
//! [`Farm1Input::SetPhysicalFlags`] sets the No RF Available and No Bit Lock Flags of the CLCW,
//! which are not part of COP-1 (232.0 §4.2.1.8) and take no cell.
//! A frame comes from the codec as a `Plain<Checked<_>>` frame: [`Farm1Input::from_tc`] for TC
//! and, with the feature `uslp`, `Farm1Input::from_uslp` for USLP (COP-031, COP-037, USLP-014,
//! API-016, RS-023).
//!
//! # Delivery and the output area
//!
//! The engine holds no delivery buffer (COP-033, OI-56). An accepted FDU (E1, E6) is written
//! to the caller's output area from offset 0, and the [`Farm1Output::Deliver`] action holds its
//! [`OutRange`] (API-061). A [`Farm1::step`] that delivers needs an area as long as the data
//! field of the frame, at most the Maximum Transfer Frame Length of the channel (API-062);
//! every other input writes nothing.
//!
//! # Action bound
//!
//! One input produces at most [`FARM1_MAX_ACTIONS`] actions, derived from [`FARM1_TABLE`] at
//! compile time (COP-006): for each cell the number of its Discard and Accept tokens, which are
//! returned as actions, plus the `Unlocked` and `StateChanged` notifications any cell may add;
//! the longest cell sets the bound. Its value is 3, reached by a cell with one
//! such token (S1 with E1 or E2); no cell actually pushes more than 2.

use aldis_core::ids::FrameSeqNum;
use aldis_core::integrity::{StateDigest, StateHasher, StateIntegrity};
use aldis_core::time::Instant;
use aldis_core::{Checked, Error, ErrorKind, Plain, Result, field};
use aldis_tc::{
    Clcw, ClcwStatus, ControlCommand, CopInEffect, FarmBCounter, FrameType, SegmentHeader, TcFrame,
    TcVcId,
};
#[cfg(feature = "uslp")]
use aldis_uslp::{FrameKind, TfdfHeader, TfdzRule, Upid, UslpFrame};

use crate::farm1_table::{
    EVENT_COUNT, FARM1_TABLE, Farm1Action, Farm1Cell, Farm1Event, Farm1State, STATE_COUNT,
};
use aldis_core::engine::{Actions, OutRange};

/// The most actions one [`Farm1::step`] can produce, derived from the action lists of Table 6-1
/// (232.1 §6.3.3; COP-006, API-057).
pub const FARM1_MAX_ACTIONS: usize = longest_cell();

/// The actions of one FARM-1 input (API-057, RS-022).
pub type Farm1Actions = Actions<Farm1Output, FARM1_MAX_ACTIONS>;

/// The most actions any cell of Table 6-1 can push, computed at compile time (COP-006): the
/// Discard and Accept tokens of its action list, which `run` returns as actions, plus the
/// `Unlocked` and `StateChanged` notifications that any cell may add. The other tokens change
/// state and return nothing.
#[expect(
    clippy::indexing_slicing,
    reason = "evaluated at compile time only: both indices stay below the table dimensions, \
              and an out-of-range index would fail the build, not run"
)]
const fn longest_cell() -> usize {
    let mut longest = 0;
    let mut state = 0;
    // bound: STATE_COUNT passes, `state` grows by one per pass
    while state < STATE_COUNT {
        let mut event = 0;
        // bound: EVENT_COUNT passes, `event` grows by one per pass
        while event < EVENT_COUNT {
            let actions = FARM1_TABLE[state][event].actions;
            // Every cell can also push `Unlocked` and `StateChanged` (see `run`).
            let mut pushes: usize = 2;
            let mut i: usize = 0;
            // bound: `actions.len()` passes, `i` grows by one per pass
            while i < actions.len() {
                if matches!(actions[i], Farm1Action::Discard | Farm1Action::DeliverFdu) {
                    pushes = pushes.saturating_add(1);
                }
                i = i.saturating_add(1);
            }
            if pushes > longest {
                longest = pushes;
            }
            event = event.saturating_add(1);
        }
        state = state.saturating_add(1);
    }
    longest
}

/// The cell of Table 6-1 for `state` and `event` (232.1 §6.3.3; COP-002, COP-003, RS-021).
///
/// The irrefutable array patterns bind one name per state and per event, so that the lookup
/// is an exhaustive `match` with no wildcard arm and no indexing.
const fn cell(state: Farm1State, event: Farm1Event) -> &'static Farm1Cell {
    let [open, wait, lockout] = &FARM1_TABLE;
    let row = match state {
        Farm1State::Open => open,
        Farm1State::Wait => wait,
        Farm1State::Lockout => lockout,
    };
    let [e1, e2, e3, e4, e5, e6, e7, e8, e9, e10, e11] = row;
    match event {
        Farm1Event::E1 => e1,
        Farm1Event::E2 => e2,
        Farm1Event::E3 => e3,
        Farm1Event::E4 => e4,
        Farm1Event::E5 => e5,
        Farm1Event::E6 => e6,
        Farm1Event::E7 => e7,
        Farm1Event::E8 => e8,
        Farm1Event::E9 => e9,
        Farm1Event::E10 => e10,
        Farm1Event::E11 => e11,
    }
}

/// The widest NW Table 7-2 allows (232.1 §7.3, Table 7-2).
const MAX_NW: u16 = 127;

/// `InvalidConfig` naming the window `parameter` (API-040).
const fn bad_window(parameter: aldis_core::FieldId) -> Error {
    Error::new(ErrorKind::InvalidConfig).with_field(parameter)
}

/// The FARM Sliding Window: its positive part PW and negative part NW (232.1 §6.1.8, §7.3
/// Table 7-2; COP-030, API-040, RS-020).
///
/// The constructors check the relations of §6.1.8.3 once, so a window never holds a PW and NW
/// that overlap or exceed the sequence space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Farm1Window {
    pw: u16,
    nw: u16,
}

impl Farm1Window {
    /// The window of COP-1 operated with Type-AD frame retransmission allowed: W is even with
    /// 2 ≤ W ≤ 254, and PW = NW = W/2 (232.1 §6.1.8.2, §6.1.8.3.1; COP-030).
    ///
    /// # Errors
    /// `InvalidConfig` naming `farm_sliding_window_w` for a W outside 2..=254 or odd
    /// (API-040).
    pub const fn retransmission_allowed(w: u16) -> Result<Self> {
        if !matches!(w, 2..=254) || w & 1 == 1 {
            return Err(bad_window(field::FARM_SLIDING_WINDOW_W));
        }
        let half = w / 2;
        Ok(Self { pw: half, nw: half })
    }

    /// The window of COP-1 operated with Type-AD frame retransmission not allowed
    /// (`Transmission_Limit` = 1): 1 ≤ PW ≤ W ≤ 256, NW = W − PW, and PW > NW is permitted
    /// (232.1 §6.1.8.2, §6.1.8.3.2, Table 7-2; COP-030).
    ///
    /// # Errors
    /// `InvalidConfig` naming `farm_sliding_window_w` for a W outside 1..=256,
    /// `farm_positive_window_pw` for a PW outside 1..=W, and `farm_negative_window_nw` when
    /// W − PW exceeds 127, the largest NW of Table 7-2 (API-040).
    pub const fn retransmission_not_allowed(w: u16, pw: u16) -> Result<Self> {
        if !matches!(w, 1..=256) {
            return Err(bad_window(field::FARM_SLIDING_WINDOW_W));
        }
        if pw < 1 || pw > w {
            return Err(bad_window(field::FARM_POSITIVE_WINDOW_PW));
        }
        let nw = w.saturating_sub(pw);
        if nw > MAX_NW {
            return Err(bad_window(field::FARM_NEGATIVE_WINDOW_NW));
        }
        Ok(Self { pw, nw })
    }

    /// The Sliding Window Width W = PW + NW (232.1 §6.1.8.2; COP-030).
    #[must_use]
    pub const fn width(self) -> u16 {
        self.pw.saturating_add(self.nw)
    }

    /// The Positive Window Width PW (232.1 §6.1.8.3; COP-030).
    #[must_use]
    pub const fn positive(self) -> u16 {
        self.pw
    }

    /// The Negative Window Width NW (232.1 §6.1.8.3; COP-030).
    #[must_use]
    pub const fn negative(self) -> u16 {
        self.nw
    }
}

/// The managed parameters of one FARM-1 instance, one per Virtual Channel (232.1 §7.3; COP-035,
/// API-041).
///
/// The CLCW reporting period of Table 7-2 belongs to the caller, which decides when to ask for
/// the [`Farm1::clcw`] (E11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Farm1Config {
    /// The Virtual Channel Identification the CLCW reports (232.0 §4.2.1.6).
    pub vc_id: TcVcId,
    /// The Status Field the CLCW carries, passed through unchanged (232.0 §4.2.1.4).
    pub status: ClcwStatus,
    /// The FARM Sliding Window (232.1 §6.1.8).
    pub window: Farm1Window,
}

/// The kind of FDU a [`Farm1Output::Deliver`] action carries (232.1 §6.2.2; COP-030, COP-033).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FduKind {
    /// The FDU of an accepted Type-AD frame, E1 (Sequence-Controlled Service).
    Ad,
    /// The FDU of an accepted Type-BD frame, E6 (Expedited Service).
    Bd,
}

/// A frame the Lower Procedures passed with the Frame Validation Checks (232.1 §6.3.2.1;
/// TC-021, USLP-014, COP-031), reduced to what FARM-1 reads (COP-002).
///
/// This type is opaque: it can only be built from a [`Plain`]`<`[`Checked`]`<_>>` frame via
/// [`Farm1Frame::from_tc`] or (with feature `uslp`) `Farm1Frame::from_uslp`, so an unchecked
/// or SDLS-unverified frame cannot reach FARM-1 (RS-020, RS-023, TC-023, USLP-014).
///
/// ```compile_fail
/// use aldis_cop1::Farm1Frame;
/// use aldis_core::ids::FrameSeqNum;
/// // Direct construction without a checked plain frame is forbidden:
/// let _ = Farm1Frame::Ad { sequence_number: FrameSeqNum::new(0), data: &[1, 2] };
/// ```
///
/// ```compile_fail
/// use aldis_cop1::Farm1Frame;
/// use aldis_tc::TcFrame;
/// // Passing an unchecked `TcFrame` does not compile:
/// fn bad(frame: &TcFrame<'_>) {
///     let _ = Farm1Frame::from_tc(frame);
/// }
/// ```
///
/// ```compile_fail
/// use aldis_cop1::Farm1Frame;
/// use aldis_core::Checked;
/// use aldis_tc::TcFrame;
/// // Passing a `Checked<TcFrame>` without `Plain` does not compile:
/// fn bad(frame: &Checked<TcFrame<'_>>) {
///     let _ = Farm1Frame::from_tc(frame);
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Farm1Frame<'a>(pub(crate) FrameBody<'a>);

/// The frame fields FARM-1 reads, hidden inside [`Farm1Frame`] so only checked constructors can
/// build one (RS-020).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FrameBody<'a> {
    /// A valid Type-AD frame with Frame Sequence Number N(S) and its Frame Data Unit.
    Ad {
        /// N(S) (232.0 §4.1.2.8).
        sequence_number: FrameSeqNum,
        /// Segment Header of a TC frame on a VC that uses one (232.0 §4.1.3.2.2); `None` when
        /// absent or for USLP (whose `data` already begins with the TFDF Header).
        segment_header: Option<SegmentHeader>,
        /// The user data (TC) or TFDF (USLP), delivered when the frame is accepted.
        data: &'a [u8],
    },
    /// A valid Type-BD frame with its Frame Data Unit.
    Bd {
        /// Segment Header of a TC frame on a VC that uses one (232.0 §4.1.3.2.2); `None` when
        /// absent or for USLP.
        segment_header: Option<SegmentHeader>,
        /// The user data (TC) or TFDF (USLP), delivered when the frame is accepted.
        data: &'a [u8],
    },
    /// A valid Type-BC frame: the Control Command, or `None` when the data field is neither
    /// Unlock nor Set V(R), which is event E9 (232.1 §6.3.2.1; COP-031).
    Bc {
        /// The Control Command of the data field (232.0 §4.1.3.3).
        command: Option<ControlCommand>,
    },
}

impl<'a> Farm1Frame<'a> {
    /// The frame kind (`Ad`, `Bd`, or `Bc`; 232.0 §4.1.2.3; COP-031).
    #[must_use]
    pub const fn kind(&self) -> FrameType {
        match self.0 {
            FrameBody::Ad { .. } => FrameType::Ad,
            FrameBody::Bd { .. } => FrameType::Bd,
            FrameBody::Bc { .. } => FrameType::Bc,
        }
    }

    /// The Frame Sequence Number N(S) of a Type-AD frame, or `None` for Type-BD and Type-BC
    /// (232.0 §4.1.2.8; COP-031).
    #[must_use]
    pub const fn sequence_number(&self) -> Option<FrameSeqNum> {
        match self.0 {
            FrameBody::Ad {
                sequence_number, ..
            } => Some(sequence_number),
            FrameBody::Bd { .. } | FrameBody::Bc { .. } => None,
        }
    }

    /// The TC Segment Header of a Type-AD or Type-BD frame on a Virtual Channel with Segment
    /// Headers enabled, or `None` when absent, for Type-BC, or for USLP (232.0 §4.1.3.2.2;
    /// COP-031).
    #[must_use]
    pub const fn segment_header(&self) -> Option<SegmentHeader> {
        match self.0 {
            FrameBody::Ad { segment_header, .. } | FrameBody::Bd { segment_header, .. } => {
                segment_header
            }
            FrameBody::Bc { .. } => None,
        }
    }

    /// The Frame Data Unit octets after any TC Segment Header of a Type-AD or Type-BD frame, or
    /// `None` for Type-BC (COP-031).
    #[must_use]
    pub const fn data(&self) -> Option<&'a [u8]> {
        match self.0 {
            FrameBody::Ad { data, .. } | FrameBody::Bd { data, .. } => Some(data),
            FrameBody::Bc { .. } => None,
        }
    }

    /// The Control Command of a Type-BC frame, or `None` for Type-AD, Type-BD, or an
    /// unrecognised Type-BC command (232.0 §4.1.3.3; COP-031).
    #[must_use]
    pub const fn control_command(&self) -> Option<ControlCommand> {
        match self.0 {
            FrameBody::Bc { command } => command,
            FrameBody::Ad { .. } | FrameBody::Bd { .. } => None,
        }
    }

    /// The frame FARM-1 reads from a checked, SDLS-verified TC frame (232.0 §4.1.2.3; COP-031,
    /// API-016, RS-023).
    ///
    /// It takes a [`Plain`]`<`[`Checked`]`<TcFrame>>`, so that TC-023 (every frame is checked
    /// before any FARM-1 processing) and SDLS verification (API-074) cannot be skipped by passing
    /// an unchecked or unverified frame.
    ///
    /// A Type-BC frame whose Control Command the decoder did not recognise, which only lenient
    /// decoding passes, has `control_command() == None`.
    #[must_use]
    pub const fn from_tc(plain: &Plain<Checked<TcFrame<'a>>>) -> Self {
        let frame = plain.as_frame().as_frame();
        Self(match frame.frame_type() {
            FrameType::Ad => FrameBody::Ad {
                sequence_number: frame.sequence_number(),
                segment_header: frame.segment_header(),
                data: frame.data_field(),
            },
            FrameType::Bd => FrameBody::Bd {
                segment_header: frame.segment_header(),
                data: frame.data_field(),
            },
            FrameType::Bc => FrameBody::Bc {
                command: frame.control_command(),
            },
        })
    }

    /// The frame FARM-1 reads from a checked, SDLS-verified USLP frame (732.1 §4.1.2.8 Table 4-1,
    /// §4.2.7.4 notes 2 and 3; 232.0 §4.1.2.8, §4.1.3.3; COP-031, USLP-013, USLP-014, API-016,
    /// RS-023).
    ///
    /// It takes a [`Plain`]`<`[`Checked`]`<UslpFrame>>`, so that the USLP Frame Validation Checks
    /// (USLP-014) and SDLS verification (API-074) cannot be skipped by passing an unchecked or
    /// unverified frame. The frame kind decides the variant:
    ///
    /// - Sequence-Controlled (Bypass/Sequence Control Flag 0) is Type-AD: N(S) is the VCF Count,
    ///   which must be one octet long (OI-101), and the data is the TFDF (the TFDF Header and
    ///   the TFDZ), the unit a `MapReassembler` reads on USLP (LNK-070).
    /// - Expedited (flags `1` and `0`) is Type-BD with the TFDF.
    /// - Protocol Control (flags `1` and `1`) is Type-BC. The TFDZ must be exactly one COP-1
    ///   Control Command under the UPID "COP-1 Control Commands" and the rule `111`, no
    ///   segmentation, read by [`ControlCommand::parse`] (OI-100 (a)); any other TFDZ, another
    ///   UPID or rule, or two commands is refused with [`ReservedValue`](ErrorKind::ReservedValue)
    ///   (`control_command`), matching strict TC decoding so the caller rejects the frame and
    ///   gives FARM-1 [`Farm1Input::InvalidFrame`] (E9, 232.1 §6.3.2.1; COP-031).
    ///
    /// ```compile_fail
    /// use aldis_cop1::Farm1Frame;
    /// use aldis_uslp::UslpFrame;
    /// // Passing an unchecked `UslpFrame` does not compile:
    /// fn bad(frame: &UslpFrame<'_>) {
    ///     let _ = Farm1Frame::from_uslp(frame);
    /// }
    /// ```
    ///
    /// ```compile_fail
    /// use aldis_cop1::Farm1Frame;
    /// use aldis_core::Checked;
    /// use aldis_uslp::UslpFrame;
    /// // Passing a `Checked<UslpFrame>` without `Plain` does not compile:
    /// fn bad(frame: &Checked<UslpFrame<'_>>) {
    ///     let _ = Farm1Frame::from_uslp(frame);
    /// }
    /// ```
    ///
    /// # Errors
    /// - [`InvalidField`](ErrorKind::InvalidField), naming `end_of_frame_primary_header_flag`,
    ///   for a truncated frame, which has no VCF Count and no Frame Sequence Number (USLP-002).
    /// - [`InvalidField`](ErrorKind::InvalidField), naming `vcf_count_len`, for a
    ///   Sequence-Controlled frame whose VCF Count is not one octet long, so that no count of
    ///   another length, absent or over 255, is turned into an N(S) (OI-101).
    /// - [`ReservedValue`](ErrorKind::ReservedValue), naming `control_command`, for a Type-BC
    ///   frame whose TFDF is not exactly one COP-1 Control Command under UPID "COP-1 Control
    ///   Commands" and rule `111` (OI-100 (a); USLP-013, COP-031).
    /// - [`InternalError`](ErrorKind::InternalError) if the frame's layout does not lie in its
    ///   octets, which the codec rules out.
    #[cfg(feature = "uslp")]
    pub fn from_uslp(plain: &Plain<Checked<UslpFrame<'a>>>) -> Result<Self> {
        let frame = plain.as_frame().as_frame();
        let full = frame.full().ok_or_else(|| {
            Error::new(ErrorKind::InvalidField).with_field(field::END_OF_FRAME_PRIMARY_HEADER_FLAG)
        })?;
        // The TFDF Header and the TFDZ: the data field of the frame (732.1 §4.1.4).
        let tfdf = full
            .octets()
            .get(full.layout().data())
            .ok_or(Error::new(ErrorKind::InternalError))?;
        match full.kind() {
            FrameKind::SequenceControlled => {
                // N(S) is the 8-bit Frame Sequence Number of 232.0 §4.1.2.8, which goes in the
                // VCF Count (732.1 §4.2.7.4 note 3); the clauses do not say how a count of
                // another length maps to it, so only a one-octet count is read (OI-101, OI-66).
                let count = full.vcf_count();
                let n_s = (count.len().octets() == 1)
                    .then(|| u8::try_from(count.value()).ok())
                    .flatten()
                    .ok_or(Error::new(ErrorKind::InvalidField).with_field(field::VCF_COUNT_LEN))?;
                Ok(Self(FrameBody::Ad {
                    sequence_number: FrameSeqNum::new(n_s),
                    segment_header: None,
                    data: tfdf,
                }))
            }
            FrameKind::Expedited => Ok(Self(FrameBody::Bd {
                segment_header: None,
                data: tfdf,
            })),
            FrameKind::ProtocolControl => {
                let command = uslp_control_command(full.tfdf_header(), full.tfdz()).ok_or(
                    Error::new(ErrorKind::ReservedValue).with_field(field::CONTROL_COMMAND),
                )?;
                Ok(Self(FrameBody::Bc {
                    command: Some(command),
                }))
            }
        }
    }
}

/// The Control Command of a USLP Type-BC frame: the TFDZ is exactly one COP-1 Control Command
/// under the UPID of that name and the rule `111`, no segmentation (232.0 §4.1.3.3; 732.1
/// §4.1.4.2.2.2.8 d; OI-100 (a); USLP-013, COP-031); `None` for any other content.
#[cfg(feature = "uslp")]
fn uslp_control_command(header: TfdfHeader, tfdz: &[u8]) -> Option<ControlCommand> {
    if header.upid == Upid::Cop1ControlCommands && header.rule == TfdzRule::NoSegmentation {
        ControlCommand::parse(tfdz)
    } else {
        None
    }
}

/// A checked, SDLS-verified frame paired with its Virtual Channel Identifier and delivery buffer
/// status, carried inside [`Farm1Input::Frame`] (COP-031, COP-033, COP-037, RS-023).
///
/// Its fields are private so a frame input can only be built from a [`Plain`]`<`[`Checked`]`<_>>`
/// frame via [`Farm1Input::from_tc`] or (with feature `uslp`) `Farm1Input::from_uslp` (RS-020).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckedFarm1Frame<'a> {
    pub(crate) vc_id: TcVcId,
    pub(crate) frame: Farm1Frame<'a>,
    pub(crate) buffer_available: bool,
}

impl<'a> CheckedFarm1Frame<'a> {
    /// The Virtual Channel Identifier taken from the checked frame (COP-037).
    #[must_use]
    pub const fn vc_id(&self) -> TcVcId {
        self.vc_id
    }

    /// The checked frame FARM-1 will process (COP-031).
    #[must_use]
    pub const fn frame(&self) -> Farm1Frame<'a> {
        self.frame
    }

    /// Whether the caller has a buffer for the FDU of an accepted Type-AD frame (COP-033).
    #[must_use]
    pub const fn buffer_available(&self) -> bool {
        self.buffer_available
    }
}

/// One input of FARM-1 (API-057; COP-033, COP-035).
///
/// A frame input can only be built from a [`Plain`]`<`[`Checked`]`<_>>` frame via
/// [`Farm1Input::from_tc`] or (with feature `uslp`) `Farm1Input::from_uslp`, so unchecked frames,
/// SDLS-unverified frames, and hand-supplied VCIDs cannot reach FARM-1 (RS-020, RS-023, TC-023,
/// USLP-014, COP-037).
///
/// ```compile_fail
/// use aldis_cop1::{Farm1Frame, Farm1Input};
/// use aldis_tc::TcVcId;
/// // Direct construction of `Farm1Input::Frame` with raw fields does not compile:
/// fn bad(frame: Farm1Frame<'_>) {
///     let _ = Farm1Input::Frame {
///         vc_id: TcVcId::new(1).unwrap(),
///         frame,
///         buffer_available: true,
///     };
/// }
/// ```
///
/// ```compile_fail
/// use aldis_cop1::{CheckedFarm1Frame, Farm1Frame, Farm1Input};
/// use aldis_tc::TcVcId;
/// // `CheckedFarm1Frame` has private fields and cannot be constructed outside `aldis-cop1`:
/// fn bad(frame: Farm1Frame<'_>) {
///     let _ = Farm1Input::Frame(CheckedFarm1Frame {
///         vc_id: TcVcId::new(1).unwrap(),
///         frame,
///         buffer_available: true,
///     });
/// }
/// ```
///
/// ```compile_fail
/// use aldis_cop1::Farm1Input;
/// use aldis_tc::TcFrame;
/// // Passing an unchecked `TcFrame` does not compile:
/// fn bad(frame: &TcFrame<'_>) {
///     let _ = Farm1Input::from_tc(frame, true);
/// }
/// ```
///
/// ```compile_fail
/// use aldis_cop1::Farm1Input;
/// use aldis_core::Checked;
/// use aldis_tc::TcFrame;
/// // Passing a `Checked<TcFrame>` without `Plain` does not compile:
/// fn bad(frame: &Checked<TcFrame<'_>>) {
///     let _ = Farm1Input::from_tc(frame, true);
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Farm1Input<'a> {
    /// A valid checked frame arrives: E1 to E8, or E9 for a Type-BC frame with an unknown command.
    /// Built only by [`Farm1Input::from_tc`] or (with feature `uslp`) `Farm1Input::from_uslp`.
    Frame(CheckedFarm1Frame<'a>),
    /// An invalid frame arrives, E9 (232.1 Table 6-1).
    InvalidFrame,
    /// The Buffer Release Signal, E10: buffer space for at least one more maximum-size frame
    /// is available (232.1 §6.3.2.3; COP-033).
    BufferReleased,
    /// Sets the No RF Available and No Bit Lock Flags of the CLCW (232.0 §4.2.1.8.2,
    /// §4.2.1.8.3). Not a COP-1 event: no cell, no action.
    SetPhysicalFlags {
        /// The No RF Available Flag.
        no_rf_available: bool,
        /// The No Bit Lock Flag.
        no_bit_lock: bool,
    },
}

impl<'a> Farm1Input<'a> {
    /// The frame input of a checked, SDLS-verified TC frame: its Virtual Channel Identifier, the
    /// frame FARM-1 reads from it ([`Farm1Frame::from_tc`]), and `buffer_available` (232.0
    /// §4.1.2.6; COP-037, COP-033, API-016, RS-023).
    ///
    /// Taking the VCID from the checked frame keeps it from being supplied by hand.
    #[must_use]
    pub const fn from_tc(plain: &Plain<Checked<TcFrame<'a>>>, buffer_available: bool) -> Self {
        Farm1Input::Frame(CheckedFarm1Frame {
            vc_id: plain.as_frame().as_frame().vc_id(),
            frame: Farm1Frame::from_tc(plain),
            buffer_available,
        })
    }

    /// The frame input of a checked, SDLS-verified USLP frame: its Virtual Channel Identifier as
    /// a TC one, the frame FARM-1 reads from it ([`Farm1Frame::from_uslp`]), and
    /// `buffer_available` (732.1 §4.1.2.4; 232.0 §4.1.2.6; COP-037, COP-033, USLP-014, API-016,
    /// RS-023).
    ///
    /// Taking the VCID from the checked frame keeps it from being supplied by hand; FARM-1
    /// refuses a frame whose VCID is not that of its [`Farm1Config::vc_id`] (COP-037).
    ///
    /// ```compile_fail
    /// use aldis_cop1::Farm1Input;
    /// use aldis_uslp::UslpFrame;
    /// // Passing an unchecked `UslpFrame` does not compile:
    /// fn bad(frame: &UslpFrame<'_>) {
    ///     let _ = Farm1Input::from_uslp(frame, true);
    /// }
    /// ```
    ///
    /// ```compile_fail
    /// use aldis_cop1::Farm1Input;
    /// use aldis_core::Checked;
    /// use aldis_uslp::UslpFrame;
    /// // Passing a `Checked<UslpFrame>` without `Plain` does not compile:
    /// fn bad(frame: &Checked<UslpFrame<'_>>) {
    ///     let _ = Farm1Input::from_uslp(frame, true);
    /// }
    /// ```
    ///
    /// # Errors
    /// Those of [`Farm1Frame::from_uslp`]. The VCID cannot fail: a USLP and a TC VCID are both 6
    /// bits (732.1 §4.1.2.4; 232.0 §4.1.2.6).
    #[cfg(feature = "uslp")]
    pub fn from_uslp(
        plain: &Plain<Checked<UslpFrame<'a>>>,
        buffer_available: bool,
    ) -> Result<Self> {
        let frame = Farm1Frame::from_uslp(plain)?;
        let vc_id: TcVcId = plain.as_frame().as_frame().vc_id();
        Ok(Farm1Input::Frame(CheckedFarm1Frame {
            vc_id,
            frame,
            buffer_available,
        }))
    }
}

/// A notification of FARM-1 to the caller (API-083, COP-004, COP-036).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Farm1Notify {
    /// A frame was discarded, by the Discard action of the cell (232.1 §6.2.3). The event
    /// number and the state before it say why (COP-004).
    FrameDiscarded {
        /// The event.
        event: Farm1Event,
        /// The state before the event.
        state: Farm1State,
    },
    /// The State variable changed (232.1 §6.3.1; COP-004).
    StateChanged {
        /// The event that caused the change.
        event: Farm1Event,
        /// The state before.
        from: Farm1State,
        /// The state after.
        to: Farm1State,
    },
    /// An Unlock Control Command was executed (E7): it reset FARM-1 only, so the Higher
    /// Procedures are to purge their buffers as they need (232.1 §6.3.2.2 note; COP-036).
    Unlocked,
}

/// One action of FARM-1 (API-057, API-061, API-083; cop1.md §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Farm1Output {
    /// The Accept action: the FDU is in the output area, and the Higher Procedures are to be
    /// signalled (232.1 §6.2.2).
    ///
    /// On a TC Virtual Channel with Segment Headers enabled, the delivered octets are the
    /// complete Frame Data Unit — `SegmentHeader::octet` followed by the User Data (232.0
    /// §4.1.3.2.1.1 b; COP-033), ready to pass directly to `MapReassembler<Tc>` (`FduIn`). On a
    /// TC VC without Segment Headers, the delivered octets are the User Data; on USLP, they are
    /// the TFDF (TFDF Header followed by the TFDZ), ready for `MapReassembler<Uslp>`.
    Deliver {
        /// Type-AD or Type-BD.
        kind: FduKind,
        /// N(S) of the frame; 0 for a Type-BD frame (232.0 §4.1.2.8).
        sequence_number: FrameSeqNum,
        /// Where the FDU is in the output area (API-061).
        data: OutRange,
    },
    /// A notification (API-083).
    Notify(Farm1Notify),
}

/// What the cell of an event needs from the input: the FDU for Accept and V*(R) for Set V(R).
struct Context<'a> {
    kind: FduKind,
    sequence_number: FrameSeqNum,
    v_star: FrameSeqNum,
    segment_header: Option<SegmentHeader>,
    fdu: &'a [u8],
}

/// The FARM-1 state of one Virtual Channel (232.1 §6.1; COP-002, API-060).
///
/// Plain data without a delivery buffer or an output queue (COP-033, API-059).
///
/// The Lockout and Wait Flags are not stored: 232.1 §6.1.3 and §6.1.4 define them as functions
/// of the State variable, so they are derived from it (OI-64; RS-021).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Farm1 {
    config: Farm1Config,
    state: Farm1State,
    retransmit: bool,
    v_r: FrameSeqNum,
    farm_b_counter: FarmBCounter,
    no_rf_available: bool,
    no_bit_lock: bool,
}

impl Farm1 {
    /// A FARM-1 in State S1 (Open) with the Retransmit Flag and the FARM-B Counter at 0, expecting
    /// `v_r` as the next N(S) (232.1 §6.1; COP-002, COP-030, OI-58).
    #[must_use]
    pub const fn new(config: Farm1Config, v_r: FrameSeqNum) -> Self {
        Self {
            config,
            state: Farm1State::Open,
            retransmit: false,
            v_r,
            farm_b_counter: const {
                match FarmBCounter::new(0) {
                    Some(c) => c,
                    None => panic!("0 is in range of FarmBCounter"),
                }
            },
            no_rf_available: false,
            no_bit_lock: false,
        }
    }

    /// The managed parameters (232.1 §7.3; COP-030).
    #[must_use]
    pub const fn config(&self) -> Farm1Config {
        self.config
    }

    /// The State variable (232.1 §6.1.2; API-056).
    #[must_use]
    pub const fn state(&self) -> Farm1State {
        self.state
    }

    /// V(R), the N(S) expected in the next Type-AD frame (232.1 §6.1.7; API-056).
    #[must_use]
    pub const fn v_r(&self) -> FrameSeqNum {
        self.v_r
    }

    /// The Lockout Flag: set exactly in State S3 (232.1 §6.1.3; OI-64; API-056).
    #[must_use]
    pub const fn lockout_flag(&self) -> bool {
        matches!(self.state, Farm1State::Lockout)
    }

    /// The Wait Flag: set exactly in State S2 (232.1 §6.1.4; OI-64; API-056).
    #[must_use]
    pub const fn wait_flag(&self) -> bool {
        matches!(self.state, Farm1State::Wait)
    }

    /// The Retransmit Flag (232.1 §6.1.5; API-056).
    #[must_use]
    pub const fn retransmit_flag(&self) -> bool {
        self.retransmit
    }

    /// The FARM-B Counter, modulo 4 (232.1 §6.1.6; COP-034, API-056).
    #[must_use]
    pub const fn farm_b_counter(&self) -> FarmBCounter {
        self.farm_b_counter
    }

    /// The CLCW of the state after the most recent input: Event E11, "Report" (232.1 §6.2.4,
    /// §6.3.2.4, Table 6-1; COP-035).
    ///
    /// A pure query: it changes no state and may be asked at any time. The CLCW carries COP in
    /// Effect `01`, the configured VCID and Status Field, the three flags (two derived from the State), the FARM-B Counter,
    /// V(R) as the Report Value, and the physical-layer flags last set.
    #[must_use]
    pub const fn clcw(&self) -> Clcw {
        Clcw {
            status: self.config.status,
            cop_in_effect: CopInEffect::COP_1,
            vc_id: self.config.vc_id,
            no_rf_available: self.no_rf_available,
            no_bit_lock: self.no_bit_lock,
            lockout: self.lockout_flag(),
            wait: self.wait_flag(),
            retransmit: self.retransmit,
            farm_b_counter: self.farm_b_counter,
            report_value: self.v_r,
        }
    }

    /// The event of a Type-AD frame with Frame Sequence Number `n_s` (232.1 §6.1.8.3, Table
    /// 6-1 E1 to E5; COP-030, COP-033).
    ///
    /// The distance `n_s − V(R)` modulo 256 is 0 for E1 and E2, in 1..PW for the positive
    /// window (E3), and 256 − distance in 1..=NW for the negative window (E4); every other
    /// number is in the lockout area (E5).
    fn ad_event(&self, n_s: FrameSeqNum, buffer_available: bool) -> Farm1Event {
        // wrap: modular, forward distance (N(S) - V(R)) mod 256 (232.1 §6.1.8.3)
        let ahead = n_s.get().wrapping_sub(self.v_r.get());
        // wrap: modular, negative-window distance (V(R) - N(S)) mod 256 (232.1 §6.1.8.3)
        let behind = ahead.wrapping_neg();
        if ahead == 0 {
            if buffer_available {
                Farm1Event::E1
            } else {
                Farm1Event::E2
            }
        } else if u16::from(ahead) < self.config.window.pw {
            Farm1Event::E3
        } else if u16::from(behind) <= self.config.window.nw {
            Farm1Event::E4
        } else {
            Farm1Event::E5
        }
    }

    /// The pure step function of API-057 and RS-022: applies `input` to this state and returns
    /// the next state and the actions of the cell of Table 6-1, in the order of the cell
    /// (COP-002, COP-006). `now` is unused: FARM-1 has no timer (232.1 §6).
    ///
    /// The octets of an accepted FDU go to `out` from offset 0 (API-061); nothing else is
    /// written.
    ///
    /// # Errors
    /// - `InvalidState` for the cell Table 6-1 marks "Not applicable": a Type-AD frame with
    ///   N(S) = V(R) and a buffer available while the state is S2 (Wait), because the caller
    ///   is to feed [`Farm1Input::BufferReleased`] before it offers a buffer again (COP-005,
    ///   COP-033).
    /// - `UnknownChannel` (`vc_id`) for a frame of another Virtual Channel than the configured
    ///   one: one FARM-1 serves one VC, so it neither accepts nor discards the frame, and no event
    ///   of Table 6-1 applies (232.1 §3.3.1, §6.1.1; COP-037).
    /// - `BufferTooSmall` (detail `Needed`) if the input delivers an FDU longer than `out`
    ///   (API-061).
    ///
    /// An error leaves the state unchanged and produces no action (API-058).
    pub fn step(
        &self,
        input: Farm1Input<'_>,
        now: Instant,
        out: &mut (impl aldis_core::OutputBuffer + ?Sized),
    ) -> Result<(Self, Farm1Actions)> {
        self.step_inner(input, now, out.as_target())
    }

    fn step_inner<B: aldis_core::OutputBuffer + ?Sized>(
        &self,
        input: Farm1Input<'_>,
        _now: Instant,
        out: &mut B,
    ) -> Result<(Self, Farm1Actions)> {
        let idle = Context {
            kind: FduKind::Ad,
            sequence_number: self.v_r,
            v_star: self.v_r,
            segment_header: None,
            fdu: &[],
        };
        match input {
            Farm1Input::Frame(checked) if checked.vc_id != self.config.vc_id => {
                Err(Error::new(ErrorKind::UnknownChannel).with_field(field::VC_ID))
            }
            Farm1Input::Frame(CheckedFarm1Frame {
                vc_id: _,
                frame: Farm1Frame(body),
                buffer_available,
            }) => match body {
                FrameBody::Ad {
                    sequence_number,
                    segment_header,
                    data,
                } => self.apply(
                    self.ad_event(sequence_number, buffer_available),
                    &Context {
                        kind: FduKind::Ad,
                        sequence_number,
                        segment_header,
                        fdu: data,
                        ..idle
                    },
                    out,
                ),
                FrameBody::Bd {
                    segment_header,
                    data,
                } => self.apply(
                    Farm1Event::E6,
                    &Context {
                        kind: FduKind::Bd,
                        sequence_number: FrameSeqNum::new(0),
                        segment_header,
                        fdu: data,
                        ..idle
                    },
                    out,
                ),
                FrameBody::Bc {
                    command: Some(ControlCommand::Unlock),
                } => self.apply(Farm1Event::E7, &idle, out),
                FrameBody::Bc {
                    command: Some(ControlCommand::SetVr(v_star)),
                } => self.apply(Farm1Event::E8, &Context { v_star, ..idle }, out),
                FrameBody::Bc { command: None } => self.apply(Farm1Event::E9, &idle, out),
            },
            Farm1Input::InvalidFrame => self.apply(Farm1Event::E9, &idle, out),
            Farm1Input::BufferReleased => self.apply(Farm1Event::E10, &idle, out),
            Farm1Input::SetPhysicalFlags {
                no_rf_available,
                no_bit_lock,
            } => Ok((
                Self {
                    no_rf_available,
                    no_bit_lock,
                    ..*self
                },
                Actions::new(),
            )),
        }
    }

    /// The next state and the actions of `event` (API-057).
    fn apply<B: aldis_core::OutputBuffer + ?Sized>(
        &self,
        event: Farm1Event,
        ctx: &Context<'_>,
        out: &mut B,
    ) -> Result<(Self, Farm1Actions)> {
        let mut actions = Actions::new();
        let next = self.run(event, ctx, out, &mut actions)?;
        Ok((next, actions))
    }

    /// Executes the cell of `event` in the current state, appending its actions to `actions`
    /// (232.1 §6.3.1: the actions, then the State variable; COP-002, COP-003, COP-004).
    ///
    /// `actions` is the caller's list, so that a test can hand over a list without room and
    /// reach the failure of every push; `apply` hands over an empty one.
    fn run<B: aldis_core::OutputBuffer + ?Sized>(
        &self,
        event: Farm1Event,
        ctx: &Context<'_>,
        out: &mut B,
        actions: &mut Farm1Actions,
    ) -> Result<Self> {
        let cell = cell(self.state, event);
        let Some(next) = cell.next_state else {
            return Err(Error::new(ErrorKind::InvalidState));
        };
        let header = ctx.segment_header.map(SegmentHeader::octet);
        let delivered_len = ctx.fdu.len().saturating_add(usize::from(header.is_some()));
        if cell.actions.contains(&Farm1Action::DeliverFdu) {
            let dst = out
                .init_range(0, delivered_len)
                .ok_or(Error::buffer_too_small(delivered_len))?;
            for (octet, byte) in dst.iter_mut().zip(header.iter().chain(ctx.fdu)) {
                *octet = *byte;
            }
        }
        let mut now = *self;
        for action in cell.actions {
            match *action {
                Farm1Action::Discard => {
                    actions.push(Farm1Output::Notify(Farm1Notify::FrameDiscarded {
                        event,
                        state: self.state,
                    }))?;
                }
                Farm1Action::DeliverFdu => {
                    actions.push(Farm1Output::Deliver {
                        kind: ctx.kind,
                        sequence_number: ctx.sequence_number,
                        data: OutRange::new(0, delivered_len),
                    })?;
                }
                Farm1Action::IncrementVr => now.v_r = now.v_r.next(),
                Farm1Action::SetVr => now.v_r = ctx.v_star,
                Farm1Action::SetRetransmitFlag(value) => now.retransmit = value,
                Farm1Action::IncrementFarmBCounter => {
                    now.farm_b_counter = now.farm_b_counter.next();
                }
                // Event E11 reports the state through `clcw`: nothing to change or return. The
                // Wait and Lockout Flags are functions of the State variable (232.1 §6.1.3,
                // §6.1.4; OI-64): a test checks the table's actions on them against the next
                // state, and they are not applied.
                Farm1Action::GenerateClcw
                | Farm1Action::SetWaitFlag(_)
                | Farm1Action::SetLockoutFlag(_) => {}
            }
        }
        if matches!(event, Farm1Event::E7) {
            actions.push(Farm1Output::Notify(Farm1Notify::Unlocked))?;
        }
        if next != self.state {
            actions.push(Farm1Output::Notify(Farm1Notify::StateChanged {
                event,
                from: self.state,
                to: next,
            }))?;
        }
        now.state = next;
        Ok(now)
    }
}

impl StateIntegrity for Farm1 {
    #[expect(clippy::as_conversions, reason = "Farm1State is #[repr(usize)]")]
    fn state_digest(&self) -> StateDigest {
        let mut h = StateHasher::new();
        h.update_u8(self.config.vc_id.get());
        h.update_u16(self.config.window.width());
        h.update_u16(self.config.window.positive());
        h.update_u8(self.config.status.get());
        h.update_usize(self.state as usize);
        h.update_bool(self.retransmit);
        h.update_u8(self.v_r.get());
        h.update_u8(self.farm_b_counter.get());
        h.update_bool(self.no_rf_available);
        h.update_bool(self.no_bit_lock);
        h.finish()
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::{
        Context, FARM1_MAX_ACTIONS, Farm1, Farm1Action, Farm1Actions, Farm1Config, Farm1Notify,
        Farm1Output, Farm1Window, FduKind, cell, longest_cell,
    };
    use crate::farm1_table::{EVENT_COUNT, FARM1_TABLE, Farm1Event, Farm1State, STATE_COUNT};
    use aldis_core::ids::FrameSeqNum;
    use aldis_core::{ErrorDetail, ErrorKind};
    use aldis_tc::{ClcwStatus, TcVcId};

    fn farm() -> Farm1 {
        let config = Farm1Config {
            vc_id: TcVcId::new(1).unwrap(),
            status: ClcwStatus::new(0).unwrap(),
            window: Farm1Window::retransmission_allowed(16).unwrap(),
        };
        Farm1::new(config, FrameSeqNum::new(5))
    }

    const EVENTS: [Farm1Event; EVENT_COUNT] = [
        Farm1Event::E1,
        Farm1Event::E2,
        Farm1Event::E3,
        Farm1Event::E4,
        Farm1Event::E5,
        Farm1Event::E6,
        Farm1Event::E7,
        Farm1Event::E8,
        Farm1Event::E9,
        Farm1Event::E10,
        Farm1Event::E11,
    ];
    const STATES: [Farm1State; STATE_COUNT] =
        [Farm1State::Open, Farm1State::Wait, Farm1State::Lockout];

    #[test]
    fn lookup_matches_the_table_and_the_bound_covers_every_cell() {
        // req: COP-002, COP-003, COP-006
        let mut longest = 0;
        for (s, state) in STATES.into_iter().enumerate() {
            for (e, event) in EVENTS.into_iter().enumerate() {
                assert_eq!(
                    *cell(state, event),
                    FARM1_TABLE[s][e],
                    "S{} E{}",
                    s + 1,
                    e + 1
                );
                let returned = FARM1_TABLE[s][e]
                    .actions
                    .iter()
                    .filter(|a| matches!(a, Farm1Action::Discard | Farm1Action::DeliverFdu))
                    .count();
                longest = longest.max(returned + 2);
            }
        }
        assert_eq!(FARM1_MAX_ACTIONS, longest);
        // The const evaluation of the bound, run once more at run time for the coverage gate.
        assert_eq!(longest_cell(), longest);
        assert_eq!(FARM1_MAX_ACTIONS, 3);
    }

    #[test]
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "only the two flag actions matter here; the other actions leave the flags alone"
    )]
    fn flag_actions_of_every_cell_agree_with_the_next_state() {
        // req: COP-002, COP-003, RS-021
        // The Lockout and Wait Flags are functions of the State (232.1 §6.1.3, §6.1.4; OI-64).
        // Starting from the flags the state implies, the flag actions of a cell must leave the
        // flags the next state implies. The one exception is (S2, E5), which OI-64 names.
        for (s, state) in STATES.into_iter().enumerate() {
            for (e, event) in EVENTS.into_iter().enumerate() {
                let cell = FARM1_TABLE[s][e];
                let Some(next) = cell.next_state else {
                    continue;
                };
                let mut lockout = state == Farm1State::Lockout;
                let mut wait = state == Farm1State::Wait;
                for action in cell.actions {
                    match *action {
                        Farm1Action::SetLockoutFlag(v) => lockout = v,
                        Farm1Action::SetWaitFlag(v) => wait = v,
                        _ => {}
                    }
                }
                assert_eq!(lockout, next == Farm1State::Lockout, "{state:?} {event:?}");
                let exception = state == Farm1State::Wait && event == Farm1Event::E5;
                assert_eq!(
                    wait,
                    next == Farm1State::Wait || exception,
                    "{state:?} {event:?}"
                );
            }
        }
    }

    fn ctx() -> Context<'static> {
        Context {
            kind: FduKind::Ad,
            sequence_number: FrameSeqNum::new(5),
            v_star: FrameSeqNum::new(9),
            segment_header: None,
            fdu: &[1, 2],
        }
    }

    #[test]
    fn every_cell_runs_within_the_bound_and_only_the_na_cell_fails() {
        // req: COP-005, COP-006, API-057, API-083
        let mut out = [0u8; 4];
        for state in STATES {
            for event in EVENTS {
                let mut f = farm();
                f.state = state;
                match f.apply(event, &ctx(), out.as_mut_slice()) {
                    Ok((after, actions)) => {
                        assert!(actions.len() <= FARM1_MAX_ACTIONS);
                        assert_eq!(Some(after.state), cell(state, event).next_state);
                    }
                    Err(e) => {
                        assert_eq!(e.kind(), ErrorKind::InvalidState);
                        assert_eq!(cell(state, event).next_state, None);
                    }
                }
            }
        }
    }

    #[test]
    fn an_area_shorter_than_the_fdu_fails_before_anything_is_written() {
        // req: API-061, API-058
        let mut out = [0xEE; 1];
        let e = farm()
            .apply(Farm1Event::E1, &ctx(), out.as_mut_slice())
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::BufferTooSmall);
        assert_eq!(e.detail(), ErrorDetail::Needed(2));
        assert_eq!(out, [0xEE]);
    }

    #[test]
    fn a_list_without_room_fails_at_every_push_and_never_drops_an_action() {
        // req: API-057, API-083, COP-006
        let unlocked = Farm1Output::Notify(Farm1Notify::Unlocked);
        for state in STATES {
            for event in EVENTS {
                let mut f = farm();
                f.state = state;
                let mut out = [0u8; 4];
                let Ok((_, produced)) = f.apply(event, &ctx(), out.as_mut_slice()) else {
                    continue;
                };
                for fill in 0..=FARM1_MAX_ACTIONS {
                    let mut list = Farm1Actions::new();
                    for _ in 0..fill {
                        list.push(unlocked).unwrap();
                    }
                    let result = f.run(event, &ctx(), out.as_mut_slice(), &mut list);
                    if fill + produced.len() <= FARM1_MAX_ACTIONS {
                        assert!(result.is_ok());
                        assert_eq!(list.len(), fill + produced.len());
                    } else {
                        let e = result.unwrap_err();
                        assert_eq!(e.kind(), ErrorKind::InternalError);
                    }
                }
            }
        }
    }

    #[test]
    fn report_event_changes_nothing() {
        // req: COP-035, COP-002
        for state in STATES {
            let mut f = farm();
            f.state = state;
            let (after, actions) = f.apply(Farm1Event::E11, &ctx(), &mut [][..]).unwrap();
            assert_eq!((after, actions.len()), (f, 0));
            assert_eq!(after.clcw(), f.clcw());
        }
    }

    #[test]
    fn farm1_is_const_constructible() {
        // req: RS-012, COP-030
        const WINDOW: Farm1Window = match Farm1Window::retransmission_allowed(10) {
            Ok(w) => w,
            Err(_) => panic!(),
        };
        const STATUS: ClcwStatus = match ClcwStatus::new(0) {
            Some(s) => s,
            None => panic!(),
        };
        const CONFIG: Farm1Config = Farm1Config {
            vc_id: TcVcId::from_const::<1>(),
            window: WINDOW,
            status: STATUS,
        };
        const FARM: Farm1 = Farm1::new(CONFIG, FrameSeqNum::new(0));
        assert_eq!(FARM.state(), Farm1State::Open);
        assert_eq!(FARM.v_r().get(), 0);
    }

    #[test]
    fn farm1_state_integrity_tracks_mutations_and_detects_upset() {
        // req: GEN-015, COP-030
        use aldis_core::integrity::{GuardedState, StateDigest, StateIntegrity};
        let mut g = GuardedState::new(farm());
        assert!(g.verify().is_ok());
        let d0 = g.digest();
        g.update(|f| f.v_r = FrameSeqNum::new(f.v_r.get().wrapping_add(1)))
            .unwrap();
        assert_ne!(g.digest(), d0);
        assert!(g.verify().is_ok());
        let bad = StateDigest::from_u32(g.digest().to_u32() ^ 1);
        let corrupted = GuardedState::from_parts(g.into_inner().unwrap(), bad);
        assert_eq!(
            corrupted.verify().unwrap_err().kind(),
            ErrorKind::InternalError
        );
        assert_eq!(
            corrupted.get().unwrap_err().kind(),
            ErrorKind::InternalError
        );
        assert_eq!(farm().state_digest(), farm().state_digest());
    }
}
