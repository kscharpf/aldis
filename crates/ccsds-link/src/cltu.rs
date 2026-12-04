//! The `CltuPacker`: groups consecutive TC or USLP frames into the data units given to the coding
//! sublayer (LNK-044, LNK-002, LNK-003, LNK-074, LNK-075, LNK-078; docs/04-engines.md §2.3, §4).
//!
//! The All Frames Generation Function delivers "one or more Transfer Frames" as one data unit, in
//! accordance with the managed parameters Maximum Number of Transfer Frames Given to the Coding
//! Sublayer as a Single Data Unit and, for TC, Maximum Length of Data Unit (232.0 §4.3.8.4,
//! Table 5-1; 732.1 §4.2.11.7, Table 5-1). The packer is a utility of the caller's choosing: it
//! takes the frames in the order given (`AddFrame`), keeps the unit in progress, and returns a unit
//! when it is full, when the next frame does not fit it, or when the caller asks (`Flush`).
//!
//! **Rules (LNK-044).**
//! - A frame that does not fit the unit in progress (it would exceed the maximum number of frames
//!   or the maximum length) starts the next unit, and the unit in progress is returned first.
//! - A unit that is full is returned at once, in the same step: it holds the maximum number of
//!   frames, or it cannot take one more octet.
//! - Frames with different repetition values never share a unit, because the whole unit is
//!   transferred that many times (232.0 §2.4.2, §4.3.8.5; 732.1 §2.4.2, §4.2.11.8). A frame of
//!   the expedited service (Type-BD) asks for no repetition (232.0 §2.4.2, §4.3.8.5; 732.1
//!   §2.4.2 note, §4.2.11.8): its repetition value is 1, whatever value the caller gives.
//! - Truncated and non-truncated USLP frames never share a unit (732.1 Annex D, D1.2.5).
//!
//! **Bounds (LNK-074, LNK-075, API-062).** `AddFrame` returns at most two units
//! ([`CLTU_PACKER_MAX_ACTIONS`]): the unit the frame did not fit, and the new unit if the frame
//! fills it. It writes at most `2·U` octets to the output area, `U` being the maximum length of a
//! data unit of the configuration, and fails with `BufferTooSmall` when the area is shorter.
//! `Flush` returns at most one unit and writes at most `U` octets; `Reconfigure` writes nothing.

use core::num::NonZeroU16;

use ccsds_core::engine::{Actions, OutRange};
use ccsds_core::{Error, ErrorKind, OutputBuffer, Result, field};

use crate::common::{Counter, Occupancy, Qos};
use crate::protocol::LinkProtocol;

/// The most actions one input of the `CltuPacker` returns (LNK-074, docs/04-engines.md §4).
///
/// `AddFrame` returns the pending unit that the frame did not fit and then the new unit if the
/// frame fills it; `Flush` and `Reconfigure` return one action.
pub const CLTU_PACKER_MAX_ACTIONS: usize = 2;

/// The frame protocol a `CltuPacker` serves (LNK-001, RS-020): TC or USLP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CltuProtocol {
    /// TC Space Data Link Protocol (232.0-B-4): no truncated frames.
    #[cfg(feature = "tc")]
    Tc,
    /// Unified Space Data Link Protocol (732.1-B-3): supports truncated frames (Annex D).
    #[cfg(feature = "uslp")]
    Uslp,
}

impl CltuProtocol {
    /// The protocol identifier (LNK-001).
    #[must_use]
    pub const fn link_protocol(self) -> LinkProtocol {
        match self {
            #[cfg(feature = "tc")]
            Self::Tc => LinkProtocol::Tc,
            #[cfg(feature = "uslp")]
            Self::Uslp => LinkProtocol::Uslp,
        }
    }

    /// Whether the protocol has truncated frames (732.1 Annex D), which never share a unit with
    /// non-truncated ones.
    #[must_use]
    pub const fn truncated_frames(self) -> bool {
        match self {
            #[cfg(feature = "tc")]
            Self::Tc => false,
            #[cfg(feature = "uslp")]
            Self::Uslp => true,
        }
    }
}

/// The Repetitions parameter of the data unit given to the coding sublayer: the number of times
/// the unit is transferred, at least 1 (232.0 §2.4.2; 732.1 §2.4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Repetitions(NonZeroU16);

impl Repetitions {
    /// One transfer: no systematic retransmission.
    ///
    /// Requirements: LNK-044, LNK-002, LNK-003, LNK-078; docs/04-engines.md §2.3.
    pub const ONE: Self = Self(NonZeroU16::MIN);

    /// `n` transfers, or `None` for 0.
    ///
    /// Requirements: LNK-044, LNK-002, LNK-003, LNK-078; docs/04-engines.md §2.3.
    #[must_use]
    pub const fn new(n: u16) -> Option<Self> {
        match NonZeroU16::new(n) {
            Some(n) => Some(Self(n)),
            None => None,
        }
    }

    /// The number of transfers.
    ///
    /// Requirements: LNK-044, LNK-002, LNK-003, LNK-078; docs/04-engines.md §2.3.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0.get()
    }
}

/// The configuration of a `CltuPacker` (232.0 §5.1 Table 5-1; 732.1 §5.1 Table 5-1; LNK-044,
/// LNK-078).
///
/// Built only by [`new`](Self::new), which checks the parameters (API-040, RS-020).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CltuPackerConfig {
    protocol: CltuProtocol,
    max_frames: usize,
    max_unit_len: usize,
}

impl CltuPackerConfig {
    /// A packer for `protocol` whose units hold at most `max_frames` frames and `max_unit_len`
    /// octets.
    ///
    /// `max_unit_len` is the Maximum Length of Data Unit of TC (232.0 Table 5-1); USLP has no
    /// such parameter (732.1 Table 5-1), and there it is the project's bound on a unit and the
    /// size of the packer's storage.
    ///
    /// # Errors
    /// `InvalidConfig` (`max_frames_per_unit`) for 0 frames (LNK-078), (`max_unit_len`) for 0
    /// octets.
    pub const fn new(
        protocol: CltuProtocol,
        max_frames: usize,
        max_unit_len: usize,
    ) -> Result<Self> {
        if max_frames == 0 {
            Err(Error::new(ErrorKind::InvalidConfig).with_field(field::MAX_FRAMES_PER_UNIT))
        } else if max_unit_len == 0 {
            Err(Error::new(ErrorKind::InvalidConfig).with_field(field::MAX_UNIT_LEN))
        } else {
            Ok(Self {
                protocol,
                max_frames,
                max_unit_len,
            })
        }
    }

    /// The protocol the packer serves (LNK-001).
    #[must_use]
    pub const fn protocol(&self) -> CltuProtocol {
        self.protocol
    }

    /// The Maximum Number of Transfer Frames Given to the Coding Sublayer as a Single Data Unit.
    ///
    /// Requirements: LNK-044, LNK-002, LNK-003, LNK-078; docs/04-engines.md §2.3.
    #[must_use]
    pub const fn max_frames(&self) -> usize {
        self.max_frames
    }

    /// The Maximum Length of Data Unit Given to the Coding Sublayer, in octets.
    ///
    /// Requirements: LNK-044, LNK-002, LNK-003, LNK-078; docs/04-engines.md §2.3.
    #[must_use]
    pub const fn max_unit_len(&self) -> usize {
        self.max_unit_len
    }
}

/// A frame for the packer (LNK-044).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameIn<'a> {
    /// The whole frame, FECF included.
    pub frame: &'a [u8],
    /// The service: the expedited service (Type-BD) is transferred once whatever
    /// `repetitions` says (LNK-044).
    pub qos: Qos,
    /// The Repetitions value of the VC for this frame (232.0 Table 5-3; 732.1 Table 5-3).
    pub repetitions: Repetitions,
    /// A truncated USLP frame (732.1 Annex D); `false` for TC.
    pub truncated: bool,
}

/// An input of the `CltuPacker` (docs/04-engines.md §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CltuInput<'a> {
    /// The next frame, in the order of transmission (LNK-044).
    AddFrame(FrameIn<'a>),
    /// Return the unit in progress, if any (LNK-044).
    Flush,
    /// Replace the configuration between data units (LNK-003, GEN-061).
    Reconfigure(CltuPackerConfig),
}

/// A data unit for the coding sublayer (LNK-044, API-054).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataUnit {
    /// Where the frames are in the output area, one after the other.
    pub unit: OutRange,
    /// How many frames it holds.
    pub frames: usize,
    /// The Repetitions parameter to request: 1 for a unit of the expedited service.
    pub repetitions: Repetitions,
    /// Whether the frames are truncated USLP frames.
    pub truncated: bool,
}

/// An action of the `CltuPacker` (API-057).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CltuOutput {
    /// A data unit, in the output area (LNK-044).
    DataUnit(DataUnit),
    /// `Reconfigure` discarded the frames of the unit in progress: this many octets (LNK-003).
    Discarded {
        /// The octets of the frames held.
        octets: usize,
    },
}

/// The actions of one input of the `CltuPacker` (LNK-074).
pub type CltuActions = Actions<CltuOutput, CLTU_PACKER_MAX_ACTIONS>;

/// The read-only status of a `CltuPacker`, for housekeeping telemetry (API-056, LNK-002).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CltuStatus {
    /// Frames taken.
    pub frames_in: Counter,
    /// Data units returned.
    pub units_out: Counter,
    /// Frames refused as invalid (LNK-044).
    pub refused: Counter,
    /// Octets discarded by `Reconfigure` (LNK-003).
    pub discarded_octets: Counter,
    /// The unit in progress, in octets (API-060).
    pub pending: Occupancy,
}

impl CltuStatus {
    const ZERO: Self = Self {
        frames_in: Counter::new(),
        units_out: Counter::new(),
        refused: Counter::new(),
        discarded_octets: Counter::new(),
        pending: Occupancy::new(),
    };
}

/// The unit in progress (RS-021: the frame sizes of `CltuInput::AddFrame` decide the next state, so a closed
/// enum).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unit {
    /// No frame is held.
    Empty,
    /// `frames` frames are held, of one repetition value and one truncation class.
    Open {
        frames: usize,
        repetitions: Repetitions,
        truncated: bool,
    },
}

/// The `CltuPacker` (LNK-044).
///
/// `U` is the capacity of the unit in octets (GEN-011); a configuration whose Maximum Length of
/// Data Unit exceeds it is refused with `CapacityExceeded`.
///
/// A caller builds the engine in place in its own storage, without an engine on the stack, from
/// [`new_head`](Self::new_head) and all-zero buffers, the empty state (CABI-040, GEN-012).
/// [`HEAD_OFFSET`](Self::HEAD_OFFSET) and [`BUFFERS_OFFSET`](Self::BUFFERS_OFFSET) are the offsets
/// of the two fields.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CltuPacker<const U: usize> {
    head: CltuPackerHead,
    bufs: CltuPackerBuffers<U>,
}

/// Everything of a [`CltuPacker`] but its unit buffer.
///
/// Requirements: CABI-040 (in-place construction, M4 plan WP-7), LNK-044, LNK-002, LNK-003, LNK-078; docs/04-engines.md §2.3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CltuPackerHead {
    config: CltuPackerConfig,
    len: usize,
    unit: Unit,
    status: CltuStatus,
}

impl CltuPackerHead {
    const fn new(config: CltuPackerConfig) -> Self {
        Self {
            config,
            len: 0,
            unit: Unit::Empty,
            status: CltuStatus::ZERO,
        }
    }

    /// Runs one input against `unit_buf` and writes any completed data units into `out`.
    fn step<B: OutputBuffer + ?Sized>(
        &mut self,
        unit_buf: &mut [u8],
        input: CltuInput<'_>,
        out: &mut B,
    ) -> Result<CltuActions> {
        let mut actions = CltuActions::new();
        match input {
            CltuInput::AddFrame(frame) => {
                self.add_frame(unit_buf, &frame, out, &mut actions)?;
            }
            CltuInput::Flush => {
                let area = self.config.max_unit_len;
                if out.capacity() < area {
                    return Err(Error::buffer_too_small(area));
                }
                if let Some(unit) = self.emit(unit_buf, out, 0)? {
                    actions = CltuActions::one(CltuOutput::DataUnit(unit));
                }
            }
            CltuInput::Reconfigure(config) => {
                self.config
                    .protocol
                    .link_protocol()
                    .check_same(config.protocol.link_protocol())?;
                check_capacity(&config, unit_buf.len())?;
                self.config = config;
                let octets = self.len;
                self.unit = Unit::Empty;
                self.len = 0;
                self.status.discarded_octets.add(octets);
                self.status.pending.set(0);
                if octets > 0 {
                    actions = CltuActions::one(CltuOutput::Discarded { octets });
                }
            }
        }
        Ok(actions)
    }

    /// `AddFrame` (LNK-044).
    fn add_frame<B: OutputBuffer + ?Sized>(
        &mut self,
        unit_buf: &mut [u8],
        input: &FrameIn<'_>,
        out: &mut B,
        actions: &mut CltuActions,
    ) -> Result<()> {
        let max = self.config.max_unit_len;
        let refuse = |status: &mut CltuStatus, e: Error| {
            status.refused.incr();
            e
        };
        if input.frame.is_empty() {
            let e = Error::new(ErrorKind::LengthMismatch).with_field(field::FRAME_LEN);
            return Err(refuse(&mut self.status, e));
        }
        if input.frame.len() > max {
            let e = Error::out_of_range(
                field::MAX_UNIT_LEN,
                crate::common::len_u64(max),
                crate::common::len_u64(input.frame.len()),
            );
            return Err(refuse(&mut self.status, e));
        }
        if input.truncated && !self.config.protocol.truncated_frames() {
            let e = Error::new(ErrorKind::InvalidField).with_field(field::TRUNCATED_FRAME_LEN);
            return Err(refuse(&mut self.status, e));
        }
        let area = max.saturating_mul(2);
        if out.capacity() < area {
            return Err(Error::buffer_too_small(area));
        }
        let repetitions = match input.qos {
            Qos::Expedited => Repetitions::ONE,
            Qos::SequenceControlled => input.repetitions,
        };
        let mut used = 0;
        let mut first = None;
        if let Unit::Open {
            frames,
            repetitions: held,
            truncated,
        } = self.unit
        {
            // Invariant: `Unit::Open` always holds `frames < max_frames` because reaching
            // `max_frames` below emits immediately and resets the unit to `Unit::Empty`.
            let fits = held == repetitions
                && truncated == input.truncated
                && self.len.saturating_add(input.frame.len()) <= max;
            if !fits {
                let unit = self.emit_open(unit_buf, frames, held, truncated, out, used)?;
                used = unit.unit.end();
                first = Some(unit);
            }
        }
        // Append the frame to the unit in progress.
        let frames = match self.unit {
            Unit::Empty => 1,
            Unit::Open { frames, .. } => frames.saturating_add(1),
        };
        let end = self.len.saturating_add(input.frame.len());
        for (d, s) in unit_buf.iter_mut().skip(self.len).zip(input.frame) {
            *d = *s;
        }
        self.len = end;
        self.unit = Unit::Open {
            frames,
            repetitions,
            truncated: input.truncated,
        };
        self.status.frames_in.incr();
        self.status.pending.set(self.len);
        let second = if frames >= self.config.max_frames || self.len >= max {
            Some(self.emit_open(unit_buf, frames, repetitions, input.truncated, out, used)?)
        } else {
            None
        };
        *actions = match (first, second) {
            (Some(a), Some(b)) => {
                CltuActions::two(CltuOutput::DataUnit(a), CltuOutput::DataUnit(b))
            }
            (Some(a), None) | (None, Some(a)) => CltuActions::one(CltuOutput::DataUnit(a)),
            (None, None) => CltuActions::new(),
        };
        Ok(())
    }

    /// Writes the unit in progress to `out` at `at`, and empties it (LNK-044).
    fn emit<B: OutputBuffer + ?Sized>(
        &mut self,
        unit_buf: &[u8],
        out: &mut B,
        at: usize,
    ) -> Result<Option<DataUnit>> {
        let Unit::Open {
            frames,
            repetitions,
            truncated,
        } = self.unit
        else {
            return Ok(None);
        };
        self.emit_open(unit_buf, frames, repetitions, truncated, out, at)
            .map(Some)
    }

    /// Writes an open unit to `out` at `at`, and empties it (LNK-044).
    fn emit_open<B: OutputBuffer + ?Sized>(
        &mut self,
        unit_buf: &[u8],
        frames: usize,
        repetitions: Repetitions,
        truncated: bool,
        out: &mut B,
        at: usize,
    ) -> Result<DataUnit> {
        let end = at.saturating_add(self.len);
        let dst = out
            .init_range(at, end)
            .ok_or(Error::buffer_too_small(end))?;
        for (d, s) in dst.iter_mut().zip(unit_buf.iter().take(self.len)) {
            *d = *s;
        }
        self.len = 0;
        self.unit = Unit::Empty;
        self.status.units_out.incr();
        self.status.pending.set(0);
        Ok(DataUnit {
            unit: OutRange::new(at, end.saturating_sub(at)),
            frames,
            repetitions,
            truncated,
        })
    }
}

const fn check_capacity(config: &CltuPackerConfig, cap: usize) -> Result<()> {
    if config.max_unit_len > cap {
        Err(Error::new(ErrorKind::CapacityExceeded).with_field(field::MAX_UNIT_LEN))
    } else {
        Ok(())
    }
}

/// The unit buffer of a [`CltuPacker`]: `U` octets, valid when all zero, which is the empty
/// state.
///
/// Requirements: CABI-040 (in-place construction, M4 plan WP-7), LNK-044, LNK-002, LNK-003, LNK-078; docs/04-engines.md §2.3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CltuPackerBuffers<const U: usize> {
    unit: [u8; U],
}

impl<const U: usize> CltuPackerBuffers<U> {
    /// An empty unit.
    ///
    /// Requirements: CABI-040 (in-place construction, M4 plan WP-7), LNK-044, LNK-002, LNK-003, LNK-078; docs/04-engines.md §2.3.
    pub const ZERO: Self = Self { unit: [0; U] };
}

impl<const U: usize> CltuPacker<U> {
    /// A packer with no frame held.
    ///
    /// # Errors
    /// `CapacityExceeded` (`max_unit_len`) if the Maximum Length of Data Unit exceeds `U`.
    ///
    /// Requirements: LNK-044, LNK-002, LNK-003, LNK-078; docs/04-engines.md §2.3.
    pub const fn new(config: CltuPackerConfig) -> Result<Self> {
        match Self::new_head(config) {
            Ok(head) => Ok(Self {
                head,
                bufs: CltuPackerBuffers::ZERO,
            }),
            Err(e) => Err(e),
        }
    }

    /// The offset of the head field, for the in-place build of the C ABI (CABI-040). Not part of
    /// the API.
    #[doc(hidden)]
    pub const HEAD_OFFSET: usize = core::mem::offset_of!(Self, head);
    /// The offset of the buffers field, for the in-place build of the C ABI (CABI-040). Not part
    /// of the API.
    #[doc(hidden)]
    pub const BUFFERS_OFFSET: usize = core::mem::offset_of!(Self, bufs);

    /// The head of a packer with no frame held: the part of [`Self::new`] that is built from the
    /// configuration.
    ///
    /// # Errors
    /// As [`Self::new`].
    ///
    /// Requirements: CABI-040 (in-place construction, M4 plan WP-7), LNK-044, LNK-002, LNK-003, LNK-078; docs/04-engines.md §2.3.
    pub const fn new_head(config: CltuPackerConfig) -> Result<CltuPackerHead> {
        if let Err(e) = check_capacity(&config, U) {
            return Err(e);
        }
        Ok(CltuPackerHead::new(config))
    }

    /// The configuration in force.
    ///
    /// Requirements: LNK-044, LNK-002, LNK-003, LNK-078; docs/04-engines.md §2.3.
    #[must_use]
    pub const fn config(&self) -> &CltuPackerConfig {
        &self.head.config
    }

    /// The status snapshot: counters and occupancy (API-056, LNK-002).
    #[must_use]
    pub const fn status(&self) -> &CltuStatus {
        &self.head.status
    }

    /// Runs one input (API-057). The packer has no timer (API-053).
    ///
    /// An input that fails leaves the unit in progress and the configuration as they were and
    /// writes no action (API-058); the housekeeping counters count a refusal.
    ///
    /// # Errors
    /// - `AddFrame`: `LengthMismatch` (`frame_len`) for an empty frame, `OutOfRange`
    ///   (`max_unit_len`) for a frame longer than a unit, `InvalidField` (`truncated_frame_len`)
    ///   for a truncated frame on a protocol that has none, `BufferTooSmall` if `out` is shorter
    ///   than twice the Maximum Length of Data Unit (LNK-075).
    /// - `Flush`: `BufferTooSmall` if `out` is shorter than the Maximum Length of Data Unit.
    /// - `Reconfigure`: `InvalidConfig` (`link_protocol`) for another protocol (LNK-003),
    ///   `CapacityExceeded` as for [`new`](Self::new).
    pub fn step(
        &mut self,
        input: CltuInput<'_>,
        out: &mut (impl ccsds_core::OutputBuffer + ?Sized),
    ) -> Result<CltuActions> {
        self.head.step(&mut self.bufs.unit, input, out.as_target())
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use ccsds_core::ErrorKind;

    use super::{CltuPackerConfig, CltuPackerHead, CltuProtocol, Repetitions};

    #[test]
    fn emit_open_refuses_short_output_buffer() {
        // req: LNK-075, GEN-020
        #[cfg(feature = "tc")]
        let protocol = CltuProtocol::Tc;
        #[cfg(all(not(feature = "tc"), feature = "uslp"))]
        let protocol = CltuProtocol::Uslp;
        let config = CltuPackerConfig::new(protocol, 1, 8).unwrap();
        let mut head = CltuPackerHead::new(config);
        head.len = 4;
        let buf = [1_u8, 2, 3, 4];
        let mut out = [0_u8; 2];
        let err = head
            .emit_open(&buf, 1, Repetitions::ONE, false, &mut out[..], 0)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BufferTooSmall);
    }
}
