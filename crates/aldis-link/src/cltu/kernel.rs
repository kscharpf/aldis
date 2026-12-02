//! Non-generic state-machine kernel for [`super::CltuPacker`] (LNK-044, LNK-002, LNK-003,
//! LNK-074, LNK-075, LNK-078).
//!
//! Separating the protocol-agnostic state machine from `<P: CltuProtocol, const U: usize>`
//! compiles the unit-packing logic once instead of once per protocol and buffer capacity.

use aldis_core::engine::OutRange;
use aldis_core::{Error, ErrorKind, OutputBuffer, Result, field};

use super::{CltuActions, CltuOutput, CltuStatus, DataUnit, FrameIn, Repetitions, Unit};
use crate::common::Qos;

/// Protocol-independent limits and capabilities of a `CltuPacker` instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CltuLimits {
    pub(super) max_frames: usize,
    pub(super) max_unit_len: usize,
    pub(super) truncated_frames: bool,
}

/// Non-generic input to [`CltuKernel::step`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum KernelInput<'a> {
    AddFrame(FrameIn<'a>),
    Flush,
    Reconfigure,
}

/// Protocol- and capacity-independent state of a `CltuPacker`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CltuKernel {
    len: usize,
    unit: Unit,
    status: CltuStatus,
}

impl CltuKernel {
    /// An empty kernel with zeroed counters.
    pub(super) const fn new() -> Self {
        Self {
            len: 0,
            unit: Unit::Empty,
            status: CltuStatus::ZERO,
        }
    }

    /// The status snapshot.
    pub(super) const fn status(&self) -> &CltuStatus {
        &self.status
    }

    /// Runs one input against `unit_buf` and writes any completed data units into `out`.
    pub(super) fn step<B: OutputBuffer + ?Sized>(
        &mut self,
        unit_buf: &mut [u8],
        limits: CltuLimits,
        input: KernelInput<'_>,
        out: &mut B,
    ) -> Result<CltuActions> {
        let mut actions = CltuActions::new();
        match input {
            KernelInput::AddFrame(frame) => {
                self.add_frame(unit_buf, limits, &frame, out, &mut actions)?;
            }
            KernelInput::Flush => {
                let area = limits.max_unit_len;
                if out.capacity() < area {
                    return Err(Error::buffer_too_small(area));
                }
                if let Some(unit) = self.emit(unit_buf, out, 0)? {
                    actions = CltuActions::one(CltuOutput::DataUnit(unit));
                }
            }
            KernelInput::Reconfigure => {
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
        limits: CltuLimits,
        input: &FrameIn<'_>,
        out: &mut B,
        actions: &mut CltuActions,
    ) -> Result<()> {
        let max = limits.max_unit_len;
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
        if input.truncated && !limits.truncated_frames {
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
        let second = if frames >= limits.max_frames || self.len >= max {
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

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use aldis_core::ErrorKind;

    use super::{CltuKernel, Repetitions};

    #[test]
    fn emit_open_refuses_short_output_buffer() {
        // req: LNK-075, GEN-020
        let mut kernel = CltuKernel::new();
        kernel.len = 4;
        let buf = [1_u8, 2, 3, 4];
        let mut out = [0_u8; 2];
        let err = kernel
            .emit_open(&buf, 1, Repetitions::ONE, false, &mut out[..], 0)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BufferTooSmall);
    }
}
