//! Non-generic state-machine kernel for [`super::PacketExtractor`] (LNK-060…LNK-064, LNK-002,
//! LNK-003, LNK-074, LNK-075).
//!
//! Separating packet reassembly and resynchronisation from
//! `<P: PacketProtocol, const M: usize, const D: usize>` compiles the extraction logic once
//! instead of once per protocol and buffer capacity.

use aldis_core::engine::{Actions, OutRange};
use aldis_core::{Error, ErrorKind, OutputBuffer, Result};

use super::{ExtractionError, ExtractorActions, ExtractorOutput, ExtractorStatus, Look, Mode, Run};
use crate::common::ValidPvns;
use crate::packet::{self, Kind, Length};
use crate::protocol::Pointer;

/// Protocol-independent extraction parameters of a `PacketExtractor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ExtractorParams {
    pub(super) valid_pvns: ValidPvns,
    pub(super) max_packet_len: usize,
    pub(super) deliver_incomplete: bool,
    pub(super) deliver_idle: bool,
    pub(super) delimits_idle_eip: bool,
}

impl ExtractorParams {
    /// Whether a packet whose first octet is `first` is valid: its PVN is in the set, or it is
    /// an Encapsulation Idle Packet on a protocol that delimits one whatever the set
    /// (LNK-062, LNK-063).
    fn accepts(self, first: u8) -> Option<Kind> {
        let kind = packet::kind_of(first)?;
        let valid = match kind {
            #[cfg(feature = "spp")]
            Kind::Space => self.valid_pvns.space(),
            #[cfg(feature = "epp")]
            Kind::Encapsulation => {
                self.valid_pvns.encapsulation()
                    || (self.delimits_idle_eip && packet::is_idle(kind, &[first]))
            }
        };
        valid.then_some(kind)
    }
}

/// The output area and the actions of one input.
pub(super) struct Cx<'a, B: OutputBuffer + ?Sized> {
    pub(super) out: &'a mut B,
    pub(super) used: usize,
    pub(super) actions: ExtractorActions,
    pub(super) run_start: usize,
    pub(super) run_count: usize,
}

impl<B: OutputBuffer + ?Sized> Cx<'_, B> {
    /// Copies `octets` to the next free place of the output area.
    fn write(&mut self, octets: &[u8]) -> Result<OutRange> {
        let start = self.used;
        let end = start.saturating_add(octets.len());
        let dst = self
            .out
            .init_range(start, end)
            .ok_or(Error::buffer_too_small(end))?;
        for (d, s) in dst.iter_mut().zip(octets) {
            *d = *s;
        }
        self.used = end;
        Ok(OutRange::new(start, octets.len()))
    }

    /// Adds a complete packet to the run in progress.
    fn deliver(&mut self, octets: &[u8]) -> Result<()> {
        let range = self.write(octets)?;
        if self.run_count == 0 {
            self.run_start = range.start();
        }
        self.run_count = self.run_count.saturating_add(1);
        Ok(())
    }

    /// Ends the run in progress with its action.
    fn close_run(&mut self) -> Result<()> {
        if self.run_count > 0 {
            let run = OutRange::new(self.run_start, self.used.saturating_sub(self.run_start));
            self.actions.push(ExtractorOutput::Packets {
                run,
                count: self.run_count,
            })?;
            self.run_count = 0;
        }
        Ok(())
    }

    /// Adds an action after the run in progress.
    fn push(&mut self, action: ExtractorOutput) -> Result<()> {
        self.close_run()?;
        self.actions.push(action)
    }
}

/// Protocol- and capacity-independent state of a `PacketExtractor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ExtractorKernel {
    fill: usize,
    total: usize,
    sync: bool,
    status: ExtractorStatus,
}

impl ExtractorKernel {
    /// An unsynchronised kernel with zeroed counters.
    pub(super) const fn new() -> Self {
        Self {
            fill: 0,
            total: 0,
            sync: false,
            status: ExtractorStatus::ZERO,
        }
    }

    /// The status snapshot.
    pub(super) const fn status(&self) -> &ExtractorStatus {
        &self.status
    }

    const fn clear(&mut self) {
        self.fill = 0;
        self.total = 0;
        self.status.assembly.set(0);
    }

    /// Resets the assembly buffer and sync state on `Reconfigure`; returns any discard action.
    pub(super) fn reconfigure(&mut self) -> Result<ExtractorActions> {
        let mut actions = Actions::new();
        let octets = self.fill;
        self.clear();
        self.sync = false;
        if octets > 0 {
            self.status.discarded_octets.add(octets);
            actions.push(ExtractorOutput::Discarded { octets })?;
        }
        Ok(actions)
    }

    /// Processes a parsed data-field zone against `buf` and writes delivered packets to `out`.
    pub(super) fn data_field<B: OutputBuffer + ?Sized>(
        &mut self,
        buf: &mut [u8],
        params: ExtractorParams,
        pointer: Pointer,
        zone: &[u8],
        gap: bool,
        out: &mut B,
    ) -> Result<ExtractorActions> {
        let needed = params
            .max_packet_len
            .saturating_sub(1)
            .saturating_add(zone.len());
        if out.capacity() < needed {
            return Err(Error::buffer_too_small(needed));
        }
        let mut cx = Cx {
            out,
            used: 0,
            actions: Actions::new(),
            run_start: 0,
            run_count: 0,
        };
        self.status.fields_in.incr();
        if gap {
            self.status.gaps.incr();
            self.abandon(buf, params, &mut cx)?;
            self.sync = false;
        }
        self.place(buf, params, pointer, zone, &mut cx)?;
        cx.close_run()?;
        Ok(cx.actions)
    }

    /// Takes the zone of a field by its pointer (LNK-060, LNK-061, LNK-064).
    fn place<B: OutputBuffer + ?Sized>(
        &mut self,
        buf: &mut [u8],
        params: ExtractorParams,
        pointer: Pointer,
        zone: &[u8],
        cx: &mut Cx<'_, B>,
    ) -> Result<()> {
        match pointer {
            // LNK-064: the field is ignored and the packet in progress is kept.
            Pointer::OnlyIdle => Ok(()),
            Pointer::NoStart if !self.sync => Ok(()),
            Pointer::NoStart if self.fill == 0 => {
                // Nothing is in progress, so the next octet must start a packet, but the field
                // says that none starts: the pointer is correct (LNK-060).
                self.raise(ExtractionError::LengthInconsistent, cx)?;
                self.sync = false;
                Ok(())
            }
            Pointer::NoStart => {
                let run = self.run(buf, params, zone, Mode::Continuation, cx)?;
                // A packet that ends inside a field in which none starts disagrees with the
                // pointer (LNK-060, OI-78).
                if run == Run::Early {
                    self.raise(ExtractionError::LengthInconsistent, cx)?;
                }
                self.sync = run == Run::Complete;
                Ok(())
            }
            Pointer::StartsAt(offset) => {
                let (before, from) = zone
                    .split_at_checked(offset)
                    .ok_or(Error::new(ErrorKind::InternalError))?;
                if self.sync {
                    self.continue_to_pointer(buf, params, before, cx)?;
                }
                self.sync = self.run(buf, params, from, Mode::Packets, cx)? != Run::Stopped;
                Ok(())
            }
        }
    }

    /// The octets before the First Header Pointer belong to the packet in progress; the pointer
    /// is correct where they disagree with the length fields (LNK-060, LNK-061).
    fn continue_to_pointer<B: OutputBuffer + ?Sized>(
        &mut self,
        buf: &mut [u8],
        params: ExtractorParams,
        before: &[u8],
        cx: &mut Cx<'_, B>,
    ) -> Result<()> {
        if self.fill == 0 {
            if !before.is_empty() {
                self.raise(ExtractionError::LengthInconsistent, cx)?;
            }
            return Ok(());
        }
        match self.run(buf, params, before, Mode::Continuation, cx)? {
            Run::Early => self.raise(ExtractionError::LengthInconsistent, cx),
            Run::Complete if self.fill > 0 => {
                self.abandon(buf, params, cx)?;
                self.raise(ExtractionError::LengthInconsistent, cx)
            }
            Run::Stopped | Run::Complete => Ok(()),
        }
    }

    /// Feeds `octets` to the packet in progress and, in [`Mode::Packets`], to the packets that
    /// follow it. [`Run::Stopped`] says an extraction error ended the run (LNK-062).
    fn run<B: OutputBuffer + ?Sized>(
        &mut self,
        buf: &mut [u8],
        params: ExtractorParams,
        octets: &[u8],
        mode: Mode,
        cx: &mut Cx<'_, B>,
    ) -> Result<Run> {
        let mut rest = octets;
        // bound: every pass takes at least one octet of `rest` or returns.
        while !rest.is_empty() {
            let want = if self.total > 0 {
                self.total.saturating_sub(self.fill).max(1)
            } else {
                1
            };
            let (take, after) = rest
                .split_at_checked(want.min(rest.len()))
                .ok_or(Error::new(ErrorKind::InternalError))?;
            self.push(buf, take);
            rest = after;
            match self.look(buf, params) {
                Look::More => {}
                Look::Fail(kind) => {
                    self.clear();
                    self.raise(kind, cx)?;
                    return Ok(Run::Stopped);
                }
                Look::Done => {
                    if mode == Mode::Continuation && !rest.is_empty() {
                        self.clear();
                        return Ok(Run::Early);
                    }
                    self.emit(buf, params, cx)?;
                    self.clear();
                }
            }
        }
        Ok(Run::Complete)
    }

    /// Appends octets to the packet in progress.
    fn push(&mut self, buf: &mut [u8], octets: &[u8]) {
        let end = self.fill.saturating_add(octets.len());
        for (d, s) in buf.iter_mut().skip(self.fill).zip(octets) {
            *d = *s;
        }
        self.fill = end;
        self.status.assembly.set(end);
    }

    /// What the octets of the packet in progress say: its PVN as soon as the first octet is
    /// there, its length as soon as the length field is complete (LNK-062).
    pub(super) fn look(&mut self, buf: &[u8], params: ExtractorParams) -> Look {
        // `self.fill <= buf.len()` is maintained by `push`.
        let held = buf.get(..self.fill).unwrap_or(&[]);
        let Some(&first) = held.first() else {
            return Look::More;
        };
        let Some(kind) = params.accepts(first) else {
            return Look::Fail(ExtractionError::InvalidPvn);
        };
        if self.total == 0 {
            match packet::length(kind, held) {
                Length::More => return Look::More,
                Length::Invalid => return Look::Fail(ExtractionError::LengthInconsistent),
                Length::Total(total) if total > params.max_packet_len => {
                    return Look::Fail(ExtractionError::PacketTooLong);
                }
                Length::Total(total) => self.total = total,
            }
        }
        if self.fill >= self.total {
            Look::Done
        } else {
            Look::More
        }
    }

    /// Returns the complete packet in progress, unless it is an idle packet to drop
    /// (LNK-063).
    pub(super) fn emit<B: OutputBuffer + ?Sized>(
        &mut self,
        buf: &[u8],
        params: ExtractorParams,
        cx: &mut Cx<'_, B>,
    ) -> Result<()> {
        // `self.fill <= buf.len()` is maintained by `push`.
        let held = buf.get(..self.fill).unwrap_or(&[]);
        let Some(&first) = held.first() else {
            return Ok(());
        };
        let kind = packet::kind_of(first).ok_or(Error::new(ErrorKind::InternalError))?;
        if packet::is_idle(kind, held) {
            self.status.idle_packets.incr();
            if !params.deliver_idle {
                return Ok(());
            }
        }
        cx.deliver(held)?;
        self.status.packets_out.incr();
        Ok(())
    }

    /// The outcome for the packet in progress that cannot be completed: it is delivered flagged
    /// incomplete if so configured and its header says what it is, else discarded (LNK-061).
    fn abandon<B: OutputBuffer + ?Sized>(
        &mut self,
        buf: &[u8],
        params: ExtractorParams,
        cx: &mut Cx<'_, B>,
    ) -> Result<()> {
        if self.fill == 0 {
            return Ok(());
        }
        // `0 < self.fill <= buf.len()` (guarded above and maintained by `push`).
        let held = buf.get(..self.fill).unwrap_or(&[]);
        let first = held.first().copied().unwrap_or(0);
        let idle = packet::kind_of(first).is_some_and(|k| packet::is_idle(k, held));
        if params.deliver_incomplete && self.total > 0 && !idle {
            cx.close_run()?;
            let range = cx.write(held)?;
            cx.actions.push(ExtractorOutput::IncompletePacket {
                pvn: packet::pvn(first),
                packet: range,
            })?;
            self.status.packets_out.incr();
            self.status.incomplete_out.incr();
        } else {
            let octets = self.fill;
            self.status.discarded_octets.add(octets);
            cx.push(ExtractorOutput::Discarded { octets })?;
        }
        self.clear();
        Ok(())
    }

    /// Counts and returns an extraction error.
    fn raise<B: OutputBuffer + ?Sized>(
        &mut self,
        kind: ExtractionError,
        cx: &mut Cx<'_, B>,
    ) -> Result<()> {
        match kind {
            ExtractionError::PacketTooLong => self.status.packet_too_long.incr(),
            ExtractionError::InvalidPvn => self.status.invalid_pvn.incr(),
            ExtractionError::LengthInconsistent => self.status.length_inconsistent.incr(),
        }
        cx.push(ExtractorOutput::Error(kind))
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use aldis_core::ErrorKind;

    use super::{Cx, ExtractorActions, ExtractorKernel, ExtractorParams, Look, Pointer};
    use crate::common::ValidPvns;

    fn default_params() -> ExtractorParams {
        #[cfg(feature = "spp")]
        let valid_pvns = ValidPvns::SPACE;
        #[cfg(all(not(feature = "spp"), feature = "epp"))]
        let valid_pvns = ValidPvns::ENCAPSULATION;
        ExtractorParams {
            valid_pvns,
            max_packet_len: 16,
            deliver_incomplete: false,
            deliver_idle: false,
            delimits_idle_eip: false,
        }
    }

    #[test]
    fn empty_look_emit_and_corrupt_invariants_are_handled() {
        // req: GEN-020, LNK-060, LNK-062
        let params = default_params();
        let mut kernel = ExtractorKernel::new();
        let mut buf = [0_u8; 16];
        assert_eq!(kernel.look(&buf, params), Look::More);

        let mut out = [0_u8; 2];
        let mut cx = Cx {
            out: &mut out[..],
            used: 0,
            run_start: 0,
            run_count: 0,
            actions: ExtractorActions::new(),
        };
        assert_eq!(kernel.emit(&buf, params, &mut cx), Ok(()));
        assert!(cx.actions.is_empty());

        // Short output buffer in Cx::write.
        assert_eq!(
            cx.write(&[1, 2, 3]).unwrap_err().kind(),
            ErrorKind::BufferTooSmall
        );

        // Out-of-bounds pointer offset in place.
        assert_eq!(
            kernel
                .place(&mut buf, params, Pointer::StartsAt(10), &[0; 4], &mut cx)
                .unwrap_err()
                .kind(),
            ErrorKind::InternalError
        );

        // Invalid PVN byte in emit.
        buf[0] = 0x20;
        kernel.fill = 1;
        assert_eq!(
            kernel.emit(&buf, params, &mut cx).unwrap_err().kind(),
            ErrorKind::InternalError
        );
    }
}
