//! Non-generic state-machine kernel for [`super::MapReassembler`] (LNK-070…LNK-073, LNK-002,
//! LNK-003, LNK-074, LNK-075).
//!
//! Separating SDU assembly, packet-tiling validation, sequence-violation handling, and output
//! writing from `<P: ReassemblerProtocol, const M: usize, const S: usize>` compiles the
//! reassembly logic once instead of once per protocol, MAP count, and buffer capacity.

use aldis_core::engine::{Actions, OutRange};
use aldis_core::{Error, ErrorKind, OutputBuffer, Result, field};

use super::{
    Assembly, MAP_REASSEMBLER_MAX_ACTIONS, ReassemblerStatus, ReassemblyEvent, Unit, check_packets,
    count_packets_of, set_assembly,
};
use crate::common::MapService;

/// Protocol-independent metadata of a configured MAP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct MapMeta {
    pub(super) service: MapService,
    pub(super) max_sdu_len: usize,
}

impl MapMeta {
    const fn max_sdu(self) -> Option<usize> {
        match self.service {
            MapService::OctetStream => None,
            MapService::Packets | MapService::Sdu => Some(self.max_sdu_len),
        }
    }
}

/// Non-generic action emitted by [`ReassemblerKernel`], mapped to [`super::ReassemblerOutput`]
/// by the thin protocol wrapper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum KernelAction {
    /// A reassembly event; `use_gap_map` selects the gap-named MAP when `true`.
    Event {
        event: ReassemblyEvent,
        use_gap_map: bool,
    },
    /// A reassembled SDU in the output area.
    Sdu { sdu: OutRange },
    /// Complete packets in the output area.
    Packets { run: OutRange, count: usize },
    /// Octets of a stream in the output area.
    StreamData { data: OutRange, after_gap: bool },
}

/// Non-generic action list of [`ReassemblerKernel`].
pub(super) type KernelActions = Actions<KernelAction, MAP_REASSEMBLER_MAX_ACTIONS>;

/// The output area and non-generic actions of one input.
struct Cx<'a, B: OutputBuffer + ?Sized> {
    out: &'a mut B,
    actions: KernelActions,
}

impl<B: OutputBuffer + ?Sized> Cx<'_, B> {
    /// Copies `head` then `tail` to the start of the output area; returns their range.
    fn write(&mut self, head: &[u8], tail: &[u8]) -> Result<OutRange> {
        let total = head.len().saturating_add(tail.len());
        let dst = self
            .out
            .init_range(0, total)
            .ok_or(Error::buffer_too_small(total))?;
        for (d, s) in dst.iter_mut().zip(head.iter().chain(tail)) {
            *d = *s;
        }
        Ok(OutRange::new(0, total))
    }
}

/// Protocol- and capacity-independent state of a `MapReassembler`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ReassemblerKernel {
    status: ReassemblerStatus,
}

impl ReassemblerKernel {
    /// A kernel with zeroed counters.
    pub(super) const fn new() -> Self {
        Self {
            status: ReassemblerStatus::ZERO,
        }
    }

    /// The status snapshot.
    pub(super) const fn status(&self) -> &ReassemblerStatus {
        &self.status
    }

    /// Records a refused input in housekeeping counters.
    pub(super) const fn record_refused(&mut self) {
        self.status.refused.incr();
    }

    /// Resets all assembly slots on `Reconfigure`; returns the number of octets discarded.
    pub(super) fn reconfigure(&mut self, slots: &mut [Assembly]) -> usize {
        let octets = slots.iter().map(|s| s.held()).sum::<usize>();
        slots.fill(Assembly::Idle);
        self.status.discarded_octets.add(octets);
        self.status.assembly.set(0);
        octets
    }

    /// Checks a parsed FDU for a configured MAP before any state change (API-058).
    pub(super) fn check(
        meta: MapMeta,
        unit: Unit<'_>,
        fixed_length: bool,
        gap: bool,
        slot: Assembly,
        buf: &[u8],
        area: usize,
    ) -> Result<()> {
        let rule = Error::new(ErrorKind::InvalidField).with_field(field::TFDZ_CONSTRUCTION_RULE);
        let data = match unit {
            Unit::Idle => return Ok(()),
            Unit::Stream(data) => {
                if meta.service != MapService::OctetStream {
                    return Err(rule);
                }
                data
            }
            Unit::Whole(data) | Unit::First(data) | Unit::Continuing(data) | Unit::Last(data) => {
                let fixed_ok = !fixed_length || meta.service == MapService::Sdu;
                if meta.service == MapService::OctetStream || !fixed_ok {
                    return Err(rule);
                }
                data
            }
        };
        // An octet stream assembles nothing: it needs the octets of the FDU only.
        let held_max = meta.max_sdu().map_or(0, |max| max.saturating_sub(1));
        let needed = held_max.saturating_add(data.len());
        if area < needed {
            return Err(Error::buffer_too_small(needed));
        }
        if meta.service == MapService::Packets {
            let held = slot.held();
            let active = buf
                .get(..held)
                .ok_or(Error::new(ErrorKind::InternalError))?;
            check_packets(unit, gap, active, meta.max_sdu_len)?;
        }
        Ok(())
    }

    /// Applies a validated FDU after any protocol-level gap sweep; returns the emitted actions.
    pub(super) fn apply_fdu<B: OutputBuffer + ?Sized>(
        &mut self,
        slots: &mut [Assembly],
        gap_discarded: usize,
        target: Option<(usize, MapMeta, &mut [u8])>,
        unit: Unit<'_>,
        gap: bool,
        out: &mut B,
    ) -> Result<KernelActions> {
        let mut cx = Cx {
            out,
            actions: Actions::new(),
        };
        self.status.fdus_in.incr();
        if gap_discarded > 0 {
            self.status.discarded_octets.add(gap_discarded);
            self.refresh_occupancy(slots);
            self.event(ReassemblyEvent::GapDiscard, true, &mut cx)?;
        }
        match target {
            None => self.event(ReassemblyEvent::UnknownMap, false, &mut cx)?,
            Some((index, meta, buf)) => {
                self.apply_map(slots, index, meta, buf, unit, gap, &mut cx)?;
            }
        }
        Ok(cx.actions)
    }

    /// Counts and appends a reassembly event.
    fn event<B: OutputBuffer + ?Sized>(
        &mut self,
        event: ReassemblyEvent,
        use_gap_map: bool,
        cx: &mut Cx<'_, B>,
    ) -> Result<()> {
        match event {
            ReassemblyEvent::GapDiscard => self.status.gap_discards.incr(),
            ReassemblyEvent::SequenceViolation => self.status.sequence_violations.incr(),
            ReassemblyEvent::UnknownMap => self.status.unknown_maps.incr(),
            ReassemblyEvent::SduTooLong => self.status.sdus_too_long.incr(),
        }
        cx.actions.push(KernelAction::Event { event, use_gap_map })
    }

    fn refresh_occupancy(&mut self, slots: &[Assembly]) {
        let held = slots.iter().map(|s| s.held()).sum::<usize>();
        self.status.assembly.set(held);
    }

    fn held(slots: &[Assembly], index: usize) -> usize {
        slots.get(index).map_or(0, |s| s.held())
    }

    /// Drops the SDU in progress of a MAP, counting its octets; returns whether there was one.
    fn drop_partial(&mut self, slots: &mut [Assembly], index: usize) -> bool {
        let held = Self::held(slots, index);
        set_assembly(slots, index, Assembly::Idle);
        self.status.discarded_octets.add(held);
        self.refresh_occupancy(slots);
        held > 0
    }

    /// Takes the unit of a configured MAP (LNK-070, LNK-071, LNK-072).
    #[expect(
        clippy::too_many_arguments,
        reason = "non-generic MAP unit state transition taking borrowed slots, MAP buffer, and output context"
    )]
    fn apply_map<B: OutputBuffer + ?Sized>(
        &mut self,
        slots: &mut [Assembly],
        index: usize,
        meta: MapMeta,
        buf: &mut [u8],
        unit: Unit<'_>,
        gap: bool,
        cx: &mut Cx<'_, B>,
    ) -> Result<()> {
        // Only an octet stream (and an idle TFDF) has no maximum, and uses none.
        let max = match unit {
            Unit::Stream(_) | Unit::Idle => 0,
            Unit::Whole(_) | Unit::First(_) | Unit::Continuing(_) | Unit::Last(_) => {
                meta.max_sdu().unwrap_or(0)
            }
        };
        let in_progress = Self::held(slots, index) > 0;
        let violation = ReassemblyEvent::SequenceViolation;
        let too_long = ReassemblyEvent::SduTooLong;
        match unit {
            Unit::Idle => Ok(()),
            Unit::Stream(data) => {
                let range = cx.write(&[], data)?;
                self.status.delivered.incr();
                cx.actions.push(KernelAction::StreamData {
                    data: range,
                    after_gap: gap,
                })
            }
            Unit::Whole(data) => {
                if self.drop_partial(slots, index) {
                    self.event(violation, false, cx)?;
                }
                if data.len() > max {
                    return self.event(too_long, false, cx);
                }
                Self::deliver(&mut self.status, meta.service, &[], data, cx)
            }
            Unit::First(data) => {
                if self.drop_partial(slots, index) {
                    self.event(violation, false, cx)?;
                }
                if data.len() > max {
                    return self.event(too_long, false, cx);
                }
                self.append(slots, index, buf, 0, data)
            }
            Unit::Continuing(data) => {
                let held = Self::held(slots, index);
                if !in_progress {
                    return self.event(violation, false, cx);
                }
                if held.saturating_add(data.len()) > max {
                    self.drop_partial(slots, index);
                    return self.event(too_long, false, cx);
                }
                self.append(slots, index, buf, held, data)
            }
            Unit::Last(data) => {
                let held = Self::held(slots, index);
                if !in_progress {
                    return self.event(violation, false, cx);
                }
                if held.saturating_add(data.len()) > max {
                    self.drop_partial(slots, index);
                    return self.event(too_long, false, cx);
                }
                let active = buf
                    .get(..held)
                    .ok_or(Error::new(ErrorKind::InternalError))?;
                let result = Self::deliver(&mut self.status, meta.service, active, data, cx);
                set_assembly(slots, index, Assembly::Idle);
                self.refresh_occupancy(slots);
                result
            }
        }
    }

    /// Appends `data` to the SDU of a MAP, which holds `held` octets.
    fn append(
        &mut self,
        slots: &mut [Assembly],
        index: usize,
        buf: &mut [u8],
        held: usize,
        data: &[u8],
    ) -> Result<()> {
        let end = held.saturating_add(data.len());
        let dst = buf
            .get_mut(held..end)
            .ok_or(Error::new(ErrorKind::InternalError))?;
        for (d, s) in dst.iter_mut().zip(data) {
            *d = *s;
        }
        set_assembly(slots, index, Assembly::Building { len: end });
        self.refresh_occupancy(slots);
        Ok(())
    }

    /// Delivers `head` then `tail` as an SDU or as packets, by the service of the MAP.
    fn deliver<B: OutputBuffer + ?Sized>(
        status: &mut ReassemblerStatus,
        service: MapService,
        head: &[u8],
        tail: &[u8],
        cx: &mut Cx<'_, B>,
    ) -> Result<()> {
        let range = cx.write(head, tail)?;
        match service {
            MapService::Packets => {
                let count = count_packets_of(head, tail)?;
                status.delivered.add(count);
                cx.actions.push(KernelAction::Packets { run: range, count })
            }
            MapService::Sdu | MapService::OctetStream => {
                status.delivered.incr();
                cx.actions.push(KernelAction::Sdu { sdu: range })
            }
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use aldis_core::ErrorKind;

    use super::{Assembly, Cx, KernelActions, MapMeta, ReassemblerKernel, Unit};
    use crate::common::MapService;

    #[test]
    fn check_append_and_cx_write_refuse_corrupt_invariants() {
        // req: GEN-020, LNK-070, LNK-075
        let meta = MapMeta {
            service: MapService::Packets,
            max_sdu_len: 16,
        };
        let mut buf = [0_u8; 4];
        // `held > buf.len()` triggers `buf.get(..held)` error in `check`.
        assert_eq!(
            ReassemblerKernel::check(
                meta,
                Unit::Whole(&[1, 2]),
                false,
                false,
                Assembly::Building { len: 8 },
                &buf,
                32,
            )
            .unwrap_err()
            .kind(),
            ErrorKind::InternalError
        );

        // `append` beyond buffer capacity returns `InternalError`.
        let mut kernel = ReassemblerKernel::new();
        let mut slots = [Assembly::Idle; 1];
        assert_eq!(
            kernel
                .append(&mut slots, 0, &mut buf, 2, &[1, 2, 3, 4])
                .unwrap_err()
                .kind(),
            ErrorKind::InternalError
        );

        // Short output buffer in `Cx::write`.
        let mut out = [0_u8; 2];
        let mut cx = Cx {
            out: &mut out[..],
            actions: KernelActions::new(),
        };
        assert_eq!(
            cx.write(&[1, 2], &[3]).unwrap_err().kind(),
            ErrorKind::BufferTooSmall
        );
    }
}
