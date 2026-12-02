//! Non-generic state-machine kernel for [`super::PacketGenerator`] (LNK-010…LNK-015, LNK-002,
//! LNK-003, LNK-074, LNK-075).
//!
//! Separating packet queueing, idle completion, and release-deadline state from
//! `<P: PacketProtocol, const D: usize, const Q: usize>` compiles the generation logic once
//! instead of once per protocol and buffer capacity.

use aldis_core::time::{Duration, Instant};
use aldis_core::{Error, ErrorKind, Result, field};

use super::{GeneratorStatus, MIN_SPACE_IDLE, head_packet_len};
use crate::common::{IdlePacketKind, IdlePolicy, ValidPvns};
use crate::packet::{self, Kind, Length};
use crate::protocol::{IdleField, Pointer};

/// Protocol-independent parameters of a `PacketGenerator`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct GeneratorParams {
    pub(super) field_len: usize,
    pub(super) header_len: usize,
    pub(super) valid_pvns: ValidPvns,
    pub(super) max_packet_len: usize,
    pub(super) release_deadline: Option<Duration>,
    pub(super) idle_policy: IdlePolicy,
    pub(super) idle_packet_kind: IdlePacketKind,
    pub(super) idle_pattern: u8,
    pub(super) idle_field: IdleField,
}

impl GeneratorParams {
    const fn zone_len(self) -> usize {
        self.field_len.saturating_sub(self.header_len)
    }
}

/// What `Release` will emit, decided before touching the output area.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReleasePlan {
    /// Nothing is releasable and no idle field is due.
    None,
    /// The started/full field is releasable with this pointer.
    Releasable(Pointer),
    /// An idle field is emitted under `IdlePolicy::IdleField` with this pointer.
    IdleField(Pointer),
}

/// Protocol- and capacity-independent state of a `PacketGenerator`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct GeneratorKernel {
    fill: usize,
    first_start: Option<usize>,
    started: Option<Instant>,
    releasable: bool,
    queue_len: usize,
    tail: usize,
    status: GeneratorStatus,
}

impl GeneratorKernel {
    /// An empty kernel with zeroed counters.
    pub(super) const fn new() -> Self {
        Self {
            fill: 0,
            first_start: None,
            started: None,
            releasable: false,
            queue_len: 0,
            tail: 0,
            status: GeneratorStatus::ZERO,
        }
    }

    /// The status snapshot.
    pub(super) const fn status(&self) -> &GeneratorStatus {
        &self.status
    }

    /// The earliest instant at which `Timeout` must be fed (API-053, LNK-012).
    pub(super) fn next_deadline(&self, release_deadline: Option<Duration>) -> Option<Instant> {
        let deadline = release_deadline?;
        match (self.started, self.releasable) {
            (Some(at), false) => Some(at.saturating_add(deadline)),
            _ => None,
        }
    }

    /// `Timeout` (LNK-012, API-053): marks the started field releasable at its deadline and
    /// changes nothing before it.
    pub(super) fn timeout(&mut self, release_deadline: Option<Duration>, now: Instant) {
        if let Some(due) = self.next_deadline(release_deadline)
            && now >= due
        {
            self.releasable = true;
        }
    }

    /// Resets the field and queue on `Reconfigure`; returns the number of octets discarded.
    pub(super) const fn reconfigure(&mut self) -> usize {
        let octets = self.fill.saturating_add(self.queue_len);
        self.reset_field();
        self.queue_len = 0;
        self.tail = 0;
        self.status.discarded_octets.add(octets);
        self.refresh_occupancy();
        octets
    }

    const fn refresh_occupancy(&mut self) {
        self.status.queue.set(self.queue_len);
        self.status.field.set(self.fill);
    }

    const fn reset_field(&mut self) {
        self.fill = 0;
        self.first_start = None;
        self.started = None;
        self.releasable = false;
    }

    /// Whether the field being assembled starts with the continuation of a packet that began in
    /// an earlier field (LNK-011, LNK-014).
    const fn continues_a_packet(&self) -> bool {
        self.fill > 0
            && match self.first_start {
                Some(offset) => offset > 0,
                None => true,
            }
    }

    /// Decides what `Release` will emit and computes its `Pointer` before touching `out`.
    pub(super) const fn plan_release(&self, params: GeneratorParams) -> ReleasePlan {
        if self.releasable {
            let zone_len = params.zone_len();
            let pointer = match self.first_start {
                Some(n) => Pointer::StartsAt(n),
                None if self.fill >= zone_len => Pointer::NoStart,
                None => Pointer::StartsAt(self.fill),
            };
            ReleasePlan::Releasable(pointer)
        } else if matches!(params.idle_policy, IdlePolicy::IdleField) && !self.continues_a_packet()
        {
            let pointer = match params.idle_field {
                IdleField::Packets => Pointer::StartsAt(0),
                IdleField::Pattern => Pointer::OnlyIdle,
            };
            ReleasePlan::IdleField(pointer)
        } else {
            ReleasePlan::None
        }
    }

    /// `SubmitPacket` (LNK-010, LNK-011, LNK-015).
    pub(super) fn submit(
        &mut self,
        zone: &mut [u8],
        queue: &mut [u8],
        params: GeneratorParams,
        packet: &[u8],
        now: Instant,
    ) -> Result<()> {
        if let Err(e) = Self::check_packet(params, packet) {
            self.status.refused.incr();
            return Err(e);
        }
        let zone_len = params.zone_len();
        let room = if self.releasable {
            0
        } else {
            zone_len.saturating_sub(self.fill)
        };
        let free = room.saturating_add(queue.len().saturating_sub(self.queue_len));
        if packet.len() > free {
            self.status.would_block.incr();
            return Err(Error::new(ErrorKind::WouldBlock));
        }
        let into_field = room.min(packet.len());
        // `into_field <= packet.len()` by `min` above, so `split_at_checked` never returns `None`.
        let (head, rest) = packet.split_at_checked(into_field).unwrap_or((&[], packet));
        if !head.is_empty() {
            self.first_start.get_or_insert(self.fill);
            self.append_to_zone(zone, head);
            self.started.get_or_insert(now);
            self.releasable = self.fill >= zone_len;
        }
        if !rest.is_empty() {
            if !head.is_empty() {
                // The rest of a packet that began in the field is a continuation: it is the
                // only content of the queue, because a field with room takes the whole packet.
                self.tail = rest.len();
            }
            self.append_to_queue(queue, rest);
        }
        self.status.packets_in.incr();
        self.refresh_occupancy();
        Ok(())
    }

    /// The checks of `SubmitPacket` that depend on the packet only (LNK-010).
    fn check_packet(params: GeneratorParams, packet: &[u8]) -> Result<()> {
        let kind = packet
            .first()
            .and_then(|&b| packet::kind_of(b))
            .filter(|k| match k {
                #[cfg(feature = "spp")]
                Kind::Space => params.valid_pvns.space(),
                #[cfg(feature = "epp")]
                Kind::Encapsulation => params.valid_pvns.encapsulation(),
            })
            .ok_or(Error::new(ErrorKind::InvalidField).with_field(field::PACKET_VERSION))?;
        match packet::length(kind, packet) {
            Length::Total(n) if n == packet.len() => {}
            Length::Total(_) | Length::More | Length::Invalid => {
                return Err(Error::new(ErrorKind::LengthMismatch).with_field(field::PACKET_LEN));
            }
        }
        if packet.len() > params.max_packet_len {
            return Err(Error::out_of_range(
                field::MAX_PACKET_LEN,
                crate::common::len_u64(params.max_packet_len),
                crate::common::len_u64(packet.len()),
            ));
        }
        Ok(())
    }

    /// Writes the releasable field's packet zone into `dst_zone`, advances the queue into the
    /// next field, and updates counters (LNK-011…LNK-013).
    pub(super) fn write_releasable(
        &mut self,
        zone: &mut [u8],
        queue: &mut [u8],
        params: GeneratorParams,
        dst_zone: &mut [u8],
        now: Instant,
    ) -> Result<()> {
        let (held, completion) = dst_zone
            .split_at_mut_checked(self.fill)
            .ok_or(Error::new(ErrorKind::InternalError))?;
        let mut spill = [0_u8; MIN_SPACE_IDLE];
        let mut spill_len = 0;
        if !completion.is_empty() {
            spill_len = Self::write_idle(params, completion, &mut spill)?;
            self.status.idle_packets.incr();
        }
        for (d, s) in held.iter_mut().zip(zone.iter()) {
            *d = *s;
        }
        self.status.fields_out.incr();
        self.reset_field();
        // `spill_len <= spill.len()` (written by `write_idle` into `spill`).
        let spilled = spill.get(..spill_len).unwrap_or(&[]);
        self.append_to_zone(zone, spilled);
        self.pull_from_queue(zone, queue, params.zone_len())?;
        if self.fill > 0 {
            self.started = Some(now);
        }
        self.releasable = self.fill >= params.zone_len();
        self.refresh_occupancy();
        Ok(())
    }

    /// Writes an idle field's packet zone into `dst_zone` and updates counters (LNK-014).
    pub(super) fn write_idle_field(
        &mut self,
        params: GeneratorParams,
        dst_zone: &mut [u8],
    ) -> Result<()> {
        match params.idle_field {
            IdleField::Packets => {
                let mut none = [0_u8; MIN_SPACE_IDLE];
                Self::write_idle(params, dst_zone, &mut none)?;
            }
            IdleField::Pattern => dst_zone.fill(params.idle_pattern),
        }
        self.status.idle_fields.incr();
        self.status.fields_out.incr();
        Ok(())
    }

    /// Appends octets that fit the packet zone (the caller checked the room).
    fn append_to_zone(&mut self, zone: &mut [u8], octets: &[u8]) {
        for (d, s) in zone.iter_mut().skip(self.fill).zip(octets) {
            *d = *s;
        }
        self.fill = self.fill.saturating_add(octets.len());
    }

    /// Appends octets that fit the queue (the caller checked the room).
    fn append_to_queue(&mut self, queue: &mut [u8], octets: &[u8]) {
        for (d, s) in queue.iter_mut().skip(self.queue_len).zip(octets) {
            *d = *s;
        }
        self.queue_len = self.queue_len.saturating_add(octets.len());
    }

    /// Writes idle packets that fill `completion` exactly, or, for a Space Packet remainder
    /// shorter than a Space Packet Idle Packet, as many octets as it holds of one of 7 octets,
    /// whose rest goes to `spill`. Returns the octets spilled (LNK-013).
    #[cfg_attr(
        not(feature = "spp"),
        expect(
            clippy::needless_pass_by_ref_mut,
            reason = "only a Space Packet idle packet spills"
        )
    )]
    fn write_idle(
        params: GeneratorParams,
        completion: &mut [u8],
        #[cfg_attr(
            not(feature = "spp"),
            expect(unused_variables, reason = "only a Space Packet idle packet spills")
        )]
        spill: &mut [u8],
    ) -> Result<usize> {
        let pattern = params.idle_pattern;
        match params.idle_packet_kind {
            #[cfg(feature = "epp")]
            IdlePacketKind::Encapsulation => {
                aldis_epp::idle(completion.len(), pattern, completion)?;
                Ok(0)
            }
            // Not reachable: the configuration rejects a kind whose PVN is not in the valid set,
            // and the set holds only PVNs of compiled codecs (LNK-013, GEN-009).
            #[cfg(not(feature = "epp"))]
            IdlePacketKind::Encapsulation => Err(Error::new(ErrorKind::InternalError)),
            #[cfg(feature = "spp")]
            IdlePacketKind::SpacePacket => {
                let remainder = completion.len();
                let total = remainder.max(MIN_SPACE_IDLE);
                let cfg = aldis_spp::SppConfig::new(total)?;
                let octet = [pattern];
                let idle = aldis_spp::IdlePacket::new(&cfg, total)?.with_pattern(&octet);
                if remainder >= MIN_SPACE_IDLE {
                    idle.encode(completion)?;
                    return Ok(0);
                }
                let mut whole = [0_u8; MIN_SPACE_IDLE];
                idle.encode(&mut whole)?;
                let (now, later) = whole
                    .split_at_checked(remainder)
                    .ok_or(Error::new(ErrorKind::InternalError))?;
                for (d, s) in completion.iter_mut().zip(now) {
                    *d = *s;
                }
                for (d, s) in spill.iter_mut().zip(later) {
                    *d = *s;
                }
                Ok(later.len())
            }
            // Not reachable, as the arm above.
            #[cfg(not(feature = "spp"))]
            IdlePacketKind::SpacePacket => Err(Error::new(ErrorKind::InternalError)),
        }
    }

    /// Starts the next field with the octets of the queue: the continuation of a packet that
    /// began in the previous field, then whole packets, as far as they go (LNK-011).
    fn pull_from_queue(
        &mut self,
        zone: &mut [u8],
        queue: &mut [u8],
        zone_len: usize,
    ) -> Result<()> {
        // bound: every pass moves at least one octet from the queue or ends the loop, and the
        // queue holds at most `queue.len()` octets.
        while self.fill < zone_len && self.queue_len > 0 {
            let room = zone_len.saturating_sub(self.fill);
            let moved = if self.tail > 0 {
                let n = self.tail.min(room);
                self.tail = self.tail.saturating_sub(n);
                n
            } else {
                let head = queue
                    .get(..self.queue_len)
                    .ok_or(Error::new(ErrorKind::InternalError))?;
                let total = head_packet_len(head)?;
                let n = total.min(room);
                self.first_start.get_or_insert(self.fill);
                self.tail = total.saturating_sub(n);
                n
            };
            self.move_queue_to_zone(zone, queue, moved);
        }
        Ok(())
    }

    /// Moves the first `n` octets of the queue (at most the queue holds) to the end of the
    /// packet zone, and closes the gap.
    fn move_queue_to_zone(&mut self, zone: &mut [u8], queue: &mut [u8], n: usize) {
        let moved = n.min(self.queue_len);
        for (d, s) in zone
            .iter_mut()
            .skip(self.fill)
            .zip(queue.iter().take(moved))
        {
            *d = *s;
        }
        self.fill = self.fill.saturating_add(moved);
        self.queue_len = crate::common::remove_range(queue, self.queue_len, 0, moved);
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use aldis_core::ErrorKind;
    use aldis_core::time::Instant;

    use super::{GeneratorKernel, GeneratorParams};
    use crate::common::{IdlePacketKind, IdlePolicy, ValidPvns};
    use crate::protocol::IdleField;

    fn default_params() -> GeneratorParams {
        #[cfg(feature = "spp")]
        let (valid_pvns, idle_packet_kind) = (ValidPvns::SPACE, IdlePacketKind::SpacePacket);
        #[cfg(all(not(feature = "spp"), feature = "epp"))]
        let (valid_pvns, idle_packet_kind) =
            (ValidPvns::ENCAPSULATION, IdlePacketKind::Encapsulation);
        GeneratorParams {
            field_len: 16,
            header_len: 0,
            valid_pvns,
            max_packet_len: 16,
            release_deadline: None,
            idle_policy: IdlePolicy::Oid,
            idle_packet_kind,
            idle_pattern: 0,
            idle_field: IdleField::Packets,
        }
    }

    #[test]
    fn write_releasable_and_pull_from_queue_refuse_corrupt_invariants() {
        // req: GEN-020, LNK-011
        let params = default_params();
        let mut kernel = GeneratorKernel::new();
        let mut zone = [0_u8; 16];
        let mut queue = [0_u8; 16];
        let mut dst = [0_u8; 4];

        // `fill > dst.len()` triggers split_at_mut_checked error.
        kernel.fill = 8;
        assert_eq!(
            kernel
                .write_releasable(
                    &mut zone,
                    &mut queue,
                    params,
                    &mut dst,
                    Instant::from_micros(0)
                )
                .unwrap_err()
                .kind(),
            ErrorKind::InternalError
        );

        // `queue_len > queue.len()` triggers get(..queue_len) error.
        kernel.fill = 0;
        kernel.queue_len = 32;
        assert_eq!(
            kernel
                .pull_from_queue(&mut zone, &mut queue, 16)
                .unwrap_err()
                .kind(),
            ErrorKind::InternalError
        );
    }
}
