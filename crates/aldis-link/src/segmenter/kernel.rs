//! Non-generic state-machine kernel for [`super::MapSegmenter`] (LNK-040…LNK-043, LNK-002,
//! LNK-003, LNK-012, LNK-074, LNK-075, LNK-078).
//!
//! Separating the queue, blocking, segmentation, and stream-timer state machine from
//! `<P: SegmenterProtocol, const M: usize, const Q: usize>` compiles the engine logic once
//! instead of once per protocol, MAP count, and queue capacity.

use aldis_core::time::Instant;
use aldis_core::{Error, ErrorKind, Result, field};

use super::{
    Entry, Framing, Kind, MAX_ENTRY, PREFIX, Progress, SduPlan, SegmenterService, SegmenterStatus,
    StreamTimer, set_stream_timer,
};
use crate::common::{MapService, Qos};
use crate::packet::{self, Length};

/// Protocol-independent metadata of one configured MAP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct MapMeta {
    pub(super) id: u8,
    pub(super) service: SegmenterService,
    pub(super) max_sdu_len: Option<usize>,
    pub(super) blocking: bool,
}

/// Protocol `QoS` allowances precomputed for the current `NextFdu` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct QosAllowance {
    pub(super) whole_single: bool,
    pub(super) whole_blocked: bool,
    pub(super) first: bool,
}

/// Protocol- and capacity-independent state of a `MapSegmenter`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SegmenterKernel {
    queue_len: usize,
    progress: Progress,
    octets: usize,
    status: SegmenterStatus,
}

impl SegmenterKernel {
    /// An empty kernel with zeroed counters.
    pub(super) const fn new() -> Self {
        Self {
            queue_len: 0,
            progress: Progress::Idle,
            octets: 0,
            status: SegmenterStatus::ZERO,
        }
    }

    /// The status snapshot.
    pub(super) const fn status(&self) -> &SegmenterStatus {
        &self.status
    }

    /// Resets the queue, progress, and stream timers; returns the number of user octets discarded.
    pub(super) fn reconfigure(&mut self, streams: &mut [StreamTimer]) -> usize {
        let octets = self.octets;
        self.queue_len = 0;
        self.progress = Progress::Idle;
        self.octets = 0;
        streams.fill(StreamTimer::IDLE);
        self.status.discarded_octets.add(octets);
        self.status.queue.set(0);
        octets
    }

    /// Records that one FDU or TFDF was handed out.
    pub(super) const fn record_fdu_out(&mut self) {
        self.status.fdus_out.incr();
        self.status.queue.set(self.octets);
    }

    /// The entry that starts at `at`, or `None` past the end of the queue.
    pub(super) fn entry_at(&self, queue: &[u8], at: usize) -> Option<Entry> {
        if at >= self.queue_len {
            return None;
        }
        let &[tag, map, hi, lo] = queue.get(at..)?.first_chunk::<PREFIX>()?;
        Some(Entry {
            at,
            kind: Kind::from_tag(tag)?,
            map,
            len: usize::from(u16::from_be_bytes([hi, lo])),
        })
    }

    /// The entry that holds the octets of the stream of `map`, if any: a stream MAP has at most
    /// one, which later octets are appended to.
    pub(super) fn stream_entry(&self, queue: &[u8], map: u8) -> Option<Entry> {
        let mut at = 0;
        // bound: each pass moves `at` past one entry of the queue, which holds at most `queue.len()` octets.
        while let Some(e) = self.entry_at(queue, at) {
            if e.kind == Kind::Octets && e.map == map {
                return Some(e);
            }
            at = e.end();
        }
        None
    }

    /// The first entry that is a packet or an SDU: the one in progress, or the next to start.
    pub(super) fn first_sdu(&self, queue: &[u8]) -> Option<Entry> {
        let mut at = 0;
        // bound: each pass moves `at` past one entry of the queue, which holds at most `queue.len()` octets.
        while let Some(e) = self.entry_at(queue, at) {
            if e.kind != Kind::Octets {
                return Some(e);
            }
            at = e.end();
        }
        None
    }

    /// Whether the entry is the TFDZ of a stream that `NextFdu` may hand out: full, or due
    /// (LNK-012).
    fn stream_ready(entry: &Entry, zone_len: usize, due_mask: u64) -> bool {
        entry.len >= zone_len || (due_mask.unbounded_shr(u32::from(entry.map)) & 1) != 0
    }

    /// The entry `NextFdu` serves, in the order of the queue: the SDU in progress; else the
    /// first packet or SDU, or stream TFDZ that is ready. A stream TFDZ that is not ready does
    /// not hold the entries behind it (LNK-041, LNK-012).
    pub(super) fn eligible(&self, queue: &[u8], zone_len: usize, due_mask: u64) -> Option<Entry> {
        if matches!(self.progress, Progress::Sending { .. }) {
            return self.first_sdu(queue);
        }
        let mut at = 0;
        // bound: each pass moves `at` past one entry of the queue, which holds at most `queue.len()` octets.
        while let Some(e) = self.entry_at(queue, at) {
            if e.kind != Kind::Octets || Self::stream_ready(&e, zone_len, due_mask) {
                return Some(e);
            }
            at = e.end();
        }
        None
    }

    /// `SubmitPacket`, `SubmitSdu`, `SubmitOctets` (LNK-040, LNK-042).
    #[expect(
        clippy::too_many_arguments,
        reason = "non-generic kernel step taking borrowed queue, stream timers, and pre-looked-up MAP metadata"
    )]
    pub(super) fn submit(
        &mut self,
        queue: &mut [u8],
        streams: &mut [StreamTimer],
        kind: Kind,
        map: Option<(usize, MapMeta)>,
        zone_len: usize,
        data: &[u8],
        now: Instant,
    ) -> Result<()> {
        let (map_index, meta) = match Self::check_submit(kind, map, zone_len, data) {
            Ok(found) => found,
            Err(e) => {
                self.status.refused.incr();
                return Err(e);
            }
        };
        let existing = if kind == Kind::Octets {
            self.stream_entry(queue, meta.id)
        } else {
            None
        };
        // The octets join the entry of their stream; a new entry costs its four octets too.
        let needed = match existing {
            Some(_) => data.len(),
            None => data.len().saturating_add(PREFIX),
        };
        let merged = existing.map_or(0, |e| e.len).saturating_add(data.len());
        if needed > queue.len().saturating_sub(self.queue_len) || merged > MAX_ENTRY {
            self.status.would_block.incr();
            return Err(Error::new(ErrorKind::WouldBlock));
        }
        if let Some(e) = existing {
            self.insert_at(queue, e.end(), data);
            Self::set_len(queue, e.at, merged)?;
        } else {
            let [hi, lo] = u16::try_from(data.len())
                .ok()
                .ok_or(Error::new(ErrorKind::InternalError))?
                .to_be_bytes();
            self.insert_at(queue, self.queue_len, &[kind.tag(), meta.id, hi, lo]);
            self.insert_at(queue, self.queue_len, data);
            if kind == Kind::Octets {
                // The first octet of a TFDZ starts it (LNK-012).
                set_stream_timer(
                    streams,
                    map_index,
                    StreamTimer {
                        started: Some(now),
                        due: false,
                    },
                );
            }
        }
        self.octets = self.octets.saturating_add(data.len());
        self.status.submitted.incr();
        self.status.queue.set(self.octets);
        Ok(())
    }

    /// The checks of a submission that depend on the input only (LNK-040, LNK-042).
    fn check_submit(
        kind: Kind,
        map: Option<(usize, MapMeta)>,
        zone_len: usize,
        data: &[u8],
    ) -> Result<(usize, MapMeta)> {
        let (index, entry) = map.ok_or(Error::new(ErrorKind::UnknownChannel))?;
        let content = Error::new(ErrorKind::InvalidField).with_field(field::DATA_FIELD_CONTENT);
        let served = match (kind, entry.service.kind()) {
            (Kind::Packet, None | Some(MapService::Packets))
            | (Kind::Sdu, None | Some(MapService::Sdu))
            | (Kind::Octets, Some(MapService::OctetStream)) => true,
            (Kind::Packet, Some(MapService::Sdu | MapService::OctetStream))
            | (Kind::Sdu, Some(MapService::Packets | MapService::OctetStream))
            | (Kind::Octets, None | Some(MapService::Packets | MapService::Sdu)) => false,
        };
        if !served {
            return Err(content);
        }
        if data.is_empty() {
            return Err(Error::new(ErrorKind::LengthMismatch).with_field(field::SDU_LEN));
        }
        let out_of_range = |f, limit: usize| {
            Error::out_of_range(
                f,
                crate::common::len_u64(limit),
                crate::common::len_u64(data.len()),
            )
        };
        if kind == Kind::Packet {
            let packet_kind = data
                .first()
                .and_then(|&b| packet::kind_of(b))
                .ok_or(Error::new(ErrorKind::InvalidField).with_field(field::PACKET_VERSION))?;
            match packet::length(packet_kind, data) {
                Length::Total(n) if n == data.len() => {}
                Length::Total(_) | Length::More | Length::Invalid => {
                    return Err(Error::new(ErrorKind::LengthMismatch).with_field(field::PACKET_LEN));
                }
            }
        }
        if kind == Kind::Octets {
            return if data.len() > MAX_ENTRY {
                Err(out_of_range(field::MAX_SDU_LEN, MAX_ENTRY))
            } else {
                Ok((index, entry))
            };
        }
        match entry.max_sdu_len {
            Some(max) if data.len() > max => Err(out_of_range(field::MAX_SDU_LEN, max)),
            None if data.len() > zone_len => Err(out_of_range(field::MAX_FDU_LEN, zone_len)),
            Some(_) | None => Ok((index, entry)),
        }
    }

    /// The octets and the count of the packets of the queue that block with `head` into one
    /// Whole FDU of at most `capacity` octets: `head` and the packets of its MAP behind it.
    fn blocked_run(&self, queue: &[u8], head: &Entry, capacity: usize) -> (usize, usize) {
        let (mut total, mut blocked) = (head.len, 1_usize);
        let mut at = head.end();
        // bound: each pass moves `at` past one entry of the queue.
        while let Some(next) = self.entry_at(queue, at) {
            let fits = total.saturating_add(next.len) <= capacity;
            if next.kind != Kind::Packet || next.map != head.map || !fits {
                break;
            }
            total = total.saturating_add(next.len);
            blocked = blocked.saturating_add(1);
            at = next.end();
        }
        (total, blocked)
    }

    /// Validates `QoS` and framing for `head` before touching `out`.
    pub(super) fn plan_sdu(
        &self,
        queue: &[u8],
        head: &Entry,
        blocking: bool,
        qos: Qos,
        allows: QosAllowance,
        capacity: usize,
    ) -> Result<SduPlan> {
        let unsupported = || Error::new(ErrorKind::InvalidField).with_field(field::QOS);
        match self.progress {
            Progress::Idle if head.len <= capacity => {
                let (mut total, mut blocked) = (head.len, 1_usize);
                if head.kind == Kind::Packet && blocking {
                    (total, blocked) = self.blocked_run(queue, head, capacity);
                }
                let ok = if blocked > 1 {
                    allows.whole_blocked
                } else {
                    allows.whole_single
                };
                if !ok {
                    return Err(unsupported());
                }
                Ok(SduPlan::Whole { total, blocked })
            }
            Progress::Idle => {
                if !allows.first {
                    return Err(unsupported());
                }
                Ok(SduPlan::First)
            }
            Progress::Sending { sent, qos: begun } => {
                if qos != begun {
                    return Err(unsupported());
                }
                let remaining = head.len.saturating_sub(sent);
                if remaining <= capacity {
                    Ok(SduPlan::Last { sent, remaining })
                } else {
                    Ok(SduPlan::Continuing { sent })
                }
            }
        }
    }

    /// Writes the checked SDU plan of `head` into `zone`; returns its framing and the octets
    /// written (LNK-040, LNK-041, LNK-042).
    pub(super) fn write_sdu(
        &mut self,
        queue: &mut [u8],
        head: &Entry,
        qos: Qos,
        capacity: usize,
        plan: &SduPlan,
        zone: &mut [u8],
    ) -> Result<(Framing, usize)> {
        match *plan {
            SduPlan::Whole { total, blocked } => {
                // Write the entries, then drop them from the queue.
                let mut at = head.at;
                let mut written = 0;
                // bound: `blocked` entries are copied, one per pass.
                for _ in 0..blocked {
                    let e = self
                        .entry_at(queue, at)
                        .ok_or(Error::new(ErrorKind::InternalError))?;
                    written = Self::copy_payload(queue, &e, 0, e.len, zone, written);
                    at = e.end();
                }
                self.remove_range(queue, head.at, at.saturating_sub(head.at));
                self.octets = self.octets.saturating_sub(total);
                Ok((Framing::Whole, total))
            }
            SduPlan::First => {
                Self::copy_payload(queue, head, 0, capacity, zone, 0);
                self.progress = Progress::Sending {
                    sent: capacity,
                    qos,
                };
                self.octets = self.octets.saturating_sub(capacity);
                Ok((Framing::First, capacity))
            }
            SduPlan::Last { sent, remaining } => {
                Self::copy_payload(queue, head, sent, remaining, zone, 0);
                self.remove_range(queue, head.at, PREFIX.saturating_add(head.len));
                self.progress = Progress::Idle;
                self.octets = self.octets.saturating_sub(remaining);
                Ok((Framing::Last, remaining))
            }
            SduPlan::Continuing { sent } => {
                Self::copy_payload(queue, head, sent, capacity, zone, 0);
                self.progress = Progress::Sending {
                    sent: sent.saturating_add(capacity),
                    qos,
                };
                self.octets = self.octets.saturating_sub(capacity);
                Ok((Framing::Continuing, capacity))
            }
        }
    }

    /// The TFDZ of the stream in `head`, written into `zone`: the octets that fit, the whole
    /// entry if it does; returns the octets written. A TFDZ started with the octets that remain
    /// starts at `now` (LNK-012, LNK-042).
    pub(super) fn stream_fdu(
        &mut self,
        queue: &mut [u8],
        streams: &mut [StreamTimer],
        head: &Entry,
        map_index: usize,
        zone: &mut [u8],
        now: Instant,
    ) -> Result<usize> {
        let take = head.len.min(zone.len());
        Self::copy_payload(queue, head, 0, take, zone, 0);
        let timer = if take == head.len {
            self.remove_range(queue, head.at, PREFIX.saturating_add(head.len));
            StreamTimer::IDLE
        } else {
            self.remove_range(queue, head.payload(), take);
            Self::set_len(queue, head.at, head.len.saturating_sub(take))?;
            StreamTimer {
                started: Some(now),
                due: false,
            }
        };
        set_stream_timer(streams, map_index, timer);
        self.octets = self.octets.saturating_sub(take);
        Ok(take)
    }

    /// Copies `n` octets of the entry from its octet `from` into `zone` at `to`; returns the
    /// offset after them.
    fn copy_payload(
        queue: &[u8],
        entry: &Entry,
        from: usize,
        n: usize,
        zone: &mut [u8],
        to: usize,
    ) -> usize {
        let start = entry.payload().saturating_add(from);
        for (d, s) in zone
            .iter_mut()
            .skip(to)
            .zip(queue.iter().skip(start).take(n))
        {
            *d = *s;
        }
        to.saturating_add(n)
    }

    /// Writes the length of the entry at `at`.
    fn set_len(queue: &mut [u8], at: usize, len: usize) -> Result<()> {
        let [hi, lo] = u16::try_from(len)
            .ok()
            .ok_or(Error::new(ErrorKind::InternalError))?
            .to_be_bytes();
        for (d, s) in queue.iter_mut().skip(at.saturating_add(2)).zip([hi, lo]) {
            *d = s;
        }
        Ok(())
    }

    /// Removes `n` octets from `at` of the queue and closes the gap, octet by octet (a slice
    /// method that moves a range could panic).
    fn remove_range(&mut self, queue: &mut [u8], at: usize, n: usize) {
        self.queue_len = crate::common::remove_range(queue, self.queue_len, at, n);
    }

    /// Inserts `data` at `at` of the queue, which has room for it, moving the octets after `at`
    /// up, last first, octet by octet.
    fn insert_at(&mut self, queue: &mut [u8], at: usize, data: &[u8]) {
        self.queue_len = crate::common::insert_at(queue, self.queue_len, at, data);
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use aldis_core::ErrorKind;

    use super::{Entry, Kind, SduPlan, SegmenterKernel};
    use crate::common::Qos;

    #[test]
    fn set_len_and_write_sdu_refuse_corrupt_invariants() {
        // req: GEN-020, LNK-040
        let mut kernel = SegmenterKernel::new();
        let mut queue = [0_u8; 16];
        assert_eq!(
            SegmenterKernel::set_len(&mut queue, 0, usize::from(u16::MAX) + 1)
                .unwrap_err()
                .kind(),
            ErrorKind::InternalError
        );
        let entry = Entry {
            at: 0,
            kind: Kind::Sdu,
            map: 0,
            len: 2,
        };
        let mut zone = [0_u8; 8];
        assert_eq!(
            kernel
                .write_sdu(
                    &mut queue,
                    &entry,
                    Qos::SequenceControlled,
                    8,
                    &SduPlan::Whole {
                        total: 2,
                        blocked: 1,
                    },
                    &mut zone,
                )
                .unwrap_err()
                .kind(),
            ErrorKind::InternalError
        );
    }
}
