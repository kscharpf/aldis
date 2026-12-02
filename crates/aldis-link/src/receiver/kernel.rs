//! Non-generic state-machine kernel for [`super::FrameReceiver`] (LNK-050…LNK-054, LNK-002,
//! LNK-003, LNK-074, LNK-075, LNK-077, LNK-079).
//!
//! Separating per-VC count tracking, gap/cycle state, output-area writing, and status/digest
//! accounting from `<P: ReceiveProtocol, const V: usize>` compiles the reception mechanics once
//! instead of once per protocol and VC capacity.

use aldis_core::engine::OutRange;
use aldis_core::integrity::{StateDigest, StateHasher};
use aldis_core::{Error, ErrorKind, OutputBuffer, Result, field};

use super::{DiscardReason, ReceiverStatus, Track, advance, discard_counter};

/// Per-VC tracking state of one configured slot in [`super::FrameReceiver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SlotState {
    /// The expected next VC count of the Sequence-Controlled Service (the only count of TM and
    /// AOS).
    pub(super) expect_sequence: Option<u64>,
    /// The expected next VC count of the Expedited Service (USLP, Bypass Flag 1).
    pub(super) expect_expedited: Option<u64>,
    /// The Cycle Use Flag of the last AOS frame counted for the VC.
    pub(super) cycle: Option<bool>,
    /// A gap was detected and no data field has been delivered since (LNK-051).
    pub(super) pending_gap: bool,
}

impl SlotState {
    /// An uninitialized slot that has seen no frame.
    pub(super) const EMPTY: Self = Self {
        expect_sequence: None,
        expect_expedited: None,
        cycle: None,
        pending_gap: false,
    };
}

/// Non-generic output-area writer for [`super::FrameContext`].
pub(super) struct OutWriter<'a, B: OutputBuffer + ?Sized> {
    out: &'a mut B,
    used: usize,
}

impl<'a, B: OutputBuffer + ?Sized> OutWriter<'a, B> {
    /// Creates a writer starting at offset 0 of `out`.
    pub(super) const fn new(out: &'a mut B) -> Self {
        Self { out, used: 0 }
    }

    /// Bytes written so far.
    pub(super) const fn used(&self) -> usize {
        self.used
    }

    /// Total capacity of the backing output buffer.
    pub(super) fn capacity(&self) -> usize {
        self.out.capacity()
    }

    /// Copies `octets` to the next free place of the output area.
    pub(super) fn put(&mut self, octets: &[u8]) -> Result<OutRange> {
        self.put_with(octets, octets.len(), |_, s| s)
    }

    /// Copies the first `bits` bits of `octets` (LNK-077): unused bits of the last octet are 0.
    #[cfg(feature = "aos")]
    pub(super) fn put_bits(&mut self, octets: &[u8], bits: usize) -> Result<OutRange> {
        let len = bits.div_ceil(8);
        let keep = match bits % 8 {
            0 => 0xFF,
            1 => 0x80,
            2 => 0xC0,
            3 => 0xE0,
            4 => 0xF0,
            5 => 0xF8,
            6 => 0xFC,
            _ => 0xFE,
        };
        self.put_with(octets, len, move |i, s| {
            if i.saturating_add(1) == len {
                s & keep
            } else {
                s
            }
        })
    }

    fn put_with(
        &mut self,
        octets: &[u8],
        len: usize,
        map: impl Fn(usize, u8) -> u8,
    ) -> Result<OutRange> {
        let start = self.used;
        let end = start.saturating_add(len);
        let dst = self
            .out
            .init_range(start, end)
            .ok_or(Error::buffer_too_small(end))?;
        for (i, (d, s)) in dst.iter_mut().zip(octets).enumerate() {
            *d = map(i, *s);
        }
        self.used = end;
        Ok(OutRange::new(start, len))
    }
}

/// Copies a raw Insert Zone slice from `octets[start..start+len]` into `out` after checking
/// `needed` capacity (LNK-079).
pub(super) fn write_raw_insert<B: OutputBuffer + ?Sized>(
    octets: &[u8],
    start: usize,
    len: usize,
    needed: usize,
    out: &mut B,
) -> Result<OutRange> {
    let sdu = octets
        .get(start..start.saturating_add(len))
        .ok_or(Error::new(ErrorKind::LengthMismatch).with_field(field::INSERT_ZONE_LEN))?;
    let dst = (out.capacity() >= needed)
        .then(|| out.init_range(0, len))
        .flatten()
        .ok_or(Error::buffer_too_small(needed))?;
    for (d, s) in dst.iter_mut().zip(sdu) {
        *d = *s;
    }
    Ok(OutRange::new(0, len))
}

/// Protocol- and capacity-independent state of a `FrameReceiver`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ReceiverKernel {
    pub(super) mc: Option<u64>,
    pub(super) status: ReceiverStatus,
}

impl ReceiverKernel {
    /// A kernel that has seen no frame.
    pub(super) const fn new() -> Self {
        Self {
            mc: None,
            status: ReceiverStatus::ZERO,
        }
    }

    /// Records the housekeeping counter for `track` and returns `track`.
    #[cfg_attr(
        not(any(feature = "tm", feature = "aos", feature = "uslp")),
        expect(
            dead_code,
            reason = "TC has no frame-count tracking here (GEN-009 subsets)"
        )
    )]
    pub(super) const fn record_track(&mut self, track: Track) -> Track {
        match track {
            Track::InSequence => {}
            Track::Gap(_) => self.status.gaps.incr(),
            Track::Discontinuity => self.status.count_discontinuities.incr(),
        }
        track
    }

    /// Advances the master channel frame count and updates counters (LNK-051).
    #[cfg_attr(
        not(feature = "tm"),
        expect(
            dead_code,
            reason = "only TM counts the master channel (GEN-009 subsets)"
        )
    )]
    pub(super) fn count_mc(&mut self, value: u64, bits: u32) -> Track {
        let track = advance(&mut self.mc, value, bits);
        self.record_track(track)
    }

    /// Advances the VC frame count at `pos` and updates counters (LNK-051).
    #[cfg_attr(
        not(any(feature = "tm", feature = "aos", feature = "uslp")),
        expect(dead_code, reason = "TC has no VC Frame Count here (GEN-009 subsets)")
    )]
    pub(super) fn count_vc(
        &mut self,
        slots: &mut [SlotState],
        pos: Option<usize>,
        expedited: bool,
        value: u64,
        bits: u32,
    ) -> Track {
        let Some(slot) = pos.and_then(|i| slots.get_mut(i)) else {
            return Track::InSequence;
        };
        let expect = if expedited {
            &mut slot.expect_expedited
        } else {
            &mut slot.expect_sequence
        };
        let track = advance(expect, value, bits);
        self.record_track(track)
    }

    /// Records the Cycle Use Flag of an AOS frame at `pos` (OI-78).
    #[cfg(feature = "aos")]
    pub(super) fn change_cycle_use(
        slots: &mut [SlotState],
        pos: Option<usize>,
        flag: bool,
    ) -> bool {
        let Some(slot) = pos.and_then(|i| slots.get_mut(i)) else {
            return false;
        };
        let changed = slot.cycle.is_some_and(|last| last != flag);
        slot.cycle = Some(flag);
        if changed {
            slot.expect_sequence = None;
        }
        changed
    }

    /// Flags the next data field delivered for slot `pos` with a gap (LNK-051).
    #[cfg_attr(
        not(any(feature = "tm", feature = "aos", feature = "uslp")),
        expect(dead_code, reason = "TC has no VC Frame Count here (GEN-009 subsets)")
    )]
    pub(super) fn mark_gap(slots: &mut [SlotState], pos: Option<usize>) {
        if let Some(slot) = pos.and_then(|i| slots.get_mut(i)) {
            slot.pending_gap = true;
        }
    }

    /// Returns and clears the pending gap flag of slot `pos` (LNK-051).
    #[cfg_attr(
        not(any(feature = "tm", feature = "aos", feature = "uslp")),
        expect(dead_code, reason = "TC has no VC Frame Count here (GEN-009 subsets)")
    )]
    pub(super) fn take_gap(slots: &mut [SlotState], pos: Option<usize>) -> bool {
        pos.and_then(|i| slots.get_mut(i))
            .is_some_and(|slot| core::mem::take(&mut slot.pending_gap))
    }

    /// Increments the discard counter for `reason`.
    pub(super) const fn record_discard(&mut self, reason: DiscardReason) {
        discard_counter(&mut self.status, reason).incr();
    }

    /// Starts the state digest before per-slot hashing.
    pub(super) fn hash_prefix(&self, raw_frames: bool) -> StateHasher {
        let mut h = StateHasher::new();
        h.update_bool(self.mc.is_some());
        h.update_u64(self.mc.unwrap_or(0));
        h.update_bool(raw_frames);
        h
    }

    /// Hashes one VC slot into `h`.
    pub(super) fn hash_slot(h: &mut StateHasher, active: bool, slot: &SlotState) {
        h.update_bool(active);
        if active {
            h.update_bool(slot.expect_sequence.is_some());
            h.update_u64(slot.expect_sequence.unwrap_or(0));
            h.update_bool(slot.expect_expedited.is_some());
            h.update_u64(slot.expect_expedited.unwrap_or(0));
            h.update_bool(slot.cycle.is_some());
            h.update_bool(slot.cycle.unwrap_or(false));
            h.update_bool(slot.pending_gap);
        }
    }

    /// Finishes the state digest with receiver housekeeping counters.
    pub(super) const fn finish_digest(&self, mut h: StateHasher) -> StateDigest {
        h.update_u64(self.status.frames_in.get());
        h.update_u64(self.status.raw_frames_in.get());
        h.update_u64(self.status.refused.get());
        h.update_u64(self.status.frame_loss.get());
        h.update_u64(self.status.unknown_channel.get());
        h.update_u64(self.status.oid_frames.get());
        h.update_u64(self.status.gaps.get());
        h.finish()
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use aldis_core::ErrorKind;

    use super::{OutWriter, write_raw_insert};

    #[test]
    fn out_writer_and_raw_insert_refuse_short_buffers() {
        // req: GEN-020, LNK-075, LNK-079
        let mut out = [0_u8; 2];
        let mut w = OutWriter::new(&mut out[..]);
        assert_eq!(
            w.put(&[1, 2, 3]).unwrap_err().kind(),
            ErrorKind::BufferTooSmall
        );
        #[cfg(feature = "aos")]
        assert_eq!(
            w.put_bits(&[0xFF; 3], 24).unwrap_err().kind(),
            ErrorKind::BufferTooSmall
        );
        assert_eq!(
            write_raw_insert(&[1, 2], 1, 4, 4, &mut out[..])
                .unwrap_err()
                .kind(),
            ErrorKind::LengthMismatch
        );
        assert_eq!(
            write_raw_insert(&[1, 2, 3, 4], 0, 4, 4, &mut out[..])
                .unwrap_err()
                .kind(),
            ErrorKind::BufferTooSmall
        );
    }

    #[cfg(any(feature = "tm", feature = "aos", feature = "uslp"))]
    #[test]
    fn slot_helpers_ignore_out_of_bounds_positions() {
        // req: GEN-020, LNK-051
        use super::{ReceiverKernel, SlotState, Track};

        let mut slots = [SlotState::EMPTY; 1];
        let mut kernel = ReceiverKernel::new();
        assert_eq!(
            kernel.count_vc(&mut slots, Some(9), false, 1, 8),
            Track::InSequence
        );
        ReceiverKernel::mark_gap(&mut slots, Some(9));
        assert!(!ReceiverKernel::take_gap(&mut slots, Some(9)));
        #[cfg(feature = "aos")]
        assert!(!ReceiverKernel::change_cycle_use(&mut slots, Some(9), true));
    }
}
