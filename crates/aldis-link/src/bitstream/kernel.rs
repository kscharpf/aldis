//! Non-generic state-machine kernel for [`super::BitstreamGenerator`] (LNK-021, LNK-002, LNK-003,
//! LNK-074, LNK-075).
//!
//! Separating the bit queue and release logic from `<P: BitstreamProtocol, const Q: usize>`
//! compiles the bitstream-generation logic once instead of once per protocol and queue capacity.

use aldis_core::{Error, ErrorKind, Result, field};

use super::{BitstreamStatus, bit, mask, set_bit};
use crate::common::{Counter, Occupancy};

/// Protocol- and capacity-independent state of a `BitstreamGenerator`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BitstreamKernel {
    bits: usize,
    status: BitstreamStatus,
}

impl BitstreamKernel {
    /// An empty kernel with zeroed counters.
    pub(super) const fn new() -> Self {
        Self {
            bits: 0,
            status: BitstreamStatus {
                submissions: Counter::new(),
                fields_out: Counter::new(),
                idle_fields: Counter::new(),
                refused: Counter::new(),
                would_block: Counter::new(),
                discarded_octets: Counter::new(),
                queue: Occupancy::new(),
            },
        }
    }

    /// The status snapshot.
    pub(super) const fn status(&self) -> &BitstreamStatus {
        &self.status
    }

    /// The number of queued bits.
    pub(super) const fn bits(&self) -> usize {
        self.bits
    }

    /// Resets the bit queue on `Reconfigure`; returns the number of whole octets discarded.
    pub(super) fn reconfigure(&mut self, queue: &mut [u8]) -> usize {
        let octets = self.bits.div_ceil(8);
        self.bits = 0;
        queue.fill(0);
        self.status.discarded_octets.add(octets);
        self.status.queue.set(0);
        octets
    }

    /// `SubmitBits` (LNK-021).
    pub(super) fn submit(&mut self, queue: &mut [u8], bits: &[u8], bit_len: usize) -> Result<()> {
        if bit_len == 0 || bit_len > bits.len().saturating_mul(8) {
            self.status.refused.incr();
            return Err(Error::new(ErrorKind::LengthMismatch).with_field(field::SDU_LEN));
        }
        if bit_len > queue.len().saturating_mul(8).saturating_sub(self.bits) {
            self.status.would_block.incr();
            return Err(Error::new(ErrorKind::WouldBlock));
        }
        for i in 0..bit_len {
            set_bit(queue, self.bits.saturating_add(i), bit(bits, i));
        }
        self.bits = self.bits.saturating_add(bit_len);
        self.status.submissions.incr();
        self.status.queue.set(self.bits.div_ceil(8));
        Ok(())
    }

    /// Writes `zone_bits` into `zone` (queued bits followed by `idle_pattern`) and consumes them.
    pub(super) fn write_release(
        &mut self,
        queue: &mut [u8],
        zone_bits: usize,
        idle_pattern: u8,
        zone: &mut [u8],
    ) {
        let take = self.bits.min(zone_bits);
        if self.bits == 0 {
            self.status.idle_fields.incr();
        }
        for i in 0..zone_bits {
            let value = if i < take {
                bit(queue, i)
            } else {
                idle_pattern & mask(i) != 0
            };
            set_bit(zone, i, value);
        }
        self.consume(queue, take);
        self.status.fields_out.incr();
    }

    /// Removes the first `n` bits of the queue (at most the queue holds) and shifts the rest to
    /// the front.
    fn consume(&mut self, queue: &mut [u8], n: usize) {
        let left = self.bits.saturating_sub(n);
        for i in 0..left {
            let value = bit(queue, n.saturating_add(i));
            set_bit(queue, i, value);
        }
        for i in left..self.bits {
            set_bit(queue, i, false);
        }
        self.bits = left;
        self.status.queue.set(left.div_ceil(8));
    }
}
