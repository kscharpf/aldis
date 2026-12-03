//! The AOS Bitstream generator (`BitstreamGenerator`): fills the Bitstream Data Zone of a
//! `B_PDU` with bits (LNK-021, LNK-002, LNK-003, LNK-074, LNK-075; docs/04-engines.md §2.2, §4).
//!
//! The engine serves one VC of the AOS protocol (LNK-001). It takes bits (`SubmitBits`) into a
//! bit queue and fills the zone in order and unchanged when the field is released (`Release`);
//! a `B_PDU` that is not full is completed with the idle pattern (732.0 §4.1.4.3.3.2–4,
//! §4.1.4.3.4, §4.2.3.2). It holds no output queue of fields (API-059).
//!
//! **Bounds (LNK-074, LNK-075, API-062).** Every input returns at most one action
//! ([`BITSTREAM_GENERATOR_MAX_ACTIONS`]). `Release` writes the data field of the VC to the
//! output area and fails with `BufferTooSmall` when the area is shorter. The other inputs write
//! nothing.

use aldis_aos::{BitstreamPointer, ValidBitCount};
use aldis_core::engine::{Actions, OutRange};
use aldis_core::ids::VcId;
use aldis_core::{Error, ErrorKind, OutputBuffer, Result, field};

use crate::common::{Counter, Occupancy};

/// The most actions one input of the `BitstreamGenerator` returns: `Release` returns at most one
/// `DataField`, `Reconfigure` at most one `Discarded` (LNK-074, docs/04-engines.md §4).
pub const BITSTREAM_GENERATOR_MAX_ACTIONS: usize = 1;

/// The octets of the AOS `B_PDU` header (732.0 §4.1.4.3.1).
const HEADER_LEN: usize = aldis_aos::bpdu::BPDU_HEADER_LEN;
/// The longest Bitstream Data Zone in octets (732.0 §4.1.4.3.3.4 note; AOS-018, OI-53).
const MAX_ZONE_LEN: usize = aldis_aos::bpdu::MAX_BITSTREAM_ZONE_LEN;

/// The configuration of a `BitstreamGenerator` (LNK-021, LNK-078).
///
/// Built only by [`new`](Self::new) (API-040, RS-020).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BitstreamGeneratorConfig {
    vc: VcId<6>,
    field_len: usize,
    idle_pattern: u8,
}

impl BitstreamGeneratorConfig {
    /// The configuration of AOS VC `vc` whose `B_PDU` is `field_len` octets, header included, with
    /// the idle pattern `idle_pattern` (LNK-021).
    ///
    /// # Errors
    /// `InvalidConfig` (`field_len`) unless the zone holds 1 to 2 047 octets.
    pub const fn new(vc: VcId<6>, field_len: usize, idle_pattern: u8) -> Result<Self> {
        let zone = field_len.saturating_sub(HEADER_LEN);
        if zone == 0 || zone > MAX_ZONE_LEN {
            Err(Error::new(ErrorKind::InvalidConfig).with_field(field::FIELD_LEN))
        } else {
            Ok(Self {
                vc,
                field_len,
                idle_pattern,
            })
        }
    }

    /// The VC the generator serves.
    ///
    /// Requirements: LNK-021, LNK-002, LNK-003; docs/04-engines.md §2.2.
    #[must_use]
    pub const fn vc(&self) -> VcId<6> {
        self.vc
    }

    /// The octets of the `B_PDU`, header included.
    ///
    /// Requirements: LNK-021, LNK-002, LNK-003; docs/04-engines.md §2.2.
    #[must_use]
    pub const fn field_len(&self) -> usize {
        self.field_len
    }

    /// The octet whose bits complete a zone that is not full (LNK-021).
    #[must_use]
    pub const fn idle_pattern(&self) -> u8 {
        self.idle_pattern
    }

    /// The bits of the Bitstream Data Zone.
    const fn zone_bits(&self) -> usize {
        self.field_len.saturating_sub(HEADER_LEN).saturating_mul(8)
    }
}

/// An input of the `BitstreamGenerator` (docs/04-engines.md §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitstreamInput<'a> {
    /// Bits for the stream (LNK-021).
    SubmitBits {
        /// The bits, most significant first and left-aligned.
        bits: &'a [u8],
        /// How many bits of `bits` to take; those after them in the last octet are ignored.
        bit_len: usize,
    },
    /// Give out the next `B_PDU` (LNK-021).
    Release,
    /// Replace the configuration between data units (LNK-003, GEN-061).
    Reconfigure(BitstreamGeneratorConfig),
}

/// A `B_PDU` the generator gives out, for the multiplexer's `Offer` (LNK-076, API-054).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BitstreamField {
    /// The VCID of the generator.
    pub vc: VcId<6>,
    /// Where the `B_PDU` is in the output area.
    pub field: OutRange,
    /// The Bitstream Data Pointer, which the field also holds.
    pub pointer: BitstreamPointer,
}

/// An action of the `BitstreamGenerator` (API-057).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitstreamOutput {
    /// A `B_PDU`, in the output area (LNK-021).
    DataField(BitstreamField),
    /// `Reconfigure` discarded the queued bits, counted in whole octets (LNK-003).
    Discarded {
        /// The octets that held the bits.
        octets: usize,
    },
}

/// The actions of one input of the `BitstreamGenerator` (LNK-074).
pub type BitstreamActions = Actions<BitstreamOutput, BITSTREAM_GENERATOR_MAX_ACTIONS>;

/// The read-only status of a `BitstreamGenerator`, for housekeeping telemetry (API-056, LNK-002).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BitstreamStatus {
    /// Submissions taken.
    pub submissions: Counter,
    /// Data fields given out, idle ones included.
    pub fields_out: Counter,
    /// Idle `B_PDUs` given out: no bit was queued (LNK-021).
    pub idle_fields: Counter,
    /// Submissions refused as invalid.
    pub refused: Counter,
    /// Submissions refused with `WouldBlock`.
    pub would_block: Counter,
    /// Octets discarded by `Reconfigure` (LNK-003).
    pub discarded_octets: Counter,
    /// The bit queue, in octets (API-060).
    pub queue: Occupancy,
}

impl BitstreamStatus {
    const ZERO: Self = Self {
        submissions: Counter::new(),
        fields_out: Counter::new(),
        idle_fields: Counter::new(),
        refused: Counter::new(),
        would_block: Counter::new(),
        discarded_octets: Counter::new(),
        queue: Occupancy::new(),
    };
}

/// The mask of bit `i` of an octet, counting from the most significant bit (0 to 7).
const fn mask(i: usize) -> u8 {
    match i % 8 {
        0 => 0x80,
        1 => 0x40,
        2 => 0x20,
        3 => 0x10,
        4 => 0x08,
        5 => 0x04,
        6 => 0x02,
        _ => 0x01,
    }
}

/// Bit `i` of `octets`, counting from the most significant bit of the first octet; clear past
/// the end.
fn bit(octets: &[u8], i: usize) -> bool {
    octets.get(i / 8).is_some_and(|o| o & mask(i) != 0)
}

/// Sets bit `i` of `octets` to `value`; nothing past the end.
fn set_bit(octets: &mut [u8], i: usize, value: bool) {
    if let Some(o) = octets.get_mut(i / 8) {
        if value {
            *o |= mask(i);
        } else {
            *o &= !mask(i);
        }
    }
}

/// The `BitstreamGenerator` of one VC (LNK-021).
///
/// `Q` is the capacity of the bit queue in octets (GEN-011).
///
/// A caller builds the engine in place in its own storage, without an engine on the stack, from
/// [`new_head`](Self::new_head) and all-zero buffers, the empty state (CABI-040, GEN-012).
/// [`HEAD_OFFSET`](Self::HEAD_OFFSET) and [`BUFFERS_OFFSET`](Self::BUFFERS_OFFSET) are the offsets
/// of the two fields.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitstreamGenerator<const Q: usize> {
    head: BitstreamGeneratorHead,
    bufs: BitstreamGeneratorBuffers<Q>,
}

/// Everything of a [`BitstreamGenerator`] but its queue.
///
/// Requirements: CABI-040 (in-place construction, M4 plan WP-7), LNK-021, LNK-002, LNK-003; docs/04-engines.md §2.2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitstreamGeneratorHead {
    config: BitstreamGeneratorConfig,
    bits: usize,
    status: BitstreamStatus,
}

impl BitstreamGeneratorHead {
    const fn new(config: BitstreamGeneratorConfig) -> Self {
        Self {
            config,
            bits: 0,
            status: BitstreamStatus::ZERO,
        }
    }

    fn step<B: OutputBuffer + ?Sized>(
        &mut self,
        queue: &mut [u8],
        input: BitstreamInput<'_>,
        out: &mut B,
    ) -> Result<BitstreamActions> {
        let mut actions = BitstreamActions::new();
        match input {
            BitstreamInput::SubmitBits { bits, bit_len } => {
                self.submit(queue, bits, bit_len)?;
            }
            BitstreamInput::Release => {
                let field = self.release(queue, out)?;
                actions = BitstreamActions::one(BitstreamOutput::DataField(field));
            }
            BitstreamInput::Reconfigure(config) => {
                self.config = config;
                let octets = self.bits.div_ceil(8);
                self.bits = 0;
                queue.fill(0);
                self.status.discarded_octets.add(octets);
                self.status.queue.set(0);
                if octets > 0 {
                    actions = BitstreamActions::one(BitstreamOutput::Discarded { octets });
                }
            }
        }
        Ok(actions)
    }

    /// `SubmitBits` (LNK-021).
    fn submit(&mut self, queue: &mut [u8], bits: &[u8], bit_len: usize) -> Result<()> {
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

    /// `Release` (LNK-021).
    fn release<B: OutputBuffer + ?Sized>(
        &mut self,
        queue: &mut [u8],
        out: &mut B,
    ) -> Result<BitstreamField> {
        let field_len = self.config.field_len;
        let area = out
            .init_range(0, field_len)
            .ok_or(Error::buffer_too_small(field_len))?;
        let (header, zone) = area
            .split_at_mut_checked(HEADER_LEN)
            .ok_or(Error::new(ErrorKind::InternalError))?;
        let zone_bits = self.config.zone_bits();
        let pointer = aos_pointer(self.bits, zone_bits)?;
        for (d, s) in header.iter_mut().zip(pointer.header_octets()) {
            *d = s;
        }
        let take = self.bits.min(zone_bits);
        if self.bits == 0 {
            self.status.idle_fields.incr();
        }
        let idle_pattern = self.config.idle_pattern;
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
        Ok(BitstreamField {
            vc: self.config.vc,
            field: OutRange::new(0, field_len),
            pointer,
        })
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

/// The bit queue of a [`BitstreamGenerator`]: `Q` octets, valid when all zero, which is the empty
/// state.
///
/// Requirements: CABI-040 (in-place construction, M4 plan WP-7), LNK-021, LNK-002, LNK-003; docs/04-engines.md §2.2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitstreamGeneratorBuffers<const Q: usize> {
    queue: [u8; Q],
}

impl<const Q: usize> BitstreamGeneratorBuffers<Q> {
    /// An empty queue.
    ///
    /// Requirements: CABI-040 (in-place construction, M4 plan WP-7), LNK-021, LNK-002, LNK-003; docs/04-engines.md §2.2.
    pub const ZERO: Self = Self { queue: [0; Q] };
}

impl<const Q: usize> BitstreamGenerator<Q> {
    /// A generator with an empty queue.
    ///
    /// Requirements: LNK-021, LNK-002, LNK-003; docs/04-engines.md §2.2.
    #[must_use]
    pub const fn new(config: BitstreamGeneratorConfig) -> Self {
        Self {
            head: Self::new_head(config),
            bufs: BitstreamGeneratorBuffers::ZERO,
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

    /// The head of a generator with an empty queue: the part of [`Self::new`] that is built from
    /// the configuration.
    ///
    /// Requirements: CABI-040 (in-place construction, M4 plan WP-7), LNK-021, LNK-002, LNK-003; docs/04-engines.md §2.2.
    #[must_use]
    pub const fn new_head(config: BitstreamGeneratorConfig) -> BitstreamGeneratorHead {
        BitstreamGeneratorHead::new(config)
    }

    /// The configuration in force.
    ///
    /// Requirements: LNK-021, LNK-002, LNK-003; docs/04-engines.md §2.2.
    #[must_use]
    pub const fn config(&self) -> &BitstreamGeneratorConfig {
        &self.head.config
    }

    /// The status snapshot: counters and occupancy (API-056, LNK-002).
    #[must_use]
    pub const fn status(&self) -> &BitstreamStatus {
        &self.head.status
    }

    /// Runs one input (API-057).
    ///
    /// An input that fails leaves the queue and the configuration as they were and writes no
    /// action (API-058); the housekeeping counters of the status count a refusal.
    ///
    /// # Errors
    /// - `SubmitBits`: `LengthMismatch` (`sdu_len`) for no bit or for more bits than `bits`
    ///   holds; `WouldBlock` if the queue cannot take the bits whole (API-052).
    /// - `Release`: `BufferTooSmall` if `out` is shorter than the `B_PDU` (LNK-075).
    pub fn step(
        &mut self,
        input: BitstreamInput<'_>,
        out: &mut (impl aldis_core::OutputBuffer + ?Sized),
    ) -> Result<BitstreamActions> {
        self.head.step(&mut self.bufs.queue, input, out.as_target())
    }
}

/// The AOS Bitstream Data Pointer for `valid_bits` in a zone of `zone_bits` bits (732.0
/// §4.1.4.3.3.2–4; LNK-021).
fn aos_pointer(valid_bits: usize, zone_bits: usize) -> Result<BitstreamPointer> {
    if valid_bits >= zone_bits {
        Ok(BitstreamPointer::AllValid)
    } else if valid_bits == 0 {
        Ok(BitstreamPointer::OnlyIdle)
    } else {
        u16::try_from(valid_bits)
            .ok()
            .and_then(ValidBitCount::new)
            .map(BitstreamPointer::ValidBits)
            .ok_or(Error::out_of_range(
                field::BITSTREAM_DATA_POINTER,
                u64::from(ValidBitCount::MAX),
                crate::common::len_u64(valid_bits),
            ))
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::set_bit;

    #[test]
    fn set_bit_ignores_indices_past_the_end() {
        // req: GEN-020
        let mut buf = [0u8; 1];
        set_bit(&mut buf, 0, true);
        assert_eq!(buf, [0x80]);
        set_bit(&mut buf, 0, false);
        assert_eq!(buf, [0x00]);
        // Past-the-end bit index is a no-op (panic-free).
        set_bit(&mut buf, 8, true);
        assert_eq!(buf, [0x00]);
    }
}
