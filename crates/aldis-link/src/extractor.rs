//! The `PacketExtractor`: recovers packets from consecutive data fields (LNK-060…LNK-064,
//! LNK-002, LNK-003, LNK-074, LNK-075; docs/04-engines.md §3.2, §4).
//!
//! The engine serves one VC (one MAP for USLP) of one protocol (TM, AOS, or USLP rule `000`,
//! LNK-001). It takes the data fields the `FrameReceiver` delivers (`DataField`), reassembles the
//! packets that span fields with the First Header Pointer and the length field of each packet
//! (SPP or EPP by its PVN, LNK-060), and returns each complete packet once. After a frame gap,
//! at start-up, and after an extraction error it resynchronises at the next First Header Pointer
//! (LNK-061, LNK-062).
//!
//! **Bounds (LNK-074, LNK-075, API-062).** One `DataField` returns at most
//! [`EXTRACTOR_MAX_ACTIONS`] actions, whatever the length of the field: the packets between two
//! events are one `Packets` run. It writes at most `max_packet_len − 1 + z` octets to the
//! output area, `z` being the octets of the packet zone it is given: the packet in progress
//! (at most `max_packet_len − 1` octets) and the zone. An area shorter than that fails the input with `BufferTooSmall`, so that the
//! caller sizes the area once. `Reconfigure` writes nothing.

use aldis_core::engine::{Actions, OutRange};
use aldis_core::ids::PacketVersion;
use aldis_core::{Error, ErrorKind, Result, field};

use crate::common::{Counter, Occupancy, ValidPvns};
use crate::packet::{self, Length};
use crate::protocol::{PacketProtocolConfig, ParsedField};

mod kernel;
use kernel::{ExtractorKernel, ExtractorParams};

/// The octets the assembly buffer needs besides the packet: the longest header of a packet
/// (an Encapsulation Packet header of 8 octets, 133.1 §4.1.2) is read before the length is
/// known (LNK-062).
pub const MIN_ASSEMBLY: usize = 8;

/// The most actions one input of a `PacketExtractor` returns (LNK-074, API-057).
///
/// It does not grow with the field: the complete packets of a field that follow each other
/// without an event between them are one [`ExtractorOutput::Packets`] action, a run of
/// self-delimiting packets in the output area. One `DataField` has at most three events and one
/// run: the outcome for the packet in progress and `LengthInconsistent` because the pointer
/// disagrees with it, then the packets from the pointer on as one run, then one error after
/// them. A continuation that ends early emits nothing, so its packet and those after the
/// pointer never make two runs.
pub const EXTRACTOR_MAX_ACTIONS: usize = 4;

/// The actions of one input of a `PacketExtractor` (LNK-074).
pub type ExtractorActions = Actions<ExtractorOutput, EXTRACTOR_MAX_ACTIONS>;

/// The packets of a [`ExtractorOutput::Packets`] run, one by one: each is as long as its own
/// length field says (133.0 §4.1.3.5, 133.1 §4.1.2.8), so the run needs no table of lengths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketRun<'a> {
    rest: &'a [u8],
}

impl<'a> PacketRun<'a> {
    /// The Packet Version Number of a packet of a run, read from its header (133.0 §4.1.3.2,
    /// 133.1 §4.1.2.2; API-061, LNK-060); `None` for an empty packet.
    #[must_use]
    pub fn pvn(packet: &[u8]) -> Option<PacketVersion> {
        packet.first().map(|&b| packet::pvn(b))
    }

    /// The packets in `run`, a range of `area` that a `Packets` action named; `None` if `run`
    /// does not lie inside `area`, which is the wrong area.
    ///
    /// Requirements: LNK-060…LNK-064, LNK-002, LNK-003; docs/04-engines.md §3.2.
    #[must_use]
    pub fn new(run: OutRange, area: &'a [u8]) -> Option<Self> {
        run.slice(area).map(|rest| PacketRun { rest })
    }
}

impl<'a> Iterator for PacketRun<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let kind = packet::kind_of(*self.rest.first()?)?;
        let Length::Total(total) = packet::length(kind, self.rest) else {
            return None;
        };
        let (one, rest) = self.rest.split_at_checked(total)?;
        self.rest = rest;
        Some(one)
    }
}

/// An extraction error (LNK-061, LNK-062; docs/04-engines.md §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExtractionError {
    /// A packet is longer than the Maximum Packet Length.
    PacketTooLong,
    /// A packet's PVN is not in the valid set.
    InvalidPvn,
    /// The length fields disagree with the First Header Pointer, or a length field is invalid.
    LengthInconsistent,
}

/// The configuration of a `PacketExtractor`: the managed parameters of one VC or MAP that carries
/// Packets (132.0 §5.4 Table 5-4; 732.0 §5.5 Table 5-4; 732.1 §5.6 Table 5-5; LNK-060…LNK-063).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketExtractorConfig {
    protocol: PacketProtocolConfig,
    valid_pvns: ValidPvns,
    max_packet_len: usize,
    deliver_incomplete: bool,
    deliver_idle: bool,
}

/// Whether [`PacketExtractor`] delivers partial packets flagged incomplete (the Packet Quality
/// Indicator, 132.0 §5.4 Table 5-4; LNK-061).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IncompletePackets {
    /// Discard partial packets on a gap or length error.
    Discard,
    /// Deliver partial packets flagged incomplete.
    Deliver,
}

/// Whether [`PacketExtractor`] delivers idle packets for diagnostics (LNK-063).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IdlePackets {
    /// Drop idle packets (counted in status only).
    Drop,
    /// Deliver idle packets to the caller.
    Deliver,
}

impl PacketExtractorConfig {
    /// The configuration for packets of the PVNs `valid_pvns` of at most `max_packet_len`
    /// octets. It discards partial packets and drops idle packets (LNK-061, LNK-063).
    ///
    /// # Errors
    /// `InvalidConfig` (`max_packet_len`) for 0.
    pub const fn new(
        protocol: PacketProtocolConfig,
        valid_pvns: ValidPvns,
        max_packet_len: usize,
    ) -> Result<Self> {
        if max_packet_len == 0 {
            return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::MAX_PACKET_LEN));
        }
        Ok(Self {
            protocol,
            valid_pvns,
            max_packet_len,
            deliver_incomplete: false,
            deliver_idle: false,
        })
    }

    /// The protocol-specific parameters of this extractor (LNK-001).
    #[must_use]
    pub const fn protocol(&self) -> PacketProtocolConfig {
        self.protocol
    }

    /// The same configuration with "deliver incomplete packets" (the Packet Quality Indicator,
    /// 132.0 §5.4 Table 5-4; LNK-061) and the delivery of idle packets for diagnostics
    /// (LNK-063).
    #[must_use]
    pub const fn with_delivery(self, incomplete: IncompletePackets, idle: IdlePackets) -> Self {
        Self {
            deliver_incomplete: matches!(incomplete, IncompletePackets::Deliver),
            deliver_idle: matches!(idle, IdlePackets::Deliver),
            ..self
        }
    }

    /// The valid Packet Version Numbers (LNK-062).
    #[must_use]
    pub const fn valid_pvns(&self) -> ValidPvns {
        self.valid_pvns
    }

    /// The Maximum Packet Length (LNK-062).
    #[must_use]
    pub const fn max_packet_len(&self) -> usize {
        self.max_packet_len
    }

    /// Whether partial packets are delivered flagged incomplete (LNK-061).
    #[must_use]
    pub const fn deliver_incomplete(&self) -> bool {
        self.deliver_incomplete
    }

    /// Whether idle packets are delivered (LNK-063).
    #[must_use]
    pub const fn deliver_idle(&self) -> bool {
        self.deliver_idle
    }

    /// The octets of the shortest packet the extractor delivers: 1 when idle packets are
    /// delivered, else 3 where Encapsulation Packets are valid (a 2-octet header and one data
    /// octet), else 7 for Space Packets.
    ///
    /// Requirements: LNK-060…LNK-064, LNK-002, LNK-003; docs/04-engines.md §3.2.
    #[must_use]
    pub const fn min_packet_len(&self) -> usize {
        if self.deliver_idle {
            1
        } else if self.valid_pvns.encapsulation() {
            3
        } else {
            7
        }
    }

    /// Non-generic parameter snapshot for [`ExtractorKernel`].
    const fn kernel_params(&self) -> ExtractorParams {
        ExtractorParams {
            valid_pvns: self.valid_pvns,
            max_packet_len: self.max_packet_len,
            deliver_incomplete: self.deliver_incomplete,
            deliver_idle: self.deliver_idle,
            delimits_idle_eip: self.protocol.delimits_idle_eip(),
        }
    }
}

/// A data field for the extractor, as the `FrameReceiver` delivers it (docs/04-engines.md §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldIn<'a> {
    /// The data field: the TM data field, the AOS `M_PDU` (header and Packet Zone), or the USLP
    /// TFDF (header and TFDZ).
    pub field: &'a [u8],
    /// The raw 11-bit First Header Pointer of the TM frame header; AOS and USLP carry it in
    /// `field` and ignore this member.
    pub header_pointer: Option<u16>,
    /// A frame gap was flagged on this field (LNK-051, LNK-061).
    pub gap: bool,
}

/// An input of the `PacketExtractor` (docs/04-engines.md §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtractorInput<'a> {
    /// A data field of the VC (LNK-060).
    DataField(FieldIn<'a>),
    /// Replace the configuration between data units (LNK-003, GEN-061).
    Reconfigure(PacketExtractorConfig),
}

/// An action of the `PacketExtractor` (API-057).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtractorOutput {
    /// Complete packets, one after the other in the output area, in the order of the field
    /// (LNK-060). [`PacketRun`] splits them.
    Packets {
        /// Where the run is in the output area.
        run: OutRange,
        /// How many packets it holds.
        count: usize,
    },
    /// A partial packet flagged incomplete, the Packet Quality Indicator (LNK-061).
    IncompletePacket {
        /// The Packet Version Number in the header: `SPACE_PACKET` or `ENCAPSULATION`
        /// (133.0 §4.1.3.2, 133.1 §4.1.2.2; LNK-061).
        pvn: PacketVersion,
        /// Where the packet is in the output area.
        packet: OutRange,
    },
    /// The partial packet was discarded: this many octets (LNK-061, LNK-003).
    Discarded {
        /// The octets of the partial packet.
        octets: usize,
    },
    /// An extraction error (LNK-061, LNK-062).
    Error(ExtractionError),
}

/// The read-only status of a `PacketExtractor`, for housekeeping telemetry (API-056, LNK-002).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExtractorStatus {
    /// Data fields taken.
    pub fields_in: Counter,
    /// Packets returned, incomplete ones included.
    pub packets_out: Counter,
    /// Packets returned flagged incomplete.
    pub incomplete_out: Counter,
    /// Idle packets seen, whether delivered or dropped (LNK-063).
    pub idle_packets: Counter,
    /// Octets of partial packets discarded (LNK-061).
    pub discarded_octets: Counter,
    /// Fields flagged with a frame gap (LNK-051).
    pub gaps: Counter,
    /// Extraction errors `PacketTooLong` (LNK-062).
    pub packet_too_long: Counter,
    /// Extraction errors `InvalidPvn` (LNK-062).
    pub invalid_pvn: Counter,
    /// Extraction errors `LengthInconsistent` (LNK-061).
    pub length_inconsistent: Counter,
    /// The assembly buffer: the octets of the packet in progress (API-060).
    pub assembly: Occupancy,
}

impl ExtractorStatus {
    const ZERO: Self = Self {
        fields_in: Counter::new(),
        packets_out: Counter::new(),
        incomplete_out: Counter::new(),
        idle_packets: Counter::new(),
        discarded_octets: Counter::new(),
        gaps: Counter::new(),
        packet_too_long: Counter::new(),
        invalid_pvn: Counter::new(),
        length_inconsistent: Counter::new(),
        assembly: Occupancy::new(),
    };
}

/// Where a run of octets ended (see [`PacketExtractor::run`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Run {
    /// The octets were taken.
    Complete,
    /// An extraction error was raised; the rest of the octets is discarded.
    Stopped,
    /// A packet ended before the last octet of a run that must end with a packet or inside one.
    Early,
}

/// What a run of octets must do at the end of a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Packets follow each other to the end of the octets.
    Packets,
    /// The octets are the continuation of the packet in progress, to the First Header Pointer
    /// or the end of a field in which no packet starts.
    Continuation,
}

/// The result of looking at the octets of the packet in progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Look {
    More,
    Done,
    Fail(ExtractionError),
}

/// The `PacketExtractor` of one VC (LNK-060…LNK-064).
///
/// `M` is the capacity of the assembly buffer in octets, which is the longest packet it can
/// assemble (at least [`MIN_ASSEMBLY`]); and `D` the longest data field it is given,
/// header included (GEN-011).
///
/// A caller builds the engine in place in its own storage, without an engine on the stack, from
/// [`new_head`](Self::new_head) and all-zero buffers, the empty state (CABI-040, GEN-012).
/// [`HEAD_OFFSET`](Self::HEAD_OFFSET) and [`BUFFERS_OFFSET`](Self::BUFFERS_OFFSET) are the offsets
/// of the two fields.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketExtractor<const M: usize, const D: usize> {
    head: PacketExtractorHead,
    bufs: PacketExtractorBuffers<M>,
}

/// Everything of a [`PacketExtractor`] but its octet buffer: the part that is built from the
/// configuration (LNK-060…LNK-064).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketExtractorHead {
    config: PacketExtractorConfig,
    kernel: ExtractorKernel,
}

/// The octet buffer of a [`PacketExtractor`]: the assembly buffer (`M` octets). A plain array of
/// octets, valid when all zero, which is the empty state.
///
/// Requirements: CABI-040 (in-place construction, M4 plan WP-7), LNK-060…LNK-064, LNK-002, LNK-003; docs/04-engines.md §3.2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketExtractorBuffers<const M: usize> {
    buf: [u8; M],
}

impl<const M: usize> PacketExtractorBuffers<M> {
    /// Empty buffers.
    ///
    /// Requirements: CABI-040 (in-place construction, M4 plan WP-7), LNK-060…LNK-064, LNK-002, LNK-003; docs/04-engines.md §3.2.
    pub const ZERO: Self = Self { buf: [0; M] };
}

impl<const M: usize, const D: usize> PacketExtractor<M, D> {
    /// An extractor that has not yet synchronised: it skips the octets before the first pointer
    /// (LNK-061).
    ///
    /// # Errors
    /// `CapacityExceeded` (`max_packet_len`) if `M` is below [`MIN_ASSEMBLY`] or below the
    /// Maximum Packet Length (GEN-011).
    pub const fn new(config: PacketExtractorConfig) -> Result<Self> {
        match Self::new_head(config) {
            Ok(head) => Ok(Self {
                head,
                bufs: PacketExtractorBuffers::ZERO,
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

    /// The head of an extractor that has not yet synchronised: the part of [`Self::new`] that is
    /// built from the configuration.
    ///
    /// # Errors
    /// As [`Self::new`].
    ///
    /// Requirements: CABI-040 (in-place construction, M4 plan WP-7), LNK-060…LNK-064, LNK-002, LNK-003; docs/04-engines.md §3.2.
    pub const fn new_head(config: PacketExtractorConfig) -> Result<PacketExtractorHead> {
        if let Err(e) = Self::check_capacity(&config) {
            return Err(e);
        }
        Ok(PacketExtractorHead {
            config,
            kernel: ExtractorKernel::new(),
        })
    }

    const fn check_capacity(config: &PacketExtractorConfig) -> Result<()> {
        if M < MIN_ASSEMBLY || config.max_packet_len > M {
            Err(Error::new(ErrorKind::CapacityExceeded).with_field(field::MAX_PACKET_LEN))
        } else {
            Ok(())
        }
    }

    /// The configuration in force.
    ///
    /// Requirements: LNK-060…LNK-064, LNK-002, LNK-003; docs/04-engines.md §3.2.
    #[must_use]
    pub const fn config(&self) -> &PacketExtractorConfig {
        &self.head.config
    }

    /// The status snapshot: counters and occupancy (API-056, LNK-002).
    #[must_use]
    pub const fn status(&self) -> &ExtractorStatus {
        self.head.kernel.status()
    }

    /// Runs one input (API-057). The extractor has no timer (API-053).
    ///
    /// An input that fails leaves the engine as it was and writes no action (API-058).
    ///
    /// # Errors
    /// - `DataField`: the codec errors of the data field: `InvalidField`
    ///   (`first_header_pointer`) for a TM field without a pointer, `Malformed`
    ///   (`first_header_pointer` or `fhp_lvo_pointer`) for a pointer outside the zone, and the
    ///   header errors of AOS and USLP; `CapacityExceeded` (`field_len`) for a zone longer
    ///   than `D`; `BufferTooSmall` if `out` is shorter than `max_packet_len − 1` plus the
    ///   zone (LNK-075).
    /// - `Reconfigure`: `InvalidConfig` (`link_protocol`) for another protocol (LNK-003),
    ///   `CapacityExceeded` as for [`new`](Self::new).
    pub fn step(
        &mut self,
        input: ExtractorInput<'_>,
        out: &mut (impl aldis_core::OutputBuffer + ?Sized),
    ) -> Result<ExtractorActions> {
        match input {
            ExtractorInput::DataField(input) => {
                let ParsedField { pointer, zone } = self
                    .head
                    .config
                    .protocol
                    .parse(input.header_pointer, input.field)?;
                if input.field.len() > D {
                    return Err(
                        Error::new(ErrorKind::CapacityExceeded).with_field(field::FIELD_LEN)
                    );
                }
                let params = self.head.config.kernel_params();
                self.head.kernel.data_field(
                    &mut self.bufs.buf,
                    params,
                    pointer,
                    zone,
                    input.gap,
                    out.as_target(),
                )
            }
            ExtractorInput::Reconfigure(config) => {
                self.head
                    .config
                    .protocol
                    .protocol()
                    .check_same(config.protocol.protocol())?;
                Self::check_capacity(&config)?;
                self.head.config = config;
                Ok(self.head.kernel.reconfigure())
            }
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::PacketRun;
    use aldis_core::engine::OutRange;

    #[test]
    fn packet_run_stops_on_invalid_or_truncated_bytes() {
        // req: GEN-020, LNK-060
        fn run(b: &[u8]) -> Option<&[u8]> {
            PacketRun::new(OutRange::new(0, b.len()), b)?.next()
        }
        // Invalid PVN (version 1): `kind_of` returns `None`.
        assert_eq!(run(&[0x20]), None);
        // Truncated SPP header (1 octet): `packet::length` returns `NeedMore`.
        #[cfg(feature = "spp")]
        assert_eq!(run(&[0x00]), None);
        // SPP header claiming 12 octets with only 6 octets present: `split_at_checked` returns `None`.
        #[cfg(feature = "spp")]
        assert_eq!(run(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x05]), None);
    }
}
