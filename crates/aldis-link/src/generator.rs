//! The `PacketGenerator`: fills fixed-length data fields with packets (LNK-010…LNK-015, LNK-002,
//! LNK-003, LNK-074, LNK-075; docs/04-engines.md §2.1, §4).
//!
//! The engine serves one VC (one MAP for USLP) of one protocol (TM, AOS, or USLP rule `000`,
//! LNK-001). It takes packets whole (`SubmitPacket`), places them contiguously in the data
//! fields of the VC in submission order, splits a packet that does not fit, and gives the field
//! with its First Header Pointer to the caller when it is released (`Release`). It holds no
//! output queue (API-059): the framework feeds the returned field to the multiplexer.
//!
//! **Fields.** A field is *started* when its first octet is written, and *releasable* when it is
//! full or when its release deadline has passed since it started and `Timeout` has said so
//! (LNK-012). A releasable field that is not full is completed with idle packets when it is
//! released (LNK-013). The octets of a packet that do not fit are queued whole behind it
//! (LNK-015).
//!
//! **Bounds (LNK-074, LNK-075, API-062).** Every input returns at most one action
//! ([`PACKET_GENERATOR_MAX_ACTIONS`]). `Release` writes at most `D` octets to the output area,
//! the data field of the VC, and fails with `BufferTooSmall` when the area is shorter than the
//! field it would return. The other inputs write nothing.

use aldis_core::engine::{Actions, OutRange};
use aldis_core::time::{Duration, Instant};
use aldis_core::{Error, ErrorKind, Result, field};

use crate::common::{Counter, IdlePacketKind, IdlePolicy, Occupancy, ValidPvns};
use crate::packet::{self, Length};
use crate::protocol::{PacketProtocol, Route};

mod kernel;
use kernel::{GeneratorKernel, GeneratorParams, ReleasePlan};

/// The most actions one input of the `PacketGenerator` returns: `Release` returns at most one
/// `DataField`, `Reconfigure` at most one `Discarded` (LNK-074, docs/04-engines.md §4).
pub const PACKET_GENERATOR_MAX_ACTIONS: usize = 1;

/// The longest Space Packet Idle Packet that is not shorter than its header and one data octet
/// (133.0 §4.1.3.3.4.4, SPP-010): 7 octets. A remainder below it spills into the next field
/// (LNK-013).
const MIN_SPACE_IDLE: usize = 7;

/// Whether the first idle packet of a field is a Space Packet one: the set holds the Space
/// Packet PVN and the zone fits it. A build without `epp` has no other kind (the kind `checked`
/// rejects for a short zone). Selected by `#[cfg]`, not `cfg!` (GEN-009).
#[cfg(feature = "epp")]
const fn space_idle_chosen(valid_pvns: ValidPvns, zone: usize) -> bool {
    valid_pvns.space() && zone >= MIN_SPACE_IDLE
}
#[cfg(not(feature = "epp"))]
const fn space_idle_chosen(_valid_pvns: ValidPvns, _zone: usize) -> bool {
    true
}

/// The configuration of a `PacketGenerator` (LNK-010, LNK-012…LNK-014, LNK-078).
///
/// The managed parameters of one VC or MAP that carries Packets (132.0 §5.4 Table 5-4; 732.0
/// §5.5 Table 5-4; 732.1 §5.6 Table 5-5).
///
/// Built only by [`new`](Self::new) and the `with_` methods that check the relations between
/// parameters (API-040, RS-020).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketGeneratorConfig<P: PacketProtocol> {
    vc: P::Vc,
    protocol: P::Params,
    field_len: usize,
    valid_pvns: ValidPvns,
    max_packet_len: usize,
    release_deadline: Option<Duration>,
    idle_policy: IdlePolicy,
    idle_packet_kind: IdlePacketKind,
    idle_pattern: u8,
}

impl<P: PacketProtocol> PacketGeneratorConfig<P> {
    /// The configuration of VC `vc` whose data field is `field_len` octets, header included
    /// (TM data field, AOS `M_PDU`, USLP TFDF), for packets of the PVNs `valid_pvns` of at most
    /// `max_packet_len` octets. It has no release deadline, the `Oid` idle policy, the pattern
    /// `0x00`, and the first idle packet kind of the set that the protocol allows
    /// (LNK-010, LNK-012…LNK-014).
    ///
    /// # Errors
    /// `InvalidConfig` (`field_len`) unless the data field holds the header, at least one octet
    /// of packet zone, and at most what the protocol's pointer can address (132.0 §4.1.2.7.6;
    /// 732.0 §4.1.4.2.2; 732.1 §4.1.4.2.4), or (`idle_packet_kind`) a Space Packet idle packet
    /// on a field with a packet zone shorter than 7 octets (LNK-078); `InvalidConfig`
    /// (`max_packet_len`) for 0.
    pub fn new(
        vc: P::Vc,
        protocol: P::Params,
        field_len: usize,
        valid_pvns: ValidPvns,
        max_packet_len: usize,
    ) -> Result<Self> {
        let max_zone = P::max_zone_len(&protocol);
        Self::new_with_max_zone(
            vc,
            protocol,
            field_len,
            valid_pvns,
            max_packet_len,
            max_zone,
        )
    }

    const fn new_with_max_zone(
        vc: P::Vc,
        protocol: P::Params,
        field_len: usize,
        valid_pvns: ValidPvns,
        max_packet_len: usize,
        max_zone: usize,
    ) -> Result<Self> {
        if max_packet_len == 0 {
            return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::MAX_PACKET_LEN));
        }
        let zone = field_len.saturating_sub(P::PACKET_HEADER_LEN);
        // A set holds only the PVNs of compiled codecs (GEN-009), so a Space Packet idle packet
        // is chosen only with `spp`, and an Encapsulation Idle Packet only with `epp`, or, in a
        // build with `spp` alone, the kind `checked` rejects for a zone shorter than 7 octets.
        let kind = match P::IDLE_KIND {
            Some(k) => k,
            None => {
                if space_idle_chosen(valid_pvns, zone) {
                    IdlePacketKind::SpacePacket
                } else {
                    IdlePacketKind::Encapsulation
                }
            }
        };
        Self {
            vc,
            protocol,
            field_len,
            valid_pvns,
            max_packet_len,
            release_deadline: None,
            idle_policy: IdlePolicy::Oid,
            idle_packet_kind: kind,
            idle_pattern: 0x00,
        }
        .checked_with_max_zone(max_zone)
    }

    /// The same configuration with the idle policy, the idle packet kind that completes a field
    /// (ignored where the protocol fixes it, USLP), and the idle data octet (LNK-013, LNK-014).
    ///
    /// # Errors
    /// `InvalidConfig` (`idle_packet_kind`) if the kind's PVN is not in the valid set, or it is
    /// a Space Packet idle packet and the packet zone is shorter than 7 octets (LNK-078).
    pub fn with_idle(self, policy: IdlePolicy, kind: IdlePacketKind, pattern: u8) -> Result<Self> {
        let max_zone = P::max_zone_len(&self.protocol);
        self.with_idle_with_max_zone(policy, kind, pattern, max_zone)
    }

    const fn with_idle_with_max_zone(
        self,
        policy: IdlePolicy,
        kind: IdlePacketKind,
        pattern: u8,
        max_zone: usize,
    ) -> Result<Self> {
        let idle_packet_kind = match P::IDLE_KIND {
            Some(k) => k,
            None => kind,
        };
        Self {
            idle_policy: policy,
            idle_packet_kind,
            idle_pattern: pattern,
            ..self
        }
        .checked_with_max_zone(max_zone)
    }

    /// The same configuration with a release deadline: the longest a started field waits to be
    /// completed before it must be released (732.1 §5.4 Table 5-3 and note 4; LNK-012).
    #[must_use]
    pub const fn with_release_deadline(self, deadline: Duration) -> Self {
        Self {
            release_deadline: Some(deadline),
            ..self
        }
    }

    /// Checks the relations between the parameters (LNK-078).
    const fn checked_with_max_zone(self, max_zone: usize) -> Result<Self> {
        let zone = self.zone_len();
        if zone == 0 || zone > max_zone {
            return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::FIELD_LEN));
        }
        if P::IDLE_KIND.is_none() {
            let fits = match self.idle_packet_kind {
                IdlePacketKind::SpacePacket => zone >= MIN_SPACE_IDLE,
                IdlePacketKind::Encapsulation => true,
            };
            if !self.idle_packet_kind.is_valid_in(self.valid_pvns) || !fits {
                return Err(
                    Error::new(ErrorKind::InvalidConfig).with_field(field::IDLE_PACKET_KIND)
                );
            }
        }
        Ok(self)
    }

    /// The octets of the packet zone: the data field without its header.
    const fn zone_len(&self) -> usize {
        self.field_len.saturating_sub(P::PACKET_HEADER_LEN)
    }

    /// The VC (the MAP for USLP) the generator serves.
    ///
    /// Requirements: LNK-010…LNK-015, LNK-002, LNK-003; docs/04-engines.md §2.1.
    #[must_use]
    pub const fn vc(&self) -> P::Vc {
        self.vc
    }

    /// The octets of the data field, header included.
    ///
    /// Requirements: LNK-010…LNK-015, LNK-002, LNK-003; docs/04-engines.md §2.1.
    #[must_use]
    pub const fn field_len(&self) -> usize {
        self.field_len
    }

    /// The valid Packet Version Numbers (LNK-010).
    #[must_use]
    pub const fn valid_pvns(&self) -> ValidPvns {
        self.valid_pvns
    }

    /// The Maximum Packet Length (LNK-010).
    #[must_use]
    pub const fn max_packet_len(&self) -> usize {
        self.max_packet_len
    }

    /// The release deadline, if any (LNK-012).
    #[must_use]
    pub const fn release_deadline(&self) -> Option<Duration> {
        self.release_deadline
    }

    /// The idle policy (LNK-014).
    #[must_use]
    pub const fn idle_policy(&self) -> IdlePolicy {
        self.idle_policy
    }

    /// The idle packet kind that completes a field (LNK-013).
    #[must_use]
    pub const fn idle_packet_kind(&self) -> IdlePacketKind {
        self.idle_packet_kind
    }

    /// The octet idle packets and idle fields are filled with (LNK-013).
    #[must_use]
    pub const fn idle_pattern(&self) -> u8 {
        self.idle_pattern
    }

    /// Non-generic parameter snapshot for [`GeneratorKernel`].
    const fn kernel_params(&self) -> GeneratorParams {
        GeneratorParams {
            field_len: self.field_len,
            header_len: P::PACKET_HEADER_LEN,
            valid_pvns: self.valid_pvns,
            max_packet_len: self.max_packet_len,
            release_deadline: self.release_deadline,
            idle_policy: self.idle_policy,
            idle_packet_kind: self.idle_packet_kind,
            idle_pattern: self.idle_pattern,
            idle_field: P::IDLE_FIELD,
        }
    }
}

#[cfg(all(feature = "tm", any(feature = "spp", feature = "epp")))]
impl PacketGeneratorConfig<crate::protocol::Tm> {
    #[expect(
        clippy::as_conversions,
        reason = "lossless widening u16 -> usize on 16-bit+ targets"
    )]
    const MAX_ZONE: usize = (aldis_tm::PacketOffset::MAX as usize).saturating_add(1);

    /// Const-evaluable counterpart of [`Self::new`] for TM (LNK-010…LNK-015, RS-012).
    ///
    /// # Errors
    /// As [`Self::new`].
    pub const fn new_const(
        vc: aldis_core::ids::VcId<3>,
        protocol: crate::protocol::TmParams,
        field_len: usize,
        valid_pvns: ValidPvns,
        max_packet_len: usize,
    ) -> Result<Self> {
        Self::new_with_max_zone(
            vc,
            protocol,
            field_len,
            valid_pvns,
            max_packet_len,
            Self::MAX_ZONE,
        )
    }

    /// Const-evaluable counterpart of [`Self::with_idle`] for TM (LNK-013, LNK-014, RS-012).
    ///
    /// # Errors
    /// As [`Self::with_idle`].
    pub const fn with_idle_const(
        self,
        policy: IdlePolicy,
        kind: IdlePacketKind,
        pattern: u8,
    ) -> Result<Self> {
        self.with_idle_with_max_zone(policy, kind, pattern, Self::MAX_ZONE)
    }
}

#[cfg(all(feature = "aos", any(feature = "spp", feature = "epp")))]
impl PacketGeneratorConfig<crate::protocol::Aos> {
    #[expect(
        clippy::as_conversions,
        reason = "lossless widening u16 -> usize on 16-bit+ targets"
    )]
    const fn max_zone(protocol: crate::protocol::AosParams) -> usize {
        (aldis_aos::PacketPointer::max_offset(protocol.edition) as usize).saturating_add(1)
    }

    /// Const-evaluable counterpart of [`Self::new`] for AOS (LNK-010…LNK-015, RS-012).
    ///
    /// # Errors
    /// As [`Self::new`].
    pub const fn new_const(
        vc: aldis_core::ids::VcId<6>,
        protocol: crate::protocol::AosParams,
        field_len: usize,
        valid_pvns: ValidPvns,
        max_packet_len: usize,
    ) -> Result<Self> {
        let max_zone = Self::max_zone(protocol);
        Self::new_with_max_zone(
            vc,
            protocol,
            field_len,
            valid_pvns,
            max_packet_len,
            max_zone,
        )
    }

    /// Const-evaluable counterpart of [`Self::with_idle`] for AOS (LNK-013, LNK-014, RS-012).
    ///
    /// # Errors
    /// As [`Self::with_idle`].
    pub const fn with_idle_const(
        self,
        policy: IdlePolicy,
        kind: IdlePacketKind,
        pattern: u8,
    ) -> Result<Self> {
        let max_zone = Self::max_zone(self.protocol);
        self.with_idle_with_max_zone(policy, kind, pattern, max_zone)
    }
}

#[cfg(all(feature = "uslp", feature = "epp"))]
impl PacketGeneratorConfig<crate::protocol::Uslp> {
    #[expect(
        clippy::as_conversions,
        reason = "lossless widening u16 -> usize on 16-bit+ targets"
    )]
    const MAX_ZONE: usize = (aldis_uslp::TfdzOffset::MAX as usize).saturating_add(1);

    /// Const-evaluable counterpart of [`Self::new`] for USLP (LNK-010…LNK-015, RS-012).
    ///
    /// # Errors
    /// As [`Self::new`].
    pub const fn new_const(
        vc: aldis_core::ids::VcId<6>,
        protocol: crate::protocol::UslpParams,
        field_len: usize,
        valid_pvns: ValidPvns,
        max_packet_len: usize,
    ) -> Result<Self> {
        Self::new_with_max_zone(
            vc,
            protocol,
            field_len,
            valid_pvns,
            max_packet_len,
            Self::MAX_ZONE,
        )
    }

    /// Const-evaluable counterpart of [`Self::with_idle`] for USLP (LNK-013, LNK-014, RS-012).
    ///
    /// # Errors
    /// As [`Self::with_idle`].
    pub const fn with_idle_const(
        self,
        policy: IdlePolicy,
        kind: IdlePacketKind,
        pattern: u8,
    ) -> Result<Self> {
        self.with_idle_with_max_zone(policy, kind, pattern, Self::MAX_ZONE)
    }
}

/// An input of the `PacketGenerator` (docs/04-engines.md §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeneratorInput<'a, P: PacketProtocol> {
    /// A packet, whole and with its length field agreeing with the octets (LNK-010, LNK-015).
    SubmitPacket(&'a [u8]),
    /// Give out the next releasable field, or the idle field of the `IdleField` policy
    /// (LNK-012, LNK-014).
    Release,
    /// The release deadline of the started field may have passed (API-053, LNK-012).
    Timeout,
    /// Replace the configuration between data units (LNK-003, GEN-061).
    Reconfigure(PacketGeneratorConfig<P>),
}

/// A data field the generator gives out, for the multiplexer's `Offer` (LNK-076, API-054).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataField<P: PacketProtocol> {
    /// The VCID of the generator.
    pub vc: P::Vc,
    /// Where the field is in the output area: the TM data field, the AOS `M_PDU`, the USLP TFDF
    /// (header and TFDZ).
    pub field: OutRange,
    /// The First Header Pointer of the field, in the codec's type (TM carries it in the frame
    /// header; AOS and USLP also have it inside the field).
    pub pointer: P::FieldPointer,
    /// The MAP and `QoS` of the field (USLP).
    pub route: Option<Route>,
}

/// An action of the `PacketGenerator` (API-057).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeneratorOutput<P: PacketProtocol> {
    /// A data field, in the output area (LNK-011).
    DataField(DataField<P>),
    /// `Reconfigure` discarded this many octets: the started field and the queue (LNK-003).
    Discarded {
        /// The octets held, an idle residue included.
        octets: usize,
    },
}

/// The actions of one input of the `PacketGenerator` (LNK-074).
pub type GeneratorActions<P> = Actions<GeneratorOutput<P>, PACKET_GENERATOR_MAX_ACTIONS>;

/// The read-only status of a `PacketGenerator`, for housekeeping telemetry (API-056, LNK-002).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GeneratorStatus {
    /// Packets taken.
    pub packets_in: Counter,
    /// Data fields given out (idle fields included).
    pub fields_out: Counter,
    /// Idle packets generated to complete a field (LNK-013).
    pub idle_packets: Counter,
    /// Idle fields given out under the `IdleField` policy (LNK-014).
    pub idle_fields: Counter,
    /// Packets refused as invalid (LNK-010).
    pub refused: Counter,
    /// Packets refused with `WouldBlock` (LNK-015).
    pub would_block: Counter,
    /// Octets discarded by `Reconfigure` (LNK-003).
    pub discarded_octets: Counter,
    /// The packet queue (API-060).
    pub queue: Occupancy,
    /// The field being assembled (API-060).
    pub field: Occupancy,
}

impl GeneratorStatus {
    const ZERO: Self = Self {
        packets_in: Counter::new(),
        fields_out: Counter::new(),
        idle_packets: Counter::new(),
        idle_fields: Counter::new(),
        refused: Counter::new(),
        would_block: Counter::new(),
        discarded_octets: Counter::new(),
        queue: Occupancy::new(),
        field: Occupancy::new(),
    };
}

/// The `PacketGenerator` of one VC (LNK-010…LNK-015).
///
/// `D` is the capacity of the data field in octets and `Q` the capacity of the packet queue in
/// octets (LNK-015, GEN-011); a configuration that needs more is refused with
/// `CapacityExceeded`.
///
/// A caller builds the engine in place in its own storage, without an engine on the stack, from
/// [`new_head`](Self::new_head) and all-zero buffers, the empty state (CABI-040, GEN-012).
/// [`HEAD_OFFSET`](Self::HEAD_OFFSET) and [`BUFFERS_OFFSET`](Self::BUFFERS_OFFSET) are the offsets
/// of the two fields.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketGenerator<P: PacketProtocol, const D: usize, const Q: usize> {
    head: PacketGeneratorHead<P>,
    bufs: PacketGeneratorBuffers<D, Q>,
}

/// Everything of a [`PacketGenerator`] but its octet buffers: the part that is built from the
/// configuration (LNK-010…LNK-015).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketGeneratorHead<P: PacketProtocol> {
    config: PacketGeneratorConfig<P>,
    kernel: GeneratorKernel,
}

/// The octet buffers of a [`PacketGenerator`]: the data field zone (`D` octets) and the packet
/// queue (`Q` octets). Plain arrays of octets, valid when all zero, which is the empty state
///
/// Requirements: CABI-040 (in-place construction, M4 plan WP-7), LNK-010…LNK-015, LNK-002, LNK-003; docs/04-engines.md §2.1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketGeneratorBuffers<const D: usize, const Q: usize> {
    zone: [u8; D],
    queue: [u8; Q],
}

impl<const D: usize, const Q: usize> PacketGeneratorBuffers<D, Q> {
    /// Empty buffers.
    ///
    /// Requirements: CABI-040 (in-place construction, M4 plan WP-7), LNK-010…LNK-015, LNK-002, LNK-003; docs/04-engines.md §2.1.
    pub const ZERO: Self = Self {
        zone: [0; D],
        queue: [0; Q],
    };
}

impl<P: PacketProtocol, const D: usize, const Q: usize> PacketGenerator<P, D, Q> {
    /// A generator with an empty field and queue.
    ///
    /// # Errors
    /// `CapacityExceeded` (`field_len` or `max_packet_len`) if the configuration needs more
    /// than `D` octets of data field, or a Maximum Packet Length above the octets of the packet zone
    /// and the queue together, which no empty generator could take (GEN-011, LNK-015).
    pub const fn new(config: PacketGeneratorConfig<P>) -> Result<Self> {
        match Self::new_head(config) {
            Ok(head) => Ok(Self {
                head,
                bufs: PacketGeneratorBuffers::ZERO,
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

    /// The head of a generator with an empty field and queue: the part of [`Self::new`] that is
    /// built from the configuration.
    ///
    /// # Errors
    /// As [`Self::new`].
    ///
    /// Requirements: CABI-040 (in-place construction, M4 plan WP-7), LNK-010…LNK-015, LNK-002, LNK-003; docs/04-engines.md §2.1.
    pub const fn new_head(config: PacketGeneratorConfig<P>) -> Result<PacketGeneratorHead<P>> {
        if let Err(e) = Self::check_capacity(&config) {
            return Err(e);
        }
        Ok(PacketGeneratorHead {
            config,
            kernel: GeneratorKernel::new(),
        })
    }

    const fn check_capacity(config: &PacketGeneratorConfig<P>) -> Result<()> {
        if config.field_len > D {
            Err(Error::new(ErrorKind::CapacityExceeded).with_field(field::FIELD_LEN))
        } else if config.max_packet_len > config.zone_len().saturating_add(Q) {
            Err(Error::new(ErrorKind::CapacityExceeded).with_field(field::MAX_PACKET_LEN))
        } else {
            Ok(())
        }
    }

    /// The configuration in force.
    ///
    /// Requirements: LNK-010…LNK-015, LNK-002, LNK-003; docs/04-engines.md §2.1.
    #[must_use]
    pub const fn config(&self) -> &PacketGeneratorConfig<P> {
        &self.head.config
    }

    /// The status snapshot: counters and occupancy (API-056, LNK-002).
    #[must_use]
    pub const fn status(&self) -> &GeneratorStatus {
        self.head.kernel.status()
    }

    /// The earliest instant at which `Timeout` must be fed: when the started field that is not
    /// yet releasable reaches its release deadline; none without a deadline (API-053, LNK-012).
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        self.head
            .kernel
            .next_deadline(self.head.config.release_deadline)
    }

    /// Runs one input (API-057).
    ///
    /// An input that fails leaves the field, the queue, and the configuration as they were and
    /// writes no action (API-058); the housekeeping counters of the status count a refusal.
    ///
    /// # Errors
    /// - `SubmitPacket`: `InvalidField` (`packet_version`) for a PVN outside the valid set,
    ///   `LengthMismatch` (`packet_len`) if the length field disagrees with the octets given,
    ///   `OutOfRange` (`max_packet_len`) for a longer packet (LNK-010); `WouldBlock` if the
    ///   field and the queue cannot take the packet whole (LNK-015, API-052).
    /// - `Release`: `BufferTooSmall` if `out` is shorter than the data field (LNK-075).
    /// - `Reconfigure`: `CapacityExceeded` as for [`new`](Self::new).
    pub fn step(
        &mut self,
        input: GeneratorInput<'_, P>,
        now: Instant,
        out: &mut (impl aldis_core::OutputBuffer + ?Sized),
    ) -> Result<GeneratorActions<P>> {
        self.step_inner(input, now, out.as_target())
    }

    fn step_inner<B: aldis_core::OutputBuffer + ?Sized>(
        &mut self,
        input: GeneratorInput<'_, P>,
        now: Instant,
        out: &mut B,
    ) -> Result<GeneratorActions<P>> {
        let mut actions = GeneratorActions::new();
        match input {
            GeneratorInput::SubmitPacket(packet) => {
                let params = self.head.config.kernel_params();
                self.head.kernel.submit(
                    &mut self.bufs.zone,
                    &mut self.bufs.queue,
                    params,
                    packet,
                    now,
                )?;
            }
            GeneratorInput::Release => {
                if let Some(field) = self.release(now, out)? {
                    actions = GeneratorActions::one(GeneratorOutput::DataField(field));
                }
            }
            GeneratorInput::Timeout => {
                self.head
                    .kernel
                    .timeout(self.head.config.release_deadline, now);
            }
            GeneratorInput::Reconfigure(config) => {
                Self::check_capacity(&config)?;
                self.head.config = config;
                let octets = self.head.kernel.reconfigure();
                if octets > 0 {
                    actions = GeneratorActions::one(GeneratorOutput::Discarded { octets });
                }
            }
        }
        Ok(actions)
    }

    /// `Release` (LNK-011…LNK-014).
    fn release<B: aldis_core::OutputBuffer + ?Sized>(
        &mut self,
        now: Instant,
        out: &mut B,
    ) -> Result<Option<DataField<P>>> {
        let params = self.head.config.kernel_params();
        let field_len = params.field_len;
        if out.capacity() < field_len {
            return Err(Error::buffer_too_small(field_len));
        }
        let (pointer, is_idle) = match self.head.kernel.plan_release(params) {
            ReleasePlan::None => return Ok(None),
            ReleasePlan::Releasable(ptr) => (ptr, false),
            ReleasePlan::IdleField(ptr) => (ptr, true),
        };
        let encoded = P::encode_pointer(&self.head.config.protocol, pointer)?;
        let area = out
            .init_range(0, field_len)
            .ok_or(Error::buffer_too_small(field_len))?;
        let (header, dst_zone) = area
            .split_at_mut_checked(P::PACKET_HEADER_LEN)
            .ok_or(Error::new(ErrorKind::InternalError))?;
        if is_idle {
            self.head.kernel.write_idle_field(params, dst_zone)?;
        } else {
            self.head.kernel.write_releasable(
                &mut self.bufs.zone,
                &mut self.bufs.queue,
                params,
                dst_zone,
                now,
            )?;
        }
        P::write_header(&self.head.config.protocol, encoded, header);
        Ok(Some(DataField {
            vc: self.head.config.vc,
            field: OutRange::new(0, field_len),
            pointer: encoded,
            route: P::route(&self.head.config.protocol),
        }))
    }
}

/// Returns the total length of the complete packet at the head of `queue` (GEN-020).
fn head_packet_len(queue: &[u8]) -> Result<usize> {
    let kind = queue
        .first()
        .and_then(|&b| packet::kind_of(b))
        .ok_or(Error::new(ErrorKind::InternalError))?;
    let Length::Total(total) = packet::length(kind, queue) else {
        return Err(Error::new(ErrorKind::InternalError));
    };
    Ok(total)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod unit_tests {
    use super::head_packet_len;
    use aldis_core::ErrorKind;

    #[test]
    fn head_packet_len_rejects_empty_invalid_and_truncated_queues() {
        // req: GEN-020
        assert_eq!(
            head_packet_len(&[]).unwrap_err().kind(),
            ErrorKind::InternalError
        );
        assert_eq!(
            head_packet_len(&[0x20]).unwrap_err().kind(),
            ErrorKind::InternalError
        );
        #[cfg(feature = "spp")]
        assert_eq!(
            head_packet_len(&[0x00]).unwrap_err().kind(),
            ErrorKind::InternalError
        );
    }
}

/// The configuration of a generator in a build with one packet codec (GEN-009): the kind and the
/// PVN of the codec not compiled in are refused at configuration time, so a packet of that PVN
/// and the idle packet of that codec never reach the engine.
#[cfg(all(
    test,
    feature = "tm",
    any(
        all(feature = "spp", not(feature = "epp")),
        all(feature = "epp", not(feature = "spp"))
    )
))]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use aldis_core::ids::VcId;
    use aldis_core::time::Instant;

    use super::{
        GeneratorInput, IdlePacketKind, IdlePolicy, PacketGenerator, PacketGeneratorConfig,
    };
    use crate::common::ValidPvns;
    use crate::protocol::{Tm, TmParams};
    use aldis_core::{ErrorKind, Result, field};

    #[cfg(feature = "spp")]
    const PRESENT: IdlePacketKind = IdlePacketKind::SpacePacket;
    #[cfg(feature = "spp")]
    const ABSENT: IdlePacketKind = IdlePacketKind::Encapsulation;
    #[cfg(feature = "spp")]
    const PVNS: ValidPvns = ValidPvns::SPACE;
    #[cfg(feature = "spp")]
    const ABSENT_PACKET: [u8; 3] = [0xE0, 0, 0];
    #[cfg(feature = "epp")]
    const PRESENT: IdlePacketKind = IdlePacketKind::Encapsulation;
    #[cfg(feature = "epp")]
    const ABSENT: IdlePacketKind = IdlePacketKind::SpacePacket;
    #[cfg(feature = "epp")]
    const PVNS: ValidPvns = ValidPvns::ENCAPSULATION;
    #[cfg(feature = "epp")]
    const ABSENT_PACKET: [u8; 7] = [0x00, 0x01, 0xC0, 0x00, 0x00, 0x00, 0x00];

    fn config() -> Result<PacketGeneratorConfig<Tm>> {
        let vc = VcId::<3>::try_from(1_u8)?;
        PacketGeneratorConfig::<Tm>::new(vc, TmParams, 24, PVNS, 64)
    }

    #[test]
    fn the_default_idle_kind_is_the_compiled_one() {
        // req: LNK-013, GEN-009
        assert_eq!(config().unwrap().idle_packet_kind, PRESENT);
    }

    #[test]
    fn with_idle_refuses_the_kind_of_a_codec_not_compiled_in() {
        // req: LNK-013, LNK-078, GEN-009
        let e = config()
            .unwrap()
            .with_idle(IdlePolicy::Oid, ABSENT, 0)
            .unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (ErrorKind::InvalidConfig, Some(field::IDLE_PACKET_KIND))
        );
        assert!(
            config()
                .unwrap()
                .with_idle(IdlePolicy::Oid, PRESENT, 0)
                .is_ok()
        );
    }

    #[test]
    fn submit_refuses_the_pvn_of_a_codec_not_compiled_in() {
        // req: LNK-010, GEN-009
        let mut g = PacketGenerator::<Tm, 24, 64>::new(config().unwrap()).unwrap();
        let mut out = [0_u8; 24];
        let e = g
            .step(
                GeneratorInput::SubmitPacket(&ABSENT_PACKET),
                Instant::from_micros(0),
                &mut out,
            )
            .unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (ErrorKind::InvalidField, Some(field::PACKET_VERSION))
        );
    }
}
