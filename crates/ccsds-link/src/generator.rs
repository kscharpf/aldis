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

use ccsds_core::engine::{Actions, OutRange};
use ccsds_core::time::{Duration, Instant};
use ccsds_core::{Error, ErrorKind, OutputBuffer, Result, field};

use crate::common::{Counter, IdlePacketKind, IdlePolicy, Occupancy, ValidPvns};
use crate::packet::{self, Kind, Length};
use crate::protocol::{IdleField, PacketChannel, Pointer, Route};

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
pub struct PacketGeneratorConfig {
    channel: PacketChannel,
    field_len: usize,
    valid_pvns: ValidPvns,
    max_packet_len: usize,
    release_deadline: Option<Duration>,
    idle_policy: IdlePolicy,
    idle_packet_kind: IdlePacketKind,
    idle_pattern: u8,
}

impl PacketGeneratorConfig {
    /// The configuration of `channel` whose data field is `field_len` octets, header included
    /// (TM data field, AOS `M_PDU`, USLP TFDF), for packets of the PVNs `valid_pvns` of at most
    /// `max_packet_len` octets. It has no release deadline, the `Oid` idle policy, the pattern
    /// `0x00`, and the first idle packet kind of the set that the protocol allows
    /// (LNK-010, LNK-012…LNK-014, RS-012).
    ///
    /// # Errors
    /// `InvalidConfig` (`field_len`) unless the data field holds the header, at least one octet
    /// of packet zone, and at most what the protocol's pointer can address (132.0 §4.1.2.7.6;
    /// 732.0 §4.1.4.2.2; 732.1 §4.1.4.2.4), or (`idle_packet_kind`) a Space Packet idle packet
    /// on a field with a packet zone shorter than 7 octets (LNK-078); `InvalidConfig`
    /// (`max_packet_len`) for 0.
    pub const fn new(
        channel: PacketChannel,
        field_len: usize,
        valid_pvns: ValidPvns,
        max_packet_len: usize,
    ) -> Result<Self> {
        if max_packet_len == 0 {
            return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::MAX_PACKET_LEN));
        }
        let proto = channel.protocol_config();
        let zone = field_len.saturating_sub(proto.packet_header_len());
        // A set holds only the PVNs of compiled codecs (GEN-009), so a Space Packet idle packet
        // is chosen only with `spp`, and an Encapsulation Idle Packet only with `epp`, or, in a
        // build with `spp` alone, the kind `checked` rejects for a zone shorter than 7 octets.
        let kind = match proto.idle_kind() {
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
            channel,
            field_len,
            valid_pvns,
            max_packet_len,
            release_deadline: None,
            idle_policy: IdlePolicy::Oid,
            idle_packet_kind: kind,
            idle_pattern: 0x00,
        }
        .checked()
    }

    /// The same configuration with the idle policy, the idle packet kind that completes a field
    /// (ignored where the protocol fixes it, USLP), and the idle data octet (LNK-013, LNK-014,
    /// RS-012).
    ///
    /// # Errors
    /// `InvalidConfig` (`idle_packet_kind`) if the kind's PVN is not in the valid set, or it is
    /// a Space Packet idle packet and the packet zone is shorter than 7 octets (LNK-078).
    pub const fn with_idle(
        self,
        policy: IdlePolicy,
        kind: IdlePacketKind,
        pattern: u8,
    ) -> Result<Self> {
        let idle_packet_kind = match self.channel.protocol_config().idle_kind() {
            Some(k) => k,
            None => kind,
        };
        Self {
            idle_policy: policy,
            idle_packet_kind,
            idle_pattern: pattern,
            ..self
        }
        .checked()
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
    const fn checked(self) -> Result<Self> {
        let proto = self.channel.protocol_config();
        let zone = self.zone_len();
        if zone == 0 || zone > proto.max_zone_len() {
            return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::FIELD_LEN));
        }
        if proto.idle_kind().is_none() {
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
        self.field_len
            .saturating_sub(self.channel.protocol_config().packet_header_len())
    }

    /// The channel (protocol and VC/MAP) the generator serves.
    ///
    /// Requirements: LNK-010…LNK-015, LNK-002, LNK-003; docs/04-engines.md §2.1.
    #[must_use]
    pub const fn channel(&self) -> &PacketChannel {
        &self.channel
    }

    /// The raw VCID the generator serves.
    ///
    /// Requirements: LNK-010…LNK-015, LNK-002, LNK-003; docs/04-engines.md §2.1.
    #[must_use]
    pub const fn vc(&self) -> u8 {
        self.channel.vc_id()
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
}

/// An input of the `PacketGenerator` (docs/04-engines.md §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeneratorInput<'a> {
    /// A packet, whole and with its length field agreeing with the octets (LNK-010, LNK-015).
    SubmitPacket(&'a [u8]),
    /// Give out the next releasable field, or the idle field of the `IdleField` policy
    /// (LNK-012, LNK-014).
    Release,
    /// The release deadline of the started field may have passed (API-053, LNK-012).
    Timeout,
    /// Replace the configuration between data units (LNK-003, GEN-061).
    Reconfigure(PacketGeneratorConfig),
}

/// A data field the generator gives out, for the multiplexer's `Offer` (LNK-076, API-054).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataField {
    /// The raw VCID of the generator.
    pub vc: u8,
    /// Where the field is in the output area: the TM data field, the AOS `M_PDU`, the USLP TFDF
    /// (header and TFDZ).
    pub field: OutRange,
    /// The raw First Header Pointer of the field (TM carries it in the frame header; AOS and USLP
    /// also have it inside the field).
    pub pointer: u16,
    /// The MAP and `QoS` of the field (USLP).
    pub route: Option<Route>,
}

/// An action of the `PacketGenerator` (API-057).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeneratorOutput {
    /// A data field, in the output area (LNK-011).
    DataField(DataField),
    /// `Reconfigure` discarded this many octets: the started field and the queue (LNK-003).
    Discarded {
        /// The octets held, an idle residue included.
        octets: usize,
    },
}

/// The actions of one input of the `PacketGenerator` (LNK-074).
pub type GeneratorActions = Actions<GeneratorOutput, PACKET_GENERATOR_MAX_ACTIONS>;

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
pub struct PacketGenerator<const D: usize, const Q: usize> {
    head: PacketGeneratorHead,
    bufs: PacketGeneratorBuffers<D, Q>,
}

/// Everything of a [`PacketGenerator`] but its octet buffers: the part that is built from the
/// configuration (LNK-010…LNK-015).
///
/// Holding all generation state and non-generic slice methods here compiles packet queueing, idle
/// completion, and release-deadline logic once instead of once per `<const D: usize, const Q: usize>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketGeneratorHead {
    config: PacketGeneratorConfig,
    fill: usize,
    first_start: Option<usize>,
    started: Option<Instant>,
    releasable: bool,
    queue_len: usize,
    tail: usize,
    status: GeneratorStatus,
}

impl PacketGeneratorHead {
    /// An empty head with zeroed counters.
    const fn new(config: PacketGeneratorConfig) -> Self {
        Self {
            config,
            fill: 0,
            first_start: None,
            started: None,
            releasable: false,
            queue_len: 0,
            tail: 0,
            status: GeneratorStatus::ZERO,
        }
    }

    /// The earliest instant at which `Timeout` must be fed (API-053, LNK-012).
    fn next_deadline(&self) -> Option<Instant> {
        let deadline = self.config.release_deadline?;
        match (self.started, self.releasable) {
            (Some(at), false) => Some(at.saturating_add(deadline)),
            _ => None,
        }
    }

    /// `Timeout` (LNK-012, API-053): marks the started field releasable at its deadline and
    /// changes nothing before it.
    fn timeout(&mut self, now: Instant) {
        if let Some(due) = self.next_deadline()
            && now >= due
        {
            self.releasable = true;
        }
    }

    /// Replaces the configuration and resets the field and queue on `Reconfigure`; returns any
    /// discard action.
    const fn reconfigure(&mut self, config: PacketGeneratorConfig) -> GeneratorActions {
        self.config = config;
        let octets = self.fill.saturating_add(self.queue_len);
        self.reset_field();
        self.queue_len = 0;
        self.tail = 0;
        self.status.discarded_octets.add(octets);
        self.refresh_occupancy();
        if octets > 0 {
            GeneratorActions::one(GeneratorOutput::Discarded { octets })
        } else {
            GeneratorActions::new()
        }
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

    /// `SubmitPacket` (LNK-010, LNK-011, LNK-015).
    fn submit(
        &mut self,
        zone: &mut [u8],
        queue: &mut [u8],
        packet: &[u8],
        now: Instant,
    ) -> Result<()> {
        if let Err(e) = self.check_packet(packet) {
            self.status.refused.incr();
            return Err(e);
        }
        let zone_len = self.config.zone_len();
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
    fn check_packet(&self, packet: &[u8]) -> Result<()> {
        let kind = packet
            .first()
            .and_then(|&b| packet::kind_of(b))
            .filter(|k| match k {
                #[cfg(feature = "spp")]
                Kind::Space => self.config.valid_pvns.space(),
                #[cfg(feature = "epp")]
                Kind::Encapsulation => self.config.valid_pvns.encapsulation(),
            })
            .ok_or(Error::new(ErrorKind::InvalidField).with_field(field::PACKET_VERSION))?;
        match packet::length(kind, packet) {
            Length::Total(n) if n == packet.len() => {}
            Length::Total(_) | Length::More | Length::Invalid => {
                return Err(Error::new(ErrorKind::LengthMismatch).with_field(field::PACKET_LEN));
            }
        }
        if packet.len() > self.config.max_packet_len {
            return Err(Error::out_of_range(
                field::MAX_PACKET_LEN,
                crate::common::len_u64(self.config.max_packet_len),
                crate::common::len_u64(packet.len()),
            ));
        }
        Ok(())
    }

    /// `Release` (LNK-011…LNK-014).
    fn release<B: OutputBuffer + ?Sized>(
        &mut self,
        zone: &mut [u8],
        queue: &mut [u8],
        now: Instant,
        out: &mut B,
    ) -> Result<Option<DataField>> {
        let proto = self.config.channel.protocol_config();
        let field_len = self.config.field_len;
        if out.capacity() < field_len {
            return Err(Error::buffer_too_small(field_len));
        }
        let (pointer, is_idle) = if self.releasable {
            let zone_len = self.config.zone_len();
            let pointer = match self.first_start {
                Some(n) => Pointer::StartsAt(n),
                None if self.fill >= zone_len => Pointer::NoStart,
                None => Pointer::StartsAt(self.fill),
            };
            (pointer, false)
        } else if matches!(self.config.idle_policy, IdlePolicy::IdleField)
            && !self.continues_a_packet()
        {
            let pointer = match proto.idle_field() {
                IdleField::Packets => Pointer::StartsAt(0),
                IdleField::Pattern => Pointer::OnlyIdle,
            };
            (pointer, true)
        } else {
            return Ok(None);
        };
        let encoded = proto.encode_pointer(pointer)?;
        let area = out
            .init_range(0, field_len)
            .ok_or(Error::buffer_too_small(field_len))?;
        let (header, dst_zone) = area
            .split_at_mut_checked(proto.packet_header_len())
            .ok_or(Error::new(ErrorKind::InternalError))?;
        if is_idle {
            self.write_idle_field(proto.idle_field(), dst_zone)?;
        } else {
            self.write_releasable(zone, queue, dst_zone, now)?;
        }
        proto.write_header(encoded, header);
        Ok(Some(DataField {
            vc: self.config.channel.vc_id(),
            field: OutRange::new(0, field_len),
            pointer: encoded,
            route: proto.route(),
        }))
    }

    /// Writes the releasable field's packet zone into `dst_zone`, advances the queue into the
    /// next field, and updates counters (LNK-011…LNK-013).
    fn write_releasable(
        &mut self,
        zone: &mut [u8],
        queue: &mut [u8],
        dst_zone: &mut [u8],
        now: Instant,
    ) -> Result<()> {
        let (held, completion) = dst_zone
            .split_at_mut_checked(self.fill)
            .ok_or(Error::new(ErrorKind::InternalError))?;
        let mut spill = [0_u8; MIN_SPACE_IDLE];
        let mut spill_len = 0;
        if !completion.is_empty() {
            spill_len = self.write_idle(completion, &mut spill)?;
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
        let zone_len = self.config.zone_len();
        self.pull_from_queue(zone, queue, zone_len)?;
        if self.fill > 0 {
            self.started = Some(now);
        }
        self.releasable = self.fill >= zone_len;
        self.refresh_occupancy();
        Ok(())
    }

    /// Writes an idle field's packet zone into `dst_zone` and updates counters (LNK-014).
    fn write_idle_field(&mut self, idle_field: IdleField, dst_zone: &mut [u8]) -> Result<()> {
        match idle_field {
            IdleField::Packets => {
                let mut none = [0_u8; MIN_SPACE_IDLE];
                self.write_idle(dst_zone, &mut none)?;
            }
            IdleField::Pattern => dst_zone.fill(self.config.idle_pattern),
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
        &self,
        completion: &mut [u8],
        #[cfg_attr(
            not(feature = "spp"),
            expect(unused_variables, reason = "only a Space Packet idle packet spills")
        )]
        spill: &mut [u8],
    ) -> Result<usize> {
        let pattern = self.config.idle_pattern;
        match self.config.idle_packet_kind {
            #[cfg(feature = "epp")]
            IdlePacketKind::Encapsulation => {
                ccsds_epp::idle(completion.len(), pattern, completion)?;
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
                let cfg = ccsds_spp::SppConfig::new(total)?;
                let octet = [pattern];
                let idle = ccsds_spp::IdlePacket::new(&cfg, total)?.with_pattern(&octet);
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

impl<const D: usize, const Q: usize> PacketGenerator<D, Q> {
    /// A generator with an empty field and queue.
    ///
    /// # Errors
    /// `CapacityExceeded` (`field_len` or `max_packet_len`) if the configuration needs more
    /// than `D` octets of data field, or a Maximum Packet Length above the octets of the packet zone
    /// and the queue together, which no empty generator could take (GEN-011, LNK-015).
    pub const fn new(config: PacketGeneratorConfig) -> Result<Self> {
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
    pub const fn new_head(config: PacketGeneratorConfig) -> Result<PacketGeneratorHead> {
        if let Err(e) = Self::check_capacity(&config) {
            return Err(e);
        }
        Ok(PacketGeneratorHead::new(config))
    }

    const fn check_capacity(config: &PacketGeneratorConfig) -> Result<()> {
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
    pub const fn config(&self) -> &PacketGeneratorConfig {
        &self.head.config
    }

    /// The status snapshot: counters and occupancy (API-056, LNK-002).
    #[must_use]
    pub const fn status(&self) -> &GeneratorStatus {
        &self.head.status
    }

    /// The earliest instant at which `Timeout` must be fed: when the started field that is not
    /// yet releasable reaches its release deadline; none without a deadline (API-053, LNK-012).
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        self.head.next_deadline()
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
    /// - `Reconfigure`: `InvalidConfig` (`link_protocol`) for another protocol (LNK-003),
    ///   `CapacityExceeded` as for [`new`](Self::new).
    pub fn step(
        &mut self,
        input: GeneratorInput<'_>,
        now: Instant,
        out: &mut (impl ccsds_core::OutputBuffer + ?Sized),
    ) -> Result<GeneratorActions> {
        match input {
            GeneratorInput::SubmitPacket(packet) => {
                self.head
                    .submit(&mut self.bufs.zone, &mut self.bufs.queue, packet, now)?;
                Ok(GeneratorActions::new())
            }
            GeneratorInput::Release => {
                let field = self.head.release(
                    &mut self.bufs.zone,
                    &mut self.bufs.queue,
                    now,
                    out.as_target(),
                )?;
                Ok(match field {
                    Some(field) => GeneratorActions::one(GeneratorOutput::DataField(field)),
                    None => GeneratorActions::new(),
                })
            }
            GeneratorInput::Timeout => {
                self.head.timeout(now);
                Ok(GeneratorActions::new())
            }
            GeneratorInput::Reconfigure(config) => {
                self.head
                    .config
                    .channel
                    .protocol()
                    .check_same(config.channel.protocol())?;
                Self::check_capacity(&config)?;
                Ok(self.head.reconfigure(config))
            }
        }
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
    use ccsds_core::ErrorKind;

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

    #[cfg(feature = "tm")]
    #[test]
    fn write_releasable_and_pull_from_queue_refuse_corrupt_invariants() {
        // req: GEN-020, LNK-011
        use ccsds_core::ids::VcId;
        use ccsds_core::time::Instant;

        use super::{PacketGeneratorConfig, PacketGeneratorHead};
        use crate::common::ValidPvns;
        use crate::protocol::PacketChannel;

        #[cfg(feature = "spp")]
        let valid_pvns = ValidPvns::SPACE;
        #[cfg(all(not(feature = "spp"), feature = "epp"))]
        let valid_pvns = ValidPvns::ENCAPSULATION;
        let vc = VcId::<3>::try_from(0_u8).unwrap();
        let config =
            PacketGeneratorConfig::new(PacketChannel::Tm { vc }, 16, valid_pvns, 16).unwrap();
        let mut head = PacketGeneratorHead::new(config);
        let mut zone = [0_u8; 16];
        let mut queue = [0_u8; 16];
        let mut dst = [0_u8; 4];

        // `fill > dst.len()` triggers split_at_mut_checked error.
        head.fill = 8;
        assert_eq!(
            head.write_releasable(&mut zone, &mut queue, &mut dst, Instant::from_micros(0))
                .unwrap_err()
                .kind(),
            ErrorKind::InternalError
        );

        // `queue_len > queue.len()` triggers get(..queue_len) error.
        head.fill = 0;
        head.queue_len = 32;
        assert_eq!(
            head.pull_from_queue(&mut zone, &mut queue, 16)
                .unwrap_err()
                .kind(),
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
    use ccsds_core::ids::VcId;
    use ccsds_core::time::Instant;

    use super::{
        GeneratorInput, IdlePacketKind, IdlePolicy, PacketGenerator, PacketGeneratorConfig,
    };
    use crate::common::ValidPvns;
    use crate::protocol::PacketChannel;
    use ccsds_core::{ErrorKind, Result, field};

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

    fn config() -> Result<PacketGeneratorConfig> {
        let vc = VcId::<3>::try_from(1_u8)?;
        PacketGeneratorConfig::new(PacketChannel::Tm { vc }, 24, PVNS, 64)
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
        let mut g = PacketGenerator::<24, 64>::new(config().unwrap()).unwrap();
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
