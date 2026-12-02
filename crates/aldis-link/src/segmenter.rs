//! The `MapSegmenter`: divides SDUs into FDUs and TFDFs (LNK-040…LNK-043, LNK-002, LNK-003,
//! LNK-012, LNK-074, LNK-075, LNK-078; docs/04-engines.md §2.3, §4).
//!
//! It serves a TC Virtual Channel or a variable-length USLP Virtual Channel, and divides packets,
//! `MAP_SDUs`, and octet streams into the Frame Data Units or TFDFs of its MAPs.
//!
//! The engine serves one VC of one protocol (LNK-001). It takes packets (`SubmitPacket`), SDUs
//! (`SubmitSdu`), and, on USLP, octets of a stream (`SubmitOctets`) for a MAP, queues them whole
//! (LNK-040, API-052), and hands out one FDU or TFDF for each `NextFdu` request, which names the
//! request (`handle`) and the quality of service (LNK-043). It holds no output queue (API-059):
//! the caller feeds the FDU to FOP-1 (`RequestAd`, `RequestBd`) or to the multiplexer.
//!
//! **Order (LNK-041).** The segmenter serves the queue in the order of submission. It completes
//! the SDU in progress, whatever the MAP of the next one, before it starts another: the Blue Book
//! lets a TC sender interleave MAPs (232.0 §4.3.3.1–3), and the engine does not use that freedom.
//! A `NextFdu` whose `QoS` differs from that of the SDU in progress fails with `InvalidField`
//! (`qos`) and changes nothing.
//!
//! **Blocking (LNK-040, LNK-042).** Where a MAP permits blocking, the packets that follow each
//! other in the queue, of that MAP, share one FDU or TFDF as long as each fits whole; a packet
//! that needs segmentation is never blocked, and an SDU is never blocked.
//!
//! **Octet streams (LNK-042, LNK-012).** The octets of a stream MAP fill a TFDZ in order (rule
//! `011`) and join one queue entry for each stream MAP. A TFDZ is *started* when its first octet is
//! submitted, *releasable* when it is full or when the MAP's release deadline has passed since it
//! started and `Timeout` has said so, and `NextFdu` hands out a releasable one; one that is not
//! releasable waits, and does not hold the packets and SDUs behind it. The octets that did not fit
//! start the next TFDZ when the full one is handed out. A stream TFDZ never interrupts the SDU in
//! progress (732.1 §4.1.4.2.2.1.6).
//!
//! **Bounds (LNK-074, LNK-075, API-062).** Every input returns at most one action
//! ([`MAP_SEGMENTER_MAX_ACTIONS`]): `NextFdu` one `Fdu`, `Reconfigure` one `Discarded`, the other
//! inputs none. `NextFdu` writes at most `max_fdu_len` octets (`L`, the FDU or TFDF with its
//! header) to the output area and fails with `BufferTooSmall` when the area is shorter, whether
//! or not an FDU is ready; the other inputs write nothing.

use aldis_core::engine::{Actions, OutRange};
use aldis_core::ids::{MapId, VcId};
use aldis_core::time::{Duration, Instant};
use aldis_core::{Error, ErrorKind, Result, field};

use crate::common::{Counter, MapService, Occupancy, Qos};
use crate::protocol::LinkProtocol;

mod kernel;
use kernel::{MapMeta, QosAllowance, SegmenterKernel};

/// The most actions one input of the `MapSegmenter` returns: `NextFdu` returns at most one `Fdu`,
/// `Reconfigure` at most one `Discarded`, the other inputs none (LNK-074, docs/04-engines.md §4).
pub const MAP_SEGMENTER_MAX_ACTIONS: usize = 1;

/// The handle of a `NextFdu` request, echoed in the FDU it produces (LNK-043, API-054); the type
/// of the handle of FOP-1 requests.
pub type Handle = u32;

/// The octets in front of a queued entry: its kind, its MAP, and its length (16 bits).
const PREFIX: usize = 4;

/// The longest entry (SDU, packet, or run of stream octets) that its 16-bit length can count.
const MAX_ENTRY: usize = 0xFFFF;

/// How an FDU or TFDF relates to the SDU it carries (232.0 Table 4-2; 732.1 Table 4-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Framing {
    /// A whole SDU, or several whole packets: flags `11` (TC), rule `111` (USLP).
    Whole,
    /// The first portion of an SDU: flags `01`, rule `100`.
    First,
    /// A continuing portion: flags `00`, rule `101`.
    Continuing,
    /// The last portion: flags `10`, rule `110`.
    Last,
    /// A TFDZ of an octet stream: rule `011` (USLP only).
    Stream,
}

/// What a MAP of the segmenter carries (232.0 §5.3 Table 5-3; 732.1 §5.4 Table 5-4).
///
/// A [`MapService`] plus what only the segmenter has, the TC MAP that carries either and the
/// release deadline of a stream (OI-96).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmenterService {
    /// Packets and SDUs alike: a TC MAP (the Segment Header does not say which), or a TC VC
    /// without a Segment Header, whose data field content is packets or a `VCA_SDU`.
    Any,
    /// Packets (USLP).
    Packets,
    /// `MAPA_SDUs` (USLP).
    Sdu,
    /// An octet stream (USLP rule `011`), released when full or after the deadline: the longest
    /// time a started TFDZ waits (732.1 §5.4 Table 5-3 note 4; LNK-012).
    OctetStream {
        /// The release deadline of a started TFDZ.
        release_deadline: Duration,
    },
}

impl SegmenterService {
    /// The kind of SDU the MAP carries, or `None` for a MAP that carries packets and SDUs alike
    /// (LNK-040…LNK-043).
    #[must_use]
    pub const fn kind(self) -> Option<MapService> {
        match self {
            Self::Any => None,
            Self::Packets => Some(MapService::Packets),
            Self::Sdu => Some(MapService::Sdu),
            Self::OctetStream { .. } => Some(MapService::OctetStream),
        }
    }
}

/// Protocol-specific parameters of a VC served by [`MapSegmenter`] (LNK-001).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SegmenterChannel {
    /// TC Virtual Channel (232.0 §5.1, §5.3).
    #[cfg(feature = "tc")]
    Tc(TcSegmenterParams),
    /// Variable-length USLP Virtual Channel (732.1 §4.1.4.2.2, §5.3).
    #[cfg(feature = "uslp")]
    Uslp(UslpSegmenterParams),
}

impl SegmenterChannel {
    /// The link protocol of this channel (LNK-001, LNK-003).
    #[must_use]
    pub const fn link_protocol(&self) -> LinkProtocol {
        match self {
            #[cfg(feature = "tc")]
            Self::Tc(_) => LinkProtocol::Tc,
            #[cfg(feature = "uslp")]
            Self::Uslp(_) => LinkProtocol::Uslp,
        }
    }

    /// Whether the protocol supports octet-stream MAPs (USLP).
    const fn supports_streams(&self) -> bool {
        match self {
            #[cfg(feature = "tc")]
            Self::Tc(_) => false,
            #[cfg(feature = "uslp")]
            Self::Uslp(_) => true,
        }
    }

    /// The highest MAP Identifier the protocol allows (63 on TC, 15 on USLP).
    const fn max_map_id(&self) -> u8 {
        match self {
            #[cfg(feature = "tc")]
            Self::Tc(_) => 63,
            #[cfg(feature = "uslp")]
            Self::Uslp(_) => 15,
        }
    }

    /// The octets in front of the user data of an FDU or TFDF.
    const fn header_len(&self) -> usize {
        match self {
            #[cfg(feature = "tc")]
            Self::Tc(p) => tc_impl::header_len(p),
            #[cfg(feature = "uslp")]
            Self::Uslp(_) => 1,
        }
    }

    /// The longest FDU or TFDF the protocol allows on the VC.
    const fn max_fdu_len(&self) -> usize {
        match self {
            #[cfg(feature = "tc")]
            Self::Tc(p) => tc_impl::max_fdu_len(p),
            #[cfg(feature = "uslp")]
            Self::Uslp(_) => uslp_impl::MAX_TFDF,
        }
    }

    /// The one MAP of a VC that has no MAP Identifier on the wire (a TC VC without a Segment
    /// Header), or `None`.
    const fn implicit_map(&self) -> Option<MapEntry> {
        match self {
            #[cfg(feature = "tc")]
            Self::Tc(p) => tc_impl::implicit_map(p),
            #[cfg(feature = "uslp")]
            Self::Uslp(_) => None,
        }
    }

    /// Protocol-specific checks of one MAP (LNK-078).
    const fn check_map(&self, map: &MapEntry) -> Result<()> {
        match (self, map.params) {
            #[cfg(feature = "tc")]
            (Self::Tc(_), SegmenterMapParams::Tc) => Ok(()),
            #[cfg(feature = "uslp")]
            (Self::Uslp(ch), SegmenterMapParams::Uslp(upid)) => uslp_impl::check_map(ch, map, upid),
            #[cfg(all(feature = "tc", feature = "uslp"))]
            _ => Err(Error::new(ErrorKind::InvalidConfig).with_field(field::LINK_PROTOCOL)),
        }
    }

    /// Whether an FDU of `framing` (`blocked`: of several packets) can be sent with `qos`
    /// (LNK-078).
    const fn allows(&self, qos: Qos, framing: Framing, blocked: bool) -> bool {
        let _ = (qos, framing, blocked);
        match self {
            #[cfg(feature = "tc")]
            Self::Tc(_) => true,
            #[cfg(feature = "uslp")]
            Self::Uslp(ch) => uslp_impl::allows(ch, qos, framing, blocked),
        }
    }

    /// Writes the header of an FDU of `map` and `framing` into `header`, `header_len` octets.
    fn write_header(&self, map: &MapEntry, framing: Framing, header: &mut [u8]) {
        match (self, map.params) {
            #[cfg(feature = "tc")]
            (Self::Tc(ch), SegmenterMapParams::Tc) => {
                tc_impl::write_header(ch, map.id, framing, header);
            }
            #[cfg(feature = "uslp")]
            (Self::Uslp(_), SegmenterMapParams::Uslp(upid)) => {
                uslp_impl::write_header(upid, framing, header);
            }
            #[cfg(all(feature = "tc", feature = "uslp"))]
            _ => {}
        }
    }
}

/// Protocol-specific parameters of one MAP in a [`MapSegmenter`] (LNK-040, LNK-042, LNK-078).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmenterMapParams {
    /// TC (no per-MAP protocol parameters).
    #[cfg(feature = "tc")]
    Tc,
    /// USLP (the UPID of the MAP's TFDFs; 732.1 §4.1.4.2.3).
    #[cfg(feature = "uslp")]
    Uslp(aldis_uslp::Upid),
}

/// The configuration of one MAP (232.0 §5.4 Table 5-4; 732.1 §5.5 Table 5-4; LNK-040,
/// LNK-042, LNK-078).
///
/// Built by [`tc`](Self::tc) or [`uslp`](Self::uslp) and the `with_` methods that check the
/// parameter they set (API-040, RS-020).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapEntry {
    id: u8,
    service: SegmenterService,
    max_sdu_len: Option<usize>,
    blocking: bool,
    params: SegmenterMapParams,
}

impl MapEntry {
    /// A TC MAP `id` of `service` that neither segments nor blocks: an SDU longer than one FDU is
    /// refused (LNK-040).
    #[cfg(feature = "tc")]
    #[must_use]
    pub const fn tc(id: MapId<6>, service: SegmenterService) -> Self {
        Self {
            id: id.get(),
            service,
            max_sdu_len: None,
            blocking: false,
            params: SegmenterMapParams::Tc,
        }
    }

    /// A USLP MAP `id` of `service` and `upid` that neither segments nor blocks (LNK-042).
    #[cfg(feature = "uslp")]
    #[must_use]
    pub const fn uslp(id: MapId<4>, service: SegmenterService, upid: aldis_uslp::Upid) -> Self {
        Self {
            id: id.get(),
            service,
            max_sdu_len: None,
            blocking: false,
            params: SegmenterMapParams::Uslp(upid),
        }
    }

    /// The same MAP with segmentation permitted for SDUs of at most `max_sdu_len` octets, the
    /// maximum `MAP_SDU` length (232.0 Table 5-4; LNK-040, LNK-078).
    ///
    /// # Errors
    /// `InvalidConfig` (`max_sdu_len`) for 0 and for more than 65 535 octets, the length a queued
    /// entry counts.
    pub const fn with_segmentation(self, max_sdu_len: usize) -> Result<Self> {
        if max_sdu_len == 0 || max_sdu_len > MAX_ENTRY {
            Err(Error::new(ErrorKind::InvalidConfig).with_field(field::MAX_SDU_LEN))
        } else {
            Ok(Self {
                max_sdu_len: Some(max_sdu_len),
                ..self
            })
        }
    }

    /// The same MAP with blocking of packets permitted (LNK-040, LNK-042).
    #[must_use]
    pub const fn with_blocking(self) -> Self {
        Self {
            blocking: true,
            ..self
        }
    }

    /// The MAP Identifier (0–63 on TC, 0–15 on USLP).
    ///
    /// Requirements: LNK-040…LNK-043, LNK-002, LNK-003; docs/04-engines.md §2.3.
    #[must_use]
    pub const fn id(&self) -> u8 {
        self.id
    }

    /// What the MAP carries.
    ///
    /// Requirements: LNK-040…LNK-043, LNK-002, LNK-003; docs/04-engines.md §2.3.
    #[must_use]
    pub const fn service(&self) -> SegmenterService {
        self.service
    }

    /// The maximum `MAP_SDU` length if the MAP permits segmentation, else `None`.
    ///
    /// Requirements: LNK-040…LNK-043, LNK-002, LNK-003; docs/04-engines.md §2.3.
    #[must_use]
    pub const fn segmentation(&self) -> Option<usize> {
        self.max_sdu_len
    }

    /// Whether blocking of packets is permitted.
    ///
    /// Requirements: LNK-040…LNK-043, LNK-002, LNK-003; docs/04-engines.md §2.3.
    #[must_use]
    pub const fn blocking(&self) -> bool {
        self.blocking
    }

    /// The protocol-specific parameters of the MAP.
    ///
    /// Requirements: LNK-040…LNK-043, LNK-002, LNK-003; docs/04-engines.md §2.3.
    #[must_use]
    pub const fn params(&self) -> SegmenterMapParams {
        self.params
    }
}

/// The configuration of a `MapSegmenter` for up to `M` MAPs (LNK-040…LNK-042, LNK-078).
///
/// Built only by [`new`](Self::new), which checks the relations between parameters (API-040,
/// RS-020).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapSegmenterConfig<const M: usize> {
    vc: VcId<6>,
    channel: SegmenterChannel,
    max_fdu_len: usize,
    maps: [Option<MapEntry>; M],
}

impl<const M: usize> MapSegmenterConfig<M> {
    /// The configuration of VC `vc` whose FDUs (TC) or TFDFs (USLP) are at most `max_fdu_len`
    /// octets, header included, with the MAPs `maps`.
    ///
    /// A VC that has no MAP Identifier on the wire (a TC VC without a Segment Header) takes no
    /// MAPs and has one implicit MAP (MAP 0).
    ///
    /// # Errors
    /// - `InvalidConfig` (`max_fdu_len`) unless the FDU holds the header and one octet and is no
    ///   longer than the protocol allows (TC: 1 019 octets, 1 017 with a FECF, 232.0 §4.1.3.1.2).
    /// - `InvalidConfig` (`map_id`) for no MAP, a MAP given to a VC that has none, and a MAP
    ///   given twice; `CapacityExceeded` (`map_id`) for more than `M` MAPs.
    /// - `InvalidConfig` (`data_field_content`) for an octet stream on a protocol that has none,
    ///   (`blocking`) or (`segmentation`) for a stream MAP that blocks or segments.
    /// - those of the protocol (LNK-078): `InvalidConfig` (`vcf_count_len`, `upid`,
    ///   `link_protocol`).
    pub const fn new(
        vc: VcId<6>,
        channel: SegmenterChannel,
        max_fdu_len: usize,
        maps: &[MapEntry],
    ) -> Result<Self> {
        let header = channel.header_len();
        if max_fdu_len <= header || max_fdu_len > channel.max_fdu_len() {
            return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::MAX_FDU_LEN));
        }
        let bad_map = Error::new(ErrorKind::InvalidConfig).with_field(field::MAP_ID);
        let mut table = [None; M];
        let implicit = channel.implicit_map();
        let given = match &implicit {
            Some(entry) if maps.is_empty() => core::slice::from_ref(entry),
            Some(_) => return Err(bad_map),
            None => maps,
        };
        if given.is_empty() {
            return Err(bad_map);
        }
        if given.len() > M {
            return Err(Error::new(ErrorKind::CapacityExceeded).with_field(field::MAP_ID));
        }
        let mut dst: &mut [Option<MapEntry>] = &mut table;
        let mut rest = given;
        // bound: at most `M` iterations (`dst` and `rest` shrink by one each step).
        while let (Some((slot, d_tail)), Some((map, m_tail))) =
            (dst.split_first_mut(), rest.split_first())
        {
            let mut later = m_tail;
            // bound: at most `M - 1` iterations (`later` shrinks by one each step).
            while let Some((other, l_tail)) = later.split_first() {
                if other.id == map.id {
                    return Err(bad_map);
                }
                later = l_tail;
            }
            if let Err(e) = Self::check_map_common(&channel, map) {
                return Err(e);
            }
            if let Err(e) = channel.check_map(map) {
                return Err(e);
            }
            *slot = Some(*map);
            dst = d_tail;
            rest = m_tail;
        }
        Ok(Self {
            vc,
            channel,
            max_fdu_len,
            maps: table,
        })
    }

    const fn check_map_common(channel: &SegmenterChannel, map: &MapEntry) -> Result<()> {
        if let SegmenterService::OctetStream { .. } = map.service {
            if !channel.supports_streams() {
                return Err(
                    Error::new(ErrorKind::InvalidConfig).with_field(field::DATA_FIELD_CONTENT)
                );
            }
            if map.blocking {
                return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::BLOCKING));
            }
            if map.max_sdu_len.is_some() {
                return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::SEGMENTATION));
            }
        }
        Ok(())
    }

    /// The VC the segmenter serves.
    ///
    /// Requirements: LNK-040…LNK-043, LNK-002, LNK-003; docs/04-engines.md §2.3.
    #[must_use]
    pub const fn vc(&self) -> VcId<6> {
        self.vc
    }

    /// The protocol-specific parameters of the VC.
    ///
    /// Requirements: LNK-040…LNK-043, LNK-002, LNK-003; docs/04-engines.md §2.3.
    #[must_use]
    pub const fn channel(&self) -> &SegmenterChannel {
        &self.channel
    }

    /// The longest FDU or TFDF, header included.
    ///
    /// Requirements: LNK-040…LNK-043, LNK-002, LNK-003; docs/04-engines.md §2.3.
    #[must_use]
    pub const fn max_fdu_len(&self) -> usize {
        self.max_fdu_len
    }

    /// The longest user data of one FDU or TFDF: `max_fdu_len` without the header.
    ///
    /// Requirements: LNK-040…LNK-043, LNK-002, LNK-003; docs/04-engines.md §2.3.
    #[must_use]
    pub const fn zone_len(&self) -> usize {
        self.max_fdu_len.saturating_sub(self.channel.header_len())
    }

    /// The MAP `id`, or `None` if it is not configured.
    ///
    /// Requirements: LNK-040…LNK-043, LNK-002, LNK-003; docs/04-engines.md §2.3.
    #[must_use]
    pub fn map(&self, id: u8) -> Option<&MapEntry> {
        self.maps.iter().flatten().find(|m| m.id == id)
    }

    /// The position and entry of the MAP `id` in the table.
    fn lookup(&self, id: u8) -> Option<(usize, &MapEntry)> {
        self.maps
            .iter()
            .enumerate()
            .find_map(|(i, m)| m.as_ref().filter(|m| m.id == id).map(|m| (i, m)))
    }

    /// The MAPs, in the order of configuration.
    ///
    /// Requirements: LNK-040…LNK-043, LNK-002, LNK-003; docs/04-engines.md §2.3.
    pub fn maps(&self) -> impl Iterator<Item = &MapEntry> {
        self.maps.iter().flatten()
    }
}

/// An input of the `MapSegmenter` (docs/04-engines.md §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmenterInput<'a, const M: usize> {
    /// A packet, whole, for a MAP (LNK-040, LNK-042). On a TC VC without a Segment Header the
    /// MAP is the implicit MAP 0.
    SubmitPacket {
        /// The MAP (0–63 on TC, 0–15 on USLP).
        map: u8,
        /// The packet, with its length field agreeing with the octets.
        packet: &'a [u8],
    },
    /// An SDU, whole, for a MAP (a `MAP_SDU`, a `MAPA_SDU`, or the `VCA_SDU` of a TC VC without a
    /// Segment Header) (LNK-040, LNK-042).
    SubmitSdu {
        /// The MAP (0–63 on TC, 0–15 on USLP).
        map: u8,
        /// The SDU.
        sdu: &'a [u8],
    },
    /// Octets of the stream of a MAP (USLP rule `011`) (LNK-042).
    SubmitOctets {
        /// The MAP (0–15 on USLP).
        map: u8,
        /// The octets.
        octets: &'a [u8],
    },
    /// The next FDU or TFDF, for a request of the caller (LNK-043).
    NextFdu {
        /// The handle of the request, echoed in the action.
        handle: Handle,
        /// The quality of service: sequence-controlled for FOP-1 `RequestAd`, expedited for
        /// `RequestBd` (232.1 §4.4).
        qos: Qos,
    },
    /// The release deadline of the started TFDZ of a stream MAP may have passed (API-053,
    /// LNK-012).
    Timeout,
    /// Replace the configuration between data units (LNK-003, GEN-061).
    Reconfigure(MapSegmenterConfig<M>),
}

/// An FDU or TFDF the segmenter hands out (LNK-043, API-054).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegmentedFdu {
    /// The handle of the `NextFdu` request.
    pub handle: Handle,
    /// The VCID of the segmenter.
    pub vc: VcId<6>,
    /// The MAP Identifier; `None` on a TC VC without a Segment Header.
    pub map: Option<u8>,
    /// The quality of service of the request.
    pub qos: Qos,
    /// How the FDU relates to its SDU: the Sequence Flags or the TFDZ Construction Rule.
    pub framing: Framing,
    /// Where the FDU is in the output area, header included (the Segment Header of TC, the
    /// TFDF Header of USLP).
    pub fdu: OutRange,
}

/// An action of the `MapSegmenter` (API-057).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmenterOutput {
    /// An FDU or TFDF, in the output area (LNK-043).
    Fdu(SegmentedFdu),
    /// `Reconfigure` discarded this many octets: the unsent octets of the SDU in progress and of
    /// the queue (LNK-003).
    Discarded {
        /// The octets of SDUs, packets, and streams not yet handed out.
        octets: usize,
    },
}

/// The actions of one input of the `MapSegmenter` (LNK-074).
pub type SegmenterActions = Actions<SegmenterOutput, MAP_SEGMENTER_MAX_ACTIONS>;

/// The read-only status of a `MapSegmenter`, for housekeeping telemetry (API-056, LNK-002).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SegmenterStatus {
    /// Packets, SDUs, and runs of stream octets taken.
    pub submitted: Counter,
    /// FDUs and TFDFs handed out.
    pub fdus_out: Counter,
    /// Inputs refused as invalid (LNK-040, LNK-042).
    pub refused: Counter,
    /// Inputs refused with `WouldBlock`.
    pub would_block: Counter,
    /// Octets discarded by `Reconfigure` (LNK-003).
    pub discarded_octets: Counter,
    /// The unsent user octets in the queue (API-060).
    pub queue: Occupancy,
}

impl SegmenterStatus {
    const ZERO: Self = Self {
        submitted: Counter::new(),
        fdus_out: Counter::new(),
        refused: Counter::new(),
        would_block: Counter::new(),
        discarded_octets: Counter::new(),
        queue: Occupancy::new(),
    };
}

/// What a queued entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Packet,
    Sdu,
    Octets,
}

impl Kind {
    const fn tag(self) -> u8 {
        match self {
            Self::Packet => 1,
            Self::Sdu => 2,
            Self::Octets => 3,
        }
    }

    const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::Packet),
            2 => Some(Self::Sdu),
            3 => Some(Self::Octets),
            _ => None,
        }
    }
}

/// A queued entry: where it starts, what it is, and its user octets.
#[derive(Debug, Clone, Copy)]
struct Entry {
    at: usize,
    kind: Kind,
    map: u8,
    len: usize,
}

impl Entry {
    /// Where the entry ends: the start of the next one.
    const fn end(&self) -> usize {
        self.at.saturating_add(PREFIX).saturating_add(self.len)
    }

    /// Where the user octets start.
    const fn payload(&self) -> usize {
        self.at.saturating_add(PREFIX)
    }
}

/// The SDU in progress (RS-021: the SDU length passed in decides the next state, so a
/// closed enum).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Progress {
    /// No SDU is in progress: the next `NextFdu` starts the first eligible entry.
    Idle,
    /// The first entry that is not a stream has been started with `qos`, and `sent` of its octets
    /// are out.
    Sending { sent: usize, qos: Qos },
}

/// Checked SDU framing plan computed before `out.init_range(...)` so a refused call leaves `out`
/// untouched.
enum SduPlan {
    Whole { total: usize, blocked: usize },
    First,
    Last { sent: usize, remaining: usize },
    Continuing { sent: usize },
}

/// The TFDZ of an octet stream that is being assembled (LNK-012).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StreamTimer {
    /// When the first octet of the TFDZ was submitted.
    started: Option<Instant>,
    /// `Timeout` found the release deadline passed: the TFDZ is releasable.
    due: bool,
}

impl StreamTimer {
    const IDLE: Self = Self {
        started: None,
        due: false,
    };
}

/// The `MapSegmenter` of one VC (LNK-040…LNK-043).
///
/// `M` is the number of MAPs of its configuration and `Q` the capacity of the queue in octets,
/// four octets of kind, MAP, and length included for each entry (GEN-011, LNK-015); a
/// configuration whose longest SDU does not fit is refused with `CapacityExceeded`.
///
/// A caller builds the engine in place in its own storage, without an engine on the stack, from
/// [`new_head`](Self::new_head) and all-zero buffers, the empty state (CABI-040, GEN-012).
/// [`HEAD_OFFSET`](Self::HEAD_OFFSET) and [`BUFFERS_OFFSET`](Self::BUFFERS_OFFSET) are the offsets
/// of the two fields.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapSegmenter<const M: usize, const Q: usize> {
    head: MapSegmenterHead<M>,
    bufs: MapSegmenterBuffers<Q>,
}

/// Everything of a [`MapSegmenter`] but its queue.
///
/// Requirements: CABI-040 (in-place construction, M4 plan WP-7), LNK-040…LNK-043, LNK-002, LNK-003; docs/04-engines.md §2.3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapSegmenterHead<const M: usize> {
    config: MapSegmenterConfig<M>,
    kernel: SegmenterKernel,
    streams: [StreamTimer; M],
}

/// The queue of a [`MapSegmenter`]: `Q` octets, valid when all zero, which is the empty state
///
/// Requirements: CABI-040 (in-place construction, M4 plan WP-7), LNK-040…LNK-043, LNK-002, LNK-003; docs/04-engines.md §2.3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapSegmenterBuffers<const Q: usize> {
    queue: [u8; Q],
}

impl<const Q: usize> MapSegmenterBuffers<Q> {
    /// An empty queue.
    ///
    /// Requirements: CABI-040 (in-place construction, M4 plan WP-7), LNK-040…LNK-043, LNK-002, LNK-003; docs/04-engines.md §2.3.
    pub const ZERO: Self = Self { queue: [0; Q] };
}

impl<const M: usize, const Q: usize> MapSegmenter<M, Q> {
    /// A segmenter with an empty queue.
    ///
    /// # Errors
    /// `CapacityExceeded` (`max_sdu_len`, `max_fdu_len`) if the queue cannot hold the longest SDU
    /// of a MAP, or a TFDZ of an octet stream, with the four octets of its entry.
    ///
    /// Requirements: LNK-040…LNK-043, LNK-002, LNK-003, RS-012; docs/04-engines.md §2.3.
    pub const fn new(config: MapSegmenterConfig<M>) -> Result<Self> {
        match Self::new_head(config) {
            Ok(head) => Ok(Self {
                head,
                bufs: MapSegmenterBuffers::ZERO,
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

    /// The head of a segmenter with an empty queue: the part of [`Self::new`] that is built from
    /// the configuration.
    ///
    /// # Errors
    /// As [`Self::new`].
    ///
    /// Requirements: CABI-040 (in-place construction, M4 plan WP-7), LNK-040…LNK-043, LNK-002, LNK-003, RS-012; docs/04-engines.md §2.3.
    pub const fn new_head(config: MapSegmenterConfig<M>) -> Result<MapSegmenterHead<M>> {
        if let Err(e) = Self::check_capacity(&config) {
            return Err(e);
        }
        Ok(MapSegmenterHead {
            config,
            kernel: SegmenterKernel::new(),
            streams: [StreamTimer::IDLE; M],
        })
    }

    const fn check_capacity(config: &MapSegmenterConfig<M>) -> Result<()> {
        let zone = config.zone_len();
        let mut rest: &[Option<MapEntry>] = &config.maps;
        // bound: at most `M` iterations (`rest` shrinks by one each step).
        while let Some((slot, tail)) = rest.split_first() {
            if let Some(map) = slot {
                let (longest, f) = match map.service {
                    SegmenterService::OctetStream { .. } => (zone, field::MAX_FDU_LEN),
                    SegmenterService::Any | SegmenterService::Packets | SegmenterService::Sdu => {
                        match map.max_sdu_len {
                            Some(max) => (max, field::MAX_SDU_LEN),
                            // No segmentation: one FDU holds the longest SDU.
                            None => (zone, field::MAX_SDU_LEN),
                        }
                    }
                };
                if longest.saturating_add(PREFIX) > Q {
                    return Err(Error::new(ErrorKind::CapacityExceeded).with_field(f));
                }
            }
            rest = tail;
        }
        Ok(())
    }

    /// The configuration in force.
    ///
    /// Requirements: LNK-040…LNK-043, LNK-002, LNK-003; docs/04-engines.md §2.3.
    #[must_use]
    pub const fn config(&self) -> &MapSegmenterConfig<M> {
        &self.head.config
    }

    /// The status snapshot: counters and occupancy (API-056, LNK-002).
    #[must_use]
    pub const fn status(&self) -> &SegmenterStatus {
        self.head.kernel.status()
    }

    /// The earliest instant at which `Timeout` must be fed: the earliest release deadline of a
    /// started TFDZ of a stream MAP that is neither full nor releasable yet; none otherwise
    /// (API-053, LNK-012).
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        (0..M).filter_map(|i| self.deadline_of(i)).min()
    }

    /// The instant at which the TFDZ of the stream MAP at position `i` is due, if it is waiting.
    fn deadline_of(&self, i: usize) -> Option<Instant> {
        let map = self.head.config.maps.get(i)?.as_ref()?;
        let SegmenterService::OctetStream { release_deadline } = map.service else {
            return None;
        };
        let timer = self.head.streams.get(i)?;
        let held = self
            .head
            .kernel
            .stream_entry(&self.bufs.queue, map.id)
            .map_or(0, |e| e.len);
        if timer.due || held >= self.head.config.zone_len() {
            None
        } else {
            Some(timer.started?.saturating_add(release_deadline))
        }
    }

    /// Bitmask of MAP identifiers (`0..64`) whose stream TFDZ is currently marked due.
    fn due_mask(&self) -> u64 {
        let mut mask = 0_u64;
        for (entry, timer) in self.head.config.maps.iter().zip(self.head.streams.iter()) {
            if let Some(m) = entry
                && timer.due
            {
                mask |= 1_u64.unbounded_shl(u32::from(m.id));
            }
        }
        mask
    }

    /// Runs one input (API-057).
    ///
    /// An input that fails leaves the queue, the SDU in progress, and the configuration as they
    /// were and writes no action (API-058); the housekeeping counters of the status count a
    /// refusal.
    ///
    /// # Errors
    /// - `SubmitPacket`: `OutOfRange` (`map_id`) above the protocol's MAP range, `UnknownChannel`
    ///   for a MAP that is not configured, `InvalidField` (`data_field_content`) for a MAP of
    ///   another service, (`packet_version`) for a PVN other than 0 and 7, `LengthMismatch`
    ///   (`packet_len`) if the length field disagrees with the octets, `OutOfRange`
    ///   (`max_sdu_len`) for a packet longer than the maximum `MAP_SDU` length of a MAP that
    ///   segments, (`max_fdu_len`) for one longer than the FDU of a MAP that does not (LNK-040,
    ///   LNK-042); `WouldBlock` if the queue cannot take it whole (API-052).
    /// - `SubmitSdu`: as for a packet without the packet checks; `LengthMismatch` (`sdu_len`)
    ///   for an empty SDU.
    /// - `SubmitOctets`: `OutOfRange` (`map_id`), `UnknownChannel`, `InvalidField`
    ///   (`data_field_content`) for a MAP that is not a stream, `LengthMismatch` (`sdu_len`) for
    ///   no octet, `OutOfRange` (`max_sdu_len`) above 65 535 octets, `WouldBlock`.
    /// - `NextFdu`: `BufferTooSmall` if `out` is shorter than `max_fdu_len` (LNK-075);
    ///   `InvalidField` (`qos`) if the `QoS` differs from that of the SDU in progress, or if the
    ///   FDU needs a VCF Count that the `QoS` does not have (LNK-041, LNK-078).
    /// - `Reconfigure`: `InvalidConfig` (`link_protocol`) if the protocol differs (LNK-003),
    ///   `CapacityExceeded` as for [`new`](Self::new).
    pub fn step(
        &mut self,
        input: SegmenterInput<'_, M>,
        now: Instant,
        out: &mut (impl aldis_core::OutputBuffer + ?Sized),
    ) -> Result<SegmenterActions> {
        self.step_inner(input, now, out.as_target())
    }

    fn step_inner<B: aldis_core::OutputBuffer + ?Sized>(
        &mut self,
        input: SegmenterInput<'_, M>,
        now: Instant,
        out: &mut B,
    ) -> Result<SegmenterActions> {
        let mut actions = SegmenterActions::new();
        match input {
            SegmenterInput::SubmitPacket { map, packet } => {
                self.submit(Kind::Packet, map, packet, now)?;
            }
            SegmenterInput::SubmitSdu { map, sdu } => {
                self.submit(Kind::Sdu, map, sdu, now)?;
            }
            SegmenterInput::SubmitOctets { map, octets } => {
                self.submit(Kind::Octets, map, octets, now)?;
            }
            SegmenterInput::NextFdu { handle, qos } => {
                if let Some(fdu) = self.next_fdu(handle, qos, now, out)? {
                    actions = SegmenterActions::one(SegmenterOutput::Fdu(fdu));
                }
            }
            SegmenterInput::Timeout => {
                for i in 0..M {
                    if self.deadline_of(i).is_some_and(|due| now >= due) {
                        mark_stream_due(&mut self.head.streams, i);
                    }
                }
            }
            SegmenterInput::Reconfigure(config) => {
                self.head
                    .config
                    .channel
                    .link_protocol()
                    .check_same(config.channel.link_protocol())?;
                Self::check_capacity(&config)?;
                self.head.config = config;
                let octets = self.head.kernel.reconfigure(&mut self.head.streams);
                if octets > 0 {
                    actions = SegmenterActions::one(SegmenterOutput::Discarded { octets });
                }
            }
        }
        Ok(actions)
    }

    /// `SubmitPacket`, `SubmitSdu`, `SubmitOctets` (LNK-040, LNK-042).
    fn submit(&mut self, kind: Kind, map: u8, data: &[u8], now: Instant) -> Result<()> {
        let max_map = self.head.config.channel.max_map_id();
        if map > max_map {
            return Err(Error::out_of_range(
                field::MAP_ID,
                u64::from(max_map),
                u64::from(map),
            ));
        }
        let found = self.head.config.lookup(map).map(|(i, m)| {
            (
                i,
                MapMeta {
                    id: m.id,
                    service: m.service,
                    max_sdu_len: m.max_sdu_len,
                    blocking: m.blocking,
                },
            )
        });
        let zone_len = self.head.config.zone_len();
        self.head.kernel.submit(
            &mut self.bufs.queue,
            &mut self.head.streams,
            kind,
            found,
            zone_len,
            data,
            now,
        )
    }

    /// `NextFdu` (LNK-040…LNK-043).
    fn next_fdu<B: aldis_core::OutputBuffer + ?Sized>(
        &mut self,
        handle: Handle,
        qos: Qos,
        now: Instant,
        out: &mut B,
    ) -> Result<Option<SegmentedFdu>> {
        let l = self.head.config.max_fdu_len;
        let header_len = self.head.config.channel.header_len();
        let capacity = l.saturating_sub(header_len);
        let due_mask = self.due_mask();
        let Some(head) = self
            .head
            .kernel
            .eligible(&self.bufs.queue, capacity, due_mask)
        else {
            return crate::common::check_empty_area(out.capacity(), l).map(|()| None);
        };
        let (map_index, map) = self
            .head
            .config
            .lookup(head.map)
            .map(|(i, m)| (i, *m))
            .ok_or(Error::new(ErrorKind::InternalError))?;
        let allows = QosAllowance {
            whole_single: self.head.config.channel.allows(qos, Framing::Whole, false),
            whole_blocked: self.head.config.channel.allows(qos, Framing::Whole, true),
            first: self.head.config.channel.allows(qos, Framing::First, false),
        };
        let plan = (head.kind != Kind::Octets)
            .then(|| {
                self.head.kernel.plan_sdu(
                    &self.bufs.queue,
                    &head,
                    map.blocking,
                    qos,
                    allows,
                    capacity,
                )
            })
            .transpose()?;
        let area = out.init_range(0, l).ok_or(Error::buffer_too_small(l))?;
        let (header, zone) = area
            .split_at_mut_checked(header_len)
            .ok_or(Error::new(ErrorKind::InternalError))?;
        let (framing, used) = match &plan {
            None => (
                Framing::Stream,
                self.head.kernel.stream_fdu(
                    &mut self.bufs.queue,
                    &mut self.head.streams,
                    &head,
                    map_index,
                    zone,
                    now,
                )?,
            ),
            Some(plan) => self.head.kernel.write_sdu(
                &mut self.bufs.queue,
                &head,
                qos,
                capacity,
                plan,
                zone,
            )?,
        };
        self.head.config.channel.write_header(&map, framing, header);
        self.head.kernel.record_fdu_out();
        Ok(Some(SegmentedFdu {
            handle,
            vc: self.head.config.vc,
            map: if self.head.config.channel.implicit_map().is_some() {
                None
            } else {
                Some(map.id())
            },
            qos,
            framing,
            fdu: OutRange::new(0, header_len.saturating_add(used)),
        }))
    }
}

/// Marks stream timer `index` due, ignoring an out-of-range index (panic-free, GEN-020).
fn mark_stream_due(streams: &mut [StreamTimer], index: usize) {
    if let Some(timer) = streams.get_mut(index) {
        timer.due = true;
    }
}

/// Sets stream timer `index` to `timer`, ignoring an out-of-range index (panic-free, GEN-020).
fn set_stream_timer(streams: &mut [StreamTimer], index: usize, timer: StreamTimer) {
    if let Some(slot) = streams.get_mut(index) {
        *slot = timer;
    }
}

#[cfg(feature = "tc")]
mod tc_impl {
    use aldis_core::FrameFormat;
    use aldis_core::ids::MapId;
    use aldis_core::layout::FECF_LEN;
    use aldis_tc::{MAX_FRAME_LEN, PhysicalChannelConfig, SegmentHeader, SequenceFlags, TcFormat};

    use super::{Framing, MapEntry, SegmenterService};

    /// The longest Frame Data Field of a TC frame: the longest frame less its Primary Header
    /// (232.0 §4.1.3.1.2).
    const MAX_DATA_FIELD: usize = MAX_FRAME_LEN - TcFormat::PRIMARY_HEADER_LEN;

    /// The parameters of a TC VC that the `MapSegmenter` needs (232.0 §5.1 Table 5-1, §5.3
    /// Table 5-3).
    ///
    /// Whether its FDUs have a Segment Header and whether they are blocked, and the managed
    /// parameters of the physical channel, whose FECF takes two octets of the data field's limit
    /// (M6 plan WP-2c).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct TcSegmenterParams {
        segment_header: bool,
        physical: PhysicalChannelConfig,
        blocking: bool,
    }

    impl TcSegmenterParams {
        /// A VC of the physical channel `physical` with a Segment Header on every FDU; blocking
        /// is a parameter of each MAP. The FECF of the physical channel takes two octets of the
        /// data field's limit (232.0 §4.1.3.1.2).
        #[must_use]
        pub const fn with_segment_header(physical: PhysicalChannelConfig) -> Self {
            Self {
                segment_header: true,
                physical,
                blocking: false,
            }
        }

        /// A VC of the physical channel `physical` without a Segment Header: one implicit MAP 0,
        /// whose FDU is packets (blocked when `blocking`) or a `VCA_SDU`, never segmented (232.0
        /// §4.1.3.2.1.3, §5.3 Table 5-3).
        #[must_use]
        pub const fn without_segment_header(
            physical: PhysicalChannelConfig,
            blocking: bool,
        ) -> Self {
            Self {
                segment_header: false,
                physical,
                blocking,
            }
        }

        /// Whether every FDU has a Segment Header.
        ///
        /// Requirements: LNK-040…LNK-043, LNK-002, LNK-003; docs/04-engines.md §2.3.
        #[must_use]
        pub const fn segment_header(&self) -> bool {
            self.segment_header
        }

        /// The managed parameters of the physical channel.
        ///
        /// Requirements: LNK-040…LNK-043, LNK-002, LNK-003; docs/04-engines.md §2.3.
        #[must_use]
        pub const fn physical(&self) -> &PhysicalChannelConfig {
            &self.physical
        }

        /// Whether the Physical Channel has a FECF.
        ///
        /// Requirements: LNK-040…LNK-043, LNK-002, LNK-003; docs/04-engines.md §2.3.
        #[must_use]
        pub const fn fecf(&self) -> bool {
            self.physical.fecf()
        }
    }

    pub(super) const fn header_len(channel: &TcSegmenterParams) -> usize {
        if channel.segment_header { 1 } else { 0 }
    }

    pub(super) const fn max_fdu_len(channel: &TcSegmenterParams) -> usize {
        MAX_DATA_FIELD.saturating_sub(if channel.fecf() { FECF_LEN } else { 0 })
    }

    pub(super) const fn implicit_map(channel: &TcSegmenterParams) -> Option<MapEntry> {
        if channel.segment_header {
            return None;
        }
        let entry = MapEntry::tc(MapId::<6>::from_const::<0>(), SegmenterService::Any);
        Some(if channel.blocking {
            entry.with_blocking()
        } else {
            entry
        })
    }

    pub(super) fn write_header(
        channel: &TcSegmenterParams,
        map_id: u8,
        framing: Framing,
        header: &mut [u8],
    ) {
        if !channel.segment_header {
            return;
        }
        let Some(map_id) = MapId::<6>::new(map_id) else {
            return;
        };
        let sequence_flags = match framing {
            Framing::First => SequenceFlags::First,
            Framing::Continuing | Framing::Stream => SequenceFlags::Continuing,
            Framing::Last => SequenceFlags::Last,
            Framing::Whole => SequenceFlags::Unsegmented,
        };
        let octet = SegmentHeader {
            sequence_flags,
            map_id,
        }
        .octet();
        for (d, s) in header.iter_mut().zip([octet]) {
            *d = s;
        }
    }
}

#[cfg(feature = "tc")]
pub use tc_impl::TcSegmenterParams;

#[cfg(feature = "uslp")]
mod uslp_impl {
    use aldis_core::{Error, ErrorKind, Result, field};
    use aldis_uslp::{TfdfHeader, TfdzRule, TransferFrameType, Upid, VcParams, VcfCountLen};

    use super::{Framing, MapEntry};
    use crate::common::Qos;

    /// The longest TFDF the 16-bit Frame Length of a USLP frame allows (732.1 §4.1.2.7).
    pub(super) const MAX_TFDF: usize = 0xFFFF;

    /// The parameters of a variable-length USLP VC that the `MapSegmenter` needs (LNK-078).
    ///
    /// The VCF Count Length of each `QoS` comes from the codec's [`VcParams`] of the VC (732.1
    /// §4.1.2.11–12, Table 4-2; M6 plan WP-2c).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct UslpSegmenterParams {
        vc: VcParams,
    }

    impl UslpSegmenterParams {
        /// A VC with the parameters `vc`: its frames carry the VCF Count of
        /// `vc.vcf_count_len_sequence` octets on the sequence-controlled service and
        /// `vc.vcf_count_len_expedited` on the expedited service.
        ///
        /// # Errors
        /// `InvalidConfig` (`transfer_frame_type`) for a VC of fixed-length frames: the
        /// segmenter serves the variable-length TFDZ (732.1 §4.1.4.2.2.1.1).
        ///
        /// Requirements: LNK-040…LNK-043, LNK-002, LNK-003, LNK-078; docs/04-engines.md §2.3.
        pub const fn new(vc: VcParams) -> Result<Self> {
            match vc.frame_type {
                TransferFrameType::Variable => Ok(Self { vc }),
                TransferFrameType::Fixed => {
                    Err(Error::new(ErrorKind::InvalidConfig).with_field(field::TRANSFER_FRAME_TYPE))
                }
            }
        }

        /// The VC's managed parameters in the codec.
        ///
        /// Requirements: LNK-040…LNK-043, LNK-002, LNK-003; docs/04-engines.md §2.3.
        #[must_use]
        pub const fn vc(&self) -> &VcParams {
            &self.vc
        }

        /// The VCF Count Length of the sequence-controlled service.
        ///
        /// Requirements: LNK-040…LNK-043, LNK-002, LNK-003; docs/04-engines.md §2.3.
        #[must_use]
        pub const fn vcf_len_sc(&self) -> VcfCountLen {
            self.vc.vcf_count_len_sequence
        }

        /// The VCF Count Length of the expedited service.
        ///
        /// Requirements: LNK-040…LNK-043, LNK-002, LNK-003; docs/04-engines.md §2.3.
        #[must_use]
        pub const fn vcf_len_exp(&self) -> VcfCountLen {
            self.vc.vcf_count_len_expedited
        }

        const fn count_len(self, qos: Qos) -> VcfCountLen {
            match qos {
                Qos::SequenceControlled => self.vc.vcf_count_len_sequence,
                Qos::Expedited => self.vc.vcf_count_len_expedited,
            }
        }
    }

    // A VC that segments, or a MAP that blocks, needs a VCF Count to verify that the portions
    // are contiguous (732.1 §4.1.4.2.2.1.6, §4.2.2.2.7 note; LNK-078). The sequence-controlled
    // service is the one COP-1 uses; a request of the expedited service for an FDU that needs
    // the count is refused when it is made (`allows`).
    pub(super) const fn check_map(
        channel: &UslpSegmenterParams,
        map: &MapEntry,
        upid: Upid,
    ) -> Result<()> {
        if matches!(upid, Upid::OnlyIdleData) {
            return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::UPID));
        }
        let counted = map.segmentation().is_some() || map.blocking();
        if counted && channel.vcf_len_sc().get() == 0 {
            return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::VCF_COUNT_LEN));
        }
        Ok(())
    }

    pub(super) const fn allows(
        channel: &UslpSegmenterParams,
        qos: Qos,
        framing: Framing,
        blocked: bool,
    ) -> bool {
        let counted = !matches!(framing, Framing::Whole | Framing::Stream) || blocked;
        !counted || channel.count_len(qos).get() != 0
    }

    pub(super) fn write_header(upid: Upid, framing: Framing, header: &mut [u8]) {
        let rule = match framing {
            Framing::Whole => TfdzRule::NoSegmentation,
            Framing::First => TfdzRule::StartingSegment,
            Framing::Continuing => TfdzRule::ContinuingSegment,
            Framing::Last => TfdzRule::LastSegment,
            Framing::Stream => TfdzRule::OctetStream,
        };
        let [first, ..] = TfdfHeader { rule, upid }.octets();
        for (d, s) in header.iter_mut().zip([first]) {
            *d = s;
        }
    }
}

#[cfg(feature = "uslp")]
pub use uslp_impl::UslpSegmenterParams;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::{Kind, StreamTimer, mark_stream_due, set_stream_timer};

    #[test]
    fn kind_from_tag_and_stream_timer_helpers() {
        // req: GEN-020
        assert_eq!(Kind::from_tag(99), None);
        let mut streams = [StreamTimer::IDLE; 1];
        mark_stream_due(&mut streams, 0);
        assert!(streams[0].due);
        mark_stream_due(&mut streams, 5);
        set_stream_timer(&mut streams, 0, StreamTimer::IDLE);
        assert!(!streams[0].due);
        set_stream_timer(&mut streams, 5, StreamTimer::IDLE);
    }

    #[cfg(feature = "tc")]
    #[test]
    fn first_sdu_returns_none_on_empty_queue() {
        // req: LNK-040
        use super::{
            MapEntry, MapSegmenter, MapSegmenterConfig, SegmenterChannel, SegmenterService,
            TcSegmenterParams,
        };
        use aldis_core::ids::{MapId, VcId};
        use aldis_tc::PhysicalChannelConfig;
        let pc = PhysicalChannelConfig::new(64, true).unwrap();
        let map = MapEntry::tc(MapId::<6>::new(0).unwrap(), SegmenterService::Any);
        let cfg = MapSegmenterConfig::<1>::new(
            VcId::new(1).unwrap(),
            SegmenterChannel::Tc(TcSegmenterParams::with_segment_header(pc)),
            32,
            &[map],
        )
        .unwrap();
        let seg = MapSegmenter::<1, 64>::new(cfg).unwrap();
        assert!(seg.head.kernel.first_sdu(&seg.bufs.queue).is_none());
    }
}
