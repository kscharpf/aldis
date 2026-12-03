//! The VC Access generator (`AccessGenerator`): puts `VCA_SDUs` and `MAPA_SDUs` into fixed-length
//! data fields (LNK-020, LNK-002, LNK-003, LNK-074, LNK-075; docs/04-engines.md §2.2, §4).
//!
//! The engine serves one VC (one MAP for USLP) of one protocol (LNK-001): TM and AOS take SDUs
//! of exactly the data field length, one SDU per field, unchanged; USLP with fixed-length frames
//! starts an SDU in the first octet of a TFDZ with rule `001`, carries the rest in following
//! fields with rule `010`, and sets the Last Valid Octet Pointer (132.0 §3.2.3, §4.1.4.3;
//! 732.0 §3.2.4, §4.1.4.1.3; 732.1 §4.1.4.2.2.1.4, §4.1.4.2.4.5–6, §4.2.3.1.2–6). It holds no
//! output queue of fields (API-059): the framework feeds the returned field to the multiplexer.
//!
//! **Bounds (LNK-074, LNK-075, API-062).** Every input returns at most one action
//! ([`ACCESS_GENERATOR_MAX_ACTIONS`]). `Release` writes the data field of the VC to the output
//! area and fails with `BufferTooSmall` when the area is shorter. The other inputs write nothing.

use aldis_core::engine::{Actions, OutRange};
#[cfg(any(feature = "tm", feature = "aos", feature = "uslp"))]
use aldis_core::ids::VcId;
use aldis_core::{Error, ErrorKind, FrameFormat, OutputBuffer, Result, field};

use crate::common::{Counter, Occupancy};
#[cfg(feature = "uslp")]
use crate::protocol::UslpParams;
use crate::protocol::{LinkProtocol, Route};

/// The most actions one input of the `AccessGenerator` returns: `Release` returns at most one
/// `DataField`, `Reconfigure` at most one `Discarded` (LNK-074, docs/04-engines.md §4).
pub const ACCESS_GENERATOR_MAX_ACTIONS: usize = 1;

/// The octets that hold the length of a queued SDU.
const PREFIX: usize = 2;

/// The longest SDU, and zone, that the 16-bit length of a queued SDU can count.
const MAX_SDU: usize = 0xFFFF;

/// The protocol and channel an `AccessGenerator` serves (LNK-001, LNK-020, RS-020).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessChannel {
    /// TM Virtual Channel Access (`VCA_SDU`, 132.0 §3.2.3).
    #[cfg(feature = "tm")]
    Tm {
        /// Virtual Channel Identifier (0 to 7).
        vc: VcId<3>,
    },
    /// AOS Virtual Channel Access (`VCA_SDU`, 732.0 §3.2.4).
    #[cfg(feature = "aos")]
    Aos {
        /// Virtual Channel Identifier (0 to 63).
        vc: VcId<6>,
    },
    /// USLP MAP Access (`MAPA_SDU`, 732.1 §4.2.3).
    #[cfg(feature = "uslp")]
    Uslp {
        /// Virtual Channel Identifier (0 to 63).
        vc: VcId<6>,
        /// UPID, MAP ID, and quality of service.
        params: UslpParams,
    },
}

impl AccessChannel {
    /// The frame protocol of this channel (LNK-001).
    #[must_use]
    pub const fn protocol(&self) -> LinkProtocol {
        match self {
            #[cfg(feature = "tm")]
            Self::Tm { .. } => LinkProtocol::Tm,
            #[cfg(feature = "aos")]
            Self::Aos { .. } => LinkProtocol::Aos,
            #[cfg(feature = "uslp")]
            Self::Uslp { .. } => LinkProtocol::Uslp,
        }
    }

    /// The raw Virtual Channel Identifier.
    #[must_use]
    pub const fn vc_id(&self) -> u8 {
        match self {
            #[cfg(feature = "tm")]
            Self::Tm { vc } => vc.get(),
            #[cfg(feature = "aos")]
            Self::Aos { vc } => vc.get(),
            #[cfg(feature = "uslp")]
            Self::Uslp { vc, .. } => vc.get(),
        }
    }

    /// Whether an SDU may span fields (USLP only).
    const fn spanning(self) -> bool {
        match self {
            #[cfg(feature = "tm")]
            Self::Tm { .. } => false,
            #[cfg(feature = "aos")]
            Self::Aos { .. } => false,
            #[cfg(feature = "uslp")]
            Self::Uslp { .. } => true,
        }
    }

    /// Data field header length for Access SDUs.
    const fn sdu_header_len(self) -> usize {
        match self {
            #[cfg(feature = "tm")]
            Self::Tm { .. } => aldis_tm::TmFormat::SDU_HEADER_LEN,
            #[cfg(feature = "aos")]
            Self::Aos { .. } => aldis_aos::AosFormat::SDU_HEADER_LEN,
            #[cfg(feature = "uslp")]
            Self::Uslp { .. } => aldis_uslp::UslpFormat::SDU_HEADER_LEN,
        }
    }

    /// The MAP and `QoS` the fields are sent on (USLP only).
    const fn route(self) -> Option<Route> {
        match self {
            #[cfg(feature = "tm")]
            Self::Tm { .. } => None,
            #[cfg(feature = "aos")]
            Self::Aos { .. } => None,
            #[cfg(feature = "uslp")]
            Self::Uslp { params, .. } => Some(Route {
                map: params.map(),
                qos: params.qos(),
            }),
        }
    }
}

/// The configuration of an `AccessGenerator` (LNK-020, LNK-078).
///
/// Built only by [`new`](Self::new) and the `with_` methods that check the relations between
/// parameters (API-040, RS-020).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessGeneratorConfig {
    channel: AccessChannel,
    field_len: usize,
    max_sdu_len: usize,
    idle_pattern: u8,
}

impl AccessGeneratorConfig {
    /// The configuration of `channel` whose data field is `field_len` octets, header included
    /// (TM data field, AOS `VCA_SDU`, USLP TFDF). The longest SDU is one zone, and the idle
    /// pattern is `0x00`.
    ///
    /// # Errors
    /// `InvalidConfig` (`field_len`) unless the field holds the header and at least one octet of
    /// zone and the zone has at most 65 535 octets (the length of a queued SDU has 16 bits).
    ///
    /// Requirements: LNK-020, LNK-002, LNK-003; docs/04-engines.md §2.2.
    pub const fn new(channel: AccessChannel, field_len: usize) -> Result<Self> {
        let zone = field_len.saturating_sub(channel.sdu_header_len());
        // The queue holds the length of an SDU in 16 bits, so a zone above 65 535 octets could
        // take an SDU it cannot count (LNK-020: unchanged).
        if zone == 0 || zone > MAX_SDU {
            return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::FIELD_LEN));
        }
        Ok(Self {
            channel,
            field_len,
            max_sdu_len: zone,
            idle_pattern: 0,
        })
    }

    /// The same configuration with the longest SDU the generator takes (LNK-020, LNK-073).
    ///
    /// # Errors
    /// `InvalidConfig` (`max_sdu_len`) for 0, for more than 65 535 octets, and for a protocol
    /// whose SDU is exactly one field (TM, AOS) unless it is the zone.
    pub const fn with_max_sdu_len(self, max_sdu_len: usize) -> Result<Self> {
        let zone = self.zone_len();
        if max_sdu_len == 0
            || max_sdu_len > MAX_SDU
            || (!self.channel.spanning() && max_sdu_len != zone)
        {
            Err(Error::new(ErrorKind::InvalidConfig).with_field(field::MAX_SDU_LEN))
        } else {
            Ok(Self {
                max_sdu_len,
                ..self
            })
        }
    }

    /// The same configuration with the octet that fills the zone after the end of an SDU
    /// (LNK-020).
    #[must_use]
    pub const fn with_idle_pattern(self, idle_pattern: u8) -> Self {
        Self {
            idle_pattern,
            ..self
        }
    }

    /// The octets of the zone: the data field without its header.
    const fn zone_len(&self) -> usize {
        self.field_len.saturating_sub(self.channel.sdu_header_len())
    }

    /// The channel (protocol and VC/MAP) the generator serves.
    ///
    /// Requirements: LNK-020, LNK-002, LNK-003; docs/04-engines.md §2.2.
    #[must_use]
    pub const fn channel(&self) -> &AccessChannel {
        &self.channel
    }

    /// The raw VCID the generator serves.
    ///
    /// Requirements: LNK-020, LNK-002, LNK-003; docs/04-engines.md §2.2.
    #[must_use]
    pub const fn vc(&self) -> u8 {
        self.channel.vc_id()
    }

    /// The octets of the data field, header included.
    ///
    /// Requirements: LNK-020, LNK-002, LNK-003; docs/04-engines.md §2.2.
    #[must_use]
    pub const fn field_len(&self) -> usize {
        self.field_len
    }

    /// The longest SDU.
    ///
    /// Requirements: LNK-020, LNK-002, LNK-003; docs/04-engines.md §2.2.
    #[must_use]
    pub const fn max_sdu_len(&self) -> usize {
        self.max_sdu_len
    }

    /// The octet that fills the zone after an SDU.
    ///
    /// Requirements: LNK-020, LNK-002, LNK-003; docs/04-engines.md §2.2.
    #[must_use]
    pub const fn idle_pattern(&self) -> u8 {
        self.idle_pattern
    }
}

/// An input of the `AccessGenerator` (docs/04-engines.md §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessInput<'a> {
    /// An SDU, whole (LNK-020).
    SubmitSdu(&'a [u8]),
    /// Give out the next field (LNK-020).
    Release,
    /// Replace the configuration between data units (LNK-003, GEN-061).
    Reconfigure(AccessGeneratorConfig),
}

/// A data field the generator gives out, for the multiplexer's `Offer` (LNK-076, API-054).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessField {
    /// The VCID of the generator.
    pub vc: u8,
    /// Where the field is in the output area: the TM data field, the AOS `VCA_SDU`, the USLP
    /// TFDF (header and TFDZ).
    pub field: OutRange,
    /// The raw Last Valid Octet Pointer of a USLP field (732.1 §4.1.4.2.4.5–6); `None` for TM and
    /// AOS.
    pub pointer: Option<u16>,
    /// The MAP and `QoS` of the field (USLP).
    pub route: Option<Route>,
}

/// An action of the `AccessGenerator` (API-057).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessOutput {
    /// A data field, in the output area (LNK-020).
    DataField(AccessField),
    /// `Reconfigure` discarded this many octets: the SDU in progress and the queue (LNK-003).
    Discarded {
        /// The octets of SDUs not yet released.
        octets: usize,
    },
}

/// The actions of one input of the `AccessGenerator` (LNK-074).
pub type AccessActions = Actions<AccessOutput, ACCESS_GENERATOR_MAX_ACTIONS>;

/// The read-only status of an `AccessGenerator`, for housekeeping telemetry (API-056, LNK-002).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AccessStatus {
    /// SDUs taken.
    pub sdus_in: Counter,
    /// Data fields given out.
    pub fields_out: Counter,
    /// SDUs refused as invalid (LNK-020).
    pub refused: Counter,
    /// SDUs refused with `WouldBlock`.
    pub would_block: Counter,
    /// Octets discarded by `Reconfigure` (LNK-003).
    pub discarded_octets: Counter,
    /// The SDU queue, in octets (API-060).
    pub queue: Occupancy,
}

impl AccessStatus {
    const ZERO: Self = Self {
        sdus_in: Counter::new(),
        fields_out: Counter::new(),
        refused: Counter::new(),
        would_block: Counter::new(),
        discarded_octets: Counter::new(),
        queue: Occupancy::new(),
    };
}

/// The `AccessGenerator` of one VC (LNK-020).
///
/// `Q` is the capacity of the SDU queue in octets, two octets of length for each SDU included
/// (GEN-011); a configuration whose longest SDU does not fit is refused with
/// `CapacityExceeded`.
///
/// A caller builds the engine in place in its own storage, without an engine on the stack, from
/// [`new_head`](Self::new_head) and all-zero buffers, the empty state (CABI-040, GEN-012).
/// [`HEAD_OFFSET`](Self::HEAD_OFFSET) and [`BUFFERS_OFFSET`](Self::BUFFERS_OFFSET) are the offsets
/// of the two fields.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessGenerator<const Q: usize> {
    head: AccessGeneratorHead,
    bufs: AccessGeneratorBuffers<Q>,
}

/// Everything of an [`AccessGenerator`] but its queue.
///
/// Requirements: CABI-040 (in-place construction, M4 plan WP-7), LNK-020, LNK-002, LNK-003; docs/04-engines.md §2.2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessGeneratorHead {
    config: AccessGeneratorConfig,
    queue_len: usize,
    sent: usize,
    octets: usize,
    status: AccessStatus,
}

impl AccessGeneratorHead {
    const fn new(config: AccessGeneratorConfig) -> Self {
        Self {
            config,
            queue_len: 0,
            sent: 0,
            octets: 0,
            status: AccessStatus::ZERO,
        }
    }

    fn step<B: OutputBuffer + ?Sized>(
        &mut self,
        queue: &mut [u8],
        input: AccessInput<'_>,
        out: &mut B,
    ) -> Result<AccessActions> {
        let mut actions = AccessActions::new();
        match input {
            AccessInput::SubmitSdu(sdu) => {
                self.submit(queue, sdu)?;
            }
            AccessInput::Release => {
                if let Some(field) = self.release(queue, out)? {
                    actions = AccessActions::one(AccessOutput::DataField(field));
                }
            }
            AccessInput::Reconfigure(config) => {
                self.config
                    .channel
                    .protocol()
                    .check_same(config.channel.protocol())?;
                check_capacity(&config, queue.len())?;
                self.config = config;
                let octets = self.octets;
                self.queue_len = 0;
                self.sent = 0;
                self.octets = 0;
                self.status.discarded_octets.add(octets);
                self.status.queue.set(0);
                if octets > 0 {
                    actions = AccessActions::one(AccessOutput::Discarded { octets });
                }
            }
        }
        Ok(actions)
    }

    /// `SubmitSdu` (LNK-020).
    fn submit(&mut self, queue: &mut [u8], sdu: &[u8]) -> Result<()> {
        if let Err(e) = self.check_sdu(sdu) {
            self.status.refused.incr();
            return Err(e);
        }
        let needed = sdu.len().saturating_add(PREFIX);
        if needed > queue.len().saturating_sub(self.queue_len) {
            self.status.would_block.incr();
            return Err(Error::new(ErrorKind::WouldBlock));
        }
        // The length fits 16 bits: `new` limits the zone and `with_max_sdu_len` the SDU to
        // `MAX_SDU`, and `check_sdu` has refused a longer one.
        let [.., a, b] = sdu.len().to_be_bytes();
        let queued = [a, b].into_iter().chain(sdu.iter().copied());
        for (d, s) in queue.iter_mut().skip(self.queue_len).zip(queued) {
            *d = s;
        }
        self.queue_len = self.queue_len.saturating_add(needed);
        self.octets = self.octets.saturating_add(sdu.len());
        self.status.sdus_in.incr();
        self.status.queue.set(self.octets);
        Ok(())
    }

    /// The checks of `SubmitSdu` that depend on the SDU only (LNK-020).
    const fn check_sdu(&self, sdu: &[u8]) -> Result<()> {
        let mismatch = Error::new(ErrorKind::LengthMismatch).with_field(field::SDU_LEN);
        let wrong_len = if self.config.channel.spanning() {
            sdu.is_empty()
        } else {
            sdu.len() != self.config.field_len
        };
        if wrong_len {
            return Err(mismatch);
        }
        if sdu.len() > self.config.max_sdu_len {
            return Err(Error::out_of_range(
                field::MAX_SDU_LEN,
                crate::common::len_u64(self.config.max_sdu_len),
                crate::common::len_u64(sdu.len()),
            ));
        }
        Ok(())
    }

    /// `Release` (LNK-020).
    fn release<B: OutputBuffer + ?Sized>(
        &mut self,
        queue: &mut [u8],
        out: &mut B,
    ) -> Result<Option<AccessField>> {
        let field_len = self.config.field_len;
        if self.queue_len == 0 {
            return crate::common::check_empty_area(out.capacity(), field_len).map(|()| None);
        }
        let prefix = queue
            .first_chunk::<PREFIX>()
            .ok_or(Error::new(ErrorKind::InternalError))?;
        let len = usize::from(u16::from_be_bytes(*prefix));
        let zone_len = self.config.zone_len();
        let remaining = len.saturating_sub(self.sent);
        let done = remaining <= zone_len;
        let take = remaining.min(zone_len);
        let continuation = self.sent > 0;
        #[cfg(feature = "uslp")]
        let pointer = match &self.config.channel {
            AccessChannel::Uslp { .. } => {
                Some(uslp_pointer(done.then(|| remaining.saturating_sub(1)))?)
            }
            #[cfg(any(feature = "tm", feature = "aos"))]
            _ => None,
        };
        let area = out
            .init_range(0, field_len)
            .ok_or(Error::buffer_too_small(field_len))?;
        let (header, zone) = area
            .split_at_mut_checked(self.config.channel.sdu_header_len())
            .ok_or(Error::new(ErrorKind::InternalError))?;
        #[cfg(feature = "uslp")]
        if let (AccessChannel::Uslp { params, .. }, Some(ptr)) = (&self.config.channel, pointer) {
            write_uslp_header(*params, continuation, ptr, header);
        }
        #[cfg(not(feature = "uslp"))]
        let _ = (header, continuation);
        let from = PREFIX.saturating_add(self.sent);
        let sdu = queue
            .iter()
            .skip(from)
            .take(take)
            .copied()
            .chain(core::iter::repeat(self.config.idle_pattern));
        // bound: `zone` has `zone_len` octets, and `zip` stops at its end.
        for (d, s) in zone.iter_mut().zip(sdu) {
            *d = s;
        }
        if done {
            let gone = len.saturating_add(PREFIX);
            self.queue_len = crate::common::remove_range(queue, self.queue_len, 0, gone);
            self.sent = 0;
        } else {
            self.sent = self.sent.saturating_add(take);
        }
        self.octets = self.octets.saturating_sub(take);
        self.status.fields_out.incr();
        self.status.queue.set(self.octets);
        #[cfg(feature = "uslp")]
        let raw_pointer = pointer.map(aldis_uslp::LastValidOctet::raw);
        #[cfg(not(feature = "uslp"))]
        let raw_pointer: Option<u16> = None;
        Ok(Some(AccessField {
            vc: self.config.channel.vc_id(),
            field: OutRange::new(0, field_len),
            pointer: raw_pointer,
            route: self.config.channel.route(),
        }))
    }
}

const fn check_capacity(config: &AccessGeneratorConfig, cap: usize) -> Result<()> {
    if config.max_sdu_len.saturating_add(PREFIX) > cap {
        Err(Error::new(ErrorKind::CapacityExceeded).with_field(field::MAX_SDU_LEN))
    } else {
        Ok(())
    }
}

/// The SDU queue of an [`AccessGenerator`]: `Q` octets, valid when all zero, which is the empty
/// state.
///
/// Requirements: CABI-040 (in-place construction, M4 plan WP-7), LNK-020, LNK-002, LNK-003; docs/04-engines.md §2.2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessGeneratorBuffers<const Q: usize> {
    queue: [u8; Q],
}

impl<const Q: usize> AccessGeneratorBuffers<Q> {
    /// An empty queue.
    ///
    /// Requirements: CABI-040 (in-place construction, M4 plan WP-7), LNK-020, LNK-002, LNK-003; docs/04-engines.md §2.2.
    pub const ZERO: Self = Self { queue: [0; Q] };
}

impl<const Q: usize> AccessGenerator<Q> {
    /// A generator with an empty queue.
    ///
    /// # Errors
    /// `CapacityExceeded` (`max_sdu_len`) if the longest SDU and its length do not fit the queue.
    ///
    /// Requirements: LNK-020, LNK-002, LNK-003; docs/04-engines.md §2.2.
    pub const fn new(config: AccessGeneratorConfig) -> Result<Self> {
        match Self::new_head(config) {
            Ok(head) => Ok(Self {
                head,
                bufs: AccessGeneratorBuffers::ZERO,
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

    /// The head of a generator with an empty queue: the part of [`Self::new`] that is built from
    /// the configuration.
    ///
    /// # Errors
    /// As [`Self::new`].
    ///
    /// Requirements: CABI-040 (in-place construction, M4 plan WP-7), LNK-020, LNK-002, LNK-003; docs/04-engines.md §2.2.
    pub const fn new_head(config: AccessGeneratorConfig) -> Result<AccessGeneratorHead> {
        if let Err(e) = check_capacity(&config, Q) {
            return Err(e);
        }
        Ok(AccessGeneratorHead::new(config))
    }

    /// The configuration in force.
    ///
    /// Requirements: LNK-020, LNK-002, LNK-003; docs/04-engines.md §2.2.
    #[must_use]
    pub const fn config(&self) -> &AccessGeneratorConfig {
        &self.head.config
    }

    /// The status snapshot: counters and occupancy (API-056, LNK-002).
    #[must_use]
    pub const fn status(&self) -> &AccessStatus {
        &self.head.status
    }

    /// Runs one input (API-057).
    ///
    /// An input that fails leaves the queue and the configuration as they were and writes no
    /// action (API-058); the housekeeping counters of the status count a refusal.
    ///
    /// # Errors
    /// - `SubmitSdu`: `LengthMismatch` (`sdu_len`) for an SDU of another length than the data
    ///   field (TM, AOS) or an empty one (USLP), `OutOfRange` (`max_sdu_len`) for a longer SDU;
    ///   `WouldBlock` if the queue cannot take the SDU whole (API-052).
    /// - `Release`: `BufferTooSmall` if `out` is shorter than the data field (LNK-075).
    /// - `Reconfigure`: `InvalidConfig` (`link_protocol`) for another protocol (LNK-003),
    ///   `CapacityExceeded` as for [`new`](Self::new).
    pub fn step(
        &mut self,
        input: AccessInput<'_>,
        out: &mut (impl aldis_core::OutputBuffer + ?Sized),
    ) -> Result<AccessActions> {
        self.head.step(&mut self.bufs.queue, input, out.as_target())
    }
}

#[cfg(feature = "uslp")]
fn uslp_pointer(end: Option<usize>) -> Result<aldis_uslp::LastValidOctet> {
    use aldis_uslp::{LastValidOctet, TfdzOffset};
    match end {
        None => Ok(LastValidOctet::SduContinues),
        Some(at) => u16::try_from(at)
            .ok()
            .and_then(TfdzOffset::new)
            .map(LastValidOctet::At)
            .ok_or(Error::out_of_range(
                field::FHP_LVO_POINTER,
                u64::from(TfdzOffset::MAX),
                crate::common::len_u64(at),
            )),
    }
}

#[cfg(feature = "uslp")]
fn write_uslp_header(
    params: UslpParams,
    continuation: bool,
    pointer: aldis_uslp::LastValidOctet,
    header: &mut [u8],
) {
    let tfdf = aldis_uslp::TfdfHeader {
        rule: if continuation {
            aldis_uslp::TfdzRule::SduContinuation(pointer)
        } else {
            aldis_uslp::TfdzRule::SduStart(pointer)
        },
        upid: params.upid(),
    };
    for (d, s) in header.iter_mut().zip(tfdf.octets()) {
        *d = s;
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use aldis_core::ErrorKind;
    #[cfg(any(feature = "tm", feature = "aos", feature = "uslp"))]
    use aldis_core::ids::VcId;

    use super::{AccessChannel, AccessGeneratorConfig, AccessGeneratorHead};

    #[test]
    fn release_refuses_truncated_prefix() {
        // req: GEN-020, LNK-020
        #[cfg(feature = "tm")]
        let channel = AccessChannel::Tm {
            vc: VcId::new(0).unwrap(),
        };
        #[cfg(all(not(feature = "tm"), feature = "aos"))]
        let channel = AccessChannel::Aos {
            vc: VcId::new(0).unwrap(),
        };
        #[cfg(all(not(feature = "tm"), not(feature = "aos"), feature = "uslp"))]
        let channel = AccessChannel::Uslp {
            vc: VcId::new(0).unwrap(),
            params: crate::protocol::UslpParams::new(
                aldis_uslp::Upid::Packets,
                aldis_core::ids::MapId::new(0).unwrap(),
                crate::common::Qos::SequenceControlled,
            )
            .unwrap(),
        };
        let config = AccessGeneratorConfig::new(channel, 8).unwrap();
        let mut head = AccessGeneratorHead::new(config);
        head.queue_len = 1;
        let mut queue = [0_u8; 1];
        let mut out = [0_u8; 8];
        assert_eq!(
            head.release(&mut queue, &mut out[..]).unwrap_err().kind(),
            ErrorKind::InternalError
        );
    }
}
