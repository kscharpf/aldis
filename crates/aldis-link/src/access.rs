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

use core::fmt::Debug;

use aldis_core::engine::{Actions, OutRange};
use aldis_core::{Error, ErrorKind, Result, field};

use crate::common::{Counter, Occupancy};
use crate::protocol::{Protocol, Route};

mod kernel;
use kernel::AccessKernel;

/// The most actions one input of the `AccessGenerator` returns: `Release` returns at most one
/// `DataField`, `Reconfigure` at most one `Discarded` (LNK-074, docs/04-engines.md §4).
pub const ACCESS_GENERATOR_MAX_ACTIONS: usize = 1;

/// The octets that hold the length of a queued SDU.
const PREFIX: usize = 2;

/// The longest SDU, and zone, that the 16-bit length of a queued SDU can count.
const MAX_SDU: usize = 0xFFFF;

/// A frame protocol whose VCs carry Access SDUs (LNK-001, LNK-020): TM, AOS, and USLP.
pub trait AccessProtocol: Protocol {
    /// The parameters of the protocol that the generator needs: none for TM and AOS; the UPID,
    /// MAP, and `QoS` for USLP.
    type Params: Copy + Debug + Eq;

    /// Whether an SDU may span fields (USLP): the others carry one SDU of exactly the field.
    const SPANNING: bool;

    /// The Last Valid Octet Pointer of the protocol, in the codec's type (USLP, 732.1
    /// §4.1.4.2.4.5–6); [`core::convert::Infallible`] where the protocol has none (TM, AOS), so that no field
    /// of those carries one.
    type Pointer: Copy + Debug + Eq;

    /// The longest zone whose every offset has a Last Valid Octet Pointer value.
    const MAX_ZONE_LEN: usize;
    /// The MAP and `QoS` the fields are sent on (USLP).
    fn route(params: &Self::Params) -> Option<Route>;
    /// The pointer of a field whose SDU ends at offset `end` of the zone, counted from 0, or
    /// does not end in it (`None`); `Ok(None)` where the protocol has no pointer (LNK-020).
    ///
    /// # Errors
    /// `OutOfRange` (`fhp_lvo_pointer`) for an offset the pointer cannot hold, which a zone of
    /// at most [`MAX_ZONE_LEN`](Self::MAX_ZONE_LEN) octets never has.
    fn pointer(end: Option<usize>) -> Result<Option<Self::Pointer>>;
    /// Writes the data field header into `header`, `SDU_HEADER_LEN` octets: rule `001`, or `010`
    /// for a `continuation`, with the Last Valid Octet Pointer `pointer` (LNK-020).
    fn write_header(
        params: &Self::Params,
        continuation: bool,
        pointer: Self::Pointer,
        header: &mut [u8],
    );
}

/// The configuration of an `AccessGenerator` (LNK-020, LNK-078).
///
/// Built only by [`new`](Self::new) and the `with_` methods that check the relations between
/// parameters (API-040, RS-020).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessGeneratorConfig<P: AccessProtocol> {
    vc: P::Vc,
    params: P::Params,
    field_len: usize,
    max_sdu_len: usize,
    idle_pattern: u8,
}

impl<P: AccessProtocol> AccessGeneratorConfig<P> {
    /// The configuration of VC `vc` whose data field is `field_len` octets, header included
    /// (TM data field, AOS `VCA_SDU`, USLP TFDF). The longest SDU is one zone, and the idle
    /// pattern is `0x00`.
    ///
    /// # Errors
    /// `InvalidConfig` (`field_len`) unless the field holds the header and at least one octet of
    /// zone, the zone has at most 65 535 octets (the length of a queued SDU has 16 bits), and
    /// the pointer of the protocol can address the last octet of the zone.
    ///
    /// Requirements: LNK-020, LNK-002, LNK-003; docs/04-engines.md §2.2.
    pub const fn new(vc: P::Vc, params: P::Params, field_len: usize) -> Result<Self> {
        let zone = field_len.saturating_sub(P::SDU_HEADER_LEN);
        const { assert!(MAX_SDU <= P::MAX_ZONE_LEN) };
        // The queue holds the length of an SDU in 16 bits, so a zone above 65 535 octets could
        // take an SDU it cannot count (LNK-020: unchanged).
        if zone == 0 || zone > MAX_SDU {
            return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::FIELD_LEN));
        }
        Ok(Self {
            vc,
            params,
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
        if max_sdu_len == 0 || max_sdu_len > MAX_SDU || (!P::SPANNING && max_sdu_len != zone) {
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
        self.field_len.saturating_sub(P::SDU_HEADER_LEN)
    }

    /// The VC (the MAP for USLP) the generator serves.
    ///
    /// Requirements: LNK-020, LNK-002, LNK-003; docs/04-engines.md §2.2.
    #[must_use]
    pub const fn vc(&self) -> P::Vc {
        self.vc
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
pub enum AccessInput<'a, P: AccessProtocol> {
    /// An SDU, whole (LNK-020).
    SubmitSdu(&'a [u8]),
    /// Give out the next field (LNK-020).
    Release,
    /// Replace the configuration between data units (LNK-003, GEN-061).
    Reconfigure(AccessGeneratorConfig<P>),
}

/// A data field the generator gives out, for the multiplexer's `Offer` (LNK-076, API-054).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessField<P: AccessProtocol> {
    /// The VCID of the generator.
    pub vc: P::Vc,
    /// Where the field is in the output area: the TM data field, the AOS `VCA_SDU`, the USLP
    /// TFDF (header and TFDZ).
    pub field: OutRange,
    /// The Last Valid Octet Pointer of a USLP field; none for TM and AOS.
    pub pointer: Option<P::Pointer>,
    /// The MAP and `QoS` of the field (USLP).
    pub route: Option<Route>,
}

/// An action of the `AccessGenerator` (API-057).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessOutput<P: AccessProtocol> {
    /// A data field, in the output area (LNK-020).
    DataField(AccessField<P>),
    /// `Reconfigure` discarded this many octets: the SDU in progress and the queue (LNK-003).
    Discarded {
        /// The octets of SDUs not yet released.
        octets: usize,
    },
}

/// The actions of one input of the `AccessGenerator` (LNK-074).
pub type AccessActions<P> = Actions<AccessOutput<P>, ACCESS_GENERATOR_MAX_ACTIONS>;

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
pub struct AccessGenerator<P: AccessProtocol, const Q: usize> {
    head: AccessGeneratorHead<P>,
    bufs: AccessGeneratorBuffers<Q>,
}

/// Everything of an [`AccessGenerator`] but its queue.
///
/// Requirements: CABI-040 (in-place construction, M4 plan WP-7), LNK-020, LNK-002, LNK-003; docs/04-engines.md §2.2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessGeneratorHead<P: AccessProtocol> {
    config: AccessGeneratorConfig<P>,
    kernel: AccessKernel,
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

impl<P: AccessProtocol, const Q: usize> AccessGenerator<P, Q> {
    /// A generator with an empty queue.
    ///
    /// # Errors
    /// `CapacityExceeded` (`max_sdu_len`) if the longest SDU and its length do not fit the queue.
    ///
    /// Requirements: LNK-020, LNK-002, LNK-003; docs/04-engines.md §2.2.
    pub const fn new(config: AccessGeneratorConfig<P>) -> Result<Self> {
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
    pub const fn new_head(config: AccessGeneratorConfig<P>) -> Result<AccessGeneratorHead<P>> {
        if let Err(e) = Self::check_capacity(&config) {
            return Err(e);
        }
        Ok(AccessGeneratorHead {
            config,
            kernel: AccessKernel::new(),
        })
    }

    const fn check_capacity(config: &AccessGeneratorConfig<P>) -> Result<()> {
        if config.max_sdu_len.saturating_add(PREFIX) > Q {
            Err(Error::new(ErrorKind::CapacityExceeded).with_field(field::MAX_SDU_LEN))
        } else {
            Ok(())
        }
    }

    /// The configuration in force.
    ///
    /// Requirements: LNK-020, LNK-002, LNK-003; docs/04-engines.md §2.2.
    #[must_use]
    pub const fn config(&self) -> &AccessGeneratorConfig<P> {
        &self.head.config
    }

    /// The status snapshot: counters and occupancy (API-056, LNK-002).
    #[must_use]
    pub const fn status(&self) -> &AccessStatus {
        self.head.kernel.status()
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
    /// - `Reconfigure`: `CapacityExceeded` as for [`new`](Self::new).
    pub fn step(
        &mut self,
        input: AccessInput<'_, P>,
        out: &mut (impl aldis_core::OutputBuffer + ?Sized),
    ) -> Result<AccessActions<P>> {
        self.step_inner(input, out.as_target())
    }

    fn step_inner<B: aldis_core::OutputBuffer + ?Sized>(
        &mut self,
        input: AccessInput<'_, P>,
        out: &mut B,
    ) -> Result<AccessActions<P>> {
        let mut actions = AccessActions::new();
        match input {
            AccessInput::SubmitSdu(sdu) => {
                self.head.kernel.submit(
                    &mut self.bufs.queue,
                    P::SPANNING,
                    self.head.config.field_len,
                    self.head.config.max_sdu_len,
                    sdu,
                )?;
            }
            AccessInput::Release => {
                if let Some(field) = self.release(out)? {
                    actions = AccessActions::one(AccessOutput::DataField(field));
                }
            }
            AccessInput::Reconfigure(config) => {
                Self::check_capacity(&config)?;
                self.head.config = config;
                let octets = self.head.kernel.reconfigure();
                if octets > 0 {
                    actions = AccessActions::one(AccessOutput::Discarded { octets });
                }
            }
        }
        Ok(actions)
    }

    /// `Release` (LNK-020).
    fn release<B: aldis_core::OutputBuffer + ?Sized>(
        &mut self,
        out: &mut B,
    ) -> Result<Option<AccessField<P>>> {
        let field_len = self.head.config.field_len;
        let zone_len = self.head.config.zone_len();
        let Some(plan) = self.head.kernel.plan_release(&self.bufs.queue, zone_len)? else {
            return crate::common::check_empty_area(out.capacity(), field_len).map(|()| None);
        };
        let pointer = P::pointer(plan.end_offset)?;
        let area = out
            .init_range(0, field_len)
            .ok_or(Error::buffer_too_small(field_len))?;
        let (header, zone) = area
            .split_at_mut_checked(P::SDU_HEADER_LEN)
            .ok_or(Error::new(ErrorKind::InternalError))?;
        if let Some(pointer) = pointer {
            P::write_header(&self.head.config.params, plan.continuation, pointer, header);
        }
        self.head.kernel.write_release(
            &mut self.bufs.queue,
            plan,
            self.head.config.idle_pattern,
            zone,
        );
        Ok(Some(AccessField {
            vc: self.head.config.vc,
            field: OutRange::new(0, field_len),
            pointer,
            route: P::route(&self.head.config.params),
        }))
    }
}

#[cfg(feature = "tm")]
mod tm_impl {
    use core::convert::Infallible;

    use aldis_core::Result;

    use super::AccessProtocol;
    use crate::protocol::{Route, Tm};

    impl AccessProtocol for Tm {
        type Params = ();
        type Pointer = Infallible;
        const SPANNING: bool = false;

        const MAX_ZONE_LEN: usize = usize::MAX;

        fn route(&(): &()) -> Option<Route> {
            None
        }

        fn pointer(_: Option<usize>) -> Result<Option<Infallible>> {
            Ok(None)
        }

        fn write_header(&(): &(), _: bool, pointer: Infallible, _: &mut [u8]) {
            match pointer {}
        }
    }
}

#[cfg(feature = "aos")]
mod aos_impl {
    use core::convert::Infallible;

    use aldis_core::Result;

    use super::AccessProtocol;
    use crate::protocol::{Aos, Route};

    impl AccessProtocol for Aos {
        type Params = ();
        type Pointer = Infallible;
        const SPANNING: bool = false;

        const MAX_ZONE_LEN: usize = usize::MAX;

        fn route(&(): &()) -> Option<Route> {
            None
        }

        fn pointer(_: Option<usize>) -> Result<Option<Infallible>> {
            Ok(None)
        }

        fn write_header(&(): &(), _: bool, pointer: Infallible, _: &mut [u8]) {
            match pointer {}
        }
    }
}

#[cfg(feature = "uslp")]
mod uslp_impl {
    use aldis_core::{Error, Result, field};
    use aldis_uslp::{LastValidOctet, TfdfHeader, TfdzOffset, TfdzRule};

    use super::AccessProtocol;
    use crate::protocol::{Route, Uslp, UslpParams};

    impl AccessProtocol for Uslp {
        type Params = UslpParams;
        type Pointer = LastValidOctet;
        const SPANNING: bool = true;

        #[expect(
            clippy::as_conversions,
            reason = "lossless widening u16 -> usize on 16-bit+ targets"
        )]
        const MAX_ZONE_LEN: usize = (TfdzOffset::MAX as usize).saturating_add(1);

        fn route(params: &UslpParams) -> Option<Route> {
            Some(Route {
                map: params.map(),
                qos: params.qos(),
            })
        }

        fn pointer(end: Option<usize>) -> Result<Option<LastValidOctet>> {
            match end {
                None => Ok(Some(LastValidOctet::SduContinues)),
                Some(at) => u16::try_from(at)
                    .ok()
                    .and_then(TfdzOffset::new)
                    .map(|offset| Some(LastValidOctet::At(offset)))
                    .ok_or(Error::out_of_range(
                        field::FHP_LVO_POINTER,
                        u64::from(TfdzOffset::MAX),
                        crate::common::len_u64(at),
                    )),
            }
        }

        fn write_header(
            params: &UslpParams,
            continuation: bool,
            pointer: LastValidOctet,
            header: &mut [u8],
        ) {
            let tfdf = TfdfHeader {
                rule: if continuation {
                    TfdzRule::SduContinuation(pointer)
                } else {
                    TfdzRule::SduStart(pointer)
                },
                upid: params.upid(),
            };
            for (d, s) in header.iter_mut().zip(tfdf.octets()) {
                *d = s;
            }
        }
    }
}
