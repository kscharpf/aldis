//! The `FrameReceiver` procedure for TM frames (132.0 §4.3.3–§4.3.7; LNK-050…LNK-053, LNK-077;
//! OI-77).

use aldis_core::FrameFormat;
use aldis_core::ids::VcId;
use aldis_core::{Error, ErrorKind, Result, field};
use aldis_tm::{
    DataFieldContent, FirstHeaderPointer, TmPhysicalChannelConfig, TmVirtualChannelConfig,
};

use super::{
    ChannelScope, DeliveryService, DiscardReason, FrameContext, ReceiveProtocol, ReceiverOutput,
    header, lay_out_with_security, ocf_of, spec, vc_of,
};
use crate::protocol::Tm;

/// The octets of the TM Primary Header (132.0 §4.1.2).
const PRIMARY_HEADER_LEN: usize = Tm::PRIMARY_HEADER_LEN;

/// The fields the receiver reads of the TM Primary Header and the first octet of the Secondary
/// Header, by bit position (132.0 §4.1.2, §4.1.3.2; GEN-051).
mod layout {
    use aldis_core::bits::Field;

    use super::PRIMARY_HEADER_LEN as N;

    /// The octets of the Primary Header and the Identification Field of the Secondary Header.
    const LEN: usize = N + 1;

    pub(super) type Vcid = Field<LEN, 12, 3>;
    pub(super) type OcfFlag = Field<LEN, 15, 1>;
    pub(super) type McCount = Field<LEN, 16, 8>;
    pub(super) type VcCount = Field<LEN, 24, 8>;
    pub(super) type FshFlag = Field<LEN, 32, 1>;
    pub(super) type SyncFlag = Field<LEN, 33, 1>;
    pub(super) type Pointer = Field<LEN, 37, 11>;
    pub(super) type FshLengthLess1 = Field<LEN, 50, 6>;
}

/// The parameters of a TM physical channel that the receiver needs: where the OCF and the
/// Secondary Header are delivered (132.0 §3.5–3.9; LNK-053).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TmChannel {
    physical: TmPhysicalChannelConfig,
    ocf: DeliveryService,
    fsh: DeliveryService,
}

impl TmChannel {
    /// The channel of the physical channel `physical` whose OCF is delivered by `ocf` and whose
    /// Secondary Header by `fsh`.
    ///
    /// Requirements: LNK-050…LNK-053, LNK-077; 132.0 §4.3.3–§4.3.7; docs/04-engines.md §3.1.
    #[must_use]
    pub const fn new(
        physical: TmPhysicalChannelConfig,
        ocf: DeliveryService,
        fsh: DeliveryService,
    ) -> Self {
        Self { physical, ocf, fsh }
    }

    /// The managed parameters of the physical channel.
    #[must_use]
    pub const fn physical(&self) -> &TmPhysicalChannelConfig {
        &self.physical
    }

    /// How the OCF is delivered.
    ///
    /// Requirements: LNK-050…LNK-053, LNK-077; 132.0 §4.3.3–§4.3.7; docs/04-engines.md §3.1.
    #[must_use]
    pub const fn ocf(&self) -> DeliveryService {
        self.ocf
    }

    /// How the Secondary Header is delivered.
    ///
    /// Requirements: LNK-050…LNK-053, LNK-077; 132.0 §4.3.3–§4.3.7; docs/04-engines.md §3.1.
    #[must_use]
    pub const fn fsh(&self) -> DeliveryService {
        self.fsh
    }
}

/// What a TM VC carries, and so what the receiver delivers for it (132.0 §4.1.4.4; LNK-050,
/// LNK-077).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TmContent {
    /// Packets, with the First Header Pointer: the data field goes to a `PacketExtractor`.
    Packets,
    /// `VCA_SDU`s: each data field is one SDU (Synchronization Flag 1).
    Vca,
    /// A VC whose service the receiver does not provide: `NotServed`.
    Unserved,
}

/// The parameters of a TM VC that the receiver needs (132.0 §5 Table 5-2).
///
/// The codec's configuration of the VC gives what it carries, whether its frames have an OCF, and
/// the length of its Secondary Header (M6 plan WP-2c); the engine adds whether the receiver serves
/// the VC.
///
/// The presence of the OCF and the length of the Secondary Header are fixed for a VC
/// (132.0 §4.1.2.4.3, §4.1.2.7.2.3), so a frame that differs is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TmVc {
    config: TmVirtualChannelConfig,
    served: bool,
}

impl TmVc {
    /// The VC of the configuration `config`, which the receiver serves if `served`: with
    /// `served` false it does not provide the VC's service, and its frames are `NotServed`.
    ///
    /// Requirements: LNK-050…LNK-053, LNK-077; 132.0 §4.3.3–§4.3.7; docs/04-engines.md §3.1.
    #[must_use]
    pub const fn new(config: TmVirtualChannelConfig, served: bool) -> Self {
        Self { config, served }
    }

    /// The codec's configuration of the VC.
    ///
    /// Requirements: LNK-050…LNK-053, LNK-077; 132.0 §4.3.3–§4.3.7; docs/04-engines.md §3.1.
    #[must_use]
    pub const fn config(&self) -> &TmVirtualChannelConfig {
        &self.config
    }

    /// What the VC carries, and so what the receiver delivers for it.
    ///
    /// Requirements: LNK-050…LNK-053, LNK-077; 132.0 §4.3.3–§4.3.7; docs/04-engines.md §3.1.
    #[must_use]
    pub const fn content(&self) -> TmContent {
        match (self.served, self.config.content()) {
            (false, _) => TmContent::Unserved,
            (true, DataFieldContent::Packets) => TmContent::Packets,
            (true, DataFieldContent::VcaSdu) => TmContent::Vca,
        }
    }

    /// Whether its frames have an OCF.
    ///
    /// Requirements: LNK-050…LNK-053, LNK-077; 132.0 §4.3.3–§4.3.7; docs/04-engines.md §3.1.
    #[must_use]
    pub const fn ocf(&self) -> bool {
        self.config.ocf()
    }

    /// The octets of its Secondary Header, the ID octet included, if it has one.
    ///
    /// Requirements: LNK-050…LNK-053, LNK-077; 132.0 §4.3.3–§4.3.7; docs/04-engines.md §3.1.
    #[must_use]
    #[expect(
        clippy::as_conversions,
        reason = "lossless widening u8 (FshLen) -> usize in const context"
    )]
    pub const fn fsh_len(&self) -> Option<usize> {
        match self.config.fsh() {
            Some(n) => Some(n.get() as usize),
            None => None,
        }
    }
}

const fn tm_fits(frame_len: usize, channel: &TmChannel, v: &TmVc) -> bool {
    let fecf = channel.physical.fecf();
    let fixed = PRIMARY_HEADER_LEN
        .saturating_add(if fecf { 2 } else { 0 })
        .saturating_add(1);
    let fsh = match v.fsh_len() {
        Some(n) => n,
        None => 0,
    };
    let own = fsh.saturating_add(if v.ocf() { 4 } else { 0 });
    frame_len >= fixed.saturating_add(own)
}

const fn tm_agrees(vc: VcId<3>, params: &TmVc) -> bool {
    params.config.vcid().get() == vc.get()
}

impl<const V: usize> super::FrameReceiverConfig<Tm, V> {
    /// Const-evaluable counterpart of [`Self::new`] for TM (LNK-050…LNK-054, RS-012).
    ///
    /// # Errors
    /// As [`Self::new`].
    pub const fn new_const(channel: TmChannel, vcs: &[super::VcEntry<Tm>]) -> Result<Self> {
        let bad_len = Error::new(ErrorKind::InvalidConfig).with_field(field::FRAME_LEN);
        let frame_len = channel.physical.frame_len();
        if vcs.len() > V {
            return Err(Error::new(ErrorKind::CapacityExceeded).with_field(field::VC_ID));
        }
        let mut table = [None; V];
        let mut dst: &mut [Option<super::VcEntry<Tm>>] = &mut table;
        let mut rest = vcs;
        // bound: at most `V` iterations (`dst` and `rest` shrink by one each step).
        while let (Some((slot, d_tail)), Some((entry, e_tail))) =
            (dst.split_first_mut(), rest.split_first())
        {
            let mut later = e_tail;
            // bound: at most `V - 1` iterations (`later` shrinks by one each step).
            while let Some((other, l_tail)) = later.split_first() {
                if other.vc.get() == entry.vc.get() {
                    return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::VC_ID));
                }
                later = l_tail;
            }
            if !tm_agrees(entry.vc, &entry.params) {
                return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::VC_ID));
            }
            if !tm_fits(frame_len, &channel, &entry.params) {
                return Err(bad_len);
            }
            *slot = Some(*entry);
            dst = d_tail;
            rest = e_tail;
        }
        Ok(Self {
            channel,
            vcs: table,
            raw_frames: false,
        })
    }

    /// Const-evaluable counterpart of [`Self::with_raw_frames`] for TM (LNK-079, RS-012).
    ///
    /// # Errors
    /// As [`Self::with_raw_frames`].
    pub const fn with_raw_frames_const(self, on: bool) -> Result<Self> {
        if on {
            return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::RAW_FRAMES));
        }
        Ok(Self {
            raw_frames: false,
            ..self
        })
    }
}

impl ReceiveProtocol for Tm {
    type Channel = TmChannel;
    type VcParams = TmVc;
    type Plain<'a> = aldis_core::Plain<aldis_tm::TmFrame<'a>>;
    type HeaderPointer = FirstHeaderPointer;

    fn plain_octets<'a>(frame: &Self::Plain<'a>) -> &'a [u8] {
        frame.as_bytes()
    }

    fn physical(channel: &TmChannel) -> &TmPhysicalChannelConfig {
        &channel.physical
    }

    fn fits(frame_len: usize, channel: &TmChannel, vc: Option<&TmVc>) -> bool {
        let fecf = channel.physical.fecf();
        let fixed = PRIMARY_HEADER_LEN
            .saturating_add(if fecf { 2 } else { 0 })
            .saturating_add(1);
        let own = vc.map_or(0, |v| {
            v.fsh_len()
                .unwrap_or(0)
                .saturating_add(if v.ocf() { 4 } else { 0 })
        });
        frame_len >= fixed.saturating_add(own)
    }

    fn agrees(vc: VcId<3>, params: &TmVc) -> bool {
        tm_agrees(vc, params)
    }

    fn raw_insert_zone_offset(_: &TmChannel, _: &[u8]) -> Result<usize> {
        Err(Error::new(ErrorKind::InvalidConfig).with_field(field::RAW_FRAMES))
    }

    fn receive<const V: usize, B: aldis_core::OutputBuffer + ?Sized>(
        cx: &mut FrameContext<'_, Self, V, B>,
        plain: &Self::Plain<'_>,
    ) -> Result<()> {
        let frame = Self::plain_octets(plain);
        let h = header::<{ PRIMARY_HEADER_LEN + 1 }>(frame)?;
        let vc: VcId<3> = vc_of::<Self>(layout::Vcid::get_u8(&h))?;
        let ocf_flag = layout::OcfFlag::flag(&h);
        let fsh_flag = layout::FshFlag::flag(&h);
        let sync = layout::SyncFlag::flag(&h);
        let pointer = FirstHeaderPointer::try_from(layout::Pointer::get_u16(&h))?;
        let mc = layout::McCount::get_u8(&h);
        let vcc = layout::VcCount::get_u8(&h);
        let fsh_len = if fsh_flag {
            usize::from(layout::FshLengthLess1::get_u8(&h)).saturating_add(1)
        } else {
            0
        };
        let framed = lay_out_with_security(
            frame,
            spec(
                frame.len(),
                PRIMARY_HEADER_LEN,
                fsh_len,
                ocf_flag,
                cx.cfg().fecf(),
            ),
            plain.security_header().len(),
            plain.security_trailer().len(),
        )?;
        let params = cx.params(vc);
        if let Some(p) = params {
            // The OCF Flag and the Secondary Header Flag are static for a channel (132.0
            // §4.1.2.4.3, §4.1.2.7.2.3; TM-011): a frame that differs is not a validated one.
            let found = (ocf_flag, fsh_flag, fsh_len);
            let wanted = (p.ocf(), p.fsh_len().is_some(), p.fsh_len().unwrap_or(0));
            if found.0 != wanted.0 {
                return Err(Error::new(ErrorKind::InvalidField).with_field(field::OCF_FLAG));
            }
            if found.1 != wanted.1 {
                return Err(Error::new(ErrorKind::InvalidField).with_field(field::FSH_FLAG));
            }
            if found.2 != wanted.2 {
                return Err(Error::new(ErrorKind::LengthMismatch).with_field(field::FSH_LEN));
            }
        }
        let fsh = fsh_flag.then(|| framed.secondary());
        let ocf = ocf_of(framed.ocf());
        let channel = *cx.cfg().channel();

        // The MC functions run for every frame of the master channel, also one that the VC
        // demultiplexing function discards (132.0 §4.3.5.2; OI-77).
        cx.count_mc(u64::from(mc), 8)?;
        let Some(p) = params else {
            // An unknown VC: the master channel services only.
            let mc_only = |service: DeliveryService| {
                (service == DeliveryService::Mc).then_some(ChannelScope::MasterChannel)
            };
            cx.deliver_fsh(mc_only(channel.fsh), fsh)?;
            cx.deliver_ocf(mc_only(channel.ocf), ocf, None)?;
            return cx.discard(DiscardReason::UnknownChannel, Some(vc), None);
        };
        let raised = cx.count_vc(vc, false, u64::from(vcc), 8)?;
        if raised && p.content() != TmContent::Unserved {
            cx.mark_gap(vc);
        }
        cx.deliver_fsh(channel.fsh.scope(vc), fsh)?;
        cx.deliver_ocf(channel.ocf.scope(vc), ocf, None)?;
        if p.content() == TmContent::Unserved {
            return cx.discard(DiscardReason::NotServed, Some(vc), None);
        }
        let carries_packets = p.content() == TmContent::Packets;
        if carries_packets && !sync && pointer == FirstHeaderPointer::ONLY_IDLE_DATA {
            // An OID frame: its counts and services count, its data is dropped (LNK-052).
            cx.count_oid();
            return Ok(());
        }
        let data = cx.put(framed.data())?;
        let gap = cx.take_gap(vc);
        cx.push(ReceiverOutput::DataField {
            vc,
            data,
            bit_count: None,
            pointer: carries_packets.then_some(pointer),
            gap,
            replay: None,
        })
    }
}
