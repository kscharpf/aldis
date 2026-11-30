//! The TM implementation of the `ChannelMux` (132.0 §4.1; LNK-030…LNK-036, LNK-076, LNK-082).

use aldis_core::ids::{SpacecraftId, VcId};
use aldis_core::layout::OCF_LEN;
use aldis_core::security::SecurityLayout;
use aldis_core::{CopFrameKind, Error, ErrorKind, FrameFormat, Result, field};
use aldis_tm::TmPhysicalChannelConfig;
use aldis_tm::{
    DataFieldContent, FirstHeaderPointer, FshLen, McFrameCount, SegmentLengthId, TmPrimaryHeader,
    TmVirtualChannelConfig, VcFrameCount,
};

use super::{Admitted, FrameFields, Fsh, MuxProtocol, VcConfig};
use crate::protocol::Tm;

/// The parameters of the physical channel and master channel of a TM mux (132.0 §5.1,
/// §5.2; LNK-030, LNK-033).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TmChannel {
    /// The managed parameters of the physical channel: the frame length and the FECF
    /// (132.0 Table 5-1; TM-001).
    pub physical: TmPhysicalChannelConfig,
    /// The Spacecraft Identifier, 10 bits (132.0 §4.1.2.2.3).
    pub scid: SpacecraftId<10>,
    /// The VC dedicated to OID frames, which is one of the VCs and carries Packets without
    /// SDLS (LNK-014, LNK-078; 132.0 §4.1.4.6.3).
    pub oid_vc: VcId<3>,
    /// The initial `MC_OCF`: every frame of the master channel has an OCF (LNK-033).
    pub mc_ocf: Option<[u8; OCF_LEN]>,
    /// The initial `MC_FSH`: every frame of the master channel has a Secondary Header
    /// (LNK-033).
    pub mc_fsh: Option<Fsh>,
}

impl TmChannel {
    /// A channel of the physical channel `physical` with no `MC_OCF` and no `MC_FSH`.
    ///
    /// Requirements: LNK-030…LNK-036, LNK-076, LNK-082; docs/04-engines.md §2.4.
    #[must_use]
    pub const fn new(
        physical: TmPhysicalChannelConfig,
        scid: SpacecraftId<10>,
        oid_vc: VcId<3>,
    ) -> Self {
        Self {
            physical,
            scid,
            oid_vc,
            mc_ocf: None,
            mc_fsh: None,
        }
    }
}

/// The parameters of a TM VC (132.0 §5.4 Table 5-3; LNK-033, LNK-082).
///
/// The codec's configuration of the VC says what it carries (the Synchronization Flag of its
/// frames, LNK-082), whether and how long its Secondary Header is, whether it has a `VC_OCF`,
/// and its SDLS lengths (M6 plan WP-2c); the engine adds the initial value of the slots.
///
/// Built only by [`new`](Self::new) and the `with_initial_` methods, which relate the initial
/// values to the configuration (RS-020).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TmVc {
    config: TmVirtualChannelConfig,
    ocf: [u8; OCF_LEN],
    fsh: Option<Fsh>,
}

impl TmVc {
    /// The VC of the configuration `config`, whose `VC_OCF` (if it has one) and `VC_FSH` data
    /// (of the length it gives) start as 0.
    ///
    /// Requirements: LNK-030…LNK-036, LNK-076, LNK-082; docs/04-engines.md §2.4.
    #[must_use]
    pub const fn new(config: TmVirtualChannelConfig) -> Self {
        Self {
            config,
            ocf: [0; OCF_LEN],
            fsh: match config.fsh() {
                Some(len) => Some(Fsh::zeroed(len)),
                None => None,
            },
        }
    }

    /// The same VC with the initial `VC_OCF` `ocf`.
    ///
    /// # Errors
    /// `InvalidConfig` (`ocf_flag`) if the configuration has no `VC_OCF`.
    pub const fn with_initial_ocf(self, ocf: [u8; OCF_LEN]) -> Result<Self> {
        if self.config.ocf() {
            Ok(Self { ocf, ..self })
        } else {
            Err(Error::new(ErrorKind::InvalidConfig).with_field(field::OCF_FLAG))
        }
    }

    /// The same VC with the initial `VC_FSH` `fsh`.
    ///
    /// # Errors
    /// `InvalidConfig` (`fsh_len`) unless the configuration has a `VC_FSH` of the length of
    /// `fsh`.
    pub fn with_initial_fsh(self, fsh: Fsh) -> Result<Self> {
        if self.config.fsh().map(FshLen::octets) == Some(fsh.total_len()) {
            Ok(Self {
                fsh: Some(fsh),
                ..self
            })
        } else {
            Err(Error::new(ErrorKind::InvalidConfig).with_field(field::FSH_LEN))
        }
    }

    /// The codec's configuration of the VC.
    ///
    /// Requirements: LNK-030…LNK-036, LNK-076, LNK-082; docs/04-engines.md §2.4.
    #[must_use]
    pub const fn config(&self) -> &TmVirtualChannelConfig {
        &self.config
    }
}

/// What a TM offer carries besides its field: the First Header Pointer of the frame header
/// (LNK-076, LNK-082).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct TmOffer {
    /// The First Header Pointer, 11 bits (132.0 §4.1.2.7.6): required on a TM VC of Packets
    /// and refused on a TM VC of `VCA_SDUs`.
    pub pointer: Option<FirstHeaderPointer>,
}

const fn tm_check_channel(channel: &TmChannel, vcs: &[Option<VcConfig<Tm>>]) -> Result<()> {
    let mut rest = vcs;
    let mut found: Option<&VcConfig<Tm>> = None;
    while let Some((slot, tail)) = rest.split_first() {
        if let Some(v) = slot
            && v.params.config.vcid().get() == channel.oid_vc.get()
        {
            found = Some(v);
            break;
        }
        rest = tail;
    }
    let Some(oid) = found else {
        return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::VC_ID));
    };
    if matches!(oid.params.config.content(), DataFieldContent::Packets)
        && oid.params.config.security().is_none()
    {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::InvalidConfig).with_field(field::IDLE_POLICY))
    }
}

const fn tm_overhead(channel: &TmChannel, vc: Option<&VcConfig<Tm>>) -> usize {
    let fsh = match vc {
        Some(v) if v.params.fsh.is_some() => v.params.fsh,
        _ => channel.mc_fsh,
    };
    let secondary_len = match fsh {
        Some(f) => f.total_len(),
        None => 0,
    };
    let (sec_h, sec_t, vc_ocf) = match vc {
        Some(v) => {
            let s = v.params.config.security();
            (s.header_len(), s.trailer_len(), v.params.config.ocf())
        }
        None => (0, 0, false),
    };
    let ocf = if vc_ocf || channel.mc_ocf.is_some() {
        OCF_LEN
    } else {
        0
    };
    let fecf = if channel.physical.fecf() { 2 } else { 0 };
    Tm::PRIMARY_HEADER_LEN
        .saturating_add(secondary_len)
        .saturating_add(sec_h)
        .saturating_add(sec_t)
        .saturating_add(ocf)
        .saturating_add(fecf)
}

impl<const V: usize> super::ChannelMuxConfig<Tm, V> {
    /// Const-evaluable counterpart of [`Self::new`] for TM (LNK-030…LNK-036, RS-012).
    ///
    /// # Errors
    /// As [`Self::new`].
    pub const fn new_const(
        channel: TmChannel,
        policy: super::MuxPolicy,
        vcs: &[VcConfig<Tm>],
    ) -> Result<Self> {
        if vcs.len() > V {
            return Err(Error::new(ErrorKind::CapacityExceeded).with_field(field::CAPACITY));
        }
        let mut sorted = [None; V];
        let mut outer = vcs;
        while let Some((v, o_tail)) = outer.split_first() {
            let vid = v.params.config.vcid().get();
            let mut rank = 0usize;
            let mut inner = vcs;
            while let Some((o, i_tail)) = inner.split_first() {
                if o.params.config.vcid().get() < vid {
                    rank = rank.saturating_add(1);
                }
                inner = i_tail;
            }
            let mut dst: &mut [Option<VcConfig<Tm>>] = &mut sorted;
            let mut rem = rank;
            let mut placed = false;
            while let Some((slot, d_tail)) = dst.split_first_mut() {
                if rem == 0 {
                    if slot.is_some() {
                        return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::VC_ID));
                    }
                    *slot = Some(*v);
                    placed = true;
                    break;
                }
                rem = rem.saturating_sub(1);
                dst = d_tail;
            }
            if !placed {
                return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::VC_ID));
            }
            outer = o_tail;
        }
        let cfg = Self {
            channel,
            policy,
            idle_pattern: 0,
            vcs: sorted,
            count: vcs.len(),
        };
        if let Err(e) = tm_check_channel(&cfg.channel, &cfg.vcs) {
            return Err(e);
        }
        if let Err(e) = cfg.check_fixed_priority() {
            return Err(e);
        }
        let mc_ocf = cfg.channel.mc_ocf.is_some();
        let mc_fsh = cfg.channel.mc_fsh.is_some();
        let frame_len = cfg.channel.physical.frame_len();
        if frame_len <= tm_overhead(&cfg.channel, None) {
            return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::FRAME_LEN));
        }
        let mut rest: &[Option<VcConfig<Tm>>] = &cfg.vcs;
        let mut oid_vc: Option<&VcConfig<Tm>> = None;
        while let Some((slot, tail)) = rest.split_first() {
            if let Some(v) = slot {
                if mc_ocf && v.params.config.ocf() {
                    return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::OCF_FLAG));
                }
                if mc_fsh && v.params.fsh.is_some() {
                    return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::FSH_LEN));
                }
                if frame_len <= tm_overhead(&cfg.channel, Some(v)) {
                    return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::FRAME_LEN));
                }
                if v.params.config.vcid().get() == cfg.channel.oid_vc.get() {
                    oid_vc = Some(v);
                }
            }
            rest = tail;
        }
        if frame_len.saturating_sub(tm_overhead(&cfg.channel, oid_vc)) == Tm::SDU_HEADER_LEN {
            return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::FRAME_LEN));
        }
        Ok(cfg)
    }

    /// Const-evaluable counterpart of [`Self::with_insert_zone_fill`] for TM (LNK-034, RS-012).
    ///
    /// # Errors
    /// Always `InvalidConfig` (`insert_zone_len`): TM has no Insert Zone.
    pub const fn with_insert_zone_fill_const(self, _idle_pattern: u8) -> Result<Self> {
        Err(Error::new(ErrorKind::InvalidConfig).with_field(field::INSERT_ZONE_LEN))
    }
}

impl<const V: usize, const F: usize> super::ChannelMux<Tm, V, F> {
    const fn init_vc_slots(
        vcs: &[Option<VcConfig<Tm>>; V],
    ) -> ([Option<[u8; OCF_LEN]>; V], [Option<Fsh>; V]) {
        let mut vc_ocf = [None; V];
        let mut vc_fsh = [None; V];
        let mut src: &[Option<VcConfig<Tm>>] = vcs;
        let mut d_ocf: &mut [Option<[u8; OCF_LEN]>] = &mut vc_ocf;
        let mut d_fsh: &mut [Option<Fsh>] = &mut vc_fsh;
        while let (Some((v, s_tail)), Some((o, o_tail)), Some((f, f_tail))) = (
            src.split_first(),
            d_ocf.split_first_mut(),
            d_fsh.split_first_mut(),
        ) {
            if let Some(v) = v {
                *o = if v.params.config.ocf() {
                    Some(v.params.ocf)
                } else {
                    None
                };
                *f = v.params.fsh;
            }
            src = s_tail;
            d_ocf = o_tail;
            d_fsh = f_tail;
        }
        (vc_ocf, vc_fsh)
    }

    /// Const-evaluable counterpart of [`Self::new`] for TM (LNK-030…LNK-036, RS-012).
    ///
    /// # Errors
    /// As [`Self::new`].
    pub const fn new_const(config: super::ChannelMuxConfig<Tm, V>) -> Result<Self> {
        let frame_len = config.channel.physical.frame_len();
        let mc_ocf = config.channel.mc_ocf;
        let mc_fsh = config.channel.mc_fsh;
        let (vc_ocf, vc_fsh) = Self::init_vc_slots(&config.vcs);
        Self::new_with_slots(config, frame_len, mc_ocf, mc_fsh, vc_ocf, vc_fsh)
    }

    /// Const-evaluable counterpart of [`Self::new_head`] for TM (CABI-040, RS-012).
    ///
    /// # Errors
    /// As [`Self::new_head`].
    pub const fn new_head_const(
        config: super::ChannelMuxConfig<Tm, V>,
    ) -> Result<super::ChannelMuxHead<Tm, V>> {
        let frame_len = config.channel.physical.frame_len();
        let mc_ocf = config.channel.mc_ocf;
        let mc_fsh = config.channel.mc_fsh;
        let (vc_ocf, vc_fsh) = Self::init_vc_slots(&config.vcs);
        Self::new_head_with_slots(config, frame_len, mc_ocf, mc_fsh, vc_ocf, vc_fsh)
    }
}

impl MuxProtocol for Tm {
    type Channel = TmChannel;
    type VcParams = TmVc;
    type OfferMeta = TmOffer;
    type Pointer = FirstHeaderPointer;
    const INSERT_ZONE: bool = false;
    const MC_COUNT: bool = true;
    const OID_BYPASS: bool = false;

    fn physical(channel: &TmChannel) -> &TmPhysicalChannelConfig {
        &channel.physical
    }

    fn oid_vc(channel: &TmChannel) -> VcId<3> {
        channel.oid_vc
    }

    fn mc_ocf(channel: &TmChannel) -> Option<[u8; OCF_LEN]> {
        channel.mc_ocf
    }

    fn mc_fsh(channel: &TmChannel) -> Option<Fsh> {
        channel.mc_fsh
    }

    fn vc_id(vc: &TmVc) -> VcId<3> {
        vc.config.vcid()
    }

    fn security(vc: &TmVc) -> SecurityLayout {
        vc.config.security()
    }

    fn vc_ocf(vc: &TmVc) -> Option<[u8; OCF_LEN]> {
        vc.config.ocf().then_some(vc.ocf)
    }

    fn vc_fsh(vc: &TmVc) -> Option<Fsh> {
        vc.fsh
    }

    fn admit(vc: &TmVc, meta: &TmOffer) -> Result<Admitted<FirstHeaderPointer>> {
        let pointer = match (vc.config.content(), meta.pointer) {
            (DataFieldContent::Packets, Some(pointer)) => pointer,
            (DataFieldContent::VcaSdu, None) => FirstHeaderPointer::ZERO,
            (DataFieldContent::Packets, None) | (DataFieldContent::VcaSdu, Some(_)) => {
                return Err(
                    Error::new(ErrorKind::InvalidField).with_field(field::FIRST_HEADER_POINTER)
                );
            }
        };
        Ok(Admitted {
            kind: CopFrameKind::Ad,
            given_count: None,
            pointer,
        })
    }

    fn check_channel(channel: &TmChannel, vcs: &[Option<VcConfig<Self>>]) -> Result<()> {
        tm_check_channel(channel, vcs)
    }

    fn header_extension(_: &TmChannel, _: Option<&TmVc>, _: bool) {}

    fn primary_header(
        channel: &TmChannel,
        vc: Option<&TmVc>,
        f: &FrameFields<Self>,
    ) -> Result<TmPrimaryHeader> {
        Ok(TmPrimaryHeader {
            scid: channel.scid,
            vcid: f.vc,
            ocf_flag: f.ocf,
            mc_frame_count: McFrameCount::wrapping(f.mc_count),
            vc_frame_count: VcFrameCount::wrapping(f.vc_count),
            fsh_flag: f.secondary,
            // Synchronization Flag 1 for a `VCA_SDU`; Packet Order Flag 0 and Segment Length
            // Identifier 11 (132.0 §4.1.2.7).
            sync_flag: !f.oid && vc.is_some_and(|v| v.config.content().sync_flag()),
            packet_order_flag: false,
            segment_length_id: SegmentLengthId::NO_SEGMENTS,
            first_header_pointer: f.pointer.unwrap_or(FirstHeaderPointer::ONLY_IDLE_DATA),
        })
    }
}
