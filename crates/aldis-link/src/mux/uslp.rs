//! The USLP implementation of the `ChannelMux` (732.1; LNK-030…LNK-036, LNK-076, LNK-082).

use aldis_core::ids::{MapId, SpacecraftId};
use aldis_core::layout::OCF_LEN;
use aldis_core::security::SecurityLayout;
use aldis_core::{CopFrameKind, Error, ErrorKind, FrameFormat, Result, field};
use aldis_uslp::PhysicalChannelConfig as UslpPhysicalChannelConfig;
use aldis_uslp::VcConfig as UslpVcConfig;
use aldis_uslp::{
    ChannelFields, FrameKind, OcfUse, SecurityScope, SourceOrDestination, TransferFrameType,
    UslpPrimaryHeader, UslpVcId, VcfCount, VcfCountLen,
};

use super::{Admitted, Cop, FrameFields, Fsh, MuxProtocol, VcConfig};
use crate::common::Qos;
use crate::protocol::{Route, Uslp};

/// The parameters of the physical channel and master channel of a USLP mux with
/// fixed-length frames (732.1 §5.2, §5.3; LNK-030, LNK-032, LNK-033).
///
/// Built only by [`new`](Self::new), which takes the managed parameters of a fixed-length
/// physical channel (RS-020).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UslpChannel {
    physical: UslpPhysicalChannelConfig,
    /// The Spacecraft Identifier, 16 bits.
    pub scid: SpacecraftId<16>,
    /// Whether the SCID is the source or the destination of the frames.
    pub source_or_destination: SourceOrDestination,
    /// The VCF Count Length of VCID 63 (none by default; LNK-032).
    pub oid_vcf_len: VcfCountLen,
    mc_ocf: Option<[u8; OCF_LEN]>,
}

impl UslpChannel {
    /// A channel of the Spacecraft Identifier `scid` (`source_or_destination` says what it
    /// names) on the fixed-length physical channel `physical`, with VCID 63 frames that have
    /// a VCF Count of `oid_vcf_len`, and the initial `MC_OCF` `mc_ocf` if given: "Inclusion
    /// of OCF Required" is then true for the master channel, and every frame has an OCF, OID
    /// frames included (LNK-033, OI-76; 732.1 Table 5-2, §4.1.5.3). The VCs of the mux must
    /// say the same ([`OcfUse::Required`], Table 5-3), because the mux has no `VC_OCF` slot
    /// for USLP; `ChannelMuxConfig::new` checks it.
    ///
    /// # Errors
    /// `InvalidConfig` (`transfer_frame_type`) for a physical channel of variable-length
    /// frames, which the mux does not build.
    pub const fn new(
        physical: UslpPhysicalChannelConfig,
        scid: SpacecraftId<16>,
        source_or_destination: SourceOrDestination,
        oid_vcf_len: VcfCountLen,
        mc_ocf: Option<[u8; OCF_LEN]>,
    ) -> Result<Self> {
        if matches!(
            physical.frame_type(),
            aldis_uslp::TransferFrameType::Variable
        ) {
            return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::TRANSFER_FRAME_TYPE));
        }
        Ok(Self {
            physical,
            scid,
            source_or_destination,
            oid_vcf_len,
            mc_ocf,
        })
    }

    /// The managed parameters of the physical channel.
    #[must_use]
    pub const fn physical(&self) -> &UslpPhysicalChannelConfig {
        &self.physical
    }

    /// The initial `MC_OCF`, if the master channel has one.
    ///
    /// Requirements: LNK-030…LNK-036, LNK-076, LNK-082; docs/04-engines.md §2.4.
    #[must_use]
    pub const fn mc_ocf(&self) -> Option<[u8; OCF_LEN]> {
        self.mc_ocf
    }
}

/// The parameters of a USLP VC (732.1 §5.4 Table 5-3; LNK-032, LNK-076).
///
/// The codec's configuration of the VC gives its VCF Count Lengths, its OCF, and its SDLS
/// lengths (M6 plan WP-2c); the engine adds the MAP and `QoS` of its frames and whether COP-1
/// is in effect.
///
/// Built only by [`new`](Self::new), which relates the extras to the configuration (RS-020).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UslpVc {
    config: UslpVcConfig,
    security: SecurityLayout,
    map: MapId<4>,
    qos: Qos,
    cop: bool,
}

impl UslpVc {
    /// A VC of the configuration `config` whose frames have the MAP ID `map`, and `qos` for
    /// an offered field that names none, with COP-1 in effect if `cop`, so that an offer may
    /// carry the `cop` block (LNK-076).
    ///
    /// # Errors
    /// `InvalidConfig`, checked in this order:
    /// - (`vcf_count_len`) for COP-1 in effect with a sequence-controlled VCF Count Length of
    ///   0: FOP-1 puts the Frame Sequence Number of a Type-AD frame in the VCF Count field,
    ///   which a length of `000` leaves out (732.1 §4.1.2.12.1, §4.2.7.4 note 3; WP-4's
    ///   reading, OI-78; LNK-078);
    /// - (`transfer_frame_type`) for a VC of variable-length frames, which the mux does not
    ///   build;
    /// - (`security_header_len`) for SDLS lengths set per MAP, which the mux has no MAP
    ///   configuration for.
    pub const fn new(config: UslpVcConfig, map: MapId<4>, qos: Qos, cop: bool) -> Result<Self> {
        if let Err(e) = Self::check_count_len(cop, config.vcf_count_len(false)) {
            return Err(e);
        }
        if !matches!(config.frame_type(), TransferFrameType::Fixed) {
            return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::TRANSFER_FRAME_TYPE));
        }
        let SecurityScope::Vc(security) = config.security() else {
            return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::SECURITY_HEADER_LEN));
        };
        Ok(Self {
            config,
            security,
            map,
            qos,
            cop,
        })
    }

    /// The first check of [`new`](Self::new), for a caller that reads the members of a VC
    /// before it can build the codec's configuration of it: COP-1 in effect needs a VCF
    /// Count Length `vcf_len_sc` above 0 (LNK-078).
    ///
    /// # Errors
    /// `InvalidConfig` (`vcf_count_len`).
    pub const fn check_count_len(cop: bool, vcf_len_sc: VcfCountLen) -> Result<()> {
        if cop && vcf_len_sc.get() == 0 {
            Err(Error::new(ErrorKind::InvalidConfig).with_field(field::VCF_COUNT_LEN))
        } else {
            Ok(())
        }
    }

    /// The codec's configuration of the VC.
    ///
    /// Requirements: LNK-030…LNK-036, LNK-076, LNK-082; docs/04-engines.md §2.4.
    #[must_use]
    pub const fn config(&self) -> &UslpVcConfig {
        &self.config
    }

    /// The MAP ID of the VC's frames.
    ///
    /// Requirements: LNK-030…LNK-036, LNK-076, LNK-082; docs/04-engines.md §2.4.
    #[must_use]
    pub const fn map(&self) -> MapId<4> {
        self.map
    }

    /// The quality of service of an offered field that names none.
    ///
    /// Requirements: LNK-030…LNK-036, LNK-076, LNK-082; docs/04-engines.md §2.4.
    #[must_use]
    pub const fn qos(&self) -> Qos {
        self.qos
    }

    /// The VCF Count Length for sequence-controlled frames.
    ///
    /// Requirements: LNK-030…LNK-036, LNK-076, LNK-082; docs/04-engines.md §2.4.
    #[must_use]
    pub const fn vcf_len_sc(&self) -> VcfCountLen {
        self.config.vcf_count_len(false)
    }

    /// The VCF Count Length for expedited frames.
    ///
    /// Requirements: LNK-030…LNK-036, LNK-076, LNK-082; docs/04-engines.md §2.4.
    #[must_use]
    pub const fn vcf_len_exp(&self) -> VcfCountLen {
        self.config.vcf_count_len(true)
    }

    /// Whether COP-1 is in effect on the VC.
    ///
    /// Requirements: LNK-030…LNK-036, LNK-076, LNK-082; docs/04-engines.md §2.4.
    #[must_use]
    pub const fn cop(&self) -> bool {
        self.cop
    }
}

impl UslpVc {
    const fn count_len(self, bypass: bool) -> VcfCountLen {
        self.config.vcf_count_len(bypass)
    }
}

/// What a USLP offer carries besides its field: the MAP and `QoS` it is sent on, and the
/// COP-1 block (LNK-076).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UslpOffer {
    /// The MAP and `QoS` of the field: the MAP must be the VC's; without a route the VC's
    /// `QoS` applies.
    pub route: Option<Route>,
    /// The COP-1 block, for a VC with COP-1 in effect.
    pub cop: Option<Cop>,
}

const fn uslp_check_channel(channel: &UslpChannel, vcs: &[Option<VcConfig<Uslp>>]) -> Result<()> {
    let mut rest = vcs;
    // bound: at most `vcs.len()` iterations (`rest` shrinks by one each step).
    while let Some((slot, tail)) = rest.split_first() {
        if let Some(v) = slot {
            if v.params.config.vc_id().get() == aldis_uslp::OID_VCID {
                return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::VC_ID));
            }
            if v.params.config.spacecraft_id().get() != channel.scid.get() {
                return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::SPACECRAFT_ID));
            }
            if matches!(v.params.config.ocf(), OcfUse::Required) != channel.mc_ocf.is_some() {
                return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::OCF_FLAG));
            }
        }
        rest = tail;
    }
    Ok(())
}

#[expect(
    clippy::as_conversions,
    reason = "lossless widening u8 (VcfCountLen) -> usize in const context"
)]
const fn uslp_overhead(channel: &UslpChannel, vc: Option<&VcConfig<Uslp>>, bypass: bool) -> usize {
    let count_len = match vc {
        Some(v) => v.params.count_len(bypass).get() as usize,
        None => channel.oid_vcf_len.get() as usize,
    };
    let primary_header_len = aldis_uslp::PRIMARY_HEADER_LEN.saturating_add(count_len);
    let secondary_len = channel.physical.insert_zone_len();
    let (sec_h, sec_t) = match vc {
        Some(v) => (
            v.params.security.header_len(),
            v.params.security.trailer_len(),
        ),
        None => (0, 0),
    };
    let ocf = if channel.mc_ocf.is_some() { OCF_LEN } else { 0 };
    let fecf = if channel.physical.fecf() { 2 } else { 0 };
    primary_header_len
        .saturating_add(secondary_len)
        .saturating_add(sec_h)
        .saturating_add(sec_t)
        .saturating_add(ocf)
        .saturating_add(fecf)
}

impl<const V: usize> super::ChannelMuxConfig<Uslp, V> {
    /// Const-evaluable counterpart of [`Self::new`] for USLP (LNK-030…LNK-036, RS-012).
    ///
    /// # Errors
    /// As [`Self::new`].
    pub const fn new_const(
        channel: UslpChannel,
        policy: super::MuxPolicy,
        vcs: &[VcConfig<Uslp>],
    ) -> Result<Self> {
        if vcs.len() > V {
            return Err(Error::new(ErrorKind::CapacityExceeded).with_field(field::CAPACITY));
        }
        let mut sorted = [None; V];
        let mut outer = vcs;
        // bound: at most `V` iterations (`outer` shrinks by one each step).
        while let Some((v, o_tail)) = outer.split_first() {
            let vid = v.params.config.vc_id().get();
            let mut rank = 0usize;
            let mut inner = vcs;
            // bound: at most `V` iterations (`inner` shrinks by one each step).
            while let Some((o, i_tail)) = inner.split_first() {
                if o.params.config.vc_id().get() < vid {
                    rank = rank.saturating_add(1);
                }
                inner = i_tail;
            }
            let mut dst: &mut [Option<VcConfig<Uslp>>] = &mut sorted;
            let mut rem = rank;
            // bound: at most `V` iterations (`dst` shrinks by one each step).
            while let Some((slot, d_tail)) = dst.split_first_mut() {
                if rem == 0 {
                    if slot.is_some() {
                        return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::VC_ID));
                    }
                    *slot = Some(*v);
                    break;
                }
                rem = rem.saturating_sub(1);
                dst = d_tail;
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
        if let Err(e) = uslp_check_channel(&cfg.channel, &cfg.vcs) {
            return Err(e);
        }
        if let Err(e) = cfg.check_fixed_priority() {
            return Err(e);
        }
        let frame_len = cfg.channel.physical.frame_len();
        if frame_len <= uslp_overhead(&cfg.channel, None, false)
            || frame_len <= uslp_overhead(&cfg.channel, None, true)
        {
            return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::FRAME_LEN));
        }
        let mut rest: &[Option<VcConfig<Uslp>>] = &cfg.vcs;
        // bound: at most `V` iterations (`rest` shrinks by one each step).
        while let Some((slot, tail)) = rest.split_first() {
            if let Some(v) = slot
                && (frame_len <= uslp_overhead(&cfg.channel, Some(v), false)
                    || frame_len <= uslp_overhead(&cfg.channel, Some(v), true))
            {
                return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::FRAME_LEN));
            }
            rest = tail;
        }
        if frame_len.saturating_sub(uslp_overhead(&cfg.channel, None, true)) <= Uslp::SDU_HEADER_LEN
        {
            return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::FRAME_LEN));
        }
        Ok(cfg)
    }

    /// Const-evaluable counterpart of [`Self::with_insert_zone_fill`] for USLP (LNK-034, RS-012).
    ///
    /// # Errors
    /// As [`Self::with_insert_zone_fill`].
    pub const fn with_insert_zone_fill_const(self, idle_pattern: u8) -> Result<Self> {
        if self.channel.physical.insert_zone_len() == 0 {
            return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::INSERT_ZONE_LEN));
        }
        Ok(Self {
            idle_pattern,
            ..self
        })
    }
}

impl<const V: usize, const F: usize> super::ChannelMux<Uslp, V, F> {
    /// Const-evaluable counterpart of [`Self::new`] for USLP (LNK-030…LNK-036, RS-012).
    ///
    /// # Errors
    /// As [`Self::new`].
    pub const fn new_const(config: super::ChannelMuxConfig<Uslp, V>) -> Result<Self> {
        let frame_len = config.channel.physical.frame_len();
        let mc_ocf = config.channel.mc_ocf;
        Self::new_with_slots(config, frame_len, mc_ocf, None, [None; V], [None; V])
    }

    /// Const-evaluable counterpart of [`Self::new_head`] for USLP (CABI-040, RS-012).
    ///
    /// # Errors
    /// As [`Self::new_head`].
    pub const fn new_head_const(
        config: super::ChannelMuxConfig<Uslp, V>,
    ) -> Result<super::ChannelMuxHead<Uslp, V>> {
        let frame_len = config.channel.physical.frame_len();
        let mc_ocf = config.channel.mc_ocf;
        Self::new_head_with_slots(config, frame_len, mc_ocf, None, [None; V], [None; V])
    }
}

impl MuxProtocol for Uslp {
    type Channel = UslpChannel;
    type VcParams = UslpVc;
    type OfferMeta = UslpOffer;
    type Pointer = ();
    const INSERT_ZONE: bool = true;
    const MC_COUNT: bool = false;
    const OID_BYPASS: bool = true;

    fn physical(channel: &UslpChannel) -> &UslpPhysicalChannelConfig {
        &channel.physical
    }

    fn oid_vc(_: &UslpChannel) -> UslpVcId {
        aldis_uslp::OID_VC
    }

    fn mc_ocf(channel: &UslpChannel) -> Option<[u8; OCF_LEN]> {
        channel.mc_ocf
    }

    fn mc_fsh(_: &UslpChannel) -> Option<Fsh> {
        None
    }

    fn vc_id(vc: &UslpVc) -> UslpVcId {
        vc.config.vc_id()
    }

    fn security(vc: &UslpVc) -> SecurityLayout {
        vc.security
    }

    fn vc_ocf(_: &UslpVc) -> Option<[u8; OCF_LEN]> {
        None
    }

    fn vc_fsh(_: &UslpVc) -> Option<Fsh> {
        None
    }

    fn admit(vc: &UslpVc, meta: &UslpOffer) -> Result<Admitted<()>> {
        let invalid = |f| Error::new(ErrorKind::InvalidField).with_field(f);
        let route_qos = match meta.route {
            Some(r) if r.map == vc.map => r.qos,
            Some(_) => {
                return Err(Error::new(ErrorKind::UnknownChannel).with_field(field::MAP_ID));
            }
            None => vc.qos,
        };
        let (kind, given_count) = match meta.cop {
            None => (
                if route_qos == Qos::Expedited {
                    CopFrameKind::Bd
                } else {
                    CopFrameKind::Ad
                },
                None,
            ),
            Some(_) if !vc.cop => return Err(invalid(field::COP_IN_EFFECT)),
            Some(c)
                if meta.route.is_some()
                    && (route_qos == Qos::Expedited) != c.kind().bypass_flag() =>
            {
                return Err(invalid(field::QOS));
            }
            Some(Cop::TypeAd { vcf_count }) if vcf_count > vc.count_len(false).max_count() => {
                return Err(Error::out_of_range(
                    field::VCF_COUNT,
                    vc.count_len(false).max_count(),
                    vcf_count,
                ));
            }
            Some(c) => (c.kind(), c.vcf_count()),
        };
        Ok(Admitted {
            kind,
            given_count,
            pointer: (),
        })
    }

    fn check_channel(channel: &UslpChannel, vcs: &[Option<VcConfig<Self>>]) -> Result<()> {
        uslp_check_channel(channel, vcs)
    }

    fn header_extension(channel: &UslpChannel, vc: Option<&UslpVc>, bypass: bool) -> VcfCountLen {
        vc.map_or(channel.oid_vcf_len, |v| v.count_len(bypass))
    }

    fn primary_header(
        channel: &UslpChannel,
        vc: Option<&UslpVc>,
        f: &FrameFields<Self>,
    ) -> Result<UslpPrimaryHeader> {
        let bypass = f.kind.bypass_flag();
        let count_len = vc.map_or(channel.oid_vcf_len, |v| v.count_len(bypass));
        // The OID frame has MAP ID 0 (732.1 §4.1.4.1.9).
        let map_id = vc.map_or(MapId::<4>::from_const::<0>(), |v| v.map);
        UslpPrimaryHeader::for_writer(
            ChannelFields {
                spacecraft_id: channel.scid,
                source_or_destination: channel.source_or_destination,
                vc_id: f.vc,
                map_id,
            },
            f.frame_len,
            FrameKind::from(f.kind),
            f.ocf,
            VcfCount::wrapping(count_len, f.vc_count),
        )
    }
}
