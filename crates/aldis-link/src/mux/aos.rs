//! The AOS implementation of the `ChannelMux` (732.0 §4.1; LNK-030…LNK-036, LNK-076, LNK-082).

use aldis_aos::{
    AosEdition, AosPhysicalChannelConfig, AosPrimaryHeader, AosVirtualChannelConfig, VcFrameCount,
};
use aldis_core::ids::{SpacecraftId, VcId};
use aldis_core::layout::OCF_LEN;
use aldis_core::security::SecurityLayout;
use aldis_core::{CopFrameKind, Error, ErrorKind, FrameFormat, Result, field};

use super::{Admitted, FrameFields, Fsh, MuxProtocol, VcConfig};
use crate::protocol::Aos;

/// The parameters of the physical channel of an AOS mux (732.0 §5.2 Table 5-1; LNK-030,
/// LNK-032, LNK-035).
///
/// Built only by [`new`](Self::new), which relates the edition to the SCID (RS-020).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AosChannel {
    physical: AosPhysicalChannelConfig,
    scid: SpacecraftId<10>,
    cycle_in_use: bool,
}

impl AosChannel {
    /// A channel of the Spacecraft Identifier `scid` on the physical channel `physical`,
    /// whose managed parameters give the edition of the standard and whether frames have a
    /// Frame Header Error Control field (which the caller computes, LNK-035), with the VC
    /// Frame Count Cycle in use if `cycle_in_use`: the Use Flag is set and the
    /// cycle counts the wraps of the VC Frame Count (LNK-032; 732.0 §4.1.2.5.5).
    ///
    /// # Errors
    /// `InvalidConfig` (`spacecraft_id`) for a SCID above 255 in the Issue 4 edition, whose
    /// SCID has 8 bits (732.0 §4.1.2.2.3 and its note 1; AOS-002).
    pub const fn new(
        physical: AosPhysicalChannelConfig,
        scid: SpacecraftId<10>,
        cycle_in_use: bool,
    ) -> Result<Self> {
        if matches!(physical.edition(), AosEdition::Issue4Compatible) && scid.get() > 0xFF {
            Err(Error::new(ErrorKind::InvalidConfig).with_field(field::SPACECRAFT_ID))
        } else {
            Ok(Self {
                physical,
                scid,
                cycle_in_use,
            })
        }
    }

    /// The managed parameters of the physical channel.
    #[must_use]
    pub const fn physical(&self) -> &AosPhysicalChannelConfig {
        &self.physical
    }

    /// The Spacecraft Identifier, 10 bits (8 bits in the Issue 4 edition).
    ///
    /// Requirements: LNK-030…LNK-036, LNK-076, LNK-082; docs/04-engines.md §2.4.
    #[must_use]
    pub const fn scid(&self) -> SpacecraftId<10> {
        self.scid
    }

    /// The edition of the standard, which sets the SCID width (AOS-002).
    #[must_use]
    pub const fn edition(&self) -> AosEdition {
        self.physical.edition()
    }

    /// Whether frames have a Frame Header Error Control field.
    ///
    /// Requirements: LNK-030…LNK-036, LNK-076, LNK-082; docs/04-engines.md §2.4.
    #[must_use]
    pub const fn fhec(&self) -> bool {
        self.physical.fhec()
    }

    /// Whether the VC Frame Count Cycle is in use.
    ///
    /// Requirements: LNK-030…LNK-036, LNK-076, LNK-082; docs/04-engines.md §2.4.
    #[must_use]
    pub const fn cycle_in_use(&self) -> bool {
        self.cycle_in_use
    }
}

/// The parameters of an AOS VC (732.0 §5.4 Table 5-3; LNK-033).
///
/// The codec's configuration of the VC says whether it has a `VC_OCF` and its SDLS lengths
/// (M6 plan WP-2c); the engine adds the initial value of the `VC_OCF`.
///
/// Built only by [`new`](Self::new) and [`with_initial_ocf`](Self::with_initial_ocf), which
/// relate the initial value to the configuration (RS-020).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AosVc {
    config: AosVirtualChannelConfig,
    ocf: [u8; OCF_LEN],
}

impl AosVc {
    /// The VC of the configuration `config`, whose `VC_OCF` (if it has one) starts as 0.
    ///
    /// Requirements: LNK-030…LNK-036, LNK-076, LNK-082; docs/04-engines.md §2.4.
    #[must_use]
    pub const fn new(config: AosVirtualChannelConfig) -> Self {
        Self {
            config,
            ocf: [0; OCF_LEN],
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

    /// The codec's configuration of the VC. Its data field content means nothing to the mux,
    /// which treats the field of an offer as opaque.
    ///
    /// Requirements: LNK-030…LNK-036, LNK-076, LNK-082; docs/04-engines.md §2.4.
    #[must_use]
    pub const fn config(&self) -> &AosVirtualChannelConfig {
        &self.config
    }
}

const fn aos_check_channel(channel: &AosChannel, vcs: &[Option<VcConfig<Aos>>]) -> Result<()> {
    let mut rest = vcs;
    // bound: at most `vcs.len()` iterations (`rest` shrinks by one each step).
    while let Some((slot, tail)) = rest.split_first() {
        if let Some(v) = slot
            && v.params.config.scid().get() != channel.scid.get()
        {
            return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::SPACECRAFT_ID));
        }
        rest = tail;
    }
    Ok(())
}

const fn aos_overhead(channel: &AosChannel, vc: Option<&VcConfig<Aos>>) -> usize {
    let primary_header_len = if channel.physical.fhec() {
        Aos::PRIMARY_HEADER_LEN.saturating_add(2)
    } else {
        Aos::PRIMARY_HEADER_LEN
    };
    let secondary_len = channel.physical.insert_zone_len();
    let (sec_h, sec_t, vc_ocf) = match vc {
        Some(v) => {
            let s = v.params.config.security();
            (s.header_len(), s.trailer_len(), v.params.config.ocf())
        }
        None => (0, 0, false),
    };
    let ocf = if vc_ocf { OCF_LEN } else { 0 };
    let fecf = if channel.physical.fecf() { 2 } else { 0 };
    primary_header_len
        .saturating_add(secondary_len)
        .saturating_add(sec_h)
        .saturating_add(sec_t)
        .saturating_add(ocf)
        .saturating_add(fecf)
}

impl<const V: usize> super::ChannelMuxConfig<Aos, V> {
    /// Const-evaluable counterpart of [`Self::new`] for AOS (LNK-030…LNK-036, RS-012).
    ///
    /// # Errors
    /// As [`Self::new`].
    pub const fn new_const(
        channel: AosChannel,
        policy: super::MuxPolicy,
        vcs: &[VcConfig<Aos>],
    ) -> Result<Self> {
        if vcs.len() > V {
            return Err(Error::new(ErrorKind::CapacityExceeded).with_field(field::CAPACITY));
        }
        let mut sorted = [None; V];
        let mut outer = vcs;
        // bound: at most `V` iterations (`outer` shrinks by one each step).
        while let Some((v, o_tail)) = outer.split_first() {
            let vid = v.params.config.vcid().get();
            let mut rank = 0usize;
            let mut inner = vcs;
            // bound: at most `V` iterations (`inner` shrinks by one each step).
            while let Some((o, i_tail)) = inner.split_first() {
                if o.params.config.vcid().get() < vid {
                    rank = rank.saturating_add(1);
                }
                inner = i_tail;
            }
            let mut dst: &mut [Option<VcConfig<Aos>>] = &mut sorted;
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
        if let Err(e) = aos_check_channel(&cfg.channel, &cfg.vcs) {
            return Err(e);
        }
        if let Err(e) = cfg.check_fixed_priority() {
            return Err(e);
        }
        let frame_len = cfg.channel.physical.frame_len();
        if frame_len <= aos_overhead(&cfg.channel, None) {
            return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::FRAME_LEN));
        }
        let mut rest: &[Option<VcConfig<Aos>>] = &cfg.vcs;
        // bound: at most `V` iterations (`rest` shrinks by one each step).
        while let Some((slot, tail)) = rest.split_first() {
            if let Some(v) = slot
                && frame_len <= aos_overhead(&cfg.channel, Some(v))
            {
                return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::FRAME_LEN));
            }
            rest = tail;
        }
        Ok(cfg)
    }

    /// Const-evaluable counterpart of [`Self::with_insert_zone_fill`] for AOS (LNK-034, RS-012).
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

impl<const V: usize, const F: usize> super::ChannelMux<Aos, V, F> {
    const fn init_vc_ocf(vcs: &[Option<VcConfig<Aos>>; V]) -> [Option<[u8; OCF_LEN]>; V] {
        let mut vc_ocf = [None; V];
        let mut src: &[Option<VcConfig<Aos>>] = vcs;
        let mut dst: &mut [Option<[u8; OCF_LEN]>] = &mut vc_ocf;
        // bound: at most `V` iterations (`src` and `dst` shrink by one each step).
        while let (Some((v, s_tail)), Some((o, o_tail))) =
            (src.split_first(), dst.split_first_mut())
        {
            if let Some(v) = v
                && v.params.config.ocf()
            {
                *o = Some(v.params.ocf);
            }
            src = s_tail;
            dst = o_tail;
        }
        vc_ocf
    }

    /// Const-evaluable counterpart of [`Self::new`] for AOS (LNK-030…LNK-036, RS-012).
    ///
    /// # Errors
    /// As [`Self::new`].
    pub const fn new_const(config: super::ChannelMuxConfig<Aos, V>) -> Result<Self> {
        let frame_len = config.channel.physical.frame_len();
        let vc_ocf = Self::init_vc_ocf(&config.vcs);
        Self::new_with_slots(config, frame_len, None, None, vc_ocf, [None; V])
    }

    /// Const-evaluable counterpart of [`Self::new_head`] for AOS (CABI-040, RS-012).
    ///
    /// # Errors
    /// As [`Self::new_head`].
    pub const fn new_head_const(
        config: super::ChannelMuxConfig<Aos, V>,
    ) -> Result<super::ChannelMuxHead<Aos, V>> {
        let frame_len = config.channel.physical.frame_len();
        let vc_ocf = Self::init_vc_ocf(&config.vcs);
        Self::new_head_with_slots(config, frame_len, None, None, vc_ocf, [None; V])
    }
}

impl MuxProtocol for Aos {
    type Channel = AosChannel;
    type VcParams = AosVc;
    type OfferMeta = ();
    type Pointer = ();
    const INSERT_ZONE: bool = true;
    const MC_COUNT: bool = false;
    const OID_BYPASS: bool = false;

    fn physical(channel: &AosChannel) -> &AosPhysicalChannelConfig {
        &channel.physical
    }

    fn oid_vc(_: &AosChannel) -> aldis_core::ids::VcId<6> {
        aldis_aos::OID_VCID
    }

    fn mc_ocf(_: &AosChannel) -> Option<[u8; OCF_LEN]> {
        None
    }

    fn mc_fsh(_: &AosChannel) -> Option<Fsh> {
        None
    }

    fn vc_id(vc: &AosVc) -> VcId<6> {
        vc.config.vcid()
    }

    fn security(vc: &AosVc) -> SecurityLayout {
        vc.config.security()
    }

    fn vc_ocf(vc: &AosVc) -> Option<[u8; OCF_LEN]> {
        vc.config.ocf().then_some(vc.ocf)
    }

    fn vc_fsh(_: &AosVc) -> Option<Fsh> {
        None
    }

    fn admit(_: &AosVc, (): &()) -> Result<Admitted<()>> {
        Ok(Admitted {
            kind: CopFrameKind::Ad,
            given_count: None,
            pointer: (),
        })
    }

    // VCID 63 is no VC of the codec's configuration (`AosVirtualChannelConfig::new`), so the
    // OID VC cannot be listed; each VC belongs to the master channel of the physical channel.
    fn check_channel(channel: &AosChannel, vcs: &[Option<VcConfig<Self>>]) -> Result<()> {
        aos_check_channel(channel, vcs)
    }

    fn header_extension(channel: &AosChannel, _: Option<&AosVc>, _: bool) -> bool {
        channel.physical.fhec()
    }

    fn primary_header(
        channel: &AosChannel,
        _: Option<&AosVc>,
        f: &FrameFields<Self>,
    ) -> Result<AosPrimaryHeader> {
        // The count and, where the cycle is in use, the cycle of the running count (732.0
        // §4.1.2.5.5; LNK-032).
        let (count, cycle) = VcFrameCount::wrapping(f.vc_count);
        Ok(AosPrimaryHeader::unsealed(
            channel.physical.edition(),
            channel.scid,
            f.vc,
            count,
            channel.cycle_in_use.then_some(cycle),
            channel.physical.fhec(),
        ))
    }
}
