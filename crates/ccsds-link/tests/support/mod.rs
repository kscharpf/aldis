//! The `Plain` frames of the `FrameReceiver` tests (RS-023, LNK-050).
//!
//! A frame reaches the receiver only as the codec's `Plain` frame, so a test hands its octets to
//! the codec first. The codec here knows no channel, as a caller whose configuration holds none
//! of the frame's VCs: every VC and MAP is unconfigured, the frame length is the octets given,
//! and the FECF is the receiver's (the tests that build frames without one configure none; the
//! AOS FHEC is not checked either). What the receiver refuses is then the receiver's own refusal; what the codec refuses is
//! returned as the codec's error.

use ccsds_aos::{AosEdition, AosFrame, AosPhysicalChannelConfig, AosVirtualChannelConfig};
use ccsds_core::Result;
use ccsds_core::SecuritySlices;
use ccsds_core::ids::{SpacecraftId, VcId};
use ccsds_core::security::NoSecurity;
use ccsds_link::receiver::{FrameReceiverConfig, PlainFrame, ReceiverChannel};
use ccsds_tc::{MapConfig, PhysicalChannelConfig as TcPhysical, TcFrame, TcSpacecraftId, TcVcId};
use ccsds_tm::{TmFrame, TmPhysicalChannelConfig};
use ccsds_uslp::{
    PhysicalChannelConfig as UslpPhysical, TransferFrameType, UslpFrame, UslpMapId,
    UslpSpacecraftId, UslpVcId,
};

/// Decodes `octets` as the one frame of a physical channel of their length, then takes the
/// `Plain` step through `NoSecurity`.
///
/// # Errors
/// The codec's error for a frame it refuses.
pub(crate) fn plain<'a, const V: usize>(
    config: &FrameReceiverConfig<V>,
    octets: &'a [u8],
) -> Result<PlainFrame<'a>> {
    plain_len(config, octets, octets.len())
}

/// As [`plain`], for a physical channel whose frame length is `frame_len`: a frame of another
/// length is the codec's `LengthMismatch` (`frame_len`), before its FECF.
///
/// # Errors
/// The codec's error for a frame it refuses.
pub(crate) fn plain_len<'a, const V: usize>(
    config: &FrameReceiverConfig<V>,
    octets: &'a [u8],
    frame_len: usize,
) -> Result<PlainFrame<'a>> {
    match config.channel() {
        ReceiverChannel::Tm(_) => {
            let pc = TmPhysicalChannelConfig::new(frame_len, config.fecf())?;
            Ok(PlainFrame::from(
                TmFrame::decode(octets, &pc)?.into_plain(NoSecurity)?,
            ))
        }
        ReceiverChannel::Aos(channel) => {
            let pc = AosPhysicalChannelConfig::new(
                frame_len,
                channel.fhec(),
                channel.insert_zone_len(),
                config.fecf(),
                AosEdition::Issue5,
            )?;
            Ok(PlainFrame::from(
                AosFrame::decode(octets, &pc, &NoAosVcs)?.into_plain(NoSecurity)?,
            ))
        }
        ReceiverChannel::Tc(_) => {
            let channels = NoTcChannels(TcPhysical::new(frame_len, config.fecf())?);
            Ok(PlainFrame::from(
                TcFrame::decode(octets, &channels)?.into_plain(NoSecurity)?,
            ))
        }
        ReceiverChannel::Uslp(channel) => {
            let (frame_type, iz) = if channel.is_variable() {
                (TransferFrameType::Variable, 0)
            } else {
                (TransferFrameType::Fixed, channel.insert_zone_len())
            };
            let pc = UslpPhysical::new(frame_type, frame_len, iz, config.fecf())?;
            Ok(PlainFrame::from(
                UslpFrame::decode(octets, &NoUslpChannels(pc))?.into_plain(NoSecurity)?,
            ))
        }
    }
}

/// A lookup that holds no AOS virtual channel.
struct NoAosVcs;

impl ccsds_core::lookup::ChannelLookup<SpacecraftId<10>, VcId<6>> for NoAosVcs {
    type Vc = AosVirtualChannelConfig;

    fn has_spacecraft(&self, _: SpacecraftId<10>) -> bool {
        false
    }

    fn vc(&self, _: SpacecraftId<10>, _: VcId<6>) -> Option<AosVirtualChannelConfig> {
        None
    }
}

/// A lookup that holds no TC channel, on a physical channel of `max_frame_len` octets.
struct NoTcChannels(TcPhysical);

impl ccsds_core::lookup::PhysicalLookup for NoTcChannels {
    type Physical = TcPhysical;

    fn physical_channel(&self) -> TcPhysical {
        self.0
    }
}

impl ccsds_core::lookup::ChannelLookup<TcSpacecraftId, TcVcId> for NoTcChannels {
    type Vc = ccsds_tc::VcConfig;

    fn has_spacecraft(&self, _: TcSpacecraftId) -> bool {
        false
    }

    fn vc(&self, _: TcSpacecraftId, _: TcVcId) -> Option<ccsds_tc::VcConfig> {
        None
    }
}

impl ccsds_core::lookup::MapLookup<TcSpacecraftId, TcVcId, ccsds_tc::TcMapId> for NoTcChannels {
    type Map = MapConfig;

    fn map(&self, _: TcSpacecraftId, _: TcVcId, _: ccsds_tc::TcMapId) -> Option<MapConfig> {
        None
    }
}

/// A lookup that holds no USLP channel.
struct NoUslpChannels(UslpPhysical);

impl ccsds_core::lookup::PhysicalLookup for NoUslpChannels {
    type Physical = UslpPhysical;

    fn physical_channel(&self) -> UslpPhysical {
        self.0
    }
}

impl ccsds_core::lookup::ChannelLookup<UslpSpacecraftId, UslpVcId> for NoUslpChannels {
    type Vc = ccsds_uslp::VcConfig;

    fn has_spacecraft(&self, _: UslpSpacecraftId) -> bool {
        false
    }

    fn vc(&self, _: UslpSpacecraftId, _: UslpVcId) -> Option<ccsds_uslp::VcConfig> {
        None
    }
}

impl ccsds_core::lookup::MapLookup<UslpSpacecraftId, UslpVcId, UslpMapId> for NoUslpChannels {
    type Map = ccsds_uslp::MapConfig;

    fn map(&self, _: UslpSpacecraftId, _: UslpVcId, _: UslpMapId) -> Option<ccsds_uslp::MapConfig> {
        None
    }
}
