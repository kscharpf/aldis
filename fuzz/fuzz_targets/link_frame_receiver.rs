//! Arbitrary frames into the `FrameReceiver` of TM, AOS, USLP, and TC (VER-022, LNK-050…LNK-054,
//! LNK-074, LNK-075, API-057, API-058, GEN-020): a frame the codec accepts reaches the receiver as
//! a `Plain` frame (RS-023); whatever its octets, no step panics or reports an internal error,
//! none returns more actions than `FRAME_RECEIVER_MAX_ACTIONS`, every range an action names lies
//! inside the output area, and a refused frame leaves the receiver as an area of no octet leaves
//! it (API-058).
#![no_main]

// req: VER-022, LNK-050, LNK-051, LNK-052, LNK-053, LNK-054, LNK-074, LNK-075, API-057, API-058, GEN-020

use ccsds_aos::{AosEdition, AosFrame, AosPhysicalChannelConfig, AosVirtualChannelConfig};
use ccsds_core::ids::{MapId, SpacecraftId, VcId};
use ccsds_core::security::NoSecurity;
use ccsds_core::{ErrorKind, Result, SecuritySlices};
use ccsds_link::receiver::{
    AosChannel, AosContent, AosVc, DeliveryService, FRAME_RECEIVER_MAX_ACTIONS, FrameReceiver,
    FrameReceiverConfig, MapSet, PlainFrame, ReceiverChannel, ReceiverInput, ReceiverOutput,
    TcChannel, TcVc, TmChannel, TmVc, UslpChannel, UslpVc, VcEntry,
};
use ccsds_tc::{
    MapConfig as TcMapConfig, PhysicalChannelConfig as TcPhysicalChannelConfig, TcFrame, TcMapId,
    TcSpacecraftId, TcVcId,
};
use ccsds_tm::{
    DataFieldContent, FshLen, TmFrame, TmPhysicalChannelConfig, TmVirtualChannelConfig,
};
use ccsds_uslp::{
    MapConfig as UslpMapConfig, PhysicalChannelConfig as UslpPhysicalChannelConfig,
    TransferFrameType, UslpFrame, UslpMapId, UslpSpacecraftId, UslpVcId,
};
use libfuzzer_sys::fuzz_target;

const LEN: usize = 40;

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

struct NoTcChannels(TcPhysicalChannelConfig);

impl ccsds_core::lookup::PhysicalLookup for NoTcChannels {
    type Physical = TcPhysicalChannelConfig;

    fn physical_channel(&self) -> TcPhysicalChannelConfig {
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

impl ccsds_core::lookup::MapLookup<TcSpacecraftId, TcVcId, TcMapId> for NoTcChannels {
    type Map = TcMapConfig;

    fn map(&self, _: TcSpacecraftId, _: TcVcId, _: TcMapId) -> Option<TcMapConfig> {
        None
    }
}

struct NoUslpChannels(UslpPhysicalChannelConfig);

impl ccsds_core::lookup::PhysicalLookup for NoUslpChannels {
    type Physical = UslpPhysicalChannelConfig;

    fn physical_channel(&self) -> UslpPhysicalChannelConfig {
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
    type Map = UslpMapConfig;

    fn map(&self, _: UslpSpacecraftId, _: UslpVcId, _: UslpMapId) -> Option<UslpMapConfig> {
        None
    }
}

fn plain<'a, const V: usize>(
    config: &FrameReceiverConfig<V>,
    octets: &'a [u8],
) -> Result<PlainFrame<'a>> {
    let frame_len = octets.len();
    match config.channel() {
        ReceiverChannel::Tm(_) => {
            let pc = TmPhysicalChannelConfig::new(frame_len, config.fecf())?;
            Ok(TmFrame::decode(octets, &pc)?.into_plain(NoSecurity)?.into())
        }
        ReceiverChannel::Aos(channel) => {
            let pc = AosPhysicalChannelConfig::new(
                frame_len,
                channel.fhec(),
                channel.insert_zone_len(),
                config.fecf(),
                AosEdition::Issue5,
            )?;
            Ok(AosFrame::decode(octets, &pc, &NoAosVcs)?
                .into_plain(NoSecurity)?
                .into())
        }
        ReceiverChannel::Tc(_) => {
            let channels = NoTcChannels(TcPhysicalChannelConfig::new(frame_len, config.fecf())?);
            Ok(TcFrame::decode(octets, &channels)?
                .into_plain(NoSecurity)?
                .into())
        }
        ReceiverChannel::Uslp(channel) => {
            let (frame_type, iz) = if channel.is_variable() {
                (TransferFrameType::Variable, 0)
            } else {
                (TransferFrameType::Fixed, channel.insert_zone_len())
            };
            let pc = UslpPhysicalChannelConfig::new(frame_type, frame_len, iz, config.fecf())?;
            Ok(UslpFrame::decode(octets, &NoUslpChannels(pc))?
                .into_plain(NoSecurity)?
                .into())
        }
    }
}

fn vc<const B: u32>(n: u8) -> VcId<B> {
    VcId::<B>::new(n).unwrap()
}

/// A TM VC of the receiver: the codec's configuration of VC `id`, served or not, with an OCF if
/// `ocf` and a Secondary Header of `fsh` octets if given.
fn tm_vc(id: u8, content: DataFieldContent, served: bool, ocf: bool, fsh: Option<u8>) -> TmVc {
    let mut config = TmVirtualChannelConfig::new(vc(id), content);
    if ocf {
        config = config.with_ocf();
    }
    if let Some(len) = fsh {
        config = config.with_fsh(FshLen::new(len).unwrap());
    }
    TmVc::new(config, served)
}

fn tm() -> FrameReceiver<8> {
    FrameReceiver::new(
        FrameReceiverConfig::new(
            ReceiverChannel::Tm(TmChannel::new(
                TmPhysicalChannelConfig::new(LEN, false).unwrap(),
                DeliveryService::Vc,
                DeliveryService::Vc,
            )),
            &[
                VcEntry::tm(
                    vc(0),
                    tm_vc(0, DataFieldContent::Packets, true, false, None),
                ),
                VcEntry::tm(vc(1), tm_vc(1, DataFieldContent::VcaSdu, true, false, None)),
                VcEntry::tm(
                    vc(5),
                    tm_vc(5, DataFieldContent::Packets, false, true, Some(2)),
                ),
            ],
        )
        .unwrap(),
    )
}

fn aos() -> FrameReceiver<8> {
    FrameReceiver::new(
        FrameReceiverConfig::new(
            ReceiverChannel::Aos(AosChannel::new(
                AosPhysicalChannelConfig::new(LEN, false, 2, false, AosEdition::Issue5).unwrap(),
            )),
            &[
                VcEntry::aos(vc(1), AosVc::new(AosContent::Packets, true)),
                VcEntry::aos(vc(2), AosVc::new(AosContent::Vca, false)),
                VcEntry::aos(vc(3), AosVc::new(AosContent::Bitstream, false)),
                VcEntry::aos(vc(5), AosVc::new(AosContent::Unserved, false)),
            ],
        )
        .unwrap(),
    )
}

fn uslp() -> FrameReceiver<8> {
    let maps = |m: &[u8]| {
        MapSet::new(
            &m.iter()
                .map(|&n| MapId::<4>::new(n).unwrap())
                .collect::<Vec<_>>(),
        )
    };
    FrameReceiver::new(
        FrameReceiverConfig::new(
            ReceiverChannel::Uslp(
                UslpChannel::new(
                    UslpPhysicalChannelConfig::new(TransferFrameType::Fixed, LEN, 2, false)
                        .unwrap(),
                    DeliveryService::Mc,
                )
                .unwrap(),
            ),
            &[
                VcEntry::uslp(
                    vc(1),
                    UslpVc::new(
                        maps(&[0, 2]),
                        ccsds_link::receiver::CopInEffect::Disabled,
                        ccsds_link::receiver::VcService::Served,
                    ),
                ),
                VcEntry::uslp(
                    vc(2),
                    UslpVc::new(
                        maps(&[0]),
                        ccsds_link::receiver::CopInEffect::Enabled,
                        ccsds_link::receiver::VcService::Served,
                    ),
                ),
                VcEntry::uslp(
                    vc(3),
                    UslpVc::new(
                        maps(&[0]),
                        ccsds_link::receiver::CopInEffect::Disabled,
                        ccsds_link::receiver::VcService::Unserved,
                    ),
                ),
            ],
        )
        .unwrap(),
    )
}

fn tc() -> FrameReceiver<8> {
    FrameReceiver::new(
        FrameReceiverConfig::new(
            ReceiverChannel::Tc(TcChannel::new(
                TcPhysicalChannelConfig::new(LEN, false).unwrap(),
            )),
            &[
                VcEntry::tc(vc(1), TcVc::SERVED),
                VcEntry::tc(vc(2), TcVc::UNSERVED),
            ],
        )
        .unwrap(),
    )
}

fn check<const V: usize>(rx: &mut FrameReceiver<V>, frame: &[u8]) {
    // A frame the codec refuses never reaches the engine (RS-023).
    let Ok(plain_frame) = plain(rx.config(), frame) else {
        return;
    };
    let before = rx.clone();
    let mut area = vec![0u8; rx.config().area_len()];
    match rx.step(ReceiverInput::Frame(plain_frame), area.as_mut_slice()) {
        Ok(actions) => {
            assert!(actions.len() <= FRAME_RECEIVER_MAX_ACTIONS);
            for o in actions.iter() {
                let range = match o {
                    ReceiverOutput::DataField { data, .. } => Some(*data),
                    ReceiverOutput::FshSdu { sdu, .. } | ReceiverOutput::InsertSdu { sdu, .. } => {
                        Some(*sdu)
                    }
                    ReceiverOutput::TcFrame { frame, .. }
                    | ReceiverOutput::ProtocolControl { frame, .. } => Some(*frame),
                    _ => None,
                };
                if let Some(r) = range {
                    assert!(r.end() <= area.len());
                }
            }
        }
        Err(e) => {
            assert_ne!(e.kind(), ErrorKind::InternalError);
            // A twin that refused the frame for an output area of no octet equals it.
            let mut twin = before;
            let again = ReceiverInput::Frame(plain(twin.config(), frame).unwrap());
            assert!(twin.step(again, &mut []).is_err());
            assert_eq!(twin, *rx);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let (mut tmr, mut aosr, mut uslpr, mut tcr) = (tm(), aos(), uslp(), tc());
    // Frames of the channel length, one after another, so that the counters and the gaps carry
    // from frame to frame; the first octets steer the VC of each.
    for chunk in data.chunks(LEN).filter(|c| c.len() == LEN) {
        let mut f = chunk.to_vec();
        check(&mut tmr, &f);
        check(&mut aosr, &f);
        check(&mut uslpr, &f);
        check(&mut tcr, &f);
        // The same octets as a USLP frame with the version bits of the Primary Header set.
        f[0] = 0xC0 | (f[0] & 0x0F);
        check(&mut uslpr, &f);
    }
});
