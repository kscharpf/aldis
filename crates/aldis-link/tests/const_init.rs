//! Compile-time `const` / ROM / `static` construction tests for every `aldis-link` engine and
//! configuration (RS-012).
#![expect(
    clippy::items_after_statements,
    reason = "interleaved const declarations and assertions in placement tests"
)]

use aldis_aos::{
    AosEdition, AosPhysicalChannelConfig, AosVirtualChannelConfig, DataFieldContent as AosContent,
};
use aldis_core::ErrorKind;
use aldis_core::ids::{MapId, SpacecraftId, VcId};
use aldis_core::security::SecurityLayout;
use aldis_link::access::{AccessGenerator, AccessGeneratorConfig};
use aldis_link::bitstream::{BitstreamGenerator, BitstreamGeneratorConfig};
use aldis_link::cltu::{CltuPacker, CltuPackerConfig};
use aldis_link::common::{IdlePacketKind, IdlePolicy, Qos, ValidPvns};
use aldis_link::extractor::{PacketExtractor, PacketExtractorConfig};
use aldis_link::generator::{PacketGenerator, PacketGeneratorConfig};
use aldis_link::mux::{
    AosChannel as MuxAosChannel, AosVc as MuxAosVc, ChannelMux, ChannelMuxConfig, ChannelMuxHead,
    Fsh, TmChannel as MuxTmChannel, TmVc as MuxTmVc, UslpChannel as MuxUslpChannel,
    UslpVc as MuxUslpVc, VcConfig,
};
use aldis_link::policy::MuxPolicy;
use aldis_link::protocol::{Aos, AosParams, Tc, Tm, TmParams, Uslp, UslpParams};
use aldis_link::reassembler::{
    MapReassembler, MapReassemblerConfig, ReassemblerMap, TcReassemblerParams,
};
use aldis_link::receiver::{
    AosChannel as RxAosChannel, AosContent as RxAosContent, AosVc as RxAosVc, DeliveryService,
    FrameReceiver, FrameReceiverConfig, MapSet, TcChannel as RxTcChannel, TcVc as RxTcVc,
    TmChannel as RxTmChannel, TmVc as RxTmVc, UslpChannel as RxUslpChannel, UslpVc as RxUslpVc,
    VcEntry,
};
use aldis_link::segmenter::{
    MapEntry, MapSegmenter, MapSegmenterConfig, MapSegmenterHead, SegmenterService,
    TcSegmenterParams, UslpSegmenterParams,
};
use aldis_tc::PhysicalChannelConfig as TcPhysicalChannelConfig;
use aldis_tm::{DataFieldContent as TmContent, TmPhysicalChannelConfig, TmVirtualChannelConfig};
use aldis_uslp::{
    OcfUse, PhysicalChannelConfig as UslpPhysicalChannelConfig, SecurityScope, SourceOrDestination,
    TransferFrameType, Upid, VcConfig as UslpVcConfig, VcParams, VcfCountLen,
};

macro_rules! ok {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(_) => panic!("const constructor failed"),
        }
    };
}

#[test]
fn const_bitstream_cltu_extractor_access() {
    // req: RS-012
    const BG_CFG: BitstreamGeneratorConfig<Aos> = ok!(BitstreamGeneratorConfig::new(
        VcId::<6>::from_const::<1>(),
        16,
        0x55
    ));
    const BG: BitstreamGenerator<Aos, 64> = BitstreamGenerator::new(BG_CFG);
    assert_eq!(BG.config().field_len(), 16);

    const CLTU_TC_CFG: CltuPackerConfig<Tc> = ok!(CltuPackerConfig::new(4, 64));
    const CLTU_TC: CltuPacker<Tc, 64> = ok!(CltuPacker::new(CLTU_TC_CFG));
    assert_eq!(CLTU_TC.config().max_unit_len(), 64);

    const CLTU_USLP_CFG: CltuPackerConfig<Uslp> = ok!(CltuPackerConfig::new(4, 64));
    const CLTU_USLP: CltuPacker<Uslp, 64> = ok!(CltuPacker::new(CLTU_USLP_CFG));
    assert_eq!(CLTU_USLP.config().max_unit_len(), 64);

    const PVNS: ValidPvns = ok!(ValidPvns::new(true, true));
    const USLP_P: UslpParams = ok!(UslpParams::new(
        Upid::Packets,
        MapId::<4>::from_const::<0>(),
        Qos::SequenceControlled,
    ));
    assert_eq!(
        UslpParams::new(
            Upid::OnlyIdleData,
            MapId::<4>::from_const::<0>(),
            Qos::SequenceControlled,
        )
        .unwrap_err()
        .kind(),
        ErrorKind::InvalidConfig
    );

    const EX_TM: PacketExtractor<Tm, 64, 64> = ok!(PacketExtractor::new(ok!(
        PacketExtractorConfig::<Tm>::new(TmParams, PVNS, 64)
    )));
    assert_eq!(EX_TM.config().max_packet_len(), 64);

    const EX_AOS: PacketExtractor<Aos, 64, 64> = ok!(PacketExtractor::new(ok!(
        PacketExtractorConfig::<Aos>::new(
            AosParams {
                edition: AosEdition::Issue5,
            },
            PVNS,
            64
        )
    )));
    assert_eq!(EX_AOS.config().max_packet_len(), 64);

    const EX_USLP: PacketExtractor<Uslp, 64, 64> = ok!(PacketExtractor::new(ok!(
        PacketExtractorConfig::<Uslp>::new(USLP_P, PVNS, 64)
    )));
    assert_eq!(EX_USLP.config().max_packet_len(), 64);

    const AG_TM: AccessGenerator<Tm, 64> =
        ok!(AccessGenerator::new(ok!(AccessGeneratorConfig::<Tm>::new(
            VcId::<3>::from_const::<0>(),
            (),
            16
        ))));
    assert_eq!(AG_TM.config().field_len(), 16);

    const AG_AOS: AccessGenerator<Aos, 64> = ok!(AccessGenerator::new(ok!(
        AccessGeneratorConfig::<Aos>::new(VcId::<6>::from_const::<1>(), (), 16)
    )));
    assert_eq!(AG_AOS.config().field_len(), 16);

    const AG_USLP: AccessGenerator<Uslp, 64> = ok!(AccessGenerator::new(ok!(
        AccessGeneratorConfig::<Uslp>::new(VcId::<6>::from_const::<1>(), USLP_P, 16)
    )));
    assert_eq!(AG_USLP.config().field_len(), 16);
}

#[test]
fn const_packet_generator() {
    // req: RS-012
    const PVNS: ValidPvns = ok!(ValidPvns::new(true, true));
    const USLP_P: UslpParams = ok!(UslpParams::new(
        Upid::Packets,
        MapId::<4>::from_const::<0>(),
        Qos::SequenceControlled,
    ));

    const PG_TM_CFG: PacketGeneratorConfig<Tm> = ok!(ok!(PacketGeneratorConfig::<Tm>::new_const(
        VcId::<3>::from_const::<0>(),
        TmParams,
        16,
        PVNS,
        32,
    ))
    .with_idle_const(IdlePolicy::Oid, IdlePacketKind::SpacePacket, 0x00));
    const PG_TM: PacketGenerator<Tm, 64, 64> = ok!(PacketGenerator::new(PG_TM_CFG));
    assert_eq!(PG_TM.config().field_len(), 16);

    const PG_AOS_CFG: PacketGeneratorConfig<Aos> =
        ok!(ok!(PacketGeneratorConfig::<Aos>::new_const(
            VcId::<6>::from_const::<1>(),
            AosParams {
                edition: AosEdition::Issue5,
            },
            16,
            PVNS,
            32,
        ))
        .with_idle_const(IdlePolicy::Oid, IdlePacketKind::SpacePacket, 0x00));
    const PG_AOS: PacketGenerator<Aos, 64, 64> = ok!(PacketGenerator::new(PG_AOS_CFG));
    assert_eq!(PG_AOS.config().field_len(), 16);

    const PG_USLP_CFG: PacketGeneratorConfig<Uslp> =
        ok!(ok!(PacketGeneratorConfig::<Uslp>::new_const(
            VcId::<6>::from_const::<1>(),
            USLP_P,
            16,
            PVNS,
            32,
        ))
        .with_idle_const(IdlePolicy::Oid, IdlePacketKind::Encapsulation, 0x00));
    const PG_USLP: PacketGenerator<Uslp, 64, 64> = ok!(PacketGenerator::new(PG_USLP_CFG));
    assert_eq!(PG_USLP.config().field_len(), 16);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "const placement and error-path matrix for TC and USLP"
)]
fn const_map_reassembler_and_segmenter() {
    // req: RS-012
    const TC_MAP0: ReassemblerMap<Tc> = ok!(ReassemblerMap::sdu(
        VcId::<6>::from_const::<1>(),
        MapId::<6>::from_const::<0>(),
        32
    ));
    const TC_RA_CFG: MapReassemblerConfig<Tc, 4> = ok!(MapReassemblerConfig::<Tc, 4>::new_const(
        TcReassemblerParams::with_segment_header(),
        &[TC_MAP0],
    ));
    const TC_RA: MapReassembler<Tc, 4, 64> = ok!(MapReassembler::new(TC_RA_CFG));
    assert_eq!(TC_RA.status().fdus_in.get(), 0);

    assert_eq!(
        MapReassemblerConfig::<Tc, 2>::new_const(TcReassemblerParams::with_segment_header(), &[])
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidConfig
    );
    assert_eq!(
        MapReassemblerConfig::<Tc, 1>::new_const(
            TcReassemblerParams::with_segment_header(),
            &[TC_MAP0, TC_MAP0],
        )
        .unwrap_err()
        .kind(),
        ErrorKind::CapacityExceeded
    );
    assert_eq!(
        MapReassemblerConfig::<Tc, 2>::new_const(
            TcReassemblerParams::with_segment_header(),
            &[TC_MAP0, TC_MAP0],
        )
        .unwrap_err()
        .kind(),
        ErrorKind::InvalidConfig
    );

    const USLP_MAP0: ReassemblerMap<Uslp> = ok!(ReassemblerMap::sdu(
        VcId::<6>::from_const::<1>(),
        MapId::<4>::from_const::<0>(),
        32
    ));
    const USLP_RA_CFG: MapReassemblerConfig<Uslp, 4> =
        ok!(MapReassemblerConfig::<Uslp, 4>::new_const((), &[USLP_MAP0]));
    const USLP_RA: MapReassembler<Uslp, 4, 64> = ok!(MapReassembler::new(USLP_RA_CFG));
    assert_eq!(USLP_RA.status().fdus_in.get(), 0);
    assert_eq!(
        MapReassemblerConfig::<Uslp, 2>::new_const((), &[])
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidConfig
    );
    assert_eq!(
        MapReassemblerConfig::<Uslp, 1>::new_const((), &[USLP_MAP0, USLP_MAP0])
            .unwrap_err()
            .kind(),
        ErrorKind::CapacityExceeded
    );
    assert_eq!(
        MapReassemblerConfig::<Uslp, 2>::new_const((), &[USLP_MAP0, USLP_MAP0])
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidConfig
    );

    const TC_PHYS: TcPhysicalChannelConfig = ok!(TcPhysicalChannelConfig::new(256, true));
    const TC_SEG_PARAMS: TcSegmenterParams = TcSegmenterParams::with_segment_header(TC_PHYS);
    const TC_ENTRY: MapEntry<Tc> =
        MapEntry::new(MapId::<6>::from_const::<0>(), SegmenterService::Sdu, ());
    const TC_SEG_CFG: MapSegmenterConfig<Tc, 4> = ok!(MapSegmenterConfig::<Tc, 4>::new_const(
        VcId::<6>::from_const::<1>(),
        TC_SEG_PARAMS,
        32,
        &[TC_ENTRY],
    ));
    const TC_SEG: MapSegmenter<Tc, 4, 64> = ok!(MapSegmenter::<Tc, 4, 64>::new_const(TC_SEG_CFG));
    const _TC_SEG_HEAD: MapSegmenterHead<Tc, 4> =
        ok!(MapSegmenter::<Tc, 4, 64>::new_head_const(TC_SEG_CFG));
    assert_eq!(TC_SEG.config().max_fdu_len(), 32);

    const TC_NO_SEG: TcSegmenterParams = TcSegmenterParams::without_segment_header(TC_PHYS, true);
    assert!(
        MapSegmenterConfig::<Tc, 2>::new_const(VcId::<6>::from_const::<1>(), TC_NO_SEG, 32, &[])
            .is_ok()
    );
    assert!(
        MapSegmenterConfig::<Tc, 2>::new_const(
            VcId::<6>::from_const::<1>(),
            TC_NO_SEG,
            32,
            &[TC_ENTRY]
        )
        .is_err()
    );
    assert!(
        MapSegmenterConfig::<Tc, 2>::new_const(
            VcId::<6>::from_const::<1>(),
            TC_SEG_PARAMS,
            1,
            &[TC_ENTRY]
        )
        .is_err()
    );
    assert!(
        MapSegmenterConfig::<Tc, 2>::new_const(
            VcId::<6>::from_const::<1>(),
            TC_SEG_PARAMS,
            32,
            &[]
        )
        .is_err()
    );
    assert!(
        MapSegmenterConfig::<Tc, 1>::new_const(
            VcId::<6>::from_const::<1>(),
            TC_SEG_PARAMS,
            32,
            &[TC_ENTRY, TC_ENTRY]
        )
        .is_err()
    );
    assert!(
        MapSegmenterConfig::<Tc, 2>::new_const(
            VcId::<6>::from_const::<1>(),
            TC_SEG_PARAMS,
            32,
            &[TC_ENTRY, TC_ENTRY]
        )
        .is_err()
    );

    const USLP_VC_VAR: UslpVcConfig = ok!(UslpVcConfig::new(
        SpacecraftId::<16>::from_const::<1>(),
        VcId::<6>::from_const::<1>(),
        VcParams {
            frame_type: TransferFrameType::Variable,
            vcf_count_len_sequence: ok!(VcfCountLen::new(1)),
            vcf_count_len_expedited: ok!(VcfCountLen::new(0)),
            ocf: OcfUse::Absent,
            security: SecurityScope::Vc(SecurityLayout::NONE),
            truncated_frame_len: None,
        },
    ));
    const USLP_SEG_PARAMS: UslpSegmenterParams =
        ok!(UslpSegmenterParams::new(USLP_VC_VAR.params()));
    const USLP_ENTRY: MapEntry<Uslp> = MapEntry::new(
        MapId::<4>::from_const::<0>(),
        SegmenterService::Sdu,
        Upid::Packets,
    );
    const USLP_SEG_CFG: MapSegmenterConfig<Uslp, 4> =
        ok!(MapSegmenterConfig::<Uslp, 4>::new_const(
            VcId::<6>::from_const::<1>(),
            USLP_SEG_PARAMS,
            32,
            &[USLP_ENTRY],
        ));
    const USLP_SEG: MapSegmenter<Uslp, 4, 64> =
        ok!(MapSegmenter::<Uslp, 4, 64>::new_const(USLP_SEG_CFG));
    const _USLP_SEG_HEAD: MapSegmenterHead<Uslp, 4> =
        ok!(MapSegmenter::<Uslp, 4, 64>::new_head_const(USLP_SEG_CFG));
    assert_eq!(USLP_SEG.config().max_fdu_len(), 32);
    assert!(
        MapSegmenterConfig::<Uslp, 2>::new_const(
            VcId::<6>::from_const::<1>(),
            USLP_SEG_PARAMS,
            1,
            &[USLP_ENTRY]
        )
        .is_err()
    );
    assert!(
        MapSegmenterConfig::<Uslp, 2>::new_const(
            VcId::<6>::from_const::<1>(),
            USLP_SEG_PARAMS,
            32,
            &[]
        )
        .is_err()
    );
    assert!(
        MapSegmenterConfig::<Uslp, 1>::new_const(
            VcId::<6>::from_const::<1>(),
            USLP_SEG_PARAMS,
            32,
            &[USLP_ENTRY, USLP_ENTRY]
        )
        .is_err()
    );
    assert!(
        MapSegmenterConfig::<Uslp, 2>::new_const(
            VcId::<6>::from_const::<1>(),
            USLP_SEG_PARAMS,
            32,
            &[USLP_ENTRY, USLP_ENTRY]
        )
        .is_err()
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "const placement matrix across TM, AOS, TC, and USLP"
)]
fn const_frame_receiver_and_channel_mux() {
    // req: RS-012
    const TM_PHYS: TmPhysicalChannelConfig = ok!(TmPhysicalChannelConfig::new(32, true));
    const TM_VC_CFG: TmVirtualChannelConfig =
        TmVirtualChannelConfig::new(VcId::<3>::from_const::<0>(), TmContent::Packets);
    const RX_TM_CFG: FrameReceiverConfig<Tm, 4> =
        ok!(ok!(FrameReceiverConfig::<Tm, 4>::new_const(
            RxTmChannel::new(TM_PHYS, DeliveryService::None, DeliveryService::None),
            &[VcEntry::new(
                VcId::<3>::from_const::<0>(),
                RxTmVc::new(TM_VC_CFG, true)
            )],
        ))
        .with_raw_frames_const(false));
    const RX_TM: FrameReceiver<Tm, 4> = FrameReceiver::new(RX_TM_CFG);
    assert_eq!(RX_TM.status().frames_in.get(), 0);
    assert!(RX_TM_CFG.with_raw_frames_const(true).is_err());

    const AOS_PHYS: AosPhysicalChannelConfig = ok!(AosPhysicalChannelConfig::new(
        32,
        false,
        0,
        true,
        AosEdition::Issue5
    ));
    const RX_AOS_CFG: FrameReceiverConfig<Aos, 4> =
        ok!(ok!(FrameReceiverConfig::<Aos, 4>::new_const(
            RxAosChannel::new(AOS_PHYS),
            &[VcEntry::new(
                VcId::<6>::from_const::<1>(),
                RxAosVc::new(RxAosContent::Packets, false),
            )],
        ))
        .with_raw_frames_const(false));
    const RX_AOS: FrameReceiver<Aos, 4> = FrameReceiver::new(RX_AOS_CFG);
    assert_eq!(RX_AOS.status().frames_in.get(), 0);
    assert!(RX_AOS_CFG.with_raw_frames_const(true).is_err());

    const TC_PHYS: TcPhysicalChannelConfig = ok!(TcPhysicalChannelConfig::new(64, true));
    const RX_TC_CFG: FrameReceiverConfig<Tc, 4> =
        ok!(ok!(FrameReceiverConfig::<Tc, 4>::new_const(
            RxTcChannel::new(TC_PHYS),
            &[VcEntry::new(VcId::<6>::from_const::<1>(), RxTcVc::SERVED)],
        ))
        .with_raw_frames_const(false));
    const RX_TC: FrameReceiver<Tc, 4> = FrameReceiver::new(RX_TC_CFG);
    assert_eq!(RX_TC.status().frames_in.get(), 0);
    assert!(RX_TC_CFG.with_raw_frames_const(true).is_err());

    const USLP_PHYS: UslpPhysicalChannelConfig = ok!(UslpPhysicalChannelConfig::new(
        TransferFrameType::Fixed,
        32,
        0,
        true,
    ));
    const MAPS: MapSet = MapSet::new(&[MapId::<4>::from_const::<0>()]);
    assert!(MAPS.contains(MapId::<4>::from_const::<0>()));
    const RX_USLP_CFG: FrameReceiverConfig<Uslp, 4> =
        ok!(ok!(FrameReceiverConfig::<Uslp, 4>::new_const(
            ok!(RxUslpChannel::new(USLP_PHYS, DeliveryService::None)),
            &[VcEntry::new(
                VcId::<6>::from_const::<1>(),
                RxUslpVc::new(MAPS, false, true),
            )],
        ))
        .with_raw_frames_const(false));
    const RX_USLP: FrameReceiver<Uslp, 4> = FrameReceiver::new(RX_USLP_CFG);
    assert_eq!(RX_USLP.status().frames_in.get(), 0);
    assert!(RX_USLP_CFG.with_raw_frames_const(true).is_err());

    const _FSH: Fsh = ok!(Fsh::new(&[1, 2, 3]));
    assert!(Fsh::new(&[]).is_err());
    const MUX_TM_CFG: ChannelMuxConfig<Tm, 4> = ok!(ChannelMuxConfig::<Tm, 4>::new_const(
        MuxTmChannel::new(
            TM_PHYS,
            SpacecraftId::<10>::from_const::<1>(),
            VcId::<3>::from_const::<0>(),
        ),
        MuxPolicy::RoundRobin,
        &[VcConfig::new(MuxTmVc::new(TM_VC_CFG))],
    ));
    const MUX_TM: ChannelMux<Tm, 4, 64> = ok!(ChannelMux::<Tm, 4, 64>::new_const(MUX_TM_CFG));
    const _MUX_TM_HEAD: ChannelMuxHead<Tm, 4> =
        ok!(ChannelMux::<Tm, 4, 64>::new_head_const(MUX_TM_CFG));
    assert_eq!(MUX_TM.status().frames_out.get(), 0);
    assert!(MUX_TM_CFG.with_insert_zone_fill_const(0).is_err());

    const AOS_VC_CFG: AosVirtualChannelConfig = ok!(AosVirtualChannelConfig::new(
        SpacecraftId::<10>::from_const::<1>(),
        VcId::<6>::from_const::<1>(),
        AosContent::VcaSdu,
    ));
    const MUX_AOS_CFG: ChannelMuxConfig<Aos, 4> = ok!(ChannelMuxConfig::<Aos, 4>::new_const(
        ok!(MuxAosChannel::new(
            AOS_PHYS,
            SpacecraftId::<10>::from_const::<1>(),
            false,
        )),
        MuxPolicy::RoundRobin,
        &[VcConfig::new(MuxAosVc::new(AOS_VC_CFG))],
    ));
    const MUX_AOS: ChannelMux<Aos, 4, 64> = ok!(ChannelMux::<Aos, 4, 64>::new_const(MUX_AOS_CFG));
    const _MUX_AOS_HEAD: ChannelMuxHead<Aos, 4> =
        ok!(ChannelMux::<Aos, 4, 64>::new_head_const(MUX_AOS_CFG));
    assert_eq!(MUX_AOS.status().frames_out.get(), 0);
    assert!(MUX_AOS_CFG.with_insert_zone_fill_const(0).is_err());

    const USLP_VC_FIXED: UslpVcConfig = ok!(UslpVcConfig::new(
        SpacecraftId::<16>::from_const::<1>(),
        VcId::<6>::from_const::<1>(),
        VcParams {
            frame_type: TransferFrameType::Fixed,
            vcf_count_len_sequence: ok!(VcfCountLen::new(1)),
            vcf_count_len_expedited: ok!(VcfCountLen::new(0)),
            ocf: OcfUse::Absent,
            security: SecurityScope::Vc(SecurityLayout::NONE),
            truncated_frame_len: None,
        },
    ));
    const MUX_USLP_CFG: ChannelMuxConfig<Uslp, 4> = ok!(ChannelMuxConfig::<Uslp, 4>::new_const(
        ok!(MuxUslpChannel::new(
            USLP_PHYS,
            SpacecraftId::<16>::from_const::<1>(),
            SourceOrDestination::Source,
            ok!(VcfCountLen::new(0)),
            None,
        )),
        MuxPolicy::RoundRobin,
        &[VcConfig::new(ok!(MuxUslpVc::new(
            USLP_VC_FIXED,
            MapId::<4>::from_const::<0>(),
            Qos::SequenceControlled,
            false,
        )))],
    ));
    const MUX_USLP: ChannelMux<Uslp, 4, 64> =
        ok!(ChannelMux::<Uslp, 4, 64>::new_const(MUX_USLP_CFG));
    const _MUX_USLP_HEAD: ChannelMuxHead<Uslp, 4> =
        ok!(ChannelMux::<Uslp, 4, 64>::new_head_const(MUX_USLP_CFG));
    assert_eq!(MUX_USLP.status().frames_out.get(), 0);
    assert!(MUX_USLP_CFG.with_insert_zone_fill_const(0).is_err());
}
