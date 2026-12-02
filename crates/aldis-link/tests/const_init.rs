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
use aldis_link::access::{AccessChannel, AccessGenerator, AccessGeneratorConfig};
use aldis_link::bitstream::{BitstreamGenerator, BitstreamGeneratorConfig};
use aldis_link::cltu::{CltuPacker, CltuPackerConfig, CltuProtocol};
use aldis_link::common::{IdlePacketKind, IdlePolicy, Qos, ValidPvns};
use aldis_link::extractor::{PacketExtractor, PacketExtractorConfig};
use aldis_link::generator::{PacketGenerator, PacketGeneratorConfig};
use aldis_link::mux::{
    AosChannel as MuxAosChannel, AosVc as MuxAosVc, ChannelMux, ChannelMuxConfig, ChannelMuxHead,
    Fsh, MuxChannel, MuxVcParams, TmChannel as MuxTmChannel, TmVc as MuxTmVc,
    UslpChannel as MuxUslpChannel, UslpVc as MuxUslpVc, VcConfig,
};
use aldis_link::policy::MuxPolicy;
use aldis_link::protocol::{AosParams, PacketChannel, PacketProtocolConfig, UslpParams};
use aldis_link::reassembler::{
    MapReassembler, MapReassemblerConfig, ReassemblerChannel, ReassemblerMap, TcReassemblerParams,
};
use aldis_link::receiver::{
    AosChannel as RxAosChannel, AosContent as RxAosContent, AosVc as RxAosVc, DeliveryService,
    FrameReceiver, FrameReceiverConfig, MapSet, ReceiverChannel, TcChannel as RxTcChannel,
    TcVc as RxTcVc, TmChannel as RxTmChannel, TmVc as RxTmVc, UslpChannel as RxUslpChannel,
    UslpVc as RxUslpVc, VcEntry,
};
use aldis_link::segmenter::{
    MapEntry, MapSegmenter, MapSegmenterConfig, MapSegmenterHead, SegmenterChannel,
    SegmenterService, TcSegmenterParams, UslpSegmenterParams,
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
    const BG_CFG: BitstreamGeneratorConfig = ok!(BitstreamGeneratorConfig::new(
        VcId::<6>::from_const::<1>(),
        16,
        0x55
    ));
    const BG: BitstreamGenerator<64> = BitstreamGenerator::new(BG_CFG);
    assert_eq!(BG.config().field_len(), 16);

    const CLTU_TC_CFG: CltuPackerConfig = ok!(CltuPackerConfig::new(CltuProtocol::Tc, 4, 64));
    const CLTU_TC: CltuPacker<64> = ok!(CltuPacker::new(CLTU_TC_CFG));
    assert_eq!(CLTU_TC.config().max_unit_len(), 64);

    const CLTU_USLP_CFG: CltuPackerConfig = ok!(CltuPackerConfig::new(CltuProtocol::Uslp, 4, 64));
    const CLTU_USLP: CltuPacker<64> = ok!(CltuPacker::new(CLTU_USLP_CFG));
    assert_eq!(CLTU_USLP.config().max_unit_len(), 64);

    const PVNS: ValidPvns = ok!(ValidPvns::new(
        aldis_link::common::SpacePackets::Allow,
        aldis_link::common::EncapsulationPackets::Allow,
    ));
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

    const EX_TM: PacketExtractor<64, 64> = ok!(PacketExtractor::new(ok!(
        PacketExtractorConfig::new(PacketProtocolConfig::Tm, PVNS, 64)
    )));
    assert_eq!(EX_TM.config().max_packet_len(), 64);

    const EX_AOS: PacketExtractor<64, 64> =
        ok!(PacketExtractor::new(ok!(PacketExtractorConfig::new(
            PacketProtocolConfig::Aos(AosParams {
                edition: AosEdition::Issue5,
            }),
            PVNS,
            64
        ))));
    assert_eq!(EX_AOS.config().max_packet_len(), 64);

    const EX_USLP: PacketExtractor<64, 64> = ok!(PacketExtractor::new(ok!(
        PacketExtractorConfig::new(PacketProtocolConfig::Uslp(USLP_P), PVNS, 64)
    )));
    assert_eq!(EX_USLP.config().max_packet_len(), 64);

    const AG_TM: AccessGenerator<64> = ok!(AccessGenerator::new(ok!(AccessGeneratorConfig::new(
        AccessChannel::Tm {
            vc: VcId::<3>::from_const::<0>(),
        },
        16
    ))));
    assert_eq!(AG_TM.config().field_len(), 16);

    const AG_AOS: AccessGenerator<64> = ok!(AccessGenerator::new(ok!(AccessGeneratorConfig::new(
        AccessChannel::Aos {
            vc: VcId::<6>::from_const::<1>(),
        },
        16
    ))));
    assert_eq!(AG_AOS.config().field_len(), 16);

    const AG_USLP: AccessGenerator<64> =
        ok!(AccessGenerator::new(ok!(AccessGeneratorConfig::new(
            AccessChannel::Uslp {
                vc: VcId::<6>::from_const::<1>(),
                params: USLP_P,
            },
            16
        ))));
    assert_eq!(AG_USLP.config().field_len(), 16);
}

#[test]
fn const_packet_generator() {
    // req: RS-012
    const PVNS: ValidPvns = ok!(ValidPvns::new(
        aldis_link::common::SpacePackets::Allow,
        aldis_link::common::EncapsulationPackets::Allow,
    ));
    const USLP_P: UslpParams = ok!(UslpParams::new(
        Upid::Packets,
        MapId::<4>::from_const::<0>(),
        Qos::SequenceControlled,
    ));

    const PG_TM_CFG: PacketGeneratorConfig = ok!(ok!(PacketGeneratorConfig::new(
        PacketChannel::Tm {
            vc: VcId::<3>::from_const::<0>(),
        },
        16,
        PVNS,
        32,
    ))
    .with_idle(IdlePolicy::Oid, IdlePacketKind::SpacePacket, 0x00));
    const PG_TM: PacketGenerator<64, 64> = ok!(PacketGenerator::new(PG_TM_CFG));
    assert_eq!(PG_TM.config().field_len(), 16);

    const PG_AOS_CFG: PacketGeneratorConfig = ok!(ok!(PacketGeneratorConfig::new(
        PacketChannel::Aos {
            vc: VcId::<6>::from_const::<1>(),
            params: AosParams {
                edition: AosEdition::Issue5,
            },
        },
        16,
        PVNS,
        32,
    ))
    .with_idle(IdlePolicy::Oid, IdlePacketKind::SpacePacket, 0x00));
    const PG_AOS: PacketGenerator<64, 64> = ok!(PacketGenerator::new(PG_AOS_CFG));
    assert_eq!(PG_AOS.config().field_len(), 16);

    const PG_USLP_CFG: PacketGeneratorConfig = ok!(ok!(PacketGeneratorConfig::new(
        PacketChannel::Uslp {
            vc: VcId::<6>::from_const::<1>(),
            params: USLP_P,
        },
        16,
        PVNS,
        32,
    ))
    .with_idle(IdlePolicy::Oid, IdlePacketKind::Encapsulation, 0x00));
    const PG_USLP: PacketGenerator<64, 64> = ok!(PacketGenerator::new(PG_USLP_CFG));
    assert_eq!(PG_USLP.config().field_len(), 16);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "const placement and error-path matrix for TC and USLP"
)]
fn const_map_reassembler_and_segmenter() {
    // req: RS-012
    const TC_MAP0: ReassemblerMap = ok!(ReassemblerMap::sdu(VcId::<6>::from_const::<1>(), 0, 32));
    const TC_RA_CH: ReassemblerChannel =
        ReassemblerChannel::Tc(TcReassemblerParams::with_segment_header());
    const TC_RA_CFG: MapReassemblerConfig<2> =
        ok!(MapReassemblerConfig::<2>::new(TC_RA_CH, &[TC_MAP0]));
    const TC_RA: MapReassembler<2, 64> = ok!(MapReassembler::new(TC_RA_CFG));
    assert_eq!(TC_RA.status().fdus_in.get(), 0);

    assert_eq!(
        MapReassemblerConfig::<2>::new(TC_RA_CH, &[])
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidConfig
    );
    assert_eq!(
        MapReassemblerConfig::<2>::new(TC_RA_CH, &[TC_MAP0, TC_MAP0, TC_MAP0])
            .unwrap_err()
            .kind(),
        ErrorKind::CapacityExceeded
    );
    assert_eq!(
        MapReassemblerConfig::<2>::new(TC_RA_CH, &[TC_MAP0, TC_MAP0])
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidConfig
    );

    const USLP_MAP0: ReassemblerMap = ok!(ReassemblerMap::sdu(VcId::<6>::from_const::<1>(), 0, 32));
    const USLP_RA_CFG: MapReassemblerConfig<2> = ok!(MapReassemblerConfig::<2>::new(
        ReassemblerChannel::Uslp,
        &[USLP_MAP0]
    ));
    const USLP_RA: MapReassembler<2, 64> = ok!(MapReassembler::new(USLP_RA_CFG));
    assert_eq!(USLP_RA.status().fdus_in.get(), 0);
    assert_eq!(
        MapReassemblerConfig::<2>::new(ReassemblerChannel::Uslp, &[])
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidConfig
    );
    assert_eq!(
        MapReassemblerConfig::<2>::new(
            ReassemblerChannel::Uslp,
            &[USLP_MAP0, USLP_MAP0, USLP_MAP0],
        )
        .unwrap_err()
        .kind(),
        ErrorKind::CapacityExceeded
    );
    assert_eq!(
        MapReassemblerConfig::<2>::new(ReassemblerChannel::Uslp, &[USLP_MAP0, USLP_MAP0])
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidConfig
    );

    const TC_PHYS: TcPhysicalChannelConfig = ok!(TcPhysicalChannelConfig::new(256, true));
    const TC_SEG_PARAMS: SegmenterChannel =
        SegmenterChannel::Tc(TcSegmenterParams::with_segment_header(TC_PHYS));
    const TC_ENTRY: MapEntry = MapEntry::tc(MapId::<6>::from_const::<0>(), SegmenterService::Sdu);
    const TC_SEG_CFG: MapSegmenterConfig<2> = ok!(MapSegmenterConfig::<2>::new(
        VcId::<6>::from_const::<1>(),
        TC_SEG_PARAMS,
        32,
        &[TC_ENTRY],
    ));
    const TC_SEG: MapSegmenter<2, 64> = ok!(MapSegmenter::<2, 64>::new(TC_SEG_CFG));
    const _TC_SEG_HEAD: MapSegmenterHead<2> = ok!(MapSegmenter::<2, 64>::new_head(TC_SEG_CFG));
    assert_eq!(TC_SEG.config().max_fdu_len(), 32);

    const TC_NO_SEG: SegmenterChannel =
        SegmenterChannel::Tc(TcSegmenterParams::without_segment_header(TC_PHYS, true));
    assert!(MapSegmenterConfig::<2>::new(VcId::<6>::from_const::<1>(), TC_NO_SEG, 32, &[]).is_ok());
    assert!(
        MapSegmenterConfig::<2>::new(VcId::<6>::from_const::<1>(), TC_NO_SEG, 32, &[TC_ENTRY])
            .is_err()
    );
    assert!(
        MapSegmenterConfig::<2>::new(VcId::<6>::from_const::<1>(), TC_SEG_PARAMS, 1, &[TC_ENTRY])
            .is_err()
    );
    assert!(
        MapSegmenterConfig::<2>::new(VcId::<6>::from_const::<1>(), TC_SEG_PARAMS, 32, &[]).is_err()
    );
    assert!(
        MapSegmenterConfig::<2>::new(
            VcId::<6>::from_const::<1>(),
            TC_SEG_PARAMS,
            32,
            &[TC_ENTRY, TC_ENTRY, TC_ENTRY]
        )
        .is_err()
    );
    assert!(
        MapSegmenterConfig::<2>::new(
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
    const USLP_SEG_PARAMS: SegmenterChannel =
        SegmenterChannel::Uslp(ok!(UslpSegmenterParams::new(USLP_VC_VAR.params())));
    const USLP_ENTRY: MapEntry = MapEntry::uslp(
        MapId::<4>::from_const::<0>(),
        SegmenterService::Sdu,
        Upid::Packets,
    );
    const USLP_SEG_CFG: MapSegmenterConfig<2> = ok!(MapSegmenterConfig::<2>::new(
        VcId::<6>::from_const::<1>(),
        USLP_SEG_PARAMS,
        32,
        &[USLP_ENTRY],
    ));
    const USLP_SEG: MapSegmenter<2, 64> = ok!(MapSegmenter::<2, 64>::new(USLP_SEG_CFG));
    const _USLP_SEG_HEAD: MapSegmenterHead<2> = ok!(MapSegmenter::<2, 64>::new_head(USLP_SEG_CFG));
    assert_eq!(USLP_SEG.config().max_fdu_len(), 32);
    assert!(
        MapSegmenterConfig::<2>::new(
            VcId::<6>::from_const::<1>(),
            USLP_SEG_PARAMS,
            1,
            &[USLP_ENTRY]
        )
        .is_err()
    );
    assert!(
        MapSegmenterConfig::<2>::new(VcId::<6>::from_const::<1>(), USLP_SEG_PARAMS, 32, &[])
            .is_err()
    );
    assert!(
        MapSegmenterConfig::<2>::new(
            VcId::<6>::from_const::<1>(),
            USLP_SEG_PARAMS,
            32,
            &[USLP_ENTRY, USLP_ENTRY, USLP_ENTRY]
        )
        .is_err()
    );
    assert!(
        MapSegmenterConfig::<2>::new(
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
    const RX_TM_CFG: FrameReceiverConfig<2> = ok!(ok!(FrameReceiverConfig::<2>::new(
        ReceiverChannel::Tm(RxTmChannel::new(
            TM_PHYS,
            DeliveryService::None,
            DeliveryService::None,
        )),
        &[VcEntry::tm(
            VcId::<3>::from_const::<0>(),
            RxTmVc::new(TM_VC_CFG, true)
        )],
    ))
    .with_raw_frames(false));
    const RX_TM: FrameReceiver<2> = FrameReceiver::new(RX_TM_CFG);
    assert_eq!(RX_TM.status().frames_in.get(), 0);
    assert!(RX_TM_CFG.with_raw_frames(true).is_err());

    const AOS_PHYS: AosPhysicalChannelConfig = ok!(AosPhysicalChannelConfig::new(
        32,
        false,
        0,
        true,
        AosEdition::Issue5
    ));
    const RX_AOS_CFG: FrameReceiverConfig<2> = ok!(ok!(FrameReceiverConfig::<2>::new(
        ReceiverChannel::Aos(RxAosChannel::new(AOS_PHYS)),
        &[VcEntry::aos(
            VcId::<6>::from_const::<1>(),
            RxAosVc::new(RxAosContent::Packets, false),
        )],
    ))
    .with_raw_frames(false));
    const RX_AOS: FrameReceiver<2> = FrameReceiver::new(RX_AOS_CFG);
    assert_eq!(RX_AOS.status().frames_in.get(), 0);
    assert!(RX_AOS_CFG.with_raw_frames(true).is_err());

    const TC_PHYS: TcPhysicalChannelConfig = ok!(TcPhysicalChannelConfig::new(64, true));
    const RX_TC_CFG: FrameReceiverConfig<2> = ok!(ok!(FrameReceiverConfig::<2>::new(
        ReceiverChannel::Tc(RxTcChannel::new(TC_PHYS)),
        &[VcEntry::tc(VcId::<6>::from_const::<1>(), RxTcVc::SERVED)],
    ))
    .with_raw_frames(false));
    const RX_TC: FrameReceiver<2> = FrameReceiver::new(RX_TC_CFG);
    assert_eq!(RX_TC.status().frames_in.get(), 0);
    assert!(RX_TC_CFG.with_raw_frames(true).is_err());

    const USLP_PHYS: UslpPhysicalChannelConfig = ok!(UslpPhysicalChannelConfig::new(
        TransferFrameType::Fixed,
        32,
        0,
        true,
    ));
    const MAPS: MapSet = MapSet::new(&[MapId::<4>::from_const::<0>()]);
    assert!(MAPS.contains(MapId::<4>::from_const::<0>()));
    const RX_USLP_CFG: FrameReceiverConfig<2> = ok!(ok!(FrameReceiverConfig::<2>::new(
        ReceiverChannel::Uslp(ok!(RxUslpChannel::new(USLP_PHYS, DeliveryService::None))),
        &[VcEntry::uslp(
            VcId::<6>::from_const::<1>(),
            RxUslpVc::new(
                MAPS,
                aldis_link::receiver::CopInEffect::Disabled,
                aldis_link::receiver::VcService::Served,
            ),
        )],
    ))
    .with_raw_frames(false));
    const RX_USLP: FrameReceiver<2> = FrameReceiver::new(RX_USLP_CFG);
    assert_eq!(RX_USLP.status().frames_in.get(), 0);
    assert!(RX_USLP_CFG.with_raw_frames(true).is_err());

    const _FSH: Fsh = ok!(Fsh::new(&[1, 2, 3]));
    assert!(Fsh::new(&[]).is_err());
    const MUX_TM_CFG: ChannelMuxConfig<2> = ok!(ChannelMuxConfig::<2>::new(
        MuxChannel::Tm(MuxTmChannel::new(
            TM_PHYS,
            SpacecraftId::<10>::from_const::<1>(),
            VcId::<3>::from_const::<0>(),
        )),
        MuxPolicy::RoundRobin,
        &[VcConfig::new(MuxVcParams::Tm(MuxTmVc::new(TM_VC_CFG)))],
    ));
    const MUX_TM: ChannelMux<2, 64> = ok!(ChannelMux::<2, 64>::new(MUX_TM_CFG));
    const _MUX_TM_HEAD: ChannelMuxHead<2> = ok!(ChannelMux::<2, 64>::new_head(MUX_TM_CFG));
    assert_eq!(MUX_TM.status().frames_out.get(), 0);
    assert!(MUX_TM_CFG.with_insert_zone_fill(0).is_err());

    const AOS_VC_CFG: AosVirtualChannelConfig = ok!(AosVirtualChannelConfig::new(
        SpacecraftId::<10>::from_const::<1>(),
        VcId::<6>::from_const::<1>(),
        AosContent::VcaSdu,
    ));
    const MUX_AOS_CFG: ChannelMuxConfig<2> = ok!(ChannelMuxConfig::<2>::new(
        MuxChannel::Aos(ok!(MuxAosChannel::new(
            AOS_PHYS,
            SpacecraftId::<10>::from_const::<1>(),
            false,
        ))),
        MuxPolicy::RoundRobin,
        &[VcConfig::new(MuxVcParams::Aos(MuxAosVc::new(AOS_VC_CFG)))],
    ));
    const MUX_AOS: ChannelMux<2, 64> = ok!(ChannelMux::<2, 64>::new(MUX_AOS_CFG));
    const _MUX_AOS_HEAD: ChannelMuxHead<2> = ok!(ChannelMux::<2, 64>::new_head(MUX_AOS_CFG));
    assert_eq!(MUX_AOS.status().frames_out.get(), 0);
    assert!(MUX_AOS_CFG.with_insert_zone_fill(0).is_err());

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
    const MUX_USLP_CFG: ChannelMuxConfig<2> = ok!(ChannelMuxConfig::<2>::new(
        MuxChannel::Uslp(ok!(MuxUslpChannel::new(
            USLP_PHYS,
            SpacecraftId::<16>::from_const::<1>(),
            SourceOrDestination::Source,
            ok!(VcfCountLen::new(0)),
            None,
        ))),
        MuxPolicy::RoundRobin,
        &[VcConfig::new(MuxVcParams::Uslp(ok!(MuxUslpVc::new(
            USLP_VC_FIXED,
            MapId::<4>::from_const::<0>(),
            Qos::SequenceControlled,
            false,
        ))))],
    ));
    const MUX_USLP: ChannelMux<2, 64> = ok!(ChannelMux::<2, 64>::new(MUX_USLP_CFG));
    const _MUX_USLP_HEAD: ChannelMuxHead<2> = ok!(ChannelMux::<2, 64>::new_head(MUX_USLP_CFG));
    assert_eq!(MUX_USLP.status().frames_out.get(), 0);
    assert!(MUX_USLP_CFG.with_insert_zone_fill(0).is_err());
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    reason = "runtime happy-path and error-path coverage for const constructors"
)]
fn runtime_const_constructors_cover_happy_and_error_paths() {
    // req: RS-012
    let pvns = ValidPvns::new(
        aldis_link::common::SpacePackets::Allow,
        aldis_link::common::EncapsulationPackets::Allow,
    )
    .unwrap();
    let uslp_p = UslpParams::new(
        Upid::Packets,
        MapId::<4>::from_const::<0>(),
        Qos::SequenceControlled,
    )
    .unwrap();

    // PacketGeneratorConfig::new & with_idle (TM, AOS, USLP)
    let pg_tm = PacketGeneratorConfig::new(
        PacketChannel::Tm {
            vc: VcId::<3>::from_const::<0>(),
        },
        16,
        pvns,
        32,
    )
    .unwrap()
    .with_idle(IdlePolicy::Oid, IdlePacketKind::SpacePacket, 0xAA)
    .unwrap();
    assert_eq!(pg_tm.idle_pattern(), 0xAA);
    assert!(
        PacketGeneratorConfig::new(
            PacketChannel::Tm {
                vc: VcId::<3>::from_const::<0>(),
            },
            16,
            pvns,
            0
        )
        .is_err()
    );

    let pg_aos = PacketGeneratorConfig::new(
        PacketChannel::Aos {
            vc: VcId::<6>::from_const::<1>(),
            params: AosParams {
                edition: AosEdition::Issue5,
            },
        },
        16,
        pvns,
        32,
    )
    .unwrap()
    .with_idle(IdlePolicy::Oid, IdlePacketKind::SpacePacket, 0xBB)
    .unwrap();
    assert_eq!(pg_aos.idle_pattern(), 0xBB);

    let pg_uslp = PacketGeneratorConfig::new(
        PacketChannel::Uslp {
            vc: VcId::<6>::from_const::<1>(),
            params: uslp_p,
        },
        16,
        pvns,
        32,
    )
    .unwrap()
    .with_idle(IdlePolicy::Oid, IdlePacketKind::Encapsulation, 0xCC)
    .unwrap();
    assert_eq!(pg_uslp.idle_pattern(), 0xCC);

    // MapSegmenter::new & new_head (TC & USLP)
    let tc_phys = TcPhysicalChannelConfig::new(256, true).unwrap();
    let tc_seg_cfg = MapSegmenterConfig::<2>::new(
        VcId::<6>::from_const::<1>(),
        SegmenterChannel::Tc(TcSegmenterParams::with_segment_header(tc_phys)),
        32,
        &[MapEntry::tc(
            MapId::<6>::from_const::<0>(),
            SegmenterService::Sdu,
        )],
    )
    .unwrap();
    assert!(MapSegmenter::<2, 64>::new(tc_seg_cfg).is_ok());
    assert!(MapSegmenter::<2, 64>::new_head(tc_seg_cfg).is_ok());
    let tc_seg_big = MapSegmenterConfig::<2>::new(
        VcId::<6>::from_const::<1>(),
        SegmenterChannel::Tc(TcSegmenterParams::with_segment_header(tc_phys)),
        128,
        &[MapEntry::tc(
            MapId::<6>::from_const::<0>(),
            SegmenterService::Sdu,
        )],
    )
    .unwrap();
    assert!(MapSegmenter::<2, 64>::new(tc_seg_big).is_err());
    assert!(MapSegmenter::<2, 64>::new_head(tc_seg_big).is_err());

    let uslp_vc_var = UslpVcConfig::new(
        SpacecraftId::<16>::from_const::<1>(),
        VcId::<6>::from_const::<1>(),
        VcParams {
            frame_type: TransferFrameType::Variable,
            vcf_count_len_sequence: VcfCountLen::new(1).unwrap(),
            vcf_count_len_expedited: VcfCountLen::new(0).unwrap(),
            ocf: OcfUse::Absent,
            security: SecurityScope::Vc(SecurityLayout::NONE),
            truncated_frame_len: None,
        },
    )
    .unwrap();
    let uslp_seg_params =
        SegmenterChannel::Uslp(UslpSegmenterParams::new(uslp_vc_var.params()).unwrap());
    let uslp_seg_cfg = MapSegmenterConfig::<2>::new(
        VcId::<6>::from_const::<1>(),
        uslp_seg_params,
        32,
        &[MapEntry::uslp(
            MapId::<4>::from_const::<0>(),
            SegmenterService::Sdu,
            Upid::Packets,
        )],
    )
    .unwrap();
    assert!(MapSegmenter::<2, 64>::new(uslp_seg_cfg).is_ok());
    assert!(MapSegmenter::<2, 64>::new_head(uslp_seg_cfg).is_ok());
    let uslp_seg_big = MapSegmenterConfig::<2>::new(
        VcId::<6>::from_const::<1>(),
        uslp_seg_params,
        128,
        &[MapEntry::uslp(
            MapId::<4>::from_const::<0>(),
            SegmenterService::Sdu,
            Upid::Packets,
        )],
    )
    .unwrap();
    assert!(MapSegmenter::<2, 64>::new(uslp_seg_big).is_err());
    assert!(MapSegmenter::<2, 64>::new_head(uslp_seg_big).is_err());
    assert!(
        MapSegmenterConfig::<2>::new(
            VcId::<6>::from_const::<1>(),
            uslp_seg_params,
            32,
            &[MapEntry::uslp(
                MapId::<4>::from_const::<0>(),
                SegmenterService::Sdu,
                Upid::OnlyIdleData,
            )],
        )
        .is_err()
    );

    // FrameReceiverConfig::new & with_raw_frames (TM, AOS, TC, USLP)
    let tm_channel_phys = TmPhysicalChannelConfig::new(32, true).unwrap();
    let tm_vc0 = TmVirtualChannelConfig::new(VcId::<3>::from_const::<0>(), TmContent::Packets);
    let tm_e0 = VcEntry::tm(VcId::<3>::from_const::<0>(), RxTmVc::new(tm_vc0, true));
    let rx_tm_ch = ReceiverChannel::Tm(RxTmChannel::new(
        tm_channel_phys,
        DeliveryService::None,
        DeliveryService::None,
    ));
    let rx_tm = FrameReceiverConfig::<2>::new(rx_tm_ch, &[tm_e0])
        .unwrap()
        .with_raw_frames(false)
        .unwrap();
    let rx_tm_guarded = aldis_core::integrity::GuardedState::new(FrameReceiver::new(rx_tm));
    assert!(rx_tm_guarded.verify().is_ok());
    let rx_bad = aldis_core::integrity::StateDigest::from_u32(rx_tm_guarded.digest().to_u32() ^ 1);
    let rx_corrupted = aldis_core::integrity::GuardedState::from_parts(
        rx_tm_guarded.into_inner().unwrap(),
        rx_bad,
    );
    assert_eq!(
        rx_corrupted.verify().unwrap_err().kind(),
        ErrorKind::InternalError
    );
    assert!(rx_tm.with_raw_frames(true).is_err());
    assert!(FrameReceiverConfig::<2>::new(rx_tm_ch, &[tm_e0, tm_e0, tm_e0]).is_err());
    assert!(FrameReceiverConfig::<2>::new(rx_tm_ch, &[tm_e0, tm_e0]).is_err());
    assert!(
        FrameReceiverConfig::<2>::new(
            rx_tm_ch,
            &[VcEntry::tm(
                VcId::<3>::from_const::<1>(),
                RxTmVc::new(tm_vc0, true),
            )],
        )
        .is_err()
    );

    let aos_phys_iz =
        AosPhysicalChannelConfig::new(32, false, 4, true, AosEdition::Issue5).unwrap();
    let aos_e1 = VcEntry::aos(
        VcId::<6>::from_const::<1>(),
        RxAosVc::new(RxAosContent::Packets, true),
    );
    let rx_aos_ch = ReceiverChannel::Aos(RxAosChannel::new(aos_phys_iz));
    assert!(
        FrameReceiverConfig::<2>::new(rx_aos_ch, &[aos_e1])
            .unwrap()
            .with_raw_frames(true)
            .is_ok()
    );
    assert!(FrameReceiverConfig::<2>::new(rx_aos_ch, &[aos_e1, aos_e1, aos_e1]).is_err());
    assert!(FrameReceiverConfig::<2>::new(rx_aos_ch, &[aos_e1, aos_e1]).is_err());

    let tc_entry1 = VcEntry::tc(VcId::<6>::from_const::<1>(), RxTcVc::SERVED);
    let rx_tc_ch = ReceiverChannel::Tc(RxTcChannel::new(tc_phys));
    assert!(
        FrameReceiverConfig::<2>::new(rx_tc_ch, &[tc_entry1])
            .unwrap()
            .with_raw_frames(false)
            .is_ok()
    );
    assert!(FrameReceiverConfig::<2>::new(rx_tc_ch, &[tc_entry1, tc_entry1, tc_entry1]).is_err());
    assert!(FrameReceiverConfig::<2>::new(rx_tc_ch, &[tc_entry1, tc_entry1]).is_err());

    let uslp_phys_iz =
        UslpPhysicalChannelConfig::new(TransferFrameType::Fixed, 32, 4, true).unwrap();
    let maps = MapSet::new(&[MapId::<4>::from_const::<0>()]);
    let uslp_seg_entry1 = VcEntry::uslp(
        VcId::<6>::from_const::<1>(),
        RxUslpVc::new(
            maps,
            aldis_link::receiver::CopInEffect::Disabled,
            aldis_link::receiver::VcService::Served,
        ),
    );
    let rx_uslp_ch =
        ReceiverChannel::Uslp(RxUslpChannel::new(uslp_phys_iz, DeliveryService::None).unwrap());
    assert!(
        FrameReceiverConfig::<2>::new(rx_uslp_ch, &[uslp_seg_entry1])
            .unwrap()
            .with_raw_frames(true)
            .is_ok()
    );
    assert!(
        FrameReceiverConfig::<2>::new(
            rx_uslp_ch,
            &[uslp_seg_entry1, uslp_seg_entry1, uslp_seg_entry1]
        )
        .is_err()
    );
    assert!(
        FrameReceiverConfig::<2>::new(rx_uslp_ch, &[uslp_seg_entry1, uslp_seg_entry1]).is_err()
    );

    // ChannelMuxConfig::new & ChannelMux::new / new_head (TM, AOS, USLP)
    let tm_vc1 = TmVirtualChannelConfig::new(VcId::<3>::from_const::<1>(), TmContent::VcaSdu);
    let mux_tm_ch = MuxChannel::Tm(MuxTmChannel::new(
        tm_channel_phys,
        SpacecraftId::<10>::from_const::<1>(),
        VcId::<3>::from_const::<0>(),
    ));
    let mux_tm_cfg = ChannelMuxConfig::<2>::new(
        mux_tm_ch,
        MuxPolicy::RoundRobin,
        &[
            VcConfig::new(MuxVcParams::Tm(MuxTmVc::new(tm_vc1))),
            VcConfig::new(MuxVcParams::Tm(MuxTmVc::new(tm_vc0))),
        ],
    )
    .unwrap();
    assert!(ChannelMux::<2, 64>::new(mux_tm_cfg).is_ok());
    assert!(ChannelMux::<2, 64>::new_head(mux_tm_cfg).is_ok());
    let tm_big_phys = TmPhysicalChannelConfig::new(128, true).unwrap();
    let mux_tm_big_cfg = ChannelMuxConfig::<2>::new(
        MuxChannel::Tm(MuxTmChannel::new(
            tm_big_phys,
            SpacecraftId::<10>::from_const::<1>(),
            VcId::<3>::from_const::<0>(),
        )),
        MuxPolicy::RoundRobin,
        &[VcConfig::new(MuxVcParams::Tm(MuxTmVc::new(tm_vc0)))],
    )
    .unwrap();
    assert!(ChannelMux::<2, 64>::new(mux_tm_big_cfg).is_err());
    assert!(ChannelMux::<2, 64>::new_head(mux_tm_big_cfg).is_err());
    assert!(
        ChannelMuxConfig::<2>::new(
            mux_tm_ch,
            MuxPolicy::FixedPriority,
            &[
                VcConfig::new(MuxVcParams::Tm(MuxTmVc::new(tm_vc0))),
                VcConfig::new(MuxVcParams::Tm(MuxTmVc::new(tm_vc1))),
            ],
        )
        .is_err()
    );
    assert!(
        ChannelMuxConfig::<2>::new(
            mux_tm_ch,
            MuxPolicy::FixedPriority,
            &[
                VcConfig::new(MuxVcParams::Tm(MuxTmVc::new(tm_vc0))).with_priority(1),
                VcConfig::new(MuxVcParams::Tm(MuxTmVc::new(tm_vc1))).with_priority(2),
            ],
        )
        .is_ok()
    );
    assert!(
        ChannelMuxConfig::<2>::new(
            mux_tm_ch,
            MuxPolicy::RoundRobin,
            &[
                VcConfig::new(MuxVcParams::Tm(MuxTmVc::new(tm_vc0))),
                VcConfig::new(MuxVcParams::Tm(MuxTmVc::new(tm_vc1))),
                VcConfig::new(MuxVcParams::Tm(MuxTmVc::new(tm_vc0))),
            ],
        )
        .is_err()
    );
    assert!(
        ChannelMuxConfig::<2>::new(
            mux_tm_ch,
            MuxPolicy::RoundRobin,
            &[
                VcConfig::new(MuxVcParams::Tm(MuxTmVc::new(tm_vc0))),
                VcConfig::new(MuxVcParams::Tm(MuxTmVc::new(tm_vc0))),
            ],
        )
        .is_err()
    );

    let aos_vc1 = AosVirtualChannelConfig::new(
        SpacecraftId::<10>::from_const::<1>(),
        VcId::<6>::from_const::<1>(),
        AosContent::VcaSdu,
    )
    .unwrap();
    let aos_vc2 = AosVirtualChannelConfig::new(
        SpacecraftId::<10>::from_const::<1>(),
        VcId::<6>::from_const::<2>(),
        AosContent::VcaSdu,
    )
    .unwrap();
    let mux_aos_ch = MuxChannel::Aos(
        MuxAosChannel::new(aos_phys_iz, SpacecraftId::<10>::from_const::<1>(), false).unwrap(),
    );
    let mux_aos_cfg = ChannelMuxConfig::<2>::new(
        mux_aos_ch,
        MuxPolicy::RoundRobin,
        &[
            VcConfig::new(MuxVcParams::Aos(MuxAosVc::new(aos_vc2))),
            VcConfig::new(MuxVcParams::Aos(MuxAosVc::new(aos_vc1))),
        ],
    )
    .unwrap()
    .with_insert_zone_fill(0x55)
    .unwrap();
    assert!(ChannelMux::<2, 64>::new(mux_aos_cfg).is_ok());
    assert!(ChannelMux::<2, 64>::new_head(mux_aos_cfg).is_ok());
    let aos_big_phys =
        AosPhysicalChannelConfig::new(128, false, 0, true, AosEdition::Issue5).unwrap();
    let mux_aos_big_cfg = ChannelMuxConfig::<2>::new(
        MuxChannel::Aos(
            MuxAosChannel::new(aos_big_phys, SpacecraftId::<10>::from_const::<1>(), false).unwrap(),
        ),
        MuxPolicy::RoundRobin,
        &[VcConfig::new(MuxVcParams::Aos(MuxAosVc::new(aos_vc1)))],
    )
    .unwrap();
    assert!(ChannelMux::<2, 64>::new(mux_aos_big_cfg).is_err());
    assert!(ChannelMux::<2, 64>::new_head(mux_aos_big_cfg).is_err());

    let uslp_vc1 = UslpVcConfig::new(
        SpacecraftId::<16>::from_const::<1>(),
        VcId::<6>::from_const::<1>(),
        VcParams {
            frame_type: TransferFrameType::Fixed,
            vcf_count_len_sequence: VcfCountLen::new(1).unwrap(),
            vcf_count_len_expedited: VcfCountLen::new(0).unwrap(),
            ocf: OcfUse::Absent,
            security: SecurityScope::Vc(SecurityLayout::NONE),
            truncated_frame_len: None,
        },
    )
    .unwrap();
    let uslp_vc2 = UslpVcConfig::new(
        SpacecraftId::<16>::from_const::<1>(),
        VcId::<6>::from_const::<2>(),
        VcParams {
            frame_type: TransferFrameType::Fixed,
            vcf_count_len_sequence: VcfCountLen::new(1).unwrap(),
            vcf_count_len_expedited: VcfCountLen::new(0).unwrap(),
            ocf: OcfUse::Absent,
            security: SecurityScope::Vc(SecurityLayout::NONE),
            truncated_frame_len: None,
        },
    )
    .unwrap();
    let mux_uslp_ch = MuxChannel::Uslp(
        MuxUslpChannel::new(
            uslp_phys_iz,
            SpacecraftId::<16>::from_const::<1>(),
            SourceOrDestination::Source,
            VcfCountLen::new(0).unwrap(),
            None,
        )
        .unwrap(),
    );
    let mux_uslp_cfg = ChannelMuxConfig::<2>::new(
        mux_uslp_ch,
        MuxPolicy::RoundRobin,
        &[
            VcConfig::new(MuxVcParams::Uslp(
                MuxUslpVc::new(
                    uslp_vc2,
                    MapId::<4>::from_const::<0>(),
                    Qos::SequenceControlled,
                    false,
                )
                .unwrap(),
            )),
            VcConfig::new(MuxVcParams::Uslp(
                MuxUslpVc::new(
                    uslp_vc1,
                    MapId::<4>::from_const::<0>(),
                    Qos::SequenceControlled,
                    false,
                )
                .unwrap(),
            )),
        ],
    )
    .unwrap()
    .with_insert_zone_fill(0xAA)
    .unwrap();
    assert!(ChannelMux::<2, 64>::new(mux_uslp_cfg).is_ok());
    assert!(ChannelMux::<2, 64>::new_head(mux_uslp_cfg).is_ok());
    let uslp_big_phys =
        UslpPhysicalChannelConfig::new(TransferFrameType::Fixed, 128, 0, true).unwrap();
    let mux_uslp_big_cfg = ChannelMuxConfig::<2>::new(
        MuxChannel::Uslp(
            MuxUslpChannel::new(
                uslp_big_phys,
                SpacecraftId::<16>::from_const::<1>(),
                SourceOrDestination::Source,
                VcfCountLen::new(0).unwrap(),
                None,
            )
            .unwrap(),
        ),
        MuxPolicy::RoundRobin,
        &[VcConfig::new(MuxVcParams::Uslp(
            MuxUslpVc::new(
                uslp_vc1,
                MapId::<4>::from_const::<0>(),
                Qos::SequenceControlled,
                false,
            )
            .unwrap(),
        ))],
    )
    .unwrap();
    assert!(ChannelMux::<2, 64>::new(mux_uslp_big_cfg).is_err());
    assert!(ChannelMux::<2, 64>::new_head(mux_uslp_big_cfg).is_err());
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    reason = "runtime branch coverage for reassembler, segmenter, receiver, and mux const constructors"
)]
fn runtime_const_constructors_cover_remaining_branches() {
    // req: RS-012
    // MapReassemblerConfig::new (TC & USLP) with 2 distinct maps at runtime
    let tc_m0 = ReassemblerMap::sdu(VcId::<6>::from_const::<1>(), 0, 32).unwrap();
    let tc_m1 = ReassemblerMap::sdu(VcId::<6>::from_const::<1>(), 1, 32).unwrap();
    let tc_ra_ch = ReassemblerChannel::Tc(TcReassemblerParams::with_segment_header());
    assert!(MapReassemblerConfig::<2>::new(tc_ra_ch, &[tc_m0, tc_m1]).is_ok());
    let tc_m_other_vc = ReassemblerMap::sdu(VcId::<6>::from_const::<2>(), 0, 32).unwrap();
    assert!(MapReassemblerConfig::<2>::new(tc_ra_ch, &[tc_m0, tc_m_other_vc]).is_ok());
    let uslp_m0 = ReassemblerMap::sdu(VcId::<6>::from_const::<1>(), 0, 32).unwrap();
    let uslp_m1 = ReassemblerMap::sdu(VcId::<6>::from_const::<1>(), 1, 32).unwrap();
    let uslp_m_other_vc = ReassemblerMap::sdu(VcId::<6>::from_const::<2>(), 0, 32).unwrap();
    assert!(MapReassemblerConfig::<2>::new(ReassemblerChannel::Uslp, &[uslp_m0, uslp_m1]).is_ok());
    assert!(
        MapReassemblerConfig::<2>::new(ReassemblerChannel::Uslp, &[uslp_m0, uslp_m_other_vc])
            .is_ok()
    );

    // MapSegmenterConfig::new (TC & USLP) with 2 distinct maps + check_map_common error
    let tc_phys = TcPhysicalChannelConfig::new(256, true).unwrap();
    let tc_seg_p = SegmenterChannel::Tc(TcSegmenterParams::with_segment_header(tc_phys));
    let tc_seg_entry0 = MapEntry::tc(MapId::<6>::from_const::<0>(), SegmenterService::Sdu);
    let tc_seg_entry1 = MapEntry::tc(MapId::<6>::from_const::<1>(), SegmenterService::Sdu);
    let tc_stream = MapEntry::tc(
        MapId::<6>::from_const::<2>(),
        SegmenterService::OctetStream {
            release_deadline: aldis_core::time::Duration::ZERO,
        },
    );
    assert!(
        MapSegmenterConfig::<2>::new(
            VcId::<6>::from_const::<1>(),
            tc_seg_p,
            32,
            &[tc_seg_entry0, tc_seg_entry1],
        )
        .is_ok()
    );
    assert!(
        MapSegmenterConfig::<2>::new(VcId::<6>::from_const::<1>(), tc_seg_p, 32, &[tc_stream])
            .is_err()
    );
    assert!(
        MapSegmenterConfig::<2>::new(
            VcId::<6>::from_const::<1>(),
            tc_seg_p,
            2048,
            &[tc_seg_entry0],
        )
        .is_err()
    );
    let tc_cfg_ok =
        MapSegmenterConfig::<2>::new(VcId::<6>::from_const::<1>(), tc_seg_p, 32, &[tc_seg_entry0])
            .unwrap();
    assert!(MapSegmenter::<2, 64>::new_head(tc_cfg_ok).is_ok());

    let uslp_vc_var = UslpVcConfig::new(
        SpacecraftId::<16>::from_const::<1>(),
        VcId::<6>::from_const::<1>(),
        VcParams {
            frame_type: TransferFrameType::Variable,
            vcf_count_len_sequence: VcfCountLen::new(1).unwrap(),
            vcf_count_len_expedited: VcfCountLen::new(0).unwrap(),
            ocf: OcfUse::Absent,
            security: SecurityScope::Vc(SecurityLayout::NONE),
            truncated_frame_len: None,
        },
    )
    .unwrap();
    let uslp_seg_p =
        SegmenterChannel::Uslp(UslpSegmenterParams::new(uslp_vc_var.params()).unwrap());
    let uslp_seg_entry0 = MapEntry::uslp(
        MapId::<4>::from_const::<0>(),
        SegmenterService::Sdu,
        Upid::Packets,
    );
    let uslp_seg_entry1 = MapEntry::uslp(
        MapId::<4>::from_const::<1>(),
        SegmenterService::Sdu,
        Upid::Packets,
    );
    assert!(
        MapSegmenterConfig::<2>::new(
            VcId::<6>::from_const::<1>(),
            uslp_seg_p,
            32,
            &[uslp_seg_entry0, uslp_seg_entry1],
        )
        .is_ok()
    );
    assert!(
        MapSegmenterConfig::<2>::new(
            VcId::<6>::from_const::<1>(),
            uslp_seg_p,
            32,
            &[MapEntry::uslp(
                MapId::<4>::from_const::<0>(),
                SegmenterService::OctetStream {
                    release_deadline: aldis_core::time::Duration::ZERO,
                },
                Upid::Packets,
            )
            .with_blocking()],
        )
        .is_err()
    );
    assert!(
        MapSegmenterConfig::<2>::new(
            VcId::<6>::from_const::<1>(),
            uslp_seg_p,
            70_000,
            &[uslp_seg_entry0],
        )
        .is_err()
    );

    // FrameReceiverConfig::new with 2 distinct VCs + fits() == false + with_raw_frames
    let tm_small = TmPhysicalChannelConfig::new(10, true).unwrap();
    let tm_vc0_ocf =
        TmVirtualChannelConfig::new(VcId::<3>::from_const::<0>(), TmContent::Packets).with_ocf();
    let tm_vc0_with_fsh =
        TmVirtualChannelConfig::new(VcId::<3>::from_const::<0>(), TmContent::Packets)
            .with_fsh(Fsh::new(&[1, 2]).unwrap().fsh_len().unwrap());
    let tm_vc1 = TmVirtualChannelConfig::new(VcId::<3>::from_const::<1>(), TmContent::Packets);
    let tm_ch_small = ReceiverChannel::Tm(RxTmChannel::new(
        tm_small,
        DeliveryService::None,
        DeliveryService::None,
    ));
    assert!(
        FrameReceiverConfig::<2>::new(
            tm_ch_small,
            &[VcEntry::tm(
                VcId::<3>::from_const::<0>(),
                RxTmVc::new(tm_vc0_ocf, true),
            )],
        )
        .is_err()
    );
    let tm_ok_phys = TmPhysicalChannelConfig::new(32, false).unwrap();
    let tm_ch_ok = ReceiverChannel::Tm(RxTmChannel::new(
        tm_ok_phys,
        DeliveryService::None,
        DeliveryService::None,
    ));
    assert!(
        FrameReceiverConfig::<2>::new(
            tm_ch_ok,
            &[
                VcEntry::tm(
                    VcId::<3>::from_const::<0>(),
                    RxTmVc::new(tm_vc0_with_fsh, true),
                ),
                VcEntry::tm(VcId::<3>::from_const::<1>(), RxTmVc::new(tm_vc1, true)),
            ],
        )
        .is_ok()
    );

    let aos_small = AosPhysicalChannelConfig::new(11, true, 0, true, AosEdition::Issue5).unwrap();
    let aos_ch_small = ReceiverChannel::Aos(RxAosChannel::new(aos_small));
    assert!(
        FrameReceiverConfig::<2>::new(
            aos_ch_small,
            &[VcEntry::aos(
                VcId::<6>::from_const::<1>(),
                RxAosVc::new(RxAosContent::Packets, true),
            )],
        )
        .is_err()
    );
    let aos_no_iz = AosPhysicalChannelConfig::new(32, false, 0, false, AosEdition::Issue5).unwrap();
    let aos_ch_no_iz = ReceiverChannel::Aos(RxAosChannel::new(aos_no_iz));
    let aos_rx_cfg = FrameReceiverConfig::<2>::new(
        aos_ch_no_iz,
        &[
            VcEntry::aos(
                VcId::<6>::from_const::<1>(),
                RxAosVc::new(RxAosContent::Packets, false),
            ),
            VcEntry::aos(
                VcId::<6>::from_const::<2>(),
                RxAosVc::new(RxAosContent::Packets, false),
            ),
        ],
    )
    .unwrap();
    assert!(aos_rx_cfg.with_raw_frames(false).is_ok());
    assert!(aos_rx_cfg.with_raw_frames(true).is_err());

    let tc_rx_ch_ok = ReceiverChannel::Tc(RxTcChannel::new(tc_phys));
    assert!(
        FrameReceiverConfig::<2>::new(
            tc_rx_ch_ok,
            &[
                VcEntry::tc(VcId::<6>::from_const::<1>(), RxTcVc::SERVED),
                VcEntry::tc(VcId::<6>::from_const::<2>(), RxTcVc::SERVED),
            ],
        )
        .is_ok()
    );

    let uslp_no_iz =
        UslpPhysicalChannelConfig::new(TransferFrameType::Fixed, 32, 0, false).unwrap();
    let uslp_rx_ch =
        ReceiverChannel::Uslp(RxUslpChannel::new(uslp_no_iz, DeliveryService::None).unwrap());
    let maps = MapSet::new(&[MapId::<4>::from_const::<0>()]);
    let uslp_rx_cfg = FrameReceiverConfig::<2>::new(
        uslp_rx_ch,
        &[
            VcEntry::uslp(
                VcId::<6>::from_const::<1>(),
                RxUslpVc::new(
                    maps,
                    aldis_link::receiver::CopInEffect::Disabled,
                    aldis_link::receiver::VcService::Served,
                ),
            ),
            VcEntry::uslp(
                VcId::<6>::from_const::<2>(),
                RxUslpVc::new(
                    maps,
                    aldis_link::receiver::CopInEffect::Disabled,
                    aldis_link::receiver::VcService::Served,
                ),
            ),
        ],
    )
    .unwrap();
    assert!(uslp_rx_cfg.with_raw_frames(false).is_ok());
    assert!(uslp_rx_cfg.with_raw_frames(true).is_err());

    // ChannelMuxConfig::new & ChannelMux::new (TM, AOS, USLP) error & slot branches
    let fsh = Fsh::new(&[1, 2]).unwrap();
    let tm_vc0_fsh = TmVirtualChannelConfig::new(VcId::<3>::from_const::<0>(), TmContent::Packets)
        .with_fsh(fsh.fsh_len().unwrap())
        .with_ocf();
    let mut mux_tm_ch_ocf = MuxTmChannel::new(
        tm_ok_phys,
        SpacecraftId::<10>::from_const::<1>(),
        VcId::<3>::from_const::<0>(),
    );
    mux_tm_ch_ocf.mc_ocf = Some([0; 4]);
    let mux_tm_ch_ocf = MuxChannel::Tm(mux_tm_ch_ocf);
    assert!(
        ChannelMuxConfig::<2>::new(
            mux_tm_ch_ocf,
            MuxPolicy::RoundRobin,
            &[VcConfig::new(MuxVcParams::Tm(MuxTmVc::new(tm_vc1)))],
        )
        .is_err()
    );
    assert!(
        ChannelMuxConfig::<2>::new(
            mux_tm_ch_ocf,
            MuxPolicy::RoundRobin,
            &[VcConfig::new(MuxVcParams::Tm(MuxTmVc::new(tm_vc0_ocf)))],
        )
        .is_err()
    );
    let mut mux_tm_ch_fsh = MuxTmChannel::new(
        tm_ok_phys,
        SpacecraftId::<10>::from_const::<1>(),
        VcId::<3>::from_const::<0>(),
    );
    mux_tm_ch_fsh.mc_fsh = Some(fsh);
    let mux_tm_ch_fsh = MuxChannel::Tm(mux_tm_ch_fsh);
    assert!(
        ChannelMuxConfig::<2>::new(
            mux_tm_ch_fsh,
            MuxPolicy::RoundRobin,
            &[VcConfig::new(MuxVcParams::Tm(
                MuxTmVc::new(tm_vc0_fsh).with_initial_fsh(fsh).unwrap()
            ))],
        )
        .is_err()
    );
    let mux_tm_ch_small = MuxChannel::Tm(MuxTmChannel::new(
        tm_small,
        SpacecraftId::<10>::from_const::<1>(),
        VcId::<3>::from_const::<0>(),
    ));
    assert!(
        ChannelMuxConfig::<2>::new(
            mux_tm_ch_small,
            MuxPolicy::RoundRobin,
            &[VcConfig::new(MuxVcParams::Tm(MuxTmVc::new(tm_vc0_ocf)))],
        )
        .is_err()
    );
    let mux_tm_ch_ok = MuxChannel::Tm(MuxTmChannel::new(
        tm_ok_phys,
        SpacecraftId::<10>::from_const::<1>(),
        VcId::<3>::from_const::<0>(),
    ));
    let mux_tm_slots_cfg = ChannelMuxConfig::<2>::new(
        mux_tm_ch_ok,
        MuxPolicy::RoundRobin,
        &[VcConfig::new(MuxVcParams::Tm(
            MuxTmVc::new(tm_vc0_fsh).with_initial_fsh(fsh).unwrap(),
        ))],
    )
    .unwrap();
    assert!(ChannelMux::<2, 64>::new(mux_tm_slots_cfg).is_ok());

    let aos_vc1_ocf = AosVirtualChannelConfig::new(
        SpacecraftId::<10>::from_const::<1>(),
        VcId::<6>::from_const::<1>(),
        AosContent::VcaSdu,
    )
    .unwrap()
    .with_ocf();
    let aos_vc_bad_scid = AosVirtualChannelConfig::new(
        SpacecraftId::<10>::from_const::<2>(),
        VcId::<6>::from_const::<2>(),
        AosContent::VcaSdu,
    )
    .unwrap();
    let mux_aos_ch_no_iz = MuxChannel::Aos(
        MuxAosChannel::new(aos_no_iz, SpacecraftId::<10>::from_const::<1>(), false).unwrap(),
    );
    let mux_aos_ocf_cfg = ChannelMuxConfig::<2>::new(
        mux_aos_ch_no_iz,
        MuxPolicy::RoundRobin,
        &[VcConfig::new(MuxVcParams::Aos(MuxAosVc::new(aos_vc1_ocf)))],
    )
    .unwrap();
    assert!(ChannelMux::<2, 64>::new(mux_aos_ocf_cfg).is_ok());
    assert!(mux_aos_ocf_cfg.with_insert_zone_fill(0).is_err());
    assert!(
        ChannelMuxConfig::<2>::new(
            mux_aos_ch_no_iz,
            MuxPolicy::RoundRobin,
            &[
                VcConfig::new(MuxVcParams::Aos(MuxAosVc::new(aos_vc1_ocf))),
                VcConfig::new(MuxVcParams::Aos(MuxAosVc::new(aos_vc1_ocf))),
                VcConfig::new(MuxVcParams::Aos(MuxAosVc::new(aos_vc1_ocf))),
            ],
        )
        .is_err()
    );
    assert!(
        ChannelMuxConfig::<2>::new(
            mux_aos_ch_no_iz,
            MuxPolicy::RoundRobin,
            &[
                VcConfig::new(MuxVcParams::Aos(MuxAosVc::new(aos_vc1_ocf))),
                VcConfig::new(MuxVcParams::Aos(MuxAosVc::new(aos_vc1_ocf))),
            ],
        )
        .is_err()
    );
    assert!(
        ChannelMuxConfig::<2>::new(
            mux_aos_ch_no_iz,
            MuxPolicy::RoundRobin,
            &[VcConfig::new(MuxVcParams::Aos(MuxAosVc::new(
                aos_vc_bad_scid
            )))],
        )
        .is_err()
    );
    let mux_aos_ch_small = MuxChannel::Aos(
        MuxAosChannel::new(aos_small, SpacecraftId::<10>::from_const::<1>(), false).unwrap(),
    );
    assert!(
        ChannelMuxConfig::<2>::new(
            mux_aos_ch_small,
            MuxPolicy::RoundRobin,
            &[VcConfig::new(MuxVcParams::Aos(MuxAosVc::new(aos_vc1_ocf)))],
        )
        .is_err()
    );

    let uslp_vc1 = UslpVcConfig::new(
        SpacecraftId::<16>::from_const::<1>(),
        VcId::<6>::from_const::<1>(),
        VcParams {
            frame_type: TransferFrameType::Fixed,
            vcf_count_len_sequence: VcfCountLen::new(1).unwrap(),
            vcf_count_len_expedited: VcfCountLen::new(0).unwrap(),
            ocf: OcfUse::Required,
            security: SecurityScope::Vc(SecurityLayout::NONE),
            truncated_frame_len: None,
        },
    )
    .unwrap();
    let mux_uslp_ch_no_iz = MuxChannel::Uslp(
        MuxUslpChannel::new(
            uslp_no_iz,
            SpacecraftId::<16>::from_const::<1>(),
            SourceOrDestination::Source,
            VcfCountLen::new(0).unwrap(),
            Some([0; 4]),
        )
        .unwrap(),
    );
    let mux_uslp_vc1 = VcConfig::new(MuxVcParams::Uslp(
        MuxUslpVc::new(
            uslp_vc1,
            MapId::<4>::from_const::<0>(),
            Qos::SequenceControlled,
            false,
        )
        .unwrap(),
    ));
    let mux_uslp_ok =
        ChannelMuxConfig::<2>::new(mux_uslp_ch_no_iz, MuxPolicy::RoundRobin, &[mux_uslp_vc1])
            .unwrap();
    assert!(mux_uslp_ok.with_insert_zone_fill(0).is_err());
    assert!(
        ChannelMuxConfig::<2>::new(
            mux_uslp_ch_no_iz,
            MuxPolicy::RoundRobin,
            &[mux_uslp_vc1, mux_uslp_vc1, mux_uslp_vc1],
        )
        .is_err()
    );
    assert!(
        ChannelMuxConfig::<2>::new(
            mux_uslp_ch_no_iz,
            MuxPolicy::RoundRobin,
            &[mux_uslp_vc1, mux_uslp_vc1],
        )
        .is_err()
    );
    let mux_uslp_ch_no_ocf = MuxChannel::Uslp(
        MuxUslpChannel::new(
            uslp_no_iz,
            SpacecraftId::<16>::from_const::<1>(),
            SourceOrDestination::Source,
            VcfCountLen::new(0).unwrap(),
            None,
        )
        .unwrap(),
    );
    assert!(
        ChannelMuxConfig::<2>::new(mux_uslp_ch_no_ocf, MuxPolicy::RoundRobin, &[mux_uslp_vc1])
            .is_err()
    );

    // FixedPriority duplicate priority on AOS & USLP
    let aos_vc2 = AosVirtualChannelConfig::new(
        SpacecraftId::<10>::from_const::<1>(),
        VcId::<6>::from_const::<2>(),
        AosContent::VcaSdu,
    )
    .unwrap();
    assert!(
        ChannelMuxConfig::<2>::new(
            mux_aos_ch_no_iz,
            MuxPolicy::FixedPriority,
            &[
                VcConfig::new(MuxVcParams::Aos(MuxAosVc::new(aos_vc1_ocf))).with_priority(1),
                VcConfig::new(MuxVcParams::Aos(MuxAosVc::new(aos_vc2))).with_priority(1),
            ],
        )
        .is_err()
    );
    assert!(
        ChannelMuxConfig::<2>::new(
            mux_aos_ch_no_iz,
            MuxPolicy::FixedPriority,
            &[
                VcConfig::new(MuxVcParams::Aos(MuxAosVc::new(aos_vc1_ocf))).with_priority(1),
                VcConfig::new(MuxVcParams::Aos(MuxAosVc::new(aos_vc2))).with_priority(2),
            ],
        )
        .is_ok()
    );
    let mux_uslp_vc2 = VcConfig::new(MuxVcParams::Uslp(
        MuxUslpVc::new(
            UslpVcConfig::new(
                SpacecraftId::<16>::from_const::<1>(),
                VcId::<6>::from_const::<2>(),
                VcParams {
                    frame_type: TransferFrameType::Fixed,
                    vcf_count_len_sequence: VcfCountLen::new(0).unwrap(),
                    vcf_count_len_expedited: VcfCountLen::new(0).unwrap(),
                    ocf: OcfUse::Required,
                    security: SecurityScope::Vc(SecurityLayout::NONE),
                    truncated_frame_len: None,
                },
            )
            .unwrap(),
            MapId::<4>::from_const::<0>(),
            Qos::Expedited,
            false,
        )
        .unwrap(),
    ));
    assert!(
        ChannelMuxConfig::<2>::new(
            mux_uslp_ch_no_iz,
            MuxPolicy::FixedPriority,
            &[mux_uslp_vc1.with_priority(1), mux_uslp_vc2.with_priority(1)],
        )
        .is_err()
    );
    assert!(
        ChannelMuxConfig::<2>::new(
            mux_uslp_ch_no_iz,
            MuxPolicy::FixedPriority,
            &[mux_uslp_vc1.with_priority(1), mux_uslp_vc2.with_priority(2)],
        )
        .is_ok()
    );

    // Small TM channel with MC_OCF (frame_len <= tm_overhead(ch, None))
    let mut mux_tm_ch_small_ocf = MuxTmChannel::new(
        tm_small,
        SpacecraftId::<10>::from_const::<1>(),
        VcId::<3>::from_const::<0>(),
    );
    mux_tm_ch_small_ocf.mc_ocf = Some([0; 4]);
    let tm_vc0_plain =
        TmVirtualChannelConfig::new(VcId::<3>::from_const::<0>(), TmContent::Packets);
    assert!(
        ChannelMuxConfig::<2>::new(
            MuxChannel::Tm(mux_tm_ch_small_ocf),
            MuxPolicy::RoundRobin,
            &[VcConfig::new(MuxVcParams::Tm(MuxTmVc::new(tm_vc0_plain)))],
        )
        .is_err()
    );
    // TM channel with MC_OCF + VC without OCF, and MC_FSH + VC without FSH (happy paths)
    assert!(
        ChannelMuxConfig::<2>::new(
            mux_tm_ch_ocf,
            MuxPolicy::RoundRobin,
            &[VcConfig::new(MuxVcParams::Tm(MuxTmVc::new(tm_vc0_plain)))],
        )
        .is_ok()
    );
    assert!(
        ChannelMuxConfig::<2>::new(
            mux_tm_ch_fsh,
            MuxPolicy::RoundRobin,
            &[VcConfig::new(MuxVcParams::Tm(MuxTmVc::new(tm_vc0_plain)))],
        )
        .is_ok()
    );

    // Small AOS channel with OCF in use: frame_len <= aos_overhead(&ch, None)
    let mux_aos_ch_small_ocf = MuxChannel::Aos(
        MuxAosChannel::new(aos_small, SpacecraftId::<10>::from_const::<1>(), true).unwrap(),
    );
    assert!(
        ChannelMuxConfig::<2>::new(
            mux_aos_ch_small_ocf,
            MuxPolicy::RoundRobin,
            &[VcConfig::new(MuxVcParams::Aos(MuxAosVc::new(aos_vc1_ocf)))],
        )
        .is_err()
    );

    // Small USLP channels hitting mux/uslp.rs:321, 330, 336
    let uslp_tiny = UslpPhysicalChannelConfig::new(TransferFrameType::Fixed, 12, 0, true).unwrap();
    let mux_uslp_ch_tiny_oid = MuxChannel::Uslp(
        MuxUslpChannel::new(
            uslp_tiny,
            SpacecraftId::<16>::from_const::<1>(),
            SourceOrDestination::Source,
            VcfCountLen::new(4).unwrap(),
            Some([0; 4]),
        )
        .unwrap(),
    );
    assert!(
        ChannelMuxConfig::<2>::new(mux_uslp_ch_tiny_oid, MuxPolicy::RoundRobin, &[mux_uslp_vc1],)
            .is_err()
    );
    let mux_uslp_ch_tiny_vc = MuxChannel::Uslp(
        MuxUslpChannel::new(
            uslp_tiny,
            SpacecraftId::<16>::from_const::<1>(),
            SourceOrDestination::Source,
            VcfCountLen::new(0).unwrap(),
            None,
        )
        .unwrap(),
    );
    let uslp_vc_heavy = VcConfig::new(MuxVcParams::Uslp(
        MuxUslpVc::new(
            UslpVcConfig::new(
                SpacecraftId::<16>::from_const::<1>(),
                VcId::<6>::from_const::<1>(),
                VcParams {
                    frame_type: TransferFrameType::Fixed,
                    vcf_count_len_sequence: VcfCountLen::new(7).unwrap(),
                    vcf_count_len_expedited: VcfCountLen::new(0).unwrap(),
                    ocf: OcfUse::Absent,
                    security: SecurityScope::Vc(SecurityLayout::NONE),
                    truncated_frame_len: None,
                },
            )
            .unwrap(),
            MapId::<4>::from_const::<0>(),
            Qos::SequenceControlled,
            false,
        )
        .unwrap(),
    ));
    assert!(
        ChannelMuxConfig::<2>::new(mux_uslp_ch_tiny_vc, MuxPolicy::RoundRobin, &[uslp_vc_heavy],)
            .is_err()
    );
    let uslp_vc_heavy_exp = VcConfig::new(MuxVcParams::Uslp(
        MuxUslpVc::new(
            UslpVcConfig::new(
                SpacecraftId::<16>::from_const::<1>(),
                VcId::<6>::from_const::<1>(),
                VcParams {
                    frame_type: TransferFrameType::Fixed,
                    vcf_count_len_sequence: VcfCountLen::new(0).unwrap(),
                    vcf_count_len_expedited: VcfCountLen::new(7).unwrap(),
                    ocf: OcfUse::Absent,
                    security: SecurityScope::Vc(SecurityLayout::NONE),
                    truncated_frame_len: None,
                },
            )
            .unwrap(),
            MapId::<4>::from_const::<0>(),
            Qos::Expedited,
            false,
        )
        .unwrap(),
    ));
    assert!(
        ChannelMuxConfig::<2>::new(
            mux_uslp_ch_tiny_vc,
            MuxPolicy::RoundRobin,
            &[uslp_vc_heavy_exp],
        )
        .is_err()
    );
    let uslp_vc_light = VcConfig::new(MuxVcParams::Uslp(
        MuxUslpVc::new(
            UslpVcConfig::new(
                SpacecraftId::<16>::from_const::<1>(),
                VcId::<6>::from_const::<1>(),
                VcParams {
                    frame_type: TransferFrameType::Fixed,
                    vcf_count_len_sequence: VcfCountLen::new(0).unwrap(),
                    vcf_count_len_expedited: VcfCountLen::new(0).unwrap(),
                    ocf: OcfUse::Absent,
                    security: SecurityScope::Vc(SecurityLayout::NONE),
                    truncated_frame_len: None,
                },
            )
            .unwrap(),
            MapId::<4>::from_const::<0>(),
            Qos::Expedited,
            false,
        )
        .unwrap(),
    ));
    assert!(
        ChannelMuxConfig::<2>::new(mux_uslp_ch_tiny_vc, MuxPolicy::RoundRobin, &[uslp_vc_light],)
            .is_err()
    );
}
