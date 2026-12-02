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
    const PVNS: ValidPvns = ok!(ValidPvns::new(
        aldis_link::common::SpacePackets::Allow,
        aldis_link::common::EncapsulationPackets::Allow,
    ));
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
    const TC_RA_CFG: MapReassemblerConfig<Tc, 2> = ok!(MapReassemblerConfig::<Tc, 2>::new_const(
        TcReassemblerParams::with_segment_header(),
        &[TC_MAP0],
    ));
    const TC_RA: MapReassembler<Tc, 2, 64> = ok!(MapReassembler::new(TC_RA_CFG));
    assert_eq!(TC_RA.status().fdus_in.get(), 0);

    assert_eq!(
        MapReassemblerConfig::<Tc, 2>::new_const(TcReassemblerParams::with_segment_header(), &[])
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidConfig
    );
    assert_eq!(
        MapReassemblerConfig::<Tc, 2>::new_const(
            TcReassemblerParams::with_segment_header(),
            &[TC_MAP0, TC_MAP0, TC_MAP0],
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
    const USLP_RA_CFG: MapReassemblerConfig<Uslp, 2> =
        ok!(MapReassemblerConfig::<Uslp, 2>::new_const((), &[USLP_MAP0]));
    const USLP_RA: MapReassembler<Uslp, 2, 64> = ok!(MapReassembler::new(USLP_RA_CFG));
    assert_eq!(USLP_RA.status().fdus_in.get(), 0);
    assert_eq!(
        MapReassemblerConfig::<Uslp, 2>::new_const((), &[])
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidConfig
    );
    assert_eq!(
        MapReassemblerConfig::<Uslp, 2>::new_const((), &[USLP_MAP0, USLP_MAP0, USLP_MAP0])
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
    const TC_SEG_CFG: MapSegmenterConfig<Tc, 2> = ok!(MapSegmenterConfig::<Tc, 2>::new_const(
        VcId::<6>::from_const::<1>(),
        TC_SEG_PARAMS,
        32,
        &[TC_ENTRY],
    ));
    const TC_SEG: MapSegmenter<Tc, 2, 64> = ok!(MapSegmenter::<Tc, 2, 64>::new_const(TC_SEG_CFG));
    const _TC_SEG_HEAD: MapSegmenterHead<Tc, 2> =
        ok!(MapSegmenter::<Tc, 2, 64>::new_head_const(TC_SEG_CFG));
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
        MapSegmenterConfig::<Tc, 2>::new_const(
            VcId::<6>::from_const::<1>(),
            TC_SEG_PARAMS,
            32,
            &[TC_ENTRY, TC_ENTRY, TC_ENTRY]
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
    const USLP_SEG_CFG: MapSegmenterConfig<Uslp, 2> =
        ok!(MapSegmenterConfig::<Uslp, 2>::new_const(
            VcId::<6>::from_const::<1>(),
            USLP_SEG_PARAMS,
            32,
            &[USLP_ENTRY],
        ));
    const USLP_SEG: MapSegmenter<Uslp, 2, 64> =
        ok!(MapSegmenter::<Uslp, 2, 64>::new_const(USLP_SEG_CFG));
    const _USLP_SEG_HEAD: MapSegmenterHead<Uslp, 2> =
        ok!(MapSegmenter::<Uslp, 2, 64>::new_head_const(USLP_SEG_CFG));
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
        MapSegmenterConfig::<Uslp, 2>::new_const(
            VcId::<6>::from_const::<1>(),
            USLP_SEG_PARAMS,
            32,
            &[USLP_ENTRY, USLP_ENTRY, USLP_ENTRY]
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
    const RX_TM_CFG: FrameReceiverConfig<Tm, 2> =
        ok!(ok!(FrameReceiverConfig::<Tm, 2>::new_const(
            RxTmChannel::new(TM_PHYS, DeliveryService::None, DeliveryService::None),
            &[VcEntry::new(
                VcId::<3>::from_const::<0>(),
                RxTmVc::new(TM_VC_CFG, true)
            )],
        ))
        .with_raw_frames_const(false));
    const RX_TM: FrameReceiver<Tm, 2> = FrameReceiver::new(RX_TM_CFG);
    assert_eq!(RX_TM.status().frames_in.get(), 0);
    assert!(RX_TM_CFG.with_raw_frames_const(true).is_err());

    const AOS_PHYS: AosPhysicalChannelConfig = ok!(AosPhysicalChannelConfig::new(
        32,
        false,
        0,
        true,
        AosEdition::Issue5
    ));
    const RX_AOS_CFG: FrameReceiverConfig<Aos, 2> =
        ok!(ok!(FrameReceiverConfig::<Aos, 2>::new_const(
            RxAosChannel::new(AOS_PHYS),
            &[VcEntry::new(
                VcId::<6>::from_const::<1>(),
                RxAosVc::new(RxAosContent::Packets, false),
            )],
        ))
        .with_raw_frames_const(false));
    const RX_AOS: FrameReceiver<Aos, 2> = FrameReceiver::new(RX_AOS_CFG);
    assert_eq!(RX_AOS.status().frames_in.get(), 0);
    assert!(RX_AOS_CFG.with_raw_frames_const(true).is_err());

    const TC_PHYS: TcPhysicalChannelConfig = ok!(TcPhysicalChannelConfig::new(64, true));
    const RX_TC_CFG: FrameReceiverConfig<Tc, 2> =
        ok!(ok!(FrameReceiverConfig::<Tc, 2>::new_const(
            RxTcChannel::new(TC_PHYS),
            &[VcEntry::new(VcId::<6>::from_const::<1>(), RxTcVc::SERVED)],
        ))
        .with_raw_frames_const(false));
    const RX_TC: FrameReceiver<Tc, 2> = FrameReceiver::new(RX_TC_CFG);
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
    const RX_USLP_CFG: FrameReceiverConfig<Uslp, 2> =
        ok!(ok!(FrameReceiverConfig::<Uslp, 2>::new_const(
            ok!(RxUslpChannel::new(USLP_PHYS, DeliveryService::None)),
            &[VcEntry::new(
                VcId::<6>::from_const::<1>(),
                RxUslpVc::new(
                    MAPS,
                    aldis_link::receiver::CopInEffect::Disabled,
                    aldis_link::receiver::VcService::Served,
                ),
            )],
        ))
        .with_raw_frames_const(false));
    const RX_USLP: FrameReceiver<Uslp, 2> = FrameReceiver::new(RX_USLP_CFG);
    assert_eq!(RX_USLP.status().frames_in.get(), 0);
    assert!(RX_USLP_CFG.with_raw_frames_const(true).is_err());

    const _FSH: Fsh = ok!(Fsh::new(&[1, 2, 3]));
    assert!(Fsh::new(&[]).is_err());
    const MUX_TM_CFG: ChannelMuxConfig<Tm, 2> = ok!(ChannelMuxConfig::<Tm, 2>::new_const(
        MuxTmChannel::new(
            TM_PHYS,
            SpacecraftId::<10>::from_const::<1>(),
            VcId::<3>::from_const::<0>(),
        ),
        MuxPolicy::RoundRobin,
        &[VcConfig::new(MuxTmVc::new(TM_VC_CFG))],
    ));
    const MUX_TM: ChannelMux<Tm, 2, 64> = ok!(ChannelMux::<Tm, 2, 64>::new_const(MUX_TM_CFG));
    const _MUX_TM_HEAD: ChannelMuxHead<Tm, 2> =
        ok!(ChannelMux::<Tm, 2, 64>::new_head_const(MUX_TM_CFG));
    assert_eq!(MUX_TM.status().frames_out.get(), 0);
    assert!(MUX_TM_CFG.with_insert_zone_fill_const(0).is_err());

    const AOS_VC_CFG: AosVirtualChannelConfig = ok!(AosVirtualChannelConfig::new(
        SpacecraftId::<10>::from_const::<1>(),
        VcId::<6>::from_const::<1>(),
        AosContent::VcaSdu,
    ));
    const MUX_AOS_CFG: ChannelMuxConfig<Aos, 2> = ok!(ChannelMuxConfig::<Aos, 2>::new_const(
        ok!(MuxAosChannel::new(
            AOS_PHYS,
            SpacecraftId::<10>::from_const::<1>(),
            false,
        )),
        MuxPolicy::RoundRobin,
        &[VcConfig::new(MuxAosVc::new(AOS_VC_CFG))],
    ));
    const MUX_AOS: ChannelMux<Aos, 2, 64> = ok!(ChannelMux::<Aos, 2, 64>::new_const(MUX_AOS_CFG));
    const _MUX_AOS_HEAD: ChannelMuxHead<Aos, 2> =
        ok!(ChannelMux::<Aos, 2, 64>::new_head_const(MUX_AOS_CFG));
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
    const MUX_USLP_CFG: ChannelMuxConfig<Uslp, 2> = ok!(ChannelMuxConfig::<Uslp, 2>::new_const(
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
    const MUX_USLP: ChannelMux<Uslp, 2, 64> =
        ok!(ChannelMux::<Uslp, 2, 64>::new_const(MUX_USLP_CFG));
    const _MUX_USLP_HEAD: ChannelMuxHead<Uslp, 2> =
        ok!(ChannelMux::<Uslp, 2, 64>::new_head_const(MUX_USLP_CFG));
    assert_eq!(MUX_USLP.status().frames_out.get(), 0);
    assert!(MUX_USLP_CFG.with_insert_zone_fill_const(0).is_err());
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

    // PacketGeneratorConfig::new_const & with_idle_const (TM, AOS, USLP)
    let pg_tm = PacketGeneratorConfig::<Tm>::new_const(
        VcId::<3>::from_const::<0>(),
        TmParams,
        16,
        pvns,
        32,
    )
    .unwrap()
    .with_idle_const(IdlePolicy::Oid, IdlePacketKind::SpacePacket, 0xAA)
    .unwrap();
    assert_eq!(pg_tm.idle_pattern(), 0xAA);
    assert!(
        PacketGeneratorConfig::<Tm>::new_const(VcId::<3>::from_const::<0>(), TmParams, 16, pvns, 0)
            .is_err()
    );

    let pg_aos = PacketGeneratorConfig::<Aos>::new_const(
        VcId::<6>::from_const::<1>(),
        AosParams {
            edition: AosEdition::Issue5,
        },
        16,
        pvns,
        32,
    )
    .unwrap()
    .with_idle_const(IdlePolicy::Oid, IdlePacketKind::SpacePacket, 0xBB)
    .unwrap();
    assert_eq!(pg_aos.idle_pattern(), 0xBB);

    let pg_uslp = PacketGeneratorConfig::<Uslp>::new_const(
        VcId::<6>::from_const::<1>(),
        uslp_p,
        16,
        pvns,
        32,
    )
    .unwrap()
    .with_idle_const(IdlePolicy::Oid, IdlePacketKind::Encapsulation, 0xCC)
    .unwrap();
    assert_eq!(pg_uslp.idle_pattern(), 0xCC);

    // MapSegmenter::new_const & new_head_const (TC & USLP)
    let tc_phys = TcPhysicalChannelConfig::new(256, true).unwrap();
    let tc_seg_cfg = MapSegmenterConfig::<Tc, 2>::new_const(
        VcId::<6>::from_const::<1>(),
        TcSegmenterParams::with_segment_header(tc_phys),
        32,
        &[MapEntry::new(
            MapId::<6>::from_const::<0>(),
            SegmenterService::Sdu,
            (),
        )],
    )
    .unwrap();
    assert!(MapSegmenter::<Tc, 2, 64>::new_const(tc_seg_cfg).is_ok());
    assert!(MapSegmenter::<Tc, 2, 64>::new_head_const(tc_seg_cfg).is_ok());
    let tc_seg_big = MapSegmenterConfig::<Tc, 2>::new_const(
        VcId::<6>::from_const::<1>(),
        TcSegmenterParams::with_segment_header(tc_phys),
        128,
        &[MapEntry::new(
            MapId::<6>::from_const::<0>(),
            SegmenterService::Sdu,
            (),
        )],
    )
    .unwrap();
    assert!(MapSegmenter::<Tc, 2, 64>::new_const(tc_seg_big).is_err());
    assert!(MapSegmenter::<Tc, 2, 64>::new_head_const(tc_seg_big).is_err());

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
    let uslp_seg_params = UslpSegmenterParams::new(uslp_vc_var.params()).unwrap();
    let uslp_seg_cfg = MapSegmenterConfig::<Uslp, 2>::new_const(
        VcId::<6>::from_const::<1>(),
        uslp_seg_params,
        32,
        &[MapEntry::new(
            MapId::<4>::from_const::<0>(),
            SegmenterService::Sdu,
            Upid::Packets,
        )],
    )
    .unwrap();
    assert!(MapSegmenter::<Uslp, 2, 64>::new_const(uslp_seg_cfg).is_ok());
    assert!(MapSegmenter::<Uslp, 2, 64>::new_head_const(uslp_seg_cfg).is_ok());
    let uslp_seg_big = MapSegmenterConfig::<Uslp, 2>::new_const(
        VcId::<6>::from_const::<1>(),
        uslp_seg_params,
        128,
        &[MapEntry::new(
            MapId::<4>::from_const::<0>(),
            SegmenterService::Sdu,
            Upid::Packets,
        )],
    )
    .unwrap();
    assert!(MapSegmenter::<Uslp, 2, 64>::new_const(uslp_seg_big).is_err());
    assert!(MapSegmenter::<Uslp, 2, 64>::new_head_const(uslp_seg_big).is_err());
    assert!(
        MapSegmenterConfig::<Uslp, 2>::new_const(
            VcId::<6>::from_const::<1>(),
            uslp_seg_params,
            32,
            &[MapEntry::new(
                MapId::<4>::from_const::<0>(),
                SegmenterService::Sdu,
                Upid::OnlyIdleData,
            )],
        )
        .is_err()
    );

    // FrameReceiverConfig::new_const & with_raw_frames_const (TM, AOS, TC, USLP)
    let tm_channel_phys = TmPhysicalChannelConfig::new(32, true).unwrap();
    let tm_vc0 = TmVirtualChannelConfig::new(VcId::<3>::from_const::<0>(), TmContent::Packets);
    let tm_e0 = VcEntry::new(VcId::<3>::from_const::<0>(), RxTmVc::new(tm_vc0, true));
    let rx_tm_ch = RxTmChannel::new(
        tm_channel_phys,
        DeliveryService::None,
        DeliveryService::None,
    );
    let rx_tm = FrameReceiverConfig::<Tm, 2>::new_const(rx_tm_ch, &[tm_e0])
        .unwrap()
        .with_raw_frames_const(false)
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
    assert!(rx_tm.with_raw_frames_const(true).is_err());
    assert!(FrameReceiverConfig::<Tm, 2>::new_const(rx_tm_ch, &[tm_e0, tm_e0, tm_e0]).is_err());
    assert!(FrameReceiverConfig::<Tm, 2>::new_const(rx_tm_ch, &[tm_e0, tm_e0]).is_err());
    assert!(
        FrameReceiverConfig::<Tm, 2>::new_const(
            rx_tm_ch,
            &[VcEntry::new(
                VcId::<3>::from_const::<1>(),
                RxTmVc::new(tm_vc0, true),
            )],
        )
        .is_err()
    );

    let aos_phys_iz =
        AosPhysicalChannelConfig::new(32, false, 4, true, AosEdition::Issue5).unwrap();
    let aos_e1 = VcEntry::new(
        VcId::<6>::from_const::<1>(),
        RxAosVc::new(RxAosContent::Packets, true),
    );
    let rx_aos_ch = RxAosChannel::new(aos_phys_iz);
    assert!(
        FrameReceiverConfig::<Aos, 2>::new_const(rx_aos_ch, &[aos_e1])
            .unwrap()
            .with_raw_frames_const(true)
            .is_ok()
    );
    assert!(
        FrameReceiverConfig::<Aos, 2>::new_const(rx_aos_ch, &[aos_e1, aos_e1, aos_e1]).is_err()
    );
    assert!(FrameReceiverConfig::<Aos, 2>::new_const(rx_aos_ch, &[aos_e1, aos_e1]).is_err());

    let tc_entry1 = VcEntry::new(VcId::<6>::from_const::<1>(), RxTcVc::SERVED);
    let rx_tc_ch = RxTcChannel::new(tc_phys);
    assert!(
        FrameReceiverConfig::<Tc, 2>::new_const(rx_tc_ch, &[tc_entry1])
            .unwrap()
            .with_raw_frames_const(false)
            .is_ok()
    );
    assert!(
        FrameReceiverConfig::<Tc, 2>::new_const(rx_tc_ch, &[tc_entry1, tc_entry1, tc_entry1])
            .is_err()
    );
    assert!(FrameReceiverConfig::<Tc, 2>::new_const(rx_tc_ch, &[tc_entry1, tc_entry1]).is_err());

    let uslp_phys_iz =
        UslpPhysicalChannelConfig::new(TransferFrameType::Fixed, 32, 4, true).unwrap();
    let maps = MapSet::new(&[MapId::<4>::from_const::<0>()]);
    let uslp_seg_entry1 = VcEntry::new(
        VcId::<6>::from_const::<1>(),
        RxUslpVc::new(
            maps,
            aldis_link::receiver::CopInEffect::Disabled,
            aldis_link::receiver::VcService::Served,
        ),
    );
    let rx_uslp_ch = RxUslpChannel::new(uslp_phys_iz, DeliveryService::None).unwrap();
    assert!(
        FrameReceiverConfig::<Uslp, 2>::new_const(rx_uslp_ch, &[uslp_seg_entry1])
            .unwrap()
            .with_raw_frames_const(true)
            .is_ok()
    );
    assert!(
        FrameReceiverConfig::<Uslp, 2>::new_const(
            rx_uslp_ch,
            &[uslp_seg_entry1, uslp_seg_entry1, uslp_seg_entry1]
        )
        .is_err()
    );
    assert!(
        FrameReceiverConfig::<Uslp, 2>::new_const(rx_uslp_ch, &[uslp_seg_entry1, uslp_seg_entry1])
            .is_err()
    );

    // ChannelMuxConfig::new_const & ChannelMux::new_const / new_head_const (TM, AOS, USLP)
    let tm_vc1 = TmVirtualChannelConfig::new(VcId::<3>::from_const::<1>(), TmContent::VcaSdu);
    let mux_tm_ch = MuxTmChannel::new(
        tm_channel_phys,
        SpacecraftId::<10>::from_const::<1>(),
        VcId::<3>::from_const::<0>(),
    );
    let mux_tm_cfg = ChannelMuxConfig::<Tm, 2>::new_const(
        mux_tm_ch,
        MuxPolicy::RoundRobin,
        &[
            VcConfig::new(MuxTmVc::new(tm_vc1)),
            VcConfig::new(MuxTmVc::new(tm_vc0)),
        ],
    )
    .unwrap();
    assert!(ChannelMux::<Tm, 2, 64>::new_const(mux_tm_cfg).is_ok());
    assert!(ChannelMux::<Tm, 2, 64>::new_head_const(mux_tm_cfg).is_ok());
    let tm_big_phys = TmPhysicalChannelConfig::new(128, true).unwrap();
    let mux_tm_big_cfg = ChannelMuxConfig::<Tm, 2>::new_const(
        MuxTmChannel::new(
            tm_big_phys,
            SpacecraftId::<10>::from_const::<1>(),
            VcId::<3>::from_const::<0>(),
        ),
        MuxPolicy::RoundRobin,
        &[VcConfig::new(MuxTmVc::new(tm_vc0))],
    )
    .unwrap();
    assert!(ChannelMux::<Tm, 2, 64>::new_const(mux_tm_big_cfg).is_err());
    assert!(ChannelMux::<Tm, 2, 64>::new_head_const(mux_tm_big_cfg).is_err());
    assert!(
        ChannelMuxConfig::<Tm, 2>::new_const(
            mux_tm_ch,
            MuxPolicy::FixedPriority,
            &[
                VcConfig::new(MuxTmVc::new(tm_vc0)),
                VcConfig::new(MuxTmVc::new(tm_vc1)),
            ],
        )
        .is_err()
    );
    assert!(
        ChannelMuxConfig::<Tm, 2>::new_const(
            mux_tm_ch,
            MuxPolicy::FixedPriority,
            &[
                VcConfig::new(MuxTmVc::new(tm_vc0)).with_priority(1),
                VcConfig::new(MuxTmVc::new(tm_vc1)).with_priority(2),
            ],
        )
        .is_ok()
    );
    assert!(
        ChannelMuxConfig::<Tm, 2>::new_const(
            mux_tm_ch,
            MuxPolicy::RoundRobin,
            &[
                VcConfig::new(MuxTmVc::new(tm_vc0)),
                VcConfig::new(MuxTmVc::new(tm_vc1)),
                VcConfig::new(MuxTmVc::new(tm_vc0)),
            ],
        )
        .is_err()
    );
    assert!(
        ChannelMuxConfig::<Tm, 2>::new_const(
            mux_tm_ch,
            MuxPolicy::RoundRobin,
            &[
                VcConfig::new(MuxTmVc::new(tm_vc0)),
                VcConfig::new(MuxTmVc::new(tm_vc0)),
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
    let mux_aos_ch =
        MuxAosChannel::new(aos_phys_iz, SpacecraftId::<10>::from_const::<1>(), false).unwrap();
    let mux_aos_cfg = ChannelMuxConfig::<Aos, 2>::new_const(
        mux_aos_ch,
        MuxPolicy::RoundRobin,
        &[
            VcConfig::new(MuxAosVc::new(aos_vc2)),
            VcConfig::new(MuxAosVc::new(aos_vc1)),
        ],
    )
    .unwrap()
    .with_insert_zone_fill_const(0x55)
    .unwrap();
    assert!(ChannelMux::<Aos, 2, 64>::new_const(mux_aos_cfg).is_ok());
    assert!(ChannelMux::<Aos, 2, 64>::new_head_const(mux_aos_cfg).is_ok());
    let aos_big_phys =
        AosPhysicalChannelConfig::new(128, false, 0, true, AosEdition::Issue5).unwrap();
    let mux_aos_big_cfg = ChannelMuxConfig::<Aos, 2>::new_const(
        MuxAosChannel::new(aos_big_phys, SpacecraftId::<10>::from_const::<1>(), false).unwrap(),
        MuxPolicy::RoundRobin,
        &[VcConfig::new(MuxAosVc::new(aos_vc1))],
    )
    .unwrap();
    assert!(ChannelMux::<Aos, 2, 64>::new_const(mux_aos_big_cfg).is_err());
    assert!(ChannelMux::<Aos, 2, 64>::new_head_const(mux_aos_big_cfg).is_err());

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
    let mux_uslp_ch = MuxUslpChannel::new(
        uslp_phys_iz,
        SpacecraftId::<16>::from_const::<1>(),
        SourceOrDestination::Source,
        VcfCountLen::new(0).unwrap(),
        None,
    )
    .unwrap();
    let mux_uslp_cfg = ChannelMuxConfig::<Uslp, 2>::new_const(
        mux_uslp_ch,
        MuxPolicy::RoundRobin,
        &[
            VcConfig::new(
                MuxUslpVc::new(
                    uslp_vc2,
                    MapId::<4>::from_const::<0>(),
                    Qos::SequenceControlled,
                    false,
                )
                .unwrap(),
            ),
            VcConfig::new(
                MuxUslpVc::new(
                    uslp_vc1,
                    MapId::<4>::from_const::<0>(),
                    Qos::SequenceControlled,
                    false,
                )
                .unwrap(),
            ),
        ],
    )
    .unwrap()
    .with_insert_zone_fill_const(0xAA)
    .unwrap();
    assert!(ChannelMux::<Uslp, 2, 64>::new_const(mux_uslp_cfg).is_ok());
    assert!(ChannelMux::<Uslp, 2, 64>::new_head_const(mux_uslp_cfg).is_ok());
    let uslp_big_phys =
        UslpPhysicalChannelConfig::new(TransferFrameType::Fixed, 128, 0, true).unwrap();
    let mux_uslp_big_cfg = ChannelMuxConfig::<Uslp, 2>::new_const(
        MuxUslpChannel::new(
            uslp_big_phys,
            SpacecraftId::<16>::from_const::<1>(),
            SourceOrDestination::Source,
            VcfCountLen::new(0).unwrap(),
            None,
        )
        .unwrap(),
        MuxPolicy::RoundRobin,
        &[VcConfig::new(
            MuxUslpVc::new(
                uslp_vc1,
                MapId::<4>::from_const::<0>(),
                Qos::SequenceControlled,
                false,
            )
            .unwrap(),
        )],
    )
    .unwrap();
    assert!(ChannelMux::<Uslp, 2, 64>::new_const(mux_uslp_big_cfg).is_err());
    assert!(ChannelMux::<Uslp, 2, 64>::new_head_const(mux_uslp_big_cfg).is_err());
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    reason = "runtime branch coverage for reassembler, segmenter, receiver, and mux const constructors"
)]
fn runtime_const_constructors_cover_remaining_branches() {
    // req: RS-012
    // MapReassemblerConfig::new_const (TC & USLP) with 2 distinct maps at runtime
    let tc_m0 = ReassemblerMap::<Tc>::sdu(
        VcId::<6>::from_const::<1>(),
        MapId::<6>::from_const::<0>(),
        32,
    )
    .unwrap();
    let tc_m1 = ReassemblerMap::<Tc>::sdu(
        VcId::<6>::from_const::<1>(),
        MapId::<6>::from_const::<1>(),
        32,
    )
    .unwrap();
    assert!(
        MapReassemblerConfig::<Tc, 2>::new_const(
            TcReassemblerParams::with_segment_header(),
            &[tc_m0, tc_m1],
        )
        .is_ok()
    );
    let tc_m_other_vc = ReassemblerMap::<Tc>::sdu(
        VcId::<6>::from_const::<2>(),
        MapId::<6>::from_const::<0>(),
        32,
    )
    .unwrap();
    assert!(
        MapReassemblerConfig::<Tc, 2>::new_const(
            TcReassemblerParams::with_segment_header(),
            &[tc_m0, tc_m_other_vc],
        )
        .is_ok()
    );
    let uslp_m0 = ReassemblerMap::<Uslp>::sdu(
        VcId::<6>::from_const::<1>(),
        MapId::<4>::from_const::<0>(),
        32,
    )
    .unwrap();
    let uslp_m1 = ReassemblerMap::<Uslp>::sdu(
        VcId::<6>::from_const::<1>(),
        MapId::<4>::from_const::<1>(),
        32,
    )
    .unwrap();
    let uslp_m_other_vc = ReassemblerMap::<Uslp>::sdu(
        VcId::<6>::from_const::<2>(),
        MapId::<4>::from_const::<0>(),
        32,
    )
    .unwrap();
    assert!(MapReassemblerConfig::<Uslp, 2>::new_const((), &[uslp_m0, uslp_m1]).is_ok());
    assert!(MapReassemblerConfig::<Uslp, 2>::new_const((), &[uslp_m0, uslp_m_other_vc]).is_ok());

    // MapSegmenterConfig::new_const (TC & USLP) with 2 distinct maps + check_map_common error
    let tc_phys = TcPhysicalChannelConfig::new(256, true).unwrap();
    let tc_seg_p = TcSegmenterParams::with_segment_header(tc_phys);
    let tc_seg_entry0 =
        MapEntry::<Tc>::new(MapId::<6>::from_const::<0>(), SegmenterService::Sdu, ());
    let tc_seg_entry1 =
        MapEntry::<Tc>::new(MapId::<6>::from_const::<1>(), SegmenterService::Sdu, ());
    let tc_stream = MapEntry::<Tc>::new(
        MapId::<6>::from_const::<2>(),
        SegmenterService::OctetStream {
            release_deadline: aldis_core::time::Duration::ZERO,
        },
        (),
    );
    assert!(
        MapSegmenterConfig::<Tc, 2>::new_const(
            VcId::<6>::from_const::<1>(),
            tc_seg_p,
            32,
            &[tc_seg_entry0, tc_seg_entry1],
        )
        .is_ok()
    );
    assert!(
        MapSegmenterConfig::<Tc, 2>::new_const(
            VcId::<6>::from_const::<1>(),
            tc_seg_p,
            32,
            &[tc_stream],
        )
        .is_err()
    );
    assert!(
        MapSegmenterConfig::<Tc, 2>::new_const(
            VcId::<6>::from_const::<1>(),
            tc_seg_p,
            2048,
            &[tc_seg_entry0],
        )
        .is_err()
    );
    let tc_cfg_ok = MapSegmenterConfig::<Tc, 2>::new_const(
        VcId::<6>::from_const::<1>(),
        tc_seg_p,
        32,
        &[tc_seg_entry0],
    )
    .unwrap();
    assert!(MapSegmenter::<Tc, 2, 64>::new_head(tc_cfg_ok).is_ok());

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
    let uslp_seg_p = UslpSegmenterParams::new(uslp_vc_var.params()).unwrap();
    let uslp_seg_entry0 = MapEntry::<Uslp>::new(
        MapId::<4>::from_const::<0>(),
        SegmenterService::Sdu,
        Upid::Packets,
    );
    let uslp_seg_entry1 = MapEntry::<Uslp>::new(
        MapId::<4>::from_const::<1>(),
        SegmenterService::Sdu,
        Upid::Packets,
    );
    assert!(
        MapSegmenterConfig::<Uslp, 2>::new_const(
            VcId::<6>::from_const::<1>(),
            uslp_seg_p,
            32,
            &[uslp_seg_entry0, uslp_seg_entry1],
        )
        .is_ok()
    );
    assert!(
        MapSegmenterConfig::<Uslp, 2>::new_const(
            VcId::<6>::from_const::<1>(),
            uslp_seg_p,
            32,
            &[MapEntry::<Uslp>::new(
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
        MapSegmenterConfig::<Uslp, 2>::new_const(
            VcId::<6>::from_const::<1>(),
            uslp_seg_p,
            70_000,
            &[uslp_seg_entry0],
        )
        .is_err()
    );

    // FrameReceiverConfig::new_const with 2 distinct VCs + fits() == false + with_raw_frames_const
    let tm_small = TmPhysicalChannelConfig::new(10, true).unwrap();
    let tm_vc0_ocf =
        TmVirtualChannelConfig::new(VcId::<3>::from_const::<0>(), TmContent::Packets).with_ocf();
    let tm_vc0_with_fsh =
        TmVirtualChannelConfig::new(VcId::<3>::from_const::<0>(), TmContent::Packets)
            .with_fsh(Fsh::new(&[1, 2]).unwrap().fsh_len().unwrap());
    let tm_vc1 = TmVirtualChannelConfig::new(VcId::<3>::from_const::<1>(), TmContent::Packets);
    let tm_ch_small = RxTmChannel::new(tm_small, DeliveryService::None, DeliveryService::None);
    assert!(
        FrameReceiverConfig::<Tm, 2>::new_const(
            tm_ch_small,
            &[VcEntry::new(
                VcId::<3>::from_const::<0>(),
                RxTmVc::new(tm_vc0_ocf, true),
            )],
        )
        .is_err()
    );
    let tm_ok_phys = TmPhysicalChannelConfig::new(32, false).unwrap();
    let tm_ch_ok = RxTmChannel::new(tm_ok_phys, DeliveryService::None, DeliveryService::None);
    assert!(
        FrameReceiverConfig::<Tm, 2>::new_const(
            tm_ch_ok,
            &[
                VcEntry::new(
                    VcId::<3>::from_const::<0>(),
                    RxTmVc::new(tm_vc0_with_fsh, true),
                ),
                VcEntry::new(VcId::<3>::from_const::<1>(), RxTmVc::new(tm_vc1, true)),
            ],
        )
        .is_ok()
    );

    let aos_small = AosPhysicalChannelConfig::new(11, true, 0, true, AosEdition::Issue5).unwrap();
    let aos_ch_small = RxAosChannel::new(aos_small);
    assert!(
        FrameReceiverConfig::<Aos, 2>::new_const(
            aos_ch_small,
            &[VcEntry::new(
                VcId::<6>::from_const::<1>(),
                RxAosVc::new(RxAosContent::Packets, true),
            )],
        )
        .is_err()
    );
    let aos_no_iz = AosPhysicalChannelConfig::new(32, false, 0, false, AosEdition::Issue5).unwrap();
    let aos_ch_no_iz = RxAosChannel::new(aos_no_iz);
    let aos_rx_cfg = FrameReceiverConfig::<Aos, 2>::new_const(
        aos_ch_no_iz,
        &[
            VcEntry::new(
                VcId::<6>::from_const::<1>(),
                RxAosVc::new(RxAosContent::Packets, false),
            ),
            VcEntry::new(
                VcId::<6>::from_const::<2>(),
                RxAosVc::new(RxAosContent::Packets, false),
            ),
        ],
    )
    .unwrap();
    assert!(aos_rx_cfg.with_raw_frames_const(false).is_ok());
    assert!(aos_rx_cfg.with_raw_frames_const(true).is_err());

    let tc_rx_ch_ok = RxTcChannel::new(tc_phys);
    assert!(
        FrameReceiverConfig::<Tc, 2>::new_const(
            tc_rx_ch_ok,
            &[
                VcEntry::new(VcId::<6>::from_const::<1>(), RxTcVc::SERVED),
                VcEntry::new(VcId::<6>::from_const::<2>(), RxTcVc::SERVED),
            ],
        )
        .is_ok()
    );

    let uslp_no_iz =
        UslpPhysicalChannelConfig::new(TransferFrameType::Fixed, 32, 0, false).unwrap();
    let uslp_rx_ch = RxUslpChannel::new(uslp_no_iz, DeliveryService::None).unwrap();
    let maps = MapSet::new(&[MapId::<4>::from_const::<0>()]);
    let uslp_rx_cfg = FrameReceiverConfig::<Uslp, 2>::new_const(
        uslp_rx_ch,
        &[
            VcEntry::new(
                VcId::<6>::from_const::<1>(),
                RxUslpVc::new(
                    maps,
                    aldis_link::receiver::CopInEffect::Disabled,
                    aldis_link::receiver::VcService::Served,
                ),
            ),
            VcEntry::new(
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
    assert!(uslp_rx_cfg.with_raw_frames_const(false).is_ok());
    assert!(uslp_rx_cfg.with_raw_frames_const(true).is_err());

    // ChannelMuxConfig::new_const & ChannelMux::new_const (TM, AOS, USLP) error & slot branches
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
    assert!(
        ChannelMuxConfig::<Tm, 2>::new_const(
            mux_tm_ch_ocf,
            MuxPolicy::RoundRobin,
            &[VcConfig::new(MuxTmVc::new(tm_vc1))],
        )
        .is_err()
    );
    assert!(
        ChannelMuxConfig::<Tm, 2>::new_const(
            mux_tm_ch_ocf,
            MuxPolicy::RoundRobin,
            &[VcConfig::new(MuxTmVc::new(tm_vc0_ocf))],
        )
        .is_err()
    );
    let mut mux_tm_ch_fsh = MuxTmChannel::new(
        tm_ok_phys,
        SpacecraftId::<10>::from_const::<1>(),
        VcId::<3>::from_const::<0>(),
    );
    mux_tm_ch_fsh.mc_fsh = Some(fsh);
    assert!(
        ChannelMuxConfig::<Tm, 2>::new_const(
            mux_tm_ch_fsh,
            MuxPolicy::RoundRobin,
            &[VcConfig::new(
                MuxTmVc::new(tm_vc0_fsh).with_initial_fsh(fsh).unwrap()
            )],
        )
        .is_err()
    );
    let mux_tm_ch_small = MuxTmChannel::new(
        tm_small,
        SpacecraftId::<10>::from_const::<1>(),
        VcId::<3>::from_const::<0>(),
    );
    assert!(
        ChannelMuxConfig::<Tm, 2>::new_const(
            mux_tm_ch_small,
            MuxPolicy::RoundRobin,
            &[VcConfig::new(MuxTmVc::new(tm_vc0_ocf))],
        )
        .is_err()
    );
    let mux_tm_ch_ok = MuxTmChannel::new(
        tm_ok_phys,
        SpacecraftId::<10>::from_const::<1>(),
        VcId::<3>::from_const::<0>(),
    );
    let mux_tm_slots_cfg = ChannelMuxConfig::<Tm, 2>::new_const(
        mux_tm_ch_ok,
        MuxPolicy::RoundRobin,
        &[VcConfig::new(
            MuxTmVc::new(tm_vc0_fsh).with_initial_fsh(fsh).unwrap(),
        )],
    )
    .unwrap();
    assert!(ChannelMux::<Tm, 2, 64>::new_const(mux_tm_slots_cfg).is_ok());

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
    let mux_aos_ch_no_iz =
        MuxAosChannel::new(aos_no_iz, SpacecraftId::<10>::from_const::<1>(), false).unwrap();
    let mux_aos_ocf_cfg = ChannelMuxConfig::<Aos, 2>::new_const(
        mux_aos_ch_no_iz,
        MuxPolicy::RoundRobin,
        &[VcConfig::new(MuxAosVc::new(aos_vc1_ocf))],
    )
    .unwrap();
    assert!(ChannelMux::<Aos, 2, 64>::new_const(mux_aos_ocf_cfg).is_ok());
    assert!(mux_aos_ocf_cfg.with_insert_zone_fill_const(0).is_err());
    assert!(
        ChannelMuxConfig::<Aos, 2>::new_const(
            mux_aos_ch_no_iz,
            MuxPolicy::RoundRobin,
            &[
                VcConfig::new(MuxAosVc::new(aos_vc1_ocf)),
                VcConfig::new(MuxAosVc::new(aos_vc1_ocf)),
                VcConfig::new(MuxAosVc::new(aos_vc1_ocf)),
            ],
        )
        .is_err()
    );
    assert!(
        ChannelMuxConfig::<Aos, 2>::new_const(
            mux_aos_ch_no_iz,
            MuxPolicy::RoundRobin,
            &[
                VcConfig::new(MuxAosVc::new(aos_vc1_ocf)),
                VcConfig::new(MuxAosVc::new(aos_vc1_ocf)),
            ],
        )
        .is_err()
    );
    assert!(
        ChannelMuxConfig::<Aos, 2>::new_const(
            mux_aos_ch_no_iz,
            MuxPolicy::RoundRobin,
            &[VcConfig::new(MuxAosVc::new(aos_vc_bad_scid))],
        )
        .is_err()
    );
    let mux_aos_ch_small =
        MuxAosChannel::new(aos_small, SpacecraftId::<10>::from_const::<1>(), false).unwrap();
    assert!(
        ChannelMuxConfig::<Aos, 2>::new_const(
            mux_aos_ch_small,
            MuxPolicy::RoundRobin,
            &[VcConfig::new(MuxAosVc::new(aos_vc1_ocf))],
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
    let mux_uslp_ch_no_iz = MuxUslpChannel::new(
        uslp_no_iz,
        SpacecraftId::<16>::from_const::<1>(),
        SourceOrDestination::Source,
        VcfCountLen::new(0).unwrap(),
        Some([0; 4]),
    )
    .unwrap();
    let mux_uslp_vc1 = VcConfig::new(
        MuxUslpVc::new(
            uslp_vc1,
            MapId::<4>::from_const::<0>(),
            Qos::SequenceControlled,
            false,
        )
        .unwrap(),
    );
    let mux_uslp_ok = ChannelMuxConfig::<Uslp, 2>::new_const(
        mux_uslp_ch_no_iz,
        MuxPolicy::RoundRobin,
        &[mux_uslp_vc1],
    )
    .unwrap();
    assert!(mux_uslp_ok.with_insert_zone_fill_const(0).is_err());
    assert!(
        ChannelMuxConfig::<Uslp, 2>::new_const(
            mux_uslp_ch_no_iz,
            MuxPolicy::RoundRobin,
            &[mux_uslp_vc1, mux_uslp_vc1, mux_uslp_vc1],
        )
        .is_err()
    );
    assert!(
        ChannelMuxConfig::<Uslp, 2>::new_const(
            mux_uslp_ch_no_iz,
            MuxPolicy::RoundRobin,
            &[mux_uslp_vc1, mux_uslp_vc1],
        )
        .is_err()
    );
    let mux_uslp_ch_no_ocf = MuxUslpChannel::new(
        uslp_no_iz,
        SpacecraftId::<16>::from_const::<1>(),
        SourceOrDestination::Source,
        VcfCountLen::new(0).unwrap(),
        None,
    )
    .unwrap();
    assert!(
        ChannelMuxConfig::<Uslp, 2>::new_const(
            mux_uslp_ch_no_ocf,
            MuxPolicy::RoundRobin,
            &[mux_uslp_vc1],
        )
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
        ChannelMuxConfig::<Aos, 2>::new_const(
            mux_aos_ch_no_iz,
            MuxPolicy::FixedPriority,
            &[
                VcConfig::new(MuxAosVc::new(aos_vc1_ocf)).with_priority(1),
                VcConfig::new(MuxAosVc::new(aos_vc2)).with_priority(1),
            ],
        )
        .is_err()
    );
    assert!(
        ChannelMuxConfig::<Aos, 2>::new_const(
            mux_aos_ch_no_iz,
            MuxPolicy::FixedPriority,
            &[
                VcConfig::new(MuxAosVc::new(aos_vc1_ocf)).with_priority(1),
                VcConfig::new(MuxAosVc::new(aos_vc2)).with_priority(2),
            ],
        )
        .is_ok()
    );
    let mux_uslp_vc2 = VcConfig::new(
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
    );
    assert!(
        ChannelMuxConfig::<Uslp, 2>::new_const(
            mux_uslp_ch_no_iz,
            MuxPolicy::FixedPriority,
            &[mux_uslp_vc1.with_priority(1), mux_uslp_vc2.with_priority(1),],
        )
        .is_err()
    );
    assert!(
        ChannelMuxConfig::<Uslp, 2>::new_const(
            mux_uslp_ch_no_iz,
            MuxPolicy::FixedPriority,
            &[mux_uslp_vc1.with_priority(1), mux_uslp_vc2.with_priority(2),],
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
        ChannelMuxConfig::<Tm, 2>::new_const(
            mux_tm_ch_small_ocf,
            MuxPolicy::RoundRobin,
            &[VcConfig::new(MuxTmVc::new(tm_vc0_plain))],
        )
        .is_err()
    );
    // TM channel with MC_OCF + VC without OCF, and MC_FSH + VC without FSH (happy paths)
    assert!(
        ChannelMuxConfig::<Tm, 2>::new_const(
            mux_tm_ch_ocf,
            MuxPolicy::RoundRobin,
            &[VcConfig::new(MuxTmVc::new(tm_vc0_plain))],
        )
        .is_ok()
    );
    assert!(
        ChannelMuxConfig::<Tm, 2>::new_const(
            mux_tm_ch_fsh,
            MuxPolicy::RoundRobin,
            &[VcConfig::new(MuxTmVc::new(tm_vc0_plain))],
        )
        .is_ok()
    );

    // Small AOS channel with OCF in use: frame_len <= aos_overhead(&ch, None)
    let mux_aos_ch_small_ocf =
        MuxAosChannel::new(aos_small, SpacecraftId::<10>::from_const::<1>(), true).unwrap();
    assert!(
        ChannelMuxConfig::<Aos, 2>::new_const(
            mux_aos_ch_small_ocf,
            MuxPolicy::RoundRobin,
            &[VcConfig::new(MuxAosVc::new(aos_vc1_ocf))],
        )
        .is_err()
    );

    // Small USLP channels hitting mux/uslp.rs:321, 330, 336
    let uslp_tiny = UslpPhysicalChannelConfig::new(TransferFrameType::Fixed, 12, 0, true).unwrap();
    let mux_uslp_ch_tiny_oid = MuxUslpChannel::new(
        uslp_tiny,
        SpacecraftId::<16>::from_const::<1>(),
        SourceOrDestination::Source,
        VcfCountLen::new(4).unwrap(),
        Some([0; 4]),
    )
    .unwrap();
    assert!(
        ChannelMuxConfig::<Uslp, 2>::new_const(
            mux_uslp_ch_tiny_oid,
            MuxPolicy::RoundRobin,
            &[mux_uslp_vc1],
        )
        .is_err()
    );
    let mux_uslp_ch_tiny_vc = MuxUslpChannel::new(
        uslp_tiny,
        SpacecraftId::<16>::from_const::<1>(),
        SourceOrDestination::Source,
        VcfCountLen::new(0).unwrap(),
        None,
    )
    .unwrap();
    let uslp_vc_heavy = VcConfig::new(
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
    );
    assert!(
        ChannelMuxConfig::<Uslp, 2>::new_const(
            mux_uslp_ch_tiny_vc,
            MuxPolicy::RoundRobin,
            &[uslp_vc_heavy],
        )
        .is_err()
    );
    let uslp_vc_heavy_exp = VcConfig::new(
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
    );
    assert!(
        ChannelMuxConfig::<Uslp, 2>::new_const(
            mux_uslp_ch_tiny_vc,
            MuxPolicy::RoundRobin,
            &[uslp_vc_heavy_exp],
        )
        .is_err()
    );
    let uslp_vc_light = VcConfig::new(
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
    );
    assert!(
        ChannelMuxConfig::<Uslp, 2>::new_const(
            mux_uslp_ch_tiny_vc,
            MuxPolicy::RoundRobin,
            &[uslp_vc_light],
        )
        .is_err()
    );
}
