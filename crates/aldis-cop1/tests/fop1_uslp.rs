//! FOP-1 with the USLP frame target: Type-AD, Type-BD, and Type-BC (protocol control) frames of
//! a USLP Virtual Channel and MAP (COP-010, USLP-013), decoded with the USLP codec and the TC
//! control-command parser, literal frames worked by hand, and a closed loop with FARM-1 over such
//! frames. `fop1.rs` holds a unit test of the same target: the library is covered through its own
//! unit-test build and through this one, and both must cover every line (VER-024).
#![cfg(feature = "uslp")]
#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test-only harness: a violated assumption must fail loudly (RS-018)"
)]

use aldis_cop1::{
    Directive, Farm1, Farm1Config, Farm1Input, Farm1Output, Farm1Window, Fop1, Fop1Config,
    Fop1Input, Fop1Output, Fop1State, Fop1Target, FrameKind, TimeoutType, TransferNotification,
    UslpFdu, fop1_max_actions,
};
use aldis_core::ErrorKind;
use aldis_core::ids::FrameSeqNum;
use aldis_core::security::SecurityLayout;
use aldis_core::time::{Duration, Instant};
use aldis_tc::{Clcw, ClcwStatus, ControlCommand, CopInEffect, FarmBCounter, TcVcId};
use aldis_uslp::{
    FirstHeaderPointer, FrameKind as UslpKind, MapConfig, OcfUse, PhysicalChannelConfig,
    SecurityScope, SourceOrDestination, TfdfHeader, TfdzRule, TransferFrameType, TruncatedFrameLen,
    Upid, UslpFormat, UslpFrame, UslpMapId, UslpSpacecraftId, UslpVcId, VcConfig, VcParams,
    VcTable, VcfCountLen,
};
use core::num::NonZeroU8;

const Q: usize = 4;
const F: usize = 64;
const N: usize = fop1_max_actions(Q);
type Engine = Fop1<Q, F, N, UslpFormat>;
const NOW: Instant = Instant::from_micros(0);

const fn scid() -> UslpSpacecraftId {
    UslpSpacecraftId::new(0x155).unwrap()
}

const fn vcid() -> UslpVcId {
    UslpVcId::new(5).unwrap()
}

const fn mapid() -> UslpMapId {
    UslpMapId::new(2).unwrap()
}

fn physical(fecf: bool) -> PhysicalChannelConfig {
    PhysicalChannelConfig::new(TransferFrameType::Variable, F, 0, fecf).unwrap()
}

/// The parameters a VC must have for the target: variable-length, a one-octet sequence-controlled
/// VCF Count, no expedited count, no OCF, no truncated frames, no SDLS.
fn params() -> VcParams {
    VcParams {
        vcf_count_len_sequence: VcfCountLen::new(1).unwrap(),
        ..VcParams::new(TransferFrameType::Variable)
    }
}

fn vc(params: VcParams) -> VcConfig {
    VcConfig::new(scid(), vcid(), params).unwrap()
}

const fn map() -> MapConfig {
    MapConfig::new(scid(), vcid(), mapid(), SecurityLayout::NONE)
}

const TFDF: TfdfHeader = TfdfHeader {
    rule: TfdzRule::NoSegmentation,
    upid: Upid::OctetStream,
};

fn target(fecf: bool) -> Fop1Target<UslpFormat> {
    Fop1Target::uslp(physical(fecf), vc(params()), &[map()]).unwrap()
}

const fn ufdu(data: &[u8]) -> UslpFdu<'_> {
    UslpFdu::new(mapid(), TFDF, data)
}

/// The channel the flight end decodes with: the one the target is built from.
fn channels(fecf: bool) -> VcTable<1, 1> {
    VcTable::new(physical(fecf), &[vc(params())], &[map()]).unwrap()
}

fn engine(fecf: bool) -> Engine {
    Engine::new(Fop1Config {
        target: target(fecf),
        t1_initial: Duration::from_micros(1_000),
        transmission_limit: NonZeroU8::new(3).unwrap(),
        timeout_type: TimeoutType::Tt0,
        sliding_window_k: NonZeroU8::new(2).unwrap(),
        ad_repetitions: NonZeroU8::new(2).unwrap(),
        bc_repetitions: NonZeroU8::new(3).unwrap(),
    })
    .unwrap()
}

fn clcw(n_r: u8) -> Clcw {
    Clcw {
        status: ClcwStatus::new(0).unwrap(),
        cop_in_effect: CopInEffect::COP_1,
        vc_id: TcVcId::new(vcid().get()).unwrap(),
        no_rf_available: false,
        no_bit_lock: false,
        lockout: false,
        wait: false,
        retransmit: false,
        farm_b_counter: FarmBCounter::default(),
        report_value: FrameSeqNum::new(n_r),
    }
}

/// Steps `f` and returns the next engine, the frame it transmits (if any), and the actions.
fn go<'a>(
    f: &Engine,
    input: Fop1Input<'a, UslpFdu<'a>>,
) -> (Engine, Option<Vec<u8>>, Vec<Fop1Output>) {
    let mut out = [0u8; F];
    let mut next = f.clone();
    let actions = next.decide(input, NOW, &mut out).unwrap().commit();
    let actions: Vec<Fop1Output> = actions.iter().copied().collect();
    let frame = actions.iter().find_map(|a| {
        if let Fop1Output::Transmit { frame, .. } = a {
            Some(frame.slice(&out).unwrap().to_vec())
        } else {
            None
        }
    });
    (next, frame, actions)
}

const fn directive(d: Directive) -> Fop1Input<'static, UslpFdu<'static>> {
    Fop1Input::Directive {
        handle: 1,
        directive: d,
    }
}

/// An engine in State S1 (Active), by Initiate AD without a CLCW Check.
fn active() -> Engine {
    let (f, frame, _) = go(
        &engine(true),
        directive(Directive::InitiateAdWithoutClcwCheck),
    );
    assert!(frame.is_none());
    assert_eq!(f.state(), Fop1State::Active);
    f
}

#[test]
fn the_target_names_its_channel_and_sizes_its_frames() {
    // req: COP-010, API-040
    let t = target(true);
    assert_eq!(
        (
            t.channel().spacecraft_id(),
            t.channel().vc_id(),
            t.channel().control_map_id()
        ),
        (scid(), vcid(), mapid())
    );
    assert_eq!(t.max_frame_len(), F);
    // The Primary Header (7), the VCF Count (1), the TFDF Header (1), and the FECF (2).
    assert_eq!(t.max_fdu_len(), F - 7 - 1 - 1 - 2);
    assert_eq!(target(false).max_fdu_len(), F - 7 - 1 - 1);
    // The longest FDU fills the longest frame exactly; one more does not fit.
    let mut f = active();
    let fdu = vec![0xAB; t.max_fdu_len()];
    let (g, frame, _) = go(
        &f,
        Fop1Input::RequestAd {
            handle: 7,
            fdu: ufdu(&fdu),
        },
    );
    assert_eq!(frame.unwrap().len(), F);
    assert_eq!(g.sent_queue_len(), 1);
    let long = vec![0xAB; t.max_fdu_len() + 1];
    let mut out = [0u8; F];
    let e = f
        .decide(
            Fop1Input::RequestAd {
                handle: 7,
                fdu: ufdu(&long),
            },
            NOW,
            &mut out,
        )
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::OutOfRange);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one straight list of the refusals of the constructor and per-request checks"
)]
fn the_target_refuses_what_fop1_cannot_fill() {
    // req: COP-010, LNK-043, API-040, RS-020
    use aldis_core::field;
    let try_target = |physical, vc, maps: &[MapConfig]| {
        Fop1Target::uslp(physical, vc, maps)
            .map(|_| ())
            .map_err(|e| (e.kind(), e.field()))
    };
    let bad = |fld| Err((ErrorKind::InvalidConfig, Some(fld)));
    let fixed_physical = PhysicalChannelConfig::new(TransferFrameType::Fixed, F, 0, true).unwrap();
    assert_eq!(
        try_target(fixed_physical, vc(params()), &[map()]),
        bad(field::TRANSFER_FRAME_TYPE)
    );
    let fixed_channel = vc(VcParams {
        ocf: OcfUse::Absent,
        ..VcParams::new(TransferFrameType::Fixed)
    });
    assert_eq!(
        try_target(physical(true), fixed_channel, &[map()]),
        bad(field::TRANSFER_FRAME_TYPE)
    );
    // An Insert Zone exists only on a fixed-length channel, which is refused whole.
    let insert = PhysicalChannelConfig::new(TransferFrameType::Fixed, F, 2, true).unwrap();
    assert_eq!(
        try_target(insert, vc(params()), &[map()]),
        bad(field::TRANSFER_FRAME_TYPE)
    );
    let truncated = vc(VcParams {
        truncated_frame_len: Some(TruncatedFrameLen::new(12).unwrap()),
        ..params()
    });
    assert_eq!(
        try_target(physical(true), truncated, &[map()]),
        bad(field::TRUNCATED_FRAME_LEN)
    );
    for p in [
        VcParams {
            vcf_count_len_sequence: VcfCountLen::new(2).unwrap(),
            ..params()
        },
        VcParams {
            vcf_count_len_sequence: VcfCountLen::NONE,
            ..params()
        },
        VcParams {
            vcf_count_len_expedited: VcfCountLen::new(1).unwrap(),
            ..params()
        },
    ] {
        assert_eq!(
            try_target(physical(true), vc(p), &[map()]),
            bad(field::VCF_COUNT_LEN)
        );
    }
    assert_eq!(
        try_target(physical(true), vc(params()), &[]),
        bad(field::MAP_ID)
    );
    assert_eq!(
        try_target(physical(true), vc(params()), &[map(), map()]),
        bad(field::MAP_ID)
    );
    let sdls = SecurityLayout::new(6, 0).unwrap();
    let vc_sdls = vc(VcParams {
        security: SecurityScope::Vc(sdls),
        ..params()
    });
    assert_eq!(
        try_target(physical(true), vc_sdls, &[map()]),
        bad(field::SECURITY_HEADER_LEN)
    );
    let per_map = vc(VcParams {
        security: SecurityScope::PerMap,
        ..params()
    });
    let map_sdls = MapConfig::new(scid(), vcid(), mapid(), sdls);
    assert_eq!(
        try_target(physical(true), per_map, &[map_sdls]),
        bad(field::SECURITY_HEADER_LEN)
    );
    // A VC with SDLS lengths per MAP is accepted when every MAP has none.
    assert_eq!(try_target(physical(true), per_map, &[map()]), Ok(()));
    let short = PhysicalChannelConfig::new(TransferFrameType::Variable, 13, 0, true).unwrap();
    assert_eq!(
        try_target(short, vc(params()), &[map()]),
        bad(field::MAX_FRAME_LEN)
    );
    // The shortest frame that holds Set V(R): 7 + 1 + 1 + 3 octets without an FECF.
    let exact = PhysicalChannelConfig::new(TransferFrameType::Variable, 12, 0, false).unwrap();
    assert_eq!(try_target(exact, vc(params()), &[map()]), Ok(()));
    // A MAP of another VC is refused.
    let other = MapConfig::new(
        scid(),
        UslpVcId::new(6).unwrap(),
        mapid(),
        SecurityLayout::NONE,
    );
    assert_eq!(
        try_target(physical(true), vc(params()), &[other]),
        bad(field::VC_ID)
    );
    // Per-request checks: fixed-length rules, control/OID UPIDs, and unknown MAPs are refused.
    let mut f = active();
    let mut out = [0u8; F];
    for rule in [
        TfdzRule::PacketsSpanningFrames(FirstHeaderPointer::from_raw(0)),
        TfdzRule::SduStart(aldis_uslp::LastValidOctet::from_raw(0)),
        TfdzRule::SduContinuation(aldis_uslp::LastValidOctet::from_raw(0)),
    ] {
        let e = f
            .decide(
                Fop1Input::RequestAd {
                    handle: 1,
                    fdu: UslpFdu::new(mapid(), TfdfHeader { rule, ..TFDF }, &[1]),
                },
                NOW,
                &mut out,
            )
            .unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (ErrorKind::InvalidField, Some(field::TFDZ_CONSTRUCTION_RULE))
        );
    }
    for upid in [
        Upid::OnlyIdleData,
        Upid::Cop1ControlCommands,
        Upid::CopPControlCommands,
        Upid::Proximity1Spdus,
    ] {
        let e = f
            .decide(
                Fop1Input::RequestAd {
                    handle: 1,
                    fdu: UslpFdu::new(mapid(), TfdfHeader { upid, ..TFDF }, &[1]),
                },
                NOW,
                &mut out,
            )
            .unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (ErrorKind::InvalidField, Some(field::UPID))
        );
    }
    for upid in [
        Upid::Packets,
        Upid::OctetStream,
        Upid::MissionSpecificInformation1,
    ] {
        assert!(
            f.decide(
                Fop1Input::RequestAd {
                    handle: 1,
                    fdu: UslpFdu::new(mapid(), TfdfHeader { upid, ..TFDF }, &[1]),
                },
                NOW,
                &mut out,
            )
            .is_ok()
        );
    }
    for rule in [
        TfdzRule::OctetStream,
        TfdzRule::StartingSegment,
        TfdzRule::ContinuingSegment,
        TfdzRule::LastSegment,
        TfdzRule::NoSegmentation,
    ] {
        assert!(
            f.decide(
                Fop1Input::RequestAd {
                    handle: 1,
                    fdu: UslpFdu::new(mapid(), TfdfHeader { rule, ..TFDF }, &[1]),
                },
                NOW,
                &mut out,
            )
            .is_ok()
        );
    }
}

#[test]
fn type_ad_and_type_bd_frames_carry_the_fdu_as_the_tfdz() {
    // req: COP-010, COP-011, COP-016
    let t = channels(true);
    let f = active();
    let fdu = [0xDE, 0xAD, 0xBE, 0xEF];
    let (f, frame, actions) = go(
        &f,
        Fop1Input::RequestAd {
            handle: 5,
            fdu: ufdu(&fdu),
        },
    );
    let frame = frame.unwrap();
    let ad = UslpFrame::decode(&frame, &t).unwrap();
    let full = ad.full().unwrap();
    assert_eq!(full.kind(), UslpKind::SequenceControlled);
    assert_eq!(full.vcf_count().value(), 0);
    // A ground FOP-1 names the destination (732.1 §4.1.2.3.3) and counts in one octet.
    assert_eq!(ad.source_or_destination(), SourceOrDestination::Destination);
    assert_eq!(full.vcf_count().len().get(), 1);
    assert_eq!(
        (ad.vc_id(), ad.map_id(), ad.spacecraft_id()),
        (vcid(), mapid(), scid())
    );
    assert_eq!((ad.tfdz(), ad.tfdf_header()), (&fdu[..], TFDF));
    assert!(matches!(
        actions.last(),
        Some(Fop1Output::Transmit {
            kind: FrameKind::Ad,
            retransmission: false,
            repetitions,
            ..
        }) if repetitions.get() == 2
    ));
    // The next Type-AD frame has N(S) = 1 in the VCF Count.
    let (f, frame, _) = go(
        &f,
        Fop1Input::TransmitDone {
            kind: FrameKind::Ad,
            accepted: true,
        },
    );
    assert!(frame.is_none());
    let (f, frame, _) = go(
        &f,
        Fop1Input::RequestAd {
            handle: 6,
            fdu: ufdu(&fdu),
        },
    );
    let frame = frame.unwrap();
    let second = UslpFrame::decode(&frame, &t).unwrap();
    assert_eq!(second.full().unwrap().vcf_count().value(), 1);
    // The retransmission is the master copy, octet for octet.
    let (f, frame, _) = go(
        &f,
        Fop1Input::TransmitDone {
            kind: FrameKind::Ad,
            accepted: true,
        },
    );
    assert!(frame.is_none());
    let retransmit = Clcw {
        retransmit: true,
        ..clcw(0)
    };
    let (_, again, _) = go(&f, Fop1Input::Clcw(retransmit));
    assert_eq!(again.as_deref(), Some(&frame_of(&ad)[..]));
    // A Type-BD frame is expedited user data, with no VCF Count.
    let (_, frame, _) = go(
        &active(),
        Fop1Input::RequestBd {
            handle: 9,
            fdu: ufdu(&fdu),
        },
    );
    let frame = frame.unwrap();
    let bd = UslpFrame::decode(&frame, &t).unwrap();
    assert_eq!(bd.full().unwrap().kind(), UslpKind::Expedited);
    // The expedited VCF Count is absent, not zero (OI-66): its length field is `000`.
    assert_eq!(bd.full().unwrap().vcf_count().len().get(), 0);
    assert_eq!(
        (bd.tfdz(), bd.full().unwrap().vcf_count().value()),
        (&fdu[..], 0)
    );
}

/// The octets of the five frames below, worked by hand from 732.1 and written down before the
/// test ran (a Python script of the author packed the bits and ran the CRC bitwise; neither the
/// USLP codec nor the channel table was consulted):
///
/// - Primary Header (§4.1.2): TFVN `1100`, SCID `0x155` in 16 bits, Source-or-Destination `1`,
///   VCID 5 (`000101`), MAP 2 (`0010`), End of Frame Primary Header Flag `0`: `C0 15 58 A4`;
///   Frame Length (total minus one) in two octets; then Bypass/Sequence Control, Protocol
///   Control Command, spares `00`, OCF Flag `0`, and the VCF Count Length in three bits.
/// - Type-AD: flags `00`, count length `001`, so `01`, the count N(S), then the TFDF Header
///   `111` (no segmentation) with UPID `00100` (octet stream) = `E4`, the FDU `DE AD BE EF`,
///   and the FECF (CRC-16, polynomial `0x1021`, preset all ones, §4.1.6) over everything before it.
/// - Type-BD: flags `10`, count length `000` (no count): `80`, then `E4`, the FDU, the FECF.
/// - Type-BC: flags `11`, `C0`, no count, the TFDF Header `111` with UPID `00001` (COP-1
///   Control Commands) = `E1`, the command (Unlock `00`, Set V(R) `82 00 17`), the FECF.
const AD_0: [u8; 15] = [
    0xC0, 0x15, 0x58, 0xA4, 0x00, 0x0E, 0x01, 0x00, 0xE4, 0xDE, 0xAD, 0xBE, 0xEF, 0x6D, 0xCA,
];
const AD_1: [u8; 15] = [
    0xC0, 0x15, 0x58, 0xA4, 0x00, 0x0E, 0x01, 0x01, 0xE4, 0xDE, 0xAD, 0xBE, 0xEF, 0x28, 0x6A,
];
const BD: [u8; 14] = [
    0xC0, 0x15, 0x58, 0xA4, 0x00, 0x0D, 0x80, 0xE4, 0xDE, 0xAD, 0xBE, 0xEF, 0x4F, 0x3A,
];
const BC_UNLOCK: [u8; 11] = [
    0xC0, 0x15, 0x58, 0xA4, 0x00, 0x0A, 0xC0, 0xE1, 0x00, 0x7E, 0x7F,
];
const BC_SET_VR: [u8; 13] = [
    0xC0, 0x15, 0x58, 0xA4, 0x00, 0x0C, 0xC0, 0xE1, 0x82, 0x00, 0x17, 0x1E, 0x23,
];

#[test]
fn the_frames_are_the_octets_worked_by_hand() {
    // req: COP-010, USLP-013
    let fdu = [0xDE, 0xAD, 0xBE, 0xEF];
    let f = active();
    let (f, ad0, _) = go(
        &f,
        Fop1Input::RequestAd {
            handle: 1,
            fdu: ufdu(&fdu),
        },
    );
    let (f, _, _) = go(
        &f,
        Fop1Input::TransmitDone {
            kind: FrameKind::Ad,
            accepted: true,
        },
    );
    let (_, ad1, _) = go(
        &f,
        Fop1Input::RequestAd {
            handle: 2,
            fdu: ufdu(&fdu),
        },
    );
    assert_eq!(ad0.as_deref(), Some(&AD_0[..]));
    assert_eq!(ad1.as_deref(), Some(&AD_1[..]));
    let (_, bd, _) = go(
        &active(),
        Fop1Input::RequestBd {
            handle: 3,
            fdu: ufdu(&fdu),
        },
    );
    assert_eq!(bd.as_deref(), Some(&BD[..]));
    let (_, unlock, _) = go(&engine(true), directive(Directive::InitiateAdWithUnlock));
    assert_eq!(unlock.as_deref(), Some(&BC_UNLOCK[..]));
    let set_vr = Directive::InitiateAdWithSetVr {
        v_r: FrameSeqNum::new(0x17),
    };
    let (_, set_vr, _) = go(&engine(true), directive(set_vr));
    assert_eq!(set_vr.as_deref(), Some(&BC_SET_VR[..]));
}

fn frame_of(f: &UslpFrame<'_>) -> Vec<u8> {
    f.octets().to_vec()
}

#[test]
fn type_bc_frames_carry_the_control_commands_as_protocol_control() {
    // req: COP-010, USLP-013, TC-005
    let t = channels(true);
    let (f, frame, _) = go(&engine(true), directive(Directive::InitiateAdWithUnlock));
    assert_eq!(f.state(), Fop1State::InitializingWithBcFrame);
    let frame = frame.unwrap();
    let bc = UslpFrame::decode(&frame, &t).unwrap();
    assert_eq!(bc.full().unwrap().kind(), UslpKind::ProtocolControl);
    assert_eq!(bc.full().unwrap().vcf_count().value(), 0);
    assert_eq!(bc.tfdf_header().upid, Upid::Cop1ControlCommands);
    assert_eq!(bc.tfdf_header().rule, TfdzRule::NoSegmentation);
    assert_eq!(
        ControlCommand::parse(bc.tfdz()),
        Some(ControlCommand::Unlock)
    );

    let set_vr = Fop1Input::Directive {
        handle: 2,
        directive: Directive::InitiateAdWithSetVr {
            v_r: FrameSeqNum::new(0x17),
        },
    };
    let (g, frame, _) = go(&engine(true), set_vr);
    assert_eq!(g.state(), Fop1State::InitializingWithBcFrame);
    let frame = frame.unwrap();
    let bc = UslpFrame::decode(&frame, &t).unwrap();
    assert_eq!(
        ControlCommand::parse(bc.tfdz()),
        Some(ControlCommand::SetVr(FrameSeqNum::new(0x17)))
    );
    assert_eq!(bc.full().unwrap().kind(), UslpKind::ProtocolControl);

    // The Type-BC frame is a master copy: it is retransmitted unchanged when the timer expires.
    let (mut g, _, _) = go(
        &g,
        Fop1Input::TransmitDone {
            kind: FrameKind::Bc,
            accepted: true,
        },
    );
    let mut out = [0u8; F];
    let late = Instant::from_micros(1_000);
    let decision = g.decide(Fop1Input::Timeout, late, &mut out).unwrap();
    let again = decision
        .actions()
        .iter()
        .find_map(|a| {
            if let Fop1Output::Transmit { frame, .. } = a {
                frame.slice(&out)
            } else {
                None
            }
        })
        .unwrap();
    assert_eq!(again, &frame[..]);
}

#[test]
fn a_clcw_of_another_virtual_channel_is_refused() {
    // req: COP-010, COP-012
    let mut f = active();
    let mut out = [0u8; F];
    let other = Clcw {
        vc_id: TcVcId::new(vcid().get() + 1).unwrap(),
        ..clcw(0)
    };
    let e = f.decide(Fop1Input::Clcw(other), NOW, &mut out).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::UnknownChannel);
    assert!(f.decide(Fop1Input::Clcw(clcw(0)), NOW, &mut out).is_ok());
}

/// Feeds `input` to the ground end, then the Transmit Responses its frames cause; the frames go to
/// `link` and the Positive Confirms to `confirmed`.
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "only the outputs the loss link carries matter; the rest need no handling"
)]
fn feed<'a>(
    ground: &mut Engine,
    link: &mut Vec<Vec<u8>>,
    confirmed: &mut Vec<u32>,
    input: Fop1Input<'a, UslpFdu<'a>>,
) {
    let mut work = vec![input];
    // bound: each response transmits at most one frame, and K and Q bound the chain
    while let Some(input) = work.pop() {
        let mut area = [0u8; F];
        let actions = ground.decide(input, NOW, &mut area).unwrap().commit();
        for a in actions.iter() {
            match *a {
                Fop1Output::Transmit { kind, frame, .. } => {
                    link.push(frame.slice(&area).unwrap().to_vec());
                    work.push(Fop1Input::TransmitDone {
                        kind,
                        accepted: true,
                    });
                }
                Fop1Output::Transfer(n) if n.status == TransferNotification::PositiveConfirm => {
                    confirmed.push(n.handle);
                }
                Fop1Output::Alert(a) => panic!("Alert {a:?}"),
                _ => {}
            }
        }
    }
}

#[test]
fn fop1_and_farm1_deliver_over_uslp_frames_through_a_loss() {
    // req: COP-010, COP-040, USLP-013
    let t = channels(true);
    let mut farm = Farm1::new(
        Farm1Config {
            vc_id: TcVcId::new(vcid().get()).unwrap(),
            status: ClcwStatus::new(0).unwrap(),
            window: Farm1Window::retransmission_allowed(8).unwrap(),
        },
        FrameSeqNum::new(0),
    );
    let mut ground = engine(true);
    let mut delivered: Vec<Vec<u8>> = Vec::new();
    let mut confirmed = Vec::new();
    // A queue of the frames in flight, and the one the link loses.
    let mut link: Vec<Vec<u8>> = Vec::new();
    let mut dropped = false;
    let mut out = [0u8; F];
    feed(
        &mut ground,
        &mut link,
        &mut confirmed,
        directive(Directive::InitiateAdWithoutClcwCheck),
    );
    let fdus: Vec<[u8; 3]> = (0..5u8).map(|i| [i, i ^ 0xFF, 0x5A]).collect();
    let mut next = 0;
    // bound: at most 200 rounds; each round the ground end feeds the CLCW the flight end reports
    for round in 0..200 {
        if next < fdus.len() && !ground.wait_queue_occupied() {
            feed(
                &mut ground,
                &mut link,
                &mut confirmed,
                Fop1Input::RequestAd {
                    handle: u32::try_from(next).unwrap(),
                    fdu: ufdu(&fdus[next]),
                },
            );
            next += 1;
        }
        for frame in core::mem::take(&mut link) {
            // The link loses the second Type-AD frame, once.
            if !dropped
                && UslpFrame::decode(&frame, &t)
                    .unwrap()
                    .full()
                    .unwrap()
                    .vcf_count()
                    .value()
                    == 1
            {
                dropped = true;
                continue;
            }
            let checked = aldis_core::SecuritySlices::into_plain(
                aldis_uslp::check_frame(&frame, &t, aldis_core::DecodeMode::Strict)
                    .unwrap()
                    .into_view(),
                aldis_core::security::NoSecurity,
            )
            .unwrap();
            let (after, actions) = farm
                .step(
                    Farm1Input::from_uslp(&checked, true).unwrap(),
                    NOW,
                    &mut out,
                )
                .unwrap();
            farm = after;
            for a in actions.iter() {
                if let Farm1Output::Deliver { data, .. } = a {
                    // `from_uslp` delivers the TFDF (1-octet TFDF header + TFDZ).
                    delivered.push(data.slice(&out).unwrap()[1..].to_vec());
                }
            }
        }
        feed(
            &mut ground,
            &mut link,
            &mut confirmed,
            Fop1Input::Clcw(farm.clcw()),
        );
        if confirmed.len() == fdus.len() {
            break;
        }
        assert!(round < 199, "no completion: {delivered:?} {confirmed:?}");
    }
    assert!(dropped);
    assert_eq!(
        delivered,
        fdus.iter().map(|f| f.to_vec()).collect::<Vec<_>>()
    );
    assert_eq!(confirmed, [0, 1, 2, 3, 4]);
}

#[test]
fn multi_map_and_wait_queue_preserve_per_fdu_map_id_and_tfdf_header() {
    // req: COP-010, LNK-042, LNK-043, USLP-013
    let map0 = MapConfig::new(
        scid(),
        vcid(),
        UslpMapId::new(0).unwrap(),
        SecurityLayout::NONE,
    );
    let map1 = MapConfig::new(
        scid(),
        vcid(),
        UslpMapId::new(1).unwrap(),
        SecurityLayout::NONE,
    );
    let t = VcTable::<1, 2>::new(physical(true), &[vc(params())], &[map0, map1]).unwrap();
    let target = Fop1Target::uslp(physical(true), vc(params()), &[map0, map1]).unwrap();
    let mut f = Engine::new(Fop1Config {
        target,
        t1_initial: Duration::from_micros(1_000),
        transmission_limit: NonZeroU8::new(3).unwrap(),
        timeout_type: TimeoutType::Tt0,
        sliding_window_k: NonZeroU8::MIN, // K = 1 forces the second AD request onto Wait_Queue
        ad_repetitions: NonZeroU8::MIN,
        bc_repetitions: NonZeroU8::MIN,
    })
    .unwrap();
    let (next, _, _) = go(&f, directive(Directive::InitiateAdWithoutClcwCheck));
    f = next;
    let tfdf0 = TfdfHeader {
        rule: TfdzRule::NoSegmentation,
        upid: Upid::Packets,
    };
    let tfdf1 = TfdfHeader {
        rule: TfdzRule::StartingSegment,
        upid: Upid::OctetStream,
    };
    let (next, frame0, _) = go(
        &f,
        Fop1Input::RequestAd {
            handle: 1,
            fdu: UslpFdu::new(map0.map_id(), tfdf0, &[0x11, 0x22]),
        },
    );
    f = next;
    let frame0 = frame0.unwrap();
    let d0 = UslpFrame::decode(&frame0, &t).unwrap();
    assert_eq!(
        (d0.map_id(), d0.tfdf_header(), d0.tfdz()),
        (map0.map_id(), tfdf0, &[0x11, 0x22][..])
    );

    // Complete lower-layer transmit of frame 0; window is still full (K = 1, N(R) = 0, V(S) = 1).
    let (next, _, _) = go(
        &f,
        Fop1Input::TransmitDone {
            kind: FrameKind::Ad,
            accepted: true,
        },
    );
    f = next;

    // Second request on MAP 1 with rule StartingSegment sits on Wait_Queue.
    let (next, frame1_wait, _) = go(
        &f,
        Fop1Input::RequestAd {
            handle: 2,
            fdu: UslpFdu::new(map1.map_id(), tfdf1, &[0x33, 0x44, 0x55]),
        },
    );
    f = next;
    assert!(frame1_wait.is_none());
    assert!(f.wait_queue_occupied());

    // Acknowledge frame 0 (N(R) = 1): Wait_Queue entry is dequeued with its MAP 1 + tfdf1 intact.
    let (_, frame1, _) = go(&f, Fop1Input::Clcw(clcw(1)));
    let frame1 = frame1.unwrap();
    let d1 = UslpFrame::decode(&frame1, &t).unwrap();
    assert_eq!(
        (d1.map_id(), d1.tfdf_header(), d1.tfdz()),
        (map1.map_id(), tfdf1, &[0x33, 0x44, 0x55][..])
    );
}
