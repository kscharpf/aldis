//! Bounds, refusals, reconfiguration, housekeeping, and the decisions of OI-78 for the
//! `FrameReceiver` (LNK-002, LNK-003, LNK-050…LNK-054, LNK-074, LNK-075, LNK-077, LNK-079,
//! LNK-080, LNK-081, API-053, API-056, API-057, API-058).
#![expect(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::as_conversions,
    unused_must_use,
    reason = "tests fail loudly by design"
)]

use ccsds_aos::{AosEdition, AosPhysicalChannelConfig};
use ccsds_core::engine::OutRange;
use ccsds_core::field;
use ccsds_core::ids::{MapId, VcId};
use ccsds_core::ocf::Ocf;
use ccsds_core::{ErrorKind, PhysicalChannel};
use ccsds_link::receiver::{
    AosChannel, AosContent, AosVc, CallerDiscardReason, ChannelScope, CopInEffect, DeliveryService,
    DiscardReason, FRAME_RECEIVER_MAX_ACTIONS, FrameReceiver, FrameReceiverConfig, MapSet,
    PlainFrame, ReceiverChannel, ReceiverInput, ReceiverOutput, ReceiverVcParams, TcChannel, TcVc,
    TmChannel, TmContent, TmVc, UslpChannel, UslpVc, VcEntry, VcService,
};
use ccsds_tc::PhysicalChannelConfig as TcPhysicalChannelConfig;
use ccsds_tm::{DataFieldContent, FshLen, TmPhysicalChannelConfig, TmVirtualChannelConfig};
use ccsds_uslp::{PhysicalChannelConfig as UslpPhysicalChannelConfig, TransferFrameType};
mod support;

use ccsds_testkit::strategies;
use ccsds_testkit::strategies::proptest::prelude::*;
use ccsds_testkit::strategies::proptest::test_runner::RngSeed;

/// Failing cases are saved here and replayed first.
const REGRESSIONS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/proptest-regressions/frame_receiver.txt"
);

const LEN: usize = 40;
const CLCW: [u8; 4] = [0x01, 0x04, 0x08, 0x05];
const REPORT2: [u8; 4] = [0x80, 0x11, 0x22, 0x33];

// ---- frame builders (no FECF: the receivers of these tests configure none) ----

fn tm_frame(
    vc: u8,
    mc: u8,
    vcc: u8,
    fhp: u16,
    sync: bool,
    fsh: &[u8],
    ocf: Option<[u8; 4]>,
) -> Vec<u8> {
    let w0 = (0x123u16 << 4) | (u16::from(vc) << 1) | u16::from(ocf.is_some());
    let w2 = (u16::from(!fsh.is_empty()) << 15) | (u16::from(sync) << 14) | (3 << 11) | fhp;
    let mut f = w0.to_be_bytes().to_vec();
    f.extend([mc, vcc]);
    f.extend(w2.to_be_bytes());
    f.extend(fsh);
    f.resize(LEN - ocf.map_or(0, |_| 4), 0x55);
    f.extend(ocf.into_iter().flatten());
    f
}

fn aos_frame(
    vc: u8,
    count: u32,
    cycle: Option<u8>,
    replay: bool,
    ocf: Option<[u8; 4]>,
    data: &[u8],
) -> Vec<u8> {
    let mut f = vec![0x40, vc];
    f.extend(&count.to_be_bytes()[1..]);
    f.push((u8::from(replay) << 7) | (u8::from(cycle.is_some()) << 6) | cycle.unwrap_or(0));
    f.extend([0xA1, 0xA2]);
    f.extend(data);
    f.resize(LEN - ocf.map_or(0, |_| 4), 0x77);
    f.extend(ocf.into_iter().flatten());
    f
}

fn uslp_frame(
    vc: u8,
    map: u8,
    bypass: bool,
    control: bool,
    count: Option<(u8, u64)>,
    ocf: Option<[u8; 4]>,
) -> Vec<u8> {
    let top = (0b1100u32 << 28) | (0x1234 << 12) | (u32::from(vc) << 5) | (u32::from(map) << 1);
    let (len, value) = count.unwrap_or((0, 0));
    let flags =
        (u8::from(bypass) << 7) | (u8::from(control) << 6) | (u8::from(ocf.is_some()) << 3) | len;
    let mut f = top.to_be_bytes().to_vec();
    f.extend((LEN as u16 - 1).to_be_bytes());
    f.push(flags);
    f.extend(&value.to_be_bytes()[8 - usize::from(len)..]);
    // The Insert Zone, then the TFDF Header of a fixed-length TFDZ: rule 000, UPID 0, First
    // Header Pointer 0; of an OID frame, rule 001, Only Idle Data, and a Last Valid Octet
    // Pointer to the last octet of the TFDZ (732.1 §4.1.4.1.8–9).
    f.extend([0xB1, 0xB2]);
    let header_at = f.len();
    f.extend([0x00, 0x00, 0x00]);
    f.resize(LEN - ocf.map_or(0, |_| 4), 0x33);
    if vc == 63 {
        let last = u16::try_from(f.len() - header_at - 3 - 1).unwrap();
        f[header_at] = 0x3F;
        f[header_at + 1..header_at + 3].copy_from_slice(&last.to_be_bytes());
    }
    f.extend(ocf.into_iter().flatten());
    f
}

fn tc_frame(vc: u8) -> Vec<u8> {
    tc_frame_of(vc, LEN, false, false)
}

/// A TC frame of `len` octets (232.0 §4.1.2): Type-AD (`bypass` false), Type-BD, or Type-BC.
fn tc_frame_of(vc: u8, len: usize, bypass: bool, control: bool) -> Vec<u8> {
    let w1 = (u16::from(vc) << 10) | (len as u16 - 1);
    let mut f = vec![(u8::from(bypass) << 5) | (u8::from(control) << 4), 0x2A];
    f.extend(w1.to_be_bytes());
    f.push(0);
    // A Control Command of 00 is Unlock (232.0 §4.1.3.3.4); the data of a Type-D frame is 0x11.
    f.resize(len, if control { 0x00 } else { 0x11 });
    f
}

/// A variable-length USLP frame of `len` octets, VCF Count Length 1.
fn uslp_variable_frame(vc: u8, map: u8, len: usize, count: u8) -> Vec<u8> {
    let top = (0b1100u32 << 28) | (0x1234 << 12) | (u32::from(vc) << 5) | (u32::from(map) << 1);
    let mut f = top.to_be_bytes().to_vec();
    f.extend((len as u16 - 1).to_be_bytes());
    // The TFDF Header: rule 111 (no segmentation), UPID 5.
    f.extend([0x01, count, 0xE5]);
    f.resize(len, 0x44);
    f
}

/// A truncated USLP frame (Annex D) on VC 1, MAP 0, which the codec holds with a truncated frame
/// length of the octets given (6 to 32), as a caller that serves truncated frames on that VC has.
///
/// # Errors
/// The codec's error for a frame it refuses.
fn truncated_uslp(
    octets: &[u8],
) -> ccsds_core::Result<ccsds_core::Plain<ccsds_uslp::UslpFrame<'_>>> {
    use ccsds_core::SecuritySlices;
    use ccsds_core::security::{NoSecurity, SecurityLayout};
    use ccsds_uslp::{
        MapConfig, PhysicalChannelConfig as UslpPhysical, TransferFrameType, TruncatedFrameLen,
        UslpFrame, UslpMapId, UslpSpacecraftId, UslpVcId, VcConfig, VcParams, VcTable,
    };

    let pc = UslpPhysical::new(TransferFrameType::Variable, 40, 0, false)?;
    let mut params = VcParams::new(TransferFrameType::Variable);
    params.truncated_frame_len = Some(TruncatedFrameLen::new(octets.len())?);
    let (scid, vc, map) = (
        UslpSpacecraftId::try_from(0x1234)?,
        UslpVcId::try_from(1)?,
        UslpMapId::try_from(0)?,
    );
    let table = VcTable::<1, 1>::new(
        pc,
        &[VcConfig::new(scid, vc, params)?],
        &[MapConfig::new(scid, vc, map, SecurityLayout::NONE)],
    )?;
    UslpFrame::decode(octets, &table)?.into_plain(NoSecurity)
}

// ---- receivers ----

type Rx = FrameReceiver<8>;

fn vc<const B: u32>(n: u8) -> VcId<B> {
    VcId::<B>::new(n).unwrap()
}

fn tm_channel(len: usize, fecf: bool, ocf: DeliveryService, fsh: DeliveryService) -> TmChannel {
    TmChannel::new(TmPhysicalChannelConfig::new(len, fecf).unwrap(), ocf, fsh)
}

fn aos_channel(len: usize, insert_zone_len: usize, fhec: bool, fecf: bool) -> AosChannel {
    AosChannel::new(
        AosPhysicalChannelConfig::new(len, fhec, insert_zone_len, fecf, AosEdition::Issue5)
            .unwrap(),
    )
}

fn uslp_channel(
    len: usize,
    insert_zone_len: usize,
    fecf: bool,
    ocf: DeliveryService,
) -> UslpChannel {
    UslpChannel::new(
        UslpPhysicalChannelConfig::new(TransferFrameType::Fixed, len, insert_zone_len, fecf)
            .unwrap(),
        ocf,
    )
    .unwrap()
}

fn uslp_variable(len: usize, ocf: DeliveryService) -> UslpChannel {
    UslpChannel::new(
        UslpPhysicalChannelConfig::new(TransferFrameType::Variable, len, 0, false).unwrap(),
        ocf,
    )
    .unwrap()
}

/// A TM VC of the receiver: the codec's configuration of VC `id` that carries what `content`
/// says (the receiver serves it unless `content` is `Unserved`), with an OCF if `ocf`, and a
/// Secondary Header of `fsh` octets if given (M6 plan WP-2c).
fn tm_vc(id: u8, content: TmContent, ocf: bool, fsh: Option<u8>) -> TmVc {
    let carried = match content {
        TmContent::Vca => DataFieldContent::VcaSdu,
        TmContent::Packets | TmContent::Unserved => DataFieldContent::Packets,
    };
    let mut config = TmVirtualChannelConfig::new(vc(id), carried);
    if ocf {
        config = config.with_ocf();
    }
    if let Some(len) = fsh {
        config = config.with_fsh(FshLen::new(len).unwrap());
    }
    TmVc::new(config, content != TmContent::Unserved)
}

fn tm_entry(id: u8, content: TmContent, ocf: bool, fsh: Option<u8>) -> VcEntry {
    VcEntry::tm(vc(id), tm_vc(id, content, ocf, fsh))
}

fn tc_channel(len: usize, fecf: bool) -> TcChannel {
    TcChannel::new(TcPhysicalChannelConfig::new(len, fecf).unwrap())
}

fn tm_config(ocf: DeliveryService, fsh: DeliveryService) -> FrameReceiverConfig<8> {
    FrameReceiverConfig::new(
        ReceiverChannel::Tm(tm_channel(LEN, false, ocf, fsh)),
        &[
            tm_entry(0, TmContent::Packets, false, None),
            tm_entry(1, TmContent::Vca, false, None),
            tm_entry(5, TmContent::Unserved, true, Some(2)),
        ],
    )
    .unwrap()
}

fn tm() -> Rx {
    Rx::new(tm_config(DeliveryService::Vc, DeliveryService::Vc))
}

fn aos_config(fhec: bool) -> FrameReceiverConfig<8> {
    FrameReceiverConfig::new(
        ReceiverChannel::Aos(aos_channel(LEN, 2, fhec, false)),
        &[
            VcEntry::aos(vc(1), AosVc::new(AosContent::Packets, true)),
            VcEntry::aos(vc(2), AosVc::new(AosContent::Vca, false)),
            VcEntry::aos(vc(3), AosVc::new(AosContent::Bitstream, false)),
            VcEntry::aos(vc(5), AosVc::new(AosContent::Unserved, false)),
        ],
    )
    .unwrap()
}

fn aos() -> Rx {
    Rx::new(aos_config(false))
}

fn uslp_config() -> FrameReceiverConfig<8> {
    let maps = |m: &[u8]| {
        MapSet::new(
            &m.iter()
                .map(|&n| MapId::<4>::new(n).unwrap())
                .collect::<Vec<_>>(),
        )
    };
    FrameReceiverConfig::new(
        ReceiverChannel::Uslp(uslp_channel(LEN, 2, false, DeliveryService::Mc)),
        &[
            VcEntry::uslp(
                vc(1),
                UslpVc::new(maps(&[0, 2]), CopInEffect::Disabled, VcService::Served),
            ),
            VcEntry::uslp(
                vc(2),
                UslpVc::new(maps(&[0]), CopInEffect::Enabled, VcService::Served),
            ),
            VcEntry::uslp(
                vc(3),
                UslpVc::new(maps(&[0]), CopInEffect::Disabled, VcService::Unserved),
            ),
        ],
    )
    .unwrap()
}

fn uslp() -> Rx {
    Rx::new(uslp_config())
}

fn tc() -> Rx {
    Rx::new(
        FrameReceiverConfig::new(
            ReceiverChannel::Tc(tc_channel(LEN, false)),
            &[
                VcEntry::tc(vc(1), TcVc::SERVED),
                VcEntry::tc(vc(2), TcVc::UNSERVED),
            ],
        )
        .unwrap(),
    )
}

type Out = Vec<ReceiverOutput>;

/// The `Plain` frame of `octets` for `rx`: the codec decodes it first (RS-023).
fn plain_of<'a, const V: usize>(rx: &FrameReceiver<V>, octets: &'a [u8]) -> ReceiverInput<'a, V> {
    ReceiverInput::Frame(support::plain(rx.config(), octets).unwrap())
}

fn feed<const V: usize>(rx: &mut FrameReceiver<V>, frame: &[u8]) -> Out {
    try_feed(rx, frame).unwrap()
}

/// The outputs of the frame, or the error of the codec or of the receiver.
fn try_feed<const V: usize>(
    rx: &mut FrameReceiver<V>,
    frame: &[u8],
) -> Result<Out, ccsds_core::Error> {
    let mut area = vec![0u8; rx.config().area_len()];
    let plain = support::plain(rx.config(), frame)?;
    rx.step(ReceiverInput::Frame(plain), area.as_mut_slice())
        .map(|a| a.iter().copied().collect())
}

fn refused<const V: usize>(rx: &mut FrameReceiver<V>, frame: &[u8]) -> ccsds_core::Error {
    try_feed(rx, frame).unwrap_err()
}

const fn is_gap(o: &ReceiverOutput, missing: u64) -> bool {
    matches!(o, ReceiverOutput::FrameGap { missing: m, .. } if *m == missing)
}

// ---- LNK-074: the worst cases ----

#[test]
#[expect(
    clippy::cognitive_complexity,
    reason = "flat worst-case action-bound assertions across link protocols"
)]
fn the_worst_case_of_each_protocol_returns_exactly_the_bound() {
    // req: LNK-074, LNK-050, LNK-051, LNK-053, API-057
    assert_eq!(FRAME_RECEIVER_MAX_ACTIONS, 5);
    // TM: a frame for a configured VC that is not served, after a gap of the MC and of the VC:
    // MC gap, VC gap, FSH, OCF, FrameDiscarded.
    let mut rx = tm();
    feed(&mut rx, &tm_frame(5, 0, 0, 0, true, &[1, 9], Some(CLCW)));
    let out = feed(&mut rx, &tm_frame(5, 2, 2, 0, true, &[1, 9], Some(CLCW)));
    assert_eq!(out.len(), 5);
    assert!(out.iter().take(2).all(|o| is_gap(o, 1)));
    assert!(matches!(out[2], ReceiverOutput::FshSdu { .. }));
    assert!(matches!(out[3], ReceiverOutput::Ocf { .. }));
    assert!(matches!(
        out[4],
        ReceiverOutput::FrameDiscarded {
            reason: DiscardReason::NotServed,
            ..
        }
    ));
    // A served TM frame has five too: two gaps, FSH, OCF, field.
    let config = FrameReceiverConfig::<8>::new(
        ReceiverChannel::Tm(tm_channel(
            LEN,
            false,
            DeliveryService::Vc,
            DeliveryService::Vc,
        )),
        &[tm_entry(0, TmContent::Packets, true, Some(2))],
    )
    .unwrap();
    let mut rx = Rx::new(config);
    feed(&mut rx, &tm_frame(0, 0, 0, 0, false, &[1, 9], Some(CLCW)));
    let out = feed(&mut rx, &tm_frame(0, 2, 2, 0, false, &[1, 9], Some(CLCW)));
    assert_eq!(out.len(), 5);
    assert!(matches!(
        out[4],
        ReceiverOutput::DataField { gap: true, .. }
    ));

    // AOS: a rejected frame has VC count, Insert SDU, FrameDiscarded; a served one has four.
    let mut rx = aos();
    feed(&mut rx, &aos_frame(5, 0, None, false, None, &[]));
    let out = feed(&mut rx, &aos_frame(5, 2, None, false, None, &[]));
    assert_eq!(out.len(), 3);
    assert!(is_gap(&out[0], 1) && matches!(out[1], ReceiverOutput::InsertSdu { .. }));
    feed(&mut rx, &aos_frame(1, 0, None, false, Some(CLCW), &[0, 0]));
    let out = feed(&mut rx, &aos_frame(1, 2, None, false, Some(CLCW), &[0, 0]));
    assert_eq!(out.len(), 4);
    assert!(matches!(
        out[3],
        ReceiverOutput::DataField { gap: true, .. }
    ));

    // USLP: a known VC that is not served, with a gap: VC count, Insert SDU, OCF, FrameDiscarded.
    let mut rx = uslp();
    feed(
        &mut rx,
        &uslp_frame(3, 0, false, false, Some((1, 4)), Some(CLCW)),
    );
    let out = feed(
        &mut rx,
        &uslp_frame(3, 0, false, false, Some((1, 6)), Some(CLCW)),
    );
    assert_eq!(out.len(), 4);
    assert!(is_gap(&out[0], 1));
    assert!(matches!(
        out[3],
        ReceiverOutput::FrameDiscarded {
            reason: DiscardReason::NotServed,
            ..
        }
    ));
    // ... and a served one: gap, Insert SDU, OCF, field.
    feed(
        &mut rx,
        &uslp_frame(1, 0, false, false, Some((1, 4)), Some(CLCW)),
    );
    let out = feed(
        &mut rx,
        &uslp_frame(1, 0, false, false, Some((1, 6)), Some(CLCW)),
    );
    assert_eq!(out.len(), 4);

    // TC: one frame, one action.
    let mut rx = tc();
    assert_eq!(feed(&mut rx, &tc_frame(1)).len(), 1);
    assert_eq!(feed(&mut rx, &tc_frame(2)).len(), 1);
    assert_eq!(feed(&mut rx, &tc_frame(9)).len(), 1);
}

#[test]
fn the_other_inputs_return_at_most_one_action() {
    // req: LNK-074, LNK-053, LNK-080, LNK-003
    let mut rx = tm();
    let mut area = vec![0u8; rx.config().area_len()];
    let loss = rx
        .step(ReceiverInput::FrameLoss, area.as_mut_slice())
        .unwrap();
    assert_eq!(
        (loss.len(), loss.get(0)),
        (1, Some(&ReceiverOutput::LossFlag))
    );
    let discard = rx
        .step(
            ReceiverInput::CallerDiscard(CallerDiscardReason::Security),
            area.as_mut_slice(),
        )
        .unwrap();
    assert_eq!(
        discard.get(0),
        Some(&ReceiverOutput::FrameDiscarded {
            reason: DiscardReason::Security,
            vc: None,
            map: None
        })
    );
    let config = *rx.config();
    let reconf = rx
        .step(ReceiverInput::Reconfigure(config), area.as_mut_slice())
        .unwrap();
    assert!(reconf.is_empty());
}

// ---- LNK-075 and API-058: the area and the refusals ----

#[test]
fn an_area_shorter_than_the_bound_fails_before_any_change() {
    // req: LNK-075, API-058
    let mut rx = uslp();
    let before = rx.clone();
    let mut area = vec![0u8; rx.config().area_len() - 1];
    let frame = uslp_frame(1, 0, false, false, Some((1, 4)), None);
    let e = {
        let input = plain_of(&rx, &frame);
        rx.step(input, area.as_mut_slice())
    }
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::BufferTooSmall);
    assert_eq!(rx.status().refused.get(), 1);
    // The engine is as it was but for the refusal counter.
    let mut area = vec![0u8; rx.config().area_len()];
    let mut twin = before;
    let input = || plain_of(&rx, &frame);
    let (a, b) = (input(), input());
    assert_eq!(
        rx.step(a, area.as_mut_slice()).unwrap(),
        twin.step(b, area.as_mut_slice()).unwrap()
    );
}

#[test]
fn a_protocol_control_frame_is_copied_once_with_its_insert_zone_inside() {
    // req: LNK-075, LNK-081
    let mut rx = uslp();
    let mut area = vec![0u8; LEN];
    let frame = uslp_frame(1, 0, true, true, Some((1, 4)), None);
    let out = {
        let input = plain_of(&rx, &frame);
        rx.step(input, area.as_mut_slice())
    }
    .unwrap();
    assert_eq!(out.len(), 2);
    assert!(matches!(
        out.get(1),
        Some(ReceiverOutput::ProtocolControl { frame: r, .. }) if r.end() == LEN
    ));
    let Some(ReceiverOutput::InsertSdu { sdu, .. }) = out.get(0) else {
        panic!()
    };
    assert_eq!(sdu.slice(&area).unwrap(), &[0xB1, 0xB2]);
}

#[test]
fn a_frame_of_another_length_is_refused() {
    // req: LNK-050, LNK-079, API-058; OI-78
    let mut rx = tm();
    let mut frame = tm_frame(0, 0, 0, 0, false, &[], None);
    frame.pop();
    let e = refused(&mut rx, &frame);
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::LengthMismatch, Some(field::FRAME_LEN))
    );
    frame.extend([0, 0]);
    assert_eq!(refused(&mut rx, &frame).kind(), ErrorKind::LengthMismatch);
    assert_eq!(rx.status().frames_in.get(), 0);
    assert_eq!(rx.status().refused.get(), 2);
}

#[test]
fn the_reserved_flag_combination_of_uslp_has_no_plain_frame() {
    // req: LNK-050, API-058; OI-78 (732.1 Table 4-1)
    // The codec refuses it, so no `Plain` frame reaches the receiver (RS-023).
    let mut rx = uslp();
    let e = refused(&mut rx, &uslp_frame(1, 0, false, true, Some((1, 4)), None));
    assert_eq!(
        (e.kind(), e.field()),
        (
            ErrorKind::ReservedValue,
            Some(field::PROTOCOL_CONTROL_COMMAND_FLAG)
        )
    );
}

#[test]
fn a_tm_frame_that_contradicts_its_vc_is_refused() {
    // req: LNK-050, API-058; 132.0 §4.1.2.4.3, §4.1.2.7.2.3
    let mut rx = tm();
    let e = refused(&mut rx, &tm_frame(0, 0, 0, 0, false, &[], Some(CLCW)));
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::InvalidField, Some(field::OCF_FLAG))
    );
    let e = refused(&mut rx, &tm_frame(0, 0, 0, 0, false, &[1, 9], None));
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::InvalidField, Some(field::FSH_FLAG))
    );
    let e = refused(&mut rx, &tm_frame(5, 0, 0, 0, true, &[2, 9, 9], Some(CLCW)));
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::LengthMismatch, Some(field::FSH_LEN))
    );
    // A frame whose Secondary Header leaves no data octet is malformed, and the codec says so:
    // no `Plain` frame reaches the receiver.
    let e = refused(&mut rx, &{
        let mut f = tm_frame(2, 0, 0, 0, false, &[], None);
        f[4] |= 0x80;
        f[6] = 0x3F;
        f
    });
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::Malformed, Some(field::FSH_LEN))
    );
    // None of them counted.
    assert_eq!(rx.status().frames_in.get(), 0);
    assert_eq!(
        feed(&mut rx, &tm_frame(0, 9, 9, 0, false, &[], None)).len(),
        1
    );
}

#[test]
fn a_bitstream_pointer_beyond_the_zone_is_refused_without_a_change() {
    // req: LNK-077, API-058; OI-78
    let mut rx = aos();
    feed(&mut rx, &aos_frame(3, 0, None, false, None, &[0x3F, 0xFF]));
    // The zone is 40 - 6 - 2 - 2 = 30 octets, 240 bits; a pointer of 300 is beyond it.
    let e = refused(&mut rx, &aos_frame(3, 1, None, false, None, &[0x01, 0x2C]));
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::Malformed, Some(field::BITSTREAM_DATA_POINTER))
    );
    // The count 1 was not taken: the next frame, count 1, is in sequence.
    let out = feed(&mut rx, &aos_frame(3, 1, None, false, None, &[0x3F, 0xFF]));
    assert_eq!(out.len(), 2);
}

#[test]
fn the_valid_bits_of_a_bpdu_are_delivered_and_the_idle_bits_dropped() {
    // req: LNK-077
    let mut rx = aos();
    let mut area = vec![0u8; rx.config().area_len()];
    for (pointer, bits, last) in [
        ([0x00, 0x13], 20, 0x77),
        ([0x3F, 0xFF], 240, 0x77),
        ([0x00, 0x00], 1, 0x77),
    ] {
        let frame = aos_frame(3, 0, None, false, None, &pointer);
        let out = {
            let input = plain_of(&rx, &frame);
            rx.step(input, area.as_mut_slice())
        }
        .unwrap();
        let Some(ReceiverOutput::DataField {
            data, bit_count, ..
        }) = out.get(1)
        else {
            panic!("{out:?}");
        };
        assert_eq!(*bit_count, Some(bits));
        let octets = data.slice(&area).unwrap();
        assert_eq!(octets.len(), bits.div_ceil(8));
        let mask = if bits % 8 == 0 {
            0xFF
        } else {
            0xFFu8 << (8 - bits % 8)
        };
        assert_eq!(octets.last().copied(), Some(last & mask));
        assert_eq!(octets.last().unwrap() & !mask, 0);
        // Count 0 repeats from here on: restart the expectation by reconfiguring.
        let config = *rx.config();
        rx.step(ReceiverInput::Reconfigure(config), area.as_mut_slice())
            .unwrap();
    }
    // Every count of valid bits from 1 to 17 keeps the bits it names and zeroes the rest.
    for n in 1..=17usize {
        let pointer = u16::try_from(n - 1).unwrap().to_be_bytes();
        let frame = aos_frame(3, 0, None, false, None, &pointer);
        let config = *rx.config();
        rx.step(ReceiverInput::Reconfigure(config), area.as_mut_slice())
            .unwrap();
        let out = {
            let input = plain_of(&rx, &frame);
            rx.step(input, area.as_mut_slice())
        }
        .unwrap();
        let Some(ReceiverOutput::DataField {
            data, bit_count, ..
        }) = out.get(1)
        else {
            panic!()
        };
        assert_eq!(*bit_count, Some(n));
        let octets = data.slice(&area).unwrap();
        let ones: u32 = octets.iter().map(|b| b.count_ones()).sum();
        assert!(ones <= u32::try_from(n).unwrap());
        let mask = if n % 8 == 0 {
            0xFF
        } else {
            0xFFu8 << (8 - n % 8)
        };
        assert_eq!(octets.last().unwrap() & !mask, 0, "{n} valid bits");
        assert_eq!(octets.len(), n.div_ceil(8));
    }
    let config = *rx.config();
    rx.step(ReceiverInput::Reconfigure(config), area.as_mut_slice())
        .unwrap();
    // Only idle data: the Insert Zone is delivered, the B_PDU is dropped.
    let out = feed(&mut rx, &aos_frame(3, 0, None, false, None, &[0x3F, 0xFE]));
    assert!(matches!(out[..], [ReceiverOutput::InsertSdu { .. }]));
}

// ---- OI-78: the other decisions ----

#[test]
fn a_change_of_the_cycle_use_flag_is_a_discontinuity() {
    // req: LNK-051; OI-78
    let mut rx = aos();
    feed(&mut rx, &aos_frame(2, 7, None, false, None, &[]));
    let out = feed(&mut rx, &aos_frame(2, 8, Some(1), false, None, &[]));
    assert!(matches!(out[0], ReceiverOutput::CountDiscontinuity { .. }));
    assert!(matches!(
        out.last(),
        Some(ReceiverOutput::DataField { gap: true, .. })
    ));
    // The expectation is the new count plus one in the new mode (cycle 1, count 9).
    let out = feed(&mut rx, &aos_frame(2, 9, Some(1), false, None, &[]));
    assert!(matches!(
        out.last(),
        Some(ReceiverOutput::DataField { gap: false, .. })
    ));
    assert_eq!(rx.status().count_discontinuities.get(), 1);
}

#[test]
fn frame_loss_changes_no_count() {
    // req: LNK-053; OI-68, OI-78
    let mut rx = aos();
    feed(&mut rx, &aos_frame(2, 7, None, false, None, &[]));
    let mut area = vec![0u8; rx.config().area_len()];
    rx.step(ReceiverInput::FrameLoss, area.as_mut_slice())
        .unwrap();
    let out = feed(&mut rx, &aos_frame(2, 8, None, false, None, &[]));
    assert!(matches!(
        out.last(),
        Some(ReceiverOutput::DataField { gap: false, .. })
    ));
    assert_eq!(rx.status().frame_loss.get(), 1);
    let out = feed(&mut rx, &aos_frame(2, 10, None, false, None, &[]));
    assert!(is_gap(&out[0], 1));
}

#[test]
fn a_raw_frame_gives_its_insert_zone_at_the_fixed_offset() {
    // req: LNK-079; OI-78
    let raw = |rx: &mut Rx, f: &[u8]| {
        let mut area = vec![0u8; rx.config().area_len()];
        let out = rx.step(ReceiverInput::RawFrame(f), area.as_mut_slice())?;
        Ok::<_, ccsds_core::Error>((out, area))
    };
    // AOS: the replay flag of a header the caller rejected is not passed on.
    let mut rx = Rx::new(aos_config(false).with_raw_frames(true).unwrap());
    let (out, area) = raw(&mut rx, &aos_frame(1, 0, None, true, None, &[])).unwrap();
    let Some(ReceiverOutput::InsertSdu { sdu, replay }) = out.get(0) else {
        panic!()
    };
    assert_eq!(
        (sdu.slice(&area).unwrap(), *replay),
        (&[0xA1, 0xA2][..], None)
    );
    assert_eq!(rx.status().raw_frames_in.get(), 1);
    // ... after the FHEC when the channel has one.
    let mut rx = Rx::new(aos_config(true).with_raw_frames(true).unwrap());
    let mut frame = aos_frame(1, 0, None, false, None, &[]);
    frame.splice(6..6, [0xEE, 0xEE]);
    frame.truncate(LEN);
    let (out, area) = raw(&mut rx, &frame).unwrap();
    let Some(ReceiverOutput::InsertSdu { sdu, .. }) = out.get(0) else {
        panic!()
    };
    assert_eq!(sdu.slice(&area).unwrap(), &[0xA1, 0xA2]);
    // USLP: the Insert Zone follows a header of 7 octets; a frame that has a VCF Count is
    // refused, because its offset would follow a field of the rejected header (OI-78).
    let mut rx = Rx::new(uslp_config().with_raw_frames(true).unwrap());
    let frame = uslp_frame(1, 0, false, false, None, None);
    let mut area = vec![0u8; rx.config().area_len()];
    let out = rx
        .step(ReceiverInput::RawFrame(&frame), area.as_mut_slice())
        .unwrap();
    let Some(ReceiverOutput::InsertSdu { sdu, replay }) = out.get(0) else {
        panic!()
    };
    assert_eq!(
        (sdu.slice(&area).unwrap(), *replay),
        (&[0xB1, 0xB2][..], None)
    );
    let counted = uslp_frame(1, 0, false, false, Some((3, 5)), None);
    let e = rx
        .step(ReceiverInput::RawFrame(&counted), area.as_mut_slice())
        .unwrap_err();
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::InvalidField, Some(field::VCF_COUNT_LEN))
    );
    assert_eq!(rx.status().raw_frames_in.get(), 1);
}

#[test]
fn a_raw_frame_is_refused_when_the_option_is_off_or_the_length_is_wrong() {
    // req: LNK-079; OI-73
    let mut area = vec![0u8; LEN];
    let mut rx = aos();
    let frame = aos_frame(1, 0, None, false, None, &[]);
    let e = rx
        .step(ReceiverInput::RawFrame(&frame), area.as_mut_slice())
        .unwrap_err();
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::InvalidConfig, Some(field::RAW_FRAMES))
    );
    let mut rx = Rx::new(aos_config(false).with_raw_frames(true).unwrap());
    let e = rx
        .step(ReceiverInput::RawFrame(&frame[1..]), area.as_mut_slice())
        .unwrap_err();
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::LengthMismatch, Some(field::FRAME_LEN))
    );
    // TM and TC have no Insert Zone: the option stays off.
    let mut rx = tm();
    let e = rx
        .step(ReceiverInput::RawFrame(&frame), area.as_mut_slice())
        .unwrap_err();
    assert_eq!(e.field(), Some(field::RAW_FRAMES));
    assert_eq!(rx.status().refused.get(), 1);
}

#[test]
fn a_channel_without_an_insert_zone_delivers_none() {
    // req: LNK-053
    let config = FrameReceiverConfig::<2>::new(
        ReceiverChannel::Aos(aos_channel(LEN, 0, false, false)),
        &[VcEntry::aos(vc(1), AosVc::new(AosContent::Vca, false))],
    )
    .unwrap();
    let mut rx = FrameReceiver::<2>::new(config);
    let out = feed(&mut rx, &aos_frame(1, 0, None, false, None, &[]));
    assert!(matches!(out[..], [ReceiverOutput::DataField { .. }]));
    assert!(config.with_raw_frames(true).is_err());
    // Only a protocol with an Insert Zone has an offset for a raw frame.
    let rx_tm = tm_channel(LEN, false, DeliveryService::None, DeliveryService::None);
    let rx_tc = tc_channel(LEN, false);
    assert!(!rx_tm.physical().variable_length());
    assert!(rx_tc.physical().variable_length());
    assert_eq!(rx_tm.physical().insert_zone_len(), 0);
    assert_eq!(rx_tc.physical().insert_zone_len(), 0);
    let tc_cfg = FrameReceiverConfig::<2>::new(
        ReceiverChannel::Tc(rx_tc),
        &[VcEntry::tc(vc(1), TcVc::SERVED)],
    )
    .unwrap();
    assert_eq!(
        tc_cfg.with_raw_frames(true).unwrap_err().field(),
        Some(field::RAW_FRAMES)
    );
}

// ---- LNK-050: frames of varying length ----

#[test]
fn tc_frames_vary_in_length_up_to_the_maximum() {
    // req: LNK-050, LNK-081; 232.0 §2.3.1
    let mut rx = tc();
    let mut area = vec![0u8; rx.config().area_len()];
    // Type-AD, Type-BD, and a Type-BC control command of 6 octets (a Control Command of 1 octet
    // after the 5-octet header; no FECF here), shorter than the maximum.
    for (len, bypass, control) in [(12, false, false), (9, true, false), (6, true, true)] {
        let frame = tc_frame_of(1, len, bypass, control);
        let out = {
            let input = plain_of(&rx, &frame);
            rx.step(input, area.as_mut_slice())
        }
        .unwrap();
        let Some(ReceiverOutput::TcFrame { frame: r, .. }) = out.get(0) else {
            panic!("{out:?}")
        };
        assert_eq!(r.slice(&area).unwrap(), &frame[..]);
    }
    // Above the maximum of the receiver's configuration (the codec's maximum is the frame's).
    let e = refused(&mut rx, &tc_frame_of(1, LEN + 1, false, false));
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::LengthMismatch, Some(field::FRAME_LEN))
    );
    // Below the header, or not the length the header gives: the codec refuses, and no `Plain`
    // frame reaches the receiver (RS-023).
    for frame in [tc_frame_of(1, 5, false, false), vec![0, 0, 4], {
        let mut f = tc_frame_of(1, 12, false, false);
        f.pop();
        f
    }] {
        assert!(support::plain(rx.config(), &frame).is_err());
    }
}

#[test]
fn a_tc_configuration_needs_a_data_field_and_stays_within_the_maximum() {
    // req: LNK-050, API-040; 232.0 Tables 5-1 to 5-3, CMN-041
    // The physical channel's managed parameters check the length (WP-2c): 232.0 Table 5-1.
    let build = |len: usize, fecf: bool| {
        TcPhysicalChannelConfig::new(len, fecf).map(|physical| {
            FrameReceiverConfig::<2>::new(
                ReceiverChannel::Tc(TcChannel::new(physical)),
                &[VcEntry::tc(vc(1), TcVc::SERVED)],
            )
            .unwrap()
        })
    };
    assert_eq!(
        build(5, false).unwrap_err().field(),
        Some(field::MAX_FRAME_LEN)
    );
    assert!(build(6, false).is_ok());
    assert!(build(8, true).is_ok() && build(7, true).is_err());
    assert!(build(1024, false).is_ok());
    assert_eq!(
        build(1025, false).unwrap_err().kind(),
        ErrorKind::InvalidConfig
    );
}

#[test]
fn a_truncated_uslp_frame_is_not_served() {
    // req: LNK-050, API-058; 732.1 §4.1.2.6, Annex D; OI-48
    let maps = MapSet::new(&[MapId::<4>::new(0).unwrap()]);
    let config = FrameReceiverConfig::<4>::new(
        ReceiverChannel::Uslp(uslp_variable(LEN, DeliveryService::Mc)),
        &[VcEntry::uslp(
            vc(1),
            UslpVc::new(maps, CopInEffect::Disabled, VcService::Served),
        )],
    )
    .unwrap();
    let mut rx = FrameReceiver::<4>::new(config);
    // Any length, from the 6 octets of the shortest truncated frame (Table 5-3).
    for len in [6, 12] {
        // The 4-octet header with the End of Frame Primary Header Flag, then the TFDF Header
        // (rule 111, UPID 5) and data.
        let mut frame = uslp_variable_frame(1, 0, len, 4)[..4].to_vec();
        frame[3] |= 1;
        frame.push(0xE5);
        frame.resize(len, 0x44);
        let mut twin = rx.clone();
        // The codec decodes it on a VC with a truncated frame length of its own.
        let plain = PlainFrame::Uslp(truncated_uslp(&frame).unwrap());
        let mut area = vec![0u8; rx.config().area_len()];
        let e = rx
            .step(ReceiverInput::Frame(plain), area.as_mut_slice())
            .unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (
                ErrorKind::InvalidField,
                Some(field::END_OF_FRAME_PRIMARY_HEADER_FLAG)
            )
        );
        // The refusal changed nothing but its counter: a twin that refused another input is
        // equal (API-058).
        let again = ReceiverInput::Frame(PlainFrame::Uslp(truncated_uslp(&frame).unwrap()));
        assert!(twin.step(again, &mut []).is_err());
        assert_eq!(twin, rx);
    }
}

#[test]
fn variable_length_uslp_frames_are_routed_by_their_own_length() {
    // req: LNK-050, LNK-051; 732.1 §4.1.2.7
    let maps = MapSet::new(&[MapId::<4>::new(0).unwrap()]);
    let config = FrameReceiverConfig::<4>::new(
        ReceiverChannel::Uslp(uslp_variable(LEN, DeliveryService::Mc)),
        &[VcEntry::uslp(
            vc(1),
            UslpVc::new(maps, CopInEffect::Disabled, VcService::Served),
        )],
    )
    .unwrap();
    let ReceiverChannel::Uslp(uslp_ch) = config.channel() else {
        panic!("expected USLP channel")
    };
    assert!(uslp_ch.is_variable() && uslp_ch.insert_zone_len() == 0);
    assert!(config.with_raw_frames(true).is_err());
    let mut rx = FrameReceiver::<4>::new(config);
    let out = feed(&mut rx, &uslp_variable_frame(1, 0, 12, 4));
    let Some(ReceiverOutput::DataField { data, .. }) = out.first() else {
        panic!("{out:?}")
    };
    assert_eq!(data.len(), 4);
    let out = feed(&mut rx, &uslp_variable_frame(1, 0, 20, 6));
    assert!(is_gap(&out[0], 1));
    // A protocol control frame of a channel without an Insert Zone is delivered whole alone.
    let mut control = uslp_variable_frame(1, 0, 12, 8);
    control[6] = 0xC1;
    let out = feed(&mut rx, &control);
    assert!(matches!(out[..], [ReceiverOutput::ProtocolControl { .. }]));
    // The flag on an OID frame does not make it a protocol control frame.
    let oid = uslp_frame(63, 0, true, true, Some((1, 9)), None);
    let mut other = uslp();
    assert!(matches!(
        feed(&mut other, &oid)[..],
        [ReceiverOutput::InsertSdu { .. }]
    ));
    // A frame above the maximum of the receiver's configuration (the codec's maximum is the
    // frame's own length).
    assert_eq!(
        refused(&mut rx, &uslp_variable_frame(1, 0, LEN + 1, 7)).kind(),
        ErrorKind::LengthMismatch
    );
    // A frame with a count and no data octet, one shorter than its header, and one not the
    // length its header gives: the codec refuses them (RS-023).
    for bad in [
        uslp_variable_frame(1, 0, 8, 7),
        uslp_variable_frame(1, 0, 6, 7),
        {
            let mut f = uslp_variable_frame(1, 0, 12, 7);
            f.pop();
            f
        },
    ] {
        assert!(support::plain(rx.config(), &bad).is_err());
    }
}

// ---- LNK-050…LNK-054 beyond the vectors ----

#[test]
fn the_replay_flag_is_passed_on_every_delivered_part() {
    // req: LNK-054
    let mut rx = aos();
    let out = feed(&mut rx, &aos_frame(1, 0, None, true, Some(CLCW), &[0, 0]));
    assert_eq!(out.len(), 3);
    for o in &out {
        #[expect(
            clippy::wildcard_enum_match_arm,
            reason = "a test names the output kinds it expects; any other fails the test"
        )]
        let replay = match o {
            ReceiverOutput::InsertSdu { replay, .. }
            | ReceiverOutput::Ocf { replay, .. }
            | ReceiverOutput::DataField { replay, .. } => *replay,
            other => panic!("{other:?}"),
        };
        assert_eq!(replay, Some(true));
    }
}

#[test]
fn the_ocf_is_classified_and_delivered_for_its_scope() {
    // req: LNK-053
    let mut rx = Rx::new(tm_config(DeliveryService::Mc, DeliveryService::None));
    let out = feed(&mut rx, &tm_frame(5, 0, 0, 0, true, &[1, 9], Some(REPORT2)));
    // The FSH is not delivered (no service); the OCF is a Type-2 Report of the master channel.
    assert!(matches!(
        out[..],
        [
            ReceiverOutput::Ocf {
                scope: ChannelScope::MasterChannel,
                ocf: Ocf::ProjectSpecific(_),
                ..
            },
            ReceiverOutput::FrameDiscarded { .. }
        ]
    ));
    let out = feed(&mut rx, &tm_frame(5, 1, 1, 0, true, &[1, 9], Some(CLCW)));
    assert!(matches!(
        out[0],
        ReceiverOutput::Ocf {
            ocf: Ocf::Clcw(_),
            ..
        }
    ));
}

#[test]
fn a_gap_flag_stays_until_a_data_field_is_delivered() {
    // req: LNK-051, LNK-061
    let mut rx = tm();
    feed(&mut rx, &tm_frame(1, 0, 0, 0, true, &[], None));
    let out = feed(&mut rx, &tm_frame(1, 1, 3, 0, true, &[], None));
    assert!(matches!(
        out[..],
        [
            ReceiverOutput::FrameGap { .. },
            ReceiverOutput::DataField { gap: true, .. }
        ]
    ));
    let out = feed(&mut rx, &tm_frame(1, 2, 4, 0, true, &[], None));
    assert!(matches!(
        out.last(),
        Some(ReceiverOutput::DataField { gap: false, .. })
    ));
    // A gap on a VC that is not served flags nothing.
    feed(&mut rx, &tm_frame(5, 3, 0, 0, true, &[1, 9], Some(CLCW)));
    feed(&mut rx, &tm_frame(5, 4, 5, 0, true, &[1, 9], Some(CLCW)));
    assert_eq!(rx.status().gaps.get(), 2);
}

#[test]
fn an_oid_frame_of_uslp_and_aos_is_counted_and_untracked() {
    // req: LNK-052
    let mut rx = uslp();
    let out = feed(
        &mut rx,
        &uslp_frame(63, 0, false, false, Some((1, 9)), Some(CLCW)),
    );
    assert!(matches!(
        out[..],
        [ReceiverOutput::InsertSdu { .. }, ReceiverOutput::Ocf { .. }]
    ));
    assert_eq!(
        feed(
            &mut rx,
            &uslp_frame(63, 0, false, false, Some((1, 2)), None)
        )
        .len(),
        1
    );
    assert_eq!(rx.status().oid_frames.get(), 2);
    assert_eq!(
        rx.status().count_discontinuities.get() + rx.status().gaps.get(),
        0
    );
    let mut rx = aos();
    feed(&mut rx, &aos_frame(63, 9, None, false, None, &[]));
    feed(&mut rx, &aos_frame(63, 2, None, false, None, &[]));
    assert_eq!(rx.status().oid_frames.get(), 2);
}

#[test]
fn a_tc_frame_is_delivered_whole() {
    // req: LNK-081
    let mut rx = tc();
    let frame = tc_frame(1);
    let mut area = vec![0u8; LEN];
    let out = {
        let input = plain_of(&rx, &frame);
        rx.step(input, area.as_mut_slice())
    }
    .unwrap();
    let Some(ReceiverOutput::TcFrame { vc: v, frame: r }) = out.get(0) else {
        panic!()
    };
    assert_eq!((*v, r.slice(&area).unwrap()), (1, &frame[..]));
    assert_eq!(*r, OutRange::new(0, LEN));
}

// ---- LNK-050, API-017: a frame of a channel the codec does not hold reaches the counter ----

#[test]
fn a_frame_of_an_unconfigured_channel_is_decoded_and_counted() {
    // req: LNK-050, API-017, RS-023
    fn last_is_unknown<const V: usize>(rx: &mut FrameReceiver<V>, frame: &[u8]) -> bool {
        matches!(
            feed(rx, frame).last(),
            Some(ReceiverOutput::FrameDiscarded {
                reason: DiscardReason::UnknownChannel,
                ..
            })
        )
    }
    let mut aos = aos();
    assert!(last_is_unknown(
        &mut aos,
        &aos_frame(20, 0, None, false, None, &[0, 0])
    ));
    let mut tc = tc();
    assert!(last_is_unknown(&mut tc, &tc_frame(9)));
    let mut uslp = uslp();
    assert!(last_is_unknown(
        &mut uslp,
        &uslp_frame(9, 0, false, false, Some((1, 4)), None)
    ));
    for n in [
        aos.status().unknown_channel.get(),
        tc.status().unknown_channel.get(),
        uslp.status().unknown_channel.get(),
    ] {
        assert_eq!(n, 1);
    }
}

// ---- LNK-002, LNK-003, API-056: housekeeping ----

#[test]
fn counters_count_and_persist_across_a_reconfiguration() {
    // req: LNK-002, LNK-003, LNK-050, LNK-080, API-056
    let mut rx = tm();
    feed(&mut rx, &tm_frame(0, 0, 0, 0, false, &[], None));
    feed(&mut rx, &tm_frame(4, 1, 0, 0, false, &[], None));
    feed(&mut rx, &tm_frame(5, 2, 0, 0, true, &[1, 9], Some(CLCW)));
    let mut area = vec![0u8; rx.config().area_len()];
    for reason in [
        CallerDiscardReason::CrcMismatch,
        CallerDiscardReason::HeaderUncorrectable,
        CallerDiscardReason::Security,
    ] {
        rx.step(ReceiverInput::CallerDiscard(reason), area.as_mut_slice())
            .unwrap();
    }
    let s = *rx.status();
    assert_eq!(
        (
            s.frames_in.get(),
            s.unknown_channel.get(),
            s.not_served.get()
        ),
        (3, 1, 1)
    );
    assert_eq!(
        (
            s.crc_mismatch.get(),
            s.header_uncorrectable.get(),
            s.security.get()
        ),
        (1, 1, 1)
    );
    // The expected counts restart; the counters stay.
    let config = *rx.config();
    rx.step(ReceiverInput::Reconfigure(config), area.as_mut_slice())
        .unwrap();
    let out = feed(&mut rx, &tm_frame(0, 200, 77, 0, false, &[], None));
    assert_eq!(out.len(), 1);
    assert_eq!(rx.status().frames_in.get(), 4);
    assert_eq!(rx.status().unknown_channel.get(), 1);
    // Reconfiguring to another channel serves it at once.
    let other = FrameReceiverConfig::<8>::new(
        ReceiverChannel::Tm(tm_channel(
            LEN,
            false,
            DeliveryService::None,
            DeliveryService::None,
        )),
        &[tm_entry(4, TmContent::Vca, false, None)],
    )
    .unwrap();
    rx.step(ReceiverInput::Reconfigure(other), area.as_mut_slice())
        .unwrap();
    assert_eq!(rx.vcs().collect::<Vec<_>>(), [4]);
    assert!(matches!(
        feed(&mut rx, &tm_frame(4, 0, 0, 0, true, &[], None))[..],
        [ReceiverOutput::DataField { .. }]
    ));
}

// ---- LNK-078-style configuration errors ----

#[test]
fn a_configuration_is_checked_where_it_is_built() {
    // req: API-040, RS-020, LNK-079
    let wide_vc = tm_vc(1, TmContent::Vca, false, None);
    let channel_of = |len, fecf| {
        ReceiverChannel::Tm(tm_channel(
            len,
            fecf,
            DeliveryService::None,
            DeliveryService::None,
        ))
    };
    let channel = channel_of(LEN, false);
    let one = [VcEntry::tm(vc(1), wide_vc)];
    // The physical channel's managed parameters refuse a frame with no data field.
    let e = TmPhysicalChannelConfig::new(7, true).unwrap_err();
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::InvalidConfig, Some(field::FRAME_LEN))
    );
    assert!(FrameReceiverConfig::<8>::new(channel_of(9, true), &one).is_ok());
    let twice = [one[0], one[0]];
    let e = FrameReceiverConfig::<8>::new(channel, &twice).unwrap_err();
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::InvalidConfig, Some(field::VC_ID))
    );
    let e = FrameReceiverConfig::<1>::new(
        channel,
        &[
            one[0],
            VcEntry::tm(vc(2), tm_vc(2, TmContent::Vca, false, None)),
        ],
    )
    .unwrap_err();
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::CapacityExceeded, Some(field::VC_ID))
    );
    // A VC whose OCF and Secondary Header do not fit.
    let wide = tm_vc(1, TmContent::Vca, true, Some(64));
    let e = FrameReceiverConfig::<8>::new(channel_of(60, false), &[VcEntry::tm(vc(1), wide)])
        .unwrap_err();
    assert_eq!(e.field(), Some(field::FRAME_LEN));
    let v = tm_vc(1, TmContent::Packets, true, Some(64));
    assert_eq!(
        (v.content(), v.ocf(), v.fsh_len()),
        (TmContent::Packets, true, Some(64))
    );
    // The entry's VC is the VC of the codec's configuration the parameters embed.
    assert_eq!(v.config().vcid(), vc(1));
    let e = FrameReceiverConfig::<8>::new(channel, &[VcEntry::tm(vc(2), v)]).unwrap_err();
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::InvalidConfig, Some(field::VC_ID))
    );
    // Raw frames need an Insert Zone.
    let e = tm_config(DeliveryService::Vc, DeliveryService::Vc)
        .with_raw_frames(true)
        .unwrap_err();
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::InvalidConfig, Some(field::RAW_FRAMES))
    );
    assert!(
        tm_config(DeliveryService::Vc, DeliveryService::Vc)
            .with_raw_frames(false)
            .is_ok()
    );
    assert_config_accessors();
}

fn assert_config_accessors() {
    let config = aos_config(true).with_raw_frames(true).unwrap();
    assert!(config.raw_frames() && !config.fecf());
    assert_eq!((config.frame_len(), config.area_len()), (LEN, LEN));
    assert!(matches!(
        config.channel(),
        ReceiverChannel::Aos(aos_ch) if (aos_ch.insert_zone_len(), aos_ch.fhec()) == (2, true)
    ));
    assert_eq!(config.vcs().count(), 4);
    let entry = config.vcs().next().unwrap();
    assert_eq!(entry.vc(), 1);
    assert!(matches!(
        entry.params(),
        ReceiverVcParams::Aos(aos_vc) if (aos_vc.content(), aos_vc.ocf()) == (AosContent::Packets, true)
    ));
    let channel = tm_channel(LEN, false, DeliveryService::Mc, DeliveryService::Vc);
    assert_eq!(
        (channel.ocf(), channel.fsh()),
        (DeliveryService::Mc, DeliveryService::Vc)
    );
    let channel = uslp_channel(LEN, 3, false, DeliveryService::Vc);
    assert_eq!(
        (channel.insert_zone_len(), channel.ocf()),
        (3, DeliveryService::Vc)
    );
    let p = UslpVc::new(
        MapSet::new(&[MapId::<4>::new(2).unwrap()]),
        CopInEffect::Enabled,
        VcService::Unserved,
    );
    assert!(p.cop() && !p.served() && p.maps().contains(MapId::<4>::new(2).unwrap()));
    assert!(!p.maps().contains(MapId::<4>::new(3).unwrap()));
    assert!(TcVc::SERVED.served() && !TcVc::UNSERVED.served());
    // The other value of each flag.
    assert!(!aos_config(true).raw_frames());
    assert!(matches!(
        config.vcs().nth(1).unwrap().params(),
        ReceiverVcParams::Aos(aos_vc1) if !aos_vc1.ocf()
    ));
    assert!(!tm_vc(1, TmContent::Vca, false, None).ocf());
    let q = UslpVc::new(MapSet::default(), CopInEffect::Disabled, VcService::Served);
    assert!(!q.cop() && q.served());
    assert!(!MapSet::default().contains(MapId::<4>::new(0).unwrap()));
}

#[test]
fn a_frame_too_short_for_its_parts_is_refused_by_the_configuration() {
    // req: LNK-078, API-040, LNK-075
    let frame_len = |e: ccsds_core::Error| (e.kind(), e.field());
    let refused = (ErrorKind::InvalidConfig, Some(field::FRAME_LEN));
    // AOS: the header, the Insert Zone, the FECF, and one octet of data field are checked by the
    // physical channel's managed parameters (WP-2c); the OCF of a VC by the receiver.
    let aos = |len, fecf, ocf| {
        let physical = AosPhysicalChannelConfig::new(len, false, 0, fecf, AosEdition::Issue5)?;
        FrameReceiverConfig::<8>::new(
            ReceiverChannel::Aos(AosChannel::new(physical)),
            &[VcEntry::aos(vc(1), AosVc::new(AosContent::Packets, ocf))],
        )
    };
    assert_eq!(frame_len(aos(6, false, false).unwrap_err()), refused);
    assert!(aos(7, false, false).is_ok());
    assert_eq!(frame_len(aos(8, true, false).unwrap_err()), refused);
    assert!(aos(9, true, false).is_ok());
    assert_eq!(frame_len(aos(10, false, true).unwrap_err()), refused);
    assert!(aos(11, false, true).is_ok());
    // USLP: the 7-octet primary header, the TFDF Header, one octet of data, and the FECF; the
    // codec's minimum frame is 9 octets (732.1 Table 5-1).
    let uslp = |len, fecf| {
        let physical = UslpPhysicalChannelConfig::new(TransferFrameType::Fixed, len, 0, fecf)?;
        FrameReceiverConfig::<8>::new(
            ReceiverChannel::Uslp(UslpChannel::new(physical, DeliveryService::None)?),
            &[VcEntry::uslp(
                vc(1),
                UslpVc::new(MapSet::default(), CopInEffect::Disabled, VcService::Served),
            )],
        )
    };
    assert_eq!(frame_len(uslp(8, false).unwrap_err()), refused);
    assert!(uslp(9, false).is_ok());
    assert_eq!(frame_len(uslp(9, true).unwrap_err()), refused);
    assert!(uslp(10, true).is_ok());
}

#[test]
fn a_uslp_frame_without_a_count_leaves_the_expected_count_alone() {
    // req: LNK-051
    let mut rx = uslp();
    feed(&mut rx, &uslp_frame(1, 0, false, false, None, None));
    // The first count of the VC is not compared with anything.
    let out = feed(&mut rx, &uslp_frame(1, 0, false, false, Some((1, 5)), None));
    assert!(matches!(
        out.last(),
        Some(ReceiverOutput::DataField { gap: false, .. })
    ));
    assert_eq!(rx.status().count_discontinuities.get(), 0);
}

// ---- API-058, API-053, GEN-020: any input, no panic, no InternalError ----

fn check_out<const V: usize>(rx: &mut FrameReceiver<V>, frame: &[u8]) -> Result<(), TestCaseError> {
    // A frame the codec refuses never reaches the engine (RS-023).
    let Ok(plain) = support::plain(rx.config(), frame) else {
        return Ok(());
    };
    let before = rx.clone();
    let mut area = vec![0u8; rx.config().area_len()];
    match rx.step(ReceiverInput::Frame(plain), area.as_mut_slice()) {
        Ok(actions) => {
            prop_assert!(actions.len() <= FRAME_RECEIVER_MAX_ACTIONS);
            for o in actions.iter() {
                #[expect(
                    clippy::wildcard_enum_match_arm,
                    reason = "a property reads the range of the outputs that carry one"
                )]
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
                    prop_assert!(r.end() <= area.len());
                }
            }
        }
        Err(e) => {
            prop_assert_ne!(e.kind(), ErrorKind::InternalError);
            // The refusal leaves the engine as it was but for its counter: a twin that
            // refused the frame for an output area of no octet equals it (API-058).
            let mut twin = before;
            let again = ReceiverInput::Frame(support::plain(twin.config(), frame).unwrap());
            prop_assert!(twin.step(again, &mut []).is_err());
            prop_assert!(twin == *rx);
        }
    }
    Ok(())
}

fn frames() -> impl Strategy<Value = Vec<Vec<u8>>> {
    // Frames of the channel length from random octets, biased toward the VCs and flags the
    // receivers are configured for.
    let frame = (
        prop::collection::vec(any::<u8>(), LEN),
        0u8..=7,
        any::<bool>(),
    )
        .prop_map(|(mut f, vc, bias)| {
            if bias {
                f[1] = (f[1] & 0xC0) | vc;
            }
            f
        });
    prop::collection::vec(frame, 1..12)
}

proptest! {
    #![proptest_config(ProptestConfig {
        // A fixed seed keeps the coverage of the library the same from run to run (VER-024).
        rng_seed: RngSeed::Fixed(0x00F2_A3E5),
        ..strategies::config(256, REGRESSIONS)
    })]

    // req: LNK-074, LNK-075, API-057, API-058, GEN-020
    #[test]
    fn no_frame_makes_a_receiver_fail_internally(fs in frames()) {
        let mut tmr = tm();
        let mut aosr = aos();
        let mut uslpr = uslp();
        let mut tcr = tc();
        for f in &fs {
            check_out(&mut tmr, f)?;
            check_out(&mut aosr, f)?;
            check_out(&mut uslpr, f)?;
            check_out(&mut tcr, f)?;
            // The same octets as a USLP frame with random flags.
            let mut g = f.clone();
            g[0] = 0xC0 | (g[0] & 0x0F);
            check_out(&mut uslpr, &g)?;
        }
    }
}

#[test]
fn a_gap_and_a_discontinuity_never_come_together_for_one_counter() {
    // req: LNK-051, LNK-074 (the bound argument: a counter yields one action)
    let mut rx = tm();
    feed(&mut rx, &tm_frame(0, 10, 10, 0, false, &[], None));
    let out = feed(&mut rx, &tm_frame(0, 10, 10, 0, false, &[], None));
    assert_eq!(
        out.iter()
            .filter(|o| matches!(o, ReceiverOutput::CountDiscontinuity { .. }))
            .count(),
        2
    );
    assert_eq!(out.len(), 3);
}

#[test]
fn a_channel_reports_the_physical_channel_it_embeds() {
    // req: LNK-078, LNK-050
    let none = DeliveryService::None;
    assert_eq!(
        tm_channel(LEN, true, none, none).physical().frame_len(),
        LEN
    );
    assert!(tc_channel(LEN, true).physical().fecf());
    assert_eq!(
        aos_channel(LEN, 3, false, true)
            .physical()
            .insert_zone_len(),
        3
    );
    assert_eq!(
        uslp_channel(LEN, 3, true, none)
            .physical()
            .insert_zone_len(),
        3
    );
    assert!(uslp_variable(LEN, none).is_variable());
}

// ---- SDLS-verified frames through FrameReceiver ----

struct XorSdlsHook {
    layout: ccsds_core::security::SecurityLayout,
    mask: u8,
}

impl ccsds_core::security::SecurityHook for XorSdlsHook {
    fn layout(&self) -> ccsds_core::security::HookLayout {
        ccsds_core::security::HookLayout::Exact(self.layout)
    }

    fn protect(
        &mut self,
        _: &ccsds_core::security::FrameCtx,
        frame: &mut [u8],
        fields: &ccsds_core::security::SecuredFields,
    ) -> ccsds_core::Result<()> {
        frame[fields.header()].fill(0xA5);
        for b in &mut frame[fields.data()] {
            *b ^= self.mask;
        }
        frame[fields.trailer()].fill(0x5A);
        Ok(())
    }

    fn verify(
        &mut self,
        _: &ccsds_core::security::FrameCtx,
        frame: &mut [u8],
        fields: &ccsds_core::security::SecuredFields,
    ) -> ccsds_core::Result<core::ops::Range<usize>> {
        if !frame[fields.header()].iter().all(|&b| b == 0xA5)
            || !frame[fields.trailer()].iter().all(|&b| b == 0x5A)
        {
            return Err(ccsds_core::Error::new(ErrorKind::Security));
        }
        for b in &mut frame[fields.data()] {
            *b ^= self.mask;
        }
        Ok(fields.data())
    }
}

#[test]
fn sdls_verified_tm_frame_recovers_data_field() {
    // req: LNK-050, API-070, API-074, RS-023
    use ccsds_core::Plain;
    use ccsds_core::ids::SpacecraftId;
    use ccsds_core::security::{FrameCtx, SecuredFields, SecurityLayout};
    use ccsds_tm::{
        DataFieldStatus, McFrameCount, PacketOffset, PacketPointer, TmFrame, TmFrameFields,
        TmMasterChannelConfig, TmPlan, VcFrameCount,
    };

    let scid = SpacecraftId::<10>::new(0x123).unwrap();
    let vcid = VcId::<3>::new(1).unwrap();
    let sec = SecurityLayout::new(4, 8).unwrap();
    let pc = TmPhysicalChannelConfig::new(64, true).unwrap();
    let vc_cfg = TmVirtualChannelConfig::new(vcid, DataFieldContent::Packets).with_security(sec);
    let mc = TmMasterChannelConfig::new(pc, scid, None, false)
        .with_vc(vc_cfg)
        .unwrap();

    let ctx = FrameCtx::Tm { scid, vcid };
    let mut hook = XorSdlsHook {
        layout: sec,
        mask: 0x3C,
    };
    let payload = b"TM-SDLS-PAYLOAD!";

    let mut buf = [0_u8; 64];
    let fields = TmFrameFields::new(
        vcid,
        McFrameCount::new(1),
        VcFrameCount::new(1),
        DataFieldStatus::Packets(PacketPointer::StartsAt(PacketOffset::try_from(0).unwrap())),
    );
    let mut writer = TmPlan::begin(&mut buf, &mc, &fields).unwrap();
    writer.data_mut()[..payload.len()].copy_from_slice(payload);
    let len = writer.protect(&mut hook, &ctx).unwrap().finalize().len();
    assert_eq!(len, 64);

    // 6-octet primary header, 4-octet sec header, 44-octet data field, 8-octet sec trailer, 2-octet FECF.
    let sec_fields = SecuredFields::adjacent(6, 4, 64 - 6 - 4 - 8 - 2, 8);
    let plain = Plain::verify_with(&mut hook, &ctx, &mut buf[..len], &sec_fields, true, |b| {
        TmFrame::decode_with(b, &pc, &mc)
    })
    .unwrap();

    let cfg = FrameReceiverConfig::<4>::new(
        ReceiverChannel::Tm(TmChannel::new(
            pc,
            DeliveryService::None,
            DeliveryService::None,
        )),
        &[VcEntry::tm(vcid, TmVc::new(vc_cfg, true))],
    )
    .unwrap();
    let mut rx = FrameReceiver::new(cfg);
    let mut out = vec![0_u8; 128];
    let actions = rx
        .step(
            ReceiverInput::Frame(PlainFrame::Tm(plain)),
            out.as_mut_slice(),
        )
        .unwrap();
    let delivered = actions
        .iter()
        .find_map(|a| {
            if let ReceiverOutput::DataField { vc, data, .. } = a
                && *vc == vcid.get()
            {
                Some(data.slice(&out).unwrap())
            } else {
                None
            }
        })
        .unwrap();
    assert_eq!(delivered.len(), 44);
    assert_eq!(&delivered[..payload.len()], payload);
}

#[test]
fn sdls_verified_aos_frame_recovers_data_field() {
    // req: LNK-050, API-070, API-074, RS-023
    use ccsds_aos::{
        AosFrame, AosFrameFields, AosPlan, AosVirtualChannelConfig,
        DataFieldContent as AosDataContent, PacketOffset as AosPacketOffset,
        PacketPointer as AosPacketPointer, PduHeader, VcFrameCount as AosVcFrameCount,
        VcTable as AosVcTable,
    };
    use ccsds_core::Plain;
    use ccsds_core::ids::SpacecraftId;
    use ccsds_core::security::{FrameCtx, SecuredFields, SecurityLayout};

    let scid = SpacecraftId::<10>::new(0x155).unwrap();
    let vcid = VcId::<6>::new(3).unwrap();
    let sec = SecurityLayout::new(4, 8).unwrap();
    let pc = AosPhysicalChannelConfig::new(64, true, 2, true, AosEdition::Issue5).unwrap();
    let vc_cfg = AosVirtualChannelConfig::new(scid, vcid, AosDataContent::Mpdu)
        .unwrap()
        .with_security(sec);
    let table = AosVcTable::<2>::new(pc, &[vc_cfg]).unwrap();

    let ctx = FrameCtx::Aos { scid, vcid };
    let mut hook = XorSdlsHook {
        layout: sec,
        mask: 0x5A,
    };
    let payload = b"AOS-SDLS-PAYLOAD";

    let mut buf = [0_u8; 64];
    let fields = AosFrameFields::new(
        scid,
        vcid,
        AosVcFrameCount::try_from(1).unwrap(),
        PduHeader::Mpdu(AosPacketPointer::StartsAt(
            AosPacketOffset::try_from(0).unwrap(),
        )),
    );
    let mut writer = AosPlan::begin(&mut buf, &pc, &table, &fields).unwrap();
    writer.secondary_mut().copy_from_slice(&[0xB1, 0xB2]);
    writer.data_mut()[..payload.len()].copy_from_slice(payload);
    let len = writer.protect(&mut hook, &ctx).unwrap().finalize().len();
    assert_eq!(len, 64);

    // 8-octet primary+FHEC, 2-octet insert zone, 4-octet sec header, 40-octet data (2-octet M_PDU hdr + 38-octet zone), 8-octet sec trailer, 2-octet FECF.
    let sec_fields = SecuredFields::adjacent(10, 4, 64 - 10 - 4 - 8 - 2, 8);
    let plain = Plain::verify_with(&mut hook, &ctx, &mut buf[..len], &sec_fields, true, |b| {
        AosFrame::decode(b, &pc, &table)
    })
    .unwrap();

    let cfg = FrameReceiverConfig::<4>::new(
        ReceiverChannel::Aos(AosChannel::new(pc)),
        &[VcEntry::aos(vcid, AosVc::new(AosContent::Packets, false))],
    )
    .unwrap();
    let mut rx = FrameReceiver::new(cfg);
    let mut out = vec![0_u8; 128];
    let actions = rx
        .step(
            ReceiverInput::Frame(PlainFrame::Aos(plain)),
            out.as_mut_slice(),
        )
        .unwrap();
    let insert = actions
        .iter()
        .find_map(|a| {
            if let ReceiverOutput::InsertSdu { sdu, .. } = a {
                Some(sdu.slice(&out).unwrap())
            } else {
                None
            }
        })
        .unwrap();
    assert_eq!(insert, &[0xB1, 0xB2]);
    let delivered = actions
        .iter()
        .find_map(|a| {
            if let ReceiverOutput::DataField { vc, data, .. } = a
                && *vc == vcid.get()
            {
                Some(data.slice(&out).unwrap())
            } else {
                None
            }
        })
        .unwrap();
    assert_eq!(delivered.len(), 40);
    // First 2 octets are the M_PDU header (FHP = 0); payload follows immediately.
    assert_eq!(&delivered[2..2 + payload.len()], payload);
}

#[test]
fn sdls_verified_uslp_frame_recovers_data_field() {
    // req: LNK-050, API-070, API-074, RS-023
    use ccsds_core::Plain;
    use ccsds_core::security::{FrameCtx, SecuredFields, SecurityLayout};
    use ccsds_uslp::{
        FrameContent as UslpFrameContent, FrameFields as UslpFrameFields, FrameKind, MapConfig,
        SecurityScope, SourceOrDestination, TfdfHeader, TfdzRule, Upid, UslpFrame, UslpMapId,
        UslpPlan, UslpSpacecraftId, UslpVcId, VcConfig, VcParams, VcTable,
    };

    let scid = UslpSpacecraftId::new(0x1234).unwrap();
    let vcid = UslpVcId::new(2).unwrap();
    let map_id = UslpMapId::new(5).unwrap();
    let sec = SecurityLayout::new(6, 12).unwrap();
    let pc = UslpPhysicalChannelConfig::new(TransferFrameType::Variable, 128, 0, true).unwrap();
    let mut vc_params = VcParams::new(TransferFrameType::Variable);
    vc_params.security = SecurityScope::PerMap;
    let table = VcTable::<2, 1>::new(
        pc,
        &[VcConfig::new(scid, vcid, vc_params).unwrap()],
        &[MapConfig::new(scid, vcid, map_id, sec)],
    )
    .unwrap();

    let ctx = FrameCtx::Uslp {
        scid,
        vcid,
        map_id: Some(map_id),
    };
    let mut hook = XorSdlsHook {
        layout: sec,
        mask: 0x69,
    };
    let payload = b"USLP-SDLS-PAYLOAD";

    let mut buf = [0_u8; 128];
    let fields = UslpFrameFields {
        spacecraft_id: scid,
        source_or_destination: SourceOrDestination::Destination,
        vc_id: vcid,
        map_id,
        kind: FrameKind::Expedited,
        vcf_count: 0,
    };
    let content = UslpFrameContent {
        tfdf: TfdfHeader {
            rule: TfdzRule::OctetStream,
            upid: Upid::OctetStream,
        },
        insert_zone: &[],
        ocf: None,
    };
    let mut writer = UslpPlan::begin(&mut buf, &table, fields, content, payload.len()).unwrap();
    writer.data_mut()[..payload.len()].copy_from_slice(payload);
    let len = writer
        .protect(payload.len(), &mut hook, &ctx)
        .unwrap()
        .finalize()
        .len();

    // 7-octet primary header (vcf_count_len = 0), 6-octet sec header, TFDF (1-octet hdr + payload), 12-octet sec trailer, 2-octet FECF.
    let tfdf_len = len - 7 - 6 - 12 - 2;
    let sec_fields = SecuredFields::adjacent(7, 6, tfdf_len, 12);
    let plain = Plain::verify_with(&mut hook, &ctx, &mut buf[..len], &sec_fields, true, |b| {
        UslpFrame::decode(b, &table)
    })
    .unwrap();

    let cfg = FrameReceiverConfig::<4>::new(
        ReceiverChannel::Uslp(UslpChannel::new(pc, DeliveryService::None).unwrap()),
        &[VcEntry::uslp(
            vcid,
            UslpVc::new(
                MapSet::new(&[map_id]),
                CopInEffect::Disabled,
                VcService::Served,
            ),
        )],
    )
    .unwrap();
    let mut rx = FrameReceiver::new(cfg);
    let mut out = vec![0_u8; 128];
    let actions = rx
        .step(
            ReceiverInput::Frame(PlainFrame::Uslp(plain)),
            out.as_mut_slice(),
        )
        .unwrap();
    let delivered = actions
        .iter()
        .find_map(|a| {
            if let ReceiverOutput::DataField { vc, data, .. } = a
                && *vc == vcid.get()
            {
                Some(data.slice(&out).unwrap())
            } else {
                None
            }
        })
        .unwrap();
    assert_eq!(delivered.len(), tfdf_len);
    // First octet is the 1-octet TFDF header (OctetStream); payload follows immediately.
    assert_eq!(&delivered[1..], payload);
}

#[test]
fn aos_fhec_corrected_header_drives_routing_and_counting() {
    // req: LNK-050, LNK-051; 732.0 §4.3.7.2; #708
    use ccsds_aos::{
        AosFrame, AosFrameContent, AosFrameFields, AosVirtualChannelConfig,
        DataFieldContent as AosDataFieldContent, FrameCountCycle, PduHeader, VcFrameCount, VcTable,
        encode,
    };
    use ccsds_core::SecuritySlices;
    use ccsds_core::ids::SpacecraftId;
    use ccsds_core::security::NoSecurity;

    let pc = AosPhysicalChannelConfig::new(LEN, true, 2, true, AosEdition::Issue5).unwrap();
    let scid = SpacecraftId::<10>::new(0x155).unwrap();
    let vc1 = vc(1);
    let vc2 = vc(2);
    let vcs = VcTable::<2>::try_from_iter(
        pc,
        [
            AosVirtualChannelConfig::new(scid, vc1, AosDataFieldContent::VcaSdu),
            AosVirtualChannelConfig::new(scid, vc2, AosDataFieldContent::VcaSdu),
        ],
    )
    .unwrap();

    let encode_vc1 = |count: u32| {
        // 8-octet header (6 + 2 FHEC), 2-octet Insert Zone, 2-octet FECF => 28-octet data field.
        let data = [0x42_u8; LEN - 8 - 2 - 2];
        let mut fields = AosFrameFields::new(
            scid,
            vc1,
            VcFrameCount::new(count).unwrap(),
            PduHeader::None,
        );
        fields.cycle = Some(FrameCountCycle::new(1).unwrap());
        let mut content = AosFrameContent::new(&data);
        content.insert_zone = &[0xA1, 0xA2];
        let mut buf = vec![0_u8; LEN];
        assert_eq!(
            encode(&pc, &vcs, &fields, &content, buf.as_mut_slice()).unwrap(),
            LEN
        );
        buf
    };

    let cfg = FrameReceiverConfig::<4>::new(
        ReceiverChannel::Aos(AosChannel::new(pc)),
        &[
            VcEntry::aos(vc1, AosVc::new(AosContent::Vca, false)),
            VcEntry::aos(vc2, AosVc::new(AosContent::Vca, false)),
        ],
    )
    .unwrap();
    let mut rx = FrameReceiver::new(cfg);

    let step = |rx: &mut FrameReceiver<4>, wire: &[u8]| {
        let decoded = AosFrame::decode(wire, &pc, &vcs).unwrap();
        assert_eq!(decoded.vcid(), vc1);
        let plain = decoded.into_plain(NoSecurity).unwrap();
        let mut area = vec![0_u8; rx.config().area_len()];
        rx.step(
            ReceiverInput::Frame(PlainFrame::Aos(plain)),
            area.as_mut_slice(),
        )
        .unwrap()
    };

    let delivered_vc1 = |out: &ccsds_core::engine::Actions<
        ReceiverOutput,
        FRAME_RECEIVER_MAX_ACTIONS,
    >| {
        out.iter().any(|a| {
                matches!(a, ReceiverOutput::DataField { vc, gap: false, replay: Some(false), .. } if *vc == vc1.get())
            })
    };

    // 1. Single-bit flip in VCID (1 -> raw 17, an unknown VC): FHEC corrects back to VC 1.
    let mut f0 = encode_vc1(0);
    f0[1] ^= 0x10;
    let out0 = step(&mut rx, &f0);
    assert!(delivered_vc1(&out0), "expected VC 1, got {out0:?}");
    assert!(
        !out0
            .iter()
            .any(|a| matches!(a, ReceiverOutput::FrameDiscarded { .. }))
    );

    // 2. Flip in VCID (1 -> raw 2, another configured VC): must still route to VC 1, not VC 2.
    let mut f1 = encode_vc1(1);
    f1[1] ^= 0x03;
    let out1 = step(&mut rx, &f1);
    assert!(
        delivered_vc1(&out1),
        "expected VC 1 (not VC 2), got {out1:?}"
    );

    // 3. Flip Replay Flag (octet 5 bit 7) + Cycle (octet 5 low nibble, same 2 symbols):
    // FHEC restores replay=false and cycle=1, so VC 1's counter advances from 1 -> 2 without gap.
    let mut f2 = encode_vc1(2);
    f2[5] ^= 0x81;
    let out2 = step(&mut rx, &f2);
    assert!(delivered_vc1(&out2), "expected replay=false, got {out2:?}");

    // Confirm the counter actually advanced to 2 by sending count 4 (expecting a gap of 1).
    let out4 = step(&mut rx, &encode_vc1(4));
    assert!(
        out4.iter().any(|a| matches!(
            a,
            ReceiverOutput::FrameGap { scope: ChannelScope::VirtualChannel(vc), missing: 1 }
                if *vc == vc1.get()
        )),
        "expected 1-frame gap on VC 1 after count 2 -> 4, got {out4:?}"
    );
}
