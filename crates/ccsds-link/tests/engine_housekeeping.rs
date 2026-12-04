//! Housekeeping, reconfiguration, bounds, and refusals of the `PacketGenerator` and the
//! `PacketExtractor` on the shared link types (LNK-002, LNK-003, LNK-010, LNK-015, LNK-074,
//! LNK-075, LNK-078, API-052, API-053, API-056, API-058).
#![expect(
    clippy::unwrap_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    unused_must_use,
    reason = "tests fail loudly by design, and many steps are run for their effect on the state"
)]

use ccsds_aos::AosEdition;
use ccsds_core::ErrorKind;
use ccsds_core::field;
use ccsds_core::ids::{MapId, PacketVersion, VcId};
use ccsds_core::time::{Duration, Instant};
use ccsds_link::common::{IdlePacketKind, IdlePolicy, Qos, ValidPvns};
use ccsds_link::extractor::{
    EXTRACTOR_MAX_ACTIONS, ExtractionError, ExtractorInput, ExtractorOutput, FieldIn,
    PacketExtractor, PacketExtractorConfig, PacketRun,
};
use ccsds_link::generator::{
    GeneratorInput, GeneratorOutput, PACKET_GENERATOR_MAX_ACTIONS, PacketGenerator,
    PacketGeneratorConfig,
};
use ccsds_link::protocol::{
    AosParams, LinkProtocol, PacketChannel, PacketProtocolConfig, UslpParams,
};
use ccsds_tm::FirstHeaderPointer;
use ccsds_uslp::Upid;

const T0: Instant = Instant::from_micros(0);

type Gen = PacketGenerator<24, 64>;
type Ext = PacketExtractor<100, 24>;

/// A Space Packet of `total` octets (at least 7), APID 1, count 0, data `fill`.
fn spp(total: usize, fill: u8) -> Vec<u8> {
    let mut p = vec![0x00, 0x01, 0xC0, 0x00];
    p.extend_from_slice(&u16::try_from(total - 7).unwrap().to_be_bytes());
    p.resize(total, fill);
    p
}

const fn tm_channel() -> PacketChannel {
    PacketChannel::Tm {
        vc: VcId::<3>::new(1).unwrap(),
    }
}

fn tm_config(field_len: usize) -> PacketGeneratorConfig {
    PacketGeneratorConfig::new(tm_channel(), field_len, ValidPvns::BOTH, 64).unwrap()
}

fn tm_gen() -> Gen {
    Gen::new(tm_config(24)).unwrap()
}

fn release(g: &mut Gen, now: Instant) -> Vec<u8> {
    let mut out = [0u8; 24];
    let a = g.step(GeneratorInput::Release, now, &mut out).unwrap();
    match a.get(0) {
        Some(GeneratorOutput::DataField(f)) => f.field.slice(&out).unwrap().to_vec(),
        other => panic!("no field: {other:?}"),
    }
}

fn ext_config() -> PacketExtractorConfig {
    PacketExtractorConfig::new(PacketProtocolConfig::Tm, ValidPvns::BOTH, 40).unwrap()
}

const fn field_in(field: &[u8], pointer: u16) -> ExtractorInput<'_> {
    ExtractorInput::DataField(FieldIn {
        field,
        header_pointer: Some(pointer),
        gap: false,
    })
}

#[test]
fn the_generator_counts_what_it_does() {
    // req: LNK-002, API-056
    let mut g = tm_gen();
    let mut out = [0u8; 24];
    assert_eq!(g.status().queue.current(), 0);
    // 20 octets: 20 in the field, then 40 more: 4 in the field, 36 queued (a packet of 40 split).
    g.step(GeneratorInput::SubmitPacket(&spp(20, 1)), T0, &mut out)
        .unwrap();
    g.step(GeneratorInput::SubmitPacket(&spp(40, 2)), T0, &mut out)
        .unwrap();
    let s = *g.status();
    assert_eq!(s.packets_in.get(), 2);
    assert_eq!((s.field.current(), s.queue.current()), (24, 36));
    assert_eq!((s.field.high_water(), s.queue.high_water()), (24, 36));
    // A refused packet and a WouldBlock count, and change nothing else.
    let before = g.clone();
    let bad = g
        .step(
            GeneratorInput::SubmitPacket(&[0x20, 0, 0, 0, 0, 0, 0]),
            T0,
            &mut out,
        )
        .unwrap_err();
    assert_eq!(bad.kind(), ErrorKind::InvalidField);
    let blocked = g
        .step(GeneratorInput::SubmitPacket(&spp(40, 3)), T0, &mut out)
        .unwrap_err();
    assert_eq!(blocked.kind(), ErrorKind::WouldBlock);
    let s = *g.status();
    assert_eq!((s.refused.get(), s.would_block.get()), (1, 1));
    assert_eq!(g.config(), before.config());
    assert_eq!(
        (s.field.current(), s.queue.current(), s.packets_in.get()),
        (24, 36, 2)
    );
    // Two releases: the full field, then the rest completed by idle packets at the deadline.
    release(&mut g, T0);
    assert_eq!(g.status().queue.current(), 12);
    assert_eq!(g.status().fields_out.get(), 1);
    assert_eq!(g.status().queue.high_water(), 36);
}

#[test]
fn reconfigure_discards_and_keeps_the_counters() {
    // req: LNK-003, LNK-002
    let mut g = tm_gen();
    let mut out = [0u8; 24];
    g.step(GeneratorInput::SubmitPacket(&spp(30, 1)), T0, &mut out)
        .unwrap();
    let a = g
        .step(GeneratorInput::Reconfigure(tm_config(20)), T0, &mut out)
        .unwrap();
    assert_eq!(a.get(0), Some(&GeneratorOutput::Discarded { octets: 30 }));
    assert_eq!(a.len(), PACKET_GENERATOR_MAX_ACTIONS);
    let s = g.status();
    assert_eq!((s.packets_in.get(), s.discarded_octets.get()), (1, 30));
    assert_eq!((s.field.current(), s.queue.current()), (0, 0));
    assert_eq!(g.config().field_len(), 20);
    assert!(g.next_deadline().is_none());
    // Nothing held: no notification.
    let a = g
        .step(GeneratorInput::Reconfigure(tm_config(20)), T0, &mut out)
        .unwrap();
    assert!(a.is_empty());
    // A configuration that does not fit the capacities is refused and changes nothing.
    g.step(GeneratorInput::SubmitPacket(&spp(8, 1)), T0, &mut out)
        .unwrap();
    let e = g
        .step(GeneratorInput::Reconfigure(tm_config(25)), T0, &mut out)
        .unwrap_err();
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::CapacityExceeded, Some(field::FIELD_LEN))
    );
    assert_eq!(g.status().field.current(), 8);
    assert_eq!(g.config().field_len(), 20);
}

#[test]
fn the_generator_refuses_what_the_blue_book_forbids() {
    // req: LNK-078
    let ch = tm_channel();
    let bad =
        |field_len, pvns, max| PacketGeneratorConfig::new(ch, field_len, pvns, max).unwrap_err();
    assert_eq!(
        (
            bad(0, ValidPvns::BOTH, 64).kind(),
            bad(0, ValidPvns::BOTH, 64).field()
        ),
        (ErrorKind::InvalidConfig, Some(field::FIELD_LEN))
    );
    // The pointer of TM holds offsets up to 0x7FD: a zone of 0x7FF octets does not fit.
    assert_eq!(
        bad(0x7FF, ValidPvns::BOTH, 64).field(),
        Some(field::FIELD_LEN)
    );
    assert_eq!(
        bad(24, ValidPvns::BOTH, 0).field(),
        Some(field::MAX_PACKET_LEN)
    );
    assert!(PacketGeneratorConfig::new(ch, 0x7FE, ValidPvns::BOTH, 64).is_ok());
    // A Space Packet idle packet needs 7 octets of zone.
    assert_eq!(
        bad(6, ValidPvns::SPACE, 64).field(),
        Some(field::IDLE_PACKET_KIND)
    );
    // The default idle packet is of a kind the set holds.
    let encap = PacketGeneratorConfig::new(ch, 6, ValidPvns::ENCAPSULATION, 64);
    assert_eq!(
        encap.unwrap().idle_packet_kind(),
        IdlePacketKind::Encapsulation
    );
    // An idle packet of a PVN that is not valid.
    let e = tm_config(24)
        .with_idle(IdlePolicy::Oid, IdlePacketKind::Encapsulation, 0)
        .unwrap();
    assert!(e.valid_pvns().space());
    let only_space = PacketGeneratorConfig::new(ch, 24, ValidPvns::SPACE, 64)
        .unwrap()
        .with_idle(IdlePolicy::Oid, IdlePacketKind::Encapsulation, 0)
        .unwrap_err();
    assert_eq!(only_space.field(), Some(field::IDLE_PACKET_KIND));
    // The capacities.
    let huge = PacketGeneratorConfig::new(ch, 24, ValidPvns::BOTH, 100).unwrap();
    let e = Gen::new(huge).unwrap_err();
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::CapacityExceeded, Some(field::MAX_PACKET_LEN))
    );
    // The queue and the zone together hold the longest packet: 64 + 24 octets.
    let longest = PacketGeneratorConfig::new(ch, 24, ValidPvns::BOTH, 88).unwrap();
    assert!(Gen::new(longest).is_ok());
    let beyond = PacketGeneratorConfig::new(ch, 24, ValidPvns::BOTH, 89).unwrap();
    assert!(Gen::new(beyond).is_err());
    let e = PacketGenerator::<16, 64>::new(tm_config(24)).unwrap_err();
    assert_eq!(e.field(), Some(field::FIELD_LEN));
}

#[test]
fn an_area_too_short_fails_with_no_change() {
    // req: LNK-075, API-058
    let mut g = tm_gen();
    let mut out = [0u8; 24];
    g.step(GeneratorInput::SubmitPacket(&spp(24, 1)), T0, &mut out)
        .unwrap();
    let before = g.clone();
    let mut short = [0u8; 23];
    let e = g.step(GeneratorInput::Release, T0, &mut short).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::BufferTooSmall);
    assert_eq!(e.detail(), ccsds_core::ErrorDetail::Needed(24));
    assert_eq!(g, before);
    // The IdleField policy needs the area too.
    let idle = tm_config(24)
        .with_idle(IdlePolicy::IdleField, IdlePacketKind::SpacePacket, 0x11)
        .unwrap();
    let mut g = Gen::new(idle).unwrap();
    let e = g.step(GeneratorInput::Release, T0, &mut short).unwrap_err();
    assert_eq!(e.detail(), ccsds_core::ErrorDetail::Needed(24));
    assert_eq!(g.status().fields_out.get(), 0);
    g.step(GeneratorInput::Release, T0, &mut out).unwrap();
    assert_eq!(
        (g.status().fields_out.get(), g.status().idle_fields.get()),
        (1, 1)
    );
}

#[test]
fn timeouts_are_harmless_until_the_deadline() {
    // req: API-053, LNK-012
    let cfg = tm_config(24).with_release_deadline(Duration::from_micros(100));
    let mut g = Gen::new(cfg).unwrap();
    let mut out = [0u8; 24];
    assert!(g.next_deadline().is_none());
    g.step(GeneratorInput::Timeout, T0, &mut out).unwrap();
    g.step(
        GeneratorInput::SubmitPacket(&spp(8, 1)),
        Instant::from_micros(10),
        &mut out,
    )
    .unwrap();
    assert_eq!(g.next_deadline(), Some(Instant::from_micros(110)));
    for at in [10, 50, 109] {
        g.step(GeneratorInput::Timeout, Instant::from_micros(at), &mut out)
            .unwrap();
        assert_eq!(g.next_deadline(), Some(Instant::from_micros(110)));
        assert!(
            g.step(GeneratorInput::Release, Instant::from_micros(at), &mut out)
                .unwrap()
                .is_empty()
        );
    }
    g.step(GeneratorInput::Timeout, Instant::from_micros(110), &mut out)
        .unwrap();
    assert!(g.next_deadline().is_none());
    // Repeated Timeouts change nothing; the field is released once.
    g.step(GeneratorInput::Timeout, Instant::from_micros(500), &mut out)
        .unwrap();
    let field = release(&mut g, Instant::from_micros(500));
    assert_eq!(field.len(), 24);
}

#[test]
fn a_packet_waits_in_the_queue_behind_a_marked_field() {
    // req: LNK-012, LNK-015, LNK-011
    let cfg = tm_config(24).with_release_deadline(Duration::from_micros(10));
    let mut g = Gen::new(cfg).unwrap();
    let mut out = [0u8; 24];
    g.step(GeneratorInput::SubmitPacket(&spp(8, 1)), T0, &mut out)
        .unwrap();
    g.step(GeneratorInput::Timeout, Instant::from_micros(10), &mut out)
        .unwrap();
    // The field is releasable and takes no more octets: the packet goes to the queue.
    g.step(
        GeneratorInput::SubmitPacket(&spp(8, 2)),
        Instant::from_micros(11),
        &mut out,
    )
    .unwrap();
    assert_eq!(
        (g.status().field.current(), g.status().queue.current()),
        (8, 8)
    );
    let first = release(&mut g, Instant::from_micros(12));
    assert_eq!(&first[..8], &spp(8, 1)[..]);
    // The next field starts with the queued packet at the Release.
    assert_eq!(g.next_deadline(), Some(Instant::from_micros(22)));
    assert_eq!(g.status().queue.current(), 0);
}

#[test]
fn a_continuation_field_has_no_start() {
    // req: LNK-011, API-054
    let mut g = tm_gen();
    let mut out = [0u8; 24];
    // 60 octets: three fields, 24 + 24 + 12 (the last completed by idle at the deadline).
    g.step(GeneratorInput::SubmitPacket(&spp(60, 7)), T0, &mut out)
        .unwrap();
    let a = g.step(GeneratorInput::Release, T0, &mut out).unwrap();
    let Some(GeneratorOutput::DataField(f)) = a.get(0) else {
        panic!()
    };
    assert_eq!((f.pointer, f.vc, f.route), (0, 1, None));
    let a = g.step(GeneratorInput::Release, T0, &mut out).unwrap();
    let Some(GeneratorOutput::DataField(f)) = a.get(0) else {
        panic!()
    };
    assert_eq!(f.pointer, FirstHeaderPointer::NO_PACKET_START.get());
}

#[test]
fn the_extractor_refuses_what_it_cannot_take() {
    // req: LNK-075, API-058, LNK-060
    let mut e = Ext::new(ext_config()).unwrap();
    let mut out = [0u8; 100];
    let field = [0u8; 24];
    // The area must hold max_packet_len - 1 plus the zone.
    let before = e.clone();
    let mut short = [0u8; 62];
    let err = e.step(field_in(&field, 0), &mut short).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::BufferTooSmall);
    assert_eq!(err.detail(), ccsds_core::ErrorDetail::Needed(63));
    assert_eq!(e, before);
    // A TM field needs its pointer from the frame header; a pointer outside the zone is
    // malformed; a zone longer than D does not fit.
    let no_ptr = ExtractorInput::DataField(FieldIn {
        field: &field,
        header_pointer: None,
        gap: false,
    });
    let err = e.step(no_ptr, &mut out).unwrap_err();
    assert_eq!(
        (err.kind(), err.field()),
        (ErrorKind::InvalidField, Some(field::FIRST_HEADER_POINTER))
    );
    let err = e.step(field_in(&field, 24), &mut out).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Malformed);
    let long = [0u8; 25];
    let err = e.step(field_in(&long, 0), &mut out).unwrap_err();
    assert_eq!(
        (err.kind(), err.field()),
        (ErrorKind::CapacityExceeded, Some(field::FIELD_LEN))
    );
    assert_eq!(e, before);
    // The area of exactly max_packet_len - 1 plus the zone is enough.
    let mut exact = [0u8; 63];
    assert!(e.step(field_in(&field, 0), &mut exact).is_ok());
}

#[test]
fn no_packet_starts_in_a_field_that_follows_a_packet_boundary() {
    // req: LNK-060
    let mut e = Ext::new(ext_config()).unwrap();
    let mut out = [0u8; 100];
    // The field ends with a packet, so the next octet must start one; a pointer that says none
    // starts is wrong, and the field is not read as a packet.
    let a = e.step(field_in(&spp(24, 1), 0), &mut out).unwrap();
    assert_eq!(a.len(), 1);
    let a = e.step(field_in(&spp(24, 2), 0x7FF), &mut out).unwrap();
    assert_eq!(
        a.iter().copied().collect::<Vec<_>>(),
        [ExtractorOutput::Error(ExtractionError::LengthInconsistent)]
    );
}

#[test]
fn the_extractor_capacities_are_checked() {
    // req: LNK-074, GEN-011
    let c = ext_config();
    assert!(PacketExtractor::<7, 24>::new(c).is_err());
    assert!(PacketExtractor::<39, 24>::new(c).is_err());
    // The in-place head makes the same check (#240), and one instantiation both refuses and
    // accepts, through `new` and through `new_head`.
    assert!(PacketExtractor::<39, 24>::new_head(c).is_err());
    assert!(PacketExtractor::<7, 24>::new_head(c).is_err());
    assert!(PacketExtractor::<40, 24>::new_head(c).is_ok());
    assert!(PacketExtractor::<40, 24>::new(c).is_ok());
    let eight = PacketExtractorConfig::new(PacketProtocolConfig::Tm, ValidPvns::SPACE, 8).unwrap();
    assert!(PacketExtractor::<8, 24>::new(eight).is_ok());
    let over = PacketExtractorConfig::new(PacketProtocolConfig::Tm, ValidPvns::SPACE, 41).unwrap();
    assert!(PacketExtractor::<40, 24>::new(over).is_err());
    assert!(PacketExtractor::<40, 24>::new_head(over).is_err());
    assert_eq!(EXTRACTOR_MAX_ACTIONS, 4);
    assert_eq!(c.min_packet_len(), 3);
    assert_eq!(
        PacketExtractorConfig::new(PacketProtocolConfig::Tm, ValidPvns::SPACE, 40)
            .unwrap()
            .min_packet_len(),
        7
    );
    assert_eq!(
        c.with_delivery(
            ccsds_link::extractor::IncompletePackets::Discard,
            ccsds_link::extractor::IdlePackets::Deliver,
        )
        .min_packet_len(),
        1
    );
    assert_eq!(
        PacketExtractorConfig::new(PacketProtocolConfig::Tm, ValidPvns::BOTH, 0)
            .unwrap_err()
            .field(),
        Some(field::MAX_PACKET_LEN)
    );
    // The bound of the engine type holds for the configuration of a reconfiguration too.
    let mut e = Ext::new(c).unwrap();
    let mut out = [0u8; 100];
    let too_long =
        PacketExtractorConfig::new(PacketProtocolConfig::Tm, ValidPvns::BOTH, 101).unwrap();
    assert!(
        e.step(ExtractorInput::Reconfigure(too_long), &mut out)
            .is_err()
    );
}

#[test]
fn the_extractor_counts_and_reconfigures() {
    // req: LNK-002, LNK-003, LNK-061, LNK-062, LNK-063
    let mut e = Ext::new(ext_config()).unwrap();
    let mut out = [0u8; 100];
    // Nothing held: no notification.
    let a = e
        .step(ExtractorInput::Reconfigure(ext_config()), &mut out)
        .unwrap();
    assert!(a.is_empty());
    let mut field = spp(24, 1);
    let a = e.step(field_in(&field, 0), &mut out).unwrap();
    assert_eq!(a.len(), 1);
    // A packet of 20 octets and the first 4 octets of another: held.
    field = spp(20, 2);
    field.extend_from_slice(&spp(30, 3)[..4]);
    e.step(field_in(&field, 0), &mut out).unwrap();
    assert_eq!(e.status().assembly.current(), 4);
    assert_eq!(e.status().packets_out.get(), 2);
    let a = e
        .step(ExtractorInput::Reconfigure(ext_config()), &mut out)
        .unwrap();
    assert_eq!(a.get(0), Some(&ExtractorOutput::Discarded { octets: 4 }));
    assert_eq!(e.status().discarded_octets.get(), 4);
    assert_eq!(e.status().assembly.high_water(), 24);
    assert_eq!(e.status().assembly.current(), 0);
    // An invalid PVN, a packet that is too long, an invalid length: counted.
    let mut synced = |field: &[u8]| {
        let mut e2 = Ext::new(ext_config()).unwrap();
        let a = e2.step(field_in(field, 0), &mut out).unwrap();
        (a.iter().copied().collect::<Vec<_>>(), *e2.status())
    };
    let (a, s) = synced(&[0x20; 24]);
    assert_eq!(a, [ExtractorOutput::Error(ExtractionError::InvalidPvn)]);
    assert_eq!(s.invalid_pvn.get(), 1);
    let mut long = spp(24, 1);
    long[5] = 0x7F;
    let (a, s) = synced(&long);
    assert_eq!(a, [ExtractorOutput::Error(ExtractionError::PacketTooLong)]);
    assert_eq!(s.packet_too_long.get(), 1);
    // An Encapsulation Packet whose length is shorter than its header.
    let mut bad = vec![0xE1, 0x01];
    bad.resize(24, 0);
    let (a, s) = synced(&bad);
    assert_eq!(
        a,
        [ExtractorOutput::Error(ExtractionError::LengthInconsistent)]
    );
    assert_eq!(s.length_inconsistent.get(), 1);
}

#[test]
fn judgement_calls_of_oi_78_for_the_extractor() {
    // req: LNK-060, LNK-061, LNK-064
    let mut out = [0u8; 100];
    let first = {
        let mut f = spp(20, 1);
        f.extend_from_slice(&spp(30, 2)[..4]);
        f
    };
    // A gap on a field of only idle data discards the partial packet and loses synchronisation.
    let mut e = Ext::new(ext_config()).unwrap();
    e.step(field_in(&first, 0), &mut out).unwrap();
    let idle = ExtractorInput::DataField(FieldIn {
        field: &[0; 24],
        header_pointer: Some(FirstHeaderPointer::ONLY_IDLE_DATA.get()),
        gap: true,
    });
    let a = e.step(idle, &mut out).unwrap();
    assert_eq!(a.get(0), Some(&ExtractorOutput::Discarded { octets: 4 }));
    assert_eq!(e.status().gaps.get(), 1);
    let a = e.step(field_in(&spp(24, 3), 0), &mut out).unwrap();
    assert_eq!(a.len(), 1, "a field with a pointer resynchronises");
    // A packet that ends inside a field in which none starts: the pointer is correct, the
    // packet is not delivered, and the extractor resynchronises at the next pointer.
    let mut e = Ext::new(ext_config()).unwrap();
    let mut head = spp(30, 4);
    let tail = head.split_off(24);
    e.step(field_in(&head, 0), &mut out).unwrap();
    let mut field = tail;
    field.resize(24, 0xAA);
    let a = e.step(field_in(&field, 0x7FF), &mut out).unwrap();
    assert_eq!(
        a.iter().copied().collect::<Vec<_>>(),
        [ExtractorOutput::Error(ExtractionError::LengthInconsistent)]
    );
    let a = e.step(field_in(&field, 0x7FF), &mut out).unwrap();
    assert!(a.is_empty());
    // A partial packet whose header is incomplete is discarded, not delivered incomplete, and so
    // is a partial idle packet.
    let cfg = ext_config().with_delivery(
        ccsds_link::extractor::IncompletePackets::Deliver,
        ccsds_link::extractor::IdlePackets::Drop,
    );
    let mut e = Ext::new(cfg).unwrap();
    let mut f = spp(20, 1);
    f.extend_from_slice(&[0x00, 0x01, 0xC0]);
    e.step(field_in(&f, 0), &mut out).unwrap();
    let gap = ExtractorInput::DataField(FieldIn {
        field: &[0; 24],
        header_pointer: Some(FirstHeaderPointer::NO_PACKET_START.get()),
        gap: true,
    });
    let a = e.step(gap, &mut out).unwrap();
    assert_eq!(a.get(0), Some(&ExtractorOutput::Discarded { octets: 3 }));
    let mut idle_head = spp(17, 1);
    idle_head.extend_from_slice(&[0x07, 0xFF, 0xC0, 0x00, 0x00, 0x10, 0x00]);
    let _step = e.step(field_in(&idle_head, 0), &mut out).unwrap();
    let a = e
        .step(
            ExtractorInput::DataField(FieldIn {
                field: &[0; 24],
                header_pointer: Some(FirstHeaderPointer::NO_PACKET_START.get()),
                gap: true,
            }),
            &mut out,
        )
        .unwrap();
    assert_eq!(a.get(0), Some(&ExtractorOutput::Discarded { octets: 7 }));
}

#[test]
fn concrete_protocol_channels_cover_all_protocols() {
    // req: LNK-001
    let aos_issue5 = AosParams::default();
    let aos_issue4 = AosParams {
        edition: AosEdition::Issue4Compatible,
    };
    let uslp = UslpParams::new(Upid::Packets, MapId::<4>::new(3).unwrap(), Qos::Expedited).unwrap();
    assert_eq!(
        (uslp.upid(), uslp.map().get(), uslp.qos()),
        (Upid::Packets, 3, Qos::Expedited)
    );

    // Concrete protocol-channel enums report their LinkProtocol.
    let tm_ch = PacketChannel::Tm {
        vc: VcId::<3>::new(1).unwrap(),
    };
    let aos5_ch = PacketChannel::Aos {
        vc: VcId::<6>::new(2).unwrap(),
        params: aos_issue5,
    };
    let uslp_ch = PacketChannel::Uslp {
        vc: VcId::<6>::new(3).unwrap(),
        params: uslp,
    };
    assert_eq!(tm_ch.protocol(), LinkProtocol::Tm);
    assert_eq!(aos5_ch.protocol(), LinkProtocol::Aos);
    assert_eq!(uslp_ch.protocol(), LinkProtocol::Uslp);
    assert_eq!(PacketProtocolConfig::Tm.protocol(), LinkProtocol::Tm);
    assert_eq!(
        PacketProtocolConfig::Aos(aos_issue4).protocol(),
        LinkProtocol::Aos
    );
    assert_eq!(
        PacketProtocolConfig::Uslp(uslp).protocol(),
        LinkProtocol::Uslp
    );

    // Field-length upper bounds per protocol edition (132.0, 732.0 Issue 4/5, 732.1).
    let issue4_ch = PacketChannel::Aos {
        vc: VcId::<6>::new(1).unwrap(),
        params: aos_issue4,
    };
    assert!(PacketGeneratorConfig::new(issue4_ch, 2 + 0x7FE, ValidPvns::BOTH, 64).is_ok());
    assert!(PacketGeneratorConfig::new(issue4_ch, 2 + 0x7FF, ValidPvns::BOTH, 64).is_err());
    assert!(PacketGeneratorConfig::new(aos5_ch, 2 + 0xFFFE, ValidPvns::BOTH, 64).is_ok());
    assert!(PacketGeneratorConfig::new(uslp_ch, 3 + 0xFFFF, ValidPvns::BOTH, 64).is_ok());
}

#[test]
fn reconfigure_rejects_protocol_change_on_packet_access_and_cltu_engines() {
    // req: LNK-003
    use ccsds_link::access::{AccessChannel, AccessGenerator, AccessGeneratorConfig, AccessInput};
    use ccsds_link::cltu::{CltuInput, CltuPacker, CltuPackerConfig, CltuProtocol};

    let mismatch = (ErrorKind::InvalidConfig, Some(field::LINK_PROTOCOL));
    let mut out = [0_u8; 64];

    // 1. PacketGenerator: TM -> AOS
    {
        let mut pg = tm_gen();
        let cfg = PacketGeneratorConfig::new(
            PacketChannel::Aos {
                vc: VcId::<6>::new(2).unwrap(),
                params: AosParams::default(),
            },
            24,
            ValidPvns::BOTH,
            64,
        )
        .unwrap();
        let e = pg
            .step(GeneratorInput::Reconfigure(cfg), T0, &mut out)
            .unwrap_err();
        assert_eq!((e.kind(), e.field()), mismatch);
    }

    // 2. PacketExtractor: TM -> AOS
    {
        let mut pe = Ext::new(ext_config()).unwrap();
        let cfg = PacketExtractorConfig::new(
            PacketProtocolConfig::Aos(AosParams::default()),
            ValidPvns::BOTH,
            40,
        )
        .unwrap();
        let e = pe
            .step(ExtractorInput::Reconfigure(cfg), &mut out)
            .unwrap_err();
        assert_eq!((e.kind(), e.field()), mismatch);
    }

    // 3. AccessGenerator: TM -> AOS
    {
        let mut ag = AccessGenerator::<16>::new(
            AccessGeneratorConfig::new(
                AccessChannel::Tm {
                    vc: VcId::<3>::new(1).unwrap(),
                },
                4,
            )
            .unwrap(),
        )
        .unwrap();
        let cfg = AccessGeneratorConfig::new(
            AccessChannel::Aos {
                vc: VcId::<6>::new(1).unwrap(),
            },
            4,
        )
        .unwrap();
        let e = ag
            .step(AccessInput::Reconfigure(cfg), &mut out)
            .unwrap_err();
        assert_eq!((e.kind(), e.field()), mismatch);
    }

    // 4. CltuPacker: TC -> USLP
    {
        let mut cp =
            CltuPacker::<32>::new(CltuPackerConfig::new(CltuProtocol::Tc, 2, 20).unwrap()).unwrap();
        let cfg = CltuPackerConfig::new(CltuProtocol::Uslp, 2, 20).unwrap();
        let e = cp.step(CltuInput::Reconfigure(cfg), &mut out).unwrap_err();
        assert_eq!((e.kind(), e.field()), mismatch);
    }
}

#[test]
fn reconfigure_rejects_protocol_change_on_map_engines() {
    // req: LNK-003
    use ccsds_link::reassembler::{
        MapReassembler, MapReassemblerConfig, ReassemblerChannel, ReassemblerInput, ReassemblerMap,
        TcReassemblerParams,
    };
    use ccsds_link::segmenter::{
        MapEntry, MapSegmenter, MapSegmenterConfig, SegmenterChannel, SegmenterInput,
        SegmenterService, TcSegmenterParams, UslpSegmenterParams,
    };

    let mismatch = (ErrorKind::InvalidConfig, Some(field::LINK_PROTOCOL));
    let mut out = [0_u8; 64];

    // 5. MapSegmenter: TC -> USLP
    {
        let phys = ccsds_tc::PhysicalChannelConfig::new(1024, false).unwrap();
        let mut ms = MapSegmenter::<2, 64>::new(
            MapSegmenterConfig::new(
                VcId::<6>::new(1).unwrap(),
                SegmenterChannel::Tc(TcSegmenterParams::with_segment_header(phys)),
                16,
                &[MapEntry::tc(
                    MapId::<6>::new(1).unwrap(),
                    SegmenterService::Any,
                )],
            )
            .unwrap(),
        )
        .unwrap();
        let cfg = MapSegmenterConfig::<2>::new(
            VcId::<6>::new(1).unwrap(),
            SegmenterChannel::Uslp(
                UslpSegmenterParams::new(ccsds_uslp::VcParams::new(
                    ccsds_uslp::TransferFrameType::Variable,
                ))
                .unwrap(),
            ),
            16,
            &[MapEntry::uslp(
                MapId::<4>::new(1).unwrap(),
                SegmenterService::Sdu,
                Upid::OctetStream,
            )],
        )
        .unwrap();
        let e = ms
            .step(SegmenterInput::Reconfigure(cfg), T0, &mut out)
            .unwrap_err();
        assert_eq!((e.kind(), e.field()), mismatch);
    }

    // 6. MapReassembler: TC -> USLP
    {
        let mut mr = MapReassembler::<2, 32>::new(
            MapReassemblerConfig::new(
                ReassemblerChannel::Tc(TcReassemblerParams::with_segment_header()),
                &[ReassemblerMap::sdu(VcId::<6>::new(1).unwrap(), 1, 16).unwrap()],
            )
            .unwrap(),
        )
        .unwrap();
        let cfg = MapReassemblerConfig::<2>::new(
            ReassemblerChannel::Uslp,
            &[ReassemblerMap::sdu(VcId::<6>::new(1).unwrap(), 1, 16).unwrap()],
        )
        .unwrap();
        let e = mr
            .step(ReassemblerInput::Reconfigure(cfg), &mut out)
            .unwrap_err();
        assert_eq!((e.kind(), e.field()), mismatch);
    }
}

#[test]
fn reconfigure_rejects_protocol_change_on_mux_and_receiver() {
    // req: LNK-003
    use ccsds_link::mux::{
        AosChannel as MuxAosChannel, AosVc as MuxAosVc, ChannelMux, ChannelMuxConfig, MuxChannel,
        MuxInput, MuxVcParams, TmChannel as MuxTmChannel, TmVc as MuxTmVc, VcConfig,
    };
    use ccsds_link::policy::MuxPolicy;
    use ccsds_link::receiver::{
        DeliveryService, FrameReceiver, FrameReceiverConfig, ReceiverChannel, ReceiverInput,
        TcChannel, TcVc, TmChannel, TmVc, VcEntry,
    };

    let mismatch = (ErrorKind::InvalidConfig, Some(field::LINK_PROTOCOL));
    let mut out = [0_u8; 64];
    let tm_phys = ccsds_tm::TmPhysicalChannelConfig::new(24, true).unwrap();

    // 7. ChannelMux: TM -> AOS
    {
        let init = ChannelMuxConfig::<2>::new(
            MuxChannel::Tm(MuxTmChannel::new(
                tm_phys,
                ccsds_core::ids::SpacecraftId::<10>::new(1).unwrap(),
                VcId::<3>::new(0).unwrap(),
            )),
            MuxPolicy::FixedPriority,
            &[VcConfig::new(MuxVcParams::Tm(MuxTmVc::new(
                ccsds_tm::TmVirtualChannelConfig::new(
                    VcId::<3>::new(0).unwrap(),
                    ccsds_tm::DataFieldContent::Packets,
                ),
            )))],
        )
        .unwrap();
        let aos_phys =
            ccsds_aos::AosPhysicalChannelConfig::new(24, false, 0, true, AosEdition::Issue5)
                .unwrap();
        let next = ChannelMuxConfig::<2>::new(
            MuxChannel::Aos(
                MuxAosChannel::new(
                    aos_phys,
                    ccsds_core::ids::SpacecraftId::<10>::new(1).unwrap(),
                    false,
                )
                .unwrap(),
            ),
            MuxPolicy::FixedPriority,
            &[VcConfig::new(MuxVcParams::Aos(MuxAosVc::new(
                ccsds_aos::AosVirtualChannelConfig::new(
                    ccsds_core::ids::SpacecraftId::<10>::new(1).unwrap(),
                    VcId::<6>::new(1).unwrap(),
                    ccsds_aos::DataFieldContent::VcaSdu,
                )
                .unwrap(),
            )))],
        )
        .unwrap();
        let mut mux = ChannelMux::<2, 64>::new(init).unwrap();
        let e = mux.step(MuxInput::Reconfigure(next), &mut out).unwrap_err();
        assert_eq!((e.kind(), e.field()), mismatch);
    }

    // 8. FrameReceiver: TM -> TC
    {
        let init = FrameReceiverConfig::<2>::new(
            ReceiverChannel::Tm(TmChannel::new(
                tm_phys,
                DeliveryService::None,
                DeliveryService::None,
            )),
            &[VcEntry::tm(
                VcId::<3>::new(0).unwrap(),
                TmVc::new(
                    ccsds_tm::TmVirtualChannelConfig::new(
                        VcId::<3>::new(0).unwrap(),
                        ccsds_tm::DataFieldContent::Packets,
                    ),
                    true,
                ),
            )],
        )
        .unwrap();
        let telecommand_phys = ccsds_tc::PhysicalChannelConfig::new(1024, false).unwrap();
        let next = FrameReceiverConfig::<2>::new(
            ReceiverChannel::Tc(TcChannel::new(telecommand_phys)),
            &[VcEntry::tc(VcId::<6>::new(1).unwrap(), TcVc::SERVED)],
        )
        .unwrap();
        let mut rx = FrameReceiver::<2>::new(init);
        let e = rx
            .step(ReceiverInput::Reconfigure(next), &mut out)
            .unwrap_err();
        assert_eq!((e.kind(), e.field()), mismatch);
    }
}

#[test]
fn protocol_accessors_report_the_configured_channel() {
    // req: LNK-001
    use ccsds_link::access::{AccessChannel, AccessGeneratorConfig};
    use ccsds_link::cltu::{CltuPackerConfig, CltuProtocol};
    use ccsds_link::protocol::LinkProtocol;
    use ccsds_link::segmenter::{MapEntry, SegmenterMapParams, SegmenterService};

    let ag_cfg = AccessGeneratorConfig::new(
        AccessChannel::Tm {
            vc: VcId::<3>::new(1).unwrap(),
        },
        16,
    )
    .unwrap();
    assert_eq!(ag_cfg.channel().protocol(), LinkProtocol::Tm);

    assert_eq!(CltuProtocol::Tc.link_protocol(), LinkProtocol::Tc);
    assert_eq!(CltuProtocol::Uslp.link_protocol(), LinkProtocol::Uslp);
    let cltu_cfg = CltuPackerConfig::new(CltuProtocol::Tc, 2, 64).unwrap();
    assert_eq!(cltu_cfg.protocol(), CltuProtocol::Tc);

    let ext_cfg =
        PacketExtractorConfig::new(PacketProtocolConfig::Tm, ValidPvns::BOTH, 40).unwrap();
    assert_eq!(ext_cfg.protocol(), PacketProtocolConfig::Tm);

    let gen_cfg = PacketGeneratorConfig::new(
        PacketChannel::Tm {
            vc: VcId::<3>::new(1).unwrap(),
        },
        16,
        ValidPvns::BOTH,
        16,
    )
    .unwrap();
    assert_eq!(gen_cfg.channel().protocol(), LinkProtocol::Tm);

    let entry = MapEntry::tc(MapId::<6>::new(1).unwrap(), SegmenterService::Sdu);
    assert_eq!(entry.params(), SegmenterMapParams::Tc);
}

struct NoTc(ccsds_tc::PhysicalChannelConfig);
impl ccsds_core::lookup::PhysicalLookup for NoTc {
    type Physical = ccsds_tc::PhysicalChannelConfig;
    fn physical_channel(&self) -> ccsds_tc::PhysicalChannelConfig {
        self.0
    }
}
impl ccsds_core::lookup::ChannelLookup<ccsds_tc::TcSpacecraftId, ccsds_tc::TcVcId> for NoTc {
    type Vc = ccsds_tc::VcConfig;
    fn has_spacecraft(&self, _: ccsds_tc::TcSpacecraftId) -> bool {
        false
    }
    fn vc(&self, _: ccsds_tc::TcSpacecraftId, _: ccsds_tc::TcVcId) -> Option<ccsds_tc::VcConfig> {
        None
    }
}
impl ccsds_core::lookup::MapLookup<ccsds_tc::TcSpacecraftId, ccsds_tc::TcVcId, ccsds_tc::TcMapId>
    for NoTc
{
    type Map = ccsds_tc::MapConfig;
    fn map(
        &self,
        _: ccsds_tc::TcSpacecraftId,
        _: ccsds_tc::TcVcId,
        _: ccsds_tc::TcMapId,
    ) -> Option<ccsds_tc::MapConfig> {
        None
    }
}

#[test]
fn mux_and_receiver_reject_mismatched_protocol() {
    // req: LNK-001, LNK-078, RS-020, RS-023
    use ccsds_core::SecuritySlices;
    use ccsds_core::ids::SpacecraftId;
    use ccsds_core::security::NoSecurity;
    use ccsds_link::mux::{
        AosVc as MuxAosVc, ChannelMuxConfig, MuxChannel, MuxVcParams, TmChannel as MuxTmChannel,
        VcConfig,
    };
    use ccsds_link::policy::MuxPolicy;
    use ccsds_link::receiver::{
        AosContent, AosVc, DeliveryService, FrameReceiver, FrameReceiverConfig, PlainFrame,
        ReceiverChannel, ReceiverInput, TmChannel, TmVc, VcEntry,
    };

    let tm_phys = ccsds_tm::TmPhysicalChannelConfig::new(24, false).unwrap();
    let scid10 = SpacecraftId::<10>::new(1).unwrap();

    let e = ChannelMuxConfig::<2>::new(
        MuxChannel::Tm(MuxTmChannel::new(
            tm_phys,
            scid10,
            VcId::<3>::new(0).unwrap(),
        )),
        MuxPolicy::FixedPriority,
        &[VcConfig::new(MuxVcParams::Aos(MuxAosVc::new(
            ccsds_aos::AosVirtualChannelConfig::new(
                scid10,
                VcId::<6>::new(1).unwrap(),
                ccsds_aos::DataFieldContent::VcaSdu,
            )
            .unwrap(),
        )))],
    )
    .unwrap_err();
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::InvalidConfig, Some(field::LINK_PROTOCOL))
    );

    let e = FrameReceiverConfig::<2>::new(
        ReceiverChannel::Tm(TmChannel::new(
            tm_phys,
            DeliveryService::None,
            DeliveryService::None,
        )),
        &[VcEntry::aos(
            VcId::<6>::new(1).unwrap(),
            AosVc::new(AosContent::Packets, true),
        )],
    )
    .unwrap_err();
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::InvalidConfig, Some(field::LINK_PROTOCOL))
    );

    let mut rx = FrameReceiver::<2>::new(
        FrameReceiverConfig::<2>::new(
            ReceiverChannel::Tm(TmChannel::new(
                tm_phys,
                DeliveryService::None,
                DeliveryService::None,
            )),
            &[VcEntry::tm(
                VcId::<3>::new(0).unwrap(),
                TmVc::new(
                    ccsds_tm::TmVirtualChannelConfig::new(
                        VcId::<3>::new(0).unwrap(),
                        ccsds_tm::DataFieldContent::Packets,
                    ),
                    true,
                ),
            )],
        )
        .unwrap(),
    );
    // 8-octet Type-BD TC frame (different length from tm_phys's 24 octets) — protocol mismatch
    // must be reported before frame-length or output-buffer checks.
    let telecommand_octets = [0x20_u8, 0x01, 0x04, 0x07, 0x00, 1, 2, 3];
    let telecommand_phys = ccsds_tc::PhysicalChannelConfig::new(64, false).unwrap();
    let f = ccsds_tc::TcFrame::decode(&telecommand_octets, &NoTc(telecommand_phys))
        .unwrap()
        .into_plain(NoSecurity)
        .unwrap();
    let mut out = [0_u8; 0];
    let e = rx
        .step(ReceiverInput::Frame(PlainFrame::from(f)), &mut out)
        .unwrap_err();
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::InvalidField, Some(field::LINK_PROTOCOL))
    );
}

#[test]
fn map_engines_reject_mismatched_protocol_and_out_of_range_map_id() {
    // req: LNK-001, LNK-078, RS-020
    use ccsds_link::reassembler::{
        FduIn, MapReassembler, MapReassemblerConfig, ReassemblerChannel, ReassemblerInput,
        ReassemblerMap,
    };
    use ccsds_link::segmenter::{
        MapEntry, MapSegmenter, MapSegmenterConfig, SegmenterChannel, SegmenterInput,
        SegmenterService, TcSegmenterParams, UslpSegmenterParams,
    };

    // MapSegmenterConfig rejects a MapEntry of the wrong protocol.
    let e = MapSegmenterConfig::<2>::new(
        VcId::<6>::new(1).unwrap(),
        SegmenterChannel::Tc(TcSegmenterParams::with_segment_header(
            ccsds_tc::PhysicalChannelConfig::new(64, false).unwrap(),
        )),
        16,
        &[MapEntry::uslp(
            MapId::<4>::new(1).unwrap(),
            SegmenterService::Sdu,
            Upid::Packets,
        )],
    )
    .unwrap_err();
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::InvalidConfig, Some(field::LINK_PROTOCOL))
    );

    // MapSegmenter::step(Submit*) rejects map > max_map.
    {
        let mut seg = MapSegmenter::<2, 64>::new(
            MapSegmenterConfig::<2>::new(
                VcId::<6>::new(1).unwrap(),
                SegmenterChannel::Uslp(
                    UslpSegmenterParams::new(ccsds_uslp::VcParams::new(
                        ccsds_uslp::TransferFrameType::Variable,
                    ))
                    .unwrap(),
                ),
                16,
                &[MapEntry::uslp(
                    MapId::<4>::new(1).unwrap(),
                    SegmenterService::Sdu,
                    Upid::Packets,
                )],
            )
            .unwrap(),
        )
        .unwrap();
        let mut out = [0_u8; 64];
        let e = seg
            .step(
                SegmenterInput::SubmitSdu {
                    map: 16,
                    sdu: &[1, 2],
                },
                Instant::from_micros(0),
                &mut out,
            )
            .unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (ErrorKind::OutOfRange, Some(field::MAP_ID))
        );
    }

    // MapReassemblerConfig rejects map.id > max_map (USLP max is 15).
    let e = MapReassemblerConfig::<2>::new(
        ReassemblerChannel::Uslp,
        &[ReassemblerMap::sdu(VcId::<6>::new(1).unwrap(), 16, 16).unwrap()],
    )
    .unwrap_err();
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::OutOfRange, Some(field::MAP_ID))
    );

    // MapReassembler::step(Fdu) rejects map > 15 for USLP.
    {
        let mut mr = MapReassembler::<2, 64>::new(
            MapReassemblerConfig::<2>::new(
                ReassemblerChannel::Uslp,
                &[ReassemblerMap::sdu(VcId::<6>::new(1).unwrap(), 1, 16).unwrap()],
            )
            .unwrap(),
        )
        .unwrap();
        let mut out = [0_u8; 64];
        let e = mr
            .step(
                ReassemblerInput::Fdu(FduIn {
                    vc: VcId::<6>::new(1).unwrap(),
                    map: 16,
                    gap: false,
                    data: &[0xE0, 1],
                }),
                &mut out,
            )
            .unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (ErrorKind::OutOfRange, Some(field::MAP_ID))
        );
    }
}

#[test]
fn the_codec_errors_of_the_data_fields_pass_through() {
    // req: LNK-060, LNK-064
    let mut out = [0u8; 100];
    let aos5 = AosParams::default();
    let mut aos_ext = PacketExtractor::<40, 24>::new(
        PacketExtractorConfig::new(PacketProtocolConfig::Aos(aos5), ValidPvns::BOTH, 40).unwrap(),
    )
    .unwrap();
    let aos_in = |field: &'static [u8]| {
        ExtractorInput::DataField(FieldIn {
            field,
            header_pointer: None,
            gap: false,
        })
    };
    assert!(
        aos_ext
            .step(aos_in(&[0xFF, 0xFE, 1, 2]), &mut out)
            .unwrap()
            .is_empty()
    );
    assert!(aos_ext.step(aos_in(&[0xFF, 0xFF]), &mut out).is_err());
    assert!(aos_ext.step(aos_in(&[0x00, 0x09, 1, 2]), &mut out).is_err());

    let uslp = UslpParams::new(
        Upid::Packets,
        MapId::<4>::new(0).unwrap(),
        Qos::SequenceControlled,
    )
    .unwrap();
    let mut uslp_ext = PacketExtractor::<40, 24>::new(
        PacketExtractorConfig::new(PacketProtocolConfig::Uslp(uslp), ValidPvns::BOTH, 40).unwrap(),
    )
    .unwrap();
    assert!(
        uslp_ext
            .step(aos_in(&[0x00, 0x00, 0x01, 1, 2]), &mut out)
            .is_ok()
    );
    assert!(
        uslp_ext
            .step(aos_in(&[0x00, 0xFF, 0xFF, 1]), &mut out)
            .is_ok()
    );
    // Rule 001 on a UPID other than Only Idle Data is not the extractor's.
    assert_eq!(
        uslp_ext
            .step(aos_in(&[0x20, 0x00, 0x00, 1]), &mut out)
            .unwrap_err()
            .field(),
        Some(field::TFDZ_CONSTRUCTION_RULE)
    );
    // An OID frame (rule 001, UPID 31) is idle data whatever the rule.
    assert!(
        uslp_ext
            .step(aos_in(&[0x3F, 0x00, 0x17, 1, 2]), &mut out)
            .unwrap()
            .is_empty()
    );
    for short in [
        &[][..],
        &[0x00],
        &[0x00, 0x00, 0x00],
        &[0x00, 0x00, 0x00, 0x00][..0],
    ] {
        assert!(
            uslp_ext
                .step(
                    ExtractorInput::DataField(FieldIn {
                        field: short,
                        header_pointer: None,
                        gap: false,
                    }),
                    &mut out
                )
                .is_err()
        );
    }
    assert_eq!(
        uslp_ext
            .step(aos_in(&[0x00, 0x00, 0x05, 1, 2]), &mut out)
            .unwrap_err()
            .kind(),
        ErrorKind::Malformed
    );
}

#[test]
fn configurations_report_what_they_were_built_with() {
    // req: LNK-010, LNK-012, LNK-013, LNK-014, LNK-061, LNK-063, API-041
    let g = tm_config(24)
        .with_idle(IdlePolicy::IdleField, IdlePacketKind::SpacePacket, 0x5A)
        .unwrap()
        .with_release_deadline(Duration::from_micros(7));
    assert_eq!(g.vc(), 1);
    assert_eq!((g.field_len(), g.max_packet_len()), (24, 64));
    assert_eq!(g.valid_pvns(), ValidPvns::BOTH);
    assert_eq!(g.release_deadline(), Some(Duration::from_micros(7)));
    assert_eq!(g.idle_policy(), IdlePolicy::IdleField);
    assert_eq!(g.idle_packet_kind(), IdlePacketKind::SpacePacket);
    assert_eq!(g.idle_pattern(), 0x5A);
    let e = ext_config().with_delivery(
        ccsds_link::extractor::IncompletePackets::Deliver,
        ccsds_link::extractor::IdlePackets::Deliver,
    );
    assert_eq!(e.valid_pvns(), ValidPvns::BOTH);
    assert_eq!(e.max_packet_len(), 40);
    assert!(e.deliver_incomplete() && e.deliver_idle());
    assert!(!ext_config().deliver_incomplete() && !ext_config().deliver_idle());
    let x = Ext::new(e).unwrap();
    assert_eq!(*x.config(), e);
}

#[test]
fn an_idle_field_never_splits_a_packet() {
    // req: LNK-014, LNK-011
    let cfg = tm_config(24)
        .with_idle(IdlePolicy::IdleField, IdlePacketKind::SpacePacket, 0)
        .unwrap();
    let mut g = Gen::new(cfg).unwrap();
    let mut out = [0u8; 24];
    // A packet of 36 octets: 24 in the first field, 12 queued. After the first Release the next
    // field starts with the 12 octets that continue the packet, so no idle field may come
    // before it (132.0 §4.2.2.2): Release gives nothing until that field is released.
    g.step(GeneratorInput::SubmitPacket(&spp(36, 5)), T0, &mut out)
        .unwrap();
    let first = g.step(GeneratorInput::Release, T0, &mut out).unwrap();
    assert!(matches!(first.get(0), Some(GeneratorOutput::DataField(_))));
    assert!(
        g.step(GeneratorInput::Release, T0, &mut out)
            .unwrap()
            .is_empty()
    );
    assert_eq!(g.status().idle_fields.get(), 0);
    // A second packet starts after the continuation: still a continuation first.
    g.step(GeneratorInput::SubmitPacket(&spp(8, 6)), T0, &mut out)
        .unwrap();
    assert!(
        g.step(GeneratorInput::Release, T0, &mut out)
            .unwrap()
            .is_empty()
    );
    // Without a deadline the field is released when full or never; here a packet fills it.
    g.step(GeneratorInput::SubmitPacket(&spp(24, 7)), T0, &mut out)
        .unwrap();
    let second = g.step(GeneratorInput::Release, T0, &mut out).unwrap();
    let Some(GeneratorOutput::DataField(f)) = second.get(0) else {
        panic!()
    };
    // 12 octets of continuation, 8 of the second packet, and 4 of the third: the pointer is 12.
    assert_eq!(f.pointer, 12);
    // The next field starts with the rest of the third packet: a continuation again.
    assert!(
        g.step(GeneratorInput::Release, T0, &mut out)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn the_extractor_resynchronises_in_the_cases_the_vectors_leave_open() {
    // req: LNK-060, LNK-061
    let mut out = [0u8; 100];
    // A packet that ends exactly at the end of a field, then a field whose pointer is not 0:
    // nothing is in progress, so the octets before the pointer disagree with it (FHP wins).
    let mut e = Ext::new(ext_config()).unwrap();
    let a = e.step(field_in(&spp(24, 1), 0), &mut out).unwrap();
    assert_eq!(a.len(), 1);
    let mut next = vec![0xAA; 3];
    next.extend_from_slice(&spp(21, 2));
    let a = e.step(field_in(&next, 3), &mut out).unwrap();
    assert_eq!(
        a.get(0),
        Some(&ExtractorOutput::Error(ExtractionError::LengthInconsistent))
    );
    assert!(matches!(
        a.get(1),
        Some(ExtractorOutput::Packets { count: 1, .. })
    ));
    // A gap with no packet in progress discards nothing.
    let mut e = Ext::new(ext_config()).unwrap();
    let gap = ExtractorInput::DataField(FieldIn {
        field: &spp(24, 3),
        header_pointer: Some(0),
        gap: true,
    });
    let a = e.step(gap, &mut out).unwrap();
    assert!(matches!(a.get(0), Some(ExtractorOutput::Packets { .. })));
    assert_eq!(e.status().discarded_octets.get(), 0);
    // A partial packet with a known length is delivered incomplete on a gap.
    let mut e = Ext::new(ext_config().with_delivery(
        ccsds_link::extractor::IncompletePackets::Deliver,
        ccsds_link::extractor::IdlePackets::Drop,
    ))
    .unwrap();
    let mut f = spp(10, 1);
    f.extend_from_slice(&spp(30, 2)[..14]);
    e.step(field_in(&f, 0), &mut out).unwrap();
    let gap = ExtractorInput::DataField(FieldIn {
        field: &[0; 24],
        header_pointer: Some(FirstHeaderPointer::NO_PACKET_START.get()),
        gap: true,
    });
    let a = e.step(gap, &mut out).unwrap();
    assert!(matches!(
        a.get(0),
        Some(ExtractorOutput::IncompletePacket {
            pvn: PacketVersion::SPACE_PACKET,
            ..
        })
    ));
    assert_eq!(
        (
            e.status().incomplete_out.get(),
            e.status().packets_out.get()
        ),
        (1, 2)
    );
}

#[test]
fn an_encapsulation_packet_with_a_four_octet_length_field_is_delimited() {
    // req: LNK-060, LNK-062, LNK-010
    // Length of length `11`: an 8-octet header with a 4-octet Packet Length (133.1 §4.1.2.8).
    let mut p = vec![
        0xE0 | (1 << 2) | 0b11,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        20,
    ];
    p.resize(20, 0x5A);
    let mut g = Gen::new(tm_config(24)).unwrap();
    let mut out = [0u8; 24];
    g.step(GeneratorInput::SubmitPacket(&p), T0, &mut out)
        .unwrap();
    // A second packet fills the field, so that the first ends inside it.
    g.step(GeneratorInput::SubmitPacket(&spp(10, 1)), T0, &mut out)
        .unwrap();
    let field = release(&mut g, T0);
    let mut e = Ext::new(ext_config()).unwrap();
    let mut area = [0u8; 100];
    let a = e.step(field_in(&field, 0), &mut area).unwrap();
    let Some(ExtractorOutput::Packets { run, count }) = a.get(0) else {
        panic!("{a:?}")
    };
    assert_eq!(*count, 1);
    assert_eq!(PacketRun::new(*run, &area).unwrap().next(), Some(&p[..]));
    assert_eq!(
        (PacketRun::pvn(&p), PacketRun::pvn(&[])),
        (Some(PacketVersion::ENCAPSULATION), None)
    );
    // The header is split across two fields (3 and 5 octets), and the length is known at the
    // eighth.
    let mut e = Ext::new(ext_config()).unwrap();
    let mut first = p[..3].to_vec();
    first.insert(0, 0);
    let a = e.step(field_in(&first, 1), &mut area).unwrap();
    assert!(a.is_empty());
    assert_eq!(e.status().assembly.current(), 3);
    let rest = p[3..].to_vec();
    let a = e.step(field_in(&rest, 0x7FF), &mut area).unwrap();
    assert!(matches!(
        a.get(0),
        Some(ExtractorOutput::Packets { count: 1, .. })
    ));
    // Longer than the Maximum Packet Length: refused as soon as the eighth octet is in.
    let mut e = Ext::new(
        PacketExtractorConfig::new(PacketProtocolConfig::Tm, ValidPvns::BOTH, 16).unwrap(),
    )
    .unwrap();
    let a = e.step(field_in(&field, 0), &mut area).unwrap();
    assert_eq!(
        a.get(0),
        Some(&ExtractorOutput::Error(ExtractionError::PacketTooLong))
    );
}

#[test]
fn a_configuration_with_a_short_zone_can_use_encapsulation_idle_packets() {
    // req: LNK-013, LNK-078
    let c = PacketGeneratorConfig::new(tm_channel(), 6, ValidPvns::BOTH, 64).unwrap();
    assert_eq!(c.idle_packet_kind(), IdlePacketKind::Encapsulation);
    // A Space Packet idle packet needs 7 octets of zone, whatever the set holds.
    let e = c
        .with_idle(IdlePolicy::Oid, IdlePacketKind::SpacePacket, 0)
        .unwrap_err();
    assert_eq!(e.field(), Some(field::IDLE_PACKET_KIND));
    let c = PacketGeneratorConfig::new(tm_channel(), 7, ValidPvns::BOTH, 64).unwrap();
    assert_eq!(c.idle_packet_kind(), IdlePacketKind::SpacePacket);
}

#[test]
fn the_idle_upid_is_refused_for_packets() {
    // req: LNK-078, RS-020
    let map = MapId::<4>::new(0).unwrap();
    let e = UslpParams::new(Upid::OnlyIdleData, map, Qos::default()).unwrap_err();
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::InvalidConfig, Some(field::UPID))
    );
}

#[test]
fn a_release_checks_the_area_even_with_nothing_to_give() {
    // req: LNK-075, API-058
    let mut g = tm_gen();
    let mut short = [0u8; 23];
    let e = g.step(GeneratorInput::Release, T0, &mut short).unwrap_err();
    assert_eq!(e.detail(), ccsds_core::ErrorDetail::Needed(24));
}

#[test]
fn the_worst_case_of_the_extractor_has_four_actions() {
    // req: LNK-074, API-057
    let mut out = [0u8; 100];
    let mut e = Ext::new(ext_config().with_delivery(
        ccsds_link::extractor::IncompletePackets::Deliver,
        ccsds_link::extractor::IdlePackets::Drop,
    ))
    .unwrap();
    let mut first = spp(16, 1);
    first.extend_from_slice(&spp(30, 2)[..8]);
    e.step(field_in(&first, 0), &mut out).unwrap();
    // The packet in progress needs more than the 4 octets before the pointer: an outcome and
    // `LengthInconsistent`; then a packet, then a packet with an invalid PVN.
    let mut second = vec![0xAA; 4];
    second.extend_from_slice(&spp(7, 3));
    second.resize(24, 0x20);
    let a = e.step(field_in(&second, 4), &mut out).unwrap();
    assert_eq!(a.len(), 4);
    assert_eq!(a.len(), EXTRACTOR_MAX_ACTIONS);
    assert!(matches!(
        a.get(0),
        Some(ExtractorOutput::IncompletePacket { .. })
    ));
    assert_eq!(
        a.get(1),
        Some(&ExtractorOutput::Error(ExtractionError::LengthInconsistent))
    );
    assert!(matches!(
        a.get(2),
        Some(ExtractorOutput::Packets { count: 1, .. })
    ));
    assert_eq!(
        a.get(3),
        Some(&ExtractorOutput::Error(ExtractionError::InvalidPvn))
    );
}

#[test]
fn the_valid_pvn_set_holds_only_the_versions_the_engines_can_delimit() {
    // req: LNK-078, LNK-060, LNK-062; OI-79 (2)
    // 133.0 §4.1.3.2.2 and 133.1 §4.1.2.2.2 give the PVNs `000` and `111` packets whose length
    // field the engines read; the Blue Books do not give a length rule to another PVN, which
    // SANA may authorize later (OI-06), so such a packet cannot be delimited and the set that
    // names one is a construction error. The
    // maintainer decided (OI-79, 2026-11-05) that v1 keeps {0, 7} until SANA assigns another
    // PVN with a delimitable format (OI-06).
    let invalid = Err((ErrorKind::InvalidConfig, Some(field::VALID_PVNS)));
    for v in (1..=6_u8).chain([8, 255]) {
        assert_eq!(
            ValidPvns::from_versions(&[v]).map_err(|e| (e.kind(), e.field())),
            invalid,
            "PVN {v}"
        );
        assert_eq!(
            ValidPvns::from_versions(&[0, v, 7]).map_err(|e| (e.kind(), e.field())),
            invalid,
            "PVN {v} with 0 and 7"
        );
    }
    assert_eq!(
        ValidPvns::from_versions(&[]).map_err(|e| (e.kind(), e.field())),
        invalid
    );
    assert_eq!(ValidPvns::from_versions(&[7, 0]), Ok(ValidPvns::BOTH));
}
