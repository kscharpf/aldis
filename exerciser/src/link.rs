//! Calls every public `aldis-link` API of the packet engines and the `FrameReceiver` (VER-010;
//! M4 WP-3, WP-5): the `PacketGenerator` and the `PacketExtractor` for TM, AOS (both editions),
//! and USLP, and the `FrameReceiver` for TM, TC, AOS, and USLP, with their configurations,
//! inputs, refusals, and status. Inputs pass through `black_box`. The
//! `link/` vector files are engine scenarios, which the host suites run; the group embeds no
//! case (as `cop1/` does).

use core::hint::black_box as bb;

use aldis_aos::{AosEdition, AosPhysicalChannelConfig};
use aldis_core::Check;
use aldis_core::SecuritySlices;
use aldis_core::ids::{MapId, SpacecraftId, VcId};
use aldis_core::security::NoSecurity;
use aldis_core::time::{Duration, Instant};
use aldis_core::{Error, ErrorKind};
use aldis_link::common::{Counter, IdlePacketKind, IdlePolicy, Occupancy, Qos, ValidPvns};
use aldis_link::extractor::{
    EXTRACTOR_MAX_ACTIONS, ExtractionError, ExtractorInput, ExtractorOutput, FieldIn, MIN_ASSEMBLY,
    PacketExtractor, PacketExtractorConfig, PacketRun,
};
use aldis_link::generator::{
    GeneratorInput, GeneratorOutput, PACKET_GENERATOR_MAX_ACTIONS, PacketGenerator,
    PacketGeneratorConfig,
};
use aldis_link::protocol::{
    Aos, AosParams, IdleField, LinkProtocol, PacketProtocol, Pointer, Protocol, Tc, Tm, TmParams,
    Uslp, UslpParams,
};
use aldis_link::receiver::{
    AosChannel, AosContent, AosVc, CallerDiscardReason, DeliveryService, DiscardReason,
    FRAME_RECEIVER_MAX_ACTIONS, FrameReceiver, FrameReceiverConfig, MapSet, ReceiveProtocol,
    ReceiverActions, ReceiverInput, ReceiverOutput, TcChannel, TcVc, TmChannel, TmVc, UslpChannel,
    UslpVc, VcEntry,
};
use aldis_tm::{DataFieldContent, FshLen, TmVirtualChannelConfig};
use aldis_uslp::{PhysicalChannelConfig as UslpPhysicalChannelConfig, TransferFrameType, Upid};

use crate::exercise::Tally;
use crate::vectors::{Case, Fail, Run};

/// The data field, the packet queue, the assembly buffer, and the packet zone of the engines.
const D: usize = 40;
const Q: usize = 96;
const M: usize = 64;

/// A packet in a fixed buffer.
#[derive(Clone, Copy)]
struct Packet {
    octets: [u8; 48],
    len: usize,
}

impl Packet {
    fn octets(&self) -> &[u8] {
        self.octets.get(..self.len).unwrap_or_default()
    }
}

/// A Space Packet of `total` octets (at least 7), APID 5, count 0, data `fill`.
fn space(total: usize, fill: u8) -> Packet {
    let mut octets = [fill; 48];
    let length = u16::try_from(total.saturating_sub(7))
        .unwrap_or(0)
        .to_be_bytes();
    for (d, s) in octets
        .iter_mut()
        .zip([0x00, 0x05, 0xC0, 0x00, length[0], length[1]])
    {
        *d = s;
    }
    Packet { octets, len: total }
}

/// An Encapsulation Packet of `total` octets (at least 3) with a 2-octet header.
fn encapsulation(total: usize, fill: u8) -> Packet {
    let mut octets = [fill; 48];
    let length = u8::try_from(total).unwrap_or(0);
    for (d, s) in octets.iter_mut().zip([0xF5, length]) {
        *d = s;
    }
    Packet { octets, len: total }
}

/// Generator to extractor over `P`: packets that span fields, a field released at the deadline
/// and completed with idle packets, the refusals, `Reconfigure`, and the status.
fn trip<P: PacketProtocol>(
    t: &mut Tally,
    params: P::Params,
    field_len: usize,
    kind: IdlePacketKind,
    policy: IdlePolicy,
) {
    let Ok(vc) = P::Vc::try_from(bb(1)) else {
        t.check(false);
        return;
    };
    let Ok(base) =
        PacketGeneratorConfig::<P>::new(vc, params, bb(field_len), bb(ValidPvns::BOTH), bb(48))
    else {
        t.check(false);
        return;
    };
    let Ok(config) = base.with_idle(bb(policy), bb(kind), bb(0xA5)) else {
        t.check(false);
        return;
    };
    let config = config.with_release_deadline(Duration::from_micros(bb(100)));
    t.check(config.vc() == vc && config.field_len() == field_len);
    t.check(config.valid_pvns() == ValidPvns::BOTH && config.max_packet_len() == 48);
    t.check(config.release_deadline() == Some(Duration::from_micros(100)));
    t.check(config.idle_policy() == policy && config.idle_pattern() == 0xA5);
    t.check(config.idle_packet_kind() == P::IDLE_KIND.unwrap_or(kind));
    let Ok(mut generator) = PacketGenerator::<P, D, Q>::new(config) else {
        t.check(false);
        return;
    };
    t.check(generator.config() == &config && generator.next_deadline().is_none());
    let Ok(ext_config) = PacketExtractorConfig::<P>::new(params, ValidPvns::BOTH, bb(48)) else {
        t.check(false);
        return;
    };
    let ext_config = ext_config.with_delivery(
        bb(aldis_link::extractor::IncompletePackets::Deliver),
        bb(aldis_link::extractor::IdlePackets::Drop),
    );
    t.check(ext_config.valid_pvns() == ValidPvns::BOTH && ext_config.max_packet_len() == 48);
    t.check(ext_config.deliver_incomplete() && !ext_config.deliver_idle());
    t.check(ext_config.min_packet_len() == 3);
    let Ok(mut extractor) = PacketExtractor::<P, M, D>::new(ext_config) else {
        t.check(false);
        return;
    };
    t.check(extractor.config() == &ext_config);

    let mut out = [0u8; D];
    let packets = [space(bb(30), 1), encapsulation(bb(12), 2), space(bb(7), 3)];
    for (i, p) in packets.iter().enumerate() {
        let at = Instant::from_micros(u64::try_from(i).unwrap_or(0));
        t.check(
            generator
                .step(GeneratorInput::SubmitPacket(bb(p.octets())), at, &mut out)
                .is_ok(),
        );
    }
    // The first field is full, so no deadline runs.
    t.check(generator.next_deadline().is_none());
    flow(t, &mut generator, &mut extractor, &packets, params);

    refusals(t, &mut generator, config);
    let no_start = P::encode_pointer(&params, Pointer::NoStart)
        .ok()
        .and_then(P::header_pointer);
    extractor_refusals(t, &mut extractor, ext_config, no_start);
}

/// Releases fields until the packets are out, and feeds each to the extractor.
fn flow<P: PacketProtocol>(
    t: &mut Tally,
    generator: &mut PacketGenerator<P, D, Q>,
    extractor: &mut PacketExtractor<P, M, D>,
    packets: &[Packet; 3],
    params: P::Params,
) {
    let mut out = [0u8; D];
    let mut area = [0u8; M + D];
    let mut delivered = 0usize;
    let mut fields = 0usize;
    for round in 0..6_u64 {
        let at = Instant::from_micros(bb(1_000_u64.saturating_add(round.saturating_mul(1_000))));
        t.check(
            generator
                .step(GeneratorInput::Timeout, at, &mut out)
                .is_ok(),
        );
        let Ok(actions) = generator.step(GeneratorInput::Release, at, &mut out) else {
            t.check(false);
            return;
        };
        for action in actions.iter() {
            let GeneratorOutput::DataField(f) = action else {
                continue;
            };
            fields = fields.saturating_add(1);
            let Some(field) = f.field.slice(&out) else {
                t.check(false);
                continue;
            };
            t.check(Into::<u8>::into(f.vc) == 1 && f.route == P::route(&params));
            let input = ExtractorInput::DataField(FieldIn {
                field: bb(field),
                header_pointer: P::header_pointer(f.pointer),
                gap: false,
            });
            let Ok(got) = extractor.step(input, &mut area) else {
                t.check(false);
                continue;
            };
            for output in got.iter() {
                if let ExtractorOutput::Packets { run, count } = output {
                    let mut n = 0usize;
                    for one in PacketRun::new(*run, &area).into_iter().flatten() {
                        let same = packets.get(delivered).is_some_and(|p| one == p.octets());
                        t.check(same);
                        delivered = delivered.saturating_add(1);
                        n = n.saturating_add(1);
                    }
                    t.check(n == *count);
                }
            }
        }
    }
    t.check(delivered == 3 && fields >= 3);
}

/// The refusals of a generator leave it as it was; `Reconfigure` discards what it holds.
fn refusals<P: PacketProtocol>(
    t: &mut Tally,
    generator: &mut PacketGenerator<P, D, Q>,
    config: PacketGeneratorConfig<P>,
) {
    let mut out = [0u8; D];
    let at = Instant::from_micros(2_000);
    let invalid = space(7, 0);
    let mut wrong_version = invalid;
    if let Some(b) = wrong_version.octets.first_mut() {
        *b = 0x20;
    }
    let mut mismatch = space(8, 0);
    mismatch.len = 9;
    let refused = |g: &mut PacketGenerator<P, D, Q>, p: &[u8], out: &mut [u8; D]| {
        g.step(GeneratorInput::SubmitPacket(bb(p)), at, out)
            .err()
            .map(|e| e.kind())
    };
    t.check(refused(generator, wrong_version.octets(), &mut out) == Some(ErrorKind::InvalidField));
    t.check(refused(generator, mismatch.octets(), &mut out) == Some(ErrorKind::LengthMismatch));
    t.check(refused(generator, &[], &mut out) == Some(ErrorKind::InvalidField));
    let mut many = 0usize;
    // bound: the queue holds at most Q octets, and every accepted packet adds at least 7.
    while many < Q && refused(generator, space(bb(48), 4).octets(), &mut out).is_none() {
        many = many.saturating_add(1);
    }
    t.check(refused(generator, space(bb(48), 4).octets(), &mut out) == Some(ErrorKind::WouldBlock));
    let mut short = [0u8; 4];
    t.check(
        generator
            .step(
                GeneratorInput::Timeout,
                Instant::from_micros(9_000),
                &mut short,
            )
            .is_ok(),
    );
    t.check(
        generator
            .step(
                GeneratorInput::Release,
                Instant::from_micros(9_000),
                &mut short,
            )
            .err()
            .map(|e| e.kind())
            == Some(ErrorKind::BufferTooSmall),
    );
    let s = generator.status();
    t.check(s.packets_in.get() >= 3 && s.would_block.get() >= 1 && s.refused.get() >= 3);
    t.check(
        s.fields_out.get() >= 3
            && s.idle_packets.get() >= 1
            && s.idle_fields.get() <= s.fields_out.get(),
    );
    t.check(s.discarded_octets.get() == 0 && s.queue.high_water() >= s.queue.current());
    t.check(s.field.high_water() >= s.field.current());
    let Ok(held) = generator.step(GeneratorInput::Reconfigure(config), at, &mut out) else {
        t.check(false);
        return;
    };
    t.check(matches!(
        held.get(0),
        Some(GeneratorOutput::Discarded { octets }) if *octets > 0
    ));
    t.check(PACKET_GENERATOR_MAX_ACTIONS == 1 && generator.status().discarded_octets.get() > 0);
}

/// The extractor takes a gap, refuses an area that is too small, counts, and reconfigures.
fn extractor_refusals<P: PacketProtocol>(
    t: &mut Tally,
    extractor: &mut PacketExtractor<P, M, D>,
    ext_config: PacketExtractorConfig<P>,
    no_start: Option<P::HeaderPointer>,
) {
    let mut area = [0u8; M + D];
    let field = [0u8; D];
    let gap = ExtractorInput::DataField(FieldIn {
        field: bb(&field),
        header_pointer: bb(no_start),
        gap: true,
    });
    t.check(extractor.step(gap, &mut area).is_ok());
    let mut tiny = [0u8; 8];
    let input = ExtractorInput::DataField(FieldIn {
        field: bb(&field),
        header_pointer: no_start,
        gap: false,
    });
    t.check(
        extractor.step(input, &mut tiny).err().map(|e| e.kind()) == Some(ErrorKind::BufferTooSmall),
    );
    let s = extractor.status();
    t.check(s.fields_in.get() >= 4 && s.packets_out.get() >= 3 && s.gaps.get() == 1);
    t.check(s.assembly.high_water() >= 7 && s.idle_packets.get() <= s.fields_in.get());
    t.check(
        s.incomplete_out.get() == 0
            && s.packet_too_long.get() == 0
            && s.invalid_pvn.get() == 0
            && s.length_inconsistent.get() == 0,
    );
    t.check(
        extractor
            .step(ExtractorInput::Reconfigure(ext_config), &mut area)
            .is_ok(),
    );
    t.check(EXTRACTOR_MAX_ACTIONS == 4 && MIN_ASSEMBLY == 8);
}

/// The pointer values and the data field headers of `P` (docs/04-engines.md §2.1).
fn pointers<P: PacketProtocol>(t: &mut Tally, params: P::Params, none: u16, idle: Option<u16>) {
    let raw = |pointer: Pointer| P::encode_pointer(&params, pointer).ok().map(P::raw_pointer);
    t.check(raw(Pointer::NoStart) == Some(none));
    t.check(raw(Pointer::OnlyIdle) == idle);
    t.check(raw(Pointer::StartsAt(bb(3))) == Some(3));
    t.check(P::encode_pointer(&params, Pointer::StartsAt(bb(usize::MAX))).is_err());
    t.check(P::max_zone_len(&params) > 1);
    let three = P::encode_pointer(&params, Pointer::StartsAt(bb(3))).ok();
    let mut header = [0u8; 3];
    if let (Some(h), Some(three)) = (header.get_mut(..P::PACKET_HEADER_LEN), three) {
        P::write_header(&params, three, h);
    }
    let mut field = [0u8; 8];
    let zone = field.get_mut(P::PACKET_HEADER_LEN..).unwrap_or_default();
    for (d, s) in zone.iter_mut().zip([9u8, 8, 7]) {
        *d = s;
    }
    for (d, s) in field
        .iter_mut()
        .zip(header.iter().take(P::PACKET_HEADER_LEN))
    {
        *d = *s;
    }
    let parsed = P::parse(&params, three.and_then(P::header_pointer), &field);
    t.check(parsed.is_ok_and(|p| p.pointer == Pointer::StartsAt(3)));
    let no_start = P::encode_pointer(&params, Pointer::NoStart)
        .ok()
        .and_then(P::header_pointer);
    t.check(P::parse(&params, no_start, &[]).is_err() || P::PACKET_HEADER_LEN == 0);
    t.check(P::DELIMITS_IDLE_EIP == (P::ID == LinkProtocol::Uslp));
    t.check(matches!(
        P::IDLE_FIELD,
        IdleField::Packets | IdleField::Pattern
    ));
}

/// The shared types.
fn common(t: &mut Tally) {
    let mut c = Counter::new();
    c.incr();
    c.add(bb(4));
    t.check(c.get() == 5 && Counter::default() < c);
    let mut o = Occupancy::new();
    o.set(bb(9));
    o.set(bb(2));
    t.check(o.current() == 2 && o.high_water() == 9);
    t.check(Qos::default() == Qos::SequenceControlled && Qos::Expedited != Qos::default());
    t.check(
        ValidPvns::new(
            bb(aldis_link::common::SpacePackets::Deny),
            bb(aldis_link::common::EncapsulationPackets::Deny),
        )
        .is_err(),
    );
    t.check(
        ValidPvns::new(
            bb(aldis_link::common::SpacePackets::Allow),
            bb(aldis_link::common::EncapsulationPackets::Deny),
        ) == Ok(ValidPvns::SPACE),
    );
    t.check(ValidPvns::from_versions(&[bb(7)]) == Ok(ValidPvns::ENCAPSULATION));
    t.check(ValidPvns::from_versions(&[bb(0), 7]) == Ok(ValidPvns::BOTH));
    t.check(ValidPvns::from_versions(&[bb(1)]).is_err() && ValidPvns::from_versions(&[]).is_err());
    t.check(ValidPvns::BOTH.space() && ValidPvns::BOTH.encapsulation());
    t.check(IdlePacketKind::SpacePacket.is_valid_in(ValidPvns::SPACE));
    t.check(!IdlePacketKind::Encapsulation.is_valid_in(ValidPvns::SPACE));
    t.check(IdlePolicy::default() == IdlePolicy::Oid);
    t.check(Tm::ID == LinkProtocol::Tm && Tc::ID == LinkProtocol::Tc);
    t.check(Aos::ID == LinkProtocol::Aos && Uslp::ID == LinkProtocol::Uslp);
    t.check(<Tm as Protocol>::Vc::try_from(bb(8)).is_err());
    t.check(<Tc as Protocol>::Vc::try_from(bb(63)).is_ok());
    t.check(ExtractionError::PacketTooLong != ExtractionError::InvalidPvn);
}

/// A frame of `len` octets: `head` first, then `fill`.
fn frame(len: usize, head: &[u8], fill: u8) -> [u8; 40] {
    let mut octets = [fill; 40];
    for (d, s) in octets.iter_mut().zip(head).take(len) {
        *d = *s;
    }
    octets
}

/// A protocol whose `Plain` frame the exerciser builds from octets (RS-023): the codec decodes
/// them as the one frame of a physical channel of their length, knows no virtual channel, checks
/// no FECF, and takes the `NoSecurity` step.
trait PlainOf: ReceiveProtocol {
    /// The `Plain` frame, or the codec's refusal.
    fn plain(octets: &[u8]) -> Result<Self::Plain<'_>, Error>;
}

impl PlainOf for Tm {
    fn plain(octets: &[u8]) -> Result<Self::Plain<'_>, Error> {
        let pc = aldis_tm::TmPhysicalChannelConfig::new(octets.len(), false)?;
        aldis_tm::TmFrame::decode(octets, &pc)?.into_plain(NoSecurity)
    }
}

/// A lookup that holds no AOS virtual channel.
struct NoAosVcs;

impl aldis_core::lookup::ChannelLookup<SpacecraftId<10>, VcId<6>> for NoAosVcs {
    type Vc = aldis_aos::AosVirtualChannelConfig;

    fn has_spacecraft(&self, _: SpacecraftId<10>) -> bool {
        false
    }

    fn vc(&self, _: SpacecraftId<10>, _: VcId<6>) -> Option<aldis_aos::AosVirtualChannelConfig> {
        None
    }
}

impl PlainOf for Aos {
    fn plain(octets: &[u8]) -> Result<Self::Plain<'_>, Error> {
        let pc = aldis_aos::AosPhysicalChannelConfig::new(
            octets.len(),
            false,
            2,
            false,
            AosEdition::Issue5,
        )?;
        let frame = aldis_aos::AosFrame::decode(octets, &pc, &NoAosVcs)?;
        // The step a caller takes to reject the frame of a channel it does not hold.
        t_check(&frame);
        frame.into_plain(NoSecurity)
    }
}

/// Calls `check`, which rejects a frame of a channel the lookup does not hold.
fn t_check(frame: &aldis_aos::AosFrame<'_>) -> bool {
    bb(frame.clone()).check(&[]).is_err()
}

/// A lookup that holds no TC channel.
struct NoTcChannels(aldis_tc::PhysicalChannelConfig);

impl aldis_core::lookup::PhysicalLookup for NoTcChannels {
    type Physical = aldis_tc::PhysicalChannelConfig;

    fn physical_channel(&self) -> aldis_tc::PhysicalChannelConfig {
        self.0
    }
}

impl aldis_core::lookup::ChannelLookup<aldis_tc::TcSpacecraftId, aldis_tc::TcVcId>
    for NoTcChannels
{
    type Vc = aldis_tc::VcConfig;

    fn has_spacecraft(&self, _: aldis_tc::TcSpacecraftId) -> bool {
        false
    }

    fn vc(&self, _: aldis_tc::TcSpacecraftId, _: aldis_tc::TcVcId) -> Option<aldis_tc::VcConfig> {
        None
    }
}

impl aldis_core::lookup::MapLookup<aldis_tc::TcSpacecraftId, aldis_tc::TcVcId, aldis_tc::TcMapId>
    for NoTcChannels
{
    type Map = aldis_tc::MapConfig;

    fn map(
        &self,
        _: aldis_tc::TcSpacecraftId,
        _: aldis_tc::TcVcId,
        _: aldis_tc::TcMapId,
    ) -> Option<aldis_tc::MapConfig> {
        None
    }
}

impl PlainOf for Tc {
    fn plain(octets: &[u8]) -> Result<Self::Plain<'_>, Error> {
        let channels = NoTcChannels(aldis_tc::PhysicalChannelConfig::new(octets.len(), false)?);
        aldis_tc::TcFrame::decode(octets, &channels)?.into_plain(NoSecurity)
    }
}

/// A lookup that holds no USLP channel.
struct NoUslpChannels(aldis_uslp::PhysicalChannelConfig);

impl aldis_core::lookup::PhysicalLookup for NoUslpChannels {
    type Physical = aldis_uslp::PhysicalChannelConfig;

    fn physical_channel(&self) -> aldis_uslp::PhysicalChannelConfig {
        self.0
    }
}

impl aldis_core::lookup::ChannelLookup<aldis_uslp::UslpSpacecraftId, aldis_uslp::UslpVcId>
    for NoUslpChannels
{
    type Vc = aldis_uslp::VcConfig;

    fn has_spacecraft(&self, _: aldis_uslp::UslpSpacecraftId) -> bool {
        false
    }

    fn vc(
        &self,
        _: aldis_uslp::UslpSpacecraftId,
        _: aldis_uslp::UslpVcId,
    ) -> Option<aldis_uslp::VcConfig> {
        None
    }
}

impl
    aldis_core::lookup::MapLookup<
        aldis_uslp::UslpSpacecraftId,
        aldis_uslp::UslpVcId,
        aldis_uslp::UslpMapId,
    > for NoUslpChannels
{
    type Map = aldis_uslp::MapConfig;

    fn map(
        &self,
        _: aldis_uslp::UslpSpacecraftId,
        _: aldis_uslp::UslpVcId,
        _: aldis_uslp::UslpMapId,
    ) -> Option<aldis_uslp::MapConfig> {
        None
    }
}

impl PlainOf for Uslp {
    fn plain(octets: &[u8]) -> Result<Self::Plain<'_>, Error> {
        let pc = aldis_uslp::PhysicalChannelConfig::new(
            aldis_uslp::TransferFrameType::Fixed,
            octets.len(),
            2,
            false,
        )?;
        aldis_uslp::UslpFrame::decode(octets, &NoUslpChannels(pc))?.into_plain(NoSecurity)
    }
}

/// One frame into a receiver: the codec decodes it first, and its refusal is the error.
fn feed<P: PlainOf, const V: usize>(
    rx: &mut FrameReceiver<P, V>,
    octets: &[u8],
    area: &mut [u8],
) -> Result<ReceiverActions<P>, Error> {
    let plain = P::plain(bb(octets))?;
    rx.step(ReceiverInput::Frame(plain), area)
}

/// The `FrameReceiver` for each protocol: a frame of a served VC, one of an unknown VC, a gap,
/// the other inputs, and the refusals (LNK-050…LNK-054, LNK-079…LNK-081).
fn receivers(t: &mut Tally) {
    const LEN: usize = 40;
    let mut area = [0u8; LEN + 4];
    // TM: VC 1 with an OCF and a Secondary Header of 2 octets.
    let config = <Tm as Protocol>::Vc::try_from(bb(1)).and_then(|vcid| {
        let fsh = FshLen::new(bb(2)).ok_or(Error::new(ErrorKind::InvalidConfig))?;
        let content = TmVirtualChannelConfig::new(vcid, bb(DataFieldContent::Packets))
            .with_ocf()
            .with_fsh(fsh);
        let physical = aldis_tm::TmPhysicalChannelConfig::new(bb(LEN), bb(false))?;
        FrameReceiverConfig::<Tm, 4>::new(
            TmChannel::new(physical, DeliveryService::Vc, DeliveryService::Mc),
            &[VcEntry::new(vcid, TmVc::new(content, bb(true)))],
        )
    });
    let Ok(config) = config else {
        t.check(false);
        return;
    };
    t.check(config.frame_len() == LEN && !config.fecf() && !config.raw_frames());
    t.check(config.area_len() == LEN && config.vcs().count() == 1);
    t.check(
        config.channel().ocf() == DeliveryService::Vc
            && config.channel().fsh() == DeliveryService::Mc,
    );
    let mut tm = FrameReceiver::<Tm, 4>::new(config);
    // VC 1, OCF flag, Secondary Header flag, the FHP 0, then the header 0x01 0xAA, the data, the
    // OCF.
    let mut head = [0u8; LEN];
    for (d, s) in head
        .iter_mut()
        .zip([0x00, 0x13, 0, 0, 0x98, 0x00, 0x01, 0xAA])
    {
        *d = s;
    }
    for d in head.iter_mut().skip(LEN - 4) {
        *d = 0x01;
    }
    let first = frame(LEN, &head, 0x42);
    let mut next = first;
    for (i, d) in [(2, 3), (3, 3)] {
        if let Some(b) = next.get_mut(i) {
            *b = d;
        }
    }
    t.check(feed(&mut tm, &first, &mut area).is_ok_and(|a| a.len() == 3));
    let gapped = feed(&mut tm, &next, &mut area);
    t.check(gapped.is_ok_and(|a| {
        a.len() == FRAME_RECEIVER_MAX_ACTIONS
            && matches!(a.get(0), Some(ReceiverOutput::FrameGap { missing: 2, .. }))
    }));
    let mut unknown = first;
    if let Some(b) = unknown.get_mut(1) {
        *b = 0x1B;
    }
    t.check(feed(&mut tm, &unknown, &mut area).is_ok_and(|a| {
        matches!(
            a.iter().last(),
            Some(ReceiverOutput::FrameDiscarded {
                reason: DiscardReason::UnknownChannel,
                ..
            })
        )
    }));
    t.check(feed(&mut tm, &first[1..], &mut area).is_err());
    t.check(tm.step(ReceiverInput::FrameLoss, &mut area).is_ok());
    t.check(
        tm.step(
            ReceiverInput::CallerDiscard(bb(CallerDiscardReason::CrcMismatch)),
            &mut area,
        )
        .is_ok(),
    );
    t.check(tm.step(ReceiverInput::RawFrame(&first), &mut area).is_err());
    t.check(
        tm.step(ReceiverInput::Reconfigure(config), &mut area)
            .is_ok_and(|a| a.is_empty()),
    );
    let status = tm.status();
    t.check(
        status.frames_in.get() == 3
            && status.unknown_channel.get() == 1
            && status.refused.get() == 1,
    );
    t.check(
        status.gaps.get() == 2 && status.crc_mismatch.get() == 1 && status.frame_loss.get() == 1,
    );
    t.check(status.not_served.get() == 0 && status.oid_frames.get() == 0);
    t.check(status.raw_frames_in.get() == 0);
    t.check(status.count_discontinuities.get() == 1 && status.header_uncorrectable.get() == 0);
    t.check(status.security.get() == 0);
    t.check(tm.vcs().count() == 1 && tm.config() == &config);
}

/// AOS receiver: an Insert Zone, a bitstream VC, raw frames.
fn receiver_aos(t: &mut Tally) {
    const LEN: usize = 40;
    let mut area = [0u8; LEN + 4];
    // AOS: an Insert Zone of 2 octets, VC 1 of bitstream, raw frames accepted.
    let aos_config = <Aos as Protocol>::Vc::try_from(bb(1)).and_then(|vcid| {
        let physical =
            AosPhysicalChannelConfig::new(bb(LEN), bb(false), bb(2), bb(true), AosEdition::Issue5)?;
        FrameReceiverConfig::<Aos, 4>::new(
            AosChannel::new(physical),
            &[VcEntry::new(
                vcid,
                AosVc::new(bb(AosContent::Bitstream), bb(false)),
            )],
        )
        .and_then(|c| c.with_raw_frames(bb(true)))
    });
    let Ok(aos_config) = aos_config else {
        t.check(false);
        return;
    };
    let mut aos = FrameReceiver::<Aos, 4>::new(aos_config);
    let aos_in = frame(
        LEN,
        &[0x40, 0x01, 0, 0, 0, 0x00, 0xC1, 0xC2, 0x00, 0x13],
        0x00,
    );
    t.check(feed(&mut aos, &aos_in, &mut area).is_ok_and(|o| o.len() == 2));
    t.check(
        aos.step(ReceiverInput::RawFrame(&aos_in), &mut area)
            .is_ok_and(|o| {
                matches!(
                    o.get(0),
                    Some(ReceiverOutput::InsertSdu { replay: None, .. })
                )
            }),
    );
    t.check(aos_config.raw_frames() && aos_config.channel().insert_zone_len() == 2);
    let beyond = frame(
        LEN,
        &[0x40, 0x01, 0, 0, 1, 0x00, 0xC1, 0xC2, 0x3F, 0x00],
        0x00,
    );
    t.check(feed(&mut aos, &beyond, &mut area).is_err());
    let content = aos_config.vcs().next().map(|e| e.params().content());
    t.check(content == Some(AosContent::Bitstream));
}

/// USLP receiver.
fn receiver_uslp(t: &mut Tally) {
    const LEN: usize = 40;
    let mut area = [0u8; LEN + 4];
    // USLP: an unserved VC 3 and a COP VC 2, MAP 0 only.
    let uslp_config = MapId::<4>::new(bb(0)).and_then(|map| {
        let maps = MapSet::new(&[map]);
        let one = <Uslp as Protocol>::Vc::try_from(bb(1)).ok()?;
        let two = <Uslp as Protocol>::Vc::try_from(bb(3)).ok()?;
        let physical =
            UslpPhysicalChannelConfig::new(TransferFrameType::Fixed, bb(LEN), bb(2), bb(false))
                .ok()?;
        FrameReceiverConfig::<Uslp, 4>::new(
            UslpChannel::new(physical, DeliveryService::Mc).ok()?,
            &[
                VcEntry::new(
                    one,
                    UslpVc::new(
                        maps,
                        bb(aldis_link::receiver::CopInEffect::Disabled),
                        bb(aldis_link::receiver::VcService::Served),
                    ),
                ),
                VcEntry::new(
                    two,
                    UslpVc::new(
                        maps,
                        bb(aldis_link::receiver::CopInEffect::Enabled),
                        bb(aldis_link::receiver::VcService::Unserved),
                    ),
                ),
            ],
        )
        .ok()
    });
    let Some(uslp_config) = uslp_config else {
        t.check(false);
        return;
    };
    let mut uslp = FrameReceiver::<Uslp, 4>::new(uslp_config);
    // VC 1, MAP 0, a VCF Count of one octet, then the Insert Zone and the TFDF.
    let uslp_in = frame(
        LEN,
        &[0xC0, 0x00, 0x00, 0x20, 0x00, 0x27, 0x01, 0x05, 0xD1, 0xD2],
        0x00,
    );
    t.check(feed(&mut uslp, &uslp_in, &mut area).is_ok_and(|o| o.len() == 2));
    t.check(
        feed(&mut uslp, &uslp_in, &mut area)
            .is_ok_and(|o| matches!(o.get(0), Some(ReceiverOutput::CountDiscontinuity { .. }))),
    );
    let control = frame(LEN, &[0xC0, 0x00, 0x00, 0x20, 0x00, 0x27, 0xC0, 0x01], 0x00);
    let mut protocol_control = control;
    if let Some(b) = protocol_control.get_mut(6) {
        *b = 0xC1;
    }
    t.check(feed(&mut uslp, &protocol_control, &mut area).is_ok());
    let mut reserved = control;
    if let Some(b) = reserved.get_mut(6) {
        *b = 0x41;
    }
    t.check(feed(&mut uslp, &reserved, &mut area).is_err());
    let mut wrong_map = control;
    if let Some(b) = wrong_map.get_mut(3) {
        *b = 0x22;
    }
    t.check(feed(&mut uslp, &wrong_map, &mut area).is_ok_and(|o| {
        matches!(
            o.iter().last(),
            Some(ReceiverOutput::FrameDiscarded { map: Some(_), .. })
        )
    }));
    t.check(uslp_config.channel().ocf() == DeliveryService::Mc && uslp_config.vcs().count() == 2);
    t.check(uslp.status().count_discontinuities.get() == 1);
    t.check(uslp_config.vcs().any(|e| {
        let p = e.params();
        p.cop() && !p.served() && MapId::<4>::new(bb(0)).is_some_and(|m| p.maps().contains(m))
    }));
}

/// TC receiver.
fn receiver_tc(t: &mut Tally) {
    const LEN: usize = 40;
    let mut area = [0u8; LEN + 4];
    // TC: VC 1 is served, VC 2 is not.
    let tc_config = <Tc as Protocol>::Vc::try_from(bb(1)).and_then(|one| {
        let two = <Tc as Protocol>::Vc::try_from(bb(2))?;
        let physical = aldis_tc::PhysicalChannelConfig::new(bb(LEN), bb(false))?;
        FrameReceiverConfig::<Tc, 4>::new(
            TcChannel::new(physical),
            &[
                VcEntry::new(one, TcVc::SERVED),
                VcEntry::new(two, TcVc::UNSERVED),
            ],
        )
    });
    let Ok(tc_config) = tc_config else {
        t.check(false);
        return;
    };
    let mut tc = FrameReceiver::<Tc, 4>::new(tc_config);
    let tc_in = frame(LEN, &[0x00, 0x2A, 0x04, 0x27, 0x00], 0x00);
    t.check(
        feed(&mut tc, &tc_in, &mut area)
            .is_ok_and(|o| matches!(o.get(0), Some(ReceiverOutput::TcFrame { .. }))),
    );
    let mut served_not = tc_in;
    if let Some(b) = served_not.get_mut(2) {
        *b = 0x08;
    }
    t.check(feed(&mut tc, &served_not, &mut area).is_ok_and(|o| {
        matches!(
            o.get(0),
            Some(ReceiverOutput::FrameDiscarded {
                reason: DiscardReason::NotServed,
                ..
            })
        )
    }));
    t.check(tc.status().not_served.get() == 1 && TcVc::SERVED.served());
}

pub fn run(t: &mut Tally) {
    common(t);
    crate::link_send::run(t);
    crate::link_map::run(t);
    receivers(t);
    receiver_aos(t);
    receiver_uslp(t);
    receiver_tc(t);
    let uslp = MapId::<4>::new(bb(2))
        .and_then(|map| UslpParams::new(Upid::Packets, map, Qos::Expedited).ok());
    let aos4 = AosParams {
        edition: AosEdition::Issue4Compatible,
    };
    trip::<Tm>(
        t,
        TmParams,
        24,
        IdlePacketKind::SpacePacket,
        IdlePolicy::Oid,
    );
    trip::<Tm>(
        t,
        TmParams,
        24,
        IdlePacketKind::Encapsulation,
        IdlePolicy::IdleField,
    );
    trip::<Aos>(
        t,
        AosParams::default(),
        26,
        IdlePacketKind::SpacePacket,
        IdlePolicy::Oid,
    );
    trip::<Aos>(
        t,
        aos4,
        26,
        IdlePacketKind::Encapsulation,
        IdlePolicy::IdleField,
    );
    pointers::<Tm>(t, TmParams, 0x7FF, Some(0x7FE));
    pointers::<Aos>(t, AosParams::default(), 0xFFFF, Some(0xFFFE));
    pointers::<Aos>(t, aos4, 0x7FF, Some(0x7FE));
    if let Some(params) = uslp {
        trip::<Uslp>(
            t,
            params,
            27,
            IdlePacketKind::Encapsulation,
            IdlePolicy::Oid,
        );
        pointers::<Uslp>(t, params, 0xFFFF, None);
        t.check(Uslp::route(&params).is_some_and(|r| r.map.get() == 2 && r.qos == Qos::Expedited));
    } else {
        t.check(false);
    }
}

/// The `link/` vector group (CCSDS engine scenarios, M4 WP-2a and WP-2b). The directory holds
/// engine scenarios, which the host suites run, so no case is generated; a case that did
/// arrive fails until it gets a handler.
pub const fn vector(_case: &Case) -> Run {
    Err(Fail::Vector)
}
