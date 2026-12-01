//! The `FrameReceiver` procedure for AOS frames (732.0 §4.3.3–§4.3.7; LNK-050…LNK-054, LNK-077;
//! OI-70, OI-77, OI-78).

use aldis_aos::{AosPhysicalChannelConfig, BitstreamPointer, Bpdu};
use aldis_core::bits::be_uint;
use aldis_core::ids::VcId;
use aldis_core::{Error, ErrorKind, FrameFormat, Result, field};

use super::{
    ChannelScope, DiscardReason, FrameContext, ReceiveProtocol, ReceiverOutput, header,
    lay_out_with_security, ocf_of, spec, vc_of,
};
use crate::protocol::Aos;

/// The octets of the AOS Primary Header without the FHEC (732.0 §4.1.2).
const PRIMARY_HEADER_LEN: usize = Aos::PRIMARY_HEADER_LEN;
/// The VCID of an OID frame, all ones (732.0 §4.1.2.3.3, §4.1.4.1.5.1).
const OID_VC: u8 = 63;

/// The fields the receiver reads of the AOS Primary Header by bit position (732.0 §4.1.2;
/// GEN-051).
mod layout {
    use aldis_core::bits::Field;

    use super::PRIMARY_HEADER_LEN as N;

    pub(super) type Vcid = Field<N, 10, 6>;
    pub(super) type Replay = Field<N, 40, 1>;
    pub(super) type CycleUse = Field<N, 41, 1>;
    pub(super) type Cycle = Field<N, 44, 4>;
}

/// The parameters of an AOS physical channel that the receiver needs (732.0 §5 Table 5-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AosChannel {
    physical: AosPhysicalChannelConfig,
}

impl AosChannel {
    /// The channel with an Insert Zone of `insert_zone_len` octets (0 for none) and a Frame
    /// Header Error Control if `fhec`.
    ///
    /// Requirements: LNK-050…LNK-054, LNK-077; 732.0 §4.3.3–§4.3.7; docs/04-engines.md §3.1.
    #[must_use]
    pub const fn new(physical: AosPhysicalChannelConfig) -> Self {
        Self { physical }
    }

    /// The managed parameters of the physical channel.
    #[must_use]
    pub const fn physical(&self) -> &AosPhysicalChannelConfig {
        &self.physical
    }

    /// The octets of the Insert Zone.
    ///
    /// Requirements: LNK-050…LNK-054, LNK-077; 732.0 §4.3.3–§4.3.7; docs/04-engines.md §3.1.
    #[must_use]
    pub const fn insert_zone_len(&self) -> usize {
        self.physical.insert_zone_len()
    }

    /// Whether frames have an FHEC.
    ///
    /// Requirements: LNK-050…LNK-054, LNK-077; 732.0 §4.3.3–§4.3.7; docs/04-engines.md §3.1.
    #[must_use]
    pub const fn fhec(&self) -> bool {
        self.physical.fhec()
    }

    const fn header_len(&self) -> usize {
        PRIMARY_HEADER_LEN.saturating_add(if self.physical.fhec() { 2 } else { 0 })
    }
}

/// What an AOS VC carries, and so what the receiver delivers for it (732.0 §4.1.4; LNK-050,
/// LNK-077).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AosContent {
    /// `M_PDU`s: the data field goes to a `PacketExtractor`.
    Packets,
    /// `VCA_SDU`s: each data field is one SDU.
    Vca,
    /// `B_PDU`s: the valid bits of each are delivered, the idle bits dropped.
    Bitstream,
    /// A VC whose service the receiver does not provide: `NotServed`.
    Unserved,
}

/// The parameters of an AOS VC that the receiver needs (732.0 §5 Table 5-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AosVc {
    content: AosContent,
    ocf: bool,
}

impl AosVc {
    /// A VC with `content`, whose frames carry an OCF if `ocf` (the `VC_OCF` service).
    ///
    /// Requirements: LNK-050…LNK-054, LNK-077; 732.0 §4.3.3–§4.3.7; docs/04-engines.md §3.1.
    #[must_use]
    pub const fn new(content: AosContent, ocf: bool) -> Self {
        Self { content, ocf }
    }

    /// What the VC carries.
    ///
    /// Requirements: LNK-050…LNK-054, LNK-077; 732.0 §4.3.3–§4.3.7; docs/04-engines.md §3.1.
    #[must_use]
    pub const fn content(&self) -> AosContent {
        self.content
    }

    /// Whether its frames have an OCF.
    ///
    /// Requirements: LNK-050…LNK-054, LNK-077; 732.0 §4.3.3–§4.3.7; docs/04-engines.md §3.1.
    #[must_use]
    pub const fn ocf(&self) -> bool {
        self.ocf
    }
}

const fn aos_fits(frame_len: usize, channel: &AosChannel, vc: Option<&AosVc>) -> bool {
    let fecf = channel.physical.fecf();
    let ocf = match vc {
        Some(v) if v.ocf => 4,
        _ => 0,
    };
    let needed = channel
        .header_len()
        .saturating_add(channel.physical.insert_zone_len())
        .saturating_add(if fecf { 2 } else { 0 })
        .saturating_add(ocf)
        .saturating_add(1);
    frame_len >= needed
}

impl<const V: usize> super::FrameReceiverConfig<Aos, V> {
    /// Const-evaluable counterpart of [`Self::new`] for AOS (LNK-050…LNK-054, RS-012).
    ///
    /// # Errors
    /// As [`Self::new`].
    pub const fn new_const(channel: AosChannel, vcs: &[super::VcEntry<Aos>]) -> Result<Self> {
        let bad_len = Error::new(ErrorKind::InvalidConfig).with_field(field::FRAME_LEN);
        let frame_len = channel.physical.frame_len();
        if vcs.len() > V {
            return Err(Error::new(ErrorKind::CapacityExceeded).with_field(field::VC_ID));
        }
        let mut table = [None; V];
        let mut dst: &mut [Option<super::VcEntry<Aos>>] = &mut table;
        let mut rest = vcs;
        // bound: at most `V` iterations (`dst` and `rest` shrink by one each step).
        while let (Some((slot, d_tail)), Some((entry, e_tail))) =
            (dst.split_first_mut(), rest.split_first())
        {
            let mut later = e_tail;
            // bound: at most `V - 1` iterations (`later` shrinks by one each step).
            while let Some((other, l_tail)) = later.split_first() {
                if other.vc.get() == entry.vc.get() {
                    return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::VC_ID));
                }
                later = l_tail;
            }
            if !aos_fits(frame_len, &channel, Some(&entry.params)) {
                return Err(bad_len);
            }
            *slot = Some(*entry);
            dst = d_tail;
            rest = e_tail;
        }
        Ok(Self {
            channel,
            vcs: table,
            raw_frames: false,
        })
    }

    /// Const-evaluable counterpart of [`Self::with_raw_frames`] for AOS (LNK-079, RS-012).
    ///
    /// # Errors
    /// As [`Self::with_raw_frames`].
    pub const fn with_raw_frames_const(self, on: bool) -> Result<Self> {
        if on && self.channel.physical.insert_zone_len() == 0 {
            return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::RAW_FRAMES));
        }
        Ok(Self {
            raw_frames: on,
            ..self
        })
    }
}

impl ReceiveProtocol for Aos {
    type Channel = AosChannel;
    type VcParams = AosVc;
    type Plain<'a> = aldis_core::Plain<aldis_aos::AosFrame<'a>>;
    type HeaderPointer = ();

    fn plain_octets<'a>(frame: &Self::Plain<'a>) -> &'a [u8] {
        frame.as_bytes()
    }

    fn physical(channel: &AosChannel) -> &AosPhysicalChannelConfig {
        &channel.physical
    }

    fn fits(frame_len: usize, channel: &AosChannel, vc: Option<&AosVc>) -> bool {
        aos_fits(frame_len, channel, vc)
    }

    fn raw_insert_zone_offset(channel: &AosChannel, _: &[u8]) -> Result<usize> {
        Ok(channel.header_len())
    }

    fn receive<const V: usize, B: aldis_core::OutputBuffer + ?Sized>(
        cx: &mut FrameContext<'_, Self, V, B>,
        plain: &Self::Plain<'_>,
    ) -> Result<()> {
        let frame = Self::plain_octets(plain);
        let h = header::<PRIMARY_HEADER_LEN>(frame)?;
        let [_, _, c0, c1, c2, _] = h;
        let vc: VcId<6> = vc_of::<Self>(layout::Vcid::get_u8(&h))?;
        let replay = layout::Replay::flag(&h);
        let cycle_use = layout::CycleUse::flag(&h);
        let oid = vc.get() == OID_VC;
        let params = cx.params(vc);
        let channel = *cx.cfg().channel();
        // The OCF is a service of the VC (VC_OCF): a frame of a VC that is not configured has
        // none to extract (732.0 §4.3.7.4).
        let ocf_present = params.is_some_and(|p| p.ocf);
        let framed = lay_out_with_security(
            frame,
            spec(
                frame.len(),
                channel.header_len(),
                channel.physical.insert_zone_len(),
                ocf_present,
                cx.cfg().fecf(),
            ),
            plain.security_header().len(),
            plain.security_trailer().len(),
        )?;
        // A B_PDU is read before any state changes: a pointer beyond the zone refuses the frame.
        let served_bitstream = !oid && params.is_some_and(|p| p.content == AosContent::Bitstream);
        let bpdu = if served_bitstream {
            Some(Bpdu::decode(framed.data())?)
        } else {
            None
        };
        let replay_flag = Some(replay);
        if !oid && params.is_none() {
            // The Insert Zone is extracted whatever the GVCID (732.0 §4.3.7.4; LNK-050).
            cx.deliver_insert(framed.secondary(), replay_flag)?;
            return cx.discard(DiscardReason::UnknownChannel, Some(vc), None);
        }
        // Frames of the Replay service take no part in the counting (OI-70).
        let mut raised = false;
        if !oid && !replay {
            let (value, bits) = if cycle_use {
                (be_uint(&[layout::Cycle::get_u8(&h), c0, c1, c2]), 28)
            } else {
                (be_uint(&[c0, c1, c2]), 24)
            };
            // A change of the Cycle Use Flag restarts the count: a discontinuity (OI-78).
            let changed = cx.change_cycle_use(vc, cycle_use);
            let counted = cx.count_vc(vc, false, value, bits)?;
            if changed {
                cx.discontinuity(vc)?;
            }
            raised = counted || changed;
        }
        let content = params.map(|p| p.content);
        if content == Some(AosContent::Unserved) {
            cx.deliver_insert(framed.secondary(), replay_flag)?;
            return cx.discard(DiscardReason::NotServed, Some(vc), None);
        }
        if raised {
            cx.mark_gap(vc);
        }
        cx.deliver_insert(framed.secondary(), replay_flag)?;
        cx.deliver_ocf(
            Some(ChannelScope::VirtualChannel(vc)),
            ocf_of(framed.ocf()).filter(|_| ocf_present),
            replay_flag,
        )?;
        if oid {
            cx.count_oid();
            return Ok(());
        }
        let (data, bit_count) = match bpdu {
            Some(b) => match b.pointer() {
                // The B_PDU holds no valid bit: it is dropped (732.0 §4.1.4.3.3.4; LNK-077).
                BitstreamPointer::OnlyIdle => return Ok(()),
                BitstreamPointer::AllValid => {
                    let zone = b.data_zone();
                    let bits = zone.len().saturating_mul(8);
                    (cx.put_bits(zone, bits)?, Some(bits))
                }
                BitstreamPointer::ValidBits(count) => {
                    let bits = usize::from(count.get());
                    (cx.put_bits(b.data_zone(), bits)?, Some(bits))
                }
            },
            None => (cx.put(framed.data())?, None),
        };
        let gap = cx.take_gap(vc);
        cx.push(ReceiverOutput::DataField {
            vc,
            data,
            bit_count,
            pointer: None,
            gap,
            replay: replay_flag,
        })
    }
}
