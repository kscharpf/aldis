//! The `FrameReceiver` procedure for TC frames (232.0 §4.4.5–§4.4.7; LNK-050, LNK-081).

use ccsds_core::{FrameFormat, Plain, Result};
use ccsds_tc::{PhysicalChannelConfig, TcFormat, TcFrame};

use super::{DiscardReason, FrameContext, ReceiverOutput, ReceiverVcParams, header};

/// The octets of the TC Primary Header and the Frame Sequence Number (232.0 §4.1.2).
const HEADER_LEN: usize = TcFormat::PRIMARY_HEADER_LEN;

/// The fields of the TC Primary Header the receiver reads, by bit position (232.0 §4.1.2;
/// GEN-051).
mod layout {
    use ccsds_core::bits::Field;

    use super::HEADER_LEN as N;

    pub(super) type Vcid = Field<N, 16, 6>;
}

/// The parameters of a TC physical channel that the receiver needs: none.
///
/// FARM-1 and the MAP demultiplexing decide acceptance (232.0 §4.4.5–6; LNK-050). The configured
/// frame length is the Maximum Transfer Frame Length: TC frames vary in length (232.0 §2.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TcChannel {
    physical: PhysicalChannelConfig,
}

impl TcChannel {
    /// The channel of the physical channel `physical`, whose maximum frame length and FECF
    /// are the receiver's (232.0 Table 5-1; LNK-050).
    #[must_use]
    pub const fn new(physical: PhysicalChannelConfig) -> Self {
        Self { physical }
    }

    /// The managed parameters of the physical channel.
    #[must_use]
    pub const fn physical(&self) -> &PhysicalChannelConfig {
        &self.physical
    }
}

/// The parameters of a TC VC that the receiver needs: whether the engine serves it.
///
/// Requirements: LNK-050, LNK-081; 232.0 §4.4.5–§4.4.7; docs/04-engines.md §3.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TcVc {
    served: bool,
}

impl TcVc {
    /// A VC whose frames go to FARM-1.
    ///
    /// Requirements: LNK-050, LNK-081; 232.0 §4.4.5–§4.4.7; docs/04-engines.md §3.1.
    pub const SERVED: Self = Self { served: true };
    /// A VC the receiver does not serve: its frames are discarded as `NotServed`.
    ///
    /// Requirements: LNK-050, LNK-081; 232.0 §4.4.5–§4.4.7; docs/04-engines.md §3.1.
    pub const UNSERVED: Self = Self { served: false };

    /// Whether the receiver serves the VC.
    ///
    /// Requirements: LNK-050, LNK-081; 232.0 §4.4.5–§4.4.7; docs/04-engines.md §3.1.
    #[must_use]
    pub const fn served(&self) -> bool {
        self.served
    }
}

pub(super) const fn fits(frame_len: usize, channel: &TcChannel) -> bool {
    let fecf = channel.physical.fecf();
    // At least one data octet (CMN-041, OI-41); the Maximum Transfer Frame Length (232.0
    // Tables 5-1 to 5-3) bounds the physical channel's frame length, which no frame exceeds.
    frame_len
        >= HEADER_LEN
            .saturating_add(if fecf { 2 } else { 0 })
            .saturating_add(1)
}

pub(super) fn receive<const V: usize, B: ccsds_core::OutputBuffer + ?Sized>(
    cx: &mut FrameContext<'_, V, B>,
    plain: &Plain<TcFrame<'_>>,
) -> Result<()> {
    let frame = plain.octets();
    // The Frame Length field gives the length of this frame, which varies up to the
    // channel's maximum (232.0 §2.3.1, §4.1.2.7); the codec has checked that it is the
    // length of the octets, a property of a `Plain<TcFrame>` (RS-023).
    let h = header::<HEADER_LEN>(frame)?;
    // The VCID is the six bits above the 10-bit Frame Length (232.0 §4.1.2.7).
    let vc = layout::Vcid::get_u8(&h);
    let params = match cx.params(vc) {
        Some(ReceiverVcParams::Tc(p)) => Some(p),
        _ => None,
    };
    match params {
        None => cx.discard(DiscardReason::UnknownChannel, Some(vc), None),
        Some(p) if !p.served => cx.discard(DiscardReason::NotServed, Some(vc), None),
        Some(_) => {
            let frame = cx.put(frame)?;
            cx.push(ReceiverOutput::TcFrame { vc, frame })
        }
    }
}
