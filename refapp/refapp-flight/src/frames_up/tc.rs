//! The TC arm of the flight uplink, as the application's [`UpProtocol`] (A2, A3).
//!
//! Specification: docs/reference-application.md §4.2: one VC with MAPs 0 and 1 in the Segment
//! Header (APP-026, APP-041, APP-042), the FECF (APP-040), FARM-1 on every frame type (APP-043,
//! APP-044).
//!
//! Requirements: APP-040…APP-043, APP-139.

use metal_ccsds::cop1::farm1::Farm1Input;
use metal_ccsds::core::security::{NoSecurity, SecurityLayout};
use metal_ccsds::core::{DecodeMode, Error, ErrorKind, Result, SecuritySlices};
use metal_ccsds::link::reassembler::{
    MapReassemblerConfig, ReassemblerChannel, ReassemblerMap, TcReassemblerParams,
};
use metal_ccsds::link::receiver::{
    FrameReceiver, FrameReceiverConfig, PlainFrame, ReceiverChannel, TcChannel, TcVc, VcEntry,
};
use metal_ccsds::tc::{
    MapConfig, PhysicalChannelConfig, Reason, SegmentHeaderUse, TcMapId, TcSpacecraftId, TcVcId,
    VcConfig, VcTable, check_frame,
};
use refapp_scenario::generated::{SPACECRAFT_ID, tc};

use super::{Admitted, Refusal, UpProtocol};

/// Marker for the TC uplink protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tc;

/// The physical channel of the uplink: the maximum frame length and the FECF (APP-040).
fn physical() -> Result<PhysicalChannelConfig> {
    PhysicalChannelConfig::new(usize::from(tc::MAX_FRAME_LENGTH), tc::FECF)
}

impl UpProtocol for Tc {
    const VCID: u8 = tc::VCID;
    const GAP_DISCARD: Option<u16> = None;
    type Table = VcTable<1, 2>;

    fn table() -> Result<Self::Table> {
        let bad = Error::new(ErrorKind::InvalidConfig);
        let scid = TcSpacecraftId::new(SPACECRAFT_ID).ok_or(bad)?;
        let vc = TcVcId::new(tc::VCID).ok_or(bad)?;
        let frame_len = usize::from(tc::MAX_FRAME_LENGTH);
        let map = |id: u8| {
            TcMapId::new(id)
                .map(|id| MapConfig::new(scid, vc, id, SecurityLayout::NONE))
                .ok_or(bad)
        };
        let header = if tc::SEGMENT_HEADER {
            SegmentHeaderUse::Present
        } else {
            SegmentHeaderUse::Absent(SecurityLayout::NONE)
        };
        VcTable::new(
            physical()?,
            &[VcConfig::new(scid, vc, frame_len, header)?],
            &[map(tc::MAP_COMMANDS)?, map(tc::MAP_TABLE_UPLOAD)?],
        )
    }

    fn receiver() -> Result<FrameReceiver<1>> {
        let bad = Error::new(ErrorKind::InvalidConfig);
        let vc = TcVcId::new(tc::VCID).ok_or(bad)?;
        Ok(FrameReceiver::new(FrameReceiverConfig::new(
            ReceiverChannel::Tc(TcChannel::new(physical()?)),
            &[VcEntry::tc(vc, TcVc::SERVED)],
        )?))
    }

    fn reassembly() -> Result<MapReassemblerConfig<2>> {
        let bad = Error::new(ErrorKind::InvalidConfig);
        let vc = TcVcId::new(tc::VCID).ok_or(bad)?;
        let max_packet = usize::from(tc::MAX_PACKET_LENGTH);
        let packets = |id: u8| {
            TcMapId::new(id)
                .ok_or(bad)
                .and_then(|id| ReassemblerMap::packets(vc, id.get(), max_packet))
        };
        MapReassemblerConfig::new(
            ReassemblerChannel::Tc(TcReassemblerParams::with_segment_header()),
            &[packets(tc::MAP_COMMANDS)?, packets(tc::MAP_TABLE_UPLOAD)?],
        )
    }

    fn admit<'a>(
        table: &Self::Table,
        octets: &'a [u8],
        buffer_available: bool,
    ) -> core::result::Result<Admitted<'a>, Refusal> {
        let validated = check_frame(octets, table, DecodeMode::Strict)
            .map_err(|rejection| Refusal {
                fecf: rejection.reason() == Reason::FecfMismatch,
                kind: rejection.error().kind(),
            })?
            .into_view();
        let plain_checked = validated.into_plain(NoSecurity).map_err(|e| Refusal {
            fecf: false,
            kind: e.kind(),
        })?;
        let farm = Farm1Input::from_tc(&plain_checked, buffer_available);
        Ok(Admitted {
            plain: PlainFrame::Tc(plain_checked.into()),
            farm,
            map: 0,
            gap: false,
        })
    }
}
