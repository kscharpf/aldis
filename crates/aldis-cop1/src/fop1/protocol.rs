//! The frames FOP-1 builds, through the codec's frame format and frame-writer plan (COP-010,
//! COP-011, LNK-001, LNK-043, RS-023; OI-71, OI-93).
//!
//! [`Fop1Format`] is what FOP-1 needs of a protocol beyond [`FrameFormat`]: the checked channel
//! its frames belong to, the per-request FDU representation, and the start of a frame in the
//! codec's own [`FramePlan`](aldis_core::writer::FramePlan). FOP-1 itself is generic over it, and
//! fills the data field, fixes its length, and finishes the frame the same way for every
//! protocol; the lengths of a frame come from [`FrameFormat`], so FOP-1 restates no fact of a
//! Blue Book.

use core::fmt::Debug;
use core::hash::Hash;

use aldis_core::format::FrameFormat;
use aldis_core::ids::FrameSeqNum;
use aldis_core::integrity::StateHasher;
use aldis_core::layout::FECF_LEN;
use aldis_core::lookup::{ChannelLookup, MapLookup, PhysicalLookup};
use aldis_core::security::SecurityLayout;
use aldis_core::writer::{FrameWriter, Variable, VariablePlan};
use aldis_core::{Error, ErrorKind, Result, field};
use aldis_tc::{
    FrameFields, FrameType, MapConfig as TcMapConfig, PhysicalChannelConfig as TcPhysical,
    SegmentHeader, SegmentHeaderUse, TcFormat, TcFrameWriter, TcMapId, TcPlan, TcSpacecraftId,
    TcVcId, VcConfig as TcVcConfig,
};
#[cfg(feature = "uslp")]
use aldis_uslp::{
    ConstructionRule, FrameContent, FrameFields as UslpFields, MapConfig as UslpMapConfig,
    PhysicalChannelConfig as UslpPhysical, SourceOrDestination, TfdfHeader, TfdzRule, Upid,
    UslpFormat, UslpFrameWriter, UslpMapId, UslpPlan, UslpSpacecraftId, UslpVcId,
    VcConfig as UslpVcConfig,
};

mod sealed {
    /// Keeps [`Fop1Format`](super::Fop1Format) closed to the formats of this crate.
    pub trait Sealed {}
}

/// Protocol-specific framing hooks used by FOP-1 (COP-010, COP-011, LNK-043; OI-71, OI-93).
///
/// Supplies the codec's [`FrameFormat`], its FDU request representation, and the start of one
/// frame in the codec's writer plan. Implemented for [`TcFormat`] and, with the feature `uslp`,
/// for `UslpFormat`. The trait is sealed: the set is closed, and no other type implements it. A
/// [`Fop1Target`](super::Fop1Target) of the protocol is built by its own constructor, which checks
/// the channel once (RS-020).
///
/// ```compile_fail,E0277
/// use aldis_cop1::Fop1Format;
///
/// #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
/// struct Outside;
///
/// impl Fop1Format for Outside {
///     type Channel = ();
///     type Plan = aldis_tc::TcPlan;
///     type Fdu<'a> = &'a [u8];
///     type FduMeta = ();
///     fn split_fdu(fdu: Self::Fdu<'_>) -> ((), &[u8]) { ((), fdu) }
///     fn check_fdu(_: &(), _: (), _: &[u8]) -> aldis_core::Result<()> { Ok(()) }
///     fn hash_meta(_: (), _: &mut aldis_core::integrity::StateHasher) {}
///     fn frame_len(_: &(), _: aldis_tc::FrameType, _: usize) -> usize { 0 }
///     fn begin<'b, 'a>(
///         _: &(),
///         _: aldis_tc::FrameType,
///         _: aldis_core::ids::FrameSeqNum,
///         _: Option<()>,
///         _: &'a [u8],
///         _: &'b mut [u8],
///     ) -> aldis_core::Result<(aldis_core::writer::FrameWriter<'b, aldis_core::writer::Variable, aldis_tc::TcPlan>, &'a [u8])> {
///         unreachable!()
///     }
/// }
/// ```
pub trait Fop1Format: FrameFormat + Hash + sealed::Sealed {
    /// The checked channel the frames belong to: its identifiers, physical/VC parameters, and
    /// configured MAPs.
    type Channel: Copy + Debug + Eq + Hash;

    /// The codec's plan of a variable-length frame (RS-023).
    type Plan: VariablePlan;

    /// The FDU carried by [`Fop1Input::RequestAd`](super::Fop1Input::RequestAd) and
    /// [`Fop1Input::RequestBd`](super::Fop1Input::RequestBd): `&'a [u8]` for TC (user data, or
    /// `Segment Header ‖ user data` when the VC uses a Segment Header; OI-71 (a)), and
    /// `UslpFdu<'a>` for USLP (MAP ID, 1-octet TFDF Header, and TFDZ).
    type Fdu<'a>: Copy + Debug + Eq;

    /// Per-FDU metadata stored alongside a `Wait_Queue` entry until it is encoded: `()` for TC
    /// (zero bytes), `(UslpMapId, TfdfHeader)` for USLP.
    type FduMeta: Copy + Debug + Eq + Hash;

    /// Splits a request FDU into its metadata and raw payload slice.
    fn split_fdu(fdu: Self::Fdu<'_>) -> (Self::FduMeta, &[u8]);

    /// Checks protocol-specific FDU invariants (TC Segment Header MAP membership; USLP MAP
    /// membership, variable-length TFDZ rule, and user-data UPID) before any state change.
    ///
    /// # Errors
    /// - `UnknownChannel` (`map_id`) if the request names a MAP not configured on `channel`.
    /// - `InvalidField` (`tfdz_construction_rule` or `upid`) for a USLP TFDF Header that FOP-1
    ///   cannot carry on a variable-length user-data frame.
    fn check_fdu(channel: &Self::Channel, meta: Self::FduMeta, data: &[u8]) -> Result<()>;

    /// Feeds `meta` into a [`StateHasher`] for `StateIntegrity` (GEN-015).
    fn hash_meta(meta: Self::FduMeta, hasher: &mut StateHasher);

    /// The encoded length in octets of a frame carrying `data_len` octets of FDU payload or
    /// Control Command on `channel`.
    fn frame_len(channel: &Self::Channel, frame_type: FrameType, data_len: usize) -> usize;

    /// Starts a frame of `frame_type` with N(S) = `sequence_number` on `channel` for `(meta,
    /// data)`, returning the codec writer and the slice of `data` to copy into `writer.data_mut()`.
    ///
    /// For a TC VC with a Segment Header on a Type-AD/BD frame, the first octet of `data` is
    /// parsed as the Segment Header and passed to `TcPlan::begin`, and `&data[1..]` is returned
    /// as the slice to copy (OI-71 (a)). For Type-BC frames, `data` is the Control Command octets
    /// (232.0 §4.1.3.3; 732.1 Table 4-1). FOP-1 frames have no SDLS fields.
    ///
    /// # Errors
    /// Those of the codec's `begin` (232.0 §4.1, 732.1 §4.1; TC-004, TC-007, USLP-010):
    /// `OutOfRange` (`frame_len`) above the channel's Maximum Transfer Frame Length;
    /// `BufferTooSmall` if `out` cannot hold the frame; `UnknownChannel` (`map_id`) for an
    /// unconfigured MAP. On error `out` is unchanged.
    #[expect(
        clippy::type_complexity,
        reason = "returns the codec frame writer alongside the user-data slice to copy into it"
    )]
    fn begin<'b, 'a>(
        channel: &Self::Channel,
        frame_type: FrameType,
        sequence_number: FrameSeqNum,
        meta: Option<Self::FduMeta>,
        data: &'a [u8],
        out: &'b mut [u8],
    ) -> Result<(FrameWriter<'b, Variable, Self::Plan>, &'a [u8])>;
}

/// The longest FDU a frame of `frame_len` octets carries when its Primary Header is
/// `primary_header_len` octets and its data field starts with a header of `data_header_len`
/// octets: what remains of the frame length after the Primary Header, that header, and the FECF
/// when `fecf` is set (232.0 §4.1.3; 732.1 §4.1.4.2; COP-010). A `const fn`, for the target of
/// [`Fop1Target::tc`](super::Fop1Target::tc).
pub(super) const fn max_fdu_len(
    frame_len: usize,
    fecf: bool,
    primary_header_len: usize,
    data_header_len: usize,
) -> usize {
    let trailer = if fecf { FECF_LEN } else { 0 };
    frame_len
        .saturating_sub(primary_header_len)
        .saturating_sub(data_header_len)
        .saturating_sub(trailer)
}

/// Bitmask bit for a 6-bit TC MAP Identifier (0..=63).
#[expect(
    clippy::as_conversions,
    reason = "lossless widening u8 (6-bit TcMapId) -> u32 in const context"
)]
pub(super) const fn tc_map_bit(map_id: TcMapId) -> u64 {
    // wrap: cannot overflow, 6-bit `TcMapId` is in `0..=63 < u64::BITS`
    1_u64.wrapping_shl(map_id.get() as u32)
}

/// The checked TC Virtual Channel of a FOP-1 target, its physical parameters, and its configured
/// Segment Header MAP set (232.0 §4.1.2.5, §4.1.2.6, §4.1.3.2.2; COP-010, LNK-043; OI-71 (a)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TcChannel {
    pub(super) physical: TcPhysical,
    pub(super) vc: TcVcConfig,
    /// Bitmask of configured 6-bit MAP IDs when `vc.has_segment_header()` is true; 0 otherwise.
    pub(super) maps: u64,
}

impl TcChannel {
    /// The Spacecraft Identifier.
    #[must_use]
    pub const fn spacecraft_id(&self) -> TcSpacecraftId {
        self.vc.spacecraft_id()
    }

    /// The Virtual Channel Identifier.
    #[must_use]
    pub const fn vc_id(&self) -> TcVcId {
        self.vc.vc_id()
    }

    /// Whether Type-AD and Type-BD frames on this Virtual Channel carry a Segment Header
    /// (232.0 §4.1.3.2.2; OI-71 (a)).
    #[must_use]
    pub const fn has_segment_header(&self) -> bool {
        matches!(self.vc.segment_header(), SegmentHeaderUse::Present)
    }

    /// Whether `map_id` is configured on this Virtual Channel (always `false` when no Segment
    /// Header is in use; 232.0 Table 5-4).
    #[must_use]
    pub const fn has_map(&self, map_id: TcMapId) -> bool {
        self.has_segment_header() && (self.maps & tc_map_bit(map_id)) != 0
    }
}

impl PhysicalLookup for TcChannel {
    type Physical = TcPhysical;

    fn physical_channel(&self) -> TcPhysical {
        self.physical
    }
}

impl ChannelLookup<TcSpacecraftId, TcVcId> for TcChannel {
    type Vc = TcVcConfig;

    fn has_spacecraft(&self, scid: TcSpacecraftId) -> bool {
        scid == self.vc.spacecraft_id()
    }

    fn vc(&self, scid: TcSpacecraftId, vcid: TcVcId) -> Option<TcVcConfig> {
        (scid == self.vc.spacecraft_id() && vcid == self.vc.vc_id()).then_some(self.vc)
    }

    fn sole_spacecraft(&self) -> Option<TcSpacecraftId> {
        Some(self.vc.spacecraft_id())
    }
}

impl MapLookup<TcSpacecraftId, TcVcId, TcMapId> for TcChannel {
    type Map = TcMapConfig;

    fn map(&self, scid: TcSpacecraftId, vcid: TcVcId, map_id: TcMapId) -> Option<TcMapConfig> {
        (scid == self.vc.spacecraft_id() && vcid == self.vc.vc_id() && self.has_map(map_id))
            .then(|| TcMapConfig::new(scid, vcid, map_id, SecurityLayout::NONE))
    }
}

impl sealed::Sealed for TcFormat {}

impl Fop1Format for TcFormat {
    type Channel = TcChannel;
    type Plan = TcPlan;
    type Fdu<'a> = &'a [u8];
    type FduMeta = ();

    fn split_fdu(fdu: Self::Fdu<'_>) -> (Self::FduMeta, &[u8]) {
        ((), fdu)
    }

    fn check_fdu(channel: &TcChannel, (): (), data: &[u8]) -> Result<()> {
        if channel.has_segment_header() {
            let Some(&first) = data.first() else {
                return Err(Error::new(ErrorKind::InvalidField).with_field(field::FRAME_DATA_FIELD));
            };
            let seg = SegmentHeader::from_octet(first);
            if !channel.has_map(seg.map_id) {
                return Err(Error::new(ErrorKind::UnknownChannel).with_field(field::MAP_ID));
            }
        }
        Ok(())
    }

    fn hash_meta((): (), _hasher: &mut StateHasher) {}

    fn frame_len(channel: &TcChannel, _frame_type: FrameType, data_len: usize) -> usize {
        let trailer = usize::from(channel.physical.fecf()).saturating_mul(FECF_LEN);
        aldis_tc::PRIMARY_HEADER_LEN
            .saturating_add(data_len)
            .saturating_add(trailer)
    }

    fn begin<'b, 'a>(
        channel: &TcChannel,
        frame_type: FrameType,
        sequence_number: FrameSeqNum,
        _meta: Option<()>,
        data: &'a [u8],
        out: &'b mut [u8],
    ) -> Result<(TcFrameWriter<'b>, &'a [u8])> {
        let fields = FrameFields {
            frame_type,
            spacecraft_id: channel.vc.spacecraft_id(),
            vc_id: channel.vc.vc_id(),
            sequence_number,
        };
        if frame_type == FrameType::Bc {
            let writer = TcPlan::begin_control(out, channel, fields, data.len())?;
            return Ok((writer, data));
        }
        if channel.has_segment_header() {
            let Some((&first, user_data)) = data.split_first() else {
                return Err(Error::new(ErrorKind::InvalidField).with_field(field::FRAME_DATA_FIELD));
            };
            let seg = SegmentHeader::from_octet(first);
            let writer = TcPlan::begin(out, channel, fields, Some(seg), user_data.len())?;
            Ok((writer, user_data))
        } else {
            let writer = TcPlan::begin(out, channel, fields, None, data.len())?;
            Ok((writer, data))
        }
    }
}

/// Bitmask bit for a 4-bit USLP MAP Identifier (0..=15).
#[cfg(feature = "uslp")]
#[expect(
    clippy::as_conversions,
    reason = "lossless widening u8 (4-bit UslpMapId) -> u32 in const context"
)]
pub(super) const fn uslp_map_bit(map_id: UslpMapId) -> u16 {
    // wrap: cannot overflow, 4-bit `UslpMapId` is in `0..=15 < u16::BITS`
    1_u16.wrapping_shl(map_id.get() as u32)
}

/// A USLP Frame Data Unit handed to FOP-1: its destination MAP ID, its 1-octet variable-length
/// TFDF Header, and its TFDZ octets (732.1 §4.1.2.5, §4.1.4.2; COP-010, LNK-042, LNK-043,
/// USLP-013).
#[cfg(feature = "uslp")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UslpFdu<'a> {
    /// Destination MAP Identifier (732.1 §4.1.2.5).
    pub map_id: UslpMapId,
    /// 1-octet variable-length TFDF Header: TFDZ Construction Rule (`011`–`111`) and user-data
    /// UPID (732.1 §4.1.4.2; USLP-005, USLP-007).
    pub tfdf: TfdfHeader,
    /// The TFDZ octets (1..=[`Fop1Target::max_fdu_len`](super::Fop1Target::max_fdu_len)).
    pub data: &'a [u8],
}

#[cfg(feature = "uslp")]
impl<'a> UslpFdu<'a> {
    /// Builds a USLP FDU from its MAP ID, TFDF Header, and TFDZ octets (732.1 §4.1.4.2;
    /// COP-010, USLP-013).
    #[must_use]
    pub const fn new(map_id: UslpMapId, tfdf: TfdfHeader, data: &'a [u8]) -> Self {
        Self { map_id, tfdf, data }
    }

    /// Parses a complete variable-length TFDF (`[tfdf_header_octet, tfdz...]`, as produced by
    /// `MapSegmenter<Uslp>`) for `map_id` into a [`UslpFdu`] (732.1 §4.1.4.2; LNK-042, LNK-043,
    /// USLP-005).
    ///
    /// # Errors
    /// - `InvalidField` (`frame_data_field`) if `tfdf_octets` is empty.
    /// - `InvalidField` (`tfdz_construction_rule`) if the first octet names a fixed-length TFDZ
    ///   construction rule (`000`–`010`, which carries a 16-bit pointer).
    pub const fn from_tfdf(map_id: UslpMapId, tfdf_octets: &'a [u8]) -> Result<Self> {
        let Some((&first, data)) = tfdf_octets.split_first() else {
            return Err(Error::new(ErrorKind::InvalidField).with_field(field::FRAME_DATA_FIELD));
        };
        let rule = ConstructionRule::from_bits(first >> 5);
        if rule.has_pointer() {
            return Err(
                Error::new(ErrorKind::InvalidField).with_field(field::TFDZ_CONSTRUCTION_RULE)
            );
        }
        let Some(upid) = Upid::from_bits(first & 0x1F) else {
            return Err(Error::new(ErrorKind::ReservedValue).with_field(field::UPID));
        };
        let tfdf = TfdfHeader {
            rule: TfdzRule::new(rule, 0),
            upid,
        };
        Ok(Self { map_id, tfdf, data })
    }
}

/// Per-FDU metadata stored in `Waiting` for a queued USLP Type-AD request (732.1 §4.1.2.5,
/// §4.1.4.2; COP-010, LNK-043).
#[cfg(feature = "uslp")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UslpFduMeta {
    pub(super) map_id: UslpMapId,
    pub(super) tfdf: TfdfHeader,
}

/// The checked USLP Virtual Channel and configured MAP set of a FOP-1 target (732.1
/// §4.1.2.2–5, §4.1.4.2; COP-010, LNK-043, USLP-013).
#[cfg(feature = "uslp")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UslpChannel {
    pub(super) physical: UslpPhysical,
    pub(super) vc: UslpVcConfig,
    /// Bitmask of configured 4-bit MAP IDs (0..=15); non-zero.
    pub(super) maps: u16,
    /// The MAP ID used in the Primary Header of Type-BC Protocol Control Command frames (first
    /// configured MAP; 732.1 §4.1.2.5).
    pub(super) control_map_id: UslpMapId,
}

#[cfg(feature = "uslp")]
impl UslpChannel {
    /// The Spacecraft Identifier.
    #[must_use]
    pub const fn spacecraft_id(&self) -> UslpSpacecraftId {
        self.vc.spacecraft_id()
    }

    /// The Virtual Channel Identifier.
    #[must_use]
    pub const fn vc_id(&self) -> UslpVcId {
        self.vc.vc_id()
    }

    /// The MAP Identifier written in Type-BC Protocol Control Command frames (the first MAP
    /// passed to [`Fop1Target::uslp`](super::Fop1Target::uslp); 732.1 §4.1.2.5).
    #[must_use]
    pub const fn control_map_id(&self) -> UslpMapId {
        self.control_map_id
    }

    /// Whether `map_id` is configured on this Virtual Channel (732.1 Table 5-4).
    #[must_use]
    pub const fn has_map(&self, map_id: UslpMapId) -> bool {
        (self.maps & uslp_map_bit(map_id)) != 0
    }
}

#[cfg(feature = "uslp")]
impl PhysicalLookup for UslpChannel {
    type Physical = UslpPhysical;

    fn physical_channel(&self) -> UslpPhysical {
        self.physical
    }
}

#[cfg(feature = "uslp")]
impl ChannelLookup<UslpSpacecraftId, UslpVcId> for UslpChannel {
    type Vc = UslpVcConfig;

    fn has_spacecraft(&self, scid: UslpSpacecraftId) -> bool {
        scid == self.vc.spacecraft_id()
    }

    fn vc(&self, scid: UslpSpacecraftId, vcid: UslpVcId) -> Option<UslpVcConfig> {
        (scid == self.vc.spacecraft_id() && vcid == self.vc.vc_id()).then_some(self.vc)
    }

    fn sole_spacecraft(&self) -> Option<UslpSpacecraftId> {
        Some(self.vc.spacecraft_id())
    }
}

#[cfg(feature = "uslp")]
impl MapLookup<UslpSpacecraftId, UslpVcId, UslpMapId> for UslpChannel {
    type Map = UslpMapConfig;

    fn map(
        &self,
        scid: UslpSpacecraftId,
        vcid: UslpVcId,
        map_id: UslpMapId,
    ) -> Option<UslpMapConfig> {
        (scid == self.vc.spacecraft_id() && vcid == self.vc.vc_id() && self.has_map(map_id))
            .then(|| UslpMapConfig::new(scid, vcid, map_id, SecurityLayout::NONE))
    }
}

#[cfg(feature = "uslp")]
impl sealed::Sealed for UslpFormat {}

#[cfg(feature = "uslp")]
impl Fop1Format for UslpFormat {
    type Channel = UslpChannel;
    type Plan = UslpPlan;
    type Fdu<'a> = UslpFdu<'a>;
    type FduMeta = UslpFduMeta;

    fn split_fdu(fdu: Self::Fdu<'_>) -> (Self::FduMeta, &[u8]) {
        (
            UslpFduMeta {
                map_id: fdu.map_id,
                tfdf: fdu.tfdf,
            },
            fdu.data,
        )
    }

    fn check_fdu(channel: &UslpChannel, meta: UslpFduMeta, _data: &[u8]) -> Result<()> {
        if !channel.has_map(meta.map_id) {
            return Err(Error::new(ErrorKind::UnknownChannel).with_field(field::MAP_ID));
        }
        if meta.tfdf.rule.rule().has_pointer() {
            return Err(
                Error::new(ErrorKind::InvalidField).with_field(field::TFDZ_CONSTRUCTION_RULE)
            );
        }
        if matches!(
            meta.tfdf.upid,
            Upid::OnlyIdleData
                | Upid::Cop1ControlCommands
                | Upid::CopPControlCommands
                | Upid::Proximity1Spdus
        ) {
            return Err(Error::new(ErrorKind::InvalidField).with_field(field::UPID));
        }
        Ok(())
    }

    fn hash_meta(meta: UslpFduMeta, hasher: &mut StateHasher) {
        hasher.update_u8(meta.map_id.get());
        hasher.update_u8(meta.tfdf.octets()[0]);
    }

    fn frame_len(channel: &UslpChannel, frame_type: FrameType, data_len: usize) -> usize {
        let vcf = usize::from(frame_type == FrameType::Ad);
        let trailer = usize::from(channel.physical.fecf()).saturating_mul(FECF_LEN);
        // 7-octet base Primary Header + 0/1-octet VCF Count + 1-octet TFDF Header + TFDZ + FECF.
        7_usize
            .saturating_add(vcf)
            .saturating_add(1)
            .saturating_add(data_len)
            .saturating_add(trailer)
    }

    fn begin<'b, 'a>(
        channel: &UslpChannel,
        frame_type: FrameType,
        sequence_number: FrameSeqNum,
        meta: Option<UslpFduMeta>,
        data: &'a [u8],
        out: &'b mut [u8],
    ) -> Result<(UslpFrameWriter<'b>, &'a [u8])> {
        // N(S) is the VCF Count of a sequence-controlled frame (732.1 §4.2.7.4 note 3); the
        // expedited counter is absent (the constructor checked it, OI-66). A ground sender names
        // the destination (§4.1.2.3.3).
        let (map_id, tfdf) = if frame_type == FrameType::Bc {
            // A Type-BC frame carries its command as the TFDZ with the UPID "COP-1 Control
            // Commands" (732.1 Table 4-1; USLP-013).
            (
                channel.control_map_id,
                TfdfHeader {
                    rule: TfdzRule::NoSegmentation,
                    upid: Upid::Cop1ControlCommands,
                },
            )
        } else {
            let Some(meta) = meta else {
                return Err(Error::new(ErrorKind::InternalError));
            };
            (meta.map_id, meta.tfdf)
        };
        let fields = UslpFields {
            spacecraft_id: channel.vc.spacecraft_id(),
            source_or_destination: SourceOrDestination::Destination,
            vc_id: channel.vc.vc_id(),
            map_id,
            kind: frame_type.into(),
            vcf_count: u64::from(sequence_number.get()),
        };
        let content = FrameContent {
            tfdf,
            insert_zone: &[],
            ocf: None,
        };
        let writer = UslpPlan::begin(out, channel, fields, content, data.len())?;
        Ok((writer, data))
    }
}
