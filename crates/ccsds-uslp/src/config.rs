//! Managed parameters of the Unified Space Data Link Protocol that the codec reads.
//!
//! 732.1 §5, §6.6, Annex D1.2; USLP-002, USLP-004, USLP-008, USLP-012, GEN-060, GEN-061,
//! API-040, API-041, API-070, API-075, RS-012.
//!
//! | Level | Type | Parameters kept |
//! |---|---|---|
//! | Physical Channel (Table 5-1) | [`PhysicalChannelConfig`] | Transfer Frame Type, Transfer Frame Length, Insert Zone length, presence of the FECF |
//! | Master Channel (Table 5-2) | the [`VcConfig`] entries of one SCID | SCID, valid VCIDs; "Inclusion of OCF Required" as [`OcfUse::Required`] on its VCs |
//! | Virtual Channel (Tables 5-3, 6-2) | [`VcConfig`] | VC Transfer Frame Type, VCF Count Lengths, OCF use, Truncated Transfer Frame Length, SDLS lengths or their scope |
//! | MAP (Tables 5-4, 6-3) | [`MapConfig`] | MAP ID, SDLS lengths |
//!
//! The decoder, the writers, the delimiter, and the Frame Validation Checks look the channels up
//! through [`ChannelLookup`]; [`VcTable`] is its fixed-capacity implementation (M2 plan D14).
//! Parameters that only the engines use (multiplexing schemes, repetitions, delays, COP in
//! Effect, SDU types, UPIDs supported) are not kept here (`docs/standards/uslp-frame.md` §2.1).

use ccsds_core::PhysicalChannel;
use ccsds_core::layout::{FrameLayout, LayoutSpec};
use ccsds_core::lookup::{ChannelLookup, MapLookup, PhysicalLookup};
use ccsds_core::security::SecurityLayout;
use ccsds_core::{Error, ErrorKind, Result};

use crate::field;
use crate::header::{
    MAX_FRAME_LEN, OID_VCID, PRIMARY_HEADER_LEN, UslpMapId, UslpSpacecraftId, UslpVcId, VcfCountLen,
};

/// `InvalidConfig` naming `field`.
const fn bad(field: ccsds_core::FieldId) -> Error {
    Error::new(ErrorKind::InvalidConfig).with_field(field)
}

/// Shortest Transfer Frame Length a Physical Channel may have: the Primary Header, a 1-octet
/// TFDF Header, and one TFDZ octet (732.1 §4.1.2.1.2, §4.1.4.2.1.2; CMN-041).
const MIN_FRAME_LEN: usize = PRIMARY_HEADER_LEN + 2;

/// Whether the frames of a channel have one length or vary (732.1 Tables 5-1, 5-2, 5-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransferFrameType {
    /// Fixed-length frames; on a Virtual Channel, a fixed-length TFDZ (§4.1.4.2.2.1.1).
    Fixed,
    /// Variable-length frames; on a Virtual Channel, a variable-length TFDZ.
    Variable,
}

/// The managed parameters of a Physical Channel that the codec reads (732.1 §5.2 Table 5-1;
/// GEN-060, USLP-003, USLP-008).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PhysicalChannelConfig {
    frame_type: TransferFrameType,
    frame_len: usize,
    insert_zone_len: usize,
    fecf: bool,
}

impl PhysicalChannelConfig {
    /// A Physical Channel whose frames are `frame_len` octets long (fixed) or at most that long
    /// (variable), with an Insert Zone of `insert_zone_len` octets (0 = none) and an FECF when
    /// `fecf` is set (732.1 Table 5-1 notes 2 and 5; GEN-060, API-040).
    ///
    /// # Errors
    /// - `InvalidConfig` (`frame_len` for a fixed-length channel, `max_frame_len` for a
    ///   variable-length one) for a length above 65 536 octets or below 9 (§4.1.2.7 note 4).
    /// - `InvalidConfig` (`insert_zone_len`) for an Insert Zone on a variable-length channel
    ///   (Table 5-1 note 5; USLP-008).
    ///
    /// Whether the frame leaves room for a TFDZ on each channel is checked by [`VcTable::new`].
    pub const fn new(
        frame_type: TransferFrameType,
        frame_len: usize,
        insert_zone_len: usize,
        fecf: bool,
    ) -> Result<Self> {
        if frame_len < MIN_FRAME_LEN || frame_len > MAX_FRAME_LEN {
            return Err(bad(match frame_type {
                TransferFrameType::Fixed => field::FRAME_LEN,
                TransferFrameType::Variable => field::MAX_FRAME_LEN,
            }));
        }
        if insert_zone_len > 0 && matches!(frame_type, TransferFrameType::Variable) {
            return Err(bad(field::INSERT_ZONE_LEN));
        }
        Ok(Self {
            frame_type,
            frame_len,
            insert_zone_len,
            fecf,
        })
    }

    /// Physical Channel Transfer Frame Type (Table 5-1).
    #[must_use]
    pub const fn frame_type(&self) -> TransferFrameType {
        self.frame_type
    }

    /// Transfer Frame Length: the length of every frame when fixed, the maximum when variable
    /// (Table 5-1 note 2; USLP-003).
    #[must_use]
    pub const fn frame_len(&self) -> usize {
        self.frame_len
    }

    /// Insert Zone length in octets, 0 without one (§4.1.3; USLP-008).
    #[must_use]
    pub const fn insert_zone_len(&self) -> usize {
        self.insert_zone_len
    }

    /// Whether every non-truncated frame ends with an FECF (§4.1.6.2).
    #[must_use]
    pub const fn fecf(&self) -> bool {
        self.fecf
    }

    /// Whether frames have one length (Table 5-1).
    pub(crate) const fn is_fixed(&self) -> bool {
        matches!(self.frame_type, TransferFrameType::Fixed)
    }
}

impl PhysicalChannel for PhysicalChannelConfig {
    fn frame_len(&self) -> usize {
        self.frame_len
    }

    fn fecf(&self) -> bool {
        self.fecf
    }

    fn insert_zone_len(&self) -> usize {
        self.insert_zone_len
    }

    fn variable_length(&self) -> bool {
        !self.is_fixed()
    }
}

/// Whether a Virtual Channel's frames carry an OCF (732.1 §4.1.5.3–4, Table 5-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OcfUse {
    /// No OCF: "Inclusion of OCF Allowed" or "Required" false.
    Absent,
    /// A variable-length VC whose frames may carry one, as the OCF Flag says ("Inclusion of OCF
    /// Allowed" true).
    Allowed,
    /// A fixed-length VC whose every frame carries one ("Inclusion of OCF Required" true, of
    /// the VC or its Master Channel, §4.1.5.3).
    Required,
}

/// Where a Virtual Channel's Security Header and Trailer lengths are set (732.1 §6.6, Tables
/// 6-2 and 6-3; API-070).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecurityScope {
    /// For the whole VC (Table 6-2); [`SecurityLayout::NONE`] without SDLS.
    Vc(SecurityLayout),
    /// Per MAP, by each [`MapConfig`] (Table 6-3).
    PerMap,
}

/// A Truncated Transfer Frame Length, 6 to 32 octets (732.1 Table 5-3 note 5, Annex D1.3.2
/// notes 2–3; USLP-002).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TruncatedFrameLen(usize);

impl TruncatedFrameLen {
    /// The length with SDLS has at least 28 octets (Annex D1.2.4; USLP-012, API-075).
    pub const MIN_WITH_SDLS: usize = 28;

    /// A truncated frame length of `octets` (Annex D1.3.2).
    ///
    /// # Errors
    /// `InvalidConfig` (`truncated_frame_len`) outside 6–32.
    pub const fn new(octets: usize) -> Result<Self> {
        if matches!(octets, 6..=32) {
            Ok(Self(octets))
        } else {
            Err(bad(field::TRUNCATED_FRAME_LEN))
        }
    }

    /// The length in octets, the whole truncated frame (Annex D1.3.2.1).
    #[must_use]
    pub const fn get(self) -> usize {
        self.0
    }
}

/// The parameters of a [`VcConfig`] besides its identifiers (732.1 Tables 5-3, 6-2).
///
/// Plain data whose fields are each valid by type; [`VcConfig::new`] checks how they relate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VcParams {
    /// VC Transfer Frame Type, which sets the TFDZ type (§4.1.4.2.2.1.1; USLP-016).
    pub frame_type: TransferFrameType,
    /// VC Count Length for the Sequence-Controlled service (Table 5-3; USLP-004).
    pub vcf_count_len_sequence: VcfCountLen,
    /// VC Count Length for the Expedited service (Table 5-3; USLP-004).
    pub vcf_count_len_expedited: VcfCountLen,
    /// Whether the frames carry an OCF (§4.1.5).
    pub ocf: OcfUse,
    /// Truncated Transfer Frame Length, `None` if the VC has no truncated frames (Annex D;
    /// USLP-002).
    pub truncated_frame_len: Option<TruncatedFrameLen>,
    /// Where the SDLS lengths are set (§6.6; API-070).
    pub security: SecurityScope,
}

impl VcParams {
    /// A VC of `frame_type` with no VCF Count, no OCF, no truncated frames, and no SDLS.
    #[must_use]
    pub const fn new(frame_type: TransferFrameType) -> Self {
        Self {
            frame_type,
            vcf_count_len_sequence: VcfCountLen::NONE,
            vcf_count_len_expedited: VcfCountLen::NONE,
            ocf: OcfUse::Absent,
            truncated_frame_len: None,
            security: SecurityScope::Vc(SecurityLayout::NONE),
        }
    }
}

/// The managed parameters of one Virtual Channel that the codec reads (732.1 §5.4 Table 5-3,
/// §6.6.1 Table 6-2, Annex D1.2; GEN-060, USLP-002, USLP-004, API-070).
///
/// The Spacecraft ID names the Master Channel the VC belongs to; the valid VCIDs of a Master
/// Channel are those of its entries (Table 5-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VcConfig {
    spacecraft_id: UslpSpacecraftId,
    vc_id: UslpVcId,
    params: VcParams,
}

impl VcConfig {
    /// The stand-in for a VC that is not configured, which a decode reads as its own frame says:
    /// the VCF Count Length and the OCF Flag of the frame, no truncated frames, no SDLS fields,
    /// and the TFDZ type of the Physical Channel (RS-023; the USLP Frame Validation Checks
    /// reject such a frame, §4.3.11.3.4 c).
    pub(crate) const fn unconfigured(
        spacecraft_id: UslpSpacecraftId,
        vc_id: UslpVcId,
        physical: &PhysicalChannelConfig,
        vcf_count_len: VcfCountLen,
        ocf_flag: bool,
    ) -> Self {
        Self {
            spacecraft_id,
            vc_id,
            params: VcParams {
                frame_type: physical.frame_type,
                vcf_count_len_sequence: vcf_count_len,
                vcf_count_len_expedited: vcf_count_len,
                ocf: if ocf_flag {
                    OcfUse::Allowed
                } else {
                    OcfUse::Absent
                },
                truncated_frame_len: None,
                security: SecurityScope::Vc(SecurityLayout::NONE),
            },
        }
    }

    /// A Virtual Channel (732.1 Table 5-3; GEN-060, API-040).
    ///
    /// # Errors
    /// `InvalidConfig`, checked in this order:
    /// - (`ocf_flag`) for [`OcfUse::Allowed`] on a fixed-length VC or [`OcfUse::Required`] on a
    ///   variable-length one (Table 5-3);
    /// - (`truncated_frame_len`) for a truncated frame length on a fixed-length VC (Annex
    ///   D1.2.1; USLP-002);
    /// - (`transfer_frame_type`) for VCID 63 on a variable-length VC, since OID frames are
    ///   fixed-length (USLP-016, USLP-009);
    /// - (`vc_id`) for VCID 63 with SDLS lengths per MAP: it carries no MAP channel.
    ///
    /// Whether the frames leave room for a TFDZ, and the SDLS minimum of truncated frames, are
    /// checked by [`VcTable::new`], which knows the Physical Channel and the MAPs.
    pub const fn new(
        spacecraft_id: UslpSpacecraftId,
        vc_id: UslpVcId,
        params: VcParams,
    ) -> Result<Self> {
        let fixed = matches!(params.frame_type, TransferFrameType::Fixed);
        let ocf_ok = match params.ocf {
            OcfUse::Absent => true,
            OcfUse::Allowed => !fixed,
            OcfUse::Required => fixed,
        };
        if !ocf_ok {
            return Err(bad(field::OCF_FLAG));
        }
        if fixed && params.truncated_frame_len.is_some() {
            return Err(bad(field::TRUNCATED_FRAME_LEN));
        }
        if vc_id.get() == OID_VCID {
            if !fixed {
                return Err(bad(field::TRANSFER_FRAME_TYPE));
            }
            if matches!(params.security, SecurityScope::PerMap) {
                return Err(bad(field::VC_ID));
            }
        }
        Ok(Self {
            spacecraft_id,
            vc_id,
            params,
        })
    }

    /// Spacecraft ID of the VC's Master Channel (Table 5-2).
    #[must_use]
    pub const fn spacecraft_id(&self) -> UslpSpacecraftId {
        self.spacecraft_id
    }

    /// Virtual Channel Identifier (Table 5-3).
    #[must_use]
    pub const fn vc_id(&self) -> UslpVcId {
        self.vc_id
    }

    /// The other parameters (Tables 5-3, 6-2).
    #[must_use]
    pub const fn params(&self) -> VcParams {
        self.params
    }

    /// VC Transfer Frame Type (Table 5-3; USLP-016).
    #[must_use]
    pub const fn frame_type(&self) -> TransferFrameType {
        self.params.frame_type
    }

    /// Whether the VC's TFDZ is fixed-length (§4.1.4.2.2.1.1; USLP-005, USLP-016).
    pub(crate) const fn fixed_tfdz(&self) -> bool {
        matches!(self.params.frame_type, TransferFrameType::Fixed)
    }

    /// The VCF Count Length for a frame whose Bypass/Sequence Control Flag is `bypass`
    /// (§4.1.2.11.4, Table 5-3; USLP-004).
    #[must_use]
    pub const fn vcf_count_len(&self, bypass: bool) -> VcfCountLen {
        if bypass {
            self.params.vcf_count_len_expedited
        } else {
            self.params.vcf_count_len_sequence
        }
    }

    /// The longer of the two VCF Count Lengths, for the room check.
    const fn longest_vcf_count(&self) -> usize {
        let seq = self.params.vcf_count_len_sequence.octets();
        let exp = self.params.vcf_count_len_expedited.octets();
        if seq > exp { seq } else { exp }
    }

    /// Whether the VC's frames carry an OCF (§4.1.5).
    #[must_use]
    pub const fn ocf(&self) -> OcfUse {
        self.params.ocf
    }

    /// Truncated Transfer Frame Length, if the VC carries truncated frames (Annex D1.3.2;
    /// USLP-002).
    #[must_use]
    pub const fn truncated_frame_len(&self) -> Option<TruncatedFrameLen> {
        self.params.truncated_frame_len
    }

    /// Where the SDLS lengths are set (§6.6; API-070).
    #[must_use]
    pub const fn security(&self) -> SecurityScope {
        self.params.security
    }
}

/// The managed parameters of one MAP Channel that the codec reads (732.1 §5.5 Table 5-4,
/// §6.6.2 Table 6-3; GEN-060, USLP-014, API-070).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MapConfig {
    spacecraft_id: UslpSpacecraftId,
    vc_id: UslpVcId,
    map_id: UslpMapId,
    security: SecurityLayout,
}

impl MapConfig {
    /// A MAP Channel on the VC (`spacecraft_id`, `vc_id`), with its Security Header and Trailer
    /// lengths, which apply when the VC sets them per MAP (Tables 5-4, 6-3; API-070).
    #[must_use]
    pub const fn new(
        spacecraft_id: UslpSpacecraftId,
        vc_id: UslpVcId,
        map_id: UslpMapId,
        security: SecurityLayout,
    ) -> Self {
        Self {
            spacecraft_id,
            vc_id,
            map_id,
            security,
        }
    }

    /// Spacecraft ID (Table 5-4).
    #[must_use]
    pub const fn spacecraft_id(&self) -> UslpSpacecraftId {
        self.spacecraft_id
    }

    /// Virtual Channel Identifier (Table 5-4).
    #[must_use]
    pub const fn vc_id(&self) -> UslpVcId {
        self.vc_id
    }

    /// MAP Identifier (Table 5-4).
    #[must_use]
    pub const fn map_id(&self) -> UslpMapId {
        self.map_id
    }

    /// Security Header and Trailer lengths of the MAP (Table 6-3; API-070).
    #[must_use]
    pub const fn security(&self) -> SecurityLayout {
        self.security
    }
}

/// The layout of a non-truncated frame of `spec`, the Insert Zone in the secondary slot and the
/// TFDF in the data field (732.1 §4.1, §6.3; CMN-040), or `None` unless the data field holds the
/// TFDF Header of a VC with a fixed-length TFDZ (`fixed_tfdz`) or without and at least one TFDZ
/// octet (CMN-041; OI-44 item 2).
pub(crate) fn frame_layout(spec: &LayoutSpec, fixed_tfdz: bool) -> Option<FrameLayout> {
    FrameLayout::compute(spec)
        .and_then(|layout| layout.with_data_header(crate::tfdf::header_len(fixed_tfdz)))
        .ok()
}

/// `InvalidConfig` (`frame_data_field`) unless the longest non-truncated frame of `vc` with
/// the SDLS lengths `security` leaves a TFDZ octet (CMN-041; OI-44 item 2).
const fn check_room(
    physical: &PhysicalChannelConfig,
    vc: &VcConfig,
    security: SecurityLayout,
) -> Result<()> {
    LayoutSpec {
        frame_len: physical.frame_len,
        primary_header_len: PRIMARY_HEADER_LEN.saturating_add(vc.longest_vcf_count()),
        secondary_len: physical.insert_zone_len,
        security,
        ocf: match vc.params.ocf {
            OcfUse::Absent => false,
            OcfUse::Allowed | OcfUse::Required => true,
        },
        fecf: physical.fecf,
    }
    .check_room(crate::tfdf::header_len(vc.fixed_tfdz()))
}

/// The channels of one Physical Channel, with room for `V` Virtual Channels and `M` MAPs
/// (732.1 §5; GEN-011, GEN-060, M2 plan D14).
///
/// Built only by [`new`](Self::new), so its entries obey the rules of
/// `docs/standards/uslp-frame.md` §2.1 (RS-020).
///
/// On a fixed-length Physical Channel, VCID 63 of each Spacecraft ID that has a VC is valid
/// without an entry (Table 5-2 note 2): [`ChannelLookup::vc`] gives it a fixed-length VC with the
/// defaults of [`VcParams::new`]. An entry for VCID 63 sets its other parameters, and
/// [`vcs`](Self::vcs) lists only entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VcTable<const V: usize, const M: usize> {
    physical: PhysicalChannelConfig,
    vcs: [Option<VcConfig>; V],
    maps: [Option<MapConfig>; M],
}

impl<const V: usize, const M: usize> VcTable<V, M> {
    /// The channels of `physical` (732.1 §5; GEN-060, API-040, API-075).
    ///
    /// # Errors
    /// For each VC in order: `InvalidConfig` (`vc_id`) for a VC given twice;
    /// (`transfer_frame_type`) for a variable-length VC on a fixed-length Physical Channel
    /// (Table 5-3 note 2); (`vc_id`) for VCID 63 on a variable-length Physical Channel (Table
    /// 5-1 note 4; USLP-009); (`frame_data_field`) for a VC with SDLS lengths of its own whose
    /// longest frame leaves no TFDZ octet (CMN-041); `CapacityExceeded` (`vc_id`) for more
    /// than `V`.
    ///
    /// For each MAP in order: `InvalidConfig` (`map_id`) for a MAP whose VC is not given or is
    /// VCID 63, a MAP given twice, or a MAP with SDLS lengths on a VC that sets them itself;
    /// (`frame_data_field`) for a MAP of a VC with lengths per MAP that leaves no TFDZ octet;
    /// `CapacityExceeded` (`map_id`) for more than `M`.
    ///
    /// Before any of these, `InvalidConfig` (`vc_id`) if `vcs` is empty: a Physical Channel
    /// without a Virtual Channel has no Spacecraft ID to accept an OID frame for (OI-55).
    ///
    /// Then `InvalidConfig` (`truncated_frame_len`) for a VC with a truncated frame length below
    /// 28 that uses SDLS, by its own lengths or a MAP's (Annex D1.2.4; USLP-012, API-075).
    pub const fn new(
        physical: PhysicalChannelConfig,
        vcs: &[VcConfig],
        maps: &[MapConfig],
    ) -> Result<Self> {
        if vcs.is_empty() {
            return Err(bad(field::VC_ID));
        }
        let mut table = Self {
            physical,
            vcs: [None; V],
            maps: [None; M],
        };
        let mut index = 0_usize;
        let mut rest = vcs;
        // bound: each pass drops the first entry of `rest`, so at most `vcs.len()`.
        while let [vc, tail @ ..] = rest {
            if has_vc_before(vcs, index, vc.spacecraft_id, vc.vc_id) {
                return Err(bad(field::VC_ID));
            }
            if physical.is_fixed() && !vc.fixed_tfdz() {
                return Err(bad(field::TRANSFER_FRAME_TYPE));
            }
            if vc.vc_id.get() == OID_VCID && !physical.is_fixed() {
                return Err(bad(field::VC_ID));
            }
            if let SecurityScope::Vc(layout) = vc.params.security
                && let Err(e) = check_room(&physical, vc, layout)
            {
                return Err(e);
            }
            if index >= V {
                return Err(Error::new(ErrorKind::CapacityExceeded).with_field(field::VC_ID));
            }
            rest = tail;
            index = index.saturating_add(1);
        }
        let mut dst = table.vcs.as_mut_slice();
        let mut src = vcs;
        // bound: each pass drops the first entry of `src`, so at most `vcs.len()`.
        while let ([vc, tail @ ..], [slot, others @ ..]) = (src, dst) {
            *slot = Some(*vc);
            src = tail;
            dst = others;
        }
        let mut index = 0_usize;
        let mut rest = maps;
        // bound: each pass drops the first entry of `rest`, so at most `maps.len()`.
        while let [map, tail @ ..] = rest {
            let Some(vc) = find_vc(&table.vcs, map.spacecraft_id, map.vc_id) else {
                return Err(bad(field::MAP_ID));
            };
            if vc.vc_id.get() == OID_VCID {
                return Err(bad(field::MAP_ID));
            }
            if has_map_before(maps, index, map.spacecraft_id, map.vc_id, map.map_id) {
                return Err(bad(field::MAP_ID));
            }
            match vc.params.security {
                SecurityScope::Vc(_) if !map.security.is_none() => {
                    return Err(bad(field::MAP_ID));
                }
                SecurityScope::Vc(_) => {}
                SecurityScope::PerMap => {
                    if let Err(e) = check_room(&physical, &vc, map.security) {
                        return Err(e);
                    }
                }
            }
            if index >= M {
                return Err(Error::new(ErrorKind::CapacityExceeded).with_field(field::MAP_ID));
            }
            rest = tail;
            index = index.saturating_add(1);
        }
        let mut dst = table.maps.as_mut_slice();
        let mut src = maps;
        // bound: each pass drops the first entry of `src`, so at most `maps.len()`.
        while let ([map, tail @ ..], [slot, others @ ..]) = (src, dst) {
            *slot = Some(*map);
            src = tail;
            dst = others;
        }
        if let Err(e) = check_truncated_sdls(&table.vcs, &table.maps) {
            return Err(e);
        }
        Ok(table)
    }

    /// Builds a table directly from fallible iterators of Virtual Channels and MAPs without
    /// intermediate staging arrays (732.1 §5; GEN-060, API-040, VER-011).
    ///
    /// # Errors
    /// First iterator error, or the same configuration errors and order as [`Self::new`].
    pub fn try_from_iter(
        physical: PhysicalChannelConfig,
        vcs: impl IntoIterator<Item = Result<VcConfig>>,
        maps: impl IntoIterator<Item = Result<MapConfig>>,
    ) -> Result<Self> {
        let mut table = Self {
            physical,
            vcs: [None; V],
            maps: [None; M],
        };
        let mut vc_len = 0_usize;
        for item in vcs {
            push_vc_slot(&mut table.vcs, &mut vc_len, &physical, item?)?;
        }
        if vc_len == 0 {
            return Err(bad(field::VC_ID));
        }
        let mut map_len = 0_usize;
        for item in maps {
            push_map_slot(&table.vcs, &mut table.maps, &mut map_len, &physical, item?)?;
        }
        check_truncated_sdls(&table.vcs, &table.maps)?;
        Ok(table)
    }

    /// The VC (`spacecraft_id`, `vc_id`) as it was given, without the implied VCID 63.
    const fn given_vc(&self, spacecraft_id: UslpSpacecraftId, vc_id: UslpVcId) -> Option<VcConfig> {
        find_vc(&self.vcs, spacecraft_id, vc_id)
    }

    /// Whether `vc` uses SDLS, by its own lengths or those of one of its MAPs (§6.6.1 note 1).
    #[cfg(test)]
    const fn uses_sdls(&self, vc: &VcConfig) -> bool {
        vc_uses_sdls(vc, &self.maps)
    }

    /// The Physical Channel (Table 5-1).
    #[must_use]
    pub const fn physical(&self) -> PhysicalChannelConfig {
        self.physical
    }

    /// The Virtual Channels, in the order given (Table 5-3).
    pub fn vcs(&self) -> impl Iterator<Item = &VcConfig> {
        self.vcs.iter().flatten()
    }

    /// The MAPs, in the order given (Table 5-4).
    pub fn maps(&self) -> impl Iterator<Item = &MapConfig> {
        self.maps.iter().flatten()
    }
}

impl<const V: usize, const M: usize> PhysicalLookup for VcTable<V, M> {
    type Physical = PhysicalChannelConfig;

    fn physical_channel(&self) -> PhysicalChannelConfig {
        self.physical
    }
}

impl<const V: usize, const M: usize> ChannelLookup<UslpSpacecraftId, UslpVcId> for VcTable<V, M> {
    type Vc = VcConfig;

    fn has_spacecraft(&self, spacecraft_id: UslpSpacecraftId) -> bool {
        self.vcs().any(|vc| vc.spacecraft_id == spacecraft_id)
    }

    fn vc(&self, spacecraft_id: UslpSpacecraftId, vc_id: UslpVcId) -> Option<VcConfig> {
        self.given_vc(spacecraft_id, vc_id).or_else(|| {
            // VCID 63 is always valid on a fixed-length Physical Channel (Table 5-2 note 2);
            // when not given it carries the defaults of `VcParams::new`.
            (vc_id.get() == OID_VCID
                && self.physical.is_fixed()
                && self.has_spacecraft(spacecraft_id))
            .then(|| VcConfig {
                spacecraft_id,
                vc_id,
                params: VcParams::new(TransferFrameType::Fixed),
            })
        })
    }
}

impl<const V: usize, const M: usize> MapLookup<UslpSpacecraftId, UslpVcId, UslpMapId>
    for VcTable<V, M>
{
    type Map = MapConfig;

    fn map(
        &self,
        spacecraft_id: UslpSpacecraftId,
        vc_id: UslpVcId,
        map_id: UslpMapId,
    ) -> Option<MapConfig> {
        self.maps()
            .find(|m| m.spacecraft_id == spacecraft_id && m.vc_id == vc_id && m.map_id == map_id)
            .copied()
    }
}

/// Whether (`scid`, `vcid`) appears in the first `before` entries of `vcs`.
const fn has_vc_before(
    vcs: &[VcConfig],
    mut before: usize,
    scid: UslpSpacecraftId,
    vcid: UslpVcId,
) -> bool {
    let mut rest = vcs;
    // bound: `before` decreases by 1 each pass, so at most `before`.
    while let [vc, tail @ ..] = rest {
        if before == 0 {
            return false;
        }
        if vc.spacecraft_id.get() == scid.get() && vc.vc_id.get() == vcid.get() {
            return true;
        }
        rest = tail;
        before = before.saturating_sub(1);
    }
    false
}

/// Whether (`scid`, `vcid`, `map_id`) appears in the first `before` entries of `maps`.
const fn has_map_before(
    maps: &[MapConfig],
    mut before: usize,
    scid: UslpSpacecraftId,
    vcid: UslpVcId,
    map_id: UslpMapId,
) -> bool {
    let mut rest = maps;
    // bound: `before` decreases by 1 each pass, so at most `before`.
    while let [m, tail @ ..] = rest {
        if before == 0 {
            return false;
        }
        if m.spacecraft_id.get() == scid.get()
            && m.vc_id.get() == vcid.get()
            && m.map_id.get() == map_id.get()
        {
            return true;
        }
        rest = tail;
        before = before.saturating_sub(1);
    }
    false
}

/// Finds (`scid`, `vcid`) in `slots`.
const fn find_vc(
    slots: &[Option<VcConfig>],
    scid: UslpSpacecraftId,
    vcid: UslpVcId,
) -> Option<VcConfig> {
    let mut rest = slots;
    // bound: each pass drops the first entry of `rest`, so at most `slots.len()`.
    while let [slot, tail @ ..] = rest {
        if let Some(vc) = slot
            && vc.spacecraft_id.get() == scid.get()
            && vc.vc_id.get() == vcid.get()
        {
            return Some(*vc);
        }
        rest = tail;
    }
    None
}

/// Finds (`scid`, `vcid`, `map_id`) in `slots`.
const fn find_map(
    slots: &[Option<MapConfig>],
    scid: UslpSpacecraftId,
    vcid: UslpVcId,
    map_id: UslpMapId,
) -> Option<MapConfig> {
    let mut rest = slots;
    // bound: each pass drops the first entry of `rest`, so at most `slots.len()`.
    while let [slot, tail @ ..] = rest {
        if let Some(m) = slot
            && m.spacecraft_id.get() == scid.get()
            && m.vc_id.get() == vcid.get()
            && m.map_id.get() == map_id.get()
        {
            return Some(*m);
        }
        rest = tail;
    }
    None
}

/// Whether `vc` uses SDLS, by its own lengths or those of one of its MAPs (§6.6.1 note 1).
const fn vc_uses_sdls(vc: &VcConfig, maps: &[Option<MapConfig>]) -> bool {
    match vc.params.security {
        SecurityScope::Vc(layout) => !layout.is_none(),
        SecurityScope::PerMap => {
            let mut rest = maps;
            // bound: each pass drops the first entry of `rest`, so at most `maps.len()`.
            while let [slot, tail @ ..] = rest {
                if let Some(m) = slot
                    && m.spacecraft_id.get() == vc.spacecraft_id.get()
                    && m.vc_id.get() == vc.vc_id.get()
                    && !m.security.is_none()
                {
                    return true;
                }
                rest = tail;
            }
            false
        }
    }
}

/// Checks Annex D1.2.4: no VC with truncated frame length below 28 uses SDLS.
const fn check_truncated_sdls(vcs: &[Option<VcConfig>], maps: &[Option<MapConfig>]) -> Result<()> {
    let mut rest = vcs;
    // bound: each pass drops the first entry of `rest`, so at most `vcs.len()`.
    while let [slot, tail @ ..] = rest {
        if let Some(vc) = slot
            && let Some(t) = vc.params.truncated_frame_len
            && t.get() < TruncatedFrameLen::MIN_WITH_SDLS
            && vc_uses_sdls(vc, maps)
        {
            return Err(bad(field::TRUNCATED_FRAME_LEN));
        }
        rest = tail;
    }
    Ok(())
}

/// Validates and stores one Virtual Channel in `slots[*len]` (VER-024: non-generic so one copy is
/// compiled and measured whatever the capacity).
fn push_vc_slot(
    slots: &mut [Option<VcConfig>],
    len: &mut usize,
    physical: &PhysicalChannelConfig,
    vc: VcConfig,
) -> Result<()> {
    if find_vc(slots, vc.spacecraft_id, vc.vc_id).is_some() {
        return Err(bad(field::VC_ID));
    }
    if physical.is_fixed() && !vc.fixed_tfdz() {
        return Err(bad(field::TRANSFER_FRAME_TYPE));
    }
    if vc.vc_id.get() == OID_VCID && !physical.is_fixed() {
        return Err(bad(field::VC_ID));
    }
    if let SecurityScope::Vc(layout) = vc.params.security {
        check_room(physical, &vc, layout)?;
    }
    let slot = slots
        .get_mut(*len)
        .ok_or_else(|| Error::new(ErrorKind::CapacityExceeded).with_field(field::VC_ID))?;
    *slot = Some(vc);
    *len = len.saturating_add(1);
    Ok(())
}

/// Validates and stores one MAP in `map_slots[*len]` (VER-024: non-generic).
fn push_map_slot(
    vc_slots: &[Option<VcConfig>],
    map_slots: &mut [Option<MapConfig>],
    len: &mut usize,
    physical: &PhysicalChannelConfig,
    map: MapConfig,
) -> Result<()> {
    let vc = find_vc(vc_slots, map.spacecraft_id, map.vc_id)
        .filter(|vc| vc.vc_id.get() != OID_VCID)
        .ok_or(bad(field::MAP_ID))?;
    if find_map(map_slots, map.spacecraft_id, map.vc_id, map.map_id).is_some() {
        return Err(bad(field::MAP_ID));
    }
    match vc.params.security {
        SecurityScope::Vc(_) if !map.security.is_none() => {
            return Err(bad(field::MAP_ID));
        }
        SecurityScope::Vc(_) => {}
        SecurityScope::PerMap => check_room(physical, &vc, map.security)?,
    }
    let slot = map_slots
        .get_mut(*len)
        .ok_or_else(|| Error::new(ErrorKind::CapacityExceeded).with_field(field::MAP_ID))?;
    *slot = Some(map);
    *len = len.saturating_add(1);
    Ok(())
}

/// The Security Header and Trailer lengths of a non-truncated user-data frame on `vc`, MAP
/// `map` (§6.3.1, §6.6); none for protocol control frames, which the caller handles.
pub(crate) const fn frame_security(vc: &VcConfig, map: Option<&MapConfig>) -> SecurityLayout {
    match (vc.params.security, map) {
        (SecurityScope::Vc(layout), _) => layout,
        (SecurityScope::PerMap, Some(m)) => m.security,
        (SecurityScope::PerMap, None) => SecurityLayout::NONE,
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(crate) mod tests {
    use super::{
        MapConfig, OcfUse, PhysicalChannelConfig, SecurityScope, TransferFrameType,
        TruncatedFrameLen, VcConfig, VcParams, VcTable, frame_security,
    };
    use crate::field;
    use crate::header::{UslpMapId, UslpSpacecraftId, UslpVcId, VcfCountLen};
    use ccsds_core::lookup::{ChannelLookup, MapLookup, PhysicalLookup};
    use ccsds_core::security::SecurityLayout;
    use ccsds_core::{Error, ErrorKind, FieldId};

    pub(crate) fn scid(n: u16) -> UslpSpacecraftId {
        UslpSpacecraftId::new(n).unwrap()
    }

    pub(crate) fn vcid(n: u8) -> UslpVcId {
        UslpVcId::new(n).unwrap()
    }

    pub(crate) fn mapid(n: u8) -> UslpMapId {
        UslpMapId::new(n).unwrap()
    }

    pub(crate) fn lens(seq: u8, exp: u8) -> (VcfCountLen, VcfCountLen) {
        (
            VcfCountLen::new(seq).unwrap(),
            VcfCountLen::new(exp).unwrap(),
        )
    }

    pub(crate) fn vc(n: u8, params: VcParams) -> VcConfig {
        VcConfig::new(scid(0x155), vcid(n), params).unwrap()
    }

    pub(crate) fn params(frame_type: TransferFrameType, seq: u8, exp: u8) -> VcParams {
        let (s, e) = lens(seq, exp);
        VcParams {
            vcf_count_len_sequence: s,
            vcf_count_len_expedited: e,
            ..VcParams::new(frame_type)
        }
    }

    pub(crate) fn map(v: u8, m: u8, h: usize, t: usize) -> MapConfig {
        MapConfig::new(
            scid(0x155),
            vcid(v),
            mapid(m),
            SecurityLayout::new(h, t).unwrap(),
        )
    }

    /// A fixed-length channel of 64 octets with FECF and a 2-octet Insert Zone: VC 1 (VCF 1/2,
    /// OCF required, MAP 0, MAP 3), VC 2 (SDLS 4/2, MAP 1), VC 63 (VCF 1/1).
    pub(crate) fn fixed() -> VcTable<4, 4> {
        let pc = PhysicalChannelConfig::new(TransferFrameType::Fixed, 64, 2, true).unwrap();
        let vc1 = VcParams {
            ocf: OcfUse::Required,
            ..params(TransferFrameType::Fixed, 1, 2)
        };
        let vc2 = VcParams {
            security: SecurityScope::Vc(SecurityLayout::new(4, 2).unwrap()),
            ..params(TransferFrameType::Fixed, 0, 0)
        };
        VcTable::new(
            pc,
            &[
                vc(1, vc1),
                vc(2, vc2),
                vc(63, params(TransferFrameType::Fixed, 1, 1)),
            ],
            &[map(1, 0, 0, 0), map(1, 3, 0, 0), map(2, 1, 0, 0)],
        )
        .unwrap()
    }

    /// A variable-length channel of at most 512 octets with FECF: VC 4 (OCF allowed, VCF 0/1,
    /// truncated 12, MAPs 0 and 2), VC 5 (SDLS per MAP: MAP 1 with 6/16, truncated 28), VC 6
    /// (fixed-length TFDZ, MAP 0), and VC 8 (MAP 0, no truncated frame length). VC 4 and VC 5
    /// carry only truncated frames (Annex D1.2.1; OI-48); VC 6 and VC 8 only non-truncated ones.
    pub(crate) fn variable() -> VcTable<4, 8> {
        variable_with(true)
    }

    /// The channel of [`variable`] without truncated frame lengths: VC 4 and VC 5 carry
    /// non-truncated frames.
    pub(crate) fn plain_variable() -> VcTable<4, 8> {
        variable_with(false)
    }

    fn variable_with(truncated: bool) -> VcTable<4, 8> {
        let pc = PhysicalChannelConfig::new(TransferFrameType::Variable, 512, 0, true).unwrap();
        let len = |n| truncated.then(|| TruncatedFrameLen::new(n).unwrap());
        let vc4 = VcParams {
            ocf: OcfUse::Allowed,
            truncated_frame_len: len(12),
            ..params(TransferFrameType::Variable, 0, 1)
        };
        let vc5 = VcParams {
            truncated_frame_len: len(28),
            security: SecurityScope::PerMap,
            ..params(TransferFrameType::Variable, 0, 0)
        };
        VcTable::new(
            pc,
            &[
                vc(4, vc4),
                vc(5, vc5),
                vc(6, params(TransferFrameType::Fixed, 0, 0)),
                vc(8, params(TransferFrameType::Variable, 0, 0)),
            ],
            &[
                map(4, 0, 0, 0),
                map(4, 2, 0, 0),
                map(5, 1, 6, 16),
                map(6, 0, 0, 0),
                map(8, 0, 0, 0),
            ],
        )
        .unwrap()
    }

    fn kf<T: core::fmt::Debug>(r: Result<T, Error>) -> (ErrorKind, Option<FieldId>) {
        let e = r.unwrap_err();
        (e.kind(), e.field())
    }

    #[test]
    fn physical_channel_limits() {
        // req: GEN-060, API-040, USLP-003, USLP-008
        use TransferFrameType::{Fixed, Variable};
        assert_eq!(
            kf(PhysicalChannelConfig::new(Fixed, 65_537, 0, false)),
            (ErrorKind::InvalidConfig, Some(field::FRAME_LEN))
        );
        assert_eq!(
            kf(PhysicalChannelConfig::new(Variable, 8, 0, false)),
            (ErrorKind::InvalidConfig, Some(field::MAX_FRAME_LEN))
        );
        assert_eq!(
            kf(PhysicalChannelConfig::new(Variable, 100, 1, false)),
            (ErrorKind::InvalidConfig, Some(field::INSERT_ZONE_LEN))
        );
        let pc = PhysicalChannelConfig::new(Fixed, 65_536, 5, true).unwrap();
        assert_eq!(
            (
                pc.frame_type(),
                pc.frame_len(),
                pc.insert_zone_len(),
                pc.fecf()
            ),
            (Fixed, 65_536, 5, true)
        );
        assert!(PhysicalChannelConfig::new(Variable, 9, 0, false).is_ok());
    }

    #[test]
    fn vc_parameters() {
        // req: GEN-060, API-040, USLP-002, USLP-004, USLP-016
        use TransferFrameType::{Fixed, Variable};
        let with = |frame_type, ocf, trunc: Option<usize>, security| VcParams {
            frame_type,
            ocf,
            truncated_frame_len: trunc.map(|t| TruncatedFrameLen::new(t).unwrap()),
            security,
            ..VcParams::new(frame_type)
        };
        let none = SecurityScope::Vc(SecurityLayout::NONE);
        let cases = [
            (1, with(Fixed, OcfUse::Allowed, None, none), field::OCF_FLAG),
            (
                1,
                with(Variable, OcfUse::Required, None, none),
                field::OCF_FLAG,
            ),
            (
                1,
                with(Fixed, OcfUse::Absent, Some(6), none),
                field::TRUNCATED_FRAME_LEN,
            ),
            (
                63,
                with(Variable, OcfUse::Absent, None, none),
                field::TRANSFER_FRAME_TYPE,
            ),
            (
                63,
                with(Fixed, OcfUse::Absent, None, SecurityScope::PerMap),
                field::VC_ID,
            ),
        ];
        for (n, p, f) in cases {
            assert_eq!(
                kf(VcConfig::new(scid(1), vcid(n), p)),
                (ErrorKind::InvalidConfig, Some(f))
            );
        }
        let v = vc(
            9,
            with(Variable, OcfUse::Allowed, Some(32), SecurityScope::PerMap),
        );
        assert_eq!((v.spacecraft_id(), v.vc_id()), (scid(0x155), vcid(9)));
        assert_eq!(
            (v.frame_type(), v.ocf(), v.security()),
            (Variable, OcfUse::Allowed, SecurityScope::PerMap)
        );
        assert_eq!(
            v.truncated_frame_len().map(TruncatedFrameLen::get),
            Some(32)
        );
        assert_eq!(v.params().ocf, OcfUse::Allowed);
        let counts = vc(3, params(Fixed, 2, 5));
        assert_eq!(
            (
                counts.vcf_count_len(false).get(),
                counts.vcf_count_len(true).get()
            ),
            (2, 5)
        );
        assert_eq!(counts.longest_vcf_count(), 5);
        assert!(vc(63, params(Fixed, 0, 0)).fixed_tfdz());
        for t in [5, 33] {
            assert_eq!(
                kf(TruncatedFrameLen::new(t)),
                (ErrorKind::InvalidConfig, Some(field::TRUNCATED_FRAME_LEN))
            );
        }
        let m = map(2, 9, 3, 1);
        assert_eq!(
            (m.spacecraft_id(), m.vc_id(), m.map_id()),
            (scid(0x155), vcid(2), mapid(9))
        );
        assert_eq!(m.security(), SecurityLayout::new(3, 1).unwrap());
    }

    #[test]
    fn vcid_63_is_valid_without_an_entry_on_a_fixed_channel() {
        // req: USLP-009, USLP-014, GEN-060
        // Table 5-2 note 2: "all ones" is always valid; Table 5-1 note 4: not on variable-length.
        let fixed_pc = PhysicalChannelConfig::new(TransferFrameType::Fixed, 64, 0, true).unwrap();
        let only_vc1 = |pc, ft| VcTable::<4, 4>::new(pc, &[vc(1, params(ft, 1, 1))], &[]).unwrap();
        let t = only_vc1(fixed_pc, TransferFrameType::Fixed);
        let implied = t.vc(scid(0x155), vcid(63)).unwrap();
        assert_eq!(
            (implied.spacecraft_id(), implied.vc_id(), implied.params()),
            (
                scid(0x155),
                vcid(63),
                VcParams::new(TransferFrameType::Fixed)
            )
        );
        assert_eq!(t.vcs().count(), 1, "an implied VC is not an entry");
        assert_eq!(
            t.vc(scid(0x156), vcid(63)),
            None,
            "the Spacecraft ID is unknown"
        );
        let var_pc = PhysicalChannelConfig::new(TransferFrameType::Variable, 64, 0, true).unwrap();
        let v = only_vc1(var_pc, TransferFrameType::Variable);
        assert_eq!(v.vc(scid(0x155), vcid(63)), None);
        // An entry for VCID 63 after another VC of the same Spacecraft ID is not a duplicate,
        // and it overrides the defaults.
        let given = VcTable::<4, 4>::new(
            fixed_pc,
            &[
                vc(1, params(TransferFrameType::Fixed, 1, 1)),
                vc(63, params(TransferFrameType::Fixed, 1, 1)),
            ],
            &[],
        )
        .unwrap();
        assert_eq!(
            given.vc(scid(0x155), vcid(63)),
            Some(vc(63, params(TransferFrameType::Fixed, 1, 1)))
        );
    }

    #[test]
    fn table_lookups() {
        // req: GEN-060, USLP-014
        let t = fixed();
        assert!(t.physical().fecf() && t.physical_channel().frame_len() == 64);
        assert_eq!((t.vcs().count(), t.maps().count()), (3, 3));
        assert!(t.has_spacecraft(scid(0x155)) && !t.has_spacecraft(scid(0x156)));
        assert!(t.vc(scid(0x155), vcid(2)).is_some());
        assert_eq!(t.vc(scid(0x155), vcid(4)), None);
        assert_eq!(t.vc(scid(0x156), vcid(1)), None);
        assert_eq!(t.map(scid(0x155), vcid(1), mapid(3)), Some(map(1, 3, 0, 0)));
        assert_eq!(t.map(scid(0x155), vcid(1), mapid(1)), None);
        assert_eq!(t.map(scid(0x155), vcid(2), mapid(0)), None);
        assert_eq!(t.map(scid(0x156), vcid(1), mapid(0)), None);
        let v = variable();
        let vc5 = v.vc(scid(0x155), vcid(5)).unwrap();
        assert!(v.uses_sdls(&vc5));
        let vc4 = v.vc(scid(0x155), vcid(4)).unwrap();
        assert!(!v.uses_sdls(&vc4));
        let m51 = v.map(scid(0x155), vcid(5), mapid(1));
        assert_eq!(
            frame_security(&vc5, m51.as_ref()),
            SecurityLayout::USLP_TRUNCATED
        );
        assert_eq!(frame_security(&vc5, None), SecurityLayout::NONE);
        assert_eq!(frame_security(&vc4, m51.as_ref()), SecurityLayout::NONE);
    }

    #[test]
    fn a_table_without_a_virtual_channel_is_rejected() {
        // req: USLP-017, GEN-060, API-040
        let pc = PhysicalChannelConfig::new(TransferFrameType::Fixed, 64, 0, true).unwrap();
        let ic = (ErrorKind::InvalidConfig, Some(field::VC_ID));
        assert_eq!(kf(VcTable::<4, 4>::new(pc, &[], &[])), ic);
        // Before the MAPs are looked at: the VC is what is missing.
        assert_eq!(kf(VcTable::<4, 4>::new(pc, &[], &[map(6, 0, 0, 0)])), ic);
    }

    #[test]
    fn table_checks() {
        // req: GEN-060, GEN-011, API-040, API-070, API-075, USLP-008, USLP-009, USLP-012, CMN-041
        use TransferFrameType::{Fixed, Variable};
        let fpc = PhysicalChannelConfig::new(Fixed, 64, 0, true).unwrap();
        let vpc = PhysicalChannelConfig::new(Variable, 64, 0, true).unwrap();
        let t = |pc, vcs: &[VcConfig], maps: &[MapConfig]| kf(VcTable::<4, 4>::new(pc, vcs, maps));
        let f = vc(1, params(Fixed, 0, 0));
        let var = vc(2, params(Variable, 0, 0));
        let ic = |fld| (ErrorKind::InvalidConfig, Some(fld));
        assert_eq!(t(fpc, &[f, f], &[]), ic(field::VC_ID));
        assert_eq!(t(fpc, &[var], &[]), ic(field::TRANSFER_FRAME_TYPE));
        assert_eq!(
            t(vpc, &[vc(63, params(Fixed, 0, 0))], &[]),
            ic(field::VC_ID)
        );
        let fat = VcParams {
            security: SecurityScope::Vc(SecurityLayout::new(40, 10).unwrap()),
            ..params(Fixed, 7, 7)
        };
        assert_eq!(t(fpc, &[vc(3, fat)], &[]), ic(field::FRAME_DATA_FIELD));
        assert_eq!(
            t(
                vpc,
                &[1, 2, 3, 4, 5].map(|n| vc(n, params(Variable, 0, 0))),
                &[]
            ),
            (ErrorKind::CapacityExceeded, Some(field::VC_ID))
        );
        assert_eq!(t(vpc, &[f], &[map(4, 0, 0, 0)]), ic(field::MAP_ID));
        assert_eq!(
            t(fpc, &[vc(63, params(Fixed, 0, 0))], &[map(63, 0, 0, 0)]),
            ic(field::MAP_ID)
        );
        assert_eq!(
            t(vpc, &[f], &[map(1, 0, 0, 0), map(1, 0, 0, 0)]),
            ic(field::MAP_ID)
        );
        assert_eq!(t(vpc, &[f], &[map(1, 0, 1, 0)]), ic(field::MAP_ID));
        let per_map = vc(
            5,
            VcParams {
                security: SecurityScope::PerMap,
                ..params(Variable, 0, 0)
            },
        );
        assert_eq!(
            t(vpc, &[per_map], &[map(5, 0, 50, 10)]),
            ic(field::FRAME_DATA_FIELD)
        );
        assert_eq!(
            t(vpc, &[per_map], &[0, 1, 2, 3, 4].map(|m| map(5, m, 0, 0))),
            (ErrorKind::CapacityExceeded, Some(field::MAP_ID))
        );
    }

    #[test]
    fn table_truncated_sdls_and_room() {
        // req: GEN-060, API-075, USLP-012, CMN-041
        use TransferFrameType::{Fixed, Variable};
        let vpc = PhysicalChannelConfig::new(Variable, 64, 0, true).unwrap();
        let t = |pc, vcs: &[VcConfig], maps: &[MapConfig]| kf(VcTable::<4, 4>::new(pc, vcs, maps));
        let f = vc(1, params(Fixed, 0, 0));
        let ic = |fld| (ErrorKind::InvalidConfig, Some(fld));
        let short = |security| {
            vc(
                6,
                VcParams {
                    truncated_frame_len: Some(TruncatedFrameLen::new(27).unwrap()),
                    security,
                    ..params(Variable, 0, 0)
                },
            )
        };
        let sdls = SecurityScope::Vc(SecurityLayout::new(1, 0).unwrap());
        assert_eq!(t(vpc, &[short(sdls)], &[]), ic(field::TRUNCATED_FRAME_LEN));
        assert_eq!(
            t(
                vpc,
                &[short(SecurityScope::PerMap)],
                &[map(6, 0, 0, 0), map(6, 1, 0, 1)]
            ),
            ic(field::TRUNCATED_FRAME_LEN)
        );
        let ok = VcTable::<4, 4>::new(vpc, &[short(SecurityScope::PerMap)], &[map(6, 0, 0, 0)]);
        assert!(ok.is_ok());
        let none =
            VcTable::<4, 4>::new(vpc, &[short(SecurityScope::Vc(SecurityLayout::NONE))], &[]);
        assert!(none.is_ok());
        // The SDLS MAPs of another Master Channel or VC do not count (§6.6.1 note 1).
        let other_scid = VcConfig::new(
            scid(0x156),
            vcid(6),
            VcParams {
                security: SecurityScope::PerMap,
                ..params(Variable, 0, 0)
            },
        )
        .unwrap();
        let other_vc = vc(
            7,
            VcParams {
                security: SecurityScope::PerMap,
                ..params(Variable, 0, 0)
            },
        );
        let sdls_elsewhere = [
            MapConfig::new(
                scid(0x156),
                vcid(6),
                mapid(0),
                SecurityLayout::new(1, 0).unwrap(),
            ),
            map(7, 0, 1, 0),
        ];
        let mixed = VcTable::<4, 4>::new(
            vpc,
            &[short(SecurityScope::PerMap), other_scid, other_vc],
            &sdls_elsewhere,
        );
        assert!(mixed.is_ok());
        let tight = PhysicalChannelConfig::new(Fixed, 11, 0, false).unwrap();
        assert!(VcTable::<4, 4>::new(tight, &[f], &[]).is_ok());
        let tighter = PhysicalChannelConfig::new(Fixed, 10, 0, false).unwrap();
        assert_eq!(
            kf(VcTable::<4, 4>::new(tighter, &[f], &[])),
            ic(field::FRAME_DATA_FIELD)
        );
        let ocf = vc(
            7,
            VcParams {
                ocf: OcfUse::Allowed,
                ..params(Variable, 0, 0)
            },
        );
        let room = PhysicalChannelConfig::new(Variable, 14, 0, true).unwrap();
        assert_eq!(
            kf(VcTable::<4, 4>::new(room, &[ocf], &[])),
            ic(field::FRAME_DATA_FIELD)
        );
        let room = PhysicalChannelConfig::new(Variable, 15, 0, true).unwrap();
        assert!(VcTable::<4, 4>::new(room, &[ocf], &[]).is_ok());
    }

    fn from_slices(
        pc: PhysicalChannelConfig,
        vcs: &[ccsds_core::Result<VcConfig>],
        maps: &[ccsds_core::Result<MapConfig>],
    ) -> ccsds_core::Result<VcTable<2, 2>> {
        VcTable::try_from_iter(pc, vcs.iter().copied(), maps.iter().copied())
    }

    #[test]
    fn try_from_iter_covers_every_branch() {
        // req: GEN-060, API-040, VER-011
        use TransferFrameType::{Fixed, Variable};
        let fpc = PhysicalChannelConfig::new(Fixed, 64, 0, true).unwrap();
        let vpc = PhysicalChannelConfig::new(Variable, 64, 0, true).unwrap();
        let v_fixed = vc(1, params(Fixed, 0, 0));
        let v_var = vc(2, params(Variable, 0, 0));
        let v_per_map = vc(
            3,
            VcParams {
                security: SecurityScope::PerMap,
                ..params(Variable, 0, 0)
            },
        );
        let v_oid = vc(63, params(Fixed, 0, 0));
        let t = from_slices(
            vpc,
            &[Ok(v_var), Ok(v_per_map)],
            &[Ok(map(2, 0, 0, 0)), Ok(map(3, 0, 4, 8))],
        )
        .unwrap();
        assert_eq!((t.vcs().count(), t.maps().count()), (2, 2));
        let iter_err = Error::new(ErrorKind::InvalidField);
        assert_eq!(
            from_slices(vpc, &[], &[]).unwrap_err().kind(),
            ErrorKind::InvalidConfig
        );
        assert_eq!(
            from_slices(vpc, &[Err(iter_err)], &[]).unwrap_err().kind(),
            ErrorKind::InvalidField
        );
        assert_eq!(
            from_slices(vpc, &[Ok(v_var)], &[Err(iter_err)])
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidField
        );
        assert_eq!(
            from_slices(vpc, &[Ok(v_var), Ok(v_var)], &[])
                .unwrap_err()
                .field(),
            Some(field::VC_ID)
        );
        assert_eq!(
            from_slices(fpc, &[Ok(v_var)], &[]).unwrap_err().field(),
            Some(field::TRANSFER_FRAME_TYPE)
        );
        assert_eq!(
            from_slices(vpc, &[Ok(v_oid)], &[]).unwrap_err().field(),
            Some(field::VC_ID)
        );
        let tight = PhysicalChannelConfig::new(Fixed, 10, 0, false).unwrap();
        assert_eq!(
            from_slices(tight, &[Ok(v_fixed)], &[]).unwrap_err().field(),
            Some(field::FRAME_DATA_FIELD)
        );
        assert_eq!(
            from_slices(vpc, &[Ok(v_fixed), Ok(v_var), Ok(v_per_map)], &[])
                .unwrap_err()
                .kind(),
            ErrorKind::CapacityExceeded
        );
        let t_oid = from_slices(fpc, &[Ok(v_fixed), Ok(v_oid)], &[]).unwrap();
        assert_eq!(t_oid.vcs().count(), 2);
        assert!(!super::has_vc_before(&[], 1, scid(0x155), vcid(1)));
        assert!(!super::has_map_before(
            &[],
            1,
            scid(0x155),
            vcid(1),
            mapid(0)
        ));
    }

    #[test]
    fn try_from_iter_map_and_truncated_branches() {
        // req: GEN-060, API-040, VER-011
        use TransferFrameType::Variable;
        let vpc = PhysicalChannelConfig::new(Variable, 64, 0, true).unwrap();
        let v_var = vc(2, params(Variable, 0, 0));
        let v_per_map = vc(
            3,
            VcParams {
                security: SecurityScope::PerMap,
                ..params(Variable, 0, 0)
            },
        );
        assert_eq!(
            from_slices(vpc, &[Ok(v_var)], &[Ok(map(1, 0, 0, 0))])
                .unwrap_err()
                .field(),
            Some(field::MAP_ID)
        );
        assert_eq!(
            from_slices(
                vpc,
                &[Ok(v_var)],
                &[Ok(map(2, 0, 0, 0)), Ok(map(2, 0, 0, 0))]
            )
            .unwrap_err()
            .field(),
            Some(field::MAP_ID)
        );
        assert_eq!(
            from_slices(vpc, &[Ok(v_var)], &[Ok(map(2, 0, 4, 0))])
                .unwrap_err()
                .field(),
            Some(field::MAP_ID)
        );
        let tight_var = PhysicalChannelConfig::new(Variable, 12, 0, false).unwrap();
        assert_eq!(
            from_slices(tight_var, &[Ok(v_per_map)], &[Ok(map(3, 0, 4, 8))])
                .unwrap_err()
                .field(),
            Some(field::FRAME_DATA_FIELD)
        );
        assert_eq!(
            from_slices(
                vpc,
                &[Ok(v_var)],
                &[
                    Ok(map(2, 0, 0, 0)),
                    Ok(map(2, 1, 0, 0)),
                    Ok(map(2, 2, 0, 0))
                ]
            )
            .unwrap_err()
            .kind(),
            ErrorKind::CapacityExceeded
        );
        let v_other = VcConfig::new(scid(0x156), vcid(2), params(Variable, 0, 0)).unwrap();
        let m_other = MapConfig::new(scid(0x156), vcid(2), mapid(0), SecurityLayout::NONE);
        let t_multi = from_slices(
            vpc,
            &[Ok(v_var), Ok(v_other)],
            &[Ok(map(2, 0, 0, 0)), Ok(m_other)],
        )
        .unwrap();
        assert_eq!(t_multi.maps().count(), 2);
        let v_short_sdls = vc(
            4,
            VcParams {
                truncated_frame_len: Some(TruncatedFrameLen::new(12).unwrap()),
                security: SecurityScope::Vc(SecurityLayout::new(4, 0).unwrap()),
                ..params(Variable, 0, 0)
            },
        );
        assert_eq!(
            from_slices(vpc, &[Ok(v_short_sdls)], &[])
                .unwrap_err()
                .field(),
            Some(field::TRUNCATED_FRAME_LEN)
        );
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod physical_channel_tests {
    use ccsds_core::PhysicalChannel;

    #[test]
    fn the_physical_set_reports_its_managed_parameters() {
        // req: LNK-001, LNK-078
        let p = super::PhysicalChannelConfig::new(super::TransferFrameType::Fixed, 24, 3, true)
            .unwrap();
        assert_eq!(PhysicalChannel::frame_len(&p), 24);
        assert!(PhysicalChannel::fecf(&p));
        assert_eq!(PhysicalChannel::insert_zone_len(&p), 3);
        assert!(!PhysicalChannel::variable_length(&p));
    }
}
