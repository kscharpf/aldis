//! C ABI of the TM Transfer Frame codec `ccsds-tm` (CCSDS 132.0-B-3; M2 plan D4, D14;
//! CABI-010…012, CABI-020…022).
//!
//! Calls: [`ccsds_tm_config_check`] and [`ccsds_tm_table_init`]; [`ccsds_tm_peek_length`]
//! and [`ccsds_tm_header_decode`]; the decoders [`ccsds_tm_decode`], [`ccsds_tm_decode_with`],
//! [`ccsds_tm_decode_unchecked`], and [`ccsds_tm_decode_unchecked_with`]; the check against
//! the managed parameters [`ccsds_tm_validate`]; the one-shot [`ccsds_tm_encode`], which takes
//! the frame's variable fields in an [`ccsds_tm_content_t`]; and the one-shot Only Idle Data
//! frame encoder [`ccsds_tm_encode_oid`], which takes an `ccsds_oid_generator_t`.
//!
//! **Channels.** A physical channel is an [`ccsds_tm_config_t`] (132.0 §5.1 Table 5-1), the
//! configuration that `peek_length` takes (D14). A master channel is an
//! [`ccsds_tm_mc_config_t`], which holds its physical channel, with an array of
//! [`ccsds_tm_vc_config_t`] and its count (Tables 5-2, 5-3, 6-1; D14): the C form of
//! `TmMasterChannelConfig`, built and checked on every call. The array is a C array of the
//! struct (`abi::configs`).
//!
//! **Security layouts** (API-070; decisions of #90 and #94, c-abi.md §11). The `_with`
//! decoders take the Security Header and Trailer lengths of a frame's virtual channel from the
//! master channel, as `TmFrame::decode_with` does with a `TmMasterChannelConfig` as its
//! lookup; their plain forms take the physical channel alone and decode as on a channel
//! without SDLS, as `TmFrame::decode` does with `NoSdls`. Every other call that takes a master
//! channel, [`ccsds_tm_validate`] among them, uses its layouts. A physical
//! channel that carries several master channels is decoded by reading the SCID first with
//! [`ccsds_tm_header_decode`].
//!
//! **Encoders.** A frame is built in one call, with no state between calls (API-023, API-060):
//! [`ccsds_tm_encode`] and [`ccsds_tm_encode_oid`] take the frame's variable fields and write
//! the headers and the FECF. The C ABI has no two-phase writer (OI-57).

use metal_ccsds::core::Check;
use metal_ccsds::core::field;
use metal_ccsds::core::ids::{SpacecraftId, VcId};
use metal_ccsds::core::layout::{FrameLayout, OCF_LEN};
use metal_ccsds::core::ocf::Ocf;
use metal_ccsds::core::security::SecurityLayout;
use metal_ccsds::core::{AnomalySet, Error, ErrorDetail, ErrorKind, Result};
use metal_ccsds::tm::{
    DataFieldContent, DataFieldStatus, FirstHeaderPointer, FshLen, McFrameCount, NoSdls,
    PacketOffset, PacketPointer, SegmentLengthId, TmAnomaly, TmFrame, TmFrameContent,
    TmFrameFields, TmMasterChannelConfig, TmPhysicalChannelConfig, TmPrimaryHeader,
    TmVirtualChannelConfig, UncheckedTmFrame, VcFrameCount, encode, encode_oid, encode_oid_galois,
};

use crate::abi::{self, Configs, invalid_argument};
use crate::handle::{self, Storage};
use crate::mirror::{mirror, parse};
use crate::oid::{GeneratorState, ccsds_oid_generator_t, generator};
use crate::range::ccsds_range_t;

/// 64-bit words of caller storage for [`ccsds_tm_table_t`] (CABI-031, VER-011).
pub const CCSDS_TM_TABLE_WORDS: usize = 141;

/// Pre-validated TM master channel table in caller storage (132.0 §5; CABI-031, VER-011).
///
/// The caller declares an object of this type, initializes it once with [`ccsds_tm_table_init`],
/// and passes `const` pointers to it into [`ccsds_tm_decode_with`],
/// [`ccsds_tm_decode_unchecked_with`], [`ccsds_tm_validate`], [`ccsds_tm_encode`], and
/// [`ccsds_tm_encode_oid`] (CABI-032, OI-45). The words are the library's.
#[repr(C)]
pub struct ccsds_tm_table_t {
    /// The slot of [`handle`]: the tag, then the validated `TmMasterChannelConfig`.
    pub words: [u64; CCSDS_TM_TABLE_WORDS],
}

impl Storage for ccsds_tm_table_t {
    type State = TmMasterChannelConfig;
    const MAGIC: u32 = 0x414C_544D; // "ALTM"
}

/// Length of the TM Transfer Frame Primary Header in octets (132.0 §4.1.2.1).
pub const CCSDS_TM_PRIMARY_HEADER_LEN: u32 = 6;
/// Shortest Transfer Frame Secondary Header, in octets, Identification Field included
/// (132.0 §4.1.3.2.3.2; TM-003). A `fsh_len` of 0 means no Secondary Header.
pub const CCSDS_TM_FSH_MIN_LEN: u8 = 2;
/// Longest Transfer Frame Secondary Header, in octets (132.0 §4.1.3.2.3.2; TM-003).
pub const CCSDS_TM_FSH_MAX_LEN: u8 = 64;
/// First Header Pointer `11111111111`: no packet starts in the data field (132.0
/// §4.1.2.7.6.4; TM-008).
pub const CCSDS_TM_FHP_NO_PACKET_START: u16 = 0x7FF;
/// First Header Pointer `11111111110`: the data field holds only Idle Data (132.0
/// §4.1.2.7.6.5; TM-008, TM-010).
pub const CCSDS_TM_FHP_ONLY_IDLE_DATA: u16 = 0x7FE;

/// The Data Field Content of a TM virtual channel (132.0 §4.1.4).
///
/// A `uint8_t` argument or field is one of the enumerators below; the type itself is not a
/// field type of the header (OI-57 convention 2; CABI-010).
///
/// cbindgen:prefix-with-name=false
/// cbindgen:rename-all=None
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    non_camel_case_types,
    reason = "the variants are the C constants (OI-57 convention 2)"
)]
pub enum ccsds_tm_content {
    /// Data Field Content: Packets, and Idle Data in OID frames; Synchronization Flag `0`
    /// (132.0 §4.1.4.4, Table 5-3).
    CCSDS_TM_CONTENT_PACKETS = 0,
    /// Data Field Content: one `VCA_SDU` per frame; Synchronization Flag `1` (132.0 §4.1.4.4,
    /// Table 5-3).
    CCSDS_TM_CONTENT_VCA_SDU = 1,
}
mirror!(pub ccsds_tm_content: u8 { CCSDS_TM_CONTENT_PACKETS, CCSDS_TM_CONTENT_VCA_SDU });

/// The kind of First Header Pointer of a TM frame (132.0 §4.1.2.7.2).
///
/// A `uint8_t` argument or field is one of the enumerators below; the type itself is not a
/// field type of the header (OI-57 convention 2; CABI-010).
///
/// cbindgen:prefix-with-name=false
/// cbindgen:rename-all=None
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    non_camel_case_types,
    reason = "the variants are the C constants (OI-57 convention 2)"
)]
pub enum ccsds_tm_pointer {
    /// Pointer, in a view: Synchronization Flag `1`, where the First Header Pointer is not defined
    /// and is given raw (132.0 §4.1.2.7.6.2; TM-007). Not valid in [`ccsds_tm_fields_t`].
    CCSDS_TM_POINTER_NONE = 0,
    /// Pointer: a packet starts at `packet_offset` in the data field (132.0 §4.1.2.7.6.3; TM-008).
    CCSDS_TM_POINTER_STARTS_AT = 1,
    /// Pointer: no packet starts in the data field, FHP `0x7FF` (132.0 §4.1.2.7.6.4; TM-008).
    CCSDS_TM_POINTER_NO_PACKET_START = 2,
    /// Pointer: Only Idle Data, FHP `0x7FE` (132.0 §4.1.2.7.6.5; TM-008, TM-010).
    CCSDS_TM_POINTER_ONLY_IDLE_DATA = 3,
}
mirror!(pub ccsds_tm_pointer: u8 { CCSDS_TM_POINTER_NONE, CCSDS_TM_POINTER_STARTS_AT, CCSDS_TM_POINTER_NO_PACKET_START, CCSDS_TM_POINTER_ONLY_IDLE_DATA });

/// Anomaly bit: Packet Order Flag `1` with the Synchronization Flag `0` (bit 0 of `TmAnomaly`;
/// 132.0 §4.1.2.7.4; TM-007, API-032).
pub const CCSDS_TM_ANOMALY_PACKET_ORDER_FLAG_SET: u32 = 1 << 0;
/// Anomaly bit: Segment Length Identifier other than `11` with the Synchronization Flag `0`
/// (bit 1; 132.0 §4.1.2.7.5.2; TM-007, API-032).
pub const CCSDS_TM_ANOMALY_SEGMENT_LENGTH_ID_NOT_11: u32 = 1 << 1;
/// Anomaly bit: an Only Idle Data frame (FHP `0x7FE`) on a virtual channel that uses SDLS
/// (bit 2; 132.0 §6.4.6.2; TM-010, OI-54). Set only by the decoders that take the VC array.
pub const CCSDS_TM_ANOMALY_ONLY_IDLE_DATA_ON_SDLS_VC: u32 = 1 << 2;

/// Managed parameters of a physical channel (132.0 §5.1 Table 5-1; TM-001, API-041). The
/// configuration `ccsds_tm_peek_length` takes (M2 plan D14).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_tm_config_t {
    /// 1 if every frame ends with a Frame Error Control Field, else 0 (132.0 §4.1.6.1.2).
    pub fecf: u8,
    /// Transfer Frame Length in octets: at least the Primary Header, one data octet, and the
    /// FECF (132.0 §4.1.1.2; CMN-041).
    pub frame_len: usize,
}

/// Managed parameters of a master channel (132.0 §5.2 Table 5-2; TM-011, API-040).
///
/// Its virtual channels are passed beside it, as an array of [`ccsds_tm_vc_config_t`] and its
/// count (M2 plan D14).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_tm_mc_config_t {
    /// Spacecraft Identifier, 0 to 1023 (132.0 §4.1.2.2.3).
    pub scid: u16,
    /// `MC_FSH` length in octets, `CCSDS_TM_FSH_MIN_LEN` to `CCSDS_TM_FSH_MAX_LEN`, or 0 for none
    /// (132.0 §4.1.3.2.3, Table 5-2).
    pub fsh_len: u8,
    /// 1 for an `MC_OCF`, else 0 (132.0 §4.1.5.2, Table 5-2).
    pub ocf: u8,
    /// The physical channel.
    pub pc: ccsds_tm_config_t,
}

/// Managed parameters of a virtual channel (132.0 §5.3 Table 5-3, §6.6 Table 6-1; API-070).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_tm_vc_config_t {
    /// Virtual Channel Identifier, 0 to 7 (132.0 §4.1.2.3).
    pub vcid: u8,
    /// Data Field Content, `CCSDS_TM_CONTENT_*` (132.0 §4.1.4.4, Table 5-3).
    pub content: u8,
    /// `VC_FSH` length in octets, `CCSDS_TM_FSH_MIN_LEN` to `CCSDS_TM_FSH_MAX_LEN`, or 0 for none
    /// (Table 5-3).
    pub fsh_len: u8,
    /// 1 for a `VC_OCF`, else 0 (Table 5-3).
    pub ocf: u8,
    /// Security Header length in octets, at most 64; 0 without SDLS (Table 6-1; API-070).
    pub security_header_len: u8,
    /// Security Trailer length in octets; 0 without SDLS (Table 6-1; API-070).
    pub security_trailer_len: u16,
}

/// The Primary Header fields a sender chooses (132.0 §4.1.2; TM-009). The SCID, the OCF Flag,
/// and the Secondary Header Flag come from the configuration (API-021).
///
/// With `sync_flag` 0 the data field status is `pointer` (and `packet_offset` for
/// `CCSDS_TM_POINTER_STARTS_AT`); with `sync_flag` 1 it is `packet_order_flag`,
/// `segment_length_id`, and `first_header_pointer`, raw. The members of the other value of the
/// flag are ignored.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_tm_fields_t {
    /// Virtual Channel Identifier, which must be configured (132.0 §4.1.2.3).
    pub vcid: u8,
    /// Master Channel Frame Count (132.0 §4.1.2.5).
    pub mc_frame_count: u8,
    /// Virtual Channel Frame Count (132.0 §4.1.2.6).
    pub vc_frame_count: u8,
    /// Synchronization Flag, 0 or 1; it must match the VC's Data Field Content (132.0
    /// §4.1.2.7.3).
    pub sync_flag: u8,
    /// With `sync_flag` 0: `CCSDS_TM_POINTER_STARTS_AT`, `_NO_PACKET_START`, or
    /// `_ONLY_IDLE_DATA` (132.0 §4.1.2.7.6).
    pub pointer: u8,
    /// With `sync_flag` 1: Packet Order Flag, 0 or 1 (132.0 §4.1.2.7.4).
    pub packet_order_flag: u8,
    /// With `sync_flag` 1: Segment Length Identifier, 0 to 3 (132.0 §4.1.2.7.5).
    pub segment_length_id: u8,
    /// With `CCSDS_TM_POINTER_STARTS_AT`: the offset of the first packet header in the data
    /// field, inside it and at most `0x7FD` (132.0 §4.1.2.7.6.3).
    pub packet_offset: u16,
    /// With `sync_flag` 1: First Header Pointer, 0 to `0x7FF`, raw (132.0 §4.1.2.7.6.2).
    pub first_header_pointer: u16,
}

/// The variable fields of a frame for [`ccsds_tm_encode`], as `(pointer, length)` buffers
/// (132.0 §4.1, §6.3; TM-009, API-072, CABI-011; maintainer decision on #94).
///
/// Each buffer has exactly the length the configuration gives its field, and may be `NULL`
/// with length 0. The struct is read once per call and no pointer is kept (API-060).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ccsds_tm_content_t {
    /// The Secondary Header Data Field, after the Identification Field the library writes;
    /// empty without a Secondary Header (132.0 §4.1.3.3).
    pub fsh_data: *const u8,
    /// Length of `fsh_data`.
    pub fsh_data_len: usize,
    /// The Security Header, as a security hook filled it; empty without SDLS (132.0 §6.3.4).
    pub security_header: *const u8,
    /// Length of `security_header`.
    pub security_header_len: usize,
    /// The Transfer Frame Data Field, filling it exactly (132.0 §4.1.4.2).
    pub data: *const u8,
    /// Length of `data`.
    pub data_len: usize,
    /// The Security Trailer; empty without SDLS (132.0 §6.3.6).
    pub security_trailer: *const u8,
    /// Length of `security_trailer`.
    pub security_trailer_len: usize,
    /// The Operational Control Field: `CCSDS_OCF_LEN` octets when the frame carries one, else
    /// empty (132.0 §4.1.5).
    pub ocf: *const u8,
    /// Length of `ocf`: `CCSDS_OCF_LEN` or 0.
    pub ocf_len: usize,
}

impl Default for ccsds_tm_content_t {
    /// Every buffer empty and `NULL`.
    fn default() -> Self {
        Self {
            fsh_data: core::ptr::null(),
            fsh_data_len: 0,
            security_header: core::ptr::null(),
            security_header_len: 0,
            data: core::ptr::null(),
            data_len: 0,
            security_trailer: core::ptr::null(),
            security_trailer_len: 0,
            ocf: core::ptr::null(),
            ocf_len: 0,
        }
    }
}

impl ccsds_tm_content_t {
    /// The five buffers, which an output buffer must not overlap (CABI-022).
    const fn buffers(&self) -> [(*const u8, usize); 5] {
        [
            (self.fsh_data, self.fsh_data_len),
            (self.security_header, self.security_header_len),
            (self.data, self.data_len),
            (self.security_trailer, self.security_trailer_len),
            (self.ocf, self.ocf_len),
        ]
    }
}

/// A TM Transfer Frame Primary Header as plain values (132.0 §4.1.2; TM-002, API-014).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_tm_header_t {
    /// Spacecraft Identifier (132.0 §4.1.2.2.3).
    pub scid: u16,
    /// Virtual Channel Identifier (132.0 §4.1.2.3).
    pub vcid: u8,
    /// Operational Control Field Flag (132.0 §4.1.2.4).
    pub ocf_flag: bool,
    /// Master Channel Frame Count (132.0 §4.1.2.5).
    pub mc_frame_count: u8,
    /// Virtual Channel Frame Count (132.0 §4.1.2.6).
    pub vc_frame_count: u8,
    /// Transfer Frame Secondary Header Flag (132.0 §4.1.2.7.2).
    pub fsh_flag: bool,
    /// Synchronization Flag (132.0 §4.1.2.7.3).
    pub sync_flag: bool,
    /// Packet Order Flag, raw (132.0 §4.1.2.7.4).
    pub packet_order_flag: bool,
    /// Segment Length Identifier, raw (132.0 §4.1.2.7.5).
    pub segment_length_id: u8,
    /// First Header Pointer, raw (132.0 §4.1.2.7.6).
    pub first_header_pointer: u16,
}

/// Where each field of a frame lies (132.0 §4.1, §6.3; CMN-040, API-072, CABI-012).
///
/// Offsets and lengths are in octets from the start of the frame. An absent field has length 0
/// at the offset where it would start.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_tm_layout_t {
    /// Transfer Frame Length: the octets the frame takes (132.0 §4.1.1.2; API-012).
    pub frame_len: usize,
    /// The range of the Secondary Header Data Field, after the Identification Field; length 0
    /// without a Secondary Header (§4.1.3.3).
    pub fsh_data: ccsds_range_t,
    /// The range of the Security Header; length 0 without SDLS (§6.3.4).
    pub security_header: ccsds_range_t,
    /// The range of the Transfer Frame Data Field; length never 0 (§4.1.4).
    pub data: ccsds_range_t,
    /// The range of the Security Trailer; length 0 without SDLS (§6.3.6).
    pub security_trailer: ccsds_range_t,
    /// The range of the Operational Control Field; its length is `CCSDS_OCF_LEN` or 0 (§4.1.5).
    pub ocf: ccsds_range_t,
    /// The range of the Frame Error Control Field; its length is 2 or 0 (§4.1.6).
    pub fecf: ccsds_range_t,
}

/// A decoded TM Transfer Frame: its fields and where they lie in the input (132.0 §4.1, §6.3;
/// TM-001…TM-008, API-010, CABI-012). The OCF is classified with `ccsds_ocf_classify` on its
/// octets (CMN-010).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_tm_frame_t {
    /// The Primary Header (132.0 §4.1.2; API-014).
    pub header: ccsds_tm_header_t,
    /// The First Header Pointer classified, `CCSDS_TM_POINTER_*`: `CCSDS_TM_POINTER_NONE` with
    /// the Synchronization Flag `1` (132.0 §4.1.2.7.6; TM-008).
    pub pointer: u8,
    /// With `CCSDS_TM_POINTER_STARTS_AT`, the offset of the first packet header in the data
    /// field; else 0.
    pub packet_offset: u16,
    /// Total Secondary Header length from its Identification Field; 0 without one (132.0
    /// §4.1.3.2.3; TM-003).
    pub fsh_len: u8,
    /// Whether the frame has an FECF (132.0 §4.1.6; TM-005).
    pub has_fecf: bool,
    /// The FECF, when `has_fecf`.
    pub fecf: u16,
    /// Lenient-mode anomaly flags, `CCSDS_TM_ANOMALY_*`; 0 in strict mode (TM-007, API-032).
    pub anomalies: u32,
    /// Where each field lies in the input.
    pub layout: ccsds_tm_layout_t,
}

/// The physical channel of a C struct (132.0 §5.1).
fn physical(c: &ccsds_tm_config_t) -> Result<TmPhysicalChannelConfig> {
    TmPhysicalChannelConfig::new(c.frame_len, abi::flag(c.fecf)?)
}

/// A Secondary Header length of a C struct: 0 for none (Tables 5-2, 5-3; RS-020).
fn fsh_len(octets: u8) -> Result<Option<FshLen>> {
    match octets {
        0 => Ok(None),
        n => FshLen::try_from(n).map(Some),
    }
}

/// The virtual channel of a C struct, each parameter parsed into its type (Table 5-3,
/// Table 6-1; RS-020).
fn virtual_channel(v: ccsds_tm_vc_config_t) -> Result<TmVirtualChannelConfig> {
    let vcid = VcId::try_from(v.vcid)?;
    let content = match parse::<ccsds_tm_content>(v.content)? {
        ccsds_tm_content::CCSDS_TM_CONTENT_PACKETS => DataFieldContent::Packets,
        ccsds_tm_content::CCSDS_TM_CONTENT_VCA_SDU => DataFieldContent::VcaSdu,
    };
    let mut vc = TmVirtualChannelConfig::new(vcid, content);
    if let Some(len) = fsh_len(v.fsh_len)? {
        vc = vc.with_fsh(len);
    }
    if abi::flag(v.ocf)? {
        vc = vc.with_ocf();
    }
    let security = SecurityLayout::new(
        usize::from(v.security_header_len),
        usize::from(v.security_trailer_len),
    )?;
    Ok(vc.with_security(security))
}

/// The master channel of C structs: its parameters, then each virtual channel in array order
/// (Tables 5-1 to 5-3; TM-011, API-040).
fn master_channel(
    mc: &ccsds_tm_mc_config_t,
    vcs: &Configs<'_, ccsds_tm_vc_config_t>,
) -> Result<TmMasterChannelConfig> {
    let pc = physical(&mc.pc)?;
    let scid = SpacecraftId::try_from(mc.scid)?;
    let fsh = fsh_len(mc.fsh_len)?;
    let mut config = TmMasterChannelConfig::new(pc, scid, fsh, abi::flag(mc.ocf)?);
    for i in 0..vcs.len() {
        config = config.with_vc(virtual_channel(vcs.get(i)?)?)?;
    }
    Ok(config)
}

/// Builds a master channel directly into `dst` (CABI-022, CABI-040, VER-011).
///
/// # Safety
/// As for `abi::read` and `abi::configs`; `dst` is valid for writes of one `TmMasterChannelConfig`.
#[expect(
    unsafe_code,
    reason = "checked access to caller memory and in-place table init (CABI-022, CABI-040)"
)]
#[inline(never)]
unsafe fn build_table_into(
    mc: *const ccsds_tm_mc_config_t,
    vcs: *const ccsds_tm_vc_config_t,
    vc_count: usize,
    dst: *mut TmMasterChannelConfig,
) -> Result<()> {
    // SAFETY: forwarded from the caller; `abi::read` checks NULL and alignment.
    let mc = unsafe { abi::read(mc) }?;
    // SAFETY: forwarded from the caller; `abi::configs` checks NULL, alignment, and range.
    let vcs = unsafe { abi::configs(vcs, vc_count) }?;
    let config = master_channel(&mc, &vcs)?;
    // SAFETY: `dst` is valid for writes of one `TmMasterChannelConfig` by the caller's contract.
    unsafe { dst.write(config) };
    Ok(())
}

/// The sender's fields of a C struct, and a packet offset that no [`PacketOffset`] holds.
///
/// Such an offset (above `0x7FD`) has no [`PacketPointer`]. Before RS-020 gave the offset its
/// type, it reached the writer, which rejected it; [`Fields::checked`] returns the error the
/// writer returned, where the writer returned it, so the C ABI behaves as before (CABI-020,
/// TM-009).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Fields {
    /// The fields; with an offset beyond, the pointer stands in as `NoPacketStart`.
    fields: TmFrameFields,
    /// The packet offset no `PacketOffset` holds, if the C struct gave one.
    offset_beyond: Option<u16>,
}

impl Fields {
    /// The fields for the writers, or for an offset beyond, the error of the writer's checks of
    /// `fields` on `mc`, in their order: the VC, the Synchronization Flag, then the offset
    /// (132.0 §4.1.2.7.6.3; TM-009).
    fn checked(&self, mc: &TmMasterChannelConfig) -> Result<&TmFrameFields> {
        let Some(n) = self.offset_beyond else {
            return Ok(&self.fields);
        };
        let vcid = self.fields.vcid;
        Err(match (mc.vc(vcid), mc.frame_layout(vcid)) {
            (Some(vc), Some(_)) if vc.content().sync_flag() => Error::new(ErrorKind::InvalidField)
                .with_field(metal_ccsds::tm::field::SYNC_FLAG)
                .with_detail(ErrorDetail::Expected {
                    expected: u64::from(vc.content().sync_flag()),
                    found: u64::from(false),
                }),
            (Some(_), Some(layout)) => {
                let limit = layout
                    .data()
                    .len()
                    .min(usize::from(FirstHeaderPointer::ONLY_IDLE_DATA.get()))
                    .saturating_sub(1);
                Error::out_of_range(
                    metal_ccsds::tm::field::FIRST_HEADER_POINTER,
                    u64::try_from(limit).unwrap_or(u64::MAX),
                    u64::from(n),
                )
            }
            _ => Error::new(ErrorKind::UnknownChannel).with_field(metal_ccsds::tm::field::VC_ID),
        })
    }
}

/// The sender's fields of a C struct, each parsed into its type (132.0 §4.1.2; RS-020).
fn fields(f: ccsds_tm_fields_t) -> Result<Fields> {
    let mut offset_beyond = None;
    let vcid = VcId::try_from(f.vcid)?;
    let status = if abi::flag(f.sync_flag)? {
        DataFieldStatus::VcaSdu {
            packet_order_flag: abi::flag(f.packet_order_flag)?,
            segment_length_id: SegmentLengthId::try_from(f.segment_length_id)?,
            first_header_pointer: FirstHeaderPointer::try_from(f.first_header_pointer)?,
        }
    } else {
        DataFieldStatus::Packets(match parse::<ccsds_tm_pointer>(f.pointer)? {
            ccsds_tm_pointer::CCSDS_TM_POINTER_STARTS_AT => {
                if let Ok(offset) = PacketOffset::try_from(f.packet_offset) {
                    PacketPointer::StartsAt(offset)
                } else {
                    offset_beyond = Some(f.packet_offset);
                    PacketPointer::NoPacketStart
                }
            }
            ccsds_tm_pointer::CCSDS_TM_POINTER_NO_PACKET_START => PacketPointer::NoPacketStart,
            ccsds_tm_pointer::CCSDS_TM_POINTER_ONLY_IDLE_DATA => PacketPointer::OnlyIdleData,
            ccsds_tm_pointer::CCSDS_TM_POINTER_NONE => return Err(invalid_argument()),
        })
    };
    Ok(Fields {
        fields: TmFrameFields::new(
            vcid,
            McFrameCount::new(f.mc_frame_count),
            VcFrameCount::new(f.vc_frame_count),
            status,
        ),
        offset_beyond,
    })
}

/// `InvalidField` (no field) unless a buffer the call does not take is empty (CABI-022).
const fn empty(len: usize) -> Result<()> {
    if len == 0 {
        Ok(())
    } else {
        Err(invalid_argument())
    }
}

/// An optional OCF buffer: 0 octets for none, `CCSDS_OCF_LEN` for one (CABI-011, CABI-022).
fn ocf(octets: &[u8]) -> Result<Option<Ocf>> {
    if octets.is_empty() {
        return Ok(None);
    }
    <[u8; OCF_LEN]>::try_from(octets)
        .map(|o| Some(Ocf::decode(o)))
        .map_err(|_| invalid_argument())
}

/// The C form of a Primary Header.
const fn header(h: &TmPrimaryHeader) -> ccsds_tm_header_t {
    ccsds_tm_header_t {
        scid: h.scid.get(),
        vcid: h.vcid.get(),
        ocf_flag: h.ocf_flag,
        mc_frame_count: h.mc_frame_count.get(),
        vc_frame_count: h.vc_frame_count.get(),
        fsh_flag: h.fsh_flag,
        sync_flag: h.sync_flag,
        packet_order_flag: h.packet_order_flag,
        segment_length_id: h.segment_length_id.get(),
        first_header_pointer: h.first_header_pointer.get(),
    }
}

/// The C form of a frame layout; the Secondary Header Data Field follows its Identification
/// Field (132.0 §4.1.3; CMN-040).
///
/// # Errors
/// `InternalError` if the offset after the Identification Field of a non-empty Secondary Header
/// overflows `usize`, which a layout rules out. Without a Secondary Header the Data Field range is empty.
fn layout(l: &FrameLayout) -> Result<ccsds_tm_layout_t> {
    let fsh = l.secondary();
    let fsh_data = if fsh.is_empty() {
        fsh.end..fsh.end
    } else {
        fsh.start
            .checked_add(1)
            .ok_or(Error::new(ErrorKind::InternalError).with_field(field::SECONDARY_HEADER))?
            ..fsh.end
    };
    let fsh_data = ccsds_range_t::from(&fsh_data);
    let security_header = ccsds_range_t::from(&l.security_header());
    let data = ccsds_range_t::from(&l.data());
    let security_trailer = ccsds_range_t::from(&l.security_trailer());
    let ocf = ccsds_range_t::from(&l.ocf());
    let fecf = ccsds_range_t::from(&l.fecf());
    Ok(ccsds_tm_layout_t {
        frame_len: l.frame_len(),
        fsh_data,
        security_header,
        data,
        security_trailer,
        ocf,
        fecf,
    })
}

/// The C view of a decoded frame.
///
/// # Errors
/// `InternalError` from [`layout`].
pub(crate) fn view<'a>(
    f: impl Into<UncheckedTmFrame<'a>>,
    anomalies: AnomalySet<TmAnomaly>,
) -> Result<ccsds_tm_frame_t> {
    let f = f.into();
    let (pointer, packet_offset) = match f.data_field_status() {
        DataFieldStatus::Packets(PacketPointer::StartsAt(n)) => {
            (CCSDS_TM_POINTER_STARTS_AT, n.get())
        }
        DataFieldStatus::Packets(PacketPointer::NoPacketStart) => {
            (CCSDS_TM_POINTER_NO_PACKET_START, 0)
        }
        DataFieldStatus::Packets(PacketPointer::OnlyIdleData) => {
            (CCSDS_TM_POINTER_ONLY_IDLE_DATA, 0)
        }
        DataFieldStatus::VcaSdu { .. } => (CCSDS_TM_POINTER_NONE, 0),
    };
    Ok(ccsds_tm_frame_t {
        header: header(&f.header()),
        pointer,
        packet_offset,
        fsh_len: f.fsh_len().map_or(0, FshLen::get),
        has_fecf: f.fecf().is_some(),
        fecf: f.fecf().unwrap_or(0),
        anomalies: anomalies.bits(),
        layout: layout(f.layout())?,
    })
}

/// Checks a physical channel configuration (132.0 §5.1 Table 5-1; TM-001, API-040, CMN-041).
///
/// # Errors
/// `CCSDS_ERR_INVALID_CONFIG` (`frame_len`) for a frame too short for the Primary Header, one
/// data octet, and the FECF, with that minimum, or longer than 4 095 octets, with that maximum
/// (TM-001, OI-51); CABI-022 violations.
///
/// # Safety
/// `pc` is valid for a read; `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_tm_config_check(
    pc: *const ccsds_tm_config_t,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `pc` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let pc = unsafe { abi::read(pc) }?;
        physical(&pc).map(drop)
    })
}

/// Validates a TM master channel table and initializes `storage` (132.0 §5; TM-011, VER-011).
///
/// Checks Tables 5-1 to 5-3 and §6.6 Table 6-1 (API-040, API-070, CMN-041, CABI-031, CABI-032).
///
/// # Errors
/// The errors of [`ccsds_tm_config_check`]; `CCSDS_ERR_OUT_OF_RANGE` (`spacecraft_id`, `vc_id`,
/// `fsh_len`); `CCSDS_ERR_INVALID_CONFIG` (`security_header_len`) for a Security Header above 64
/// octets, and (`fsh_len`, `ocf_flag`, `frame_data_field`, `vc_id`) for a Secondary Header or an
/// OCF on both the master and the virtual channel, a frame with no data octet left, or a VCID
/// configured twice (132.0 §4.1.3.1.4, §4.1.5.2); CABI-022 violations, including `NULL` or
/// misaligned `storage`.
///
/// # Safety
/// `storage` is valid for writes of one `ccsds_tm_table_t` and outlives its use; `mc` is valid
/// for a read; `vcs` is valid for reads of `vc_count` structs (or `NULL` with 0); `err` is
/// `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_tm_table_init(
    storage: *mut ccsds_tm_table_t,
    mc: *const ccsds_tm_mc_config_t,
    vcs: *const ccsds_tm_vc_config_t,
    vc_count: usize,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        let build = |dst: *mut TmMasterChannelConfig| {
            // SAFETY: `mc` and `vcs` are valid as `# Safety` states; `init_try` provides aligned,
            // writable `dst`.
            unsafe { build_table_into(mc, vcs, vc_count, dst) }
        };
        // SAFETY: `storage` is valid for writes as `# Safety` states; `handle::init_try` checks
        // NULL and alignment.
        unsafe { handle::init_try(storage, build) }
    })
}

/// Releases a TM master channel table handle (CABI-032).
///
/// # Safety
/// `h` is a handle initialized by [`ccsds_tm_table_init`], zero-initialized storage, or `NULL`.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_tm_table_deinit(h: *mut ccsds_tm_table_t) {
    // SAFETY: forwarded to `handle::deinit`.
    unsafe { handle::deinit(h) }
}

/// The length of the frame that `prefix` begins: the configured frame length (132.0 §4.1.1.2;
/// API-013, M2 plan D14).
///
/// Any prefix will do; if it holds the first octet, its Transfer Frame Version Number is
/// checked as [`ccsds_tm_decode`] checks it.
///
/// # Errors
/// `CCSDS_ERR_UNSUPPORTED_VERSION` (`frame_version`) for a version other than `00` (TM-002);
/// the errors of [`ccsds_tm_config_check`]; CABI-022 violations.
///
/// # Safety
/// `prefix` is valid for `prefix_len` octets (or `NULL` with 0); `cfg` is valid for a read;
/// `out_len` is valid for one write; `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_tm_peek_length(
    prefix: *const u8,
    prefix_len: usize,
    cfg: *const ccsds_tm_config_t,
    out_len: *mut usize,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `cfg` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let cfg_val = unsafe { abi::read(cfg) }?;
        let pc = physical(&cfg_val)?;
        // SAFETY: `prefix` is valid for reads of `prefix_len` octets (or NULL with 0) as
        // `# Safety` states; `abi::bytes` checks NULL and range.
        let prefix_bytes = unsafe { abi::bytes(prefix, prefix_len) }?;
        // SAFETY: `out_len` is valid for one write as `# Safety` states; `abi::out_disjoint`
        // checks NULL, alignment, and overlap.
        let out_len = unsafe { abi::out_disjoint(out_len, &[(prefix, prefix_len)]) }?;
        out_len.set(TmFrame::peek_length(prefix_bytes, &pc)?);
        Ok(())
    })
}

/// Decodes the Primary Header that `prefix` begins (132.0 §4.1.2; TM-002, API-014).
///
/// The rest of the frame is not read: for example to find the SCID of a frame on a physical
/// channel that carries several master channels.
///
/// # Errors
/// `CCSDS_ERR_INCOMPLETE` (`needed` 6) for a prefix shorter than the header;
/// `CCSDS_ERR_UNSUPPORTED_VERSION` (`frame_version`) for a version other than `00` (TM-002);
/// CABI-022 violations.
///
/// # Safety
/// `prefix` is valid for `prefix_len` octets (or `NULL` with 0); `out` is valid for one write;
/// `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_tm_header_decode(
    prefix: *const u8,
    prefix_len: usize,
    out: *mut ccsds_tm_header_t,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `prefix` is valid for reads of `prefix_len` octets (or NULL with 0) as
        // `# Safety` states; `abi::bytes` checks NULL and range.
        let prefix_bytes = unsafe { abi::bytes(prefix, prefix_len) }?;
        // SAFETY: `out` is valid for one write as `# Safety` states; `abi::out_disjoint` checks
        // NULL, alignment, and overlap.
        let out = unsafe { abi::out_disjoint(out, &[(prefix, prefix_len)]) }?;
        out.set(header(&TmPrimaryHeader::decode(prefix_bytes)?));
        Ok(())
    })
}

/// Decodes one frame of a physical channel on which no virtual channel uses SDLS (132.0 §4.1;
/// TM-001…TM-008, API-010, API-012, API-030), as `TmFrame::decode` does.
///
/// The Secondary Header and the OCF are placed by the frame's own flags; whether they match a
/// configuration is checked by [`ccsds_tm_validate`] (TM-011).
///
/// # Errors
/// In this order: `CCSDS_ERR_LENGTH_MISMATCH` (`frame_len`) if `len` is not the frame length
/// (TM-001); `CCSDS_ERR_CRC_MISMATCH` for a wrong FECF (TM-005);
/// `CCSDS_ERR_UNSUPPORTED_VERSION` (`frame_version`, then `fsh_version`); `CCSDS_ERR_INVALID_FIELD`
/// (`fsh_len`) for a Secondary Header Length of 0 and `CCSDS_ERR_MALFORMED` (`fsh_len`) for one
/// past the frame (TM-003); `CCSDS_ERR_MALFORMED` (`frame_data_field`) if no data octet is left
/// (TM-006) and (`first_header_pointer`) for a pointer outside the data field (TM-008); in
/// strict mode `CCSDS_ERR_RESERVED_VALUE` (`packet_order_flag`) and `CCSDS_ERR_INVALID_FIELD`
/// (`segment_length_id`) with the Synchronization Flag `0` (TM-007); the errors of
/// [`ccsds_tm_config_check`]; `CCSDS_ERR_INTERNAL_ERROR` if the layout of a decoded frame does
/// not fit it, which a decoded frame rules out; CABI-022 violations.
///
/// # Safety
/// `bytes` is valid for `len` octets (or `NULL` with 0); `cfg` is valid for a read; `out` is
/// valid for one write; `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_tm_decode(
    bytes: *const u8,
    len: usize,
    cfg: *const ccsds_tm_config_t,
    mode: u32,
    out: *mut ccsds_tm_frame_t,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `cfg` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let cfg_val = unsafe { abi::read(cfg) }?;
        let pc = physical(&cfg_val)?;
        // SAFETY: `bytes` is valid for reads of `len` octets (or NULL with 0) as `# Safety`
        // states; `abi::bytes` checks NULL and range.
        let bytes_slice = unsafe { abi::bytes(bytes, len) }?;
        let mode = abi::mode(mode)?;
        // SAFETY: `out` is valid for one write as `# Safety` states; `abi::out_disjoint` checks
        // NULL, alignment, and overlap.
        let out = unsafe { abi::out_disjoint(out, &[(bytes, len)]) }?;
        let (frame, anomalies) = mode.dispatch(
            || TmFrame::decode(bytes_slice, &pc),
            || TmFrame::decode_lenient(bytes_slice, &pc),
        )?;
        out.set(view(frame, anomalies)?);
        Ok(())
    })
}

/// Decodes one frame with the security layout of its virtual channel in `table` (132.0 §4.1,
/// §6.3; TM-001…TM-008, API-012, API-070).
///
/// The frame length, FECF, and per-VC Security Header and Trailer lengths come from `table`, as
/// `TmFrame::decode_with` takes them from a `TmMasterChannelConfig`.
///
/// # Errors
/// `CCSDS_ERR_INVALID_HANDLE` for an invalid `table`; then as [`ccsds_tm_decode`], with, after
/// the version check, `CCSDS_ERR_UNKNOWN_CHANNEL` (`spacecraft_id`, with the configured and found
/// SCID, or `vc_id`) for a channel `table` does not configure; in strict mode,
/// `CCSDS_ERR_INVALID_FIELD` (`vc_id`) for an Only Idle Data frame on an SDLS VC (OI-54);
/// `CCSDS_ERR_INTERNAL_ERROR` as for [`ccsds_tm_decode`]; CABI-022 violations.
///
/// # Safety
/// `bytes` is valid for `len` octets (or `NULL` with 0); `table` is a handle from
/// [`ccsds_tm_table_init`] whose storage is still valid, or detectably invalid storage; `out` is
/// valid for one write; `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_tm_decode_with(
    bytes: *const u8,
    len: usize,
    table: *const ccsds_tm_table_t,
    mode: u32,
    out: *mut ccsds_tm_frame_t,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `table` is a valid or detectably invalid handle as `# Safety` states;
        // `handle::get_const` checks NULL, alignment, and tag.
        let h = unsafe { handle::get_const(table) }?;
        // SAFETY: `bytes` is valid for reads of `len` octets (or NULL with 0) as `# Safety`
        // states; `abi::bytes` checks NULL and range.
        let bytes_slice = unsafe { abi::bytes(bytes, len) }?;
        let mode = abi::mode(mode)?;
        // SAFETY: `out` is valid for one write as `# Safety` states; `abi::out_disjoint` checks
        // NULL, alignment, and overlap.
        let out = unsafe { abi::out_disjoint(out, &[(bytes, len), h.range()]) }?;
        h.read(|mc| {
            let (frame, anomalies) = mode.dispatch(
                || TmFrame::decode_with(bytes_slice, mc.pc(), mc),
                || TmFrame::decode_with_lenient(bytes_slice, mc.pc(), mc),
            )?;
            out.set(view(frame, anomalies)?);
            Ok(())
        })
    })
}

/// Decodes one frame as [`ccsds_tm_decode`] does, but without checking the FECF: for
/// diagnostics of frames that failed it (TM-005), as `TmFrame::decode_unchecked` does with
/// `NoSdls`.
///
/// # Errors
/// As [`ccsds_tm_decode`], except `CCSDS_ERR_CRC_MISMATCH`; `CCSDS_ERR_INTERNAL_ERROR` as there.
///
/// # Safety
/// As [`ccsds_tm_decode`].
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_tm_decode_unchecked(
    bytes: *const u8,
    len: usize,
    cfg: *const ccsds_tm_config_t,
    mode: u32,
    out: *mut ccsds_tm_frame_t,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `cfg` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let cfg_val = unsafe { abi::read(cfg) }?;
        let pc = physical(&cfg_val)?;
        // SAFETY: `bytes` is valid for reads of `len` octets (or NULL with 0) as `# Safety`
        // states; `abi::bytes` checks NULL and range.
        let bytes_slice = unsafe { abi::bytes(bytes, len) }?;
        let mode = abi::mode(mode)?;
        // SAFETY: `out` is valid for one write as `# Safety` states; `abi::out_disjoint` checks
        // NULL, alignment, and overlap.
        let out = unsafe { abi::out_disjoint(out, &[(bytes, len)]) }?;
        let (frame, anomalies) = mode.dispatch(
            || TmFrame::decode_unchecked(bytes_slice, &pc, &NoSdls),
            || TmFrame::decode_unchecked_lenient(bytes_slice, &pc, &NoSdls),
        )?;
        out.set(view(frame, anomalies)?);
        Ok(())
    })
}

/// Decodes one frame as [`ccsds_tm_decode_with`] does, but without checking the FECF (TM-005),
/// as `TmFrame::decode_unchecked` does with a `TmMasterChannelConfig`.
///
/// # Errors
/// As [`ccsds_tm_decode_with`], except `CCSDS_ERR_CRC_MISMATCH`; `CCSDS_ERR_INTERNAL_ERROR` as there.
///
/// # Safety
/// As [`ccsds_tm_decode_with`].
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_tm_decode_unchecked_with(
    bytes: *const u8,
    len: usize,
    table: *const ccsds_tm_table_t,
    mode: u32,
    out: *mut ccsds_tm_frame_t,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `table` is a valid or detectably invalid handle as `# Safety` states;
        // `handle::get_const` checks NULL, alignment, and tag.
        let h = unsafe { handle::get_const(table) }?;
        // SAFETY: `bytes` is valid for reads of `len` octets (or NULL with 0) as `# Safety`
        // states; `abi::bytes` checks NULL and range.
        let bytes_slice = unsafe { abi::bytes(bytes, len) }?;
        let mode = abi::mode(mode)?;
        // SAFETY: `out` is valid for one write as `# Safety` states; `abi::out_disjoint` checks
        // NULL, alignment, and overlap.
        let out = unsafe { abi::out_disjoint(out, &[(bytes, len), h.range()]) }?;
        h.read(|mc| {
            let (frame, anomalies) = mode.dispatch(
                || TmFrame::decode_unchecked(bytes_slice, mc.pc(), mc),
                || TmFrame::decode_unchecked_lenient(bytes_slice, mc.pc(), mc),
            )?;
            out.set(view(frame, anomalies)?);
            Ok(())
        })
    })
}

/// Checks a frame against the managed parameters of a master channel (132.0 §5 Tables 5-1 to
/// 5-3, §6.6 Table 6-1; TM-011, API-070).
///
/// The frame is decoded as [`ccsds_tm_decode_with`] decodes it, with the security layout of its
/// virtual channel from `mc`, and checked as `TmFrame::check` checks it. A call that takes a
/// master channel always uses its layouts (c-abi.md §11). `*anomalies` receives the
/// `CCSDS_TM_ANOMALY_*` flags of the frame that passed, `0` in strict mode (API-032).
///
/// # Errors
/// The errors of [`ccsds_tm_decode_with`]; `CCSDS_ERR_INVALID_FIELD` (`vc_id`) for an Only Idle
/// Data frame on an SDLS VC (OI-54); then, in this order, each with the configured and the found
/// value: `CCSDS_ERR_INVALID_FIELD` (`ocf_flag`, `fsh_flag`, `sync_flag`) for a flag that
/// disagrees with the configuration, and `CCSDS_ERR_LENGTH_MISMATCH` (`fsh_len`) for another
/// Secondary Header length.
///
/// # Safety
/// As [`ccsds_tm_decode_with`], with `anomalies` valid for one write instead of `out`.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_tm_validate(
    bytes: *const u8,
    len: usize,
    table: *const ccsds_tm_table_t,
    mode: u32,
    anomalies: *mut u32,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `table` is a valid or detectably invalid handle as `# Safety` states;
        // `handle::get_const` checks NULL, alignment, and tag.
        let h = unsafe { handle::get_const(table) }?;
        // SAFETY: `bytes` is valid for reads of `len` octets (or NULL with 0) as `# Safety`
        // states; `abi::bytes` checks NULL and range.
        let bytes_slice = unsafe { abi::bytes(bytes, len) }?;
        // SAFETY: `anomalies` is valid for one write as `# Safety` states; `abi::out_disjoint`
        // checks NULL, alignment, and overlap.
        let anomalies = unsafe { abi::out_disjoint(anomalies, &[(bytes, len), h.range()]) }?;
        let mode = abi::mode(mode)?;
        h.read(|mc| {
            let (_, found) = mode.dispatch(
                || {
                    TmFrame::decode_with(bytes_slice, mc.pc(), mc)
                        .and_then(|f| f.check(mc).map_err(Error::from))
                },
                || {
                    TmFrame::decode_with_lenient(bytes_slice, mc.pc(), mc)
                        .and_then(|l| l.try_map(|f| f.check(mc).map_err(Error::from)))
                },
            )?;
            anomalies.set(found.bits());
            Ok(())
        })
    })
}

/// Encodes one frame of `fields->vcid` into the start of `out` in one call (132.0 §4.1, §6.3;
/// TM-009, API-020…022, API-072), as `ccsds_tm::encode` does.
///
/// `content` gives the variable fields, each exactly the length the configuration gives it
/// ([`ccsds_tm_content_t`]). The library writes the Identification Field, the OCF Flag, and the
/// FECF (API-021).
///
/// # Errors
/// On error `out` is unchanged (API-022). The errors of [`ccsds_tm_table_init`]; then
/// `CCSDS_ERR_UNKNOWN_CHANNEL` (`vc_id`); `CCSDS_ERR_INVALID_FIELD` (`sync_flag`) for a status
/// that does not match the VC's content; `CCSDS_ERR_OUT_OF_RANGE` (`first_header_pointer`) for
/// a packet offset outside the data field or above `0x7FD`; `CCSDS_ERR_LENGTH_MISMATCH`
/// (`fsh_len`, `security_header_len`, `frame_data_field`, `security_trailer_len`) for a field
/// of another length than the configured one; `CCSDS_ERR_INVALID_FIELD` (`ocf_flag`) for an OCF
/// given where none is configured or missing where one is; `CCSDS_ERR_BUFFER_TOO_SMALL`
/// (`needed` = frame length); `CCSDS_ERR_OUT_OF_RANGE` (`vc_id`, `segment_length_id`,
/// `first_header_pointer`) for a value of `fields` outside its field; CABI-022 violations,
/// including an `ocf_len` other than 0 or `CCSDS_OCF_LEN` and `out` overlapping a buffer of
/// `content`.
///
/// # Safety
/// `mc` and `vcs` as for [`ccsds_tm_table_init`]; `fields` and `content` are valid for a
/// read; each buffer of `content` is valid for its length (or `NULL` with 0); `out` is valid
/// for `cap` octets; `out_len` is valid for one write; `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_tm_encode(
    table: *const ccsds_tm_table_t,
    fields: *const ccsds_tm_fields_t,
    content: *const ccsds_tm_content_t,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `table` is a valid or detectably invalid handle as `# Safety` states;
        // `handle::get_const` checks NULL, alignment, and tag.
        let h = unsafe { handle::get_const(table) }?;
        // SAFETY: `fields` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let fields_val = unsafe { abi::read(fields) }?;
        let fields = self::fields(fields_val)?;
        // SAFETY: `content` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let c = unsafe { abi::read(content) }?;
        // SAFETY: `c.fsh_data` is valid for `c.fsh_data_len` octets (or NULL with 0).
        let secondary_header_data = unsafe { abi::bytes(c.fsh_data, c.fsh_data_len) }?;
        // SAFETY: `c.security_header` is valid for `c.security_header_len` octets (or NULL with 0).
        let security_header = unsafe { abi::bytes(c.security_header, c.security_header_len) }?;
        // SAFETY: `c.data` is valid for `c.data_len` octets (or NULL with 0).
        let data = unsafe { abi::bytes(c.data, c.data_len) }?;
        // SAFETY: `c.security_trailer` is valid for `c.security_trailer_len` octets (or NULL with 0).
        let security_trailer = unsafe { abi::bytes(c.security_trailer, c.security_trailer_len) }?;
        // SAFETY: `c.ocf` is valid for `c.ocf_len` octets (or NULL with 0).
        let ocf_bytes = unsafe { abi::bytes(c.ocf, c.ocf_len) }?;
        let content = TmFrameContent {
            secondary_header_data,
            security_header,
            data,
            security_trailer,
            ocf: self::ocf(ocf_bytes)?,
        };
        let [fsh, sh, data_buf, st, oc] = c.buffers();
        // SAFETY: `out` is valid for writes of `cap` octets as `# Safety` states;
        // `abi::bytes_uninit` checks NULL, range, and overlap.
        let mut out_buf =
            unsafe { abi::bytes_uninit(out, cap, &[fsh, sh, data_buf, st, oc, h.range()]) }?;
        // SAFETY: `out_len` is valid for one write as `# Safety` states; `abi::out_disjoint`
        // checks NULL, alignment, and overlap.
        let out_len = unsafe {
            abi::out_disjoint(
                out_len,
                &[
                    fsh,
                    sh,
                    data_buf,
                    st,
                    oc,
                    h.range(),
                    (out.cast_const(), cap),
                ],
            )
        }?;
        h.read(|mc| {
            out_len.set(encode(mc, fields.checked(mc)?, &content, &mut out_buf)?);
            Ok(())
        })
    })
}

/// Encodes an Only Idle Data frame on `vcid` in one call (132.0 §4.1.4.6; TM-010, CMN-020…022,
/// API-020).
///
/// The frame goes into the start of `out`, its data field filled with the next octets of the OID
/// generator `oid`, as `ccsds_tm::encode_oid` does with the Fibonacci form, and
/// `encode_oid_galois` with the Galois form, which gives the same octets.
///
/// The First Header Pointer is `0x7FE`. `content` gives the Secondary Header Data Field and the
/// OCF (132.0 §4.1.4.6.3 note 1); its other buffers must be empty, since the library fills the
/// data field and a VC that uses SDLS cannot carry an OID frame.
///
/// # Errors
/// On error neither `out` nor the generator is changed (GEN-042). The errors of
/// [`ccsds_tm_table_init`]; then `CCSDS_ERR_UNKNOWN_CHANNEL` (`vc_id`);
/// `CCSDS_ERR_INVALID_FIELD` (`sync_flag`) if the VC carries `VCA_SDUs` (132.0 §4.1.4.6.3),
/// then (`vc_id`) if the VC uses SDLS (132.0 §6.4.6.2; TM-010); `CCSDS_ERR_LENGTH_MISMATCH`
/// (`fsh_len`) for a Secondary Header Data Field of another length than the configured one;
/// `CCSDS_ERR_INVALID_FIELD` (`ocf_flag`) for an OCF given where none is configured or missing
/// where one is; `CCSDS_ERR_BUFFER_TOO_SMALL` (`needed` = frame length);
/// `CCSDS_ERR_INVALID_HANDLE` for an invalid generator; CABI-022 violations, including a
/// non-empty `content->data`, `content->security_header`, or `content->security_trailer`, an
/// `ocf_len` other than 0 or `CCSDS_OCF_LEN`, and `out` overlapping a buffer of `content` or
/// the generator's storage.
///
/// # Safety
/// As [`ccsds_tm_encode`] without `fields`; `oid` is a handle from `ccsds_oid_generator_init`
/// whose storage is still valid, or detectably invalid storage.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_tm_encode_oid(
    table: *const ccsds_tm_table_t,
    vcid: u8,
    mc_frame_count: u8,
    vc_frame_count: u8,
    content: *const ccsds_tm_content_t,
    oid: *mut ccsds_oid_generator_t,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `table` is a valid or detectably invalid handle as `# Safety` states;
        // `handle::get_const` checks NULL, alignment, and tag.
        let th = unsafe { handle::get_const(table) }?;
        let fields = TmFrameFields::oid(
            VcId::try_from(vcid)?,
            McFrameCount::new(mc_frame_count),
            VcFrameCount::new(vc_frame_count),
        );
        // SAFETY: `content` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let c = unsafe { abi::read(content) }?;
        empty(c.data_len)?;
        empty(c.security_header_len)?;
        empty(c.security_trailer_len)?;
        // SAFETY: `c.fsh_data` is valid for `c.fsh_data_len` octets (or NULL with 0).
        let fsh_data = unsafe { abi::bytes(c.fsh_data, c.fsh_data_len) }?;
        // SAFETY: `c.ocf` is valid for `c.ocf_len` octets (or NULL with 0).
        let ocf_bytes = unsafe { abi::bytes(c.ocf, c.ocf_len) }?;
        let ocf = self::ocf(ocf_bytes)?;
        // SAFETY: `oid` is a valid or detectably invalid handle as `# Safety` states.
        let mut h = unsafe { generator(oid) }?;
        let [fsh, _, _, _, oc] = c.buffers();
        // SAFETY: `out` is valid for writes of `cap` octets as `# Safety` states;
        // `abi::bytes_uninit` checks NULL, range, and overlap.
        let mut out_buf =
            unsafe { abi::bytes_uninit(out, cap, &[fsh, oc, h.range(), th.range()]) }?;
        // SAFETY: `out_len` is valid for one write as `# Safety` states; `abi::out_disjoint`
        // checks NULL, alignment, and overlap.
        let out_len = unsafe {
            abi::out_disjoint(
                out_len,
                &[fsh, oc, h.range(), th.range(), (out.cast_const(), cap)],
            )
        }?;
        let mut state = h.load();
        let n = th.read(|mc| match &mut state {
            GeneratorState::Fibonacci(g) => encode_oid(mc, &fields, fsh_data, ocf, g, &mut out_buf),
            GeneratorState::Galois(g) => {
                encode_oid_galois(mc, &fields, fsh_data, ocf, g, &mut out_buf)
            }
        })?;
        h.store(state);
        out_len.set(n);
        Ok(())
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use metal_ccsds::core::Anomaly as _;
    use metal_ccsds::core::layout::LayoutSpec;
    use metal_ccsds::tm::TmAnomaly;

    #[test]
    fn layout_fsh_data_follows_the_identification_field() {
        // req: CMN-040, GEN-020
        let mut spec = LayoutSpec {
            frame_len: 20,
            primary_header_len: 6,
            secondary_len: 0,
            security: SecurityLayout::NONE,
            ocf: false,
            fecf: false,
        };
        let c = layout(&FrameLayout::compute(&spec).unwrap()).unwrap();
        assert_eq!((c.fsh_data.offset, c.fsh_data.len), (6, 0));
        spec.secondary_len = 4;
        let c = layout(&FrameLayout::compute(&spec).unwrap()).unwrap();
        assert_eq!((c.fsh_data.offset, c.fsh_data.len), (7, 3));
    }

    #[test]
    fn constants_are_the_crate_values() {
        // req: GEN-043, API-033, CABI-010, TM-008
        assert_eq!(
            CCSDS_TM_ANOMALY_PACKET_ORDER_FLAG_SET,
            1 << TmAnomaly::PacketOrderFlagSet.bit()
        );
        assert_eq!(
            CCSDS_TM_ANOMALY_SEGMENT_LENGTH_ID_NOT_11,
            1 << TmAnomaly::SegmentLengthIdNot11.bit()
        );
        assert_eq!(
            CCSDS_TM_ANOMALY_ONLY_IDLE_DATA_ON_SDLS_VC,
            1 << TmAnomaly::OnlyIdleDataOnSdlsVc.bit()
        );
        assert_eq!(
            usize::try_from(CCSDS_TM_PRIMARY_HEADER_LEN),
            Ok(metal_ccsds::tm::header::PRIMARY_HEADER_LEN)
        );
        assert_eq!(
            (CCSDS_TM_FSH_MIN_LEN, CCSDS_TM_FSH_MAX_LEN),
            (FshLen::MIN, FshLen::MAX)
        );
        assert_eq!(
            CCSDS_TM_FHP_NO_PACKET_START,
            FirstHeaderPointer::NO_PACKET_START.get()
        );
        assert_eq!(
            CCSDS_TM_FHP_ONLY_IDLE_DATA,
            FirstHeaderPointer::ONLY_IDLE_DATA.get()
        );
    }

    #[test]
    fn enumerations_take_only_their_constants() {
        // req: CABI-010, CABI-022, TM-009
        let f = ccsds_tm_fields_t {
            pointer: CCSDS_TM_POINTER_NONE,
            ..ccsds_tm_fields_t::default()
        };
        assert_eq!(fields(f), Err(invalid_argument()));
        let f = ccsds_tm_fields_t {
            sync_flag: 2,
            ..ccsds_tm_fields_t::default()
        };
        assert_eq!(fields(f), Err(invalid_argument()));
        let vc = ccsds_tm_vc_config_t {
            content: 2,
            ..ccsds_tm_vc_config_t::default()
        };
        assert_eq!(virtual_channel(vc), Err(invalid_argument()));
        assert_eq!(ocf(&[1, 2, 3]), Err(invalid_argument()));
        assert_eq!(ocf(&[]), Ok(None));
    }
}
