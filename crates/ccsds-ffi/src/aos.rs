//! C ABI of the AOS Transfer Frame codec `ccsds-aos` (CCSDS 732.0-B-5, and the wire format of
//! 732.0-B-4; M2 plan D4, D14; CABI-010…012, CABI-020…022).
//!
//! Calls: the Frame Header Error Control, [`ccsds_aos_fhec_encode`] and
//! [`ccsds_aos_fhec_decode`]; [`ccsds_aos_config_check`] and [`ccsds_aos_table_init`];
//! [`ccsds_aos_peek_length`] and [`ccsds_aos_header_decode`]; the frame decoder
//! [`ccsds_aos_decode`] and its channel check [`ccsds_aos_validate`]; the data unit decoders
//! [`ccsds_aos_mpdu_decode`] and [`ccsds_aos_bpdu_decode`]; the one-shot [`ccsds_aos_encode`], which takes the frame's variable
//! fields in an [`ccsds_aos_content_t`]; and the one-shot OID frame encoder on VCID 63,
//! [`ccsds_aos_encode_oid`], which takes an `ccsds_oid_generator_t`.
//!
//! **Channels.** A physical channel is an [`ccsds_aos_config_t`] (732.0 §5.2 Table 5-1, with
//! the edition; AOS-001), the configuration that `peek_length` and the header decoder take
//! (D14). A master channel is an [`ccsds_aos_mc_config_t`], which holds its physical channel
//! and its Spacecraft ID, with an array of [`ccsds_aos_vc_config_t`] and its count (Tables 5-2,
//! 5-3, 6-1; D14): the C form of a `VcTable` whose virtual channels all have that SCID, built
//! and checked on every call. The array is a C array of the struct
//! (`abi::configs`; c-abi.md §11). A physical channel that carries several
//! master channels is decoded by reading the SCID first with [`ccsds_aos_header_decode`]; the
//! Valid Spacecraft IDs of a call are those of its master channel's virtual channels, as for
//! `VcTable` (Table 5-1).
//!
//! **Security layouts** (API-070; c-abi.md §11). Every call that takes a master channel uses
//! the Security Header and Trailer lengths of its virtual channels. `ccsds-aos` has one frame
//! decoder, which needs the virtual channel's Data Field Content as well, so the decoder takes
//! the master channel and has no `_with` pair.
//!
//! **Encoders.** A frame is built in one call, with no state between calls (API-023, API-060):
//! [`ccsds_aos_encode`] and [`ccsds_aos_encode_oid`] take the frame's variable fields and write
//! the headers, the FHEC, and the FECF. The C ABI has no two-phase writer (OI-57).

use metal_ccsds::aos::bpdu::BPDU_HEADER_LEN;
use metal_ccsds::aos::fhec;
use metal_ccsds::aos::header::{FHEC_LEN, PRIMARY_HEADER_LEN};
use metal_ccsds::aos::mpdu::MPDU_HEADER_LEN;
use metal_ccsds::aos::{
    AosAnomaly, AosEdition, AosFrame, AosFrameContent, AosFrameFields, AosPhysicalChannelConfig,
    AosPrimaryHeader, AosVirtualChannelConfig, BitstreamPointer, Bpdu, DataFieldContent, DataUnit,
    FrameCountCycle, Mpdu, PacketOffset, PacketPointer, PduHeader, ValidBitCount, VcFrameCount,
    VcTable, encode, encode_oid, encode_oid_galois,
};
use metal_ccsds::core::Check;
use metal_ccsds::core::field;
use metal_ccsds::core::ids::{SpacecraftId, VcId};
use metal_ccsds::core::layout::{FrameLayout, OCF_LEN};
use metal_ccsds::core::ocf::Ocf;
use metal_ccsds::core::security::SecurityLayout;
use metal_ccsds::core::{AnomalySet, Error, ErrorKind, Result};

use crate::abi::{self, Configs, invalid_argument};
use crate::handle::{self, Storage};
use crate::mirror::{mirror, parse};
use crate::oid::{GeneratorState, ccsds_oid_generator_t, generator};
use crate::range::ccsds_range_t;

/// 64-bit words of caller storage for [`ccsds_aos_table_t`] (CABI-031, VER-011).
pub const CCSDS_AOS_TABLE_WORDS: usize = 89;

/// Pre-validated AOS master channel table in caller storage (732.0 §5; CABI-031, VER-011).
///
/// The caller declares an object of this type, initializes it once with [`ccsds_aos_table_init`],
/// and passes `const` pointers to it into [`ccsds_aos_decode`], [`ccsds_aos_validate`],
/// [`ccsds_aos_encode`], and [`ccsds_aos_encode_oid`] (CABI-032, OI-45). The words are the
/// library's.
#[repr(C)]
pub struct ccsds_aos_table_t {
    /// The slot of [`handle`]: the tag, then the validated master channel table.
    pub words: [u64; CCSDS_AOS_TABLE_WORDS],
}

impl Storage for ccsds_aos_table_t {
    type State = Master;
    const MAGIC: u32 = 0x414C_414F; // "ALAO"
}

/// Length of the AOS Transfer Frame Primary Header without the FHEC, in octets (732.0
/// §4.1.2.1).
pub const CCSDS_AOS_PRIMARY_HEADER_LEN: u32 = 6;
/// Length of the Frame Header Error Control, in octets (732.0 §4.1.2.6.1; AOS-013).
pub const CCSDS_AOS_FHEC_LEN: u32 = 2;
/// Length of the `M_PDU` and of the `B_PDU` Header, in octets: the zone of a data unit starts
/// this many octets into the data field (732.0 §4.1.4.2.1.3, §4.1.4.3.1.3).
pub const CCSDS_AOS_PDU_HEADER_LEN: u32 = 2;
/// VCID 63, the VCID of OID Transfer Frames (732.0 §4.1.4.1.5.1, Table 5-2 note 2; AOS-016).
pub const CCSDS_AOS_OID_VCID: u8 = 63;
/// The most virtual channels one master channel can configure: VCIDs 0 to 62 (732.0 Table 5-3
/// note 2). A longer array names some VCID twice.
pub const CCSDS_AOS_MAX_VCS: usize = 63;
/// Largest Virtual Channel Frame Count, 2²⁴ − 1 (732.0 §4.1.2.4.2).
pub const CCSDS_AOS_VC_FRAME_COUNT_MAX: u32 = 0x00FF_FFFF;
/// Largest Virtual Channel Frame Count Cycle, `1111` (732.0 §4.1.2.5.5.1; AOS-012).
pub const CCSDS_AOS_CYCLE_MAX: u8 = 0x0F;
/// Largest packet offset of `CCSDS_AOS_POINTER_STARTS_AT`, `0xFFFD`, below the reserved values
/// of the Issue 5 pointer; `0x7FD` in Issue 4 (732.0 §4.1.4.2.2.3–5; AOS-003).
pub const CCSDS_AOS_PACKET_OFFSET_MAX: u16 = 0xFFFD;
/// Smallest count of valid bits of `CCSDS_AOS_POINTER_VALID_BITS` (732.0 §4.1.4.3.3.2).
pub const CCSDS_AOS_VALID_BITS_MIN: u16 = 1;
/// Largest count of valid bits of `CCSDS_AOS_POINTER_VALID_BITS`, `0x3FFE`: pointer `0x3FFD`,
/// the last index below the reserved values (732.0 §4.1.4.3.3.3–4; AOS-017).
pub const CCSDS_AOS_VALID_BITS_MAX: u16 = 0x3FFE;

/// The AOS edition (AOS-001; 732.0-B-5, 732.0-B-4).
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
pub enum ccsds_aos_edition {
    /// Edition: 732.0-B-5, a 10-bit SCID and a 16-bit First Header Pointer; the default (732.0
    /// §4.1.2.2.3, §4.1.4.2.1.4; AOS-001, GEN-062).
    CCSDS_AOS_EDITION_ISSUE5 = 0,
    /// Edition: the wire format of 732.0-B-4 and earlier (AOS-002, AOS-003).
    ///
    /// An 8-bit SCID, Primary Header bits 42–43 a spare, and an `M_PDU` Header of a 5-bit spare and
    /// an 11-bit First Header Pointer (732.0-B-4 §4.1.2.2.3, §4.1.2.5.4, §4.1.4.2.2–3).
    CCSDS_AOS_EDITION_ISSUE4 = 1,
}
mirror!(pub ccsds_aos_edition: u8 { CCSDS_AOS_EDITION_ISSUE5, CCSDS_AOS_EDITION_ISSUE4 });

/// The Data Field Content of a virtual channel (732.0 Table 5-3).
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
pub enum ccsds_aos_content {
    /// Data Field Content: one `M_PDU` per frame (732.0 §4.1.4.2, Table 5-3).
    CCSDS_AOS_CONTENT_MPDU = 0,
    /// Data Field Content: one `B_PDU` per frame (732.0 §4.1.4.3, Table 5-3; AOS-018).
    CCSDS_AOS_CONTENT_BPDU = 1,
    /// Data Field Content: one `VCA_SDU` per frame, opaque (732.0 §4.1.4.1.3, Table 5-3).
    CCSDS_AOS_CONTENT_VCA_SDU = 2,
    /// Data Field Content: Idle Data, the content of an OID frame's data field too (732.0
    /// §4.1.4.1.3, §4.1.4.1.5, Table 5-3).
    CCSDS_AOS_CONTENT_IDLE_DATA = 3,
}
mirror!(pub ccsds_aos_content: u8 { CCSDS_AOS_CONTENT_MPDU, CCSDS_AOS_CONTENT_BPDU, CCSDS_AOS_CONTENT_VCA_SDU, CCSDS_AOS_CONTENT_IDLE_DATA });

/// The kind of `M_PDU` or `B_PDU` Header pointer of a frame (732.0 §4.1.4.2, §4.1.4.3).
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
pub enum ccsds_aos_pointer {
    /// Pointer: no `M_PDU` or `B_PDU` Header: a `VCA_SDU` or Idle Data (732.0 §4.1.4.1.3).
    CCSDS_AOS_POINTER_NONE = 0,
    /// `M_PDU` First Header Pointer: the first Packet that starts in the Packet Zone starts at the
    /// octet `pointer_value` (732.0 §4.1.4.2.2.3; AOS-017).
    CCSDS_AOS_POINTER_STARTS_AT = 1,
    /// `M_PDU` First Header Pointer all ones: no Packet starts in the Packet Zone (732.0
    /// §4.1.4.2.2.4).
    CCSDS_AOS_POINTER_NO_PACKET_START = 2,
    /// `M_PDU` First Header Pointer all ones minus one: the Packet Zone holds only Idle Data (732.0
    /// §4.1.4.2.2.5).
    CCSDS_AOS_POINTER_ONLY_IDLE_DATA = 3,
    /// `B_PDU` Bitstream Data Pointer: the first `pointer_value` bits of the Bitstream Data Zone are
    /// user data, the rest idle data (732.0 §4.1.4.3.3.2; AOS-017, GEN-053).
    CCSDS_AOS_POINTER_VALID_BITS = 4,
    /// `B_PDU` Bitstream Data Pointer all ones: the zone holds only user data (732.0
    /// §4.1.4.3.3.3).
    CCSDS_AOS_POINTER_ALL_VALID = 5,
    /// `B_PDU` Bitstream Data Pointer all ones minus one: the zone holds only idle data (732.0
    /// §4.1.4.3.3.4).
    CCSDS_AOS_POINTER_ONLY_IDLE = 6,
}
mirror!(pub ccsds_aos_pointer: u8 { CCSDS_AOS_POINTER_NONE, CCSDS_AOS_POINTER_STARTS_AT, CCSDS_AOS_POINTER_NO_PACKET_START, CCSDS_AOS_POINTER_ONLY_IDLE_DATA, CCSDS_AOS_POINTER_VALID_BITS, CCSDS_AOS_POINTER_ALL_VALID, CCSDS_AOS_POINTER_ONLY_IDLE });

/// Anomaly bit: Virtual Channel Frame Count Cycle other than `0000` with its Use Flag `0`
/// (bit 0 of `AosAnomaly`; 732.0 §4.1.2.5.5.3; AOS-012, API-032).
pub const CCSDS_AOS_ANOMALY_CYCLE_NON_ZERO_WHILE_UNUSED: u32 = 1 << 0;
/// Anomaly bit: `B_PDU` Reserved Spare other than `00` (bit 1; 732.0 §4.1.4.3.2.2; API-032).
pub const CCSDS_AOS_ANOMALY_BPDU_SPARE_SET: u32 = 1 << 1;
/// Anomaly bit: in Issue 4, Primary Header bits 42–43 or the `M_PDU` Reserved Spare not zero
/// (bit 2; 732.0-B-4 §4.1.2.5.4, §4.1.4.2.2; AOS-002, AOS-003, API-032).
pub const CCSDS_AOS_ANOMALY_ISSUE4_SPARE_SET: u32 = 1 << 2;

/// Managed parameters of a physical channel (732.0 §5.2 Table 5-1; AOS-001, AOS-015, API-041). The configuration `ccsds_aos_peek_length` takes (M2 plan D14).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_aos_config_t {
    /// 1 if every Primary Header ends with the Frame Header Error Control, else 0 (732.0
    /// §4.1.2.6.2; AOS-013).
    pub fhec: u8,
    /// 1 if every frame ends with a Frame Error Control Field, else 0 (732.0 §4.1.6.1.2).
    pub fecf: u8,
    /// The wire format, `CCSDS_AOS_EDITION_*`; 0 is Issue 5 (AOS-001, GEN-062).
    pub edition: u8,
    /// Transfer Frame Length in octets: at least the Primary Header, the Insert Zone, one data
    /// octet, and the FECF (732.0 §4.1.1.2; CMN-041).
    pub frame_len: usize,
    /// Insert Zone length in octets, 0 for none (732.0 §4.1.3; AOS-015).
    pub insert_zone_len: usize,
}

/// A master channel: the Spacecraft ID of the virtual channels passed beside it, and its
/// physical channel (732.0 §5.3 Table 5-2; API-040; c-abi.md §11).
///
/// Its virtual channels are passed beside it, as an array of [`ccsds_aos_vc_config_t`] and its
/// count (M2 plan D14).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_aos_mc_config_t {
    /// Spacecraft Identifier, 0 to 1023; at most 255 for a virtual channel in Issue 4 (732.0
    /// §4.1.2.2.3; AOS-002).
    pub scid: u16,
    /// The physical channel.
    pub pc: ccsds_aos_config_t,
}

/// Managed parameters of a virtual channel (732.0 §5.4 Table 5-3, §6.6.2 Table 6-1; API-040,
/// API-070).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_aos_vc_config_t {
    /// Virtual Channel Identifier, 0 to 62; 63 is reserved for OID frames (732.0 §4.1.2.3,
    /// Table 5-3 note 2).
    pub vcid: u8,
    /// Data Field Content, `CCSDS_AOS_CONTENT_*` (732.0 §4.1.4.1.4, Table 5-3).
    pub content: u8,
    /// 1 for a `VC_OCF`, else 0 (732.0 §4.1.5.2, Table 5-3).
    pub ocf: u8,
    /// Security Header length in octets, at most 64; 0 without SDLS (Table 6-1; API-070).
    pub security_header_len: u8,
    /// Security Trailer length in octets; 0 without SDLS (Table 6-1; API-070).
    pub security_trailer_len: u16,
}

/// The Primary Header fields and the data unit header a sender chooses (732.0 §4.1.2,
/// §4.1.4.2.2, §4.1.4.3.3; AOS-019).
///
/// The SCID comes from the master channel, and the version, the spare bits, and the FHEC are
/// the library's (API-021).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_aos_fields_t {
    /// Virtual Channel Identifier: a configured VC, or `CCSDS_AOS_OID_VCID` for
    /// `ccsds_aos_encode_oid` (732.0 §4.1.2.3).
    pub vcid: u8,
    /// Virtual Channel Frame Count, at most `CCSDS_AOS_VC_FRAME_COUNT_MAX` (732.0 §4.1.2.4).
    pub vc_frame_count: u32,
    /// Replay Flag, 0 or 1 (732.0 §4.1.2.5.2).
    pub replay_flag: u8,
    /// Virtual Channel Frame Count Cycle Use Flag, 0 or 1; with 0 the cycle is written `0000`
    /// and `cycle` is ignored (732.0 §4.1.2.5.3; AOS-012).
    pub cycle_use_flag: u8,
    /// With `cycle_use_flag` 1: the Virtual Channel Frame Count Cycle, at most
    /// `CCSDS_AOS_CYCLE_MAX` (732.0 §4.1.2.5.5).
    pub cycle: u8,
    /// The data unit header, `CCSDS_AOS_POINTER_*`: one of the `M_PDU` pointers on a VC that
    /// carries `M_PDUs`, one of the `B_PDU` pointers on a VC that carries `B_PDUs`, else
    /// `CCSDS_AOS_POINTER_NONE` (732.0 §4.1.4.1.4; AOS-019).
    pub pointer: u8,
    /// With `CCSDS_AOS_POINTER_STARTS_AT`, the packet offset in the Packet Zone, inside it and
    /// at most `CCSDS_AOS_PACKET_OFFSET_MAX` (`0x7FD` in Issue 4); with `CCSDS_AOS_POINTER_VALID_BITS`, the count of
    /// valid bits, `CCSDS_AOS_VALID_BITS_MIN` to `CCSDS_AOS_VALID_BITS_MAX` and below the zone's
    /// length in bits; else ignored (732.0 §4.1.4.2.2.3, §4.1.4.3.3.2; AOS-017).
    pub pointer_value: u16,
}

/// The variable fields of a frame for [`ccsds_aos_encode`], as `(pointer, length)` buffers
/// (732.0 §4.1, §6.3; AOS-015, AOS-019, API-072, CABI-011; c-abi.md §11).
///
/// Each buffer has exactly the length the configuration gives its field, and may be `NULL`
/// with length 0. The struct is read once per call and no pointer is kept (API-060).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ccsds_aos_content_t {
    /// The Insert Zone, an `IN_SDU`; empty without one (732.0 §4.1.3).
    pub insert_zone: *const u8,
    /// Length of `insert_zone`.
    pub insert_zone_len: usize,
    /// The Security Header, as a security hook filled it; empty without SDLS (732.0 §6.3.4).
    pub security_header: *const u8,
    /// Length of `security_header`.
    pub security_header_len: usize,
    /// The octets after the `M_PDU` or `B_PDU` Header, or the whole data field of a `VCA_SDU`
    /// or Idle Data, filling it exactly (732.0 §4.1.4).
    pub zone: *const u8,
    /// Length of `zone`.
    pub zone_len: usize,
    /// The Security Trailer; empty without SDLS (732.0 §6.3.6).
    pub security_trailer: *const u8,
    /// Length of `security_trailer`.
    pub security_trailer_len: usize,
    /// The Operational Control Field: `CCSDS_OCF_LEN` octets when the VC has one, else empty
    /// (732.0 §4.1.5).
    pub ocf: *const u8,
    /// Length of `ocf`: `CCSDS_OCF_LEN` or 0.
    pub ocf_len: usize,
}

impl Default for ccsds_aos_content_t {
    /// Every buffer empty and `NULL`.
    fn default() -> Self {
        Self {
            insert_zone: core::ptr::null(),
            insert_zone_len: 0,
            security_header: core::ptr::null(),
            security_header_len: 0,
            zone: core::ptr::null(),
            zone_len: 0,
            security_trailer: core::ptr::null(),
            security_trailer_len: 0,
            ocf: core::ptr::null(),
            ocf_len: 0,
        }
    }
}

impl ccsds_aos_content_t {
    /// The five buffers, which an output buffer must not overlap (CABI-022).
    const fn buffers(&self) -> [(*const u8, usize); 5] {
        [
            (self.insert_zone, self.insert_zone_len),
            (self.security_header, self.security_header_len),
            (self.zone, self.zone_len),
            (self.security_trailer, self.security_trailer_len),
            (self.ocf, self.ocf_len),
        ]
    }
}

/// A primary header that passed the FHEC check, corrected where needed (732.0 §4.1.2.6,
/// §4.3.7.2; AOS-013, AOS-014).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_aos_corrected_header_t {
    /// The eight header octets after correction, the FHEC included; octets 2–4, which the code
    /// does not protect, as received (§4.1.2.6.1 note 2).
    pub octets: [u8; 8],
    /// How many symbols were corrected: 0, 1, or 2 (AOS-014, M2 plan D9).
    pub corrected_symbols: u8,
}

/// An AOS Transfer Frame Primary Header as plain values, after FHEC correction (732.0 §4.1.2;
/// AOS-002, AOS-010…AOS-014, API-014).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_aos_header_t {
    /// Spacecraft Identifier, as the edition defines it (732.0 §4.1.2.2.3; AOS-002).
    pub scid: u16,
    /// Virtual Channel Identifier; `CCSDS_AOS_OID_VCID` for an OID frame (732.0 §4.1.2.3).
    pub vcid: u8,
    /// Virtual Channel Frame Count, never corrected (732.0 §4.1.2.4, §4.1.2.6.1 note 2).
    pub vc_frame_count: u32,
    /// Replay Flag (732.0 §4.1.2.5.2).
    pub replay_flag: bool,
    /// Virtual Channel Frame Count Cycle Use Flag (732.0 §4.1.2.5.3).
    pub cycle_use_flag: bool,
    /// Bits 44–47 as received, whether or not the Use Flag is set (732.0 §4.1.2.5.5; AOS-012).
    pub cycle_field: u8,
    /// In Issue 4, bits 42–43, the Reserved Spare, as received; always 0 in Issue 5
    /// (732.0-B-4 §4.1.2.5.4; AOS-002).
    pub issue4_spare: u8,
    /// Whether the header ends with an FHEC (732.0 §4.1.2.6).
    pub has_fhec: bool,
    /// The FHEC after correction, when `has_fhec`.
    pub fhec: u16,
    /// How many symbols the FHEC corrected: 0, 1, or 2; 0 without the FHEC (AOS-014).
    pub corrected_symbols: u8,
    /// The header octets after correction: 8 with the FHEC, else 6 and then two zero octets
    /// (732.0 §4.1.2; API-014).
    pub octets: [u8; 8],
}

/// A decoded `M_PDU` or `B_PDU` Header, or none (732.0 §4.1.4.2.2, §4.1.4.3.2–3; AOS-003,
/// AOS-017).
///
/// The zone, the Packet Zone or the Bitstream Data Zone, follows the
/// `CCSDS_AOS_PDU_HEADER_LEN` header octets.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_aos_pdu_t {
    /// What the data field holds, `CCSDS_AOS_CONTENT_*` (Table 5-3).
    pub content: u8,
    /// The pointer classified, `CCSDS_AOS_POINTER_*`; `CCSDS_AOS_POINTER_NONE` for a
    /// `VCA_SDU` or Idle Data.
    pub pointer: u8,
    /// With `CCSDS_AOS_POINTER_STARTS_AT`, the offset of the first Packet in the Packet Zone;
    /// with `CCSDS_AOS_POINTER_VALID_BITS`, the count of valid bits; else 0.
    pub pointer_value: u16,
    /// The First Header Pointer (16 bits, 11 in Issue 4) or the Bitstream Data Pointer (14 bits)
    /// as received; 0 without a header (732.0 §4.1.4.2.2.1, §4.1.4.3.3.1).
    pub pointer_raw: u16,
    /// The Reserved Spare as received: the `B_PDU`'s, or in Issue 4 the `M_PDU`'s; else 0
    /// (732.0 §4.1.4.3.2; 732.0-B-4 §4.1.4.2.2).
    pub spare: u8,
    /// Lenient-mode anomaly flags of the data unit, `CCSDS_AOS_ANOMALY_*`; 0 in strict mode
    /// (API-032).
    pub anomalies: u32,
}

/// Where each field of a frame lies (732.0 §4.1, §6.3; CMN-040, API-072, CABI-012).
///
/// Offsets and lengths are in octets from the start of the frame. An absent field has length 0
/// at the offset where it would start.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_aos_layout_t {
    /// Transfer Frame Length: the octets the frame takes (732.0 §4.1.1.2; API-012).
    pub frame_len: usize,
    /// The range of the Insert Zone; length 0 without one (§4.1.3; AOS-015).
    pub insert_zone: ccsds_range_t,
    /// The range of the Security Header; length 0 without SDLS (§6.3.4).
    pub security_header: ccsds_range_t,
    /// The range of the Transfer Frame Data Field; length never 0 (§4.1.4).
    pub data: ccsds_range_t,
    /// The range of the zone after the `M_PDU` or `B_PDU` Header, or of the data field; length never 0 (§4.1.4.2.3, §4.1.4.3.4).
    pub zone: ccsds_range_t,
    /// The range of the Security Trailer; length 0 without SDLS (§6.3.6).
    pub security_trailer: ccsds_range_t,
    /// The range of the Operational Control Field; its length is `CCSDS_OCF_LEN` or 0 (§4.1.5).
    pub ocf: ccsds_range_t,
    /// The range of the Frame Error Control Field; its length is 2 or 0 (§4.1.6).
    pub fecf: ccsds_range_t,
}

/// A decoded AOS Transfer Frame: its fields and where they lie in the input (732.0 §4.1, §6.3;
/// AOS-010…AOS-017, API-010, CABI-012). The OCF is classified with `ccsds_ocf_classify` on its
/// octets (CMN-010).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_aos_frame_t {
    /// The Primary Header after FHEC correction (732.0 §4.1.2; API-014).
    pub header: ccsds_aos_header_t,
    /// The data unit: `CCSDS_AOS_CONTENT_IDLE_DATA` for an OID frame (AOS-016, AOS-017).
    pub pdu: ccsds_aos_pdu_t,
    /// Whether the frame has an FECF (732.0 §4.1.6).
    pub has_fecf: bool,
    /// The FECF, when `has_fecf`.
    pub fecf: u16,
    /// Lenient-mode anomaly flags of the header and the data unit, `CCSDS_AOS_ANOMALY_*`; 0 in
    /// strict mode (API-032).
    pub anomalies: u32,
    /// Where each field lies in the input.
    pub layout: ccsds_aos_layout_t,
}

/// The edition of a C constant (AOS-001; CABI-010, CABI-022).
fn edition(value: u8) -> Result<AosEdition> {
    match parse::<ccsds_aos_edition>(value)? {
        ccsds_aos_edition::CCSDS_AOS_EDITION_ISSUE5 => Ok(AosEdition::Issue5),
        ccsds_aos_edition::CCSDS_AOS_EDITION_ISSUE4 => Ok(AosEdition::Issue4Compatible),
    }
}

/// The physical channel of a C struct (732.0 §5.2).
fn physical(c: &ccsds_aos_config_t) -> Result<AosPhysicalChannelConfig> {
    AosPhysicalChannelConfig::new(
        c.frame_len,
        abi::flag(c.fhec)?,
        c.insert_zone_len,
        abi::flag(c.fecf)?,
        edition(c.edition)?,
    )
}

/// The virtual channel of a C struct on master channel `scid`, each parameter parsed into its
/// type (Table 5-3, Table 6-1; RS-020).
fn virtual_channel(
    scid: SpacecraftId<10>,
    v: ccsds_aos_vc_config_t,
) -> Result<AosVirtualChannelConfig> {
    let vcid = VcId::try_from(v.vcid)?;
    let content = match parse::<ccsds_aos_content>(v.content)? {
        ccsds_aos_content::CCSDS_AOS_CONTENT_MPDU => DataFieldContent::Mpdu,
        ccsds_aos_content::CCSDS_AOS_CONTENT_BPDU => DataFieldContent::Bpdu,
        ccsds_aos_content::CCSDS_AOS_CONTENT_VCA_SDU => DataFieldContent::VcaSdu,
        ccsds_aos_content::CCSDS_AOS_CONTENT_IDLE_DATA => DataFieldContent::IdleData,
    };
    let mut vc = AosVirtualChannelConfig::new(scid, vcid, content)?;
    if abi::flag(v.ocf)? {
        vc = vc.with_ocf();
    }
    let security = SecurityLayout::new(
        usize::from(v.security_header_len),
        usize::from(v.security_trailer_len),
    )?;
    Ok(vc.with_security(security))
}

/// Room for one more virtual channel than a master channel can hold, so that `VcTable::new`
/// itself rejects a VCID given twice in a longer array, and never reports its capacity
/// (GEN-011).
const TABLE: usize = CCSDS_AOS_MAX_VCS + 1;

/// A master channel parsed from C structs: its physical channel, its Spacecraft ID, and the
/// table of its virtual channels (732.0 §5; GEN-060, API-040).
#[doc(hidden)]
pub struct Master {
    pc: AosPhysicalChannelConfig,
    scid: SpacecraftId<10>,
    vcs: VcTable<TABLE>,
}

/// The master channel of C structs: its physical channel and SCID, then each virtual channel in
/// array order, built incrementally without intermediate staging arrays (Tables 5-1 to 5-3;
/// API-040, VER-011).
fn master_channel(
    mc: &ccsds_aos_mc_config_t,
    vcs: &Configs<'_, ccsds_aos_vc_config_t>,
) -> Result<Master> {
    let pc = physical(&mc.pc)?;
    let scid = SpacecraftId::try_from(mc.scid)?;
    for i in 0..vcs.len() {
        let _ = virtual_channel(scid, vcs.get(i)?)?;
    }
    let vcs = VcTable::<TABLE>::try_from_iter(
        pc,
        (0..vcs.len().min(TABLE)).map(|i| virtual_channel(scid, vcs.get(i)?)),
    )?;
    Ok(Master { pc, scid, vcs })
}

/// Builds a master channel directly into `dst` (CABI-022, CABI-040, VER-011).
///
/// # Safety
/// As for `abi::read` and `abi::configs`; `dst` is valid for writes of one `Master`.
#[expect(
    unsafe_code,
    reason = "checked access to caller memory and in-place table init (CABI-022, CABI-040)"
)]
#[inline(never)]
unsafe fn build_table_into(
    mc: *const ccsds_aos_mc_config_t,
    vcs: *const ccsds_aos_vc_config_t,
    vc_count: usize,
    dst: *mut Master,
) -> Result<()> {
    // SAFETY: forwarded from the caller; `abi::read` checks NULL and alignment.
    let mc = unsafe { abi::read(mc) }?;
    // SAFETY: forwarded from the caller; `abi::configs` checks NULL, alignment, and range.
    let vcs = unsafe { abi::configs(vcs, vc_count) }?;
    let m = master_channel(&mc, &vcs)?;
    // SAFETY: `dst` is valid for writes of one `Master` by the caller's contract.
    unsafe { dst.write(m) };
    Ok(())
}

/// The sender's fields of a C struct on master channel `scid`, each parsed into its type
/// (732.0 §4.1.2; RS-020). The packet offset becomes a `PacketOffset` and the count of valid
/// bits a `ValidBitCount` here, at the boundary.
fn fields(scid: SpacecraftId<10>, f: ccsds_aos_fields_t) -> Result<AosFrameFields> {
    let vcid = VcId::try_from(f.vcid)?;
    let vc_frame_count = VcFrameCount::try_from(f.vc_frame_count)?;
    let replay_flag = abi::flag(f.replay_flag)?;
    let cycle = if abi::flag(f.cycle_use_flag)? {
        Some(FrameCountCycle::try_from(f.cycle)?)
    } else {
        None
    };
    let pdu = match parse::<ccsds_aos_pointer>(f.pointer)? {
        ccsds_aos_pointer::CCSDS_AOS_POINTER_NONE => PduHeader::None,
        ccsds_aos_pointer::CCSDS_AOS_POINTER_STARTS_AT => PduHeader::Mpdu(PacketPointer::StartsAt(
            PacketOffset::try_from(f.pointer_value)?,
        )),
        ccsds_aos_pointer::CCSDS_AOS_POINTER_NO_PACKET_START => {
            PduHeader::Mpdu(PacketPointer::NoPacketStart)
        }
        ccsds_aos_pointer::CCSDS_AOS_POINTER_ONLY_IDLE_DATA => {
            PduHeader::Mpdu(PacketPointer::OnlyIdleData)
        }
        ccsds_aos_pointer::CCSDS_AOS_POINTER_VALID_BITS => PduHeader::Bpdu(
            BitstreamPointer::ValidBits(ValidBitCount::try_from(f.pointer_value)?),
        ),
        ccsds_aos_pointer::CCSDS_AOS_POINTER_ALL_VALID => {
            PduHeader::Bpdu(BitstreamPointer::AllValid)
        }
        ccsds_aos_pointer::CCSDS_AOS_POINTER_ONLY_IDLE => {
            PduHeader::Bpdu(BitstreamPointer::OnlyIdle)
        }
    };
    Ok(AosFrameFields {
        scid,
        vcid,
        vc_frame_count,
        replay_flag,
        cycle,
        pdu,
    })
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
const fn header(h: &AosPrimaryHeader) -> ccsds_aos_header_t {
    ccsds_aos_header_t {
        scid: h.scid().get(),
        vcid: h.vcid().get(),
        vc_frame_count: h.vc_frame_count().get(),
        replay_flag: h.replay_flag(),
        cycle_use_flag: h.cycle_use_flag(),
        cycle_field: h.cycle_field().get(),
        issue4_spare: h.issue4_spare(),
        has_fhec: h.fhec().is_some(),
        fhec: match h.fhec() {
            Some(f) => f,
            None => 0,
        },
        corrected_symbols: h.corrected_symbols().get(),
        octets: h.to_octets(),
    }
}

/// The C form of an `M_PDU` Header.
fn mpdu(m: &Mpdu<'_>) -> ccsds_aos_pdu_t {
    let (pointer, pointer_value) = match m.pointer() {
        PacketPointer::StartsAt(n) => (CCSDS_AOS_POINTER_STARTS_AT, n.get()),
        PacketPointer::NoPacketStart => (CCSDS_AOS_POINTER_NO_PACKET_START, 0),
        PacketPointer::OnlyIdleData => (CCSDS_AOS_POINTER_ONLY_IDLE_DATA, 0),
    };
    ccsds_aos_pdu_t {
        content: CCSDS_AOS_CONTENT_MPDU,
        pointer,
        pointer_value,
        pointer_raw: m.first_header_pointer(),
        spare: m.issue4_spare(),
        anomalies: if m.issue4_spare() == 0 {
            0
        } else {
            AnomalySet::from_flags(&[AosAnomaly::Issue4SpareSet]).bits()
        },
    }
}

/// The C form of a `B_PDU` Header.
fn bpdu(b: &Bpdu<'_>) -> ccsds_aos_pdu_t {
    let (pointer, pointer_value) = match b.pointer() {
        BitstreamPointer::ValidBits(n) => (CCSDS_AOS_POINTER_VALID_BITS, n.get()),
        BitstreamPointer::AllValid => (CCSDS_AOS_POINTER_ALL_VALID, 0),
        BitstreamPointer::OnlyIdle => (CCSDS_AOS_POINTER_ONLY_IDLE, 0),
    };
    ccsds_aos_pdu_t {
        content: CCSDS_AOS_CONTENT_BPDU,
        pointer,
        pointer_value,
        pointer_raw: b.bitstream_data_pointer(),
        spare: b.spare(),
        anomalies: if b.spare() == 0 {
            0
        } else {
            AnomalySet::from_flags(&[AosAnomaly::BpduSpareSet]).bits()
        },
    }
}

/// A data field without a data unit header: a `VCA_SDU` or Idle Data.
const fn plain(content: u8) -> ccsds_aos_pdu_t {
    ccsds_aos_pdu_t {
        content,
        pointer: CCSDS_AOS_POINTER_NONE,
        pointer_value: 0,
        pointer_raw: 0,
        spare: 0,
        anomalies: 0,
    }
}

/// The C form of a frame layout, whose zone follows `pdu_header_len` octets of the data field
/// (732.0 §4.1, §4.1.4; CMN-040).
///
/// # Errors
/// `InternalError` if the PDU Header is longer than the data field, which the callers' frames
/// rule out: the PDU parse rejects a data field without an octet after its header (`Mpdu::parse`
/// at `ccsds-aos` `mpdu.rs:230-235`, `Bpdu::parse` at `bpdu.rs:218-219`; GEN-020).
fn layout(l: &FrameLayout, pdu_header_len: usize) -> Result<ccsds_aos_layout_t> {
    let data = l.data();
    let zone_start = data
        .start
        .checked_add(pdu_header_len)
        .filter(|&start| start <= data.end)
        .ok_or(Error::new(ErrorKind::InternalError).with_field(field::FRAME_DATA_FIELD))?;
    let zone = zone_start..data.end;
    let insert_zone = ccsds_range_t::from(&l.secondary());
    let security_header = ccsds_range_t::from(&l.security_header());
    let data = ccsds_range_t::from(&data);
    let zone = ccsds_range_t::from(&zone);
    let security_trailer = ccsds_range_t::from(&l.security_trailer());
    let ocf = ccsds_range_t::from(&l.ocf());
    let fecf = ccsds_range_t::from(&l.fecf());
    Ok(ccsds_aos_layout_t {
        frame_len: l.frame_len(),
        insert_zone,
        security_header,
        data,
        zone,
        security_trailer,
        ocf,
        fecf,
    })
}

/// The C view of a decoded frame.
///
/// # Errors
/// `InternalError` from [`layout`].
pub(crate) fn view(
    f: &AosFrame<'_>,
    anomalies: AnomalySet<AosAnomaly>,
) -> Result<ccsds_aos_frame_t> {
    let (pdu, header_len) = match f.data_unit() {
        DataUnit::Mpdu(m) => (mpdu(&m), MPDU_HEADER_LEN),
        DataUnit::Bpdu(b) => (bpdu(&b), BPDU_HEADER_LEN),
        DataUnit::VcaSdu(_) => (plain(CCSDS_AOS_CONTENT_VCA_SDU), 0),
        DataUnit::IdleData(_) => (plain(CCSDS_AOS_CONTENT_IDLE_DATA), 0),
    };
    Ok(ccsds_aos_frame_t {
        header: header(&f.header()),
        pdu,
        has_fecf: f.fecf().is_some(),
        fecf: f.fecf().unwrap_or(0),
        anomalies: anomalies.bits(),
        layout: layout(f.layout(), header_len)?,
    })
}

/// Computes the FHEC of the six octets of a Primary Header: the four parity symbols, which form
/// octets 6 and 7, from octets 0, 1, and 5 (732.0 §4.1.2.6.5; AOS-013, AOS-019).
///
/// `*out` is the FHEC as a big-endian 16-bit value: octet 6 in its high octet.
///
/// # Errors
/// CABI-022 violations, including a `header_len` other than `CCSDS_AOS_PRIMARY_HEADER_LEN`.
///
/// # Safety
/// `header` is valid for `header_len` octets (or `NULL` with 0); `out` is valid for one write;
/// `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_aos_fhec_encode(
    header: *const u8,
    header_len: usize,
    out: *mut u16,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `header` is valid for reads of `header_len` octets (or NULL with 0) as
        // `# Safety` states; `abi::bytes` checks NULL and range.
        let header_slice = unsafe { abi::bytes(header, header_len) }?;
        let header_bytes =
            <&[u8; PRIMARY_HEADER_LEN]>::try_from(header_slice).map_err(|_| invalid_argument())?;
        // SAFETY: `out` is valid for one write as `# Safety` states; `abi::out_disjoint` checks
        // NULL, alignment, and overlap.
        let out = unsafe { abi::out_disjoint(out, &[(header, header_len)]) }?;
        out.set(u16::from_be_bytes(fhec::encode(header_bytes)));
        Ok(())
    })
}

/// Checks a received Primary Header with its FHEC and corrects up to two symbol errors (732.0
/// §4.1.2.6.5, §4.3.7.2; AOS-013, AOS-014), as `ccsds_aos::fhec::decode` does.
///
/// The input is not changed. Three or more symbol errors can be miscorrected to another
/// codeword and reported as one or two corrections (§4.1.2.6.5 note 3).
///
/// # Errors
/// `CCSDS_ERR_HEADER_UNCORRECTABLE` if no pattern of at most two symbol errors explains the
/// syndromes; CABI-022 violations, including a `received_len` other than 8.
///
/// # Safety
/// `received` is valid for `received_len` octets (or `NULL` with 0); `out` is valid for one
/// write; `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_aos_fhec_decode(
    received: *const u8,
    received_len: usize,
    out: *mut ccsds_aos_corrected_header_t,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `received` is valid for reads of `received_len` octets (or NULL with 0) as
        // `# Safety` states; `abi::bytes` checks NULL and range.
        let received_slice = unsafe { abi::bytes(received, received_len) }?;
        let received_bytes = <&[u8; PRIMARY_HEADER_LEN + FHEC_LEN]>::try_from(received_slice)
            .map_err(|_| invalid_argument())?;
        // SAFETY: `out` is valid for one write as `# Safety` states; `abi::out_disjoint` checks
        // NULL, alignment, and overlap.
        let out = unsafe { abi::out_disjoint(out, &[(received, received_len)]) }?;
        let corrected = fhec::decode(received_bytes)?;
        out.set(ccsds_aos_corrected_header_t {
            octets: corrected.octets(),
            corrected_symbols: corrected.corrected_symbols().get(),
        });
        Ok(())
    })
}

/// Checks a physical channel configuration (732.0 §5.2 Table 5-1; AOS-001, API-040, CMN-041).
///
/// # Errors
/// `CCSDS_ERR_INVALID_CONFIG` (`frame_len`) for a frame too short for the Primary Header (6
/// octets, 8 with the FHEC), the Insert Zone, one data octet, and the FECF, with that minimum;
/// CABI-022 violations, including an `edition` that is no `CCSDS_AOS_EDITION_*` constant.
///
/// # Safety
/// `pc` is valid for a read; `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_aos_config_check(
    pc: *const ccsds_aos_config_t,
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

/// Validates an AOS master channel table and initializes `storage` (732.0 §5; AOS-018, VER-011).
///
/// Checks Tables 5-1 to 5-3 and §6.6 Table 6-1 (AOS-002, API-040, API-070, CMN-041, CABI-031,
/// CABI-032).
///
/// # Errors
/// The errors of [`ccsds_aos_config_check`]; `CCSDS_ERR_OUT_OF_RANGE` (`spacecraft_id`, `vc_id`)
/// for an SCID above 1023 or a VCID above 63; `CCSDS_ERR_INVALID_CONFIG` (`vc_id`) for VCID 63,
/// which is reserved for OID frames, and (`security_header_len`) for a Security Header above 64
/// octets; `CCSDS_ERR_INVALID_CONFIG` (`vc_id`) for `vc_count` 0 (AOS-020, OI-55); then, for
/// the first virtual channel that fails: `CCSDS_ERR_INVALID_CONFIG` (`vc_id`) for a VCID given
/// twice, (`spacecraft_id`) for an SCID above 255 in Issue 4, (`frame_data_field`) for a VC left
/// no data octet or, for an `M_PDU` or `B_PDU`, no octet after its header, and for a VC that
/// carries `B_PDUs` (`frame_len`) for frames longer than 2 048 octets in Issue 5 and
/// (`frame_data_field`) for a Bitstream Data Zone longer than 2 047 octets (AOS-018); CABI-022
/// violations, including `NULL` or misaligned `storage`.
///
/// # Safety
/// `storage` is valid for writes of one `ccsds_aos_table_t` and outlives its use; `mc` is valid
/// for a read; `vcs` is valid for reads of `vc_count` structs (or `NULL` with 0); `err` is
/// `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_aos_table_init(
    storage: *mut ccsds_aos_table_t,
    mc: *const ccsds_aos_mc_config_t,
    vcs: *const ccsds_aos_vc_config_t,
    vc_count: usize,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        let build = |dst: *mut Master| {
            // SAFETY: `mc` and `vcs` are valid as `# Safety` states; `init_try` provides aligned,
            // writable `dst`.
            unsafe { build_table_into(mc, vcs, vc_count, dst) }
        };
        // SAFETY: `storage` is valid for writes as `# Safety` states; `handle::init_try` checks
        // NULL and alignment.
        unsafe { handle::init_try(storage, build) }
    })
}

/// Releases an AOS master channel table handle (CABI-032).
///
/// # Safety
/// `h` is a handle initialized by [`ccsds_aos_table_init`], zero-initialized storage, or `NULL`.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_aos_table_deinit(h: *mut ccsds_aos_table_t) {
    // SAFETY: forwarded to `handle::deinit`.
    unsafe { handle::deinit(h) }
}

/// The length of the frame that `prefix` begins: the configured frame length (732.0 §4.1.1.2;
/// API-013, M2 plan D14), as `AosFrame::peek_length` gives it.
///
/// Any prefix will do; the header it holds is checked as [`ccsds_aos_decode`] checks it: with
/// the FHEC once all eight header octets are present, corrected first, and without it the
/// version as soon as the first octet is present.
///
/// # Errors
/// `CCSDS_ERR_HEADER_UNCORRECTABLE` (AOS-014); `CCSDS_ERR_UNSUPPORTED_VERSION` (`frame_version`)
/// for a version other than `01` (AOS-011); the errors of [`ccsds_aos_config_check`]; CABI-022
/// violations.
///
/// # Safety
/// `prefix` is valid for `prefix_len` octets (or `NULL` with 0); `cfg` is valid for a read;
/// `out_len` is valid for one write; `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_aos_peek_length(
    prefix: *const u8,
    prefix_len: usize,
    cfg: *const ccsds_aos_config_t,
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
        out_len.set(AosFrame::peek_length(prefix_bytes, &pc)?);
        Ok(())
    })
}

/// Decodes the Primary Header that `prefix` begins, after the FHEC has corrected it if
/// configured (732.0 §4.1.2, §4.3.7.2; AOS-002, AOS-010…AOS-014, API-014).
///
/// The SCID is read as the edition of `cfg` defines it. The rest of the frame is not read: for
/// example to find the SCID of a frame on a physical channel that carries several master
/// channels. The checks that depend on the mode are [`ccsds_aos_decode`]'s; here the fields
/// are given raw.
///
/// # Errors
/// `CCSDS_ERR_INCOMPLETE` (`needed` 6, or 8 with the FHEC) for a shorter prefix;
/// `CCSDS_ERR_HEADER_UNCORRECTABLE` (AOS-014); `CCSDS_ERR_UNSUPPORTED_VERSION` (`frame_version`)
/// for a version other than `01` (AOS-011); the errors of [`ccsds_aos_config_check`]; CABI-022
/// violations.
///
/// # Safety
/// `prefix` is valid for `prefix_len` octets (or `NULL` with 0); `cfg` is valid for a read;
/// `out` is valid for one write; `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_aos_header_decode(
    prefix: *const u8,
    prefix_len: usize,
    cfg: *const ccsds_aos_config_t,
    out: *mut ccsds_aos_header_t,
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
        // SAFETY: `out` is valid for one write as `# Safety` states; `abi::out_disjoint` checks
        // NULL, alignment, and overlap.
        let out = unsafe { abi::out_disjoint(out, &[(prefix, prefix_len)]) }?;
        out.set(header(&AosPrimaryHeader::decode(prefix_bytes, &pc)?));
        Ok(())
    })
}

/// Decodes one frame on the master channel in `table` (732.0 §4.1, §4.3.7, §6.3;
/// AOS-010…AOS-017, API-010, API-012, API-070).
///
/// It decodes as `AosFrame::decode` does with a `VcTable`.
///
/// The header is corrected with the FHEC first and the FECF checked over the frame with the
/// corrected header (§4.3.7.2–3; AOS-014). An OID frame (VCID 63) needs only the SCID of `table`
/// with at least one virtual channel: it has no OCF and no SDLS fields (§4.1.4.1.5).
///
/// A frame of a Spacecraft ID or VC that `table` does not hold is decoded, as opaque octets with no
/// OCF and no SDLS fields, and not rejected (API-017, RS-023): [`ccsds_aos_validate`] rejects it.
///
/// # Errors
/// `CCSDS_ERR_INVALID_HANDLE` for an invalid `table`; then, in this order:
/// `CCSDS_ERR_LENGTH_MISMATCH` (`frame_len`) if `len` is not the frame length (API-012);
/// `CCSDS_ERR_HEADER_UNCORRECTABLE` (AOS-014); `CCSDS_ERR_CRC_MISMATCH` for a wrong FECF;
/// `CCSDS_ERR_UNSUPPORTED_VERSION` (`frame_version`) for a version other than `01` (AOS-011);
/// the pointer errors of [`ccsds_aos_mpdu_decode`] and [`ccsds_aos_bpdu_decode`], in
/// both modes (AOS-017); in strict mode, for the first deviation: `CCSDS_ERR_INVALID_FIELD`
/// (`vc_frame_count_cycle`) for a cycle other than `0000` with its Use Flag `0` (AOS-012),
/// `CCSDS_ERR_RESERVED_VALUE` (`aos_header_spare`) for Issue 4 bits 42–43 other than `00`
/// (AOS-002), and the spare errors of the data unit; `CCSDS_ERR_INTERNAL_ERROR` if the layout of
/// a decoded frame does not fit its data field, which a decoded frame rules out; CABI-022
/// violations.
///
/// # Safety
/// `bytes` is valid for `len` octets (or `NULL` with 0); `table` is a handle from
/// [`ccsds_aos_table_init`] whose storage is still valid, or detectably invalid storage; `out` is
/// valid for one write; `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_aos_decode(
    bytes: *const u8,
    len: usize,
    table: *const ccsds_aos_table_t,
    mode: u32,
    out: *mut ccsds_aos_frame_t,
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
        h.read(|m| {
            let (frame, anomalies) = mode.dispatch(
                || AosFrame::decode(bytes_slice, &m.pc, &m.vcs),
                || AosFrame::decode_lenient(bytes_slice, &m.pc, &m.vcs),
            )?;
            out.set(view(&frame, anomalies)?);
            Ok(())
        })
    })
}

/// Checks that the channel of a frame is one of the managed parameters of a master channel
/// (732.0 §4.3.5.4, §4.3.6.3; AOS-010, AOS-016, API-016, API-017, API-070, RS-023).
///
/// The frame is decoded as [`ccsds_aos_decode`] decodes it, and checked as `AosFrame::check`
/// checks it. `*anomalies` receives the `CCSDS_AOS_ANOMALY_*` flags of the frame that passed, `0`
/// in strict mode (API-032).
///
/// # Errors
/// The errors of [`ccsds_aos_decode`]; then `CCSDS_ERR_UNKNOWN_CHANNEL` (`spacecraft_id`) for a
/// Spacecraft ID that is not the one of `mc`, and (`vc_id`) for a VCID of `mc` that `vcs` does
/// not hold.
///
/// # Safety
/// As [`ccsds_aos_decode`], with `anomalies` valid for one write instead of `out`.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_aos_validate(
    bytes: *const u8,
    len: usize,
    table: *const ccsds_aos_table_t,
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
        h.read(|m| {
            let (_, found) = mode.dispatch(
                || {
                    AosFrame::decode(bytes_slice, &m.pc, &m.vcs)
                        .and_then(|f| f.check(m.vcs.slots()).map_err(Error::from))
                },
                || {
                    AosFrame::decode_lenient(bytes_slice, &m.pc, &m.vcs)
                        .and_then(|l| l.try_map(|f| f.check(m.vcs.slots()).map_err(Error::from)))
                },
            )?;
            anomalies.set(found.bits());
            Ok(())
        })
    })
}

/// Decodes an `M_PDU` that fills `field`, the data field of a frame of a VC that carries
/// `M_PDUs`, in `edition` (732.0 §4.1.4.2; 732.0-B-4 §4.1.4.2; AOS-003, AOS-017).
///
/// It decodes as `Mpdu::decode` does. Its Packet Zone is the rest of `field`.
///
/// # Errors
/// `CCSDS_ERR_MALFORMED` (`frame_data_field`) if `field` has no octet after the 2-octet header,
/// and (`first_header_pointer`) for a pointer outside the Packet Zone that is not reserved, in
/// both modes; in strict mode `CCSDS_ERR_RESERVED_VALUE` (`mpdu_spare`) for an Issue 4 Reserved
/// Spare other than `00000`; CABI-022 violations, including an `edition` that is no
/// `CCSDS_AOS_EDITION_*` constant.
///
/// # Safety
/// `field` is valid for `len` octets (or `NULL` with 0); `out` is valid for one write; `err` is
/// `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_aos_mpdu_decode(
    field: *const u8,
    len: usize,
    edition: u8,
    mode: u32,
    out: *mut ccsds_aos_pdu_t,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `field` is valid for reads of `len` octets (or NULL with 0) as `# Safety`
        // states; `abi::bytes` checks NULL and range.
        let field_bytes = unsafe { abi::bytes(field, len) }?;
        let edition = self::edition(edition)?;
        let mode = abi::mode(mode)?;
        // SAFETY: `out` is valid for one write as `# Safety` states; `abi::out_disjoint` checks
        // NULL, alignment, and overlap.
        let out = unsafe { abi::out_disjoint(out, &[(field, len)]) }?;
        let (unit, _) = mode.dispatch(
            || Mpdu::decode(field_bytes, edition),
            || Mpdu::decode_lenient(field_bytes, edition),
        )?;
        out.set(mpdu(&unit));
        Ok(())
    })
}

/// Decodes a `B_PDU` that fills `field`, the data field of a frame of a VC that carries
/// `B_PDUs` (732.0 §4.1.4.3; AOS-017), as `Bpdu::decode` does. Its Bitstream Data Zone is the
/// rest of `field`.
///
/// # Errors
/// `CCSDS_ERR_MALFORMED` (`frame_data_field`) if `field` has no octet after the 2-octet header;
/// in both modes, `CCSDS_ERR_INVALID_FIELD` (`bitstream_data_pointer`) for the index of the
/// zone's last bit, which must be all ones instead (§4.1.4.3.3.3), and `CCSDS_ERR_MALFORMED`
/// (`bitstream_data_pointer`) for an index beyond the zone that is not reserved; in strict mode
/// `CCSDS_ERR_RESERVED_VALUE` (`bpdu_spare`) for a Reserved Spare other than `00`; CABI-022
/// violations.
///
/// # Safety
/// `field` is valid for `len` octets (or `NULL` with 0); `out` is valid for one write; `err` is
/// `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_aos_bpdu_decode(
    field: *const u8,
    len: usize,
    mode: u32,
    out: *mut ccsds_aos_pdu_t,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `field` is valid for reads of `len` octets (or NULL with 0) as `# Safety`
        // states; `abi::bytes` checks NULL and range.
        let field_bytes = unsafe { abi::bytes(field, len) }?;
        let mode = abi::mode(mode)?;
        // SAFETY: `out` is valid for one write as `# Safety` states; `abi::out_disjoint` checks
        // NULL, alignment, and overlap.
        let out = unsafe { abi::out_disjoint(out, &[(field, len)]) }?;
        let (unit, _) = mode.dispatch(
            || Bpdu::decode(field_bytes),
            || Bpdu::decode_lenient(field_bytes),
        )?;
        out.set(bpdu(&unit));
        Ok(())
    })
}

/// Encodes one frame of (`mc->scid`, `fields->vcid`) into the start of `out` in one call (732.0
/// §4.1, §6.3; AOS-019, API-020…API-022, API-072), as `ccsds_aos::encode` does.
///
/// `content` gives the variable fields, each exactly the length the configuration gives it
/// ([`ccsds_aos_content_t`]). The library writes the FHEC, the `M_PDU` or `B_PDU` Header from
/// `fields->pointer`, and the FECF (API-021).
///
/// # Errors
/// On error `out` is unchanged (API-022). The errors of [`ccsds_aos_table_init`]; then
/// `CCSDS_ERR_OUT_OF_RANGE` (`vc_id`, `vcf_count`, `vc_frame_count_cycle`,
/// `first_header_pointer`, `bitstream_data_pointer`) for a value of `fields` outside its field:
/// a packet offset above `0xFFFD`, or a count of valid bits of 0 or above
/// `CCSDS_AOS_VALID_BITS_MAX`; then, as `AosPlan::begin` checks them,
/// `CCSDS_ERR_INVALID_FIELD` (`vc_id`) for VCID 63, whose frames `ccsds_aos_encode_oid`
/// writes; `CCSDS_ERR_UNKNOWN_CHANNEL` (`spacecraft_id` or `vc_id`) for a VC not in `vcs`;
/// `CCSDS_ERR_INVALID_FIELD` (`data_field_content`) for a pointer not of the VC's data unit;
/// `CCSDS_ERR_OUT_OF_RANGE` (`first_header_pointer`, `bitstream_data_pointer`) for a pointer
/// value outside the zone (AOS-017); `CCSDS_ERR_BUFFER_TOO_SMALL` (`needed` = frame length);
/// then `CCSDS_ERR_LENGTH_MISMATCH` (`insert_zone_len`, `security_header_len`,
/// `frame_data_field`, `security_trailer_len`) for a buffer of another length than its field's,
/// and `CCSDS_ERR_INVALID_FIELD` (`ocf`) for an OCF given where none is configured or missing
/// where one is; CABI-022 violations, including an `ocf_len` other than 0 or `CCSDS_OCF_LEN`
/// and `out` overlapping a buffer of `content`.
///
/// # Safety
/// `mc` and `vcs` as for [`ccsds_aos_table_init`]; `fields` and `content` are valid for a
/// read; each buffer of `content` is valid for its length (or `NULL` with 0); `out` is valid for
/// `cap` octets; `out_len` is valid for one write; `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_aos_encode(
    table: *const ccsds_aos_table_t,
    fields: *const ccsds_aos_fields_t,
    content: *const ccsds_aos_content_t,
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
        let raw_fields = unsafe { abi::read(fields) }?;
        // SAFETY: `content` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let c = unsafe { abi::read(content) }?;
        // SAFETY: `c.insert_zone` is valid for `c.insert_zone_len` octets (or NULL with 0).
        let insert_zone = unsafe { abi::bytes(c.insert_zone, c.insert_zone_len) }?;
        // SAFETY: `c.security_header` is valid for `c.security_header_len` octets (or NULL with 0).
        let security_header = unsafe { abi::bytes(c.security_header, c.security_header_len) }?;
        // SAFETY: `c.zone` is valid for `c.zone_len` octets (or NULL with 0).
        let zone = unsafe { abi::bytes(c.zone, c.zone_len) }?;
        // SAFETY: `c.security_trailer` is valid for `c.security_trailer_len` octets (or NULL with 0).
        let security_trailer = unsafe { abi::bytes(c.security_trailer, c.security_trailer_len) }?;
        // SAFETY: `c.ocf` is valid for `c.ocf_len` octets (or NULL with 0).
        let ocf_bytes = unsafe { abi::bytes(c.ocf, c.ocf_len) }?;
        let content = AosFrameContent {
            insert_zone,
            security_header,
            zone,
            security_trailer,
            ocf: self::ocf(ocf_bytes)?,
        };
        let [iz, sh, zone_buf, st, oc] = c.buffers();
        // SAFETY: `out` is valid for writes of `cap` octets as `# Safety` states;
        // `abi::bytes_uninit` checks NULL, range, and overlap.
        let mut out_buf =
            unsafe { abi::bytes_uninit(out, cap, &[iz, sh, zone_buf, st, oc, h.range()]) }?;
        // SAFETY: `out_len` is valid for one write as `# Safety` states; `abi::out_disjoint`
        // checks NULL, alignment, and overlap.
        let out_len = unsafe {
            abi::out_disjoint(
                out_len,
                &[iz, sh, zone_buf, st, oc, h.range(), (out.cast_const(), cap)],
            )
        }?;
        h.read(|m| {
            let fields = self::fields(m.scid, raw_fields)?;
            out_len.set(encode(&m.pc, &m.vcs, &fields, &content, &mut out_buf)?);
            Ok(())
        })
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

/// Encodes an OID Transfer Frame of `mc->scid` on VCID 63 in one call (732.0 §4.1.4.1.5;
/// AOS-016, CMN-020…022, API-020).
///
/// The frame goes into the start of `out`, its data field filled with the next octets of the OID
/// generator `oid`, as `ccsds_aos::encode_oid` does with the
/// Fibonacci form, and `encode_oid_galois` with the Galois form, which gives the same octets.
///
/// The frame has no OCF or SDLS fields. `fields->vcid` is `CCSDS_AOS_OID_VCID` and
/// `fields->pointer` `CCSDS_AOS_POINTER_NONE`. `content` gives the Insert Zone (AOS-015),
/// empty when none is configured; its other buffers must be empty.
///
/// # Errors
/// On error neither `out` nor the generator is changed (GEN-042). The errors of
/// [`ccsds_aos_table_init`] and the `fields` errors of [`ccsds_aos_encode`]; then
/// `CCSDS_ERR_INVALID_FIELD` (`vc_id`) unless `fields->vcid` is 63, and (`data_field_content`)
/// unless `fields->pointer` is `CCSDS_AOS_POINTER_NONE`; `CCSDS_ERR_UNKNOWN_CHANNEL`
/// (`spacecraft_id`) if `vcs` is empty; `CCSDS_ERR_BUFFER_TOO_SMALL` (`needed` = frame length);
/// `CCSDS_ERR_LENGTH_MISMATCH` (`insert_zone_len`) for an Insert Zone of another length than the
/// configured one; `CCSDS_ERR_INVALID_HANDLE` for an invalid generator; CABI-022 violations,
/// including a non-empty `content->zone`, `content->security_header`,
/// `content->security_trailer`, or `content->ocf`, and `out` overlapping the Insert Zone or the
/// generator's storage.
///
/// # Safety
/// As [`ccsds_aos_encode`]; `oid` is a handle from `ccsds_oid_generator_init` whose storage is
/// still valid, or detectably invalid storage.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_aos_encode_oid(
    table: *const ccsds_aos_table_t,
    fields: *const ccsds_aos_fields_t,
    content: *const ccsds_aos_content_t,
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
        // SAFETY: `fields` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let raw_fields = unsafe { abi::read(fields) }?;
        // SAFETY: `content` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let c = unsafe { abi::read(content) }?;
        empty(c.zone_len)?;
        empty(c.security_header_len)?;
        empty(c.security_trailer_len)?;
        empty(c.ocf_len)?;
        // SAFETY: `c.insert_zone` is valid for `c.insert_zone_len` octets (or NULL with 0).
        let insert_zone = unsafe { abi::bytes(c.insert_zone, c.insert_zone_len) }?;
        // SAFETY: `oid` is a valid or detectably invalid handle as `# Safety` states.
        let mut h = unsafe { generator(oid) }?;
        let [iz, _, _, _, _] = c.buffers();
        // SAFETY: `out` is valid for writes of `cap` octets as `# Safety` states;
        // `abi::bytes_uninit` checks NULL, range, and overlap.
        let mut out_buf = unsafe { abi::bytes_uninit(out, cap, &[iz, h.range(), th.range()]) }?;
        // SAFETY: `out_len` is valid for one write as `# Safety` states; `abi::out_disjoint`
        // checks NULL, alignment, and overlap.
        let out_len = unsafe {
            abi::out_disjoint(
                out_len,
                &[iz, h.range(), th.range(), (out.cast_const(), cap)],
            )
        }?;
        let mut state = h.load();
        let n = th.read(|m| {
            let fields = self::fields(m.scid, raw_fields)?;
            match &mut state {
                GeneratorState::Fibonacci(g) => {
                    encode_oid(&m.pc, &m.vcs, &fields, insert_zone, g, &mut out_buf)
                }
                GeneratorState::Galois(g) => {
                    encode_oid_galois(&m.pc, &m.vcs, &fields, insert_zone, g, &mut out_buf)
                }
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
    use metal_ccsds::aos::AosAnomaly;
    use metal_ccsds::aos::header::OID_VCID;
    use metal_ccsds::core::Anomaly as _;
    use metal_ccsds::core::layout::LayoutSpec;

    #[test]
    fn layout_zone_follows_the_pdu_header() {
        // req: CMN-040, GEN-020
        let spec = LayoutSpec {
            frame_len: 20,
            primary_header_len: 6,
            secondary_len: 0,
            security: SecurityLayout::NONE,
            ocf: false,
            fecf: false,
        };
        let l = FrameLayout::compute(&spec).unwrap();
        let c = layout(&l, MPDU_HEADER_LEN).unwrap();
        assert_eq!((c.data.offset, c.data.len), (6, 14));
        assert_eq!((c.zone.offset, c.zone.len), (8, 12));
        let c = layout(&l, 0).unwrap();
        assert_eq!((c.zone.offset, c.zone.len), (6, 14));
        let e = layout(&l, 15).unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (ErrorKind::InternalError, Some(field::FRAME_DATA_FIELD))
        );
        let e = layout(&l, usize::MAX).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InternalError);
    }

    #[test]
    fn constants_are_the_crate_values() {
        // req: GEN-043, API-033, CABI-010, AOS-016, AOS-017
        assert_eq!(
            [
                CCSDS_AOS_ANOMALY_CYCLE_NON_ZERO_WHILE_UNUSED,
                CCSDS_AOS_ANOMALY_BPDU_SPARE_SET,
                CCSDS_AOS_ANOMALY_ISSUE4_SPARE_SET
            ],
            AosAnomaly::ALL
                .iter()
                .map(|a| 1_u32 << a.bit())
                .collect::<Vec<_>>()[..]
        );
        assert_eq!(
            usize::try_from(CCSDS_AOS_PRIMARY_HEADER_LEN),
            Ok(PRIMARY_HEADER_LEN)
        );
        assert_eq!(usize::try_from(CCSDS_AOS_FHEC_LEN), Ok(FHEC_LEN));
        assert_eq!(
            [usize::try_from(CCSDS_AOS_PDU_HEADER_LEN); 2],
            [Ok(MPDU_HEADER_LEN), Ok(BPDU_HEADER_LEN)]
        );
        assert_eq!(CCSDS_AOS_OID_VCID, OID_VCID.get());
        assert_eq!(usize::from(CCSDS_AOS_OID_VCID), CCSDS_AOS_MAX_VCS);
        assert_eq!(CCSDS_AOS_VC_FRAME_COUNT_MAX, VcFrameCount::MAX);
        assert_eq!(CCSDS_AOS_CYCLE_MAX, FrameCountCycle::MAX);
        assert_eq!(CCSDS_AOS_PACKET_OFFSET_MAX, PacketOffset::MAX);
        assert_eq!(
            (CCSDS_AOS_VALID_BITS_MIN, CCSDS_AOS_VALID_BITS_MAX),
            (ValidBitCount::MIN, ValidBitCount::MAX)
        );
    }

    #[test]
    fn enumerations_take_only_their_constants() {
        // req: CABI-010, CABI-022, AOS-001, AOS-019
        let scid = SpacecraftId::new(1).unwrap();
        let f = ccsds_aos_fields_t {
            pointer: 7,
            ..ccsds_aos_fields_t::default()
        };
        assert_eq!(fields(scid, f), Err(invalid_argument()));
        for f in [
            ccsds_aos_fields_t {
                replay_flag: 2,
                ..ccsds_aos_fields_t::default()
            },
            ccsds_aos_fields_t {
                cycle_use_flag: 2,
                ..ccsds_aos_fields_t::default()
            },
        ] {
            assert_eq!(fields(scid, f), Err(invalid_argument()));
        }
        // With the Use Flag 0 the cycle is not read.
        let f = ccsds_aos_fields_t {
            cycle: 0xFF,
            ..ccsds_aos_fields_t::default()
        };
        assert_eq!(fields(scid, f).map(|f| f.cycle), Ok(None));
        let vc = ccsds_aos_vc_config_t {
            content: 4,
            ..ccsds_aos_vc_config_t::default()
        };
        assert_eq!(virtual_channel(scid, vc), Err(invalid_argument()));
        assert_eq!(edition(2), Err(invalid_argument()));
        assert_eq!(ocf(&[1, 2, 3]), Err(invalid_argument()));
        assert_eq!(ocf(&[]), Ok(None));
    }
}
