//! C ABI of the Space Packet codec `aldis-spp` (CCSDS 133.0-B-2; M2 plan D4; CABI-010…012,
//! CABI-020…022).
//!
//! Stateless calls: [`aldis_spp_decode`], [`aldis_spp_peek_length`], [`aldis_spp_encode`],
//! [`aldis_spp_idle`], [`aldis_spp_octet_string_encode`], [`aldis_spp_sequence_count_next`],
//! [`aldis_spp_config_check`], and [`aldis_spp_split`]. The stateful helpers are in
//! [`crate::spp_state`].

use core::num::NonZeroUsize;

use aldis::core::ids::{Apid, SeqCount};
use aldis::core::{AnomalySet, DecodeMode, Result};
#[cfg(not(feature = "spp-time"))]
use aldis::core::{Error, ErrorKind, field};
#[cfg(feature = "spp-time")]
use aldis::spp::TimeHeaderLayout;
use aldis::spp::{
    IdlePacket, OctetStringEncoder, PRIMARY_HEADER_LEN, PacketFields, PacketType,
    SecondaryHeaderLayout, SequenceCounter, SequenceFlags, SpacePacket, SplitPacket, SppAnomaly,
    SppConfig, encode,
};
use aldis::time::TimeAnomaly;

use crate::abi::{self, Out, invalid_argument};
use crate::mirror::{mirror, parse};
use crate::range::aldis_range_t;
#[cfg(feature = "spp-time")]
use crate::time::time_format;
use crate::time::{aldis_time_decoded_t, aldis_time_format_t, decoded};

/// The Packet Type (133.0 §4.1.3.3.2).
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
pub enum aldis_spp_packet_type {
    /// [`aldis_spp_fields_t::packet_type`]: telemetry, Packet Type 0 (133.0 §4.1.3.3.2).
    ALDIS_SPP_TELEMETRY = 0,
    /// [`aldis_spp_fields_t::packet_type`]: telecommand, Packet Type 1 (133.0 §4.1.3.3.2).
    ALDIS_SPP_TELECOMMAND = 1,
}
mirror!(pub aldis_spp_packet_type: u8 { ALDIS_SPP_TELEMETRY, ALDIS_SPP_TELECOMMAND });
/// The Sequence Flags (133.0 §4.1.3.4.2).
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
pub enum aldis_spp_sequence_flags {
    /// Sequence Flags `00`: continuation segment (133.0 §4.1.3.4.2.2).
    ALDIS_SPP_SEQ_CONTINUATION = 0b00,
    /// Sequence Flags `01`: first segment (133.0 §4.1.3.4.2.2).
    ALDIS_SPP_SEQ_FIRST = 0b01,
    /// Sequence Flags `10`: last segment (133.0 §4.1.3.4.2.2).
    ALDIS_SPP_SEQ_LAST = 0b10,
    /// Sequence Flags `11`: unsegmented user data (133.0 §4.1.3.4.2.2).
    ALDIS_SPP_SEQ_UNSEGMENTED = 0b11,
}
mirror!(pub aldis_spp_sequence_flags: u8 { ALDIS_SPP_SEQ_CONTINUATION, ALDIS_SPP_SEQ_FIRST, ALDIS_SPP_SEQ_LAST, ALDIS_SPP_SEQ_UNSEGMENTED });
/// APID of Idle Packets (133.0 §4.1.3.3.4.4).
pub const ALDIS_SPP_APID_IDLE: u16 = 2047;
/// Primary Header length in octets (133.0 §4.1.3.1).
pub const ALDIS_SPP_PRIMARY_HEADER_LEN: u32 = 6;
/// Smallest Space Packet: header and one data octet (133.0 §4.1.3.5.3).
pub const ALDIS_SPP_MIN_PACKET_LEN: u32 = 7;
/// Largest Space Packet: header and 65 536 data octets (133.0 §4.1.3.5.3); the default and
/// largest Maximum Packet Length.
pub const ALDIS_SPP_MAX_PACKET_LEN: u32 = 65_542;
/// Anomaly bit: Idle Packet with Secondary Header Flag 1 (bit 0 of `SppAnomaly`;
/// 133.0 §4.1.3.3.3.4; API-032, GEN-043).
pub const ALDIS_SPP_ANOMALY_IDLE_WITH_SECONDARY_HEADER: u32 = 1 << 0;

/// The layout of the Packet Secondary Header (133.0 §4.1.4.2).
///
/// A `uint32_t` argument or field is one of the enumerators below; the type itself is not a
/// field type of the header (OI-57 convention 2; CABI-010).
///
/// cbindgen:prefix-with-name=false
/// cbindgen:rename-all=None
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    non_camel_case_types,
    reason = "the variants are the C constants (OI-57 convention 2)"
)]
pub enum aldis_spp_secondary {
    /// [`aldis_spp_secondary_layout_t::kind`]: no Packet Secondary Header (133.0 §4.1.4.2).
    ALDIS_SPP_SECONDARY_ABSENT = 0,
    /// [`aldis_spp_secondary_layout_t::kind`]: an opaque secondary header of `opaque_len` octets
    /// (133.0 §4.1.4.2.1; SPP-007).
    ALDIS_SPP_SECONDARY_OPAQUE = 1,
    /// [`aldis_spp_secondary_layout_t::kind`]: a Time Code Field, then `ancillary_len` octets of
    /// Ancillary Data (133.0 §4.1.4.2.2; SPP-008).
    ALDIS_SPP_SECONDARY_TIME = 2,
}
mirror!(pub aldis_spp_secondary: u32 { ALDIS_SPP_SECONDARY_ABSENT, ALDIS_SPP_SECONDARY_OPAQUE, ALDIS_SPP_SECONDARY_TIME });

/// Managed parameters of the Space Packet Protocol (133.0 §5.2 Table 5-1; SPP-005, GEN-060).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct aldis_spp_config_t {
    /// Maximum Packet Length, 7 to `ALDIS_SPP_MAX_PACKET_LEN` octets.
    pub max_packet_len: u32,
}

/// The sender-chosen Primary Header fields of a packet (133.0 §4.1.3; SPP-001…003).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct aldis_spp_fields_t {
    /// `ALDIS_SPP_TELEMETRY` or `ALDIS_SPP_TELECOMMAND`.
    pub packet_type: u8,
    /// Sequence Flags, `ALDIS_SPP_SEQ_*`.
    pub sequence_flags: u8,
    /// APID, 0 to 2047.
    pub apid: u16,
    /// Packet Sequence Count or Packet Name, 0 to 16383.
    pub sequence_count: u16,
}

/// A decoded Space Packet: its Primary Header fields and where its data field lies in the
/// input (133.0 §4.1; SPP-001…004, API-010, API-014, CABI-012).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct aldis_spp_packet_t {
    /// The Primary Header fields.
    pub fields: aldis_spp_fields_t,
    /// Secondary Header Flag.
    pub secondary_header_flag: bool,
    /// APID 2047: an Idle Packet.
    pub idle: bool,
    /// Lenient-mode anomaly flags, `ALDIS_SPP_ANOMALY_*`; 0 in strict mode (API-032).
    pub anomalies: u32,
    /// The range of the Packet Data Field in the input: always 6.
    pub data: aldis_range_t,
    /// Octets consumed from the input: the total packet length (API-011).
    pub packet_len: usize,
}

/// How the Packet Data Field of an APID begins (133.0 §4.1.4.2; SPP-007, SPP-008).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct aldis_spp_secondary_layout_t {
    /// `ALDIS_SPP_SECONDARY_ABSENT`, `_OPAQUE`, or `_TIME`.
    pub kind: u32,
    /// `_OPAQUE`: the secondary header length, at least 1.
    pub opaque_len: usize,
    /// `_TIME`: the format of the Time Code Field, a CUC or CDS code.
    pub time_format: aldis_time_format_t,
    /// `_TIME`: 1 if the Time Code Field starts with its P-field, 0 if it is implicit.
    pub time_pfield: u8,
    /// `_TIME`: length of the Ancillary Data Field after the time code.
    pub ancillary_len: usize,
}

/// A Packet Data Field split into its secondary header and User Data Field (133.0 §4.1.4;
/// SPP-007, SPP-008, CABI-012). Offsets are into the packet given.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct aldis_spp_split_t {
    /// The range of the Packet Secondary Header: always 6; length 0 when absent.
    pub secondary_header: aldis_range_t,
    /// The range of the User Data Field.
    pub user_data: aldis_range_t,
    /// The range of the Ancillary Data Field: the secondary header after the time code; its length is without a time code, the whole secondary header.
    pub ancillary: aldis_range_t,
    /// Whether `time` holds the decoded time code of a time secondary header.
    pub has_time: bool,
    /// The decoded Time Code Field, when `has_time`; it starts at `secondary_header.offset`.
    pub time: aldis_time_decoded_t,
}

/// The configuration of a C struct (133.0 §5.2; GEN-060).
pub(crate) fn config(c: aldis_spp_config_t) -> Result<SppConfig> {
    SppConfig::new(usize::try_from(c.max_packet_len).map_err(|_| invalid_argument())?)
}

/// A packet type argument (133.0 §4.1.3.3.2; CABI-022).
pub(crate) fn packet_type(value: u8) -> Result<PacketType> {
    match parse::<aldis_spp_packet_type>(value)? {
        aldis_spp_packet_type::ALDIS_SPP_TELEMETRY => Ok(PacketType::Telemetry),
        aldis_spp_packet_type::ALDIS_SPP_TELECOMMAND => Ok(PacketType::Telecommand),
    }
}

const fn packet_type_code(t: PacketType) -> u8 {
    match t {
        PacketType::Telemetry => ALDIS_SPP_TELEMETRY,
        PacketType::Telecommand => ALDIS_SPP_TELECOMMAND,
    }
}

/// The Primary Header fields of a C struct, each parsed into its type (RS-020).
pub(crate) fn fields(f: aldis_spp_fields_t) -> Result<PacketFields> {
    let packet_type = packet_type(f.packet_type)?;
    let apid = Apid::try_from(f.apid)?;
    if f.sequence_flags > 0b11 {
        return Err(invalid_argument());
    }
    let sequence_count = SeqCount::try_from(f.sequence_count)?;
    Ok(PacketFields {
        packet_type,
        apid,
        sequence_flags: SequenceFlags::from_bits(f.sequence_flags),
        sequence_count,
    })
}

/// The C view of a decoded packet.
pub(crate) fn view(p: &SpacePacket<'_>, anomalies: AnomalySet<SppAnomaly>) -> aldis_spp_packet_t {
    let header = p.header();
    aldis_spp_packet_t {
        fields: aldis_spp_fields_t {
            packet_type: packet_type_code(p.packet_type()),
            sequence_flags: p.sequence_flags().bits(),
            apid: p.apid().get(),
            sequence_count: p.sequence_count().get(),
        },
        secondary_header_flag: p.has_secondary_header(),
        idle: p.is_idle(),
        anomalies: anomalies.bits(),
        data: aldis_range_t {
            offset: PRIMARY_HEADER_LEN,
            len: header.data_len(),
        },
        packet_len: p.len(),
    }
}

/// The secondary header layout of a C struct (SPP-007, SPP-008).
pub(crate) fn layout(l: &aldis_spp_secondary_layout_t) -> Result<SecondaryHeaderLayout> {
    match parse::<aldis_spp_secondary>(l.kind)? {
        aldis_spp_secondary::ALDIS_SPP_SECONDARY_ABSENT => Ok(SecondaryHeaderLayout::Absent),
        aldis_spp_secondary::ALDIS_SPP_SECONDARY_OPAQUE => NonZeroUsize::new(l.opaque_len)
            .map(SecondaryHeaderLayout::Opaque)
            .ok_or_else(invalid_argument),
        #[cfg(feature = "spp-time")]
        aldis_spp_secondary::ALDIS_SPP_SECONDARY_TIME => {
            let format = time_format(&l.time_format)?;
            let pfield = abi::flag(l.time_pfield)?;
            Ok(SecondaryHeaderLayout::Time(TimeHeaderLayout::new(
                format,
                pfield,
                l.ancillary_len,
            )?))
        }
        // The typed time secondary header is not built (GEN-009): the layout is a configuration
        // the library does not serve.
        #[cfg(not(feature = "spp-time"))]
        aldis_spp_secondary::ALDIS_SPP_SECONDARY_TIME => {
            Err(Error::new(ErrorKind::InvalidConfig).with_field(field::TIME_CODE))
        }
    }
}

/// Decodes the packet in the given mode, with its anomalies.
pub(crate) fn packet(
    bytes: &[u8],
    mode: DecodeMode,
) -> Result<(SpacePacket<'_>, AnomalySet<SppAnomaly>)> {
    mode.dispatch(
        || SpacePacket::decode(bytes),
        || SpacePacket::decode_lenient(bytes),
    )
}

/// Splits the data field of `p` in the given mode, with the anomalies of its time code (SPP-008).
#[cfg(feature = "spp-time")]
pub(crate) fn split_by<'a>(
    p: &SpacePacket<'a>,
    mode: DecodeMode,
    layout: SecondaryHeaderLayout,
) -> Result<(SplitPacket<'a>, AnomalySet<TimeAnomaly>)> {
    mode.dispatch(|| p.split(&layout), || p.split_lenient(&layout))
}

/// Splits the data field of `p`; without the feature `spp-time` there is no time code, so the
/// modes agree and no anomaly is found (SPP-008, GEN-009).
#[cfg(not(feature = "spp-time"))]
pub(crate) fn split_by<'a>(
    p: &SpacePacket<'a>,
    _mode: DecodeMode,
    layout: SecondaryHeaderLayout,
) -> Result<(SplitPacket<'a>, AnomalySet<TimeAnomaly>)> {
    p.split(&layout).map(|s| (s, AnomalySet::empty()))
}

fn decode(bytes: &[u8], mode: u32, out: Out<'_, aldis_spp_packet_t>) -> Result<()> {
    let (p, anomalies) = packet(bytes, abi::mode(mode)?)?;
    out.set(view(&p, anomalies));
    Ok(())
}

fn split(
    bytes: &[u8],
    mode: u32,
    layout: &aldis_spp_secondary_layout_t,
    out: Out<'_, aldis_spp_split_t>,
) -> Result<()> {
    let layout = self::layout(layout)?;
    let mode = abi::mode(mode)?;
    let (p, _) = packet(bytes, mode)?;
    let (s, time_anomalies) = split_by(&p, mode, layout)?;
    #[cfg(feature = "spp-time")]
    let time = s.time_code();
    #[cfg(not(feature = "spp-time"))]
    let time: Option<aldis::time::Decoded> = None;
    let secondary_len = s.secondary_header().len();
    let end = PRIMARY_HEADER_LEN.saturating_add(secondary_len);
    let ancillary_len = s.ancillary_data().len();
    out.set(aldis_spp_split_t {
        secondary_header: aldis_range_t {
            offset: PRIMARY_HEADER_LEN,
            len: secondary_len,
        },
        user_data: aldis_range_t {
            offset: end,
            len: s.user_data().len(),
        },
        ancillary: aldis_range_t {
            offset: end.saturating_sub(ancillary_len),
            len: ancillary_len,
        },
        has_time: time.is_some(),
        time: time.map_or_default(|t| decoded(&t, time_anomalies)),
    });
    Ok(())
}

/// Decodes one Space Packet (133.0 §4.1; SPP-001…004, SPP-009, API-010, API-011, API-030).
///
/// `bytes` may hold more than one packet: `out->packet_len` is the length of the first. The
/// data field is `bytes[data.offset .. data.offset + data.len]`.
///
/// # Errors
/// `ALDIS_ERR_INCOMPLETE` (with `needed`) when `bytes` is shorter than the header or the
/// packet, `ALDIS_ERR_UNSUPPORTED_VERSION` (`packet_version`), and in strict mode
/// `ALDIS_ERR_INVALID_FIELD` (`secondary_header_flag`) for an Idle Packet with a secondary
/// header; CABI-022 violations.
///
/// # Safety
/// `bytes` is valid for `len` octets (or `NULL` with `len` 0); `out` is valid for one write;
/// `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aldis_spp_decode(
    bytes: *const u8,
    len: usize,
    mode: u32,
    out: *mut aldis_spp_packet_t,
    err: *mut crate::aldis_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `bytes` is valid for reads of `len` octets (or NULL with 0) as `# Safety`
        // states; `abi::bytes` checks NULL and range.
        let input = unsafe { abi::bytes(bytes, len) }?;
        // SAFETY: `out` is valid for one write as `# Safety` states; `abi::out_disjoint` checks
        // NULL, alignment, and overlap.
        let out = unsafe { abi::out_disjoint(out, &[(bytes, len)]) }?;
        decode(input, mode, out)
    })
}

/// The total length of the Space Packet that `prefix` begins, from its Primary Header alone
/// (133.0 §4.1.3.5; API-013, M2 plan D14).
///
/// # Errors
/// `ALDIS_ERR_INCOMPLETE` with `needed` = 6 for a prefix shorter than the Primary Header,
/// `ALDIS_ERR_UNSUPPORTED_VERSION` (`packet_version`); CABI-022 violations.
///
/// # Safety
/// `prefix` is valid for `prefix_len` octets (or `NULL` with `prefix_len` 0); `out_len` is
/// valid for one write; `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aldis_spp_peek_length(
    prefix: *const u8,
    prefix_len: usize,
    out_len: *mut usize,
    err: *mut crate::aldis_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `prefix` is valid for reads of `prefix_len` octets (or NULL with 0) as
        // `# Safety` states; `abi::bytes` checks NULL and range.
        let prefix_bytes = unsafe { abi::bytes(prefix, prefix_len) }?;
        // SAFETY: `out_len` is valid for one write as `# Safety` states; `abi::out_disjoint`
        // checks NULL, alignment, and overlap.
        let out_len = unsafe { abi::out_disjoint(out_len, &[(prefix, prefix_len)]) }?;
        out_len.set(SpacePacket::peek_length(prefix_bytes)?);
        Ok(())
    })
}

/// Encodes a Space Packet from its fields, secondary header, and User Data Field in one call
/// (133.0 §4.1; SPP-005, SPP-006, API-020…022).
///
/// # Errors
/// `ALDIS_ERR_INVALID_FIELD` for an empty data field (`data_field`) or an Idle Packet with a
/// secondary header (`secondary_header_flag`), `ALDIS_ERR_OUT_OF_RANGE` (`packet_len`) above
/// the Maximum Packet Length, `ALDIS_ERR_BUFFER_TOO_SMALL` (with `needed`), the errors of the
/// fields (`apid`, `sequence_count`); CABI-022 violations, including `out` overlapping an input.
///
/// # Safety
/// `cfg` and `fields` are valid for reads; `secondary` and `user` are valid for their lengths
/// (or `NULL` with length 0); `out` is valid for `cap` octets; `out_len` is valid for one write;
/// `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aldis_spp_encode(
    cfg: *const aldis_spp_config_t,
    fields: *const aldis_spp_fields_t,
    secondary: *const u8,
    secondary_len: usize,
    user: *const u8,
    user_len: usize,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
    err: *mut crate::aldis_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `cfg` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let cfg = unsafe { abi::read(cfg) }?;
        let config = config(cfg)?;
        // SAFETY: `fields` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let fields_val = unsafe { abi::read(fields) }?;
        let fields = self::fields(fields_val)?;
        // SAFETY: `secondary` is valid for reads of `secondary_len` octets (or NULL with 0) as
        // `# Safety` states; `abi::bytes` checks NULL and range.
        let sec = unsafe { abi::bytes(secondary, secondary_len) }?;
        // SAFETY: `user` is valid for reads of `user_len` octets (or NULL with 0) as `# Safety`
        // states; `abi::bytes` checks NULL and range.
        let user_data = unsafe { abi::bytes(user, user_len) }?;
        // SAFETY: `out` is valid for writes of `cap` octets as `# Safety` states;
        // `abi::bytes_uninit` checks NULL, range, and overlap.
        let mut out_buf = unsafe {
            abi::bytes_uninit(out, cap, &[(secondary, secondary_len), (user, user_len)])
        }?;
        // SAFETY: `out_len` is valid for one write as `# Safety` states; `abi::out_disjoint`
        // checks NULL, alignment, and overlap.
        let out_len = unsafe {
            abi::out_disjoint(
                out_len,
                &[
                    (secondary, secondary_len),
                    (user, user_len),
                    (out.cast_const(), cap),
                ],
            )
        }?;
        let packet = config.packet(fields, sec, user_data)?;
        out_len.set(encode(&packet, &mut out_buf)?);
        Ok(())
    })
}

/// Builds an Idle Packet of `total_len` octets: APID 2047, Sequence Flags `11`, and the data
/// field filled by repeating `pattern` (one octet 0x00 when empty) (133.0 §4.1.3.3.4.4,
/// §4.1.4.3.4; SPP-010).
///
/// # Errors
/// `ALDIS_ERR_OUT_OF_RANGE` (`packet_len`) below 7 or above the Maximum Packet Length or
/// (`sequence_count`) above 16383, `ALDIS_ERR_BUFFER_TOO_SMALL`; CABI-022 violations.
///
/// # Safety
/// `cfg` is valid for a read; `pattern` is valid for `pattern_len` octets (or `NULL` with 0);
/// `out` is valid for `cap` octets; `out_len` is valid for one write; `err` is `NULL` or valid
/// for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aldis_spp_idle(
    cfg: *const aldis_spp_config_t,
    total_len: usize,
    sequence_count: u16,
    pattern: *const u8,
    pattern_len: usize,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
    err: *mut crate::aldis_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `cfg` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let cfg = unsafe { abi::read(cfg) }?;
        let config = config(cfg)?;
        // SAFETY: `pattern` is valid for reads of `pattern_len` octets (or NULL with 0) as
        // `# Safety` states; `abi::bytes` checks NULL and range.
        let pattern_bytes = unsafe { abi::bytes(pattern, pattern_len) }?;
        // SAFETY: `out` is valid for writes of `cap` octets as `# Safety` states;
        // `abi::bytes_uninit` checks NULL, range, and overlap.
        let mut out_buf = unsafe { abi::bytes_uninit(out, cap, &[(pattern, pattern_len)]) }?;
        // SAFETY: `out_len` is valid for one write as `# Safety` states; `abi::out_disjoint`
        // checks NULL, alignment, and overlap.
        let out_len = unsafe {
            abi::out_disjoint(out_len, &[(pattern, pattern_len), (out.cast_const(), cap)])
        }?;
        let idle = IdlePacket::new(&config, total_len)?
            .with_sequence_count(SeqCount::try_from(sequence_count)?)
            .with_pattern(pattern_bytes);
        out_len.set(idle.encode(&mut out_buf)?);
        Ok(())
    })
}

/// Encodes one octet string as a packet of the Octet String service (133.0 §3.4, §4.2.2;
/// SPP-012).
///
/// The packet is unsegmented, carries the count `sequence_count` and the Secondary Header
/// Flag `secondary_header_indicator`; `next_count` receives the count of the next packet.
///
/// # Errors
/// `ALDIS_ERR_INVALID_FIELD` for APID 2047 (`apid`) or an empty octet string (`data_field`),
/// `ALDIS_ERR_OUT_OF_RANGE` (`packet_len`, `apid`, `sequence_count`),
/// `ALDIS_ERR_BUFFER_TOO_SMALL`; CABI-022 violations. On error `next_count` is not written.
///
/// # Safety
/// `cfg` is valid for a read; `octets` is valid for `octets_len` octets; `out` is valid for
/// `cap` octets; `out_len` and `next_count` are valid for one write; `err` is `NULL` or valid
/// for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aldis_spp_octet_string_encode(
    cfg: *const aldis_spp_config_t,
    packet_type: u8,
    apid: u16,
    sequence_count: u16,
    secondary_header_indicator: u8,
    octets: *const u8,
    octets_len: usize,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
    next_count: *mut u16,
    err: *mut crate::aldis_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `cfg` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let cfg = unsafe { abi::read(cfg) }?;
        let config = config(cfg)?;
        let packet_type = self::packet_type(packet_type)?;
        let apid = Apid::try_from(apid)?;
        let counter = SequenceCounter::new(SeqCount::try_from(sequence_count)?);
        let secondary_header_indicator = abi::flag(secondary_header_indicator)?;
        // SAFETY: `octets` is valid for reads of `octets_len` octets (or NULL with 0) as
        // `# Safety` states; `abi::bytes` checks NULL and range.
        let data = unsafe { abi::bytes(octets, octets_len) }?;
        // SAFETY: `out` is valid for writes of `cap` octets as `# Safety` states;
        // `abi::bytes_uninit` checks NULL, range, and overlap.
        let mut out_buf = unsafe { abi::bytes_uninit(out, cap, &[(octets, octets_len)]) }?;
        // SAFETY: `out_len` is valid for one write as `# Safety` states; `abi::out_disjoint`
        // checks NULL, alignment, and overlap.
        let out_len = unsafe {
            abi::out_disjoint(out_len, &[(octets, octets_len), (out.cast_const(), cap)])
        }?;
        // SAFETY: `next_count` is valid for one write as `# Safety` states; `abi::out_disjoint`
        // checks NULL, alignment, and overlap.
        let next_count = unsafe {
            abi::out_disjoint(
                next_count,
                &[
                    (octets, octets_len),
                    (out.cast_const(), cap),
                    abi::ptr_range(out_len.as_ptr()),
                ],
            )
        }?;
        let mut enc = OctetStringEncoder::new(&config, packet_type, apid, counter)?;
        out_len.set(enc.encode(secondary_header_indicator, data, &mut out_buf)?);
        next_count.set(enc.counter().peek().get());
        Ok(())
    })
}

/// The Packet Sequence Count after `count`, modulo 16384 (133.0 §4.1.3.4.3.3; SPP-011).
///
/// # Errors
/// `ALDIS_ERR_OUT_OF_RANGE` (`sequence_count`) above 16383; CABI-022 violations.
///
/// # Safety
/// `next` is valid for one write; `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aldis_spp_sequence_count_next(
    count: u16,
    next: *mut u16,
    err: *mut crate::aldis_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `next` is valid for one write as `# Safety` states; `abi::out` checks NULL and
        // alignment.
        let next = unsafe { abi::out(next) }?;
        let mut counter = SequenceCounter::new(SeqCount::try_from(count)?);
        counter.advance();
        next.set(counter.peek().get());
        Ok(())
    })
}

/// Checks a configuration: the Maximum Packet Length is 7 to 65 542 octets (133.0 §5.2
/// Table 5-1; SPP-005, API-040).
///
/// # Errors
/// `ALDIS_ERR_INVALID_CONFIG` (`max_packet_len`); CABI-022 violations.
///
/// # Safety
/// `cfg` is valid for a read; `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aldis_spp_config_check(
    cfg: *const aldis_spp_config_t,
    err: *mut crate::aldis_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `cfg` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let cfg = unsafe { abi::read(cfg) }?;
        config(cfg).map(|_| ())
    })
}

/// Decodes one Space Packet and splits its data field by the APID's secondary header layout
/// (133.0 §4.1.4.2; SPP-007, SPP-008, CABI-012).
///
/// The layout is an opaque header, or a Time Code Field decoded with `aldis-time` followed by
/// Ancillary Data.
///
/// # Errors
/// The errors of [`aldis_spp_decode`]; `ALDIS_ERR_INVALID_FIELD` (`secondary_header_flag`) when
/// the flag disagrees with the layout, or (`time_code_id`) for a P-field of another time code;
/// `ALDIS_ERR_LENGTH_MISMATCH` (`secondary_header`) for a data field shorter than the
/// secondary header; `ALDIS_ERR_INVALID_CONFIG` (`time_code`) for a CCS or agency-defined
/// layout; the errors of the time code; CABI-022 violations.
///
/// # Safety
/// `bytes` is valid for `len` octets (or `NULL` with 0); `layout` is valid for a read; `out` is
/// valid for one write; `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aldis_spp_split(
    bytes: *const u8,
    len: usize,
    mode: u32,
    layout: *const aldis_spp_secondary_layout_t,
    out: *mut aldis_spp_split_t,
    err: *mut crate::aldis_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `bytes` is valid for reads of `len` octets (or NULL with 0) as `# Safety`
        // states; `abi::bytes` checks NULL and range.
        let bytes_slice = unsafe { abi::bytes(bytes, len) }?;
        // SAFETY: `layout` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let layout = unsafe { abi::read(layout) }?;
        // SAFETY: `out` is valid for one write as `# Safety` states; `abi::out_disjoint` checks
        // NULL, alignment, and overlap.
        let out = unsafe { abi::out_disjoint(out, &[(bytes, len)]) }?;
        split(bytes_slice, mode, &layout, out)
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use aldis::core::Anomaly as _;
    use aldis::spp::SppAnomaly;

    #[test]
    fn anomaly_constants_are_the_flag_bits() {
        // req: GEN-043, API-033
        assert_eq!(
            ALDIS_SPP_ANOMALY_IDLE_WITH_SECONDARY_HEADER,
            1 << SppAnomaly::IdleWithSecondaryHeader.bit()
        );
    }

    #[test]
    fn constants_are_the_crate_values() {
        // req: CABI-010
        assert_eq!(ALDIS_SPP_APID_IDLE, Apid::IDLE.get());
        assert_eq!(
            usize::try_from(ALDIS_SPP_PRIMARY_HEADER_LEN).ok(),
            Some(PRIMARY_HEADER_LEN)
        );
        assert_eq!(
            usize::try_from(ALDIS_SPP_MAX_PACKET_LEN).ok(),
            Some(aldis::spp::MAX_PACKET_LEN)
        );
        assert_eq!(
            usize::try_from(ALDIS_SPP_MIN_PACKET_LEN).ok(),
            Some(aldis::spp::MIN_PACKET_LEN)
        );
        for (c, f) in [
            (ALDIS_SPP_SEQ_CONTINUATION, SequenceFlags::Continuation),
            (ALDIS_SPP_SEQ_FIRST, SequenceFlags::First),
            (ALDIS_SPP_SEQ_LAST, SequenceFlags::Last),
            (ALDIS_SPP_SEQ_UNSEGMENTED, SequenceFlags::Unsegmented),
        ] {
            assert_eq!(f.bits(), c);
        }
    }
}
