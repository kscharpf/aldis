//! Verified Space Packet wire decode, encode, and packet-classification kernel
//! (CCSDS 133.0-B-2 §4.1.2–§4.1.3; SPP-001…SPP-004, SPP-009, API-011, API-014, API-019,
//! API-020, API-023, API-032, GEN-020, GEN-051, GEN-053; OI-42 option (b)).
//!
//! This module is compiled directly into `aldis-spp` (`no_std`, zero external dependencies) and
//! verified directly by Verus (`verus --edition=2024 --crate-type=lib
//! crates/aldis-spp/src/kernel.rs`) under `cfg(verus_keep_ghost)`.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Length of the Packet Primary Header in octets (133.0 §4.1.3.1, SPP-003).
pub(crate) const PRIMARY_HEADER_LEN: usize = 6;

/// Shortest Space Packet: the primary header and one data octet (133.0 §4.1.2.2, SPP-002).
pub(crate) const MIN_PACKET_LEN: usize = 7;

/// Longest Space Packet: the primary header and 65 536 data octets (133.0 §4.1.2.2, SPP-002).
pub(crate) const MAX_PACKET_LEN: usize = 65_542;

/// Longest Packet Data Field (133.0 §4.1.3.5).
pub(crate) const MAX_DATA_LEN: usize = 65_536;

/// APID reserved for Idle Packets: all ones, 11-bit `0x07FF` (133.0 §4.1.3.3.4.4, SPP-004).
pub(crate) const IDLE_APID: u16 = 0x07FF;

/// Packet Version Number of a Space Packet, `000` (133.0 §4.1.3.2.2, SPP-001).
pub(crate) const VERSION: u8 = 0;

/// Version field written by an unfinished two-phase writer, `111`, which every decoder rejects
/// (API-023).
pub(crate) const UNFINISHED_VERSION: u8 = 0b111;

/// Plain wire representation of a Space Packet Primary Header (133.0 §4.1.3; SPP-001…SPP-003,
/// SPP-009).
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RawHeader {
    pub(crate) is_tc: bool,
    pub(crate) secondary_header: bool,
    pub(crate) apid: u16,
    pub(crate) seq_flags: u8,
    pub(crate) seq_count: u16,
    pub(crate) data_len: u32,
}

/// Pure classification outcome for decoding a Space Packet from a buffer (133.0 §4.1.2–§4.1.3;
/// SPP-001…SPP-004, API-011, API-019, API-032).
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DecodeDecision {
    /// Input is shorter than the 6-octet primary header or shorter than `6 + data_len`.
    Incomplete(usize),
    /// Packet Version Number is not `000`.
    UnsupportedVersion(u8),
    /// Strict mode rejected an Idle Packet (`APID == 0x7FF`) with Secondary Header Flag set.
    InvalidIdleSecondaryHeader,
    /// Exact mode rejected trailing octets after `expected` (`found > expected`).
    LengthMismatch { expected: usize, found: usize },
    /// Valid packet of `packet_len = 6 + header.data_len` octets.
    Ok {
        header: RawHeader,
        packet_len: usize,
        idle_with_secondary_header: bool,
    },
}

#[cfg(verus_keep_ghost)]
verus! {

/// Field-range invariant of a valid decoded or encodable `RawHeader` (133.0 §4.1.3).
spec fn spec_valid_header(hdr: RawHeader) -> bool {
    hdr.apid <= 0x07FFu16
        && hdr.seq_flags <= 3u8
        && hdr.seq_count <= 0x3FFFu16
        && 1u32 <= hdr.data_len
        && hdr.data_len <= 65_536u32
}

/// Packet Version Number in bits 0–2 of octet 0 (133.0 §4.1.3.2.2).
spec fn spec_decode_version(b0: u8) -> u8 {
    b0 >> 5u8
}

/// Decodes the non-version fields of a 6-octet Space Packet Primary Header (133.0 §4.1.3).
spec fn spec_decode_raw(
    b0: u8,
    b1: u8,
    b2: u8,
    b3: u8,
    b4: u8,
    b5: u8,
) -> RawHeader {
    RawHeader {
        is_tc: ((b0 >> 4u8) & 1u8) != 0u8,
        secondary_header: ((b0 >> 3u8) & 1u8) != 0u8,
        apid: (((b0 & 0x07u8) as u16) << 8u16) | (b1 as u16),
        seq_flags: b2 >> 6u8,
        seq_count: (((b2 & 0x3Fu8) as u16) << 8u16) | (b3 as u16),
        data_len: add((((b4 as u32) << 8u32) | (b5 as u32)), 1u32),
    }
}

/// Mathematical specification of `decode_header_octets` (133.0 §4.1.3; SPP-001, SPP-003).
spec fn spec_decode_header(
    b0: u8,
    b1: u8,
    b2: u8,
    b3: u8,
    b4: u8,
    b5: u8,
) -> Result<RawHeader, u8> {
    let version = spec_decode_version(b0);
    if version != 0u8 {
        Err(version)
    } else {
        Ok(spec_decode_raw(b0, b1, b2, b3, b4, b5))
    }
}

/// Octet 0 of the encoded Primary Header: version (bits 0–2), type (bit 3), secondary header
/// flag (bit 4), and APID high 3 bits (bits 5–7) (133.0 §4.1.3).
spec fn spec_encode_b0(
    version: u8,
    is_tc: bool,
    secondary_header: bool,
    apid: u16,
) -> u8 {
    let type_bit: u8 = if is_tc { 0x10u8 } else { 0u8 };
    let sec_bit: u8 = if secondary_header { 0x08u8 } else { 0u8 };
    ((version & 0x07u8) << 5u8) | type_bit | sec_bit | (((apid >> 8u16) as u8) & 0x07u8)
}

/// Octet 1 of the encoded Primary Header: APID low 8 bits (133.0 §4.1.3.3.4).
spec fn spec_encode_b1(apid: u16) -> u8 {
    (apid & 0xFFu16) as u8
}

/// Octet 2 of the encoded Primary Header: sequence flags (bits 0–1) and sequence count high
/// 6 bits (bits 2–7) (133.0 §4.1.3.4).
spec fn spec_encode_b2(seq_flags: u8, seq_count: u16) -> u8 {
    ((seq_flags & 0x03u8) << 6u8) | (((seq_count >> 8u16) as u8) & 0x3Fu8)
}

/// Octet 3 of the encoded Primary Header: sequence count low 8 bits (133.0 §4.1.3.4.3).
spec fn spec_encode_b3(seq_count: u16) -> u8 {
    (seq_count & 0xFFu16) as u8
}

/// Octet 4 of the encoded Primary Header: Packet Data Length (`data_len - 1`) high 8 bits
/// (133.0 §4.1.3.5).
spec fn spec_encode_b4(data_len: u32) -> u8 {
    ((sub(data_len, 1u32) >> 8u32) & 0xFFu32) as u8
}

/// Octet 5 of the encoded Primary Header: Packet Data Length (`data_len - 1`) low 8 bits
/// (133.0 §4.1.3.5).
spec fn spec_encode_b5(data_len: u32) -> u8 {
    (sub(data_len, 1u32) & 0xFFu32) as u8
}

/// Mathematical specification of `classify_packet_decode` and its exact error precedence
/// (133.0 §4.1.2–§4.1.3; SPP-001…SPP-004, API-011, API-019, API-032).
spec fn spec_classify_packet_decode(
    buf_len: usize,
    header_result: Result<RawHeader, u8>,
    strict: bool,
    exact: bool,
) -> DecodeDecision {
    if buf_len < 6usize {
        DecodeDecision::Incomplete(6usize)
    } else {
        match header_result {
            Err(version) => DecodeDecision::UnsupportedVersion(version),
            Ok(hdr) => {
                let total: usize = (6 + hdr.data_len as int) as usize;
                if buf_len < total {
                    DecodeDecision::Incomplete(total)
                } else if hdr.apid == 0x07FFu16 && hdr.secondary_header && strict {
                    DecodeDecision::InvalidIdleSecondaryHeader
                } else if exact && buf_len != total {
                    DecodeDecision::LengthMismatch {
                        expected: total,
                        found: buf_len,
                    }
                } else {
                    DecodeDecision::Ok {
                        header: hdr,
                        packet_len: total,
                        idle_with_secondary_header: hdr.apid == 0x07FFu16 && hdr.secondary_header,
                    }
                }
            }
        }
    }
}

/// Specification of an encoded Space Packet: the 6-octet primary header followed by
/// `secondary` and `user` (133.0 §4.1; API-020).
spec fn spec_encode_packet(
    hdr: RawHeader,
    secondary: Seq<u8>,
    user: Seq<u8>,
) -> Seq<u8> {
    seq![
        spec_encode_b0(0u8, hdr.is_tc, hdr.secondary_header, hdr.apid),
        spec_encode_b1(hdr.apid),
        spec_encode_b2(hdr.seq_flags, hdr.seq_count),
        spec_encode_b3(hdr.seq_count),
        spec_encode_b4(hdr.data_len),
        spec_encode_b5(hdr.data_len),
    ] + secondary + user
}

/// Proves that the 3-bit Packet Version Number extracted from octet 0 lies in `0..=7`.
proof fn lemma_version_bounds(b0: u8)
    ensures
        (b0 >> 5u8) <= 7u8,
{
    assert((b0 >> 5u8) <= 7u8) by (bit_vector);
}

/// Proves all bit-width bounds and overflow-free `data_len = raw_len + 1` for decoded octets.
proof fn lemma_decode_bounds(b0: u8, b1: u8, b2: u8, b3: u8, b4: u8, b5: u8)
    ensures
        ((((b0 & 0x07u8) as u16) << 8u16) | (b1 as u16)) <= 0x07FFu16,
        (b2 >> 6u8) <= 3u8,
        ((((b2 & 0x3Fu8) as u16) << 8u16) | (b3 as u16)) <= 0x3FFFu16,
        (((b4 as u32) << 8u32) | (b5 as u32)) <= 0xFFFFu32,
        ((((b4 as u32) << 8u32) | (b5 as u32)).wrapping_add(1u32))
            == add((((b4 as u32) << 8u32) | (b5 as u32)), 1u32),
        1u32 <= add((((b4 as u32) << 8u32) | (b5 as u32)), 1u32),
        add((((b4 as u32) << 8u32) | (b5 as u32)), 1u32) <= 65_536u32,
{
    assert(((((b0 & 0x07u8) as u16) << 8u16) | (b1 as u16)) <= 0x07FFu16) by (bit_vector);
    assert((b2 >> 6u8) <= 3u8) by (bit_vector);
    assert(((((b2 & 0x3Fu8) as u16) << 8u16) | (b3 as u16)) <= 0x3FFFu16) by (bit_vector);
    assert((((b4 as u32) << 8u32) | (b5 as u32)) <= 0xFFFFu32) by (bit_vector);
    assert(
        ((((b4 as u32) << 8u32) | (b5 as u32)).wrapping_add(1u32))
            == add((((b4 as u32) << 8u32) | (b5 as u32)), 1u32)
        && 1u32 <= add((((b4 as u32) << 8u32) | (b5 as u32)), 1u32)
        && add((((b4 as u32) << 8u32) | (b5 as u32)), 1u32) <= 65_536u32
    ) by (bit_vector);
}

/// Bridges `data_len.wrapping_sub(1)` to `sub(data_len, 1)` for `1 <= data_len <= 65_536`.
proof fn lemma_wrapping_sub_one_u32(data_len: u32)
    requires
        1u32 <= data_len <= 65_536u32,
    ensures
        data_len.wrapping_sub(1u32) == sub(data_len, 1u32),
        sub(data_len, 1u32) <= 0xFFFFu32,
{
    assert(
        data_len.wrapping_sub(1u32) == sub(data_len, 1u32)
        && sub(data_len, 1u32) <= 0xFFFFu32
    ) by (bit_vector)
        requires
            1u32 <= data_len <= 65_536u32;
}

/// Bridges `6u32.wrapping_add(data_len)` to `add(6u32, data_len)` for `1 <= data_len <= 65_536`.
proof fn lemma_add_header_len_u32(data_len: u32)
    requires
        1u32 <= data_len <= 65_536u32,
    ensures
        6u32.wrapping_add(data_len) == add(6u32, data_len),
        7u32 <= 6u32.wrapping_add(data_len) <= 65_542u32,
{
    assert(
        6u32.wrapping_add(data_len) == add(6u32, data_len)
        && 7u32 <= 6u32.wrapping_add(data_len) <= 65_542u32
    ) by (bit_vector)
        requires
            1u32 <= data_len <= 65_536u32;
}

/// Proves that `decode_header_octets(&encode_header_octets(hdr, 0)) == Ok(hdr)` for every
/// valid `RawHeader` (all `2^45` valid version-0 headers; SPP-001…SPP-003, SPP-009, API-020).
proof fn lemma_encode_then_decode(hdr: RawHeader)
    requires
        spec_valid_header(hdr),
    ensures
        spec_decode_header(
            spec_encode_b0(0u8, hdr.is_tc, hdr.secondary_header, hdr.apid),
            spec_encode_b1(hdr.apid),
            spec_encode_b2(hdr.seq_flags, hdr.seq_count),
            spec_encode_b3(hdr.seq_count),
            spec_encode_b4(hdr.data_len),
            spec_encode_b5(hdr.data_len),
        ) == Ok(hdr),
{
    let t: u8 = if hdr.is_tc { 0x10u8 } else { 0u8 };
    let s: u8 = if hdr.secondary_header { 0x08u8 } else { 0u8 };
    let apid = hdr.apid;
    let seq_flags = hdr.seq_flags;
    let seq_count = hdr.seq_count;
    let data_len = hdr.data_len;
    assert(
        ((((0u8 & 0x07u8) << 5u8) | t | s | (((apid >> 8u16) as u8) & 0x07u8)) >> 5u8) == 0u8
        && (t == 0x10u8 ==> (((((0u8 & 0x07u8) << 5u8) | t | s | (((apid >> 8u16) as u8) & 0x07u8)) >> 4u8) & 1u8) == 1u8)
        && (t == 0u8 ==> (((((0u8 & 0x07u8) << 5u8) | t | s | (((apid >> 8u16) as u8) & 0x07u8)) >> 4u8) & 1u8) == 0u8)
        && (s == 0x08u8 ==> (((((0u8 & 0x07u8) << 5u8) | t | s | (((apid >> 8u16) as u8) & 0x07u8)) >> 3u8) & 1u8) == 1u8)
        && (s == 0u8 ==> (((((0u8 & 0x07u8) << 5u8) | t | s | (((apid >> 8u16) as u8) & 0x07u8)) >> 3u8) & 1u8) == 0u8)
        && ((((((0u8 & 0x07u8) << 5u8) | t | s | (((apid >> 8u16) as u8) & 0x07u8)) & 0x07u8) as u16) << 8u16
            | (((apid & 0xFFu16) as u8) as u16)) == apid
    ) by (bit_vector)
        requires
            t == 0u8 || t == 0x10u8,
            s == 0u8 || s == 0x08u8,
            apid <= 0x07FFu16;
    assert(
        ((((seq_flags & 0x03u8) << 6u8) | (((seq_count >> 8u16) as u8) & 0x3Fu8)) >> 6u8) == seq_flags
        && ((((((seq_flags & 0x03u8) << 6u8) | (((seq_count >> 8u16) as u8) & 0x3Fu8)) & 0x3Fu8) as u16) << 8u16
            | (((seq_count & 0xFFu16) as u8) as u16)) == seq_count
    ) by (bit_vector)
        requires
            seq_flags <= 3u8,
            seq_count <= 0x3FFFu16;
    assert(
        add(
            (((((sub(data_len, 1u32) >> 8u32) & 0xFFu32) as u8) as u32) << 8u32)
                | (((sub(data_len, 1u32) & 0xFFu32) as u8) as u32),
            1u32,
        ) == data_len
    ) by (bit_vector)
        requires
            1u32 <= data_len <= 65_536u32;
}

/// Proves that `encode_header_octets(decode_header_octets(b).unwrap(), 0) == *b` for every
/// 6-octet array `b` with `(b[0] >> 5) == 0` (the inverse direction of the `2^45`-element
/// version-0 header bijection; SPP-001…SPP-003, SPP-009, API-020).
proof fn lemma_decode_then_encode(b0: u8, b1: u8, b2: u8, b3: u8, b4: u8, b5: u8)
    requires
        spec_decode_version(b0) == 0u8,
    ensures
        spec_valid_header(spec_decode_raw(b0, b1, b2, b3, b4, b5)),
        spec_encode_b0(
            0u8,
            spec_decode_raw(b0, b1, b2, b3, b4, b5).is_tc,
            spec_decode_raw(b0, b1, b2, b3, b4, b5).secondary_header,
            spec_decode_raw(b0, b1, b2, b3, b4, b5).apid,
        ) == b0,
        spec_encode_b1(spec_decode_raw(b0, b1, b2, b3, b4, b5).apid) == b1,
        spec_encode_b2(
            spec_decode_raw(b0, b1, b2, b3, b4, b5).seq_flags,
            spec_decode_raw(b0, b1, b2, b3, b4, b5).seq_count,
        ) == b2,
        spec_encode_b3(spec_decode_raw(b0, b1, b2, b3, b4, b5).seq_count) == b3,
        spec_encode_b4(spec_decode_raw(b0, b1, b2, b3, b4, b5).data_len) == b4,
        spec_encode_b5(spec_decode_raw(b0, b1, b2, b3, b4, b5).data_len) == b5,
{
    lemma_decode_bounds(b0, b1, b2, b3, b4, b5);
    let hdr = spec_decode_raw(b0, b1, b2, b3, b4, b5);
    let t: u8 = if hdr.is_tc { 0x10u8 } else { 0u8 };
    let s: u8 = if hdr.secondary_header { 0x08u8 } else { 0u8 };
    assert(
        (((b0 >> 4u8) & 1u8) == 0u8 ==> (b0 & 0x10u8) == 0u8)
        && (((b0 >> 4u8) & 1u8) != 0u8 ==> (b0 & 0x10u8) == 0x10u8)
        && (((b0 >> 3u8) & 1u8) == 0u8 ==> (b0 & 0x08u8) == 0u8)
        && (((b0 >> 3u8) & 1u8) != 0u8 ==> (b0 & 0x08u8) == 0x08u8)
    ) by (bit_vector);
    assert(t == (b0 & 0x10u8));
    assert(s == (b0 & 0x08u8));
    let apid = hdr.apid;
    assert(
        (((0u8 & 0x07u8) << 5u8) | t | s | (((apid >> 8u16) as u8) & 0x07u8)) == b0
        && ((apid & 0xFFu16) as u8) == b1
    ) by (bit_vector)
        requires
            (b0 >> 5u8) == 0u8,
            t == (b0 & 0x10u8),
            s == (b0 & 0x08u8),
            apid == ((((b0 & 0x07u8) as u16) << 8u16) | (b1 as u16));
    assert(
        ((((b2 >> 6u8) & 0x03u8) << 6u8)
            | (((((((b2 & 0x3Fu8) as u16) << 8u16) | (b3 as u16)) >> 8u16) as u8) & 0x3Fu8)) == b2
        && ((((((b2 & 0x3Fu8) as u16) << 8u16) | (b3 as u16)) & 0xFFu16) as u8) == b3
    ) by (bit_vector);
    assert(
        ((sub(add((((b4 as u32) << 8u32) | (b5 as u32)), 1u32), 1u32) >> 8u32) & 0xFFu32) as u8 == b4
        && (sub(add((((b4 as u32) << 8u32) | (b5 as u32)), 1u32), 1u32) & 0xFFu32) as u8 == b5
    ) by (bit_vector);
}

/// Proves API-023: an unfinished two-phase writer header (`version == 0b111`) always fails
/// `decode_header_octets` with `Err(0b111)` (`UnsupportedVersion`) for every valid `RawHeader`.
proof fn lemma_unfinished_version_rejected(hdr: RawHeader)
    requires
        spec_valid_header(hdr),
    ensures
        spec_decode_header(
            spec_encode_b0(7u8, hdr.is_tc, hdr.secondary_header, hdr.apid),
            spec_encode_b1(hdr.apid),
            spec_encode_b2(hdr.seq_flags, hdr.seq_count),
            spec_encode_b3(hdr.seq_count),
            spec_encode_b4(hdr.data_len),
            spec_encode_b5(hdr.data_len),
        ) == Err(7u8),
{
    let t: u8 = if hdr.is_tc { 0x10u8 } else { 0u8 };
    let s: u8 = if hdr.secondary_header { 0x08u8 } else { 0u8 };
    let apid = hdr.apid;
    assert(
        ((((7u8 & 0x07u8) << 5u8) | t | s | (((apid >> 8u16) as u8) & 0x07u8)) >> 5u8) == 7u8
    ) by (bit_vector)
        requires
            t == 0u8 || t == 0x10u8,
            s == 0u8 || s == 0x08u8,
            apid <= 0x07FFu16;
}

/// Unbounded packet encode → decode round-trip proof (no length bound on `data_len` in
/// `1..=65_536`): encoding a valid `RawHeader` followed by `secondary` and `user` into
/// `out[..6 + data_len]` decodes back to `Ok` with the exact same `RawHeader`,
/// `packet_len == 6 + data_len`, and byte-for-byte identical data field `out[6..6 + data_len]`
/// (133.0 §4.1; SPP-001…SPP-004, API-011, API-019, API-020).
proof fn lemma_packet_encode_decode_roundtrip(
    hdr: RawHeader,
    secondary: Seq<u8>,
    user: Seq<u8>,
    out: Seq<u8>,
    strict: bool,
    exact: bool,
)
    requires
        spec_valid_header(hdr),
        hdr.data_len as int == secondary.len() + user.len(),
        hdr.secondary_header <==> (secondary.len() > 0),
        !(hdr.apid == 0x07FFu16 && hdr.secondary_header),
        out.len() <= usize::MAX,
        if exact {
            out.len() == 6 + hdr.data_len as int
        } else {
            out.len() >= 6 + hdr.data_len as int
        },
        out.subrange(0, 6 + hdr.data_len as int) =~= spec_encode_packet(hdr, secondary, user),
    ensures
        spec_classify_packet_decode(
            out.len() as usize,
            spec_decode_header(out[0], out[1], out[2], out[3], out[4], out[5]),
            strict,
            exact,
        ) == (DecodeDecision::Ok {
            header: hdr,
            packet_len: (6 + hdr.data_len as int) as usize,
            idle_with_secondary_header: false,
        }),
        out.subrange(6, 6 + hdr.data_len as int) =~= secondary + user,
{
    let encoded = spec_encode_packet(hdr, secondary, user);
    assert(encoded.len() == 6 + hdr.data_len as int);
    assert(out[0] == encoded[0]);
    assert(out[1] == encoded[1]);
    assert(out[2] == encoded[2]);
    assert(out[3] == encoded[3]);
    assert(out[4] == encoded[4]);
    assert(out[5] == encoded[5]);
    lemma_encode_then_decode(hdr);
    assert forall|i: int| 0 <= i < hdr.data_len as int implies
        out.subrange(6, 6 + hdr.data_len as int)[i] == (secondary + user)[i]
    by {
        assert(out.subrange(0, 6 + hdr.data_len as int)[6 + i] == encoded[6 + i]);
    }
    assert(out.subrange(6, 6 + hdr.data_len as int) =~= secondary + user);
}

} // verus!

/// Decodes the 6-octet Space Packet Primary Header into a [`RawHeader`], returning
/// `Err(version)` when Packet Version Number != `000` (133.0 §4.1.3; SPP-001…SPP-003, SPP-009,
/// GEN-020, GEN-051, GEN-053).
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    ensures
        res == spec_decode_header(h[0], h[1], h[2], h[3], h[4], h[5]),
        match res {
            Ok(hdr) => spec_decode_version(h[0]) == 0u8 && spec_valid_header(hdr),
            Err(v) => v == spec_decode_version(h[0]) && v != 0u8 && v <= 7u8,
        },
))]
#[expect(
    clippy::as_conversions,
    reason = "u8 to u16 and u8 to u32 are widening and lossless in const fn"
)]
pub(crate) const fn decode_header_octets(h: [u8; 6]) -> Result<RawHeader, u8> {
    let b0 = h[0];
    let b1 = h[1];
    let b2 = h[2];
    let b3 = h[3];
    let b4 = h[4];
    let b5 = h[5];
    let version = b0 >> 5;
    if version != 0 {
        #[cfg(verus_keep_ghost)]
        proof! {
            lemma_version_bounds(b0);
        }
        return Err(version);
    }
    let is_tc = ((b0 >> 4) & 1) != 0;
    let secondary_header = ((b0 >> 3) & 1) != 0;
    let apid = (((b0 & 0x07) as u16) << 8) | (b1 as u16);
    let seq_flags = b2 >> 6;
    let seq_count = (((b2 & 0x3F) as u16) << 8) | (b3 as u16);
    let raw_len = ((b4 as u32) << 8) | (b5 as u32);
    // wrap: cannot overflow, 16-bit wire length field + 1 <= 65_536 fits in u32 (133.0 §4.1.3.5.3)
    let data_len = raw_len.wrapping_add(1);
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_decode_bounds(b0, b1, b2, b3, b4, b5);
    }
    Ok(RawHeader {
        is_tc,
        secondary_header,
        apid,
        seq_flags,
        seq_count,
        data_len,
    })
}

/// Encodes a valid [`RawHeader`] with 3-bit `version` into 6 big-endian wire octets
/// (133.0 §4.1.3; SPP-001…SPP-003, SPP-009, API-020, API-023, GEN-020, GEN-051, GEN-053).
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    requires
        spec_valid_header(hdr),
        version <= 7u8,
    ensures
        res[0] == spec_encode_b0(version, hdr.is_tc, hdr.secondary_header, hdr.apid),
        res[1] == spec_encode_b1(hdr.apid),
        res[2] == spec_encode_b2(hdr.seq_flags, hdr.seq_count),
        res[3] == spec_encode_b3(hdr.seq_count),
        res[4] == spec_encode_b4(hdr.data_len),
        res[5] == spec_encode_b5(hdr.data_len),
        version == 0u8 ==> spec_decode_header(res[0], res[1], res[2], res[3], res[4], res[5]) == Ok(hdr),
        version == 7u8 ==> spec_decode_header(res[0], res[1], res[2], res[3], res[4], res[5]) == Err(7u8),
))]
#[expect(
    clippy::as_conversions,
    reason = "each narrowed octet is explicitly masked to 8 bits or shifted from a 16-bit field"
)]
pub(crate) const fn encode_header_octets(hdr: RawHeader, version: u8) -> [u8; 6] {
    let type_bit: u8 = if hdr.is_tc { 0x10 } else { 0 };
    let sec_bit: u8 = if hdr.secondary_header { 0x08 } else { 0 };
    let b0 = ((version & 0x07) << 5) | type_bit | sec_bit | (((hdr.apid >> 8) as u8) & 0x07);
    let b1 = (hdr.apid & 0xFF) as u8;
    let b2 = ((hdr.seq_flags & 0x03) << 6) | (((hdr.seq_count >> 8) as u8) & 0x3F);
    let b3 = (hdr.seq_count & 0xFF) as u8;
    // wrap: cannot overflow, `hdr.data_len` is validated in `1..=65_536` (133.0 §4.1.3.5.3)
    let wire_len = hdr.data_len.wrapping_sub(1);
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_wrapping_sub_one_u32(hdr.data_len);
        if version == 0u8 {
            lemma_encode_then_decode(hdr);
        }
        if version == 7u8 {
            lemma_unfinished_version_rejected(hdr);
        }
    }
    let b4 = ((wire_len >> 8) & 0xFF) as u8;
    let b5 = (wire_len & 0xFF) as u8;
    [b0, b1, b2, b3, b4, b5]
}

/// Classifies a Space Packet decode attempt with exact CCSDS error precedence
/// (133.0 §4.1.2–§4.1.3; SPP-001…SPP-004, API-011, API-019, API-032, GEN-020).
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    requires
        match header_result {
            Ok(hdr) => spec_valid_header(hdr),
            Err(v) => v <= 7u8,
        },
    ensures
        res == spec_classify_packet_decode(buf_len, header_result, strict, exact),
        match res {
            DecodeDecision::Ok { header, packet_len, idle_with_secondary_header } =>
                spec_valid_header(header)
                && packet_len as int == 6 + header.data_len as int
                && 6usize < packet_len
                && packet_len <= buf_len
                && (exact ==> packet_len == buf_len)
                && (idle_with_secondary_header <==> (header.apid == 0x07FFu16 && header.secondary_header))
                && (strict ==> !idle_with_secondary_header),
            _ => true,
        },
))]
#[expect(
    clippy::as_conversions,
    reason = "total_u32 is in 7..=65_542, which widens losslessly to usize on all 32- and 64-bit targets"
)]
pub(crate) const fn classify_packet_decode(
    buf_len: usize,
    header_result: Result<RawHeader, u8>,
    strict: bool,
    exact: bool,
) -> DecodeDecision {
    if buf_len < 6 {
        return DecodeDecision::Incomplete(6);
    }
    let hdr = match header_result {
        Ok(hdr) => hdr,
        Err(version) => return DecodeDecision::UnsupportedVersion(version),
    };
    // wrap: cannot overflow, 6 + data_len <= 65_542 fits in u32 (133.0 §4.1.2.2)
    let total_u32 = 6_u32.wrapping_add(hdr.data_len);
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_add_header_len_u32(hdr.data_len);
    }
    let total = total_u32 as usize;
    if buf_len < total {
        return DecodeDecision::Incomplete(total);
    }
    let idle_with_secondary_header = hdr.apid == 0x07FF && hdr.secondary_header;
    if idle_with_secondary_header && strict {
        return DecodeDecision::InvalidIdleSecondaryHeader;
    }
    if exact && buf_len != total {
        return DecodeDecision::LengthMismatch {
            expected: total,
            found: buf_len,
        };
    }
    DecodeDecision::Ok {
        header: hdr,
        packet_len: total,
        idle_with_secondary_header,
    }
}
