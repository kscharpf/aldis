//! Verified SDLS sequence-number width, rollover refusal, anti-replay window, and big-endian
//! counter codec kernel (CCSDS 355.0-B-2 §4.1.1.3–4, §4.2.3.4, §4.2.4.4; API-070, API-073,
//! API-074, GEN-020; OI-42 option (b), OI-85).
//!
//! This module is compiled directly into `aldis-sdls` (`no_std`, zero external dependencies) and
//! verified directly by Verus (`verus --edition=2024 --crate-type=lib
//! crates/aldis-sdls/src/kernel.rs`) under `cfg(verus_keep_ghost)`.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

/// Mathematical power of two `2^n`.
pub open spec fn pow2(n: nat) -> nat
    decreases n,
{
    if n == 0 {
        1
    } else {
        2 * pow2((n - 1) as nat)
    }
}

/// Exact unbounded-integer anti-replay acceptance predicate: `received in (managed_sn, managed_sn + window]`.
pub open spec fn spec_accepts(managed_sn: u128, received: u128, window: u64) -> bool {
    (managed_sn as int) < (received as int)
        && (received as int) <= (managed_sn as int) + (window as int)
}

/// Mathematical big-endian unsigned value of a 16-octet array.
pub open spec fn spec_decode_be(bytes: [u8; 16]) -> int {
    (((((((((((((((bytes@[0] as int) * 256 + bytes@[1] as int) * 256 + bytes@[2] as int) * 256
        + bytes@[3] as int) * 256 + bytes@[4] as int) * 256 + bytes@[5] as int) * 256
        + bytes@[6] as int) * 256 + bytes@[7] as int) * 256 + bytes@[8] as int) * 256
        + bytes@[9] as int) * 256 + bytes@[10] as int) * 256 + bytes@[11] as int) * 256
        + bytes@[12] as int) * 256 + bytes@[13] as int) * 256 + bytes@[14] as int) * 256
        + bytes@[15] as int
}

proof fn lemma_pow2_8_step(k: nat)
    requires
        k >= 1,
    ensures
        pow2(8 * k) == 256 * pow2(8 * ((k - 1) as nat)),
{
    let base: nat = 8 * ((k - 1) as nat);
    assert(pow2(base + 1) == 2 * pow2(base));
    assert(pow2(base + 2) == 4 * pow2(base));
    assert(pow2(base + 3) == 8 * pow2(base));
    assert(pow2(base + 4) == 16 * pow2(base));
    assert(pow2(base + 5) == 32 * pow2(base));
    assert(pow2(base + 6) == 64 * pow2(base));
    assert(pow2(base + 7) == 128 * pow2(base));
    assert(pow2(base + 8) == 256 * pow2(base));
    assert(8 * k == base + 8);
}

proof fn lemma_pow2_octets_table()
    ensures
        pow2(8) == 0x100int,
        pow2(16) == 0x1_0000int,
        pow2(24) == 0x100_0000int,
        pow2(32) == 0x1_0000_0000int,
        pow2(40) == 0x100_0000_0000int,
        pow2(48) == 0x1_0000_0000_0000int,
        pow2(56) == 0x100_0000_0000_0000int,
        pow2(64) == 0x1_0000_0000_0000_0000int,
        pow2(72) == 0x100_0000_0000_0000_0000int,
        pow2(80) == 0x1_0000_0000_0000_0000_0000int,
        pow2(88) == 0x100_0000_0000_0000_0000_0000int,
        pow2(96) == 0x1_0000_0000_0000_0000_0000_0000int,
        pow2(104) == 0x100_0000_0000_0000_0000_0000_0000int,
        pow2(112) == 0x1_0000_0000_0000_0000_0000_0000_0000int,
        pow2(120) == 0x100_0000_0000_0000_0000_0000_0000_0000int,
        pow2(128) == 0x1_0000_0000_0000_0000_0000_0000_0000_0000int,
{
    assert(pow2(0) == 1);
    lemma_pow2_8_step(1);
    lemma_pow2_8_step(2);
    lemma_pow2_8_step(3);
    lemma_pow2_8_step(4);
    lemma_pow2_8_step(5);
    lemma_pow2_8_step(6);
    lemma_pow2_8_step(7);
    lemma_pow2_8_step(8);
    lemma_pow2_8_step(9);
    lemma_pow2_8_step(10);
    lemma_pow2_8_step(11);
    lemma_pow2_8_step(12);
    lemma_pow2_8_step(13);
    lemma_pow2_8_step(14);
    lemma_pow2_8_step(15);
    lemma_pow2_8_step(16);
}

/// Replay rejection: any sequence number at or below `managed_sn` is rejected (355.0-B-2 §4.2.4.4 h).
proof fn lemma_replay_rejection(managed_sn: u128, received: u128, window: u64)
    requires
        window >= 1,
        received <= managed_sn,
    ensures
        !spec_accepts(managed_sn, received, window),
{
}

/// Window monotonicity: accepting `r` advances the floor strictly above `m`, rejects `r` itself
/// on replay, and rejects every sequence number `x <= m` (355.0-B-2 §4.2.4.4 g–i).
proof fn lemma_window_monotonicity(m: u128, r: u128, w: u64)
    requires
        w >= 1,
        spec_accepts(m, r, w),
    ensures
        r > m,
        !spec_accepts(r, r, w),
        forall|x: u128| x <= m ==> !spec_accepts(r, x, w),
{
}

/// Leading zeros of a big-endian encoding: if `spec_decode_be(encoded) == value < 2^(8 * octets)`
/// for `octets in 1..=16`, then all leading `16 - octets` octets are zero.
proof fn lemma_encode_be_leading_zeros(value: u128, octets: usize, encoded: [u8; 16])
    requires
        1 <= octets <= 16,
        (value as int) < pow2(8 * octets as nat),
        spec_decode_be(encoded) == value as int,
    ensures
        forall|i: int| 0 <= i < 16 - octets as int ==> (#[trigger] encoded@[i]) == 0u8,
{
    lemma_pow2_octets_table();
    assert(octets == 1 || octets == 2 || octets == 3 || octets == 4 || octets == 5 || octets == 6
        || octets == 7 || octets == 8 || octets == 9 || octets == 10 || octets == 11
        || octets == 12 || octets == 13 || octets == 14 || octets == 15 || octets == 16);
    assert forall|i: int| 0 <= i < 16 - octets as int implies (#[trigger] encoded@[i]) == 0u8 by {
        assert(i == 0 || i == 1 || i == 2 || i == 3 || i == 4 || i == 5 || i == 6 || i == 7
            || i == 8 || i == 9 || i == 10 || i == 11 || i == 12 || i == 13 || i == 14);
    }
}

/// Upper bound of a big-endian decoding: if the leading `16 - octets` octets are zero for
/// `octets in 1..=16`, then `spec_decode_be(bytes) < 2^(8 * octets)`.
proof fn lemma_decode_be_bounded(bytes: [u8; 16], octets: usize)
    requires
        1 <= octets <= 16,
        forall|i: int| 0 <= i < 16 - octets as int ==> (#[trigger] bytes@[i]) == 0u8,
    ensures
        spec_decode_be(bytes) < pow2(8 * octets as nat),
{
    lemma_pow2_octets_table();
    assert(octets == 1 || octets == 2 || octets == 3 || octets == 4 || octets == 5 || octets == 6
        || octets == 7 || octets == 8 || octets == 9 || octets == 10 || octets == 11
        || octets == 12 || octets == 13 || octets == 14 || octets == 15 || octets == 16);
    assert(bytes@[0] >= 0u8 && bytes@[1] >= 0u8 && bytes@[2] >= 0u8 && bytes@[3] >= 0u8);
    assert(bytes@[4] >= 0u8 && bytes@[5] >= 0u8 && bytes@[6] >= 0u8 && bytes@[7] >= 0u8);
    assert(bytes@[8] >= 0u8 && bytes@[9] >= 0u8 && bytes@[10] >= 0u8 && bytes@[11] >= 0u8);
    assert(bytes@[12] >= 0u8 && bytes@[13] >= 0u8 && bytes@[14] >= 0u8 && bytes@[15] >= 0u8);
}

/// Big-endian round-trip for any counter width `1..=16` octets: encoding a value that fits in
/// `octets` bytes zeroes the leading `16 - octets` bytes and decodes back to the exact value.
proof fn lemma_be_round_trip(value: u128, octets: usize, encoded: [u8; 16], decoded: u128)
    requires
        1 <= octets <= 16,
        (value as int) <= pow2(8 * octets as nat) - 1,
        spec_decode_be(encoded) == value as int,
        decoded as int == spec_decode_be(encoded),
    ensures
        decoded == value,
        forall|i: int| 0 <= i < 16 - octets as int ==> (#[trigger] encoded@[i]) == 0u8,
{
    lemma_encode_be_leading_zeros(value, octets, encoded);
}

} // verus!

/// Maximum unsigned integer representable in `octets` bytes (`1..=16`; 355.0-B-2 §4.1.1.3–4).
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    ensures
        match res {
            Some(m) => 1 <= octets <= 16 && m as int == pow2(8 * octets as nat) - 1,
            None => octets == 0 || octets > 16,
        }
))]
pub(crate) const fn max_for_octets(octets: usize) -> Option<u128> {
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_pow2_octets_table();
    }
    match octets {
        1 => Some(0xFF),
        2 => Some(0xFFFF),
        3 => Some(0xFF_FFFF),
        4 => Some(0xFFFF_FFFF),
        5 => Some(0xFF_FFFF_FFFF),
        6 => Some(0xFFFF_FFFF_FFFF),
        7 => Some(0xFF_FFFF_FFFF_FFFF),
        8 => Some(0xFFFF_FFFF_FFFF_FFFF),
        9 => Some(0xFF_FFFF_FFFF_FFFF_FFFF),
        10 => Some(0xFFFF_FFFF_FFFF_FFFF_FFFF),
        11 => Some(0xFF_FFFF_FFFF_FFFF_FFFF_FFFF),
        12 => Some(0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF),
        13 => Some(0xFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF),
        14 => Some(0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF),
        15 => Some(0xFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF),
        16 => Some(u128::MAX),
        _ => None,
    }
}

/// Increments `sn` by one without ever rolling over past `octets` bytes (355.0-B-2 §4.2.3.4 a).
///
/// Refusing rollover prevents silent AES-GCM nonce reuse.
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    ensures
        match res {
            Some(next) => {
                1 <= octets <= 16
                && (sn as int) < pow2(8 * octets as nat) - 1
                && (next as int) == (sn as int) + 1
                && (next as int) <= pow2(8 * octets as nat) - 1
            }
            None => {
                octets == 0 || octets > 16 || (sn as int) >= pow2(8 * octets as nat) - 1
            }
        }
))]
pub(crate) const fn checked_next(sn: u128, octets: usize) -> Option<u128> {
    let Some(limit) = max_for_octets(octets) else {
        return None;
    };
    if sn >= limit {
        return None;
    }
    Some(sn.saturating_add(1))
}

/// Checks whether `received` lies strictly inside `(managed_sn, managed_sn + window]` without
/// `u128` overflow even when `managed_sn + window >= 2^128` (355.0-B-2 §4.2.4.4 g–i).
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    requires window >= 1,
    ensures res <==> spec_accepts(managed_sn, received, window),
))]
#[expect(
    clippy::as_conversions,
    reason = "u64 widens losslessly to u128 in const fn"
)]
pub(crate) const fn accepts(managed_sn: u128, received: u128, window: u64) -> bool {
    if received <= managed_sn {
        return false;
    }
    let diff = received.saturating_sub(managed_sn);
    diff <= (window as u128)
}

/// Encodes `value` into 16 big-endian octets (355.0-B-2 §4.1.1.3–4).
///
/// When `value < 2^(8 * octets)` for `octets in 1..=16`, `lemma_encode_be_leading_zeros` proves
/// that the leading `16 - octets` octets are zero so the low `octets` bytes carry the exact
/// big-endian representation.
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    ensures
        spec_decode_be(res) == value as int,
))]
#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "value % 256 is in 0..=255 and fits losslessly in u8"
)]
pub(crate) const fn encode_be_array(value: u128) -> [u8; 16] {
    let b15 = (value % 256) as u8;
    let v14 = value / 256;
    let b14 = (v14 % 256) as u8;
    let v13 = v14 / 256;
    let b13 = (v13 % 256) as u8;
    let v12 = v13 / 256;
    let b12 = (v12 % 256) as u8;
    let v11 = v12 / 256;
    let b11 = (v11 % 256) as u8;
    let v10 = v11 / 256;
    let b10 = (v10 % 256) as u8;
    let v9 = v10 / 256;
    let b9 = (v9 % 256) as u8;
    let v8 = v9 / 256;
    let b8 = (v8 % 256) as u8;
    let v7 = v8 / 256;
    let b7 = (v7 % 256) as u8;
    let v6 = v7 / 256;
    let b6 = (v6 % 256) as u8;
    let v5 = v6 / 256;
    let b5 = (v5 % 256) as u8;
    let v4 = v5 / 256;
    let b4 = (v4 % 256) as u8;
    let v3 = v4 / 256;
    let b3 = (v3 % 256) as u8;
    let v2 = v3 / 256;
    let b2 = (v2 % 256) as u8;
    let v1 = v2 / 256;
    let b1 = (v1 % 256) as u8;
    let v0 = v1 / 256;
    let b0 = (v0 % 256) as u8;
    let res = [
        b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15,
    ];
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(v0 < 256);
        assert(spec_decode_be(res) == value as int);
    }
    res
}

/// Decodes 16 big-endian octets into a `u128` (355.0-B-2 §4.1.1.3–4).
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    ensures
        res as int == spec_decode_be(bytes),
))]
#[expect(
    clippy::as_conversions,
    reason = "u8 widens losslessly to u128 in const fn"
)]
pub(crate) const fn decode_be_array(bytes: [u8; 16]) -> u128 {
    let mut acc: u128 = bytes[0] as u128;
    acc = acc.saturating_mul(256).saturating_add(bytes[1] as u128);
    acc = acc.saturating_mul(256).saturating_add(bytes[2] as u128);
    acc = acc.saturating_mul(256).saturating_add(bytes[3] as u128);
    acc = acc.saturating_mul(256).saturating_add(bytes[4] as u128);
    acc = acc.saturating_mul(256).saturating_add(bytes[5] as u128);
    acc = acc.saturating_mul(256).saturating_add(bytes[6] as u128);
    acc = acc.saturating_mul(256).saturating_add(bytes[7] as u128);
    acc = acc.saturating_mul(256).saturating_add(bytes[8] as u128);
    acc = acc.saturating_mul(256).saturating_add(bytes[9] as u128);
    acc = acc.saturating_mul(256).saturating_add(bytes[10] as u128);
    acc = acc.saturating_mul(256).saturating_add(bytes[11] as u128);
    acc = acc.saturating_mul(256).saturating_add(bytes[12] as u128);
    acc = acc.saturating_mul(256).saturating_add(bytes[13] as u128);
    acc = acc.saturating_mul(256).saturating_add(bytes[14] as u128);
    acc = acc.saturating_mul(256).saturating_add(bytes[15] as u128);
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(acc as int == spec_decode_be(bytes));
    }
    acc
}
