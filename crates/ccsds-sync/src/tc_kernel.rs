//! Verified CCSDS 231.0-B-4 TC BCH(63,56) coding and TC 255-bit pseudo-randomizer kernel
//! (CCSDS 231.0-B-4 §3.2–§3.5, §5.2.4.1, §6.2; SYNC-021, SYNC-022, SYNC-023, SYNC-025, GEN-020;
//! OI-42 option (b)).
//!
//! This module is compiled directly into `ccsds-sync` (`no_std`, zero external dependencies) and
//! verified directly by Verus (`verus --edition=2024 --crate-type=lib
//! crates/ccsds-sync/src/tc_kernel.rs`) under `cfg(verus_keep_ghost)`.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Generator polynomial remainder bits for $g(x) = x^7 + x^6 + x^2 + 1$: `0b100_0101` (`0x45`).
const BCH_POLY: u8 = 0x45;

/// Tail Sequence syndrome `0x43` ($x^6 + x + 1$, the unique non-zero odd-weight 7-bit value that
/// is not a single-bit error syndrome of the (63,56) BCH code; 231.0-B-4 §5.2.4.1).
#[cfg(test)]
pub(crate) const TAIL_SYNDROME: u8 = 0x43;

/// Sentinel returned by [`bch_error_pos`] when a syndrome is zero or uncorrectable.
pub(crate) const NO_SINGLE_BIT_ERROR: u8 = 0xFF;

/// Single-bit error lookup table: maps a 7-bit syndrome `0..128` to the unique bit position
/// `0..63` (where `0` is `I0`, MSB of octet 0, and `62` is `P6`, bit 1 of octet 7), or
/// [`NO_SINGLE_BIT_ERROR`] (`0xFF`) for syndrome `0`, even-weight syndromes, and `0x43`.
const SYNDROME_TO_BIT: [u8; 128] = build_syndrome_table();

/// Lossless `u8` to `usize` widening usable in `const fn`.
#[inline]
#[expect(
    clippy::as_conversions,
    reason = "lossless u8 to usize widening in const fn"
)]
const fn u8_to_usize(x: u8) -> usize {
    x as usize
}

/// Builds the 128-entry syndrome-to-bit-position lookup table at compile time.
const fn build_syndrome_table() -> [u8; 128] {
    let mut table = [NO_SINGLE_BIT_ERROR; 128];
    // Bit k = 62 (P6, x^0) has syndrome 1; bit k has syndrome x^(62 - k) mod g(x).
    let mut syn: u8 = 1;
    let mut i: u8 = 0;
    // bound: 63 iterations (i = 0..63, one per BCH codeword bit)
    while i < 63 {
        let bit_pos = 62u8.saturating_sub(i);
        #[expect(
            clippy::indexing_slicing,
            reason = "const table builder: syn is masked to 7 bits (< 128)"
        )]
        {
            table[u8_to_usize(syn)] = bit_pos;
        }
        let carry = (syn & 0x40) != 0;
        syn = (syn << 1) & 0x7F;
        if carry {
            syn ^= BCH_POLY;
        }
        i = i.saturating_add(1);
    }
    table
}

#[cfg(verus_keep_ghost)]
verus! {

/// One-bit LFSR division step for $g(x) = x^7 + x^6 + x^2 + 1$.
pub open spec fn spec_bch_step_bit(rem: u8, bit: u8) -> u8 {
    let fb = ((rem >> 6u8) & 1u8) ^ (bit & 1u8);
    let shifted = (rem << 1u8) & 0x7Fu8;
    if fb != 0u8 {
        shifted ^ 0x45u8
    } else {
        shifted
    }
}

/// One-octet BCH parity update (MSB first).
pub open spec fn spec_bch_step_byte(rem: u8, byte: u8) -> u8 {
    let r0 = spec_bch_step_bit(rem, (byte >> 7u8) & 1u8);
    let r1 = spec_bch_step_bit(r0, (byte >> 6u8) & 1u8);
    let r2 = spec_bch_step_bit(r1, (byte >> 5u8) & 1u8);
    let r3 = spec_bch_step_bit(r2, (byte >> 4u8) & 1u8);
    let r4 = spec_bch_step_bit(r3, (byte >> 3u8) & 1u8);
    let r5 = spec_bch_step_bit(r4, (byte >> 2u8) & 1u8);
    let r6 = spec_bch_step_bit(r5, (byte >> 1u8) & 1u8);
    spec_bch_step_bit(r6, byte & 1u8)
}

/// Spec 7-bit BCH parity remainder of 7 information octets.
pub open spec fn spec_bch_parity(info: [u8; 7]) -> u8 {
    let r0 = spec_bch_step_byte(0u8, info@[0]);
    let r1 = spec_bch_step_byte(r0, info@[1]);
    let r2 = spec_bch_step_byte(r1, info@[2]);
    let r3 = spec_bch_step_byte(r2, info@[3]);
    let r4 = spec_bch_step_byte(r3, info@[4]);
    let r5 = spec_bch_step_byte(r4, info@[5]);
    spec_bch_step_byte(r5, info@[6])
}

/// Spec 7-bit syndrome of an 8-octet BCH codeword (complemented parity in bits 7..1 of octet 7;
/// filler bit F0 in bit 0 is ignored).
pub open spec fn spec_bch_syndrome(cw: [u8; 8]) -> u8 {
    let info: [u8; 7] = [cw@[0], cw@[1], cw@[2], cw@[3], cw@[4], cw@[5], cw@[6]];
    let parity = (cw@[7] >> 1u8) ^ 0x7Fu8;
    spec_bch_parity(info) ^ parity
}

/// Spec parity weight mod 2 of a 7-bit syndrome (equal to `S(1)` in GF(2)).
pub open spec fn spec_bit_parity(s: u8) -> u8 {
    ((s & 1u8) ^ ((s >> 1u8) & 1u8) ^ ((s >> 2u8) & 1u8) ^ ((s >> 3u8) & 1u8)
        ^ ((s >> 4u8) & 1u8) ^ ((s >> 5u8) & 1u8) ^ ((s >> 6u8) & 1u8)) & 1u8
}

/// Spec single-bit syndrome $x^{62 - k} \bmod g(x)$ for bit position `k` (`0..63`), computed
/// recursively from `k = 62` (`1`) down to `0`.
pub open spec fn spec_single_bit_syndrome(k: int) -> u8
    decreases (62 - k),
{
    if k >= 62 {
        1u8
    } else {
        let prev = spec_single_bit_syndrome(k + 1);
        let shifted = (prev << 1u8) & 0x7Fu8;
        if (prev & 0x40u8) != 0u8 {
            shifted ^ 0x45u8
        } else {
            shifted
        }
    }
}

/// One bit step of the TC 255-bit Bit Transition Generator:
/// $h(x) = x^8 + x^6 + x^4 + x^3 + x^2 + x + 1$ (231.0-B-4 §6.2).
pub open spec fn spec_tc_btg_step_bit(reg: u8) -> u8 {
    let fb = (reg ^ (reg >> 1u8) ^ (reg >> 2u8) ^ (reg >> 3u8) ^ (reg >> 4u8) ^ (reg >> 6u8)) & 1u8;
    (reg >> 1u8) | (fb << 7u8)
}

/// Linearity of a single BCH bit step over GF(2).
proof fn lemma_bch_step_bit_linear(r1: u8, b1: u8, r2: u8, b2: u8)
    requires
        r1 < 128u8,
        r2 < 128u8,
    ensures
        spec_bch_step_bit(r1 ^ r2, b1 ^ b2) == (spec_bch_step_bit(r1, b1) ^ spec_bch_step_bit(r2, b2)),
        spec_bch_step_bit(r1, b1) < 128u8,
{
    assert(spec_bch_step_bit(r1 ^ r2, b1 ^ b2) == (spec_bch_step_bit(r1, b1) ^ spec_bch_step_bit(r2, b2))) by (bit_vector)
        requires
            r1 < 128u8,
            r2 < 128u8;
    assert(spec_bch_step_bit(r1, b1) < 128u8) by (bit_vector)
        requires
            r1 < 128u8;
}

/// Linearity of a single BCH octet step over GF(2).
proof fn lemma_bch_step_byte_linear(r1: u8, x1: u8, r2: u8, x2: u8)
    requires
        r1 < 128u8,
        r2 < 128u8,
    ensures
        spec_bch_step_byte(r1 ^ r2, x1 ^ x2) == (spec_bch_step_byte(r1, x1) ^ spec_bch_step_byte(r2, x2)),
        spec_bch_step_byte(r1, x1) < 128u8,
{
    let mut a = r1;
    let mut b = r2;
    lemma_bch_step_bit_linear(a, (x1 >> 7u8) & 1u8, b, (x2 >> 7u8) & 1u8);
    assert((((x1 ^ x2) >> 7u8) & 1u8) == (((x1 >> 7u8) & 1u8) ^ ((x2 >> 7u8) & 1u8))) by (bit_vector);
    a = spec_bch_step_bit(a, (x1 >> 7u8) & 1u8);
    b = spec_bch_step_bit(b, (x2 >> 7u8) & 1u8);

    lemma_bch_step_bit_linear(a, (x1 >> 6u8) & 1u8, b, (x2 >> 6u8) & 1u8);
    assert((((x1 ^ x2) >> 6u8) & 1u8) == (((x1 >> 6u8) & 1u8) ^ ((x2 >> 6u8) & 1u8))) by (bit_vector);
    a = spec_bch_step_bit(a, (x1 >> 6u8) & 1u8);
    b = spec_bch_step_bit(b, (x2 >> 6u8) & 1u8);

    lemma_bch_step_bit_linear(a, (x1 >> 5u8) & 1u8, b, (x2 >> 5u8) & 1u8);
    assert((((x1 ^ x2) >> 5u8) & 1u8) == (((x1 >> 5u8) & 1u8) ^ ((x2 >> 5u8) & 1u8))) by (bit_vector);
    a = spec_bch_step_bit(a, (x1 >> 5u8) & 1u8);
    b = spec_bch_step_bit(b, (x2 >> 5u8) & 1u8);

    lemma_bch_step_bit_linear(a, (x1 >> 4u8) & 1u8, b, (x2 >> 4u8) & 1u8);
    assert((((x1 ^ x2) >> 4u8) & 1u8) == (((x1 >> 4u8) & 1u8) ^ ((x2 >> 4u8) & 1u8))) by (bit_vector);
    a = spec_bch_step_bit(a, (x1 >> 4u8) & 1u8);
    b = spec_bch_step_bit(b, (x2 >> 4u8) & 1u8);

    lemma_bch_step_bit_linear(a, (x1 >> 3u8) & 1u8, b, (x2 >> 3u8) & 1u8);
    assert((((x1 ^ x2) >> 3u8) & 1u8) == (((x1 >> 3u8) & 1u8) ^ ((x2 >> 3u8) & 1u8))) by (bit_vector);
    a = spec_bch_step_bit(a, (x1 >> 3u8) & 1u8);
    b = spec_bch_step_bit(b, (x2 >> 3u8) & 1u8);

    lemma_bch_step_bit_linear(a, (x1 >> 2u8) & 1u8, b, (x2 >> 2u8) & 1u8);
    assert((((x1 ^ x2) >> 2u8) & 1u8) == (((x1 >> 2u8) & 1u8) ^ ((x2 >> 2u8) & 1u8))) by (bit_vector);
    a = spec_bch_step_bit(a, (x1 >> 2u8) & 1u8);
    b = spec_bch_step_bit(b, (x2 >> 2u8) & 1u8);

    lemma_bch_step_bit_linear(a, (x1 >> 1u8) & 1u8, b, (x2 >> 1u8) & 1u8);
    assert((((x1 ^ x2) >> 1u8) & 1u8) == (((x1 >> 1u8) & 1u8) ^ ((x2 >> 1u8) & 1u8))) by (bit_vector);
    a = spec_bch_step_bit(a, (x1 >> 1u8) & 1u8);
    b = spec_bch_step_bit(b, (x2 >> 1u8) & 1u8);

    lemma_bch_step_bit_linear(a, x1 & 1u8, b, x2 & 1u8);
    assert(((x1 ^ x2) & 1u8) == ((x1 & 1u8) ^ (x2 & 1u8))) by (bit_vector);
}

/// GF(2) linearity of `spec_bch_parity` over all `2^56` 7-octet inputs.
pub proof fn lemma_bch_parity_linear(a: [u8; 7], b: [u8; 7])
    ensures
        spec_bch_parity([
            a@[0] ^ b@[0], a@[1] ^ b@[1], a@[2] ^ b@[2], a@[3] ^ b@[3],
            a@[4] ^ b@[4], a@[5] ^ b@[5], a@[6] ^ b@[6],
        ]) == (spec_bch_parity(a) ^ spec_bch_parity(b)),
        spec_bch_parity(a) < 128u8,
{
    assert((0u8 ^ 0u8) == 0u8) by (bit_vector);
    let r0a = spec_bch_step_byte(0u8, a@[0]);
    let r0b = spec_bch_step_byte(0u8, b@[0]);
    lemma_bch_step_byte_linear(0u8, a@[0], 0u8, b@[0]);
    lemma_bch_step_byte_linear(0u8, b@[0], 0u8, a@[0]);

    let r1a = spec_bch_step_byte(r0a, a@[1]);
    let r1b = spec_bch_step_byte(r0b, b@[1]);
    lemma_bch_step_byte_linear(r0a, a@[1], r0b, b@[1]);
    lemma_bch_step_byte_linear(r0b, b@[1], r0a, a@[1]);

    let r2a = spec_bch_step_byte(r1a, a@[2]);
    let r2b = spec_bch_step_byte(r1b, b@[2]);
    lemma_bch_step_byte_linear(r1a, a@[2], r1b, b@[2]);
    lemma_bch_step_byte_linear(r1b, b@[2], r1a, a@[2]);

    let r3a = spec_bch_step_byte(r2a, a@[3]);
    let r3b = spec_bch_step_byte(r2b, b@[3]);
    lemma_bch_step_byte_linear(r2a, a@[3], r2b, b@[3]);
    lemma_bch_step_byte_linear(r2b, b@[3], r2a, a@[3]);

    let r4a = spec_bch_step_byte(r3a, a@[4]);
    let r4b = spec_bch_step_byte(r3b, b@[4]);
    lemma_bch_step_byte_linear(r3a, a@[4], r3b, b@[4]);
    lemma_bch_step_byte_linear(r3b, b@[4], r3a, a@[4]);

    let r5a = spec_bch_step_byte(r4a, a@[5]);
    let r5b = spec_bch_step_byte(r4b, b@[5]);
    lemma_bch_step_byte_linear(r4a, a@[5], r4b, b@[5]);
    lemma_bch_step_byte_linear(r4b, b@[5], r4a, a@[5]);

    lemma_bch_step_byte_linear(r5a, a@[6], r5b, b@[6]);
}

/// Every single-bit error syndrome has odd Hamming weight (`S(1) == 1`) and is non-zero.
pub proof fn lemma_single_bit_syndrome_odd(k: int)
    requires
        0 <= k < 63,
    ensures
        spec_single_bit_syndrome(k) < 128u8,
        spec_single_bit_syndrome(k) != 0u8,
        spec_bit_parity(spec_single_bit_syndrome(k)) == 1u8,
    decreases (62 - k),
{
    if k == 62 {
        assert(spec_single_bit_syndrome(62) == 1u8);
        assert(spec_bit_parity(1u8) == 1u8) by (bit_vector);
    } else {
        lemma_single_bit_syndrome_odd(k + 1);
        let prev = spec_single_bit_syndrome(k + 1);
        let cur = spec_single_bit_syndrome(k);
        assert(cur < 128u8 && cur != 0u8 && spec_bit_parity(cur) == 1u8) by (bit_vector)
            requires
                prev < 128u8,
                prev != 0u8,
                spec_bit_parity(prev) == 1u8,
                cur == (if (prev & 0x40u8) != 0u8 { ((prev << 1u8) & 0x7Fu8) ^ 0x45u8 } else { (prev << 1u8) & 0x7Fu8 });
    }
}

/// Every double-bit error syndrome `s1 ^ s2` has even Hamming weight (`0`), so it can never equal
/// any single-bit error syndrome (whose weight is odd).
pub proof fn lemma_double_bit_syndrome_even(j: int, k: int)
    requires
        0 <= j < 63,
        0 <= k < 63,
    ensures
        spec_bit_parity(spec_single_bit_syndrome(j) ^ spec_single_bit_syndrome(k)) == 0u8,
{
    lemma_single_bit_syndrome_odd(j);
    lemma_single_bit_syndrome_odd(k);
    let sj = spec_single_bit_syndrome(j);
    let sk = spec_single_bit_syndrome(k);
    assert(spec_bit_parity(sj ^ sk) == 0u8) by (bit_vector)
        requires
            spec_bit_parity(sj) == 1u8,
            spec_bit_parity(sk) == 1u8;
}

/// The Tail Sequence `[0xC5; 7]` + `[0x79]` has syndrome `0x43` (231.0-B-4 §5.2.4.1), and
/// flipping any single bit of the Tail Sequence yields an even-weight syndrome (hence also
/// uncorrectable in SEC mode).
pub proof fn lemma_tail_sequence_uncorrectable(k: int)
    requires
        0 <= k < 63,
    ensures
        spec_bch_syndrome([0xC5u8, 0xC5u8, 0xC5u8, 0xC5u8, 0xC5u8, 0xC5u8, 0xC5u8, 0x79u8]) == 0x43u8,
        spec_bit_parity(0x43u8 ^ spec_single_bit_syndrome(k)) == 0u8,
{
    assert(spec_bch_syndrome([0xC5u8, 0xC5u8, 0xC5u8, 0xC5u8, 0xC5u8, 0xC5u8, 0xC5u8, 0x79u8]) == 0x43u8) by (compute);
    lemma_single_bit_syndrome_odd(k);
    let sk = spec_single_bit_syndrome(k);
    assert(spec_bit_parity(0x43u8 ^ sk) == 0u8) by (bit_vector)
        requires
            spec_bit_parity(sk) == 1u8;
}

/// Non-zero TC BTG state stays non-zero after every bit step.
pub proof fn lemma_tc_btg_nonzero(reg: u8)
    requires
        reg != 0u8,
    ensures
        spec_tc_btg_step_bit(reg) != 0u8,
{
    assert(spec_tc_btg_step_bit(reg) != 0u8) by (bit_vector)
        requires
            reg != 0u8;
}

/// Computes the 7-bit BCH parity remainder for one octet (231.0-B-4 §3.3.2; SYNC-021).
pub(crate) const fn bch_parity_byte(rem: u8, byte: u8) -> (out: u8)
    requires
        rem < 128u8,
    ensures
        out == spec_bch_step_byte(rem, byte),
        out < 128u8,
{
    let mut r = rem;
    let mut shift: u8 = 8;
    while shift > 0
        invariant
            r < 128u8,
            shift <= 8,
            shift == 8 ==> r == rem,
            shift == 7 ==> r == spec_bch_step_bit(rem, (byte >> 7u8) & 1u8),
            shift == 6 ==> r == spec_bch_step_bit(spec_bch_step_bit(rem, (byte >> 7u8) & 1u8), (byte >> 6u8) & 1u8),
            shift == 5 ==> r == spec_bch_step_bit(spec_bch_step_bit(spec_bch_step_bit(rem, (byte >> 7u8) & 1u8), (byte >> 6u8) & 1u8), (byte >> 5u8) & 1u8),
            shift == 4 ==> r == spec_bch_step_bit(spec_bch_step_bit(spec_bch_step_bit(spec_bch_step_bit(rem, (byte >> 7u8) & 1u8), (byte >> 6u8) & 1u8), (byte >> 5u8) & 1u8), (byte >> 4u8) & 1u8),
            shift == 3 ==> r == spec_bch_step_bit(spec_bch_step_bit(spec_bch_step_bit(spec_bch_step_bit(spec_bch_step_bit(rem, (byte >> 7u8) & 1u8), (byte >> 6u8) & 1u8), (byte >> 5u8) & 1u8), (byte >> 4u8) & 1u8), (byte >> 3u8) & 1u8),
            shift == 2 ==> r == spec_bch_step_bit(spec_bch_step_bit(spec_bch_step_bit(spec_bch_step_bit(spec_bch_step_bit(spec_bch_step_bit(rem, (byte >> 7u8) & 1u8), (byte >> 6u8) & 1u8), (byte >> 5u8) & 1u8), (byte >> 4u8) & 1u8), (byte >> 3u8) & 1u8), (byte >> 2u8) & 1u8),
            shift == 1 ==> r == spec_bch_step_bit(spec_bch_step_bit(spec_bch_step_bit(spec_bch_step_bit(spec_bch_step_bit(spec_bch_step_bit(spec_bch_step_bit(rem, (byte >> 7u8) & 1u8), (byte >> 6u8) & 1u8), (byte >> 5u8) & 1u8), (byte >> 4u8) & 1u8), (byte >> 3u8) & 1u8), (byte >> 2u8) & 1u8), (byte >> 1u8) & 1u8),
            shift == 0 ==> r == spec_bch_step_byte(rem, byte),
        decreases shift,
    {
        shift -= 1;
        let old_r = r;
        let bit = (byte >> shift) & 1u8;
        let fb = ((old_r >> 6u8) & 1u8) ^ bit;
        let shifted = (old_r << 1u8) & 0x7Fu8;
        r = if fb != 0u8 {
            shifted ^ 0x45u8
        } else {
            shifted
        };
        proof {
            assert(shifted < 128u8) by (bit_vector)
                requires
                    shifted == ((old_r << 1u8) & 0x7Fu8);
            assert(r < 128u8) by (bit_vector)
                requires
                    r == (if fb != 0u8 { shifted ^ 0x45u8 } else { shifted }),
                    shifted < 128u8;
        }
    }
    r
}

/// Computes the 7-bit BCH parity remainder of 7 information octets (231.0-B-4 §3.3.2; SYNC-021).
pub(crate) const fn bch_parity(info: [u8; 7]) -> (out: u8)
    ensures
        out == spec_bch_parity(info),
        out < 128u8,
{
    let r0 = bch_parity_byte(0u8, info[0]);
    let r1 = bch_parity_byte(r0, info[1]);
    let r2 = bch_parity_byte(r1, info[2]);
    let r3 = bch_parity_byte(r2, info[3]);
    let r4 = bch_parity_byte(r3, info[4]);
    let r5 = bch_parity_byte(r4, info[5]);
    bch_parity_byte(r5, info[6])
}

/// Encodes 7 information octets into an 8-octet BCH(63,56) codeword with complemented parity bits
/// and zero filler bit `F0` (231.0-B-4 §3.2, §3.3; SYNC-021).
pub(crate) const fn bch_encode_raw(info: [u8; 7]) -> (cw: [u8; 8])
    ensures
        cw@[0] == info@[0],
        cw@[1] == info@[1],
        cw@[2] == info@[2],
        cw@[3] == info@[3],
        cw@[4] == info@[4],
        cw@[5] == info@[5],
        cw@[6] == info@[6],
        (cw@[7] & 1u8) == 0u8,
        spec_bch_syndrome(cw) == 0u8,
{
    let p = bch_parity(info);
    let last = (p ^ 0x7Fu8) << 1u8;
    let cw = [info[0], info[1], info[2], info[3], info[4], info[5], info[6], last];
    proof {
        assert((last & 1u8) == 0u8) by (bit_vector)
            requires
                last == ((p ^ 0x7Fu8) << 1u8);
        assert(((last >> 1u8) ^ 0x7Fu8) == p) by (bit_vector)
            requires
                p < 128u8,
                last == ((p ^ 0x7Fu8) << 1u8);
        assert((p ^ p) == 0u8) by (bit_vector);
    }
    cw
}

/// Computes the 7-bit BCH syndrome of an 8-octet codeword (ignoring filler bit `F0`;
/// 231.0-B-4 §3.5; SYNC-022).
pub(crate) const fn bch_syndrome(cw: [u8; 8]) -> (syn: u8)
    ensures
        syn == spec_bch_syndrome(cw),
        syn < 128u8,
{
    let info = [cw[0], cw[1], cw[2], cw[3], cw[4], cw[5], cw[6]];
    let expected_p = bch_parity(info);
    let received_p = (cw[7] >> 1u8) ^ 0x7Fu8;
    let syn = expected_p ^ received_p;
    proof {
        assert(syn < 128u8) by (bit_vector)
            requires
                expected_p < 128u8,
                received_p == ((cw@[7] >> 1u8) ^ 0x7Fu8),
                syn == (expected_p ^ received_p);
    }
    syn
}

/// Advances the TC 255-bit BTG register by 8 bits, returning `(next_reg, mask_byte)`
/// (231.0-B-4 §6.2; SYNC-025).
pub(crate) const fn tc_btg_step_byte(reg: u8) -> (out: (u8, u8))
    requires
        reg != 0u8,
    ensures
        out.0 != 0u8,
{
    let mut r = reg;
    let mut mask: u8 = 0;
    let mut i: u8 = 0;
    while i < 8
        invariant
            r != 0u8,
            i <= 8,
        decreases 8 - i,
    {
        let bit = r & 1u8;
        mask = (mask << 1u8) | bit;
        let fb = (r ^ (r >> 1u8) ^ (r >> 2u8) ^ (r >> 3u8) ^ (r >> 4u8) ^ (r >> 6u8)) & 1u8;
        let next = (r >> 1u8) | (fb << 7u8);
        proof {
            lemma_tc_btg_nonzero(r);
        }
        r = next;
        i += 1;
    }
    (r, mask)
}

} // verus!

#[cfg(not(verus_keep_ghost))]
/// Computes the 7-bit BCH parity remainder for one octet (231.0-B-4 §3.3.2; SYNC-021).
pub(crate) const fn bch_parity_byte(rem: u8, byte: u8) -> u8 {
    let mut r = rem;
    let mut shift: u8 = 8;
    // bound: 8 iterations (shift = 8 down to 0, one per bit in octet)
    while shift > 0 {
        shift = shift.saturating_sub(1);
        let bit = (byte >> shift) & 1;
        let fb = ((r >> 6) & 1) ^ bit;
        let shifted = (r << 1) & 0x7F;
        r = if fb != 0 { shifted ^ BCH_POLY } else { shifted };
    }
    r
}

#[cfg(not(verus_keep_ghost))]
/// Computes the 7-bit BCH parity remainder of 7 information octets (231.0-B-4 §3.3.2; SYNC-021).
pub(crate) const fn bch_parity(info: [u8; 7]) -> u8 {
    let r0 = bch_parity_byte(0, info[0]);
    let r1 = bch_parity_byte(r0, info[1]);
    let r2 = bch_parity_byte(r1, info[2]);
    let r3 = bch_parity_byte(r2, info[3]);
    let r4 = bch_parity_byte(r3, info[4]);
    let r5 = bch_parity_byte(r4, info[5]);
    bch_parity_byte(r5, info[6])
}

#[cfg(not(verus_keep_ghost))]
/// Encodes 7 information octets into an 8-octet BCH(63,56) codeword with complemented parity bits
/// and zero filler bit `F0` (231.0-B-4 §3.2, §3.3; SYNC-021).
pub(crate) const fn bch_encode_raw(info: [u8; 7]) -> [u8; 8] {
    let p = bch_parity(info);
    let last = (p ^ 0x7F) << 1;
    [
        info[0], info[1], info[2], info[3], info[4], info[5], info[6], last,
    ]
}

#[cfg(not(verus_keep_ghost))]
/// Computes the 7-bit BCH syndrome of an 8-octet codeword (ignoring filler bit `F0`;
/// 231.0-B-4 §3.5; SYNC-022).
pub(crate) const fn bch_syndrome(cw: [u8; 8]) -> u8 {
    let info = [cw[0], cw[1], cw[2], cw[3], cw[4], cw[5], cw[6]];
    let expected_p = bch_parity(info);
    let received_p = (cw[7] >> 1) ^ 0x7F;
    expected_p ^ received_p
}

#[cfg(not(verus_keep_ghost))]
/// Advances the TC 255-bit BTG register by 8 bits, returning `(next_reg, mask_byte)`
/// (231.0-B-4 §6.2; SYNC-025).
pub(crate) const fn tc_btg_step_byte(reg: u8) -> (u8, u8) {
    let mut r = reg;
    let mut mask: u8 = 0;
    let mut i: u8 = 0;
    // bound: 8 iterations (i = 0..8, one per bit in octet)
    while i < 8 {
        let bit = r & 1;
        mask = (mask << 1) | bit;
        let fb = (r ^ (r >> 1) ^ (r >> 2) ^ (r >> 3) ^ (r >> 4) ^ (r >> 6)) & 1;
        r = (r >> 1) | (fb << 7);
        // wrap: cannot overflow, loop runs 8 times (0..8)
        i = i.wrapping_add(1);
    }
    (r, mask)
}

/// Maps a 7-bit syndrome (`0..128`) to its unique single-bit error position (`0..63`), or
/// [`NO_SINGLE_BIT_ERROR`] (`0xFF`) if the syndrome is `0` or uncorrectable (231.0-B-4 §3.5;
/// SYNC-022).
#[inline]
pub(crate) const fn bch_error_pos(syndrome: u8) -> u8 {
    let idx = u8_to_usize(syndrome & 0x7F);
    #[expect(
        clippy::indexing_slicing,
        reason = "idx is masked with 0x7F so 0 <= idx < 128 == SYNDROME_TO_BIT.len()"
    )]
    SYNDROME_TO_BIT[idx]
}

/// Decodes an 8-octet BCH(63,56) codeword in either Error-Detecting (`error_correcting == false`)
/// or Error-Correcting (`error_correcting == true`) mode (231.0-B-4 §3.5; SYNC-022).
///
/// Returns `Some((info, corrected_bits))` on success, or `None` if rejected.
pub(crate) const fn bch_decode_raw(cw: [u8; 8], error_correcting: bool) -> Option<([u8; 7], u8)> {
    let mut info = [cw[0], cw[1], cw[2], cw[3], cw[4], cw[5], cw[6]];
    let syn = bch_syndrome(cw);
    if syn == 0 {
        return Some((info, 0));
    }
    if !error_correcting {
        return None;
    }
    let pos = bch_error_pos(syn);
    if pos == NO_SINGLE_BIT_ERROR {
        return None;
    }
    if pos < 56 {
        let byte_idx = u8_to_usize(pos / 8);
        let bit_shift = 7u8.saturating_sub(pos % 8);
        #[expect(
            clippy::indexing_slicing,
            reason = "pos < 56 implies byte_idx = pos / 8 < 7 == info.len()"
        )]
        {
            info[byte_idx] ^= 1u8 << bit_shift;
        }
    }
    // If 56 <= pos < 63, the single-bit error was in the 7 parity bits; info is untouched.
    Some((info, 1))
}
