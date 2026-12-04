//! Verified CCSDS 131.0-B-6 TM channel coding kernel: GF(2^8) field arithmetic, Berlekamp dual
//! basis bijection (`T_al` / `T_al^-1`), and basic rate-1/2 K=7 convolutional encoder bit/octet
//! steps (CCSDS 131.0-B-6 §4.3, §5.3.3, §5.3.9, Annex F; SYNC-029, SYNC-030, SYNC-033, GEN-020;
//! OI-42 option (b)).
//!
//! This module is compiled directly into `ccsds-sync` (`no_std`, zero external dependencies) and
//! verified directly by Verus (`verus --edition=2024 --crate-type=lib
//! crates/ccsds-sync/src/tm_coding_kernel.rs`) under `cfg(verus_keep_ghost)`.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// GF(2^8) field generator polynomial remainder for F(x) = x^8 + x^7 + x^2 + x + 1
/// (131.0-B-6 §5.3.3; SYNC-029).
pub(crate) const GF_POLY: u8 = 0x87;

/// Basic convolutional code connection vector G1 = `1111001` (171 octal;
/// 131.0-B-6 §4.3.1, Fig. 4-1; SYNC-033).
pub(crate) const CONV_G1: u8 = 0x79;

/// Basic convolutional code connection vector G2 = `1011011` (133 octal;
/// 131.0-B-6 §4.3.1, Fig. 4-1; SYNC-033).
pub(crate) const CONV_G2: u8 = 0x5B;

/// Rows of `T_al` (conventional `[u7..u0]` to Berlekamp dual `[z0..z7]`;
/// 131.0-B-6 §5.3.9.3, Annex F; SYNC-029).
const T_AL: [u8; 8] = [0x8D, 0xEF, 0xEC, 0x86, 0xFA, 0x99, 0xAF, 0x7B];

/// Rows of `T_al^-1` (Berlekamp dual `[z0..z7]` to conventional `[u7..u0]`;
/// 131.0-B-6 §5.3.9.3, Annex F; SYNC-029).
const T_AL_INV: [u8; 8] = [0xC5, 0x42, 0x2E, 0xFD, 0xF0, 0x79, 0xAC, 0xCC];

#[cfg(verus_keep_ghost)]
verus! {

/// Spec matrix-vector product `[b7..b0] * M` over GF(2) for an 8x8 binary matrix `m`.
pub open spec fn spec_mat_mul(m: [u8; 8], v: u8) -> u8 {
    let r0 = if ((v >> 7u8) & 1u8) != 0u8 { m@[0] } else { 0u8 };
    let r1 = if ((v >> 6u8) & 1u8) != 0u8 { m@[1] } else { 0u8 };
    let r2 = if ((v >> 5u8) & 1u8) != 0u8 { m@[2] } else { 0u8 };
    let r3 = if ((v >> 4u8) & 1u8) != 0u8 { m@[3] } else { 0u8 };
    let r4 = if ((v >> 3u8) & 1u8) != 0u8 { m@[4] } else { 0u8 };
    let r5 = if ((v >> 2u8) & 1u8) != 0u8 { m@[5] } else { 0u8 };
    let r6 = if ((v >> 1u8) & 1u8) != 0u8 { m@[6] } else { 0u8 };
    let r7 = if (v & 1u8) != 0u8 { m@[7] } else { 0u8 };
    r0 ^ r1 ^ r2 ^ r3 ^ r4 ^ r5 ^ r6 ^ r7
}

/// Spec conventional-to-dual basis transformation (`T_al`, 131.0-B-6 §5.3.9.3).
pub open spec fn spec_conv_to_dual(u: u8) -> u8 {
    spec_mat_mul([0x8Du8, 0xEFu8, 0xECu8, 0x86u8, 0xFAu8, 0x99u8, 0xAFu8, 0x7Bu8], u)
}

/// Spec dual-to-conventional basis transformation (`T_al^-1`, 131.0-B-6 §5.3.9.3).
pub open spec fn spec_dual_to_conv(z: u8) -> u8 {
    spec_mat_mul([0xC5u8, 0x42u8, 0x2Eu8, 0xFDu8, 0xF0u8, 0x79u8, 0xACu8, 0xCCu8], z)
}

/// Spec parity mod 2 of a 7-bit value.
pub open spec fn spec_parity7(v: u8) -> u8 {
    ((v & 1u8) ^ ((v >> 1u8) & 1u8) ^ ((v >> 2u8) & 1u8) ^ ((v >> 3u8) & 1u8)
        ^ ((v >> 4u8) & 1u8) ^ ((v >> 5u8) & 1u8) ^ ((v >> 6u8) & 1u8)) & 1u8
}

/// Spec one-bit step of the basic rate-1/2 K=7 convolutional encoder (131.0-B-6 §4.3.1):
/// returns `(next_state, c1, c2_inv)` where `state < 64` holds the 6 delay bits `(D1..D6)`
/// with `D1` at bit 5 and `D6` at bit 0.
pub open spec fn spec_conv_step_bit(state: u8, bit: u8) -> (u8, u8, u8) {
    let reg7 = (((bit & 1u8) << 6u8) | (state & 0x3Fu8));
    let c1 = spec_parity7(reg7 & 0x79u8);
    let c2_inv = spec_parity7(reg7 & 0x5Bu8) ^ 1u8;
    let next_state = (reg7 >> 1u8) & 0x3Fu8;
    (next_state, c1, c2_inv)
}

/// Proves `dual_to_conv(conv_to_dual(u)) == u` and `conv_to_dual(dual_to_conv(z)) == z`
/// for all 256 octets (131.0-B-6 §5.3.9.3, Annex F; SYNC-029).
pub proof fn lemma_dual_basis_bijection(x: u8)
    ensures
        spec_dual_to_conv(spec_conv_to_dual(x)) == x,
        spec_conv_to_dual(spec_dual_to_conv(x)) == x,
{
    assert(spec_dual_to_conv(spec_conv_to_dual(x)) == x) by (bit_vector);
    assert(spec_conv_to_dual(spec_dual_to_conv(x)) == x) by (bit_vector);
}

/// Proves GF(2) linearity of `conv_to_dual` and `dual_to_conv`.
pub proof fn lemma_dual_basis_linear(a: u8, b: u8)
    ensures
        spec_conv_to_dual(a ^ b) == (spec_conv_to_dual(a) ^ spec_conv_to_dual(b)),
        spec_dual_to_conv(a ^ b) == (spec_dual_to_conv(a) ^ spec_dual_to_conv(b)),
{
    assert(spec_conv_to_dual(a ^ b) == (spec_conv_to_dual(a) ^ spec_conv_to_dual(b))) by (bit_vector);
    assert(spec_dual_to_conv(a ^ b) == (spec_dual_to_conv(a) ^ spec_dual_to_conv(b))) by (bit_vector);
}

/// Proves one GF(2^8) multiplication step (multiply by `x` mod `F(x)`).
pub open spec fn spec_gf_xtime(a: u8) -> u8 {
    if (a & 0x80u8) != 0u8 {
        ((a << 1u8) & 0xFFu8) ^ 0x87u8
    } else {
        (a << 1u8) & 0xFFu8
    }
}

/// Proves `gf_xtime` is linear over GF(2) and preserves zero.
pub proof fn lemma_gf_xtime_linear(a: u8, b: u8)
    ensures
        spec_gf_xtime(0u8) == 0u8,
        spec_gf_xtime(a ^ b) == (spec_gf_xtime(a) ^ spec_gf_xtime(b)),
{
    assert(spec_gf_xtime(0u8) == 0u8) by (bit_vector);
    assert(spec_gf_xtime(a ^ b) == (spec_gf_xtime(a) ^ spec_gf_xtime(b))) by (bit_vector);
}

/// Proves `conv_step_bit` always produces a valid 6-bit state (`< 64`) and 1-bit symbols.
pub proof fn lemma_conv_step_bit_bounds(state: u8, bit: u8)
    requires
        state < 64u8,
    ensures
        spec_conv_step_bit(state, bit).0 < 64u8,
        spec_conv_step_bit(state, bit).1 <= 1u8,
        spec_conv_step_bit(state, bit).2 <= 1u8,
{
    assert(spec_conv_step_bit(state, bit).0 < 64u8) by (bit_vector)
        requires
            state < 64u8;
    assert(spec_conv_step_bit(state, bit).1 <= 1u8) by (bit_vector);
    assert(spec_conv_step_bit(state, bit).2 <= 1u8) by (bit_vector);
}

/// Converts a conventional polynomial-basis GF(2^8) symbol to Berlekamp dual basis
/// (131.0-B-6 §5.3.9.3, Annex F; SYNC-029).
pub(crate) const fn conv_to_dual(u: u8) -> (z: u8)
    ensures
        z == spec_conv_to_dual(u),
{
    let r0 = if ((u >> 7u8) & 1u8) != 0u8 { 0x8Du8 } else { 0u8 };
    let r1 = if ((u >> 6u8) & 1u8) != 0u8 { 0xEFu8 } else { 0u8 };
    let r2 = if ((u >> 5u8) & 1u8) != 0u8 { 0xECu8 } else { 0u8 };
    let r3 = if ((u >> 4u8) & 1u8) != 0u8 { 0x86u8 } else { 0u8 };
    let r4 = if ((u >> 3u8) & 1u8) != 0u8 { 0xFAu8 } else { 0u8 };
    let r5 = if ((u >> 2u8) & 1u8) != 0u8 { 0x99u8 } else { 0u8 };
    let r6 = if ((u >> 1u8) & 1u8) != 0u8 { 0xAFu8 } else { 0u8 };
    let r7 = if (u & 1u8) != 0u8 { 0x7Bu8 } else { 0u8 };
    r0 ^ r1 ^ r2 ^ r3 ^ r4 ^ r5 ^ r6 ^ r7
}

/// Converts a Berlekamp dual-basis GF(2^8) symbol to conventional polynomial basis
/// (131.0-B-6 §5.3.9.3, Annex F; SYNC-029).
pub(crate) const fn dual_to_conv(z: u8) -> (u: u8)
    ensures
        u == spec_dual_to_conv(z),
{
    let r0 = if ((z >> 7u8) & 1u8) != 0u8 { 0xC5u8 } else { 0u8 };
    let r1 = if ((z >> 6u8) & 1u8) != 0u8 { 0x42u8 } else { 0u8 };
    let r2 = if ((z >> 5u8) & 1u8) != 0u8 { 0x2Eu8 } else { 0u8 };
    let r3 = if ((z >> 4u8) & 1u8) != 0u8 { 0xFDu8 } else { 0u8 };
    let r4 = if ((z >> 3u8) & 1u8) != 0u8 { 0xF0u8 } else { 0u8 };
    let r5 = if ((z >> 2u8) & 1u8) != 0u8 { 0x79u8 } else { 0u8 };
    let r6 = if ((z >> 1u8) & 1u8) != 0u8 { 0xACu8 } else { 0u8 };
    let r7 = if (z & 1u8) != 0u8 { 0xCCu8 } else { 0u8 };
    r0 ^ r1 ^ r2 ^ r3 ^ r4 ^ r5 ^ r6 ^ r7
}

/// Multiplies two elements of GF(2^8) modulo F(x) = x^8 + x^7 + x^2 + x + 1
/// (131.0-B-6 §5.3.3; SYNC-029).
pub(crate) const fn gf_mul(a: u8, b: u8) -> (prod: u8)
    ensures
        (a == 0u8 || b == 0u8) ==> prod == 0u8,
{
    let mut x = a;
    let mut y = b;
    let mut p: u8 = 0;
    let mut i: u8 = 0;
    while i < 8
        invariant
            i <= 8,
            a == 0u8 ==> (x == 0u8 && p == 0u8),
            b == 0u8 ==> (y == 0u8 && p == 0u8),
        decreases 8 - i,
    {
        if (y & 1u8) != 0u8 {
            p ^= x;
        }
        let hi = (x & 0x80u8) != 0u8;
        x = x << 1u8;
        if hi {
            x ^= 0x87u8;
        }
        y = y >> 1u8;
        i += 1;
    }
    p
}

/// Steps the basic rate-1/2 K=7 convolutional encoder by one input bit
/// (131.0-B-6 §4.3.1, Fig. 4-1; SYNC-033).
///
/// Returns `(next_state, c1, c2_inv)` with `next_state < 64` and `c1, c2_inv in 0..=1`.
pub(crate) const fn conv_step_bit(state: u8, bit: u8) -> (out: (u8, u8, u8))
    requires
        state < 64u8,
    ensures
        out == spec_conv_step_bit(state, bit),
        out.0 < 64u8,
        out.1 <= 1u8,
        out.2 <= 1u8,
{
    let reg7 = ((bit & 1u8) << 6u8) | (state & 0x3Fu8);
    let g1 = reg7 & 0x79u8;
    let c1 = ((g1 & 1u8) ^ ((g1 >> 1u8) & 1u8) ^ ((g1 >> 2u8) & 1u8) ^ ((g1 >> 3u8) & 1u8)
        ^ ((g1 >> 4u8) & 1u8) ^ ((g1 >> 5u8) & 1u8) ^ ((g1 >> 6u8) & 1u8)) & 1u8;
    let g2 = reg7 & 0x5Bu8;
    let c2 = ((g2 & 1u8) ^ ((g2 >> 1u8) & 1u8) ^ ((g2 >> 2u8) & 1u8) ^ ((g2 >> 3u8) & 1u8)
        ^ ((g2 >> 4u8) & 1u8) ^ ((g2 >> 5u8) & 1u8) ^ ((g2 >> 6u8) & 1u8)) & 1u8;
    let c2_inv = c2 ^ 1u8;
    let next_state = (reg7 >> 1u8) & 0x3Fu8;
    proof {
        lemma_conv_step_bit_bounds(state, bit);
    }
    (next_state, c1, c2_inv)
}

} // verus!

#[cfg(not(verus_keep_ghost))]
/// Converts a conventional polynomial-basis GF(2^8) symbol to Berlekamp dual basis
/// (131.0-B-6 §5.3.9.3, Annex F; SYNC-029).
#[inline]
pub(crate) const fn conv_to_dual(u: u8) -> u8 {
    let r0 = if ((u >> 7) & 1) != 0 { T_AL[0] } else { 0 };
    let r1 = if ((u >> 6) & 1) != 0 { T_AL[1] } else { 0 };
    let r2 = if ((u >> 5) & 1) != 0 { T_AL[2] } else { 0 };
    let r3 = if ((u >> 4) & 1) != 0 { T_AL[3] } else { 0 };
    let r4 = if ((u >> 3) & 1) != 0 { T_AL[4] } else { 0 };
    let r5 = if ((u >> 2) & 1) != 0 { T_AL[5] } else { 0 };
    let r6 = if ((u >> 1) & 1) != 0 { T_AL[6] } else { 0 };
    let r7 = if (u & 1) != 0 { T_AL[7] } else { 0 };
    r0 ^ r1 ^ r2 ^ r3 ^ r4 ^ r5 ^ r6 ^ r7
}

#[cfg(not(verus_keep_ghost))]
/// Converts a Berlekamp dual-basis GF(2^8) symbol to conventional polynomial basis
/// (131.0-B-6 §5.3.9.3, Annex F; SYNC-029).
#[inline]
pub(crate) const fn dual_to_conv(z: u8) -> u8 {
    let r0 = if ((z >> 7) & 1) != 0 { T_AL_INV[0] } else { 0 };
    let r1 = if ((z >> 6) & 1) != 0 { T_AL_INV[1] } else { 0 };
    let r2 = if ((z >> 5) & 1) != 0 { T_AL_INV[2] } else { 0 };
    let r3 = if ((z >> 4) & 1) != 0 { T_AL_INV[3] } else { 0 };
    let r4 = if ((z >> 3) & 1) != 0 { T_AL_INV[4] } else { 0 };
    let r5 = if ((z >> 2) & 1) != 0 { T_AL_INV[5] } else { 0 };
    let r6 = if ((z >> 1) & 1) != 0 { T_AL_INV[6] } else { 0 };
    let r7 = if (z & 1) != 0 { T_AL_INV[7] } else { 0 };
    r0 ^ r1 ^ r2 ^ r3 ^ r4 ^ r5 ^ r6 ^ r7
}

#[cfg(not(verus_keep_ghost))]
/// Multiplies two elements of GF(2^8) modulo F(x) = x^8 + x^7 + x^2 + x + 1
/// (131.0-B-6 §5.3.3; SYNC-029).
pub(crate) const fn gf_mul(a: u8, b: u8) -> u8 {
    let mut lhs = a;
    let mut rhs = b;
    let mut prod: u8 = 0;
    let mut bit_idx: u8 = 0;
    // bound: 8 iterations (bit_idx = 0..8, one per bit in GF(2^8) operand)
    while bit_idx < 8 {
        if (rhs & 1) != 0 {
            prod ^= lhs;
        }
        let hi = (lhs & 0x80) != 0;
        lhs <<= 1;
        if hi {
            lhs ^= GF_POLY;
        }
        rhs >>= 1;
        // wrap: cannot overflow, loop runs 8 times (0..8)
        bit_idx = bit_idx.wrapping_add(1);
    }
    prod
}

#[cfg(not(verus_keep_ghost))]
/// Steps the basic rate-1/2 K=7 convolutional encoder by one input bit
/// (131.0-B-6 §4.3.1, Fig. 4-1; SYNC-033).
///
/// Returns `(next_state, c1, c2_inv)` with `next_state < 64` and `c1, c2_inv in 0..=1`.
#[inline]
pub(crate) const fn conv_step_bit(state: u8, bit: u8) -> (u8, u8, u8) {
    let reg7 = ((bit & 1) << 6) | (state & 0x3F);
    let g1 = reg7 & CONV_G1;
    let c1 = ((g1 & 1)
        ^ ((g1 >> 1) & 1)
        ^ ((g1 >> 2) & 1)
        ^ ((g1 >> 3) & 1)
        ^ ((g1 >> 4) & 1)
        ^ ((g1 >> 5) & 1)
        ^ ((g1 >> 6) & 1))
        & 1;
    let g2 = reg7 & CONV_G2;
    let c2 = ((g2 & 1)
        ^ ((g2 >> 1) & 1)
        ^ ((g2 >> 2) & 1)
        ^ ((g2 >> 3) & 1)
        ^ ((g2 >> 4) & 1)
        ^ ((g2 >> 5) & 1)
        ^ ((g2 >> 6) & 1))
        & 1;
    let c2_inv = c2 ^ 1;
    let next_state = (reg7 >> 1) & 0x3F;
    (next_state, c1, c2_inv)
}
