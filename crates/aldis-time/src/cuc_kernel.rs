//! Verified 128-bit CUC arithmetic and round-trip conversion kernel (CCSDS 301.0-B-4 §3.2;
//! TIME-003, TIME-010, TIME-011, TIME-012, GEN-020; OI-40, OI-42 option (b)).
//!
//! This module is compiled directly into `aldis-time` (`no_std`, zero external dependencies) and
//! verified directly by Verus (`verus --edition=2024 --crate-type=lib
//! crates/aldis-time/src/cuc_kernel.rs`) under `cfg(verus_keep_ghost)`.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

/// Nanoseconds per second as an unbounded mathematical integer.
pub open spec fn spec_nanos_per_sec() -> int {
    1_000_000_000
}

/// Exact power of two `2^n` over natural numbers.
pub open spec fn pow2(n: nat) -> nat
    decreases n,
{
    if n == 0 {
        1nat
    } else {
        2nat * pow2((n - 1) as nat)
    }
}

/// Mathematical specification of `fine_mask(fine)` for `0 <= fine <= 10`:
/// top `8 * fine` bits set and low `128 - 8 * fine` bits clear (`0` for `fine == 0`).
pub open spec fn spec_fine_mask(fine: u8) -> u128 {
    match fine {
        0 => 0x0000_0000_0000_0000_0000_0000_0000_0000_u128,
        1 => 0xFF00_0000_0000_0000_0000_0000_0000_0000_u128,
        2 => 0xFFFF_0000_0000_0000_0000_0000_0000_0000_u128,
        3 => 0xFFFF_FF00_0000_0000_0000_0000_0000_0000_u128,
        4 => 0xFFFF_FFFF_0000_0000_0000_0000_0000_0000_u128,
        5 => 0xFFFF_FFFF_FF00_0000_0000_0000_0000_0000_u128,
        6 => 0xFFFF_FFFF_FFFF_0000_0000_0000_0000_0000_u128,
        7 => 0xFFFF_FFFF_FFFF_FF00_0000_0000_0000_0000_u128,
        8 => 0xFFFF_FFFF_FFFF_FFFF_0000_0000_0000_0000_u128,
        9 => 0xFFFF_FFFF_FFFF_FFFF_FF00_0000_0000_0000_u128,
        10 => 0xFFFF_FFFF_FFFF_FFFF_FFFF_0000_0000_0000_u128,
        _ => 0_u128,
    }
}

/// Mathematical specification of `fine_to_nanos`: `floor(fine * 10^9 / 2^128)`.
pub open spec fn spec_fine_to_nanos(fine: int) -> int {
    (fine * spec_nanos_per_sec()) / (pow2(128) as int)
}

/// Mathematical specification of `nanos_to_fine`:
/// `floor(nanos * 2^(8 * fine_octets) / 10^9) * 2^(128 - 8 * fine_octets)`.
pub open spec fn spec_nanos_to_fine(nanos: int, fine_octets: nat) -> int {
    ((nanos * (pow2(8 * fine_octets) as int)) / spec_nanos_per_sec())
        * (pow2((128 - 8 * fine_octets) as nat) as int)
}

/// `pow2(n) >= 1` for all `n`.
proof fn lemma_pow2_pos(n: nat)
    ensures
        pow2(n) >= 1,
    decreases n,
{
    if n > 0 {
        lemma_pow2_pos((n - 1) as nat);
    }
}

/// `pow2(a + b) == pow2(a) * pow2(b)`.
proof fn lemma_pow2_adds(a: nat, b: nat)
    ensures
        pow2(a + b) == pow2(a) * pow2(b),
    decreases a,
{
    if a == 0 {
        assert(pow2(0) == 1);
    } else {
        lemma_pow2_adds((a - 1) as nat, b);
        assert(a + b == ((a - 1) as nat + b) + 1);
        assert(pow2(a + b) == 2 * pow2((a - 1) as nat + b));
        assert(pow2(a) == 2 * pow2((a - 1) as nat));
        assert(2 * (pow2((a - 1) as nat) * pow2(b)) == (2 * pow2((a - 1) as nat)) * pow2(b))
            by (nonlinear_arith);
    }
}

/// Concrete `pow2` values for every bit width used in CUC conversions.
proof fn lemma_pow2_values()
    ensures
        pow2(8) == 0x100nat,
        pow2(9) == 0x200nat,
        pow2(16) == 0x1_0000nat,
        pow2(24) == 0x100_0000nat,
        pow2(30) == 0x4000_0000nat,
        pow2(32) == 0x1_0000_0000nat,
        pow2(40) == 0x100_0000_0000nat,
        pow2(48) == 0x1_0000_0000_0000nat,
        pow2(56) == 0x100_0000_0000_0000nat,
        pow2(64) == 0x1_0000_0000_0000_0000nat,
        pow2(72) == 0x100_0000_0000_0000_0000nat,
        pow2(80) == 0x1_0000_0000_0000_0000_0000nat,
        pow2(88) == 0x100_0000_0000_0000_0000_0000nat,
        pow2(96) == 0x1_0000_0000_0000_0000_0000_0000nat,
        pow2(98) == 0x4_0000_0000_0000_0000_0000_0000nat,
        pow2(104) == 0x100_0000_0000_0000_0000_0000_0000nat,
        pow2(112) == 0x1_0000_0000_0000_0000_0000_0000_0000nat,
        pow2(119) == 0x80_0000_0000_0000_0000_0000_0000_0000nat,
        pow2(120) == 0x100_0000_0000_0000_0000_0000_0000_0000nat,
        pow2(128) == 0x1_0000_0000_0000_0000_0000_0000_0000_0000nat,
{
    assert(pow2(0) == 1);
    assert(pow2(1) == 2);
    assert(pow2(2) == 4);
    assert(pow2(4) == 16) by {
        lemma_pow2_adds(2, 2);
    }
    assert(pow2(8) == 256) by {
        lemma_pow2_adds(4, 4);
    }
    assert(pow2(9) == 512) by {
        lemma_pow2_adds(8, 1);
    }
    assert(pow2(16) == 0x1_0000) by {
        lemma_pow2_adds(8, 8);
    }
    assert(pow2(24) == 0x100_0000) by {
        lemma_pow2_adds(16, 8);
    }
    assert(pow2(32) == 0x1_0000_0000) by {
        lemma_pow2_adds(16, 16);
    }
    assert(pow2(30) == 0x4000_0000) by {
        lemma_pow2_adds(30, 2);
        assert(pow2(30) * 4 == 0x1_0000_0000);
    }
    assert(pow2(40) == 0x100_0000_0000) by {
        lemma_pow2_adds(32, 8);
    }
    assert(pow2(48) == 0x1_0000_0000_0000) by {
        lemma_pow2_adds(32, 16);
    }
    assert(pow2(56) == 0x100_0000_0000_0000) by {
        lemma_pow2_adds(48, 8);
    }
    assert(pow2(64) == 0x1_0000_0000_0000_0000) by {
        lemma_pow2_adds(32, 32);
    }
    assert(pow2(72) == 0x100_0000_0000_0000_0000) by {
        lemma_pow2_adds(64, 8);
    }
    assert(pow2(80) == 0x1_0000_0000_0000_0000_0000) by {
        lemma_pow2_adds(64, 16);
    }
    assert(pow2(88) == 0x100_0000_0000_0000_0000_0000) by {
        lemma_pow2_adds(80, 8);
    }
    assert(pow2(96) == 0x1_0000_0000_0000_0000_0000_0000) by {
        lemma_pow2_adds(64, 32);
    }
    assert(pow2(98) == 0x4_0000_0000_0000_0000_0000_0000) by {
        lemma_pow2_adds(96, 2);
    }
    assert(pow2(104) == 0x100_0000_0000_0000_0000_0000_0000) by {
        lemma_pow2_adds(96, 8);
    }
    assert(pow2(112) == 0x1_0000_0000_0000_0000_0000_0000_0000) by {
        lemma_pow2_adds(96, 16);
    }
    assert(pow2(120) == 0x100_0000_0000_0000_0000_0000_0000_0000) by {
        lemma_pow2_adds(112, 8);
    }
    assert(pow2(119) == 0x80_0000_0000_0000_0000_0000_0000_0000) by {
        lemma_pow2_adds(119, 1);
    }
    assert(pow2(128) == 0x1_0000_0000_0000_0000_0000_0000_0000_0000) by {
        lemma_pow2_adds(64, 64);
    }
}

/// Fundamental Euclidean division identity for non-negative `a` and positive `b`.
proof fn lemma_div_mod_fundamental(a: int, b: int)
    requires
        a >= 0,
        b > 0,
    ensures
        a == (a / b) * b + (a % b),
        0 <= a % b < b,
        a / b >= 0,
{
    assert(a == (a / b) * b + (a % b) && 0 <= a % b < b && a / b >= 0) by (nonlinear_arith)
        requires a >= 0, b > 0;
}

/// Uniqueness of Euclidean quotient and remainder.
proof fn lemma_div_unique(a: int, b: int, q: int, r: int)
    requires
        b > 0,
        a == q * b + r,
        0 <= r < b,
    ensures
        a / b == q,
        a % b == r,
{
    assert(a / b == q && a % b == r) by (nonlinear_arith)
        requires b > 0, a == q * b + r, 0 <= r < b;
}

/// Monotonicity of integer floor division.
proof fn lemma_div_mono(a: int, b: int, c: int)
    requires
        0 <= a <= b,
        c > 0,
    ensures
        a / c <= b / c,
{
    assert(a / c <= b / c) by (nonlinear_arith)
        requires 0 <= a <= b, c > 0;
}

/// Cancelling a common positive factor from numerator and denominator of floor division.
proof fn lemma_div_cancel(a: int, b: int, c: int)
    requires
        a >= 0,
        b > 0,
        c > 0,
    ensures
        (a * c) / (b * c) == a / b,
{
    lemma_div_mod_fundamental(a, b);
    let q = a / b;
    let r = a % b;
    assert(a * c == q * (b * c) + r * c && 0 <= r * c < b * c && b * c > 0) by (nonlinear_arith)
        requires a == q * b + r, 0 <= r < b, b > 0, c > 0;
    lemma_div_unique(a * c, b * c, q, r * c);
}

/// Nested floor division `(a / b) / c == a / (b * c)`.
proof fn lemma_div_div(a: int, b: int, c: int)
    requires
        a >= 0,
        b > 0,
        c > 0,
    ensures
        (a / b) / c == a / (b * c),
{
    lemma_div_mod_fundamental(a, b);
    let q1 = a / b;
    let r1 = a % b;
    lemma_div_mod_fundamental(q1, c);
    let q2 = q1 / c;
    let r2 = q1 % c;
    assert(
        a == q2 * (b * c) + (r2 * b + r1)
        && 0 <= r2 * b + r1 < b * c
        && b * c > 0
    ) by (nonlinear_arith)
        requires
            a == q1 * b + r1,
            0 <= r1 < b,
            q1 == q2 * c + r2,
            0 <= r2 < c,
            b > 0,
            c > 0;
    lemma_div_unique(a, b * c, q2, r2 * b + r1);
}

/// Proves `u64::MAX >> (64 - 8 * coarse) == pow2(8 * coarse) - 1` for `1 <= coarse <= 7`.
proof fn lemma_coarse_max(coarse: u8)
    requires
        1 <= coarse <= 7,
    ensures
        (u64::MAX >> ((64 - (coarse as int) * 8) as u32)) as int
            == pow2((8 * coarse) as nat) as int - 1,
{
    lemma_pow2_values();
    if coarse == 1 {
        assert((u64::MAX >> 56u32) == 0xFFu64) by (bit_vector);
    } else if coarse == 2 {
        assert((u64::MAX >> 48u32) == 0xFFFFu64) by (bit_vector);
    } else if coarse == 3 {
        assert((u64::MAX >> 40u32) == 0xFF_FFFFu64) by (bit_vector);
    } else if coarse == 4 {
        assert((u64::MAX >> 32u32) == 0xFFFF_FFFFu64) by (bit_vector);
    } else if coarse == 5 {
        assert((u64::MAX >> 24u32) == 0xFF_FFFF_FFFFu64) by (bit_vector);
    } else if coarse == 6 {
        assert((u64::MAX >> 16u32) == 0xFFFF_FFFF_FFFFu64) by (bit_vector);
    } else {
        assert(coarse == 7);
        assert((u64::MAX >> 8u32) == 0xFF_FFFF_FFFF_FFFFu64) by (bit_vector);
    }
}

/// Proves `!(u128::MAX >> (8 * fine)) == spec_fine_mask(fine) == pow2(128) - pow2(128 - 8 * fine)`.
proof fn lemma_fine_mask(fine: u8)
    requires
        fine <= 10,
    ensures
        !(u128::MAX >> (((fine as int) * 8) as u32)) == spec_fine_mask(fine),
        spec_fine_mask(fine) as int
            == pow2(128) as int - pow2((128 - 8 * fine) as nat) as int,
{
    lemma_pow2_values();
    if fine == 0 {
        assert(!(u128::MAX >> 0u32) == 0x0000_0000_0000_0000_0000_0000_0000_0000_u128)
            by (bit_vector);
    } else if fine == 1 {
        assert(!(u128::MAX >> 8u32) == 0xFF00_0000_0000_0000_0000_0000_0000_0000_u128)
            by (bit_vector);
    } else if fine == 2 {
        assert(!(u128::MAX >> 16u32) == 0xFFFF_0000_0000_0000_0000_0000_0000_0000_u128)
            by (bit_vector);
    } else if fine == 3 {
        assert(!(u128::MAX >> 24u32) == 0xFFFF_FF00_0000_0000_0000_0000_0000_0000_u128)
            by (bit_vector);
    } else if fine == 4 {
        assert(!(u128::MAX >> 32u32) == 0xFFFF_FFFF_0000_0000_0000_0000_0000_0000_u128)
            by (bit_vector);
    } else if fine == 5 {
        assert(!(u128::MAX >> 40u32) == 0xFFFF_FFFF_FF00_0000_0000_0000_0000_0000_u128)
            by (bit_vector);
    } else if fine == 6 {
        assert(!(u128::MAX >> 48u32) == 0xFFFF_FFFF_FFFF_0000_0000_0000_0000_0000_u128)
            by (bit_vector);
    } else if fine == 7 {
        assert(!(u128::MAX >> 56u32) == 0xFFFF_FFFF_FFFF_FF00_0000_0000_0000_0000_u128)
            by (bit_vector);
    } else if fine == 8 {
        assert(!(u128::MAX >> 64u32) == 0xFFFF_FFFF_FFFF_FFFF_0000_0000_0000_0000_u128)
            by (bit_vector);
    } else if fine == 9 {
        assert(!(u128::MAX >> 72u32) == 0xFFFF_FFFF_FFFF_FFFF_FF00_0000_0000_0000_u128)
            by (bit_vector);
    } else {
        assert(fine == 10);
        assert(!(u128::MAX >> 80u32) == 0xFFFF_FFFF_FFFF_FFFF_FFFF_0000_0000_0000_u128)
            by (bit_vector);
    }
}

/// Bridges `x & spec_fine_mask(fine)` to exact floor division by `pow2(128 - 8 * fine)`, and
/// proves `(x & spec_fine_mask(fine)) == x` iff `(x & !spec_fine_mask(fine)) == 0` iff
/// `x % pow2(128 - 8 * fine) == 0`.
pub proof fn lemma_fine_mask_semantics(x: u128, fine: u8)
    requires
        fine <= 10,
    ensures
        ((x & spec_fine_mask(fine)) & !spec_fine_mask(fine)) == 0u128,
        (x & spec_fine_mask(fine)) as int
            == ((x as int) / (pow2((128 - 8 * fine) as nat) as int))
                * (pow2((128 - 8 * fine) as nat) as int),
        ((x & spec_fine_mask(fine)) == x)
            <==> ((x as int) % (pow2((128 - 8 * fine) as nat) as int) == 0),
        ((x & !spec_fine_mask(fine)) == 0u128)
            <==> ((x as int) % (pow2((128 - 8 * fine) as nat) as int) == 0),
{
    lemma_pow2_values();
    let m = spec_fine_mask(fine);
    let p = pow2((128 - 8 * fine) as nat) as int;
    if fine == 0 {
        assert(
            ((x & 0u128) & !0u128) == 0u128
            && (x & 0u128) == 0u128
            && (x & !0u128) == x
        ) by (bit_vector);
        lemma_div_unique(x as int, p, 0, x as int);
    } else if fine == 1 {
        assert(
            ((x & 0xFF00_0000_0000_0000_0000_0000_0000_0000_u128)
                & !0xFF00_0000_0000_0000_0000_0000_0000_0000_u128) == 0u128
            && (x & 0xFF00_0000_0000_0000_0000_0000_0000_0000_u128) as int
                + (x % 0x0100_0000_0000_0000_0000_0000_0000_0000_u128) as int == x as int
            && (x & !0xFF00_0000_0000_0000_0000_0000_0000_0000_u128)
                == x % 0x0100_0000_0000_0000_0000_0000_0000_0000_u128
            && ((x & 0xFF00_0000_0000_0000_0000_0000_0000_0000_u128) == x)
                == ((x % 0x0100_0000_0000_0000_0000_0000_0000_0000_u128) == 0u128)
        ) by (bit_vector);
        lemma_div_mod_fundamental(x as int, p);
    } else if fine == 2 {
        assert(
            ((x & 0xFFFF_0000_0000_0000_0000_0000_0000_0000_u128)
                & !0xFFFF_0000_0000_0000_0000_0000_0000_0000_u128) == 0u128
            && (x & 0xFFFF_0000_0000_0000_0000_0000_0000_0000_u128) as int
                + (x % 0x0001_0000_0000_0000_0000_0000_0000_0000_u128) as int == x as int
            && (x & !0xFFFF_0000_0000_0000_0000_0000_0000_0000_u128)
                == x % 0x0001_0000_0000_0000_0000_0000_0000_0000_u128
            && ((x & 0xFFFF_0000_0000_0000_0000_0000_0000_0000_u128) == x)
                == ((x % 0x0001_0000_0000_0000_0000_0000_0000_0000_u128) == 0u128)
        ) by (bit_vector);
        lemma_div_mod_fundamental(x as int, p);
    } else if fine == 3 {
        assert(
            ((x & 0xFFFF_FF00_0000_0000_0000_0000_0000_0000_u128)
                & !0xFFFF_FF00_0000_0000_0000_0000_0000_0000_u128) == 0u128
            && (x & 0xFFFF_FF00_0000_0000_0000_0000_0000_0000_u128) as int
                + (x % 0x0000_0100_0000_0000_0000_0000_0000_0000_u128) as int == x as int
            && (x & !0xFFFF_FF00_0000_0000_0000_0000_0000_0000_u128)
                == x % 0x0000_0100_0000_0000_0000_0000_0000_0000_u128
            && ((x & 0xFFFF_FF00_0000_0000_0000_0000_0000_0000_u128) == x)
                == ((x % 0x0000_0100_0000_0000_0000_0000_0000_0000_u128) == 0u128)
        ) by (bit_vector);
        lemma_div_mod_fundamental(x as int, p);
    } else if fine == 4 {
        assert(
            ((x & 0xFFFF_FFFF_0000_0000_0000_0000_0000_0000_u128)
                & !0xFFFF_FFFF_0000_0000_0000_0000_0000_0000_u128) == 0u128
            && (x & 0xFFFF_FFFF_0000_0000_0000_0000_0000_0000_u128) as int
                + (x % 0x0000_0001_0000_0000_0000_0000_0000_0000_u128) as int == x as int
            && (x & !0xFFFF_FFFF_0000_0000_0000_0000_0000_0000_u128)
                == x % 0x0000_0001_0000_0000_0000_0000_0000_0000_u128
            && ((x & 0xFFFF_FFFF_0000_0000_0000_0000_0000_0000_u128) == x)
                == ((x % 0x0000_0001_0000_0000_0000_0000_0000_0000_u128) == 0u128)
        ) by (bit_vector);
        lemma_div_mod_fundamental(x as int, p);
    } else if fine == 5 {
        assert(
            ((x & 0xFFFF_FFFF_FF00_0000_0000_0000_0000_0000_u128)
                & !0xFFFF_FFFF_FF00_0000_0000_0000_0000_0000_u128) == 0u128
            && (x & 0xFFFF_FFFF_FF00_0000_0000_0000_0000_0000_u128) as int
                + (x % 0x0000_0000_0100_0000_0000_0000_0000_0000_u128) as int == x as int
            && (x & !0xFFFF_FFFF_FF00_0000_0000_0000_0000_0000_u128)
                == x % 0x0000_0000_0100_0000_0000_0000_0000_0000_u128
            && ((x & 0xFFFF_FFFF_FF00_0000_0000_0000_0000_0000_u128) == x)
                == ((x % 0x0000_0000_0100_0000_0000_0000_0000_0000_u128) == 0u128)
        ) by (bit_vector);
        lemma_div_mod_fundamental(x as int, p);
    } else if fine == 6 {
        assert(
            ((x & 0xFFFF_FFFF_FFFF_0000_0000_0000_0000_0000_u128)
                & !0xFFFF_FFFF_FFFF_0000_0000_0000_0000_0000_u128) == 0u128
            && (x & 0xFFFF_FFFF_FFFF_0000_0000_0000_0000_0000_u128) as int
                + (x % 0x0000_0000_0001_0000_0000_0000_0000_0000_u128) as int == x as int
            && (x & !0xFFFF_FFFF_FFFF_0000_0000_0000_0000_0000_u128)
                == x % 0x0000_0000_0001_0000_0000_0000_0000_0000_u128
            && ((x & 0xFFFF_FFFF_FFFF_0000_0000_0000_0000_0000_u128) == x)
                == ((x % 0x0000_0000_0001_0000_0000_0000_0000_0000_u128) == 0u128)
        ) by (bit_vector);
        lemma_div_mod_fundamental(x as int, p);
    } else if fine == 7 {
        assert(
            ((x & 0xFFFF_FFFF_FFFF_FF00_0000_0000_0000_0000_u128)
                & !0xFFFF_FFFF_FFFF_FF00_0000_0000_0000_0000_u128) == 0u128
            && (x & 0xFFFF_FFFF_FFFF_FF00_0000_0000_0000_0000_u128) as int
                + (x % 0x0000_0000_0000_0100_0000_0000_0000_0000_u128) as int == x as int
            && (x & !0xFFFF_FFFF_FFFF_FF00_0000_0000_0000_0000_u128)
                == x % 0x0000_0000_0000_0100_0000_0000_0000_0000_u128
            && ((x & 0xFFFF_FFFF_FFFF_FF00_0000_0000_0000_0000_u128) == x)
                == ((x % 0x0000_0000_0000_0100_0000_0000_0000_0000_u128) == 0u128)
        ) by (bit_vector);
        lemma_div_mod_fundamental(x as int, p);
    } else if fine == 8 {
        assert(
            ((x & 0xFFFF_FFFF_FFFF_FFFF_0000_0000_0000_0000_u128)
                & !0xFFFF_FFFF_FFFF_FFFF_0000_0000_0000_0000_u128) == 0u128
            && (x & 0xFFFF_FFFF_FFFF_FFFF_0000_0000_0000_0000_u128) as int
                + (x % 0x0000_0000_0000_0001_0000_0000_0000_0000_u128) as int == x as int
            && (x & !0xFFFF_FFFF_FFFF_FFFF_0000_0000_0000_0000_u128)
                == x % 0x0000_0000_0000_0001_0000_0000_0000_0000_u128
            && ((x & 0xFFFF_FFFF_FFFF_FFFF_0000_0000_0000_0000_u128) == x)
                == ((x % 0x0000_0000_0000_0001_0000_0000_0000_0000_u128) == 0u128)
        ) by (bit_vector);
        lemma_div_mod_fundamental(x as int, p);
    } else if fine == 9 {
        assert(
            ((x & 0xFFFF_FFFF_FFFF_FFFF_FF00_0000_0000_0000_u128)
                & !0xFFFF_FFFF_FFFF_FFFF_FF00_0000_0000_0000_u128) == 0u128
            && (x & 0xFFFF_FFFF_FFFF_FFFF_FF00_0000_0000_0000_u128) as int
                + (x % 0x0000_0000_0000_0000_0100_0000_0000_0000_u128) as int == x as int
            && (x & !0xFFFF_FFFF_FFFF_FFFF_FF00_0000_0000_0000_u128)
                == x % 0x0000_0000_0000_0000_0100_0000_0000_0000_u128
            && ((x & 0xFFFF_FFFF_FFFF_FFFF_FF00_0000_0000_0000_u128) == x)
                == ((x % 0x0000_0000_0000_0000_0100_0000_0000_0000_u128) == 0u128)
        ) by (bit_vector);
        lemma_div_mod_fundamental(x as int, p);
    } else {
        assert(fine == 10);
        assert(
            ((x & 0xFFFF_FFFF_FFFF_FFFF_FFFF_0000_0000_0000_u128)
                & !0xFFFF_FFFF_FFFF_FFFF_FFFF_0000_0000_0000_u128) == 0u128
            && (x & 0xFFFF_FFFF_FFFF_FFFF_FFFF_0000_0000_0000_u128) as int
                + (x % 0x0000_0000_0000_0000_0001_0000_0000_0000_u128) as int == x as int
            && (x & !0xFFFF_FFFF_FFFF_FFFF_FFFF_0000_0000_0000_u128)
                == x % 0x0000_0000_0000_0000_0001_0000_0000_0000_u128
            && ((x & 0xFFFF_FFFF_FFFF_FFFF_FFFF_0000_0000_0000_u128) == x)
                == ((x % 0x0000_0000_0000_0000_0001_0000_0000_0000_u128) == 0u128)
        ) by (bit_vector);
        lemma_div_mod_fundamental(x as int, p);
    }
    assert(m == spec_fine_mask(fine));
}

/// Bridges `x >> 64` and `x & u64::MAX` to exact division and remainder by `2^64`.
proof fn lemma_u128_split_64(x: u128)
    ensures
        (x >> 64u32) as int == (x as int) / (pow2(64) as int),
        (x & 0xFFFF_FFFF_FFFF_FFFF_u128) as int == (x as int) % (pow2(64) as int),
        (x >> 64u32) < 0x1_0000_0000_0000_0000_u128,
        (x & 0xFFFF_FFFF_FFFF_FFFF_u128) < 0x1_0000_0000_0000_0000_u128,
        x as int == ((x >> 64u32) as int) * (pow2(64) as int)
            + ((x & 0xFFFF_FFFF_FFFF_FFFF_u128) as int),
{
    lemma_pow2_values();
    assert(
        (x >> 64u32) == x / 0x1_0000_0000_0000_0000_u128
        && (x & 0xFFFF_FFFF_FFFF_FFFF_u128) == x % 0x1_0000_0000_0000_0000_u128
        && (x >> 64u32) < 0x1_0000_0000_0000_0000_u128
        && (x & 0xFFFF_FFFF_FFFF_FFFF_u128) < 0x1_0000_0000_0000_0000_u128
    ) by (bit_vector);
    lemma_div_mod_fundamental(x as int, pow2(64) as int);
}

/// Proves that the 64-bit products in `fine_to_nanos` cannot overflow `u128`.
proof fn lemma_fine_to_nanos_mul_bounds(hi: u128, lo: u128)
    requires
        hi < 0x1_0000_0000_0000_0000_u128,
        lo < 0x1_0000_0000_0000_0000_u128,
    ensures
        (lo as int) * 1_000_000_000 <= u128::MAX as int,
        (hi as int) * 1_000_000_000 <= u128::MAX as int,
{
    lemma_pow2_values();
    let p64 = pow2(64) as int;
    let n = 1_000_000_000int;
    assert((lo as int) * n < p64 * n && (hi as int) * n < p64 * n && p64 * n <= u128::MAX as int)
        by (nonlinear_arith)
        requires
            0 <= (lo as int),
            (lo as int) < p64,
            0 <= (hi as int),
            (hi as int) < p64,
            p64 == 0x1_0000_0000_0000_0000int,
            n == 1_000_000_000int;
}

/// Proves that `hi_prod + carry` in `fine_to_nanos` cannot overflow `u128`.
proof fn lemma_fine_to_nanos_sum_bound(
    hi: u128,
    lo: u128,
    lo_prod: u128,
    carry: u128,
    hi_prod: u128,
)
    requires
        hi < 0x1_0000_0000_0000_0000_u128,
        lo < 0x1_0000_0000_0000_0000_u128,
        lo_prod as int == (lo as int) * 1_000_000_000,
        carry == lo_prod >> 64u32,
        hi_prod as int == (hi as int) * 1_000_000_000,
    ensures
        (hi_prod as int) + (carry as int) <= u128::MAX as int,
{
    lemma_pow2_values();
    lemma_u128_split_64(lo_prod);
    let p64 = pow2(64) as int;
    let n = 1_000_000_000int;
    lemma_div_mod_fundamental(lo_prod as int, p64);
    assert(
        (carry as int) < n
        && (hi_prod as int) + (carry as int) < p64 * n
        && p64 * n <= u128::MAX as int
    ) by (nonlinear_arith)
        requires
            0 <= (lo as int),
            (lo as int) < p64,
            0 <= (hi as int),
            (hi as int) < p64,
            lo_prod as int == (lo as int) * n,
            hi_prod as int == (hi as int) * n,
            lo_prod as int == (carry as int) * p64 + ((lo_prod as int) % p64),
            0 <= (lo_prod as int) % p64,
            (lo_prod as int) % p64 < p64,
            p64 == 0x1_0000_0000_0000_0000int,
            n == 1_000_000_000int;
}

/// Proves that `fine_to_nanos` computes `floor(fine * 10^9 / 2^128) < 10^9` exactly.
proof fn lemma_fine_to_nanos_exact(
    fine: u128,
    hi: u128,
    lo: u128,
    lo_prod: u128,
    carry: u128,
    hi_prod: u128,
    sum: u128,
    res_wide: u128,
)
    requires
        hi == fine >> 64u32,
        lo == fine & 0xFFFF_FFFF_FFFF_FFFF_u128,
        lo_prod as int == (lo as int) * 1_000_000_000,
        carry == lo_prod >> 64u32,
        hi_prod as int == (hi as int) * 1_000_000_000,
        sum as int == hi_prod as int + carry as int,
        res_wide == sum >> 64u32,
    ensures
        res_wide as int == spec_fine_to_nanos(fine as int),
        res_wide < 1_000_000_000_u128,
{
    lemma_pow2_values();
    lemma_u128_split_64(fine);
    lemma_u128_split_64(lo_prod);
    lemma_u128_split_64(sum);
    let p64 = pow2(64) as int;
    let p128 = pow2(128) as int;
    let n = spec_nanos_per_sec();
    let r = (lo_prod as int) % p64;
    let s = (sum as int) % p64;
    let q = res_wide as int;
    lemma_div_mod_fundamental(lo_prod as int, p64);
    lemma_div_mod_fundamental(sum as int, p64);
    assert(
        (fine as int) * n == q * p128 + (s * p64 + r)
        && 0 <= s * p64 + r < p128
        && p128 == p64 * p64
    ) by (nonlinear_arith)
        requires
            fine as int == (hi as int) * p64 + (lo as int),
            lo_prod as int == (lo as int) * n,
            lo_prod as int == (carry as int) * p64 + r,
            0 <= r < p64,
            hi_prod as int == (hi as int) * n,
            sum as int == hi_prod as int + carry as int,
            sum as int == q * p64 + s,
            0 <= s < p64,
            p64 == 0x1_0000_0000_0000_0000int,
            p128 == 0x1_0000_0000_0000_0000_0000_0000_0000_0000int;
    lemma_div_unique((fine as int) * n, p128, q, s * p64 + r);
    assert(q < n) by (nonlinear_arith)
        requires
            0 <= (fine as int),
            (fine as int) < p128,
            (fine as int) * n == q * p128 + (s * p64 + r),
            0 <= s * p64 + r,
            s * p64 + r < p128,
            p128 > 0,
            n == 1_000_000_000int;
}

/// Bridges `x << 98` to exact multiplication by `2^98` when `x < 10^9`.
proof fn lemma_u128_shl_98(x: u128)
    requires
        x < 1_000_000_000_u128,
    ensures
        (x << 98u32) as int == (x as int) * (pow2(98) as int),
{
    lemma_pow2_values();
    let y = x << 98u32;
    assert(
        (y >> 98u32) == x
        && (y >> 98u32) == y / 0x0000_0004_0000_0000_0000_0000_0000_0000_u128
        && (y % 0x0000_0004_0000_0000_0000_0000_0000_0000_u128) == 0u128
    ) by (bit_vector)
        requires x < 1_000_000_000_u128, y == x << 98u32;
    lemma_div_mod_fundamental(y as int, pow2(98) as int);
}

/// Bridges `x << 30` to exact multiplication by `2^30` when `x < 2^98`.
proof fn lemma_u128_shl_30(x: u128)
    requires
        x < 0x0000_0004_0000_0000_0000_0000_0000_0000_u128,
    ensures
        (x << 30u32) as int == (x as int) * (pow2(30) as int),
{
    lemma_pow2_values();
    let y = x << 30u32;
    assert(
        (y >> 30u32) == x
        && (y >> 30u32) == y / 0x4000_0000_u128
        && (y % 0x4000_0000_u128) == 0u128
    ) by (bit_vector)
        requires
            x < 0x0000_0004_0000_0000_0000_0000_0000_0000_u128,
            y == x << 30u32;
    lemma_div_mod_fundamental(y as int, pow2(30) as int);
}

/// Proves `((nanos << 98) / 10^9) < 2^98` when `nanos < 10^9`.
proof fn lemma_nanos_fraction_bound(wide: u128, shifted: u128, fraction: u128)
    requires
        wide < 1_000_000_000_u128,
        shifted as int == (wide as int) * (pow2(98) as int),
        fraction == shifted / 1_000_000_000_u128,
    ensures
        fraction < 0x0000_0004_0000_0000_0000_0000_0000_0000_u128,
{
    lemma_pow2_values();
    let p98 = pow2(98) as int;
    let n = spec_nanos_per_sec();
    lemma_div_mod_fundamental(shifted as int, n);
    assert((fraction as int) < p98) by (nonlinear_arith)
        requires
            0 <= (wide as int),
            (wide as int) < n,
            shifted as int == (wide as int) * p98,
            shifted as int == (fraction as int) * n + ((shifted as int) % n),
            0 <= (shifted as int) % n,
            (shifted as int) % n < n,
            p98 > 0,
            n == 1_000_000_000int;
}

/// Proves that `nanos_to_fine` clears all bits below resolution and equals
/// `floor(nanos * 2^(8 * fine_octets) / 10^9) * 2^(128 - 8 * fine_octets)`.
proof fn lemma_nanos_to_fine_exact(
    nanos: u32,
    fine_octets: u8,
    shifted: u128,
    fraction: u128,
    aligned: u128,
    mask: u128,
    res: u128,
)
    requires
        nanos < 1_000_000_000_u32,
        fine_octets <= 10,
        shifted as int == (nanos as int) * (pow2(98) as int),
        fraction == shifted / 1_000_000_000_u128,
        fraction < 0x0000_0004_0000_0000_0000_0000_0000_0000_u128,
        aligned == fraction << 30u32,
        mask == spec_fine_mask(fine_octets),
        res == aligned & mask,
    ensures
        (res & !spec_fine_mask(fine_octets)) == 0u128,
        res as int == spec_nanos_to_fine(nanos as int, fine_octets as nat),
{
    lemma_pow2_values();
    lemma_u128_shl_30(fraction);
    lemma_fine_mask_semantics(aligned, fine_octets);
    let b: nat = (8 * fine_octets) as nat;
    let rem: nat = (128 - 8 * fine_octets) as nat;
    let shift_diff: nat = (98 - 8 * fine_octets) as nat;
    let n = spec_nanos_per_sec();
    lemma_pow2_pos(b);
    lemma_pow2_pos(rem);
    lemma_pow2_pos(shift_diff);
    lemma_pow2_adds(30, shift_diff);
    lemma_pow2_adds(b, shift_diff);
    assert(30 + shift_diff == rem);
    assert(b + shift_diff == 98);
    // aligned / 2^rem == (fraction * 2^30) / (2^30 * 2^(98 - b)) == fraction / 2^(98 - b)
    assert(pow2(rem) as int == (pow2(shift_diff) as int) * (pow2(30) as int)) by (nonlinear_arith)
        requires pow2(rem) == pow2(30) * pow2(shift_diff);
    lemma_div_cancel(fraction as int, pow2(shift_diff) as int, pow2(30) as int);
    assert((aligned as int) / (pow2(rem) as int) == (fraction as int) / (pow2(shift_diff) as int));
    // fraction / 2^(98 - b) == (shifted / n) / 2^(98 - b) == shifted / (n * 2^(98 - b))
    lemma_div_div(shifted as int, n, pow2(shift_diff) as int);
    // shifted == (nanos * 2^b) * 2^(98 - b)
    assert(shifted as int == ((nanos as int) * (pow2(b) as int)) * (pow2(shift_diff) as int))
        by (nonlinear_arith)
        requires
            shifted as int == (nanos as int) * (pow2(98) as int),
            pow2(98) == pow2(b) * pow2(shift_diff);
    lemma_div_cancel((nanos as int) * (pow2(b) as int), n, pow2(shift_diff) as int);
    assert(
        (aligned as int) / (pow2(rem) as int)
            == ((nanos as int) * (pow2(b) as int)) / n
    );
}

} // verus!

/// Largest coarse value fitting `coarse` octets: `2^(8 * coarse) - 1` (301.0 §3.2.2; TIME-012,
/// GEN-020).
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    requires 1 <= coarse <= 7,
    ensures res as int == pow2((8 * coarse) as nat) as int - 1,
))]
#[expect(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "1 <= coarse <= 7 so 8*coarse in 8..=56 and 64 - 8*coarse in 8..=56 < 64; proven by Verus"
)]
pub(crate) const fn coarse_max(coarse: u8) -> u64 {
    let shift = 64_u32 - (coarse as u32) * 8_u32;
    let r = u64::MAX >> shift;
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_coarse_max(coarse);
    }
    r
}

/// Bitmask of the top `8 * fine` bits of a left-aligned 128-bit CUC fraction (`0` when `fine == 0`)
/// (301.0 §3.2.1; TIME-011, GEN-020).
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    requires fine <= 10,
    ensures
        res == spec_fine_mask(fine),
        res as int == pow2(128) as int - pow2((128 - 8 * fine) as nat) as int,
        fine == 0 ==> res == 0_u128,
))]
#[expect(
    clippy::as_conversions,
    reason = "u8 to u32 is widening and lossless in const fn"
)]
pub(crate) const fn fine_mask(fine: u8) -> u128 {
    let shift = (fine as u32) * 8_u32;
    let r = !(u128::MAX >> shift);
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_fine_mask(fine);
    }
    r
}

/// CUC T-field length in octets: `coarse + fine <= 17` (301.0 §3.2.1; TIME-003, TIME-010, GEN-020).
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    requires
        1 <= coarse <= 7,
        fine <= 10,
    ensures
        res as int == coarse as int + fine as int,
        res <= 17,
))]
#[expect(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "1 <= coarse <= 7 and 0 <= fine <= 10 so sum <= 17 <= usize::MAX; proven by Verus"
)]
pub(crate) const fn t_len(coarse: u8, fine: u8) -> usize {
    (coarse as usize) + (fine as usize)
}

/// Converts a left-aligned 128-bit CUC binary fraction to whole nanoseconds, truncated toward zero:
/// `floor(fine * 10^9 / 2^128) < 10^9` (301.0 §3.2.1; TIME-011, GEN-020).
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    ensures
        res as int == spec_fine_to_nanos(fine as int),
        res < 1_000_000_000,
))]
#[expect(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "hi, lo < 2^64 and nanos = 10^9 < 2^30 so products < 2^94, sum < 2^94 < 2^128, and sum >> 64 < 10^9 < 2^32; proven by Verus"
)]
pub(crate) const fn fine_to_nanos(fine: u128) -> u32 {
    let hi: u128 = fine >> 64_u32;
    let lo: u128 = fine & 0xFFFF_FFFF_FFFF_FFFF_u128;
    let nanos: u128 = 1_000_000_000_u128;
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_u128_split_64(fine);
        lemma_fine_to_nanos_mul_bounds(hi, lo);
    }
    let lo_prod: u128 = lo * nanos;
    let carry: u128 = lo_prod >> 64_u32;
    let hi_prod: u128 = hi * nanos;
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_fine_to_nanos_sum_bound(hi, lo, lo_prod, carry, hi_prod);
    }
    let sum: u128 = hi_prod + carry;
    let res_wide: u128 = sum >> 64_u32;
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_fine_to_nanos_exact(fine, hi, lo, lo_prod, carry, hi_prod, sum, res_wide);
    }
    res_wide as u32
}

/// Converts `nanos < 10^9` to a left-aligned 128-bit CUC binary fraction truncated down to
/// `fine_octets` octets (`0 <= fine_octets <= 10`) (301.0 §3.2.1; TIME-011, GEN-020, OI-40).
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    requires
        nanos < 1_000_000_000,
        fine_octets <= 10,
    ensures
        (res & !spec_fine_mask(fine_octets)) == 0_u128,
        res as int == spec_nanos_to_fine(nanos as int, fine_octets as nat),
))]
#[expect(
    clippy::as_conversions,
    reason = "u32 to u128 is widening and lossless in const fn"
)]
pub(crate) const fn nanos_to_fine(nanos: u32, fine_octets: u8) -> u128 {
    let wide: u128 = nanos as u128;
    let shifted: u128 = wide << 98_u32;
    let fraction: u128 = shifted / 1_000_000_000_u128;
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_u128_shl_98(wide);
        lemma_nanos_fraction_bound(wide, shifted, fraction);
    }
    let aligned: u128 = fraction << 30_u32;
    let mask: u128 = fine_mask(fine_octets);
    let res: u128 = aligned & mask;
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_nanos_to_fine_exact(nanos, fine_octets, shifted, fraction, aligned, mask, res);
    }
    res
}

#[cfg(verus_keep_ghost)]
verus! {

/// Helper: for any valid `v` (`v % 2^(128 - 8 * f) == 0`), `spec_fine_to_nanos(v) == (k * 10^9) / 2^(8 * f)`
/// where `k = v / 2^(128 - 8 * f)`.
proof fn lemma_fine_to_nanos_scaled(v: u128, f: u8)
    requires
        f <= 10,
        (v & !spec_fine_mask(f)) == 0u128,
    ensures
        v as int == ((v as int) / (pow2((128 - 8 * f) as nat) as int))
            * (pow2((128 - 8 * f) as nat) as int),
        spec_fine_to_nanos(v as int)
            == (((v as int) / (pow2((128 - 8 * f) as nat) as int)) * spec_nanos_per_sec())
                / (pow2((8 * f) as nat) as int),
{
    lemma_fine_mask_semantics(v, f);
    let b: nat = (8 * f) as nat;
    let rem: nat = (128 - 8 * f) as nat;
    let m = pow2(b) as int;
    let s = pow2(rem) as int;
    let n = spec_nanos_per_sec();
    lemma_pow2_pos(b);
    lemma_pow2_pos(rem);
    lemma_pow2_adds(b, rem);
    assert(b + rem == 128);
    let k = (v as int) / s;
    lemma_div_mod_fundamental(v as int, s);
    assert((v as int) * n == (k * n) * s) by (nonlinear_arith)
        requires v as int == k * s;
    assert(pow2(128) as int == m * s);
    lemma_div_cancel(k * n, m, s);
}

/// Monotonicity / no-future-time for `nanos -> fine -> nanos` (TIME-011, OI-40):
/// for all `fine_octets in 0..=10` and `ns < 10^9`, `fine_to_nanos(nanos_to_fine(ns, f)) <= ns`.
pub proof fn lemma_roundtrip_nanos_no_future_time(ns: u32, f: u8)
    requires
        ns < 1_000_000_000_u32,
        f <= 10,
    ensures
        spec_fine_to_nanos(spec_nanos_to_fine(ns as int, f as nat)) <= ns as int,
{
    let b: nat = (8 * f) as nat;
    let rem: nat = (128 - 8 * f) as nat;
    let m = pow2(b) as int;
    let s = pow2(rem) as int;
    let n = spec_nanos_per_sec();
    lemma_pow2_pos(b);
    lemma_pow2_pos(rem);
    lemma_pow2_adds(b, rem);
    assert(b + rem == 128);
    let k = ((ns as int) * m) / n;
    lemma_div_mod_fundamental((ns as int) * m, n);
    assert(0 <= k * n <= (ns as int) * m) by (nonlinear_arith)
        requires
            (ns as int) * m == k * n + (((ns as int) * m) % n),
            0 <= ((ns as int) * m) % n,
            ((ns as int) * m) % n < n,
            k >= 0,
            n > 0;
    assert((k * s) * n == (k * n) * s) by (nonlinear_arith);
    lemma_div_cancel(k * n, m, s);
    lemma_div_mono(k * n, (ns as int) * m, m);
    lemma_div_unique((ns as int) * m, m, ns as int, 0);
}

/// Monotonicity / no-future-time for `fine -> nanos -> fine` (TIME-011, OI-40):
/// for all `fine_octets in 0..=10` and valid `v` (`v & !fine_mask(f) == 0`),
/// `nanos_to_fine(fine_to_nanos(v), f) <= v`.
pub proof fn lemma_roundtrip_fine_no_future_time(v: u128, f: u8)
    requires
        f <= 10,
        (v & !spec_fine_mask(f)) == 0u128,
    ensures
        spec_nanos_to_fine(spec_fine_to_nanos(v as int), f as nat) <= v as int,
{
    lemma_fine_to_nanos_scaled(v, f);
    let b: nat = (8 * f) as nat;
    let rem: nat = (128 - 8 * f) as nat;
    let m = pow2(b) as int;
    let s = pow2(rem) as int;
    let n = spec_nanos_per_sec();
    lemma_pow2_pos(b);
    lemma_pow2_pos(rem);
    let k = (v as int) / s;
    let ns = (k * n) / m;
    lemma_div_mod_fundamental(k * n, m);
    assert(0 <= ns * m <= k * n) by (nonlinear_arith)
        requires
            k * n == ns * m + ((k * n) % m),
            0 <= (k * n) % m,
            (k * n) % m < m,
            ns >= 0,
            m > 0;
    lemma_div_mono(ns * m, k * n, n);
    lemma_div_unique(k * n, n, k, 0);
    assert(((ns * m) / n) * s <= k * s) by (nonlinear_arith)
        requires (ns * m) / n <= k, s > 0;
}

/// Exactness of `fine -> nanos -> fine` for `f <= 1` (TIME-011, OI-40):
/// `2^-8 s = 3_906_250 ns` is exact, so every representable value round-trips with zero loss.
pub proof fn lemma_roundtrip_fine_exact_le_1(v: u128, f: u8)
    requires
        f <= 1,
        (v & !spec_fine_mask(f)) == 0u128,
    ensures
        spec_nanos_to_fine(spec_fine_to_nanos(v as int), f as nat) == v as int,
{
    lemma_pow2_values();
    lemma_fine_to_nanos_scaled(v, f);
    let b: nat = (8 * f) as nat;
    let rem: nat = (128 - 8 * f) as nat;
    let m = pow2(b) as int;
    let s = pow2(rem) as int;
    let n = spec_nanos_per_sec();
    let k = (v as int) / s;
    if f == 0 {
        lemma_fine_mask_semantics(v, 0);
        lemma_div_unique(v as int, pow2(128) as int, 0, v as int);
        assert(k == 0);
        assert(v as int == 0);
    } else {
        assert(f == 1);
        assert(m == 256);
        assert(n == 256 * 3_906_250);
        assert(k * n == (k * 3_906_250) * 256) by (nonlinear_arith)
            requires n == 256 * 3_906_250;
        lemma_div_unique(k * n, 256, k * 3_906_250, 0);
        let ns = k * 3_906_250;
        assert(ns * 256 == k * n) by (nonlinear_arith)
            requires ns == k * 3_906_250, n == 256 * 3_906_250;
        lemma_div_unique(ns * 256, n, k, 0);
    }
}

/// Tight 1-LSB bound for `fine -> nanos -> fine` when `f in 2..=3` (TIME-011, OI-40):
/// `v - 2^(128 - 8*f) <= nanos_to_fine(fine_to_nanos(v), f) <= v`, and exact when
/// `v % 2^(128 - 9) == 0` (multiples of `2^-9 s = 1_953_125 ns`).
pub proof fn lemma_roundtrip_fine_bound_2_to_3(v: u128, f: u8)
    requires
        2 <= f <= 3,
        (v & !spec_fine_mask(f)) == 0u128,
    ensures
        v as int - (pow2((128 - 8 * f) as nat) as int)
            <= spec_nanos_to_fine(spec_fine_to_nanos(v as int), f as nat)
            <= v as int,
        ((v as int) % (pow2(119) as int) == 0)
            ==> spec_nanos_to_fine(spec_fine_to_nanos(v as int), f as nat) == v as int,
{
    lemma_pow2_values();
    lemma_roundtrip_fine_no_future_time(v, f);
    lemma_fine_to_nanos_scaled(v, f);
    let b: nat = (8 * f) as nat;
    let rem: nat = (128 - 8 * f) as nat;
    let m = pow2(b) as int;
    let s = pow2(rem) as int;
    let n = spec_nanos_per_sec();
    lemma_pow2_pos(b);
    lemma_pow2_pos(rem);
    assert(m < n) by {
        if f == 2 {
            assert(m == 0x1_0000);
        } else {
            assert(f == 3 && m == 0x100_0000);
        }
    }
    let k = (v as int) / s;
    let ns = (k * n) / m;
    lemma_div_mod_fundamental(k * n, m);
    if k == 0 {
        assert(v as int == 0);
        assert(ns == 0);
        assert(spec_nanos_to_fine(0, f as nat) == 0);
    } else {
        assert(k >= 1);
        assert((k - 1) * n < ns * m) by (nonlinear_arith)
            requires
                k * n == ns * m + ((k * n) % m),
                0 <= (k * n) % m,
                (k * n) % m < m,
                m < n;
        lemma_div_mono((k - 1) * n, ns * m, n);
        lemma_div_unique((k - 1) * n, n, k - 1, 0);
        assert(((ns * m) / n) * s >= (k - 1) * s) by (nonlinear_arith)
            requires (ns * m) / n >= k - 1, s > 0;
        assert((k - 1) * s == v as int - s) by (nonlinear_arith)
            requires v as int == k * s;
    }
    if (v as int) % (pow2(119) as int) == 0 {
        let p119 = pow2(119) as int;
        let q = (v as int) / p119;
        lemma_div_mod_fundamental(v as int, p119);
        assert(v as int == q * p119);
        assert(pow2(128) as int == 512 * p119) by {
            lemma_pow2_adds(9, 119);
        }
        assert((v as int) * n == (q * 1_953_125) * (pow2(128) as int)) by (nonlinear_arith)
            requires
                v as int == q * p119,
                n == 512 * 1_953_125,
                pow2(128) as int == 512 * p119;
        lemma_div_unique((v as int) * n, pow2(128) as int, q * 1_953_125, 0);
        assert(ns == q * 1_953_125);
        let shift_hi: nat = (8 * f - 9) as nat;
        assert(9 + shift_hi == b);
        assert(shift_hi + rem == 119);
        lemma_pow2_adds(9, shift_hi);
        lemma_pow2_adds(shift_hi, rem);
        assert(m == 512 * (pow2(shift_hi) as int));
        assert(p119 == (pow2(shift_hi) as int) * s);
        assert(ns * m == (q * (pow2(shift_hi) as int)) * n) by (nonlinear_arith)
            requires
                ns == q * 1_953_125,
                m == 512 * (pow2(shift_hi) as int),
                n == 512 * 1_953_125;
        lemma_div_unique(ns * m, n, q * (pow2(shift_hi) as int), 0);
        assert((q * (pow2(shift_hi) as int)) * s == v as int) by (nonlinear_arith)
            requires
                v as int == q * p119,
                p119 == (pow2(shift_hi) as int) * s;
    }
}

/// Tight 1-ns bound for `nanos -> fine -> nanos` when `f in 4..=10` (TIME-011, OI-40):
/// `ns - 1 <= fine_to_nanos(nanos_to_fine(ns, f)) <= ns`, and exact when `ns % 1_953_125 == 0`.
pub proof fn lemma_roundtrip_nanos_bound_4_to_10(ns: u32, f: u8)
    requires
        ns < 1_000_000_000_u32,
        4 <= f <= 10,
    ensures
        ns as int - 1
            <= spec_fine_to_nanos(spec_nanos_to_fine(ns as int, f as nat))
            <= ns as int,
        ((ns as int) % 1_953_125 == 0)
            ==> spec_fine_to_nanos(spec_nanos_to_fine(ns as int, f as nat)) == ns as int,
{
    lemma_pow2_values();
    lemma_roundtrip_nanos_no_future_time(ns, f);
    let b: nat = (8 * f) as nat;
    let rem: nat = (128 - 8 * f) as nat;
    let m = pow2(b) as int;
    let s = pow2(rem) as int;
    let n = spec_nanos_per_sec();
    lemma_pow2_pos(b);
    lemma_pow2_pos(rem);
    lemma_pow2_adds(b, rem);
    assert(b + rem == 128);
    assert(m > n) by {
        assert(32 + (b - 32) as nat == b);
        lemma_pow2_adds(32, (b - 32) as nat);
        lemma_pow2_pos((b - 32) as nat);
        assert(m == (pow2(32) as int) * (pow2((b - 32) as nat) as int));
        assert(m >= pow2(32) as int) by (nonlinear_arith)
            requires
                m == (pow2(32) as int) * (pow2((b - 32) as nat) as int),
                pow2((b - 32) as nat) >= 1,
                pow2(32) == 0x1_0000_0000nat;
    }
    let k = ((ns as int) * m) / n;
    lemma_div_mod_fundamental((ns as int) * m, n);
    assert((k * s) * n == (k * n) * s) by (nonlinear_arith);
    lemma_div_cancel(k * n, m, s);
    assert(spec_fine_to_nanos(k * s) == (k * n) / m);
    if ns == 0 {
        assert((ns as int) * m == 0) by (nonlinear_arith)
            requires ns == 0;
        lemma_div_unique(0, n, 0, 0);
        assert(k == 0);
        assert(k * n == 0) by (nonlinear_arith)
            requires k == 0;
        lemma_div_unique(0, m, 0, 0);
        assert((k * n) / m == 0);
    } else {
        assert((ns as int) >= 1);
        assert(((ns as int) - 1) * m < k * n) by (nonlinear_arith)
            requires
                (ns as int) * m == k * n + (((ns as int) * m) % n),
                0 <= ((ns as int) * m) % n,
                ((ns as int) * m) % n < n,
                n < m;
        lemma_div_mono(((ns as int) - 1) * m, k * n, m);
        lemma_div_unique(((ns as int) - 1) * m, m, (ns as int) - 1, 0);
    }
    if (ns as int) % 1_953_125 == 0 {
        let q = (ns as int) / 1_953_125;
        lemma_div_mod_fundamental(ns as int, 1_953_125);
        assert(ns as int == q * 1_953_125);
        let shift_hi: nat = (b - 9) as nat;
        assert(9 + shift_hi == b);
        lemma_pow2_adds(9, shift_hi);
        assert(m == 512 * (pow2(shift_hi) as int));
        assert((ns as int) * m == (q * (pow2(shift_hi) as int)) * n) by (nonlinear_arith)
            requires
                ns as int == q * 1_953_125,
                m == 512 * (pow2(shift_hi) as int),
                n == 512 * 1_953_125;
        lemma_div_unique((ns as int) * m, n, q * (pow2(shift_hi) as int), 0);
        assert(k == q * (pow2(shift_hi) as int));
        assert(k * n == (ns as int) * m) by (nonlinear_arith)
            requires
                k == q * (pow2(shift_hi) as int),
                ns as int == q * 1_953_125,
                m == 512 * (pow2(shift_hi) as int),
                n == 512 * 1_953_125;
        lemma_div_unique(k * n, m, ns as int, 0);
    }
}

} // verus!
