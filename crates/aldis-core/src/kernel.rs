//! Verified `ModCounter` arithmetic, continuity classification, and bit-field span/part kernel
//! (CMN-030, CMN-031, GEN-020, GEN-024, GEN-050, GEN-051; OI-42 option (b)).
//!
//! This module is compiled directly into `aldis-core` (`no_std`, zero external dependencies) and
//! verified directly by Verus (`verus --edition=2024 --crate-type=lib
//! crates/aldis-core/src/kernel.rs`) under `cfg(verus_keep_ghost)`.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Continuity class of a received modular counter value relative to the previous one (CMN-031).
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CounterClass {
    /// Forward distance 1.
    InSequence,
    /// Forward distance 2..=2^(bits-1); `missing` = distance - 1.
    Gap {
        /// Number of counts skipped.
        missing: u64,
    },
    /// Forward distance 0.
    Repeat,
    /// Forward distance > 2^(bits-1).
    Backwards,
}

/// Verified octet span and alignment parameters for a 1–64 bit field (GEN-050, GEN-051).
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RawSpan {
    /// First octet index covered by the field (`<= last < buf_len`).
    pub(crate) first: usize,
    /// Last octet index covered by the field (`last - first <= 8`).
    pub(crate) last: usize,
    /// Right-shift within the big-endian octet span (`shift + width <= span_bits <= 72`).
    pub(crate) shift: u32,
    /// Low-bit mask `2^width - 1`.
    pub(crate) mask: u64,
}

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

/// Mathematical forward distance `(next - prev) mod 2^bits` in `0..2^bits`.
pub open spec fn spec_counter_distance(bits: u8, prev: u64, next: u64) -> int {
    ((next as int - prev as int) + pow2(bits as nat)) % (pow2(bits as nat) as int)
}

proof fn lemma_pow2_pos(n: nat)
    ensures
        pow2(n) >= 1,
    decreases n,
{
    if n > 0 {
        lemma_pow2_pos((n - 1) as nat);
    }
}

proof fn lemma_pow2_add(a: nat, b: nat)
    ensures
        pow2(a + b) == pow2(a) * pow2(b),
    decreases b,
{
    if b == 0 {
        assert(pow2(0) == 1);
        assert(a + 0 == a);
    } else {
        let b1: nat = (b - 1) as nat;
        lemma_pow2_add(a, b1);
        assert(a + b == (a + b1) + 1);
        assert(pow2(a + b) == 2 * pow2(a + b1));
        assert(pow2(b) == 2 * pow2(b1));
        let pa: nat = pow2(a);
        let pb1: nat = pow2(b1);
        assert(2 * (pa * pb1) == pa * (2 * pb1)) by (nonlinear_arith);
    }
}

proof fn lemma_pow2_64()
    ensures
        pow2(64) == 0x1_0000_0000_0000_0000int,
{
    assert(pow2(8) == 256) by (compute_only);
    lemma_pow2_add(8, 8);
    assert(pow2(16) == 0x1_0000int);
    lemma_pow2_add(16, 16);
    assert(pow2(32) == 0x1_0000_0000int);
    lemma_pow2_add(32, 32);
}

proof fn lemma_pow2_divides_64(bits: u8)
    requires
        1 <= bits <= 64,
    ensures
        0x1_0000_0000_0000_0000int == pow2((64 - bits) as nat) * pow2(bits as nat),
{
    lemma_pow2_add((64 - bits) as nat, bits as nat);
    lemma_pow2_64();
}

proof fn lemma_mod_bound(a: int, m: int)
    requires
        m > 0,
    ensures
        0 <= a % m < m,
{
    let q: int = a / m;
    let r: int = a % m;
    assert(a == q * m + r && 0 <= r < m) by (nonlinear_arith)
        requires
            m > 0,
            q == a / m,
            r == a % m;
}

proof fn lemma_div_mod_unique(x: int, d: int, q: int, r: int)
    requires
        d > 0,
        x == q * d + r,
        0 <= r < d,
    ensures
        x / d == q,
        x % d == r,
{
    let q0: int = x / d;
    let r0: int = x % d;
    assert(x == q0 * d + r0 && 0 <= r0 < d) by (nonlinear_arith)
        requires
            d > 0,
            q0 == x / d,
            r0 == x % d;
    if q0 > q {
        assert(q0 * d >= q * d + d) by (nonlinear_arith)
            requires
                q0 > q,
                d > 0;
        assert(false);
    } else if q0 < q {
        assert(q * d >= q0 * d + d) by (nonlinear_arith)
            requires
                q > q0,
                d > 0;
        assert(false);
    }
    assert(q0 == q);
    assert(r0 == r);
}

proof fn lemma_mod_add_multiple(a: int, k: int, m: int)
    requires
        m > 0,
    ensures
        (a + k * m) % m == a % m,
{
    let q: int = a / m;
    let r: int = a % m;
    assert(a == q * m + r && 0 <= r < m) by (nonlinear_arith)
        requires
            m > 0,
            q == a / m,
            r == a % m;
    assert(a + k * m == (q + k) * m + r) by (nonlinear_arith)
        requires
            a == q * m + r;
    lemma_div_mod_unique(a + k * m, m, q + k, r);
}

proof fn lemma_wrapping_sub_u64(a: u64, b: u64)
    ensures
        a >= b ==> a.wrapping_sub(b) as int == a as int - b as int,
        a < b ==> a.wrapping_sub(b) as int == (a as int - b as int) + 0x1_0000_0000_0000_0000int,
{
    if a >= b {
        assert(a.wrapping_sub(b) == sub(a, b)) by (bit_vector)
            requires
                a >= b;
    } else {
        assert(a.wrapping_sub(b) as int == (a as int - b as int) + 0x1_0000_0000_0000_0000int)
            by (bit_vector)
            requires
                a < b;
    }
}

proof fn lemma_wrapping_add_one_u64(a: u64)
    ensures
        a < u64::MAX ==> a.wrapping_add(1u64) as int == a as int + 1,
        a == u64::MAX ==> a.wrapping_add(1u64) == 0u64,
{
    if a < u64::MAX {
        assert(a.wrapping_add(1u64) == add(a, 1u64)) by (bit_vector)
            requires
                a < u64::MAX;
    } else {
        assert(a.wrapping_add(1u64) == 0u64) by (bit_vector)
            requires
                a == u64::MAX;
    }
}

proof fn lemma_mask_u64(bits: u8)
    requires
        1 <= bits <= 64,
    ensures
        (u64::MAX >> ((64 - bits) as u64)) as int == pow2(bits as nat) - 1,
    decreases bits,
{
    if bits == 1 {
        assert((u64::MAX >> 63u64) == 1u64) by (bit_vector);
    } else {
        lemma_mask_u64((bits - 1) as u8);
        let s: u64 = (64 - bits) as u64;
        let prev: u64 = u64::MAX >> add(s, 1u64);
        assert((u64::MAX >> s) == ((u64::MAX >> add(s, 1u64)) << 1u64) | 1u64) by (bit_vector)
            requires
                s < 63u64;
        assert(prev <= 0x7FFF_FFFF_FFFF_FFFFu64) by (bit_vector)
            requires
                s < 63u64,
                prev == (u64::MAX >> add(s, 1u64));
        assert(((prev << 1u64) | 1u64) as int == 2 * (prev as int) + 1) by (bit_vector)
            requires
                prev <= 0x7FFF_FFFF_FFFF_FFFFu64;
    }
}

proof fn lemma_bitand_mask_is_mod(x: u64, bits: u8)
    requires
        1 <= bits <= 64,
    ensures
        (x & (u64::MAX >> ((64 - bits) as u64))) as int == (x as int) % (pow2(bits as nat) as int),
    decreases bits,
{
    if bits == 1 {
        assert((u64::MAX >> 63u64) == 1u64) by (bit_vector);
        assert((x & 1u64) as int == (x as int) % 2) by (bit_vector);
    } else {
        let half_x: u64 = x >> 1u64;
        let bit0: u64 = x & 1u64;
        let s: u64 = (64 - bits) as u64;
        let m: u64 = u64::MAX >> s;
        let m_prev: u64 = u64::MAX >> add(s, 1u64);
        lemma_bitand_mask_is_mod(half_x, (bits - 1) as u8);
        lemma_pow2_pos((bits - 1) as nat);
        assert(x as int == 2 * (half_x as int) + (bit0 as int)) by (bit_vector)
            requires
                half_x == (x >> 1u64),
                bit0 == (x & 1u64);
        assert(bit0 <= 1u64) by (bit_vector)
            requires
                bit0 == (x & 1u64);
        assert((x & m) == (((half_x & m_prev) << 1u64) | bit0)) by (bit_vector)
            requires
                s < 63u64,
                half_x == (x >> 1u64),
                bit0 == (x & 1u64),
                m == (u64::MAX >> s),
                m_prev == (u64::MAX >> add(s, 1u64));
        let lo: u64 = half_x & m_prev;
        assert(lo <= 0x7FFF_FFFF_FFFF_FFFFu64) by (bit_vector)
            requires
                s < 63u64,
                m_prev == (u64::MAX >> add(s, 1u64)),
                lo == (half_x & m_prev);
        assert(((lo << 1u64) | bit0) as int == 2 * (lo as int) + (bit0 as int)) by (bit_vector)
            requires
                lo <= 0x7FFF_FFFF_FFFF_FFFFu64,
                bit0 <= 1u64;
        let p: int = pow2((bits - 1) as nat) as int;
        let q: int = (half_x as int) / p;
        let r: int = (half_x as int) % p;
        assert(half_x as int == q * p + r && 0 <= r < p) by (nonlinear_arith)
            requires
                p >= 1,
                q == (half_x as int) / p,
                r == (half_x as int) % p;
        assert(x as int == q * (2 * p) + (2 * r + (bit0 as int))) by (nonlinear_arith)
            requires
                x as int == 2 * (q * p + r) + (bit0 as int);
        lemma_div_mod_unique(x as int, 2 * p, q, 2 * r + (bit0 as int));
    }
}

proof fn lemma_shl_one_u64(k: u8)
    requires
        k <= 63,
    ensures
        (1u64 << (k as u64)) as int == pow2(k as nat),
    decreases k,
{
    if k == 0 {
        assert((1u64 << 0u64) == 1u64) by (bit_vector);
    } else {
        lemma_shl_one_u64((k - 1) as u8);
        let prev_k: u64 = (k - 1) as u64;
        let prev: u64 = 1u64 << prev_k;
        assert((1u64 << (k as u64)) == (prev << 1u64)) by (bit_vector)
            requires
                1 <= k <= 63,
                prev_k == (k - 1) as u64,
                prev == (1u64 << prev_k);
        assert(prev <= 0x4000_0000_0000_0000u64) by (bit_vector)
            requires
                prev_k <= 62u64,
                prev == (1u64 << prev_k);
        assert((prev << 1u64) as int == 2 * (prev as int)) by (bit_vector)
            requires
                prev <= 0x4000_0000_0000_0000u64;
    }
}

} // verus!

/// Low-bit mask `2^bits - 1` for a `bits`-wide counter (`bits` in `1..=64`; CMN-030, GEN-024).
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    requires 1 <= bits <= 64,
    ensures res as int == pow2(bits as nat) - 1,
))]
#[expect(
    clippy::as_conversions,
    reason = "u8 to u64 is widening and lossless in const fn"
)]
pub(crate) const fn counter_mask(bits: u8) -> u64 {
    // wrap: cannot overflow, `bits` is in `1..=64`
    let shift = 64_u64.wrapping_sub(bits as u64);
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_wrapping_sub_u64(64_u64, bits as u64);
    }
    let res = u64::MAX >> shift;
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_mask_u64(bits);
    }
    res
}

/// Next counter value `(value + 1) mod 2^bits` (`bits` in `1..=64`; CMN-030, GEN-024).
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    requires 1 <= bits <= 64,
    ensures
        (res as int) == (value as int + 1) % (pow2(bits as nat) as int),
        (res as int) <= pow2(bits as nat) - 1,
))]
pub(crate) const fn counter_next(bits: u8, value: u64) -> u64 {
    // wrap: modular, counter increments modulo 2^bits (CMN-030)
    let raw = value.wrapping_add(1);
    let mask = counter_mask(bits);
    let res = raw & mask;
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_pow2_pos(bits as nat);
        lemma_wrapping_add_one_u64(value);
        lemma_mask_u64(bits);
        lemma_bitand_mask_is_mod(raw, bits);
        let m: int = pow2(bits as nat) as int;
        lemma_mod_bound(raw as int, m);
        if value == u64::MAX {
            lemma_pow2_divides_64(bits);
            let k: int = pow2((64 - bits) as nat) as int;
            lemma_mod_add_multiple(0, k, m);
            assert(value as int + 1 == 0 + k * m);
        }
    }
    res
}

/// Forward modular distance `(next - prev) mod 2^bits` (`bits` in `1..=64`; CMN-030, CMN-031).
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    requires 1 <= bits <= 64,
    ensures
        (res as int) == spec_counter_distance(bits, prev, next),
        (res as int) <= pow2(bits as nat) - 1,
))]
pub(crate) const fn counter_distance(bits: u8, prev: u64, next: u64) -> u64 {
    // wrap: modular, forward distance modulo 2^bits (CMN-030, CMN-031)
    let raw = next.wrapping_sub(prev);
    let mask = counter_mask(bits);
    let res = raw & mask;
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_pow2_pos(bits as nat);
        lemma_wrapping_sub_u64(next, prev);
        lemma_mask_u64(bits);
        lemma_bitand_mask_is_mod(raw, bits);
        let m: int = pow2(bits as nat) as int;
        lemma_mod_bound(raw as int, m);
        let diff: int = next as int - prev as int;
        lemma_mod_add_multiple(diff, 1, m);
        if next < prev {
            lemma_pow2_divides_64(bits);
            let k: int = pow2((64 - bits) as nat) as int;
            lemma_mod_add_multiple(diff, k, m);
            assert(raw as int == diff + k * m);
        }
    }
    res
}

/// Classifies `next` as received after `prev` modulo `2^bits` (`bits` in `1..=64`; CMN-031).
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    requires 1 <= bits <= 64,
    ensures
        match res {
            CounterClass::Repeat => spec_counter_distance(bits, prev, next) == 0,
            CounterClass::InSequence => spec_counter_distance(bits, prev, next) == 1,
            CounterClass::Gap { missing } => {
                let d = spec_counter_distance(bits, prev, next);
                2 <= d <= pow2((bits - 1) as nat) as int && (missing as int) == d - 1
            }
            CounterClass::Backwards => {
                spec_counter_distance(bits, prev, next) > pow2((bits - 1) as nat) as int
            }
        }
))]
#[expect(
    clippy::as_conversions,
    reason = "u8 to u64 is widening and lossless in const fn"
)]
pub(crate) const fn classify_counter(bits: u8, prev: u64, next: u64) -> CounterClass {
    let d = counter_distance(bits, prev, next);
    // wrap: cannot overflow, `bits` is in `1..=64`
    let half_shift = (bits as u64).wrapping_sub(1);
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_wrapping_sub_u64(bits as u64, 1_u64);
    }
    let half = 1_u64 << half_shift;
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_shl_one_u64((bits - 1) as u8);
    }
    match d {
        0 => CounterClass::Repeat,
        1 => CounterClass::InSequence,
        _ if d <= half => {
            // wrap: cannot overflow, `d >= 2` in this arm
            let missing = d.wrapping_sub(1);
            #[cfg(verus_keep_ghost)]
            proof! {
                lemma_wrapping_sub_u64(d, 1_u64);
            }
            CounterClass::Gap { missing }
        }
        _ => CounterClass::Backwards,
    }
}

/// Computes the octet span and alignment shift for a `width`-bit field at `bit_offset` within a
/// buffer of `buf_len` octets (GEN-020, GEN-050, GEN-051).
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    ensures
        match res {
            Some(span) => {
                let end_bit: int = bit_offset as int + width as int;
                let span_bits: int = (span.last as int - span.first as int + 1) * 8;
                1 <= width <= 64
                && end_bit <= buf_len as int * 8
                && (span.first as int) == (bit_offset as int) / 8
                && (span.last as int) == (end_bit - 1) / 8
                && (span.shift as int) == span_bits - (bit_offset as int) % 8 - (width as int)
                && span.first <= span.last
                && span.last < buf_len
                && span.last as int - span.first as int <= 8
                && span_bits <= 72
                && (span.shift as int) + (width as int) <= span_bits
                && (span.mask as int) == pow2(width as nat) - 1
            }
            None => {
                width == 0
                || width > 64
                || bit_offset as int + width as int > buf_len as int * 8
                || bit_offset as int + width as int > usize::MAX as int
            }
        }
))]
#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "width widens to usize; span_bits <= 72 so shift fits in u32"
)]
pub(crate) const fn compute_span(buf_len: usize, bit_offset: usize, width: u8) -> Option<RawSpan> {
    if width == 0 || width > 64 {
        return None;
    }
    let total_bits = buf_len.saturating_mul(8);
    let width_bits = width as usize;
    if total_bits < width_bits {
        return None;
    }
    let max_offset = total_bits.saturating_sub(width_bits);
    if bit_offset > max_offset {
        return None;
    }
    let end_bit = bit_offset.saturating_add(width_bits);
    let first = bit_offset / 8;
    let last = end_bit.saturating_sub(1) / 8;
    let span_bits = last
        .saturating_sub(first)
        .saturating_add(1)
        .saturating_mul(8);
    let lead = bit_offset % 8;
    let shift = span_bits.saturating_sub(lead).saturating_sub(width_bits) as u32;
    let mask = counter_mask(width);
    Some(RawSpan {
        first,
        last,
        shift,
        mask,
    })
}

/// Computes the bit slice `(take, shift)` that octet `k` holds of a `width`-bit field starting at
/// bit `offset`, or `None` if octet `k` does not overlap the field (GEN-020, GEN-050, GEN-051).
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    requires
        1 <= width <= 64,
        offset as int + width as int <= usize::MAX as int,
        k as int * 8 + 8 <= usize::MAX as int,
    ensures
        match res {
            Some((take, shift)) => {
                let start: int = k as int * 8;
                let end: int = offset as int + width as int;
                let lo: int = if offset as int > start { offset as int } else { start };
                let hi: int = if end < start + 8 { end } else { start + 8 };
                hi > lo
                && 1 <= take <= 8
                && (shift as int) + (take as int) <= 8
                && take as int == hi - lo
                && shift as int == start + 8 - hi
                && start <= lo && hi <= start + 8
            }
            None => {
                let start: int = k as int * 8;
                let end: int = offset as int + width as int;
                end <= start || offset as int >= start + 8
            }
        }
))]
#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "width widens to usize; hi - lo and start + 8 - hi are in 0..=8 so they fit in u8"
)]
pub(crate) const fn field_part(offset: usize, width: u8, k: usize) -> Option<(u8, u8)> {
    let start = k.saturating_mul(8);
    let start_end = start.saturating_add(8);
    let lo = if offset > start { offset } else { start };
    let end = offset.saturating_add(width as usize);
    let hi = if end < start_end { end } else { start_end };
    if hi > lo {
        Some((
            hi.saturating_sub(lo) as u8,
            start_end.saturating_sub(hi) as u8,
        ))
    } else {
        None
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::{
        CounterClass, classify_counter, compute_span, counter_distance, counter_mask, counter_next,
        field_part,
    };

    #[test]
    fn kernel_boundaries_and_invalid_span_widths() {
        // req: CMN-030, CMN-031, GEN-020, GEN-050, GEN-051
        assert_eq!(counter_mask(1), 1);
        assert_eq!(counter_mask(64), u64::MAX);
        assert_eq!(counter_next(64, u64::MAX), 0);
        assert_eq!(counter_distance(8, 250, 4), 10);
        assert_eq!(classify_counter(1, 0, 0), CounterClass::Repeat);
        assert_eq!(classify_counter(1, 0, 1), CounterClass::InSequence);
        assert_eq!(compute_span(4, 0, 0), None);
        assert_eq!(compute_span(16, 0, 65), None);
        assert_eq!(compute_span(1, 0, 16), None);
        assert_eq!(compute_span(1, 5, 4), None);
        let span = compute_span(9, 3, 64).unwrap();
        assert_eq!(
            (span.first, span.last, span.shift, span.mask),
            (0, 8, 5, u64::MAX)
        );
        assert_eq!(field_part(5, 11, 0), Some((3, 0)));
        assert_eq!(field_part(5, 11, 1), Some((8, 0)));
        assert_eq!(field_part(5, 11, 2), None);
    }
}
