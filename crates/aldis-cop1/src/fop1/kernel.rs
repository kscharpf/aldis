//! Verified FOP-1 arithmetic and CLCW classification kernel (CCSDS 232.1-B-2 §5.1–§5.3;
//! COP-001, COP-012, COP-015, GEN-020, GEN-024; OI-42 option (b)).
//!
//! This module is compiled directly into `aldis-cop1` (`no_std`, zero external dependencies) and
//! verified directly by Verus (`verus --edition=2024 --crate-type=lib
//! crates/aldis-cop1/src/fop1/kernel.rs`) under `cfg(verus_keep_ghost)`.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// The 18 CLCW event classes of CCSDS 232.1-B-2 Table 5-1 (E1..E15, E101..E103; COP-012).
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClcwClass {
    E1,
    E2,
    E3,
    E4,
    E5,
    E6,
    E7,
    E8,
    E9,
    E10,
    E11,
    E12,
    E13,
    E14,
    E15,
    E101,
    E102,
    E103,
}

#[cfg(verus_keep_ghost)]
verus! {

/// Circular modulo-256 difference `(a - b) mod 256` in `0..256`.
pub open spec fn mod256_sub(a: u8, b: u8) -> int {
    ((a as int - b as int) + 256) % 256
}

/// Circular modulo-256 addition `(a + n) mod 256` in `0..256`.
pub open spec fn mod256_add(a: u8, n: int) -> int {
    (a as int + n) % 256
}

/// Bridges `u8::wrapping_sub` to mathematical `mod256_sub`.
proof fn lemma_wrapping_sub_u8(a: u8, b: u8)
    ensures
        a.wrapping_sub(b) as int == mod256_sub(a, b),
{
    if a >= b {
        assert(a.wrapping_sub(b) == sub(a, b)) by (bit_vector)
            requires a >= b;
    } else {
        assert(a.wrapping_sub(b) as int == (a as int - b as int) + 256) by (bit_vector)
            requires a < b;
    }
}

/// Bridges `u8::wrapping_add(1)` to mathematical `mod256_add(a, 1)`.
proof fn lemma_wrapping_add_one_u8(a: u8)
    ensures
        a.wrapping_add(1u8) as int == mod256_add(a, 1),
{
    if a < 255u8 {
        assert(a.wrapping_add(1u8) == add(a, 1u8)) by (bit_vector)
            requires a < 255u8;
    } else {
        assert(a.wrapping_add(1u8) == 0u8) by (bit_vector)
            requires a == 255u8;
    }
}

/// Advancing `nn_r` to `n_r` when `acked = (n_r - nn_r) mod 256 <= (v_s - nn_r) mod 256`
/// reduces the outstanding count by `acked` and preserves consecutive `N(S)` numbering.
proof fn lemma_mod256_advance(nn_r: u8, v_s: u8, n_r: u8)
    requires
        mod256_sub(n_r, nn_r) <= mod256_sub(v_s, nn_r),
    ensures
        mod256_sub(v_s, n_r) == mod256_sub(v_s, nn_r) - mod256_sub(n_r, nn_r),
        forall|j: int| 0 <= j < mod256_sub(v_s, n_r) ==>
            mod256_add(nn_r, mod256_sub(n_r, nn_r) + j) == mod256_add(n_r, j),
{
    let acked = mod256_sub(n_r, nn_r);
    let out = mod256_sub(v_s, nn_r);
    assert((nn_r as int + acked) % 256 == n_r as int);
    assert((nn_r as int + out) % 256 == v_s as int);
    assert((v_s as int - n_r as int + 256) % 256 == out - acked);
    assert forall|j: int| 0 <= j < out - acked implies
        mod256_add(nn_r, acked + j) == mod256_add(n_r, j)
    by {
        assert(((nn_r as int + acked) + j) % 256 == (((nn_r as int + acked) % 256) + j) % 256);
    }
}

/// Incrementing `v_s` by 1 mod 256 when `outstanding < 255` increases `outstanding` by 1
/// and places the new frame at `mod256_add(nn_r, outstanding) == v_s`.
proof fn lemma_mod256_inc_vs(nn_r: u8, v_s: u8)
    requires
        mod256_sub(v_s, nn_r) < 255,
    ensures
        mod256_sub(v_s.wrapping_add(1u8), nn_r) == mod256_sub(v_s, nn_r) + 1,
        mod256_add(nn_r, mod256_sub(v_s, nn_r)) == v_s as int,
{
    lemma_wrapping_add_one_u8(v_s);
    let out = mod256_sub(v_s, nn_r);
    assert((nn_r as int + out) % 256 == v_s as int);
}

} // verus!

/// Number of unacknowledged Type-AD frames `(V(S) - NN(R)) mod 256` (232.1 §5.3.2.1; COP-012).
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    ensures res as int == mod256_sub(v_s, nn_r),
))]
pub(crate) const fn outstanding_count(v_s: u8, nn_r: u8) -> u8 {
    // wrap: modular, (V(S) - NN(R)) mod 256 (232.1 §5.3.2.1)
    let r = v_s.wrapping_sub(nn_r);
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_wrapping_sub_u8(v_s, nn_r);
    }
    r
}

/// Number of frames acknowledged by `N(R)`, `(N(R) - NN(R)) mod 256` (232.1 §5.2.8; COP-012).
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    ensures res as int == mod256_sub(n_r, nn_r),
))]
#[expect(clippy::similar_names, reason = "CCSDS 232.1-B-2 names N(R) and NN(R)")]
pub(crate) const fn acked_count(n_r: u8, nn_r: u8) -> u8 {
    // wrap: modular, (N(R) - NN(R)) mod 256 (232.1 §5.2.8)
    let r = n_r.wrapping_sub(nn_r);
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_wrapping_sub_u8(n_r, nn_r);
    }
    r
}

/// Whether the sliding window admits a new Type-AD frame: `(V(S) - NN(R)) mod 256 < K`
/// (232.1 §5.2.10; COP-015).
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    ensures res <==> mod256_sub(v_s, nn_r) < k as int,
))]
pub(crate) const fn can_send_ad(v_s: u8, nn_r: u8, k: u8) -> bool {
    outstanding_count(v_s, nn_r) < k
}

/// Next sequence number `(V(S) + 1) mod 256` (232.1 §5.2.4; GEN-024).
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    ensures res as int == mod256_add(v_s, 1),
))]
pub(crate) const fn next_seq_num(v_s: u8) -> u8 {
    // wrap: modular, (V(S) + 1) mod 256 (232.1 §5.2.4)
    let r = v_s.wrapping_add(1);
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_wrapping_add_one_u8(v_s);
    }
    r
}

/// Saturating increment of `Transmission_Count` (232.1 §5.2.7; GEN-020).
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    requires count >= 1,
    ensures
        res >= 1,
        res == if count < 255 { (count + 1) as u8 } else { 255u8 },
))]
pub(crate) const fn next_transmission_count(count: u8) -> u8 {
    count.saturating_add(1)
}

/// Whether a non-zero sliding window width `k` fits in a `Sent_Queue` of capacity `q` (COP-015).
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    requires k >= 1,
    ensures res <==> (k as usize) <= q,
))]
#[expect(
    clippy::as_conversions,
    reason = "u8 to usize is widening and lossless in const fn"
)]
pub(crate) const fn window_fits_queue(k: u8, q: usize) -> bool {
    (k as usize) <= q
}

#[cfg(verus_keep_ghost)]
verus! {

/// Mathematical specification of CCSDS 232.1-B-2 Table 5-1 CLCW event classification over
/// unbounded integers (`mod256_sub`).
spec fn spec_classify_clcw(
    cop_is_cop1: bool,
    lockout: bool,
    wait: bool,
    retransmit: bool,
    n_r: u8,
    v_s: u8,
    nn_r: u8,
    transmission_count: u8,
    transmission_limit: u8,
) -> ClcwClass {
    let out = mod256_sub(v_s, nn_r);
    let ack = mod256_sub(n_r, nn_r);
    let first = n_r == nn_r;
    if !cop_is_cop1 {
        ClcwClass::E15
    } else if lockout {
        ClcwClass::E14
    } else if ack > out {
        ClcwClass::E13
    } else if ack == out {
        if retransmit {
            ClcwClass::E4
        } else if wait {
            ClcwClass::E3
        } else if first {
            ClcwClass::E1
        } else {
            ClcwClass::E2
        }
    } else if !retransmit {
        if wait {
            ClcwClass::E7
        } else if first {
            ClcwClass::E5
        } else {
            ClcwClass::E6
        }
    } else if transmission_limit == 1 {
        if first { ClcwClass::E102 } else { ClcwClass::E101 }
    } else if !first {
        if wait { ClcwClass::E9 } else { ClcwClass::E8 }
    } else if transmission_count < transmission_limit {
        if wait { ClcwClass::E11 } else { ClcwClass::E10 }
    } else if wait {
        ClcwClass::E103
    } else {
        ClcwClass::E12
    }
}

} // verus!

/// Classifies a CLCW into its CCSDS 232.1-B-2 Table 5-1 event (232.1 §5.3.2.1; COP-012, GEN-024).
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(ev =>
    ensures
        ev == spec_classify_clcw(
            cop_is_cop1,
            lockout,
            wait,
            retransmit,
            n_r,
            v_s,
            nn_r,
            transmission_count,
            transmission_limit,
        ),
        (ev == ClcwClass::E15) <==> !cop_is_cop1,
        (ev == ClcwClass::E14) <==> (cop_is_cop1 && lockout),
        (ev == ClcwClass::E13) <==> (
            cop_is_cop1
            && !lockout
            && mod256_sub(n_r, nn_r) > mod256_sub(v_s, nn_r)
        ),
        (matches!(ev, ClcwClass::E1 | ClcwClass::E2 | ClcwClass::E3 | ClcwClass::E4)) <==> (
            cop_is_cop1
            && !lockout
            && mod256_sub(n_r, nn_r) == mod256_sub(v_s, nn_r)
        ),
        (matches!(
            ev,
            ClcwClass::E5 | ClcwClass::E6 | ClcwClass::E7 | ClcwClass::E8
            | ClcwClass::E9 | ClcwClass::E10 | ClcwClass::E11 | ClcwClass::E12
            | ClcwClass::E101 | ClcwClass::E102 | ClcwClass::E103
        )) <==> (
            cop_is_cop1
            && !lockout
            && mod256_sub(n_r, nn_r) < mod256_sub(v_s, nn_r)
        ),
))]
#[expect(
    clippy::too_many_arguments,
    clippy::fn_params_excessive_bools,
    clippy::similar_names,
    reason = "pure kernel taking the flat CLCW and FOP-1 state fields of 232.1 §5.3.2.1 (N(R), NN(R))"
)]
pub(crate) const fn classify_clcw(
    cop_is_cop1: bool,
    lockout: bool,
    wait: bool,
    retransmit: bool,
    n_r: u8,
    v_s: u8,
    nn_r: u8,
    transmission_count: u8,
    transmission_limit: u8,
) -> ClcwClass {
    if !cop_is_cop1 {
        return ClcwClass::E15;
    }
    if lockout {
        return ClcwClass::E14;
    }
    let outstanding = outstanding_count(v_s, nn_r);
    let acked = acked_count(n_r, nn_r);
    let first = n_r == nn_r;
    if acked > outstanding {
        ClcwClass::E13
    } else if acked == outstanding {
        match (retransmit, wait, first) {
            (true, _, _) => ClcwClass::E4,
            (false, true, _) => ClcwClass::E3,
            (false, false, true) => ClcwClass::E1,
            (false, false, false) => ClcwClass::E2,
        }
    } else if !retransmit {
        match (wait, first) {
            (true, _) => ClcwClass::E7,
            (false, true) => ClcwClass::E5,
            (false, false) => ClcwClass::E6,
        }
    } else if transmission_limit == 1 {
        if first {
            ClcwClass::E102
        } else {
            ClcwClass::E101
        }
    } else if !first {
        if wait { ClcwClass::E9 } else { ClcwClass::E8 }
    } else if transmission_count < transmission_limit {
        if wait { ClcwClass::E11 } else { ClcwClass::E10 }
    } else if wait {
        ClcwClass::E103
    } else {
        ClcwClass::E12
    }
}

#[cfg(verus_keep_ghost)]
verus! {

/// Proves that transmitting a new Type-AD frame when `window_fits_queue(k, q)` (`q <= 255`) and
/// `can_send_ad(v_s, nn_r, k)` holds never overflows `Sent_Queue` (COP-015) and preserves
/// consecutive `N(S) = (NN(R) + i) mod 256` numbering.
proof fn lemma_transmit_ad_preserves_queue_invariant(v_s: u8, nn_r: u8, k: u8, q: usize)
    requires
        1 <= q <= 255,
        k >= 1 && (k as usize) <= q,
        mod256_sub(v_s, nn_r) < k as int,
    ensures
        mod256_sub(v_s.wrapping_add(1u8), nn_r) == mod256_sub(v_s, nn_r) + 1,
        mod256_sub(v_s.wrapping_add(1u8), nn_r) <= q as int,
        mod256_add(nn_r, mod256_sub(v_s, nn_r)) == v_s as int,
{
    lemma_mod256_inc_vs(nn_r, v_s);
}

/// Proves that acknowledging frames up to `n_r` when `mod256_sub(n_r, nn_r) <= mod256_sub(v_s, nn_r)`
/// (guaranteed for all non-E13/E14/E15 CLCW events by `classify_clcw`) reduces the outstanding
/// count by `acked` and preserves consecutive `N(S) = (n_r + j) mod 256` numbering.
proof fn lemma_remove_acked_preserves_queue_invariant(v_s: u8, nn_r: u8, n_r: u8)
    requires
        mod256_sub(n_r, nn_r) <= mod256_sub(v_s, nn_r),
    ensures
        mod256_sub(v_s, n_r) == mod256_sub(v_s, nn_r) - mod256_sub(n_r, nn_r),
        forall|j: int| 0 <= j < mod256_sub(v_s, n_r) ==>
            mod256_add(nn_r, mod256_sub(n_r, nn_r) + j) == mod256_add(n_r, j),
{
    lemma_mod256_advance(nn_r, v_s, n_r);
}

} // verus!
