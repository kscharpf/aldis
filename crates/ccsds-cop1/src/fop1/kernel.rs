//! Verified FOP-1 arithmetic, CLCW classification, and stateful transition kernel
//! (CCSDS 232.1-B-2 §5.1–§5.3; COP-001, COP-012, COP-015, GEN-020, GEN-024; OI-42 option (b)).
//!
//! This module is compiled directly into `ccsds-cop1` (`no_std`, zero external dependencies) and
//! verified directly by Verus (`verus --edition=2024 --crate-type=lib
//! crates/ccsds-cop1/src/fop1/kernel.rs`) under `cfg(verus_keep_ghost)`.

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

/// Flat, pure projection of the FOP-1 state variables governed by the inductive invariant
/// (232.1 §5.1, §5.2; COP-001, COP-012, COP-015, GEN-020, GEN-024).
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Fop1CoreState {
    /// `V(S)`: N(S) of the next new Type-AD frame (232.1 §5.1.3).
    pub(crate) v_s: u8,
    /// `NN(R)`: N(S) of the oldest unacknowledged Type-AD frame (232.1 §5.1.8).
    pub(crate) nn_r: u8,
    /// `FOP_Sliding_Window_Width` `K` (232.1 §5.1.12).
    pub(crate) k: u8,
    /// `Sent_Queue` capacity `Q` (COP-015).
    pub(crate) q: usize,
    /// `Transmission_Count` (232.1 §5.1.10.4).
    pub(crate) transmission_count: u8,
    /// `Transmission_Limit` (232.1 §5.1.10.2).
    pub(crate) transmission_limit: u8,
    /// Number of Type-AD frames currently on `Sent_Queue` (232.1 §5.1.7).
    pub(crate) sent_ad_len: usize,
    /// Whether a Type-BC frame is currently on `Sent_Queue` (232.1 §5.1.7).
    pub(crate) has_bc: bool,
}

#[cfg(verus_keep_ghost)]
verus! {

/// Inductive invariant of the FOP-1 core state (232.1 §5.1–§5.3; COP-001, COP-012, COP-015).
///
/// In Table 5-1, `TransmitBc` runs only in S6 immediately after `Initialize` (which empties
/// `Sent_Queue`), and `LookForFdu` runs only in S1/S2 where no Type-BC frame is queued, so
/// `has_bc` and `sent_ad_len > 0` are mutually exclusive and total `Sent_Queue` occupancy never
/// exceeds `q`.
spec fn spec_fop1_invariant(s: Fop1CoreState) -> bool {
    1 <= s.q && s.q <= 255
    && 1 <= s.k && (s.k as usize) <= s.q
    && s.transmission_count >= 1
    && s.transmission_limit >= 1
    && s.sent_ad_len as int == mod256_sub(s.v_s, s.nn_r)
    && (s.has_bc ==> s.sent_ad_len == 0)
    && s.sent_ad_len as int + (if s.has_bc { 1int } else { 0int }) <= s.q as int
}

/// Consecutive `N(S)` sequence-number invariant on the Type-AD frames of `Sent_Queue`:
/// entry `i` carries `N(S) == (NN(R) + i) mod 256` (232.1 §5.1.7, §5.2.4, §5.2.8).
spec fn spec_sent_ad_seq_valid(s: Fop1CoreState, ad_seq: Seq<u8>) -> bool {
    ad_seq.len() == s.sent_ad_len as nat
    && forall|i: int| 0 <= i < ad_seq.len() ==>
        (#[trigger] ad_seq[i]) as int == mod256_add(s.nn_r, i)
}

/// Ghost representation of every state-mutating FOP-1 transition executed by `Draft::act`.
enum Fop1Transition {
    TransmitAd,
    RemoveAcked { n_r: u8 },
    PurgeSent,
    Initialize,
    SetVs { new_v_s: u8 },
    InitiateRetransmission,
    TransmitBc,
    ReleaseBc,
    SetSlidingWindowWidth { new_k: u8 },
    SetTransmissionLimit { new_limit: u8 },
}

/// Guard condition under which `tr` is valid from `s` in CCSDS 232.1-B-2 Table 5-1.
spec fn spec_transition_enabled(s: Fop1CoreState, tr: Fop1Transition) -> bool {
    match tr {
        Fop1Transition::TransmitAd => !s.has_bc && mod256_sub(s.v_s, s.nn_r) < s.k as int,
        Fop1Transition::RemoveAcked { n_r } =>
            mod256_sub(n_r, s.nn_r) <= mod256_sub(s.v_s, s.nn_r),
        Fop1Transition::PurgeSent => true,
        Fop1Transition::Initialize => true,
        Fop1Transition::SetVs { .. } => s.sent_ad_len == 0,
        Fop1Transition::InitiateRetransmission => true,
        Fop1Transition::TransmitBc => s.sent_ad_len == 0 && !s.has_bc,
        Fop1Transition::ReleaseBc => true,
        Fop1Transition::SetSlidingWindowWidth { new_k } =>
            new_k >= 1 && (new_k as usize) <= s.q,
        Fop1Transition::SetTransmissionLimit { new_limit } => new_limit >= 1,
    }
}

/// Mathematical post-state of `Fop1CoreState` after applying `tr`.
spec fn spec_step_state(s: Fop1CoreState, tr: Fop1Transition) -> Fop1CoreState {
    match tr {
        Fop1Transition::TransmitAd => Fop1CoreState {
            v_s: mod256_add(s.v_s, 1) as u8,
            nn_r: s.nn_r,
            k: s.k,
            q: s.q,
            transmission_count: s.transmission_count,
            transmission_limit: s.transmission_limit,
            sent_ad_len: (s.sent_ad_len + 1) as usize,
            has_bc: s.has_bc,
        },
        Fop1Transition::RemoveAcked { n_r } => {
            let acked = mod256_sub(n_r, s.nn_r);
            Fop1CoreState {
                v_s: s.v_s,
                nn_r: n_r,
                k: s.k,
                q: s.q,
                transmission_count: 1,
                transmission_limit: s.transmission_limit,
                sent_ad_len: (s.sent_ad_len as int - acked) as usize,
                has_bc: s.has_bc,
            }
        }
        Fop1Transition::PurgeSent => Fop1CoreState {
            v_s: s.v_s,
            nn_r: s.v_s,
            k: s.k,
            q: s.q,
            transmission_count: s.transmission_count,
            transmission_limit: s.transmission_limit,
            sent_ad_len: 0,
            has_bc: false,
        },
        Fop1Transition::Initialize => Fop1CoreState {
            v_s: s.v_s,
            nn_r: s.v_s,
            k: s.k,
            q: s.q,
            transmission_count: 1,
            transmission_limit: s.transmission_limit,
            sent_ad_len: 0,
            has_bc: false,
        },
        Fop1Transition::SetVs { new_v_s } => Fop1CoreState {
            v_s: new_v_s,
            nn_r: new_v_s,
            k: s.k,
            q: s.q,
            transmission_count: s.transmission_count,
            transmission_limit: s.transmission_limit,
            sent_ad_len: s.sent_ad_len,
            has_bc: s.has_bc,
        },
        Fop1Transition::InitiateRetransmission => Fop1CoreState {
            v_s: s.v_s,
            nn_r: s.nn_r,
            k: s.k,
            q: s.q,
            transmission_count: if s.transmission_count < 255 {
                (s.transmission_count + 1) as u8
            } else {
                255u8
            },
            transmission_limit: s.transmission_limit,
            sent_ad_len: s.sent_ad_len,
            has_bc: s.has_bc,
        },
        Fop1Transition::TransmitBc => Fop1CoreState {
            v_s: s.v_s,
            nn_r: s.nn_r,
            k: s.k,
            q: s.q,
            transmission_count: 1,
            transmission_limit: s.transmission_limit,
            sent_ad_len: s.sent_ad_len,
            has_bc: true,
        },
        Fop1Transition::ReleaseBc => Fop1CoreState {
            v_s: s.v_s,
            nn_r: s.nn_r,
            k: s.k,
            q: s.q,
            transmission_count: s.transmission_count,
            transmission_limit: s.transmission_limit,
            sent_ad_len: s.sent_ad_len,
            has_bc: false,
        },
        Fop1Transition::SetSlidingWindowWidth { new_k } => Fop1CoreState {
            v_s: s.v_s,
            nn_r: s.nn_r,
            k: new_k,
            q: s.q,
            transmission_count: s.transmission_count,
            transmission_limit: s.transmission_limit,
            sent_ad_len: s.sent_ad_len,
            has_bc: s.has_bc,
        },
        Fop1Transition::SetTransmissionLimit { new_limit } => Fop1CoreState {
            v_s: s.v_s,
            nn_r: s.nn_r,
            k: s.k,
            q: s.q,
            transmission_count: s.transmission_count,
            transmission_limit: new_limit,
            sent_ad_len: s.sent_ad_len,
            has_bc: s.has_bc,
        },
    }
}

/// Mathematical post-sequence of Type-AD `N(S)` values on `Sent_Queue` after applying `tr`.
spec fn spec_step_ad_seq(s: Fop1CoreState, ad_seq: Seq<u8>, tr: Fop1Transition) -> Seq<u8> {
    match tr {
        Fop1Transition::TransmitAd => ad_seq.push(s.v_s),
        Fop1Transition::RemoveAcked { n_r } => {
            let acked = mod256_sub(n_r, s.nn_r);
            ad_seq.subrange(acked, ad_seq.len() as int)
        }
        Fop1Transition::PurgeSent | Fop1Transition::Initialize => Seq::empty(),
        Fop1Transition::SetVs { .. }
        | Fop1Transition::InitiateRetransmission
        | Fop1Transition::TransmitBc
        | Fop1Transition::ReleaseBc
        | Fop1Transition::SetSlidingWindowWidth { .. }
        | Fop1Transition::SetTransmissionLimit { .. } => ad_seq,
    }
}

} // verus!

/// Initial FOP-1 core state for `Fop1Head::new` / `Fop1::new` (232.1 §5.1; OI-59, COP-015).
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    requires
        1 <= q && q <= 255,
        1 <= k && (k as usize) <= q,
        transmission_limit >= 1,
    ensures
        spec_fop1_invariant(res),
        res.v_s == 0,
        res.nn_r == 0,
        res.k == k,
        res.q == q,
        res.transmission_count == 1,
        res.transmission_limit == transmission_limit,
        res.sent_ad_len == 0,
        !res.has_bc,
))]
pub(crate) const fn initial_core_state(k: u8, q: usize, transmission_limit: u8) -> Fop1CoreState {
    Fop1CoreState {
        v_s: 0,
        nn_r: 0,
        k,
        q,
        transmission_count: 1,
        transmission_limit,
        sent_ad_len: 0,
        has_bc: false,
    }
}

/// Core state transition for Transmit Type-AD Frame (232.1 §5.2.4; COP-001, COP-015, GEN-024):
/// advances `V(S) := (V(S) + 1) mod 256` and increments `sent_ad_len`, proving no queue overflow
/// when `can_send_ad(v_s, nn_r, k)` and `window_fits_queue(k, q)`.
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    requires
        spec_fop1_invariant(s),
        !s.has_bc,
        mod256_sub(s.v_s, s.nn_r) < s.k as int,
    ensures
        spec_fop1_invariant(res),
        res == spec_step_state(s, Fop1Transition::TransmitAd),
        res.v_s as int == mod256_add(s.v_s, 1),
        res.nn_r == s.nn_r,
        res.sent_ad_len as int == s.sent_ad_len as int + 1,
        res.sent_ad_len <= res.q,
        !res.has_bc,
        mod256_add(s.nn_r, s.sent_ad_len as int) == s.v_s as int,
))]
pub(crate) const fn step_transmit_ad(s: Fop1CoreState) -> Fop1CoreState {
    let next_v_s = next_seq_num(s.v_s);
    let next_len = s.sent_ad_len.saturating_add(1);
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_wrapping_add_one_u8(s.v_s);
        lemma_mod256_inc_vs(s.nn_r, s.v_s);
    }
    Fop1CoreState {
        v_s: next_v_s,
        nn_r: s.nn_r,
        k: s.k,
        q: s.q,
        transmission_count: s.transmission_count,
        transmission_limit: s.transmission_limit,
        sent_ad_len: next_len,
        has_bc: s.has_bc,
    }
}

/// Core state transition for Remove Acknowledged Frames (232.1 §5.2.8; COP-001, COP-012):
/// advances `NN(R) := N(R)`, resets `Transmission_Count := 1`, reduces `sent_ad_len` by
/// `acked = (N(R) - NN(R)) mod 256`, and returns `(next_state, acked)`.
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    requires
        spec_fop1_invariant(s),
        mod256_sub(n_r, s.nn_r) <= mod256_sub(s.v_s, s.nn_r),
    ensures
        spec_fop1_invariant(res.0),
        res.0 == spec_step_state(s, Fop1Transition::RemoveAcked { n_r }),
        res.1 as int == mod256_sub(n_r, s.nn_r),
        res.0.v_s == s.v_s,
        res.0.nn_r == n_r,
        res.0.transmission_count == 1,
        res.0.sent_ad_len as int == s.sent_ad_len as int - res.1 as int,
        res.0.has_bc == s.has_bc,
))]
#[expect(
    clippy::as_conversions,
    reason = "u8 to usize is widening and lossless in const fn"
)]
pub(crate) const fn step_remove_acked(s: Fop1CoreState, n_r: u8) -> (Fop1CoreState, u8) {
    let acked = acked_count(n_r, s.nn_r);
    let next_len = s.sent_ad_len.saturating_sub(acked as usize);
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_mod256_advance(s.nn_r, s.v_s, n_r);
    }
    (
        Fop1CoreState {
            v_s: s.v_s,
            nn_r: n_r,
            k: s.k,
            q: s.q,
            transmission_count: 1,
            transmission_limit: s.transmission_limit,
            sent_ad_len: next_len,
            has_bc: s.has_bc,
        },
        acked,
    )
}

/// Core state transition for Purge `Sent_Queue` (232.1 §5.2.2; OI-60): sets `NN(R) := V(S)` and
/// empties both Type-AD and Type-BC entries.
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    requires
        spec_fop1_invariant(s),
    ensures
        spec_fop1_invariant(res),
        res == spec_step_state(s, Fop1Transition::PurgeSent),
        res.v_s == s.v_s,
        res.nn_r == s.v_s,
        res.sent_ad_len == 0,
        !res.has_bc,
))]
pub(crate) const fn step_purge_sent(s: Fop1CoreState) -> Fop1CoreState {
    Fop1CoreState {
        v_s: s.v_s,
        nn_r: s.v_s,
        k: s.k,
        q: s.q,
        transmission_count: s.transmission_count,
        transmission_limit: s.transmission_limit,
        sent_ad_len: 0,
        has_bc: false,
    }
}

/// Core state transition for Initialize (232.1 §5.2.14): purges `Sent_Queue`, sets `NN(R) := V(S)`,
/// and resets `Transmission_Count := 1`.
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    requires
        spec_fop1_invariant(s),
    ensures
        spec_fop1_invariant(res),
        res == spec_step_state(s, Fop1Transition::Initialize),
        res.v_s == s.v_s,
        res.nn_r == s.v_s,
        res.transmission_count == 1,
        res.sent_ad_len == 0,
        !res.has_bc,
))]
pub(crate) const fn step_initialize(s: Fop1CoreState) -> Fop1CoreState {
    let purged = step_purge_sent(s);
    Fop1CoreState {
        v_s: purged.v_s,
        nn_r: purged.nn_r,
        k: purged.k,
        q: purged.q,
        transmission_count: 1,
        transmission_limit: purged.transmission_limit,
        sent_ad_len: purged.sent_ad_len,
        has_bc: purged.has_bc,
    }
}

/// Core state transition for `Set V(S)` / `Set V(S) := V*(R)` (232.1 Table 5-1 E27, E35):
/// sets `V(S) := new_v_s` and `NN(R) := new_v_s` while `Sent_Queue` has no Type-AD frames.
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    requires
        spec_fop1_invariant(s),
        s.sent_ad_len == 0,
    ensures
        spec_fop1_invariant(res),
        res == spec_step_state(s, Fop1Transition::SetVs { new_v_s }),
        res.v_s == new_v_s,
        res.nn_r == new_v_s,
        res.sent_ad_len == 0,
))]
pub(crate) const fn step_set_vs(s: Fop1CoreState, new_v_s: u8) -> Fop1CoreState {
    Fop1CoreState {
        v_s: new_v_s,
        nn_r: new_v_s,
        k: s.k,
        q: s.q,
        transmission_count: s.transmission_count,
        transmission_limit: s.transmission_limit,
        sent_ad_len: s.sent_ad_len,
        has_bc: s.has_bc,
    }
}

/// Core state transition for Initiate AD / BC Retransmission (232.1 §5.2.7; GEN-020):
/// saturating increment of `Transmission_Count`, preserving `>= 1`.
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    requires
        spec_fop1_invariant(s),
    ensures
        spec_fop1_invariant(res),
        res == spec_step_state(s, Fop1Transition::InitiateRetransmission),
        res.transmission_count >= 1,
))]
pub(crate) const fn step_initiate_retransmission(s: Fop1CoreState) -> Fop1CoreState {
    Fop1CoreState {
        v_s: s.v_s,
        nn_r: s.nn_r,
        k: s.k,
        q: s.q,
        transmission_count: next_transmission_count(s.transmission_count),
        transmission_limit: s.transmission_limit,
        sent_ad_len: s.sent_ad_len,
        has_bc: s.has_bc,
    }
}

/// Core state transition for Transmit Type-BC Frame (232.1 §5.2.5): queues the Type-BC master
/// copy on an empty `Sent_Queue` and resets `Transmission_Count := 1`.
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    requires
        spec_fop1_invariant(s),
        s.sent_ad_len == 0,
        !s.has_bc,
    ensures
        spec_fop1_invariant(res),
        res == spec_step_state(s, Fop1Transition::TransmitBc),
        res.transmission_count == 1,
        res.has_bc,
))]
pub(crate) const fn step_transmit_bc(s: Fop1CoreState) -> Fop1CoreState {
    Fop1CoreState {
        v_s: s.v_s,
        nn_r: s.nn_r,
        k: s.k,
        q: s.q,
        transmission_count: 1,
        transmission_limit: s.transmission_limit,
        sent_ad_len: s.sent_ad_len,
        has_bc: true,
    }
}

/// Core state transition for Release Copy of BC Frame (232.1 §5.2.12): clears `has_bc`.
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    requires
        spec_fop1_invariant(s),
    ensures
        spec_fop1_invariant(res),
        res == spec_step_state(s, Fop1Transition::ReleaseBc),
        !res.has_bc,
))]
pub(crate) const fn step_release_bc(s: Fop1CoreState) -> Fop1CoreState {
    Fop1CoreState {
        v_s: s.v_s,
        nn_r: s.nn_r,
        k: s.k,
        q: s.q,
        transmission_count: s.transmission_count,
        transmission_limit: s.transmission_limit,
        sent_ad_len: s.sent_ad_len,
        has_bc: false,
    }
}

/// Core state transition for Set FOP Sliding Window Width (232.1 Table 5-1 E36; COP-015):
/// preserves `1 <= k <= q`; shrinking `k` below current `outstanding` still preserves
/// `sent_ad_len <= q` and blocks new Type-AD sends via `can_send_ad` until `outstanding < k`.
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    requires
        spec_fop1_invariant(s),
        new_k >= 1,
        (new_k as usize) <= s.q,
    ensures
        spec_fop1_invariant(res),
        res == spec_step_state(s, Fop1Transition::SetSlidingWindowWidth { new_k }),
        res.k == new_k,
        (res.sent_ad_len as int >= res.k as int) ==> !(mod256_sub(res.v_s, res.nn_r) < res.k as int),
))]
pub(crate) const fn step_set_sliding_window_width(s: Fop1CoreState, new_k: u8) -> Fop1CoreState {
    Fop1CoreState {
        v_s: s.v_s,
        nn_r: s.nn_r,
        k: new_k,
        q: s.q,
        transmission_count: s.transmission_count,
        transmission_limit: s.transmission_limit,
        sent_ad_len: s.sent_ad_len,
        has_bc: s.has_bc,
    }
}

/// Core state transition for Set `Transmission_Limit` (232.1 Table 5-1 E38): preserves `>= 1`.
#[cfg_attr(verus_keep_ghost, vstd::prelude::verus_spec(res =>
    requires
        spec_fop1_invariant(s),
        new_limit >= 1,
    ensures
        spec_fop1_invariant(res),
        res == spec_step_state(s, Fop1Transition::SetTransmissionLimit { new_limit }),
        res.transmission_limit == new_limit,
))]
pub(crate) const fn step_set_transmission_limit(s: Fop1CoreState, new_limit: u8) -> Fop1CoreState {
    Fop1CoreState {
        v_s: s.v_s,
        nn_r: s.nn_r,
        k: s.k,
        q: s.q,
        transmission_count: s.transmission_count,
        transmission_limit: new_limit,
        sent_ad_len: s.sent_ad_len,
        has_bc: s.has_bc,
    }
}

#[cfg(verus_keep_ghost)]
verus! {

/// Inductive step theorem: every enabled FOP-1 transition preserves both `spec_fop1_invariant`
/// and the consecutive `N(S)` sequence-number invariant `spec_sent_ad_seq_valid`.
proof fn lemma_fop1_inductive_step(
    s: Fop1CoreState,
    ad_seq: Seq<u8>,
    tr: Fop1Transition,
)
    requires
        spec_fop1_invariant(s),
        spec_sent_ad_seq_valid(s, ad_seq),
        spec_transition_enabled(s, tr),
    ensures
        spec_fop1_invariant(spec_step_state(s, tr)),
        spec_sent_ad_seq_valid(spec_step_state(s, tr), spec_step_ad_seq(s, ad_seq, tr)),
{
    let s2 = spec_step_state(s, tr);
    let ad_seq2 = spec_step_ad_seq(s, ad_seq, tr);
    match tr {
        Fop1Transition::TransmitAd => {
            lemma_wrapping_add_one_u8(s.v_s);
            lemma_mod256_inc_vs(s.nn_r, s.v_s);
            assert(mod256_add(s.v_s, 1) as u8 == s.v_s.wrapping_add(1u8));
            assert(s2.sent_ad_len as int == mod256_sub(s2.v_s, s2.nn_r));
            assert forall|i: int| 0 <= i < ad_seq2.len() implies
                (#[trigger] ad_seq2[i]) as int == mod256_add(s2.nn_r, i)
            by {
                if i < ad_seq.len() {
                    assert(ad_seq2[i] == ad_seq[i]);
                } else {
                    assert(i == ad_seq.len());
                    assert(ad_seq2[i] == s.v_s);
                }
            }
        }
        Fop1Transition::RemoveAcked { n_r } => {
            let acked = mod256_sub(n_r, s.nn_r);
            lemma_mod256_advance(s.nn_r, s.v_s, n_r);
            assert(s2.sent_ad_len as int == mod256_sub(s2.v_s, s2.nn_r));
            assert forall|j: int| 0 <= j < ad_seq2.len() implies
                (#[trigger] ad_seq2[j]) as int == mod256_add(s2.nn_r, j)
            by {
                assert(ad_seq2[j] == ad_seq[acked + j]);
                assert(ad_seq[acked + j] as int == mod256_add(s.nn_r, acked + j));
            }
        }
        Fop1Transition::PurgeSent
        | Fop1Transition::Initialize
        | Fop1Transition::SetVs { .. }
        | Fop1Transition::InitiateRetransmission
        | Fop1Transition::TransmitBc
        | Fop1Transition::ReleaseBc
        | Fop1Transition::SetSlidingWindowWidth { .. }
        | Fop1Transition::SetTransmissionLimit { .. } => {}
    }
}

/// Whether every step in `trace` is enabled from the state reached by the preceding steps.
spec fn spec_valid_trace(
    s: Fop1CoreState,
    ad_seq: Seq<u8>,
    trace: Seq<Fop1Transition>,
) -> bool
    decreases trace.len(),
{
    if trace.len() == 0 {
        true
    } else {
        let tr = trace[0];
        let s1 = spec_step_state(s, tr);
        let ad_seq1 = spec_step_ad_seq(s, ad_seq, tr);
        spec_transition_enabled(s, tr)
            && spec_valid_trace(s1, ad_seq1, trace.subrange(1, trace.len() as int))
    }
}

/// Final `(Fop1CoreState, ad_seq)` after executing `trace` from `(s, ad_seq)`.
spec fn spec_run_trace(
    s: Fop1CoreState,
    ad_seq: Seq<u8>,
    trace: Seq<Fop1Transition>,
) -> (Fop1CoreState, Seq<u8>)
    decreases trace.len(),
{
    if trace.len() == 0 {
        (s, ad_seq)
    } else {
        let tr = trace[0];
        let s1 = spec_step_state(s, tr);
        let ad_seq1 = spec_step_ad_seq(s, ad_seq, tr);
        spec_run_trace(s1, ad_seq1, trace.subrange(1, trace.len() as int))
    }
}

/// Induction over arbitrary-length valid transition sequences from any invariant-satisfying state.
proof fn lemma_fop1_trace_from_valid_state(
    s: Fop1CoreState,
    ad_seq: Seq<u8>,
    trace: Seq<Fop1Transition>,
)
    requires
        spec_fop1_invariant(s),
        spec_sent_ad_seq_valid(s, ad_seq),
        spec_valid_trace(s, ad_seq, trace),
    ensures
        ({
            let (sf, ad_seq_f) = spec_run_trace(s, ad_seq, trace);
            spec_fop1_invariant(sf) && spec_sent_ad_seq_valid(sf, ad_seq_f)
        }),
    decreases trace.len(),
{
    if trace.len() > 0 {
        let tr = trace[0];
        lemma_fop1_inductive_step(s, ad_seq, tr);
        let s1 = spec_step_state(s, tr);
        let ad_seq1 = spec_step_ad_seq(s, ad_seq, tr);
        lemma_fop1_trace_from_valid_state(s1, ad_seq1, trace.subrange(1, trace.len() as int));
    }
}

/// Full trace theorem: starting from any valid initial state (`Fop1::new`), every finite sequence
/// of valid FOP-1 transitions preserves `spec_fop1_invariant` and `spec_sent_ad_seq_valid`.
proof fn lemma_fop1_initial_trace_preserves_invariant(
    k: u8,
    q: usize,
    transmission_limit: u8,
    trace: Seq<Fop1Transition>,
)
    requires
        1 <= q && q <= 255,
        1 <= k && (k as usize) <= q,
        transmission_limit >= 1,
        ({
            let s0 = Fop1CoreState {
                v_s: 0,
                nn_r: 0,
                k,
                q,
                transmission_count: 1,
                transmission_limit,
                sent_ad_len: 0,
                has_bc: false,
            };
            spec_valid_trace(s0, Seq::empty(), trace)
        }),
    ensures
        ({
            let s0 = Fop1CoreState {
                v_s: 0,
                nn_r: 0,
                k,
                q,
                transmission_count: 1,
                transmission_limit,
                sent_ad_len: 0,
                has_bc: false,
            };
            let (sf, ad_seq_f) = spec_run_trace(s0, Seq::empty(), trace);
            spec_fop1_invariant(sf) && spec_sent_ad_seq_valid(sf, ad_seq_f)
        }),
{
    let s0 = Fop1CoreState {
        v_s: 0,
        nn_r: 0,
        k,
        q,
        transmission_count: 1,
        transmission_limit,
        sent_ad_len: 0,
        has_bc: false,
    };
    lemma_fop1_trace_from_valid_state(s0, Seq::empty(), trace);
}

} // verus!
