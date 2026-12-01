//! Deductive verification of the FOP-1 state-machine inductive invariant (CCSDS 232.1-B-2
//! §5.1–§5.3; COP-001, COP-003, COP-011, COP-012, COP-014, COP-015, COP-017; OI-42 option (b)).
//!
//! Standalone Verus model mirroring `crates/aldis-cop1/src/fop1/` and the 7-clause inductive
//! invariant of `crates/aldis-cop1/src/fop1/proofs.rs:269-321` (which timed out in Kani after
//! >5–35 minutes of CBMC bit-blasting; see `docs/verification/formal-verification.md` §9).
//!
//! Run with:
//!   verus verus/fop1.rs
//!
//! Or compile and run `main()`:
//!   verus --compile verus/fop1.rs -o /tmp/fop1 && /tmp/fop1

use vstd::prelude::*;

verus! {

// ============================================================================
// 1. Types (mirroring `crates/aldis-cop1/src/fop1_table.rs` & `fop1/mod.rs`)
// ============================================================================

/// FOP-1 Protocol States (CCSDS 232.1-B-2 §5.1.2, Table 5-1; COP-001).
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum Fop1State {
    /// S1: Active.
    Active,
    /// S2: Retransmit without Wait.
    RetransmitWithoutWait,
    /// S3: Retransmit with Wait.
    RetransmitWithWait,
    /// S4: Initializing without BC Frame.
    InitializingWithoutBcFrame,
    /// S5: Initializing with BC Frame.
    InitializingWithBcFrame,
    /// S6: Initial.
    Initial,
}

/// FOP-1 Suspend_State (CCSDS 232.1-B-2 §5.1.4; COP-001).
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum SuspendState {
    NotSuspended,
    Active,
    RetransmitWithoutWait,
    RetransmitWithWait,
    InitializingWithoutBcFrame,
}

/// Kind of entry on the Sent_Queue.
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum SentKind {
    Ad { handle: u32 },
    Bc,
}

/// Entry on the Sent_Queue.
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct Sent {
    pub seq_num: u8,
    pub kind: SentKind,
    pub len: usize,
    pub to_be_retransmitted: bool,
}

/// Entry on the Wait_Queue (capacity 1).
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct Waiting {
    pub handle: u32,
    pub len: usize,
}

/// Relevant fields of a CLCW for FOP-1 classification (232.1 §5.3.2.1; COP-012).
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct Clcw {
    pub cop_in_effect_is_cop1: bool,
    pub lockout: bool,
    pub wait: bool,
    pub retransmit: bool,
    pub report_value: u8,
}

/// The 18 CLCW events of CCSDS 232.1-B-2 Table 5-1 (E1..E15, E101..E103).
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum ClcwEvent {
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

/// Timer T1 timeout type (232.1 §5.1.10; COP-013).
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum TimeoutType {
    Tt0,
    Tt1,
}

/// Management directives (232.1 Table 4-1, E23..E39; COP-014, COP-015).
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum Directive {
    InitiateAdWithoutClcwCheck,
    InitiateAdWithClcwCheck,
    InitiateAdWithUnlock { bc_len: usize },
    InitiateAdWithSetVr { v_r: u8, bc_len: usize },
    TerminateAd,
    ResumeAd,
    SetVs { v_s: u8 },
    SetSlidingWindowWidth { width: u8 },
    SetTransmissionLimit { limit: u8 },
}

/// Core FOP-1 state machine with arbitrary Sent_Queue capacity `q_cap` (`1 <= q_cap <= 255`).
pub struct Fop1Core {
    pub state: Fop1State,
    pub suspend_state: SuspendState,
    pub v_s: u8,
    pub nn_r: u8,
    pub k: u8,
    pub q_cap: usize,
    pub max_frame_len: usize,
    pub transmission_count: u8,
    pub transmission_limit: u8,
    pub sent: Vec<Sent>,
    pub wait: Option<Waiting>,
    pub bc_out_ready: bool,
    pub ad_out_busy: bool,
}

// ============================================================================
// 2. Specifications (`spec fn`)
// ============================================================================

/// Circular modulo-256 difference `(a - b) mod 256` in `0..256`.
pub open spec fn mod256_sub(a: u8, b: u8) -> int {
    ((a as int - b as int) + 256) % 256
}

/// Circular modulo-256 addition `(a + n) mod 256` in `0..256`.
pub open spec fn mod256_add(a: u8, n: int) -> int {
    (a as int + n) % 256
}

pub open spec fn is_ad(s: Sent) -> bool {
    match s.kind {
        SentKind::Ad { .. } => true,
        SentKind::Bc => false,
    }
}

pub open spec fn is_bc(s: Sent) -> bool {
    match s.kind {
        SentKind::Bc => true,
        SentKind::Ad { .. } => false,
    }
}

pub open spec fn suspend_to_state(ss: SuspendState) -> Fop1State {
    match ss {
        SuspendState::NotSuspended => Fop1State::Initial,
        SuspendState::Active => Fop1State::Active,
        SuspendState::RetransmitWithoutWait => Fop1State::RetransmitWithoutWait,
        SuspendState::RetransmitWithWait => Fop1State::RetransmitWithWait,
        SuspendState::InitializingWithoutBcFrame => Fop1State::InitializingWithoutBcFrame,
    }
}

impl Fop1Core {
    /// The 7-clause FOP-1 inductive invariant (`crates/aldis-cop1/src/fop1/proofs.rs:269-321`,
    /// `docs/verification/formal-verification.md` §9):
    ///
    /// 1. Queue capacity & frame lengths: `1 <= q_cap <= 255`, `sent.len() <= q_cap`, every
    ///    entry in `sent` and `wait` has `len <= max_frame_len` (and `Vec` is front-packed).
    /// 2. Type-AD ordering & count: when `state != S5`, every entry in `sent` is `Ad`,
    ///    `sent.len() == (v_s - nn_r) mod 256`, and `sent[i].seq_num == (nn_r + i) mod 256`.
    /// 3. Type-BC exclusivity: a `Bc` entry exists only in `S5`, at most one, with `seq_num == 0`.
    /// 4. S4/S5 no AD outstanding: in `S4` and `S5`, `v_s == nn_r` (and in `S4`, `sent` is empty).
    /// 5. S6 unsuspended queues empty: in `S6` with `suspend_state == NotSuspended`, both `sent`
    ///    and `wait` are empty and `v_s == nn_r`.
    /// 6. Suspend_State discipline: `suspend_state != NotSuspended` only in `S6`.
    /// 7. Window & counter bounds: `1 <= k <= q_cap` (COP-015), `transmission_count >= 1`,
    ///    `transmission_limit >= 1`.
    pub open spec fn inv(self) -> bool {
        // Clause 1: Queue capacity & frame lengths
        &&& 1 <= self.q_cap <= 255
        &&& self.sent@.len() <= self.q_cap
        &&& forall|i: int| 0 <= i < self.sent@.len() ==> (#[trigger] self.sent@[i]).len <= self.max_frame_len
        &&& match self.wait {
            Some(w) => w.len <= self.max_frame_len,
            None => true,
        }
        // Clause 2: Type-AD ordering & count (in all states except S5)
        &&& (self.state != Fop1State::InitializingWithBcFrame ==> (
            self.sent@.len() == mod256_sub(self.v_s, self.nn_r)
            && forall|i: int| 0 <= i < self.sent@.len() ==> (
                is_ad(#[trigger] self.sent@[i])
                && self.sent@[i].seq_num as int == mod256_add(self.nn_r, i)
            )
        ))
        // Clause 3: Type-BC exclusivity (only in S5, at most one)
        &&& (self.state == Fop1State::InitializingWithBcFrame ==> (
            self.sent@.len() <= 1
            && forall|i: int| 0 <= i < self.sent@.len() ==> (
                is_bc(#[trigger] self.sent@[i])
                && self.sent@[i].seq_num == 0
            )
        ))
        // Clause 4: S4 and S5 have no Type-AD frame outstanding (v_s == nn_r)
        &&& ((self.state == Fop1State::InitializingWithoutBcFrame
              || self.state == Fop1State::InitializingWithBcFrame)
             ==> self.v_s == self.nn_r)
        // Clause 5: S6 when not suspended has both queues empty (and v_s == nn_r)
        &&& ((self.state == Fop1State::Initial
              && self.suspend_state == SuspendState::NotSuspended)
             ==> (self.sent@.len() == 0 && self.wait.is_none() && self.v_s == self.nn_r))
        // Clause 6: Suspend_State != NotSuspended only in S6
        &&& (self.suspend_state != SuspendState::NotSuspended
             ==> self.state == Fop1State::Initial)
        // Clause 6b: If suspended from S4, v_s == nn_r (so resuming into S4 preserves Clause 4)
        &&& (self.suspend_state == SuspendState::InitializingWithoutBcFrame
             ==> self.v_s == self.nn_r)
        // Clause 7: Sliding window & transmission counter bounds
        &&& 1 <= self.k as int <= self.q_cap as int
        &&& self.transmission_count >= 1
        &&& self.transmission_limit >= 1
    }
}

// ============================================================================
// 3. Proof Lemmas (`proof fn`)
// ============================================================================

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

// ============================================================================
// 4. Executable FOP-1 Primitives & Inductive Preservation Proofs
// ============================================================================

impl Fop1Core {
    /// Base case: constructs a fresh FOP-1 engine in S6 (`Initial`, `NotSuspended`).
    pub fn new(
        q_cap: usize,
        max_frame_len: usize,
        k: u8,
        transmission_limit: u8,
    ) -> (res: Self)
        requires
            1 <= q_cap <= 255,
            1 <= k as int <= q_cap as int,
            transmission_limit >= 1,
        ensures
            res.inv(),
            res.state == Fop1State::Initial,
            res.suspend_state == SuspendState::NotSuspended,
            res.max_frame_len == max_frame_len,
    {
        Fop1Core {
            state: Fop1State::Initial,
            suspend_state: SuspendState::NotSuspended,
            v_s: 0,
            nn_r: 0,
            k,
            q_cap,
            max_frame_len,
            transmission_count: 1,
            transmission_limit,
            sent: Vec::new(),
            wait: None,
            bc_out_ready: true,
            ad_out_busy: false,
        }
    }

    /// CLCW classification (232.1 §5.3.2.1, Table 5-1; COP-012), mirroring
    /// `crates/aldis-cop1/src/fop1/classify.rs:20-71`.
    pub fn clcw_event(&self, clcw: &Clcw) -> (ev: ClcwEvent)
        requires
            self.inv(),
        ensures
            // E15 iff not COP-1
            (ev == ClcwEvent::E15) <==> !clcw.cop_in_effect_is_cop1,
            // E14 iff COP-1 && lockout
            (ev == ClcwEvent::E14) <==> (clcw.cop_in_effect_is_cop1 && clcw.lockout),
            // E13 iff COP-1 && !lockout && N(R) outside [NN(R), V(S)] mod 256
            (ev == ClcwEvent::E13) <==> (
                clcw.cop_in_effect_is_cop1
                && !clcw.lockout
                && mod256_sub(clcw.report_value, self.nn_r) > mod256_sub(self.v_s, self.nn_r)
            ),
            // E1..E4 iff COP-1 && !lockout && N(R) == V(S)
            (matches!(ev, ClcwEvent::E1 | ClcwEvent::E2 | ClcwEvent::E3 | ClcwEvent::E4)) <==> (
                clcw.cop_in_effect_is_cop1
                && !clcw.lockout
                && mod256_sub(clcw.report_value, self.nn_r) == mod256_sub(self.v_s, self.nn_r)
            ),
            // E1 iff N(R) == V(S) == NN(R) with !retransmit && !wait
            (ev == ClcwEvent::E1) <==> (
                clcw.cop_in_effect_is_cop1
                && !clcw.lockout
                && !clcw.retransmit
                && !clcw.wait
                && clcw.report_value == self.nn_r
                && self.v_s == self.nn_r
            ),
            // E5..E12, E101..E103 iff COP-1 && !lockout && 0 <= acked < outstanding
            (matches!(
                ev,
                ClcwEvent::E5 | ClcwEvent::E6 | ClcwEvent::E7 | ClcwEvent::E8
                | ClcwEvent::E9 | ClcwEvent::E10 | ClcwEvent::E11 | ClcwEvent::E12
                | ClcwEvent::E101 | ClcwEvent::E102 | ClcwEvent::E103
            )) <==> (
                clcw.cop_in_effect_is_cop1
                && !clcw.lockout
                && mod256_sub(clcw.report_value, self.nn_r) < mod256_sub(self.v_s, self.nn_r)
            ),
    {
        if !clcw.cop_in_effect_is_cop1 {
            return ClcwEvent::E15;
        }
        if clcw.lockout {
            return ClcwEvent::E14;
        }
        let n_r = clcw.report_value;
        let outstanding = self.v_s.wrapping_sub(self.nn_r);
        let acked = n_r.wrapping_sub(self.nn_r);
        proof {
            lemma_wrapping_sub_u8(self.v_s, self.nn_r);
            lemma_wrapping_sub_u8(n_r, self.nn_r);
        }
        let first = n_r == self.nn_r;
        let retransmit = clcw.retransmit;
        let wait = clcw.wait;
        if acked > outstanding {
            ClcwEvent::E13
        } else if acked == outstanding {
            if retransmit {
                ClcwEvent::E4
            } else if wait {
                ClcwEvent::E3
            } else if first {
                ClcwEvent::E1
            } else {
                ClcwEvent::E2
            }
        } else if !retransmit {
            if wait {
                ClcwEvent::E7
            } else if first {
                ClcwEvent::E5
            } else {
                ClcwEvent::E6
            }
        } else if self.transmission_limit == 1 {
            if first {
                ClcwEvent::E102
            } else {
                ClcwEvent::E101
            }
        } else if !first {
            if wait {
                ClcwEvent::E9
            } else {
                ClcwEvent::E8
            }
        } else if self.transmission_count < self.transmission_limit {
            if wait {
                ClcwEvent::E11
            } else {
                ClcwEvent::E10
            }
        } else if wait {
            ClcwEvent::E103
        } else {
            ClcwEvent::E12
        }
    }

    /// Purging the Sent_Queue (232.1 §5.2.2; OI-60): clears `sent` and sets `nn_r := v_s`.
    pub fn purge_sent(&mut self)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).sent@.len() == 0,
            final(self).nn_r == final(self).v_s,
            final(self).state == old(self).state,
            final(self).suspend_state == old(self).suspend_state,
            final(self).wait == old(self).wait,
    {
        self.sent = Vec::new();
        self.nn_r = self.v_s;
    }

    /// Purging the Wait_Queue (232.1 §5.2.3).
    pub fn purge_wait(&mut self)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).wait.is_none(),
            final(self).state == old(self).state,
            final(self).suspend_state == old(self).suspend_state,
            final(self).sent@ == old(self).sent@,
            final(self).v_s == old(self).v_s,
            final(self).nn_r == old(self).nn_r,
    {
        self.wait = None;
    }

    /// Initialize (232.1 §5.2.14): purges both queues, resets `transmission_count := 1`,
    /// clears `suspend_state := NotSuspended`.
    pub fn initialize(&mut self)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).sent@.len() == 0,
            final(self).wait.is_none(),
            final(self).nn_r == final(self).v_s,
            final(self).transmission_count == 1,
            final(self).suspend_state == SuspendState::NotSuspended,
            final(self).state == old(self).state,
            final(self).max_frame_len == old(self).max_frame_len,
    {
        self.sent = Vec::new();
        self.nn_r = self.v_s;
        self.wait = None;
        self.transmission_count = 1;
        self.suspend_state = SuspendState::NotSuspended;
    }

    /// Remove Acknowledged Frames from Sent_Queue (232.1 §5.2.8): drops the first
    /// `(n_r - nn_r) mod 256` Type-AD entries, sets `nn_r := n_r`, `transmission_count := 1`.
    pub fn remove_acked_frames(&mut self, n_r: u8)
        requires
            old(self).inv(),
            old(self).state != Fop1State::InitializingWithBcFrame,
            mod256_sub(n_r, old(self).nn_r) <= mod256_sub(old(self).v_s, old(self).nn_r),
        ensures
            final(self).inv(),
            final(self).nn_r == n_r,
            final(self).v_s == old(self).v_s,
            final(self).transmission_count == 1,
            final(self).state == old(self).state,
            final(self).suspend_state == old(self).suspend_state,
            final(self).wait == old(self).wait,
    {
        let acked_u8 = n_r.wrapping_sub(self.nn_r);
        proof {
            lemma_wrapping_sub_u8(n_r, self.nn_r);
            lemma_mod256_advance(self.nn_r, self.v_s, n_r);
        }
        let acked: usize = acked_u8 as usize;
        let old_len: usize = self.sent.len();
        let mut kept: Vec<Sent> = Vec::new();
        let mut i: usize = acked;
        while i < old_len
            invariant
                acked <= i <= old_len,
                old_len == self.sent@.len(),
                old_len == mod256_sub(self.v_s, self.nn_r),
                acked as int == mod256_sub(n_r, self.nn_r),
                acked <= old_len,
                self.inv(),
                self.state != Fop1State::InitializingWithBcFrame,
                kept@.len() == i - acked,
                forall|j: int| 0 <= j < kept@.len() ==> (
                    kept@[j] == self.sent@[acked + j]
                    && is_ad(#[trigger] kept@[j])
                    && kept@[j].len <= self.max_frame_len
                    && kept@[j].seq_num as int == mod256_add(n_r, j)
                ),
            decreases old_len - i,
        {
            let entry = self.sent[i];
            proof {
                let j: int = (i - acked) as int;
                assert(self.sent@[acked + j].seq_num as int == mod256_add(self.nn_r, acked + j));
                assert(mod256_add(self.nn_r, acked + j) == mod256_add(n_r, j));
            }
            kept.push(entry);
            i = i + 1;
        }
        self.sent = kept;
        self.nn_r = n_r;
        self.transmission_count = 1;
    }

    /// Release Copy of BC Frame (232.1 §5.2.12): removes the Type-BC entry in S5.
    pub fn release_bc_copy(&mut self)
        requires
            old(self).inv(),
            old(self).state == Fop1State::InitializingWithBcFrame,
        ensures
            final(self).inv(),
            final(self).sent@.len() == 0,
            final(self).state == old(self).state,
            final(self).v_s == old(self).v_s,
            final(self).nn_r == old(self).nn_r,
    {
        self.sent = Vec::new();
    }

    /// Initiate AD Retransmission (232.1 §5.2.7): increments `transmission_count` (saturating)
    /// and marks all Type-AD entries `to_be_retransmitted = true`.
    pub fn initiate_ad_retransmission(&mut self)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).state == old(self).state,
            final(self).suspend_state == old(self).suspend_state,
            final(self).v_s == old(self).v_s,
            final(self).nn_r == old(self).nn_r,
            final(self).sent@.len() == old(self).sent@.len(),
    {
        self.transmission_count = if self.transmission_count < 255 {
            self.transmission_count + 1
        } else {
            255
        };
        let n = self.sent.len();
        let mut updated: Vec<Sent> = Vec::new();
        let mut i: usize = 0;
        while i < n
            invariant
                0 <= i <= n,
                n == self.sent@.len(),
                self.inv(),
                updated@.len() == i,
                forall|j: int| 0 <= j < i ==> (
                    (#[trigger] updated@[j]).seq_num == self.sent@[j].seq_num
                    && updated@[j].kind == self.sent@[j].kind
                    && updated@[j].len == self.sent@[j].len
                ),
            decreases n - i,
        {
            let mut s = self.sent[i];
            match s.kind {
                SentKind::Ad { .. } => {
                    s.to_be_retransmitted = true;
                }
                SentKind::Bc => {}
            }
            updated.push(s);
            i = i + 1;
        }
        self.sent = updated;
    }

    /// Initiate BC Retransmission (232.1 §5.2.7): increments `transmission_count` (saturating)
    /// and marks the Type-BC entry `to_be_retransmitted = true`.
    pub fn initiate_bc_retransmission(&mut self)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).state == old(self).state,
            final(self).suspend_state == old(self).suspend_state,
            final(self).v_s == old(self).v_s,
            final(self).nn_r == old(self).nn_r,
            final(self).sent@.len() == old(self).sent@.len(),
    {
        self.transmission_count = if self.transmission_count < 255 {
            self.transmission_count + 1
        } else {
            255
        };
        let n = self.sent.len();
        let mut updated: Vec<Sent> = Vec::new();
        let mut i: usize = 0;
        while i < n
            invariant
                0 <= i <= n,
                n == self.sent@.len(),
                self.inv(),
                updated@.len() == i,
                forall|j: int| 0 <= j < i ==> (
                    (#[trigger] updated@[j]).seq_num == self.sent@[j].seq_num
                    && updated@[j].kind == self.sent@[j].kind
                    && updated@[j].len == self.sent@[j].len
                ),
            decreases n - i,
        {
            let mut s = self.sent[i];
            match s.kind {
                SentKind::Bc => {
                    s.to_be_retransmitted = true;
                }
                SentKind::Ad { .. } => {}
            }
            updated.push(s);
            i = i + 1;
        }
        self.sent = updated;
    }

    /// Add FDU to Wait_Queue (232.1 §5.2.1).
    pub fn add_to_wait_queue(&mut self, handle: u32, len: usize)
        requires
            old(self).inv(),
            old(self).wait.is_none(),
            len <= old(self).max_frame_len,
            old(self).state != Fop1State::Initial,
        ensures
            final(self).inv(),
            final(self).wait == Some(Waiting { handle, len }),
            final(self).state == old(self).state,
            final(self).max_frame_len == old(self).max_frame_len,
    {
        self.wait = Some(Waiting { handle, len });
    }

    /// Look for FDU + Transmit Type-AD Frame (232.1 §5.2.10, §5.2.4):
    /// - If `ad_out_busy`, does nothing.
    /// - Else if a Type-AD entry is marked `to_be_retransmitted`, clears the mark and sets `ad_out_busy`.
    /// - Else if `(v_s - nn_r) mod 256 < k` and `wait` is `Some(w)`, pops `wait`, appends an `Ad`
    ///   entry with `seq_num = v_s`, increments `v_s = (v_s + 1) mod 256`, and sets `ad_out_busy`.
    ///
    /// Proves that `sent.len() < k <= q_cap` before pushing, so `Sent_Queue` never overflows (COP-015).
    pub fn look_for_fdu(&mut self)
        requires
            old(self).inv(),
            matches!(
                old(self).state,
                Fop1State::Active
                | Fop1State::RetransmitWithoutWait
                | Fop1State::RetransmitWithWait
            ),
        ensures
            final(self).inv(),
            final(self).state == old(self).state,
    {
        if self.ad_out_busy {
            return;
        }
        let n = self.sent.len();
        let mut updated: Vec<Sent> = Vec::new();
        let mut found = false;
        let mut i: usize = 0;
        while i < n
            invariant
                0 <= i <= n,
                n == self.sent@.len(),
                self.inv(),
                updated@.len() == i,
                forall|j: int| 0 <= j < i ==> (
                    (#[trigger] updated@[j]).seq_num == self.sent@[j].seq_num
                    && updated@[j].kind == self.sent@[j].kind
                    && updated@[j].len == self.sent@[j].len
                ),
            decreases n - i,
        {
            let mut s = self.sent[i];
            if !found && s.to_be_retransmitted {
                match s.kind {
                    SentKind::Ad { .. } => {
                        s.to_be_retransmitted = false;
                        found = true;
                    }
                    SentKind::Bc => {}
                }
            }
            updated.push(s);
            i = i + 1;
        }
        self.sent = updated;
        if found {
            self.ad_out_busy = true;
            return;
        }
        let outstanding = self.v_s.wrapping_sub(self.nn_r);
        proof {
            lemma_wrapping_sub_u8(self.v_s, self.nn_r);
        }
        if outstanding >= self.k {
            return;
        }
        let waiting_opt = self.wait;
        match waiting_opt {
            None => {}
            Some(w) => {
                self.wait = None;
                let seq_num = self.v_s;
                proof {
                    // Since outstanding < k <= q_cap <= 255, we have outstanding < 255
                    // and sent.len() == outstanding < q_cap.
                    lemma_mod256_inc_vs(self.nn_r, self.v_s);
                }
                self.sent.push(Sent {
                    seq_num,
                    kind: SentKind::Ad { handle: w.handle },
                    len: w.len,
                    to_be_retransmitted: false,
                });
                self.v_s = self.v_s.wrapping_add(1u8);
                self.ad_out_busy = true;
            }
        }
    }

    /// Transmit Type-BC Frame (232.1 §5.2.5): in S5 with empty `sent` and `v_s == nn_r`,
    /// pushes the single `Bc` entry with `seq_num = 0`, sets `transmission_count = 1`,
    /// `bc_out_ready = false`.
    pub fn transmit_bc(&mut self, len: usize)
        requires
            old(self).inv(),
            old(self).state == Fop1State::InitializingWithBcFrame,
            old(self).sent@.len() == 0,
            len <= old(self).max_frame_len,
        ensures
            final(self).inv(),
            final(self).sent@.len() == 1,
            final(self).transmission_count == 1,
            !final(self).bc_out_ready,
            final(self).max_frame_len == old(self).max_frame_len,
    {
        self.sent.push(Sent {
            seq_num: 0,
            kind: SentKind::Bc,
            len,
            to_be_retransmitted: false,
        });
        self.transmission_count = 1;
        self.bc_out_ready = false;
    }

    /// Look for Directive (232.1 §5.2.9): if `bc_out_ready`, clears `to_be_retransmitted`
    /// on the Type-BC entry and sets `bc_out_ready = false`.
    pub fn look_for_directive(&mut self)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).state == old(self).state,
    {
        if !self.bc_out_ready {
            return;
        }
        let n = self.sent.len();
        let mut updated: Vec<Sent> = Vec::new();
        let mut found = false;
        let mut i: usize = 0;
        while i < n
            invariant
                0 <= i <= n,
                n == self.sent@.len(),
                self.inv(),
                updated@.len() == i,
                forall|j: int| 0 <= j < i ==> (
                    (#[trigger] updated@[j]).seq_num == self.sent@[j].seq_num
                    && updated@[j].kind == self.sent@[j].kind
                    && updated@[j].len == self.sent@[j].len
                ),
            decreases n - i,
        {
            let mut s = self.sent[i];
            if !found && s.to_be_retransmitted {
                match s.kind {
                    SentKind::Bc => {
                        s.to_be_retransmitted = false;
                        found = true;
                    }
                    SentKind::Ad { .. } => {}
                }
            }
            updated.push(s);
            i = i + 1;
        }
        self.sent = updated;
        if found {
            self.bc_out_ready = false;
        }
    }

    /// Set V(S) in S6 when not suspended (Table 5-1 E35).
    pub fn set_vs(&mut self, new_vs: u8)
        requires
            old(self).inv(),
            old(self).state == Fop1State::Initial,
        ensures
            final(self).inv(),
            final(self).max_frame_len == old(self).max_frame_len,
    {
        if matches!(self.suspend_state, SuspendState::NotSuspended) {
            self.v_s = new_vs;
            self.nn_r = new_vs;
        }
    }

    /// Set V(S) := V*(R) after `initialize` (Table 5-1 E27).
    pub fn set_vs_from_vr(&mut self, v_r: u8)
        requires
            old(self).inv(),
            old(self).sent@.len() == 0,
            old(self).v_s == old(self).nn_r,
        ensures
            final(self).inv(),
            final(self).v_s == v_r,
            final(self).nn_r == v_r,
            final(self).sent@.len() == 0,
            final(self).suspend_state == old(self).suspend_state,
            final(self).max_frame_len == old(self).max_frame_len,
    {
        self.v_s = v_r;
        self.nn_r = v_r;
    }

    /// Set Sliding Window Width K (Table 5-1 E36; COP-015).
    pub fn set_sliding_window_k(&mut self, new_k: u8)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).max_frame_len == old(self).max_frame_len,
    {
        if new_k >= 1 && (new_k as usize) <= self.q_cap {
            self.k = new_k;
        }
    }

    /// Set Transmission Limit (Table 5-1 E38).
    pub fn set_transmission_limit(&mut self, new_limit: u8)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).max_frame_len == old(self).max_frame_len,
    {
        if new_limit >= 1 {
            self.transmission_limit = new_limit;
        }
    }

    /// Alert and transition to S6 `Initial` (232.1 §5.2.15).
    pub fn alert_to_initial(&mut self)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).state == Fop1State::Initial,
            final(self).suspend_state == SuspendState::NotSuspended,
            final(self).sent@.len() == 0,
            final(self).wait.is_none(),
    {
        self.sent = Vec::new();
        self.nn_r = self.v_s;
        self.wait = None;
        self.state = Fop1State::Initial;
        self.suspend_state = SuspendState::NotSuspended;
    }

    /// Suspend from S1–S4 into S6 (Table 5-1 E18).
    pub fn suspend(&mut self)
        requires
            old(self).inv(),
            matches!(
                old(self).state,
                Fop1State::Active
                | Fop1State::RetransmitWithoutWait
                | Fop1State::RetransmitWithWait
                | Fop1State::InitializingWithoutBcFrame
            ),
        ensures
            final(self).inv(),
            final(self).state == Fop1State::Initial,
    {
        self.suspend_state = match self.state {
            Fop1State::Active => SuspendState::Active,
            Fop1State::RetransmitWithoutWait => SuspendState::RetransmitWithoutWait,
            Fop1State::RetransmitWithWait => SuspendState::RetransmitWithWait,
            Fop1State::InitializingWithoutBcFrame => SuspendState::InitializingWithoutBcFrame,
            Fop1State::InitializingWithBcFrame | Fop1State::Initial => SuspendState::NotSuspended,
        };
        self.state = Fop1State::Initial;
    }

    /// Resume from S6 into the recorded `suspend_state` (Table 5-1 E31–E34).
    pub fn resume(&mut self)
        requires
            old(self).inv(),
            old(self).state == Fop1State::Initial,
        ensures
            final(self).inv(),
            final(self).max_frame_len == old(self).max_frame_len,
    {
        match self.suspend_state {
            SuspendState::NotSuspended => {}
            SuspendState::Active => {
                self.state = Fop1State::Active;
                self.suspend_state = SuspendState::NotSuspended;
            }
            SuspendState::RetransmitWithoutWait => {
                self.state = Fop1State::RetransmitWithoutWait;
                self.suspend_state = SuspendState::NotSuspended;
            }
            SuspendState::RetransmitWithWait => {
                self.state = Fop1State::RetransmitWithWait;
                self.suspend_state = SuspendState::NotSuspended;
            }
            SuspendState::InitializingWithoutBcFrame => {
                self.state = Fop1State::InitializingWithoutBcFrame;
                self.suspend_state = SuspendState::NotSuspended;
            }
        }
    }

    // ========================================================================
    // 5. Composite Transition Families (all 5 deferred Kani families, §9)
    // ========================================================================

    /// Transition family 1: CLCW arrival (E1–E15, E101–E103 across S1–S6).
    pub fn step_clcw(&mut self, clcw: &Clcw)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
    {
        let ev = self.clcw_event(clcw);
        let n_r = clcw.report_value;
        match self.state {
            Fop1State::Initial => {
                // In S6, all CLCWs are ignored (Table 5-1 Part 1–3, column S6).
            }
            Fop1State::InitializingWithoutBcFrame => {
                match ev {
                    ClcwEvent::E1 => {
                        self.state = Fop1State::Active;
                    }
                    ClcwEvent::E2 | ClcwEvent::E3 | ClcwEvent::E4
                    | ClcwEvent::E5 | ClcwEvent::E6 | ClcwEvent::E7
                    | ClcwEvent::E8 | ClcwEvent::E9 | ClcwEvent::E10
                    | ClcwEvent::E11 | ClcwEvent::E12 | ClcwEvent::E13
                    | ClcwEvent::E14 | ClcwEvent::E15
                    | ClcwEvent::E101 | ClcwEvent::E102 | ClcwEvent::E103 => {
                        self.alert_to_initial();
                    }
                }
            }
            Fop1State::InitializingWithBcFrame => {
                match ev {
                    ClcwEvent::E1 => {
                        self.release_bc_copy();
                        self.state = Fop1State::Active;
                    }
                    ClcwEvent::E15 => {
                        self.alert_to_initial();
                    }
                    ClcwEvent::E2 | ClcwEvent::E3 | ClcwEvent::E4
                    | ClcwEvent::E5 | ClcwEvent::E6 | ClcwEvent::E7
                    | ClcwEvent::E8 | ClcwEvent::E9 | ClcwEvent::E10
                    | ClcwEvent::E11 | ClcwEvent::E12 | ClcwEvent::E13
                    | ClcwEvent::E14 | ClcwEvent::E101 | ClcwEvent::E102 | ClcwEvent::E103 => {
                        // Remain in S5 awaiting Unlock/Set V(R) confirmation or timeout.
                    }
                }
            }
            Fop1State::Active
            | Fop1State::RetransmitWithoutWait
            | Fop1State::RetransmitWithWait => {
                match ev {
                    ClcwEvent::E1 => {
                        self.state = Fop1State::Active;
                    }
                    ClcwEvent::E2 => {
                        self.remove_acked_frames(n_r);
                        self.state = Fop1State::Active;
                        self.look_for_fdu();
                    }
                    ClcwEvent::E3 => {
                        self.alert_to_initial();
                    }
                    ClcwEvent::E4 => {
                        self.alert_to_initial();
                    }
                    ClcwEvent::E5 => {
                        self.state = Fop1State::Active;
                    }
                    ClcwEvent::E6 => {
                        self.remove_acked_frames(n_r);
                        self.state = Fop1State::Active;
                        self.look_for_fdu();
                    }
                    ClcwEvent::E7 => {
                        self.remove_acked_frames(n_r);
                        self.state = Fop1State::RetransmitWithWait;
                    }
                    ClcwEvent::E8 => {
                        self.remove_acked_frames(n_r);
                        self.initiate_ad_retransmission();
                        self.state = Fop1State::RetransmitWithoutWait;
                        self.look_for_fdu();
                    }
                    ClcwEvent::E9 => {
                        self.remove_acked_frames(n_r);
                        self.state = Fop1State::RetransmitWithWait;
                    }
                    ClcwEvent::E10 => {
                        self.initiate_ad_retransmission();
                        self.state = Fop1State::RetransmitWithoutWait;
                        self.look_for_fdu();
                    }
                    ClcwEvent::E11 => {
                        self.state = Fop1State::RetransmitWithWait;
                    }
                    ClcwEvent::E103 => {
                        if !matches!(self.state, Fop1State::RetransmitWithWait) {
                            self.alert_to_initial();
                        }
                    }
                    ClcwEvent::E12 | ClcwEvent::E13 | ClcwEvent::E14 | ClcwEvent::E15
                    | ClcwEvent::E101 | ClcwEvent::E102 => {
                        self.alert_to_initial();
                    }
                }
            }
        }
    }

    /// Transition family 2: Timer T1 expiration (E16, E17, E18, E104 across S1–S6).
    pub fn step_timeout(&mut self, timeout_type: TimeoutType)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
    {
        let below = self.transmission_count < self.transmission_limit;
        match self.state {
            Fop1State::Initial => {}
            Fop1State::Active
            | Fop1State::RetransmitWithoutWait => {
                if below {
                    self.initiate_ad_retransmission();
                    self.look_for_fdu();
                } else {
                    match timeout_type {
                        TimeoutType::Tt0 => self.alert_to_initial(),
                        TimeoutType::Tt1 => self.suspend(),
                    }
                }
            }
            Fop1State::RetransmitWithWait => {
                if !below {
                    match timeout_type {
                        TimeoutType::Tt0 => self.alert_to_initial(),
                        TimeoutType::Tt1 => self.suspend(),
                    }
                }
            }
            Fop1State::InitializingWithoutBcFrame => {
                match timeout_type {
                    TimeoutType::Tt0 => self.alert_to_initial(),
                    TimeoutType::Tt1 => self.suspend(),
                }
            }
            Fop1State::InitializingWithBcFrame => {
                if below {
                    self.initiate_bc_retransmission();
                    self.look_for_directive();
                } else {
                    self.alert_to_initial();
                }
            }
        }
    }

    /// Transition family 3: Request to Transfer FDU (E19, E20 across S1–S6).
    pub fn step_request_ad(&mut self, handle: u32, len: usize)
        requires
            old(self).inv(),
            len <= old(self).max_frame_len,
        ensures
            final(self).inv(),
    {
        if self.wait.is_some() {
            // E20: Wait_Queue not empty -> Reject in all states.
            return;
        }
        match self.state {
            Fop1State::Active => {
                self.add_to_wait_queue(handle, len);
                self.look_for_fdu();
            }
            Fop1State::RetransmitWithoutWait | Fop1State::RetransmitWithWait => {
                self.add_to_wait_queue(handle, len);
            }
            Fop1State::InitializingWithoutBcFrame
            | Fop1State::InitializingWithBcFrame
            | Fop1State::Initial => {
                // Reject in S4, S5, S6.
            }
        }
    }

    /// Transition family 4: Lower-procedure Transmit Done (E41–E44 across S1–S6).
    pub fn step_transmit_done(&mut self, is_ad: bool, is_bc: bool, accepted: bool)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
    {
        if is_ad && accepted {
            self.ad_out_busy = false;
            match self.state {
                Fop1State::Active
                | Fop1State::RetransmitWithoutWait
                | Fop1State::RetransmitWithWait => {
                    self.look_for_fdu();
                }
                Fop1State::InitializingWithoutBcFrame
                | Fop1State::InitializingWithBcFrame
                | Fop1State::Initial => {}
            }
        } else if is_bc && accepted {
            self.bc_out_ready = true;
            if matches!(self.state, Fop1State::InitializingWithBcFrame) {
                self.look_for_directive();
            }
        } else if !accepted {
            match self.state {
                Fop1State::Initial => {}
                Fop1State::Active
                | Fop1State::RetransmitWithoutWait
                | Fop1State::RetransmitWithWait
                | Fop1State::InitializingWithoutBcFrame
                | Fop1State::InitializingWithBcFrame => {
                    self.alert_to_initial();
                }
            }
        }
    }

    /// Transition family 5: Management Directives (E23–E39 across S1–S6).
    pub fn step_directive(&mut self, directive: Directive)
        requires
            old(self).inv(),
            match directive {
                Directive::InitiateAdWithUnlock { bc_len } => bc_len <= old(self).max_frame_len,
                Directive::InitiateAdWithSetVr { bc_len, .. } => bc_len <= old(self).max_frame_len,
                _ => true,
            },
        ensures
            final(self).inv(),
            final(self).max_frame_len == old(self).max_frame_len,
    {
        match directive {
            Directive::InitiateAdWithoutClcwCheck => {
                if matches!(self.state, Fop1State::Initial) {
                    self.initialize();
                    self.state = Fop1State::Active;
                }
            }
            Directive::InitiateAdWithClcwCheck => {
                if matches!(self.state, Fop1State::Initial) {
                    self.initialize();
                    self.state = Fop1State::InitializingWithoutBcFrame;
                }
            }
            Directive::InitiateAdWithUnlock { bc_len } => {
                if matches!(self.state, Fop1State::Initial) && self.bc_out_ready {
                    self.initialize();
                    self.state = Fop1State::InitializingWithBcFrame;
                    self.transmit_bc(bc_len);
                }
            }
            Directive::InitiateAdWithSetVr { v_r, bc_len } => {
                if matches!(self.state, Fop1State::Initial) && self.bc_out_ready {
                    self.initialize();
                    self.set_vs_from_vr(v_r);
                    self.state = Fop1State::InitializingWithBcFrame;
                    self.transmit_bc(bc_len);
                }
            }
            Directive::TerminateAd => {
                self.initialize();
                self.state = Fop1State::Initial;
            }
            Directive::ResumeAd => {
                if matches!(self.state, Fop1State::Initial) {
                    self.resume();
                }
            }
            Directive::SetVs { v_s } => {
                if matches!(self.state, Fop1State::Initial) {
                    self.set_vs(v_s);
                }
            }
            Directive::SetSlidingWindowWidth { width } => {
                self.set_sliding_window_k(width);
            }
            Directive::SetTransmissionLimit { limit } => {
                self.set_transmission_limit(limit);
            }
        }
    }
}

fn main() {
    let mut fop = Fop1Core::new(8, 256, 4, 3);
    fop.step_directive(Directive::InitiateAdWithoutClcwCheck);
    fop.step_request_ad(1, 64);
    fop.step_transmit_done(true, false, true);
    fop.step_clcw(&Clcw {
        cop_in_effect_is_cop1: true,
        lockout: false,
        wait: false,
        retransmit: false,
        report_value: 1,
    });
}

} // verus!
