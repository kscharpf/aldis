# Verus deductive proofs (OI-42 option (b))

Standalone [Verus](https://github.com/verus-lang/verus) deductive proofs grounded in Aldis's [`Fop1`](../crates/aldis-cop1/src/fop1/) (CCSDS 232.1-B-2 §5.1–§5.3; COP-001, COP-003, COP-011, COP-012, COP-014, COP-015, COP-017). The directory is intentionally outside the Cargo workspace so `aldis-cop1` keeps its `no_std`, zero-dependency, and `VER-024` coverage rules unchanged.

The gating PR check `verus` of `cargo xtask verify` runs `cargo xtask verus` in the verification image whenever `verus/**` or `RUN` inputs change.

## Run

```bash
cargo xtask verus
# or directly:
verus verus/fop1.rs
```

Expected output (typically ~1.7 s on `verus 0.2026.11.22.1ce6a59`):

```text
verus: verus/fop1.rs: 48 verified, 0 errors (1.7 s)
```

To also compile and run `main()` after verifying:

```bash
verus --compile verus/fop1.rs -o /tmp/fop1 && /tmp/fop1
```

## What [`fop1.rs`](fop1.rs) proves

`fop1.rs` proves the 7-clause FOP-1 inductive state-machine invariant (`crates/aldis-cop1/src/fop1/proofs.rs:269-321`) that timed out in Kani (>5–35 min per PR #249; see [`docs/verification/formal-verification.md`](../docs/verification/formal-verification.md) §9–§10):

1. **Unbounded capacity & runs:** `Fop1Core::inv` is proven for arbitrary `Sent_Queue` capacity `1 <= K <= Q <= 255` and arbitrary `max_frame_len`, across unbounded transition sequences.
2. **All 7 invariant clauses:** queue capacity and frame lengths, front-packed Type-AD entries with consecutive `N(S) = (NN(R) + i) mod 256` and count `(V(S) - NN(R)) mod 256`, Type-BC exclusivity in S5, `V(S) == NN(R)` in S4/S5, empty queues in unsuspended S6, `Suspend_State` discipline, and `1 <= K <= Q` / `Transmission_Count >= 1` bounds.
3. **CLCW classification & all 5 transition families:** `clcw_event` (E1–E15, E101–E103) plus inductive preservation (`requires old(self).inv()`, `ensures final(self).inv()`) for `step_clcw`, `step_timeout`, `step_request_ad`, `step_transmit_done`, and `step_directive`.

## Canary mutations

Make one change at a time, re-run `verus verus/fop1.rs`, and confirm Verus rejects it (then revert):

- In `remove_acked_frames`, remove `self.nn_r = n_r;` (breaks Clause 2 sequence alignment).
- In `look_for_fdu`, change `outstanding >= self.k` to `outstanding > self.k` (breaks Clause 1 capacity bound when `k == q_cap`).

## How this compares to Kani in Aldis (OI-42)

| | Kani (`crates/*/src/*/proofs.rs`) | Verus (`verus/fop1.rs`) |
|---|---|---|
| **How it proves** | Bounded model checking (bit-blasts to SAT via CBMC) | Deductive verification (SMT via Z3) |
| **Annotations on code** | None — separate `#[kani::proof]` harness | `requires`/`ensures` + `proof` lemmas |
| **FOP-1 inductive invariant** | Timed out (>5–35 min, PR #249) | ~1.7 s (`48 verified, 0 errors`, arbitrary `Q`) |
| **CI check** | Nightly-only, non-gating (`kani`) | Gating PR check (`verus`) |
