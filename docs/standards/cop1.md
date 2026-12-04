# COP-1 (FOP-1 and FARM-1) — CCSDS 232.1-B-2 (+ Cor. 1)

**Crate:** `ccsds-cop1` (Layer 2 engine) · **Reference:** `specs/pdf/232x1b2e2c1.pdf` ([how to download](../../specs/README.md)) · **Acronyms:** [glossary](../glossary.md)

COP-1 provides the Sequence-Controlled (AD) and Expedited (BD) services of TC and of USLP. **FOP-1** runs at the sending end, typically the ground. **FARM-1** runs at the receiving end, typically the spacecraft. One instance of each runs per Virtual Channel.

## 1. Normative basis

The FOP-1 State Table (232.1 Table 5-1: states S1–S6 × events E1–E46, E101–E104) and FARM-1 State Table (Table 6-1: states S1–S3 × events E1–E11) are normative. The cell-by-cell review record against CCSDS 232.1-B-2 and Cor. 1 is published in [cop1-tables.md](../verification/reviews/cop1-tables.md) (COP-003, VER-041).

FOP-1 protocol states (232.1 §5.1.2): S1 (`Active`), S2 (`Retransmit without wait`), S3 (`Retransmit with wait`), S4 (`Initializing without BC frame`), S5 (`Initializing with BC frame`), S6 (`Initial`). Suspension is tracked by the state variable `Suspend_State` ($SS \in \{0..4\}$) while the engine resides in S6 (§5.1.11).

FARM-1 protocol states (232.1 §6.2): S1 (`Open`), S2 (`Wait`), S3 (`Lockout`).

| ID | Requirement | Source | Verif. |
|---|---|---|---|
| COP-001 | FOP-1 SHALL implement **every cell** of Table 5-1: states S1–S6, events E1–E46 **and E101–E104** (added in Rev. B), with the exact actions and next states, including the Cor. 1 changes, except for the timer in S3 under E16 and E104, which COP-013 sets (OI-67). | 232.1 §5.3, Table 5-1; Cor. 1 | V/P |
| COP-002 | FARM-1 SHALL implement every cell of Table 6-1: states S1–S3, events E1–E11. | 232.1 §6.3, Table 6-1 | V |
| COP-003 | Each state table SHALL be represented in the implementation as **data** (a table of state × event → actions + next state), not as scattered conditionals. The table SHALL be reviewed cell by cell against the Blue Book (inspection record kept). | — | I |
| COP-004 | Every engine transition SHALL be attributable to an event number. Status snapshots and alert events SHALL include the event number and prior state that caused them. | 232.1 §4.3 note (Alert) | T |
| COP-006 | Each engine SHALL implement the step contract of [03 §5](../03-api-model.md#5-engines-the-sans-io-contract) (API-057, API-058): the FOP-1 step and the FARM-1 step map (state, event, `now`) to the next state and the action list of the table cell, in the order the cell lists them. Their action bounds `N` SHALL be derived from the table data and the capacities, not written by hand, and recorded in the M3 plan: the longest action list of any cell (a Transmit action producing one frame, and the Abort Request of 232.1 §5.2.7 a counting as an action of Initiate AD (or BC) Retransmission), and for FOP-1 plus the Sent_Queue capacity (`sent_queue_frames` in `file:crates/ccsds-ffi/capacities.toml`), because a purge (§5.2.2) emits one Negative Confirm for each queued frame. The pure step function (or `decide`) is what the cell-by-cell check of COP-003 and the Verus proofs address. | 232.1 Tables 5-1, 6-1; API-057 | T/V |
| COP-005 | The conformance suite SHALL contain at least one vector per non-"Not applicable" cell of each table, and one per "Not applicable" cell asserting that the engine treats it as `InvalidState` (unreachable by construction). | — | V |

## 2. FOP-1 engine

### 2.1 Configuration (managed parameters, §7.2)

`Fop1Config { target: Fop1Target (a TC Virtual Channel without SDLS, either without a Segment Header via `Fop1Target::tc` or with a Segment Header and one or more MAPs via `Fop1Target::tc_with_segment_header`, or, with the feature `uslp`, a USLP VC and one or more MAPs of a variable-length Physical Channel with a one-octet sequence-controlled VCF Count, no expedited count, and no SDLS fields; COP-010, USLP-013, OI-71), t1_initial: Duration ≥ 1 µs, transmission_limit: 1..=255, timeout_type: TT0 | TT1, sliding_window_k: 1..=min(255, Q) (≤ PW of the peer FARM), bc_repetitions, ad_repetitions }`

Capacities (compile-time): `Fop1<Q, F, N>` holds the entries of a Sent_Queue of `Q ≥ K` frames, whose octets are in a `Fop1Store<Q, F>`, of at most `F` octets each (`F` ≥ the Maximum Transfer Frame Length, at most 1024 for TC), and returns at most `N ≥ fop1_max_actions(Q)` actions per input, checked when the type is built (COP-006). One input writes at most one frame to the output area (API-062). **The engine owns its frame store** (maintainer, 2026-10-31, #197, OI-45; the ownership 2026-11-17, #254): `Fop1` is a `repr(C)` pair of a `Fop1Head`, the small part of the state (a few hundred octets), and a `Fop1Store<Q, F>`, a plain array type that is valid when zeroed (`Fop1Store::new` is all zero) and holds the master copies and the Wait_Queue octets. `Fop1::new` builds both by value; `decide` and `commit` take no store, so a decision cannot be made or committed with the store of another engine (RS-021, RS-022). A caller that cannot build 17 KiB on its stack places the engine in its own storage. **A Rust caller** builds it in a `static` from a `const` configuration (maintainer, 2026-11-17, #254; #661): `Fop1::new`, `Fop1Head::new`, `Fop1Target::tc`, `Fop1Target::tc_with_segment_header`, `Fop1Target::uslp`, and the constructors under them (`LayoutSpec::check_room` in `ccsds-tc`, `ccsds-uslp`, and `ccsds-core`) are `const fn`, so the compiler builds the engine and its zeroed store and runs the checks of the configuration (GEN-011); `ccsds-cop1` has no `unsafe` (GEN-071), and the test `tests/fop1_static.rs` builds both TC and USLP engines at the `[fop1]` sizes of `capacities.toml`. **The C ABI** zeroes the slot and writes a `Fop1Head` (`Fop1Head::new(config)`) at `Fop1::HEAD_OFFSET`, with the zeroed store at `Fop1::BUFFERS_OFFSET`, both offsets taken with `offset_of!` in this crate (CABI-040). `decide` and `commit` copy none of the store.

**The protocol parameter** (OI-93). `Fop1Target`, `Fop1Config`, `Fop1`, and `Fop1Decision` take a last type parameter `P: Fop1Format`, defaulting to `TcFormat`; `Fop1Target::tc` and `Fop1Target::tc_with_segment_header` build TC targets and `Fop1Target::uslp` builds the USLP one (`UslpFormat`). `Fop1Format` is sealed (the set is `TcFormat` and, with `uslp`, `UslpFormat`; maintainer, chat, 2026-11-11) and extends the codec's `FrameFormat` with the checked channel, the per-protocol FDU representation (`&[u8]` for TC — user data, or `Segment Header ‖ user data` when `tc_with_segment_header` is used per OI-71 (a) — and `UslpFdu<'_>` for USLP), and the start of a frame in the codec's frame-writer plan (`TcPlan::begin`, `TcPlan::begin_control`, `UslpPlan::begin`); FOP-1 fills the data field, fixes its length with `unsecured`, and finalizes the frame the same way for every protocol, so it holds no encoding of its own and no per-protocol branch. The wire output and the state table are unchanged (COP-010, COP-011).

**The USLP target** (feature `uslp`; `Fop1Target::uslp(physical, vc, maps)`, COP-010, USLP-013, LNK-043). FOP-1 supplies what 732.1 §4.2.7.4 gives it: the Bypass/Sequence Control and Protocol Control Command Flags and the Frame Sequence Number. A Type-AD frame is `00` with N(S) in the VCF Count, a Type-BD frame `10`, and a Type-BC frame `11` on the first configured MAP with the UPID "COP-1 Control Commands", rule `111` ("one or more Control Commands", §4.1.4.2.2.2.8 d), and the Unlock or Set V(R) command as its TFDZ (decodable with the TC parser, USLP-013). Each Type-AD or Type-BD request carries a `UslpFdu` naming its destination MAP ID (one of the configured `maps`), its 1-octet variable-length TFDF Header (rules `011`–`111`, whose UPID cannot be "Only Idle Data", §4.1.4.1.9, §4.1.4.1.11, or a control-command or SPDU UPID), and its TFDZ octets (`UslpFdu::from_tfdf` splits the TFDF octets produced by `MapSegmenter`). The Source-or-Destination Identifier is Destination (`1`, §4.1.2.3.3): FOP-1 sends from the ground to the spacecraft. The constructor refuses, once, a channel that FOP-1 could not fill: a fixed-length Physical Channel or VC (Control Commands need the variable-length rule `111`, Table 4-3, and there is no Insert Zone to fill), a VC with a truncated frame length (OI-48), SDLS fields on the VC or any MAP, an empty or duplicate `maps` slice, a MAP for another SCID or VCID, and a frame too short for Set V(R). Two of its limits are this crate's own readings, not the Blue Book's ([OI-66](../09-open-issues.md)): a sequence-controlled VCF Count Length other than one octet, and an expedited VCF Count of any length, are refused. A frame has no Insert Zone and no OCF; the OCF of the return link is the CLCW that FOP-1 reads.

### 2.2 Inputs

The inputs are the variants of `Fop1Input`; every one is fed to `Fop1::decide(&mut self, input, now, out)`, which returns a `Fop1Decision` with the actions of §2.3 and the change to the state without copying the Sent_Queue, and `Fop1Decision::commit(self)` applies it in place and cannot fail (API-057, API-058, RS-022). The decision holds the exclusive borrow of the engine, so it is committed to the engine that made it, before the engine takes another input, or not at all (a dropped decision changes nothing); the three misuses of committing it to another engine, after a state change, or with another engine's store do not compile (`compile_fail` examples of `Fop1Decision`; RS-021). The pure function of API-057 is their composition; an input that fails in `decide` changes nothing.

| Input | Maps to events | Notes |
|---|---|---|
| `RequestAd(fdu)` | E19, E20 | Wait_Queue holds at most one FDU (§5.1.4). The request handle is returned in the accept or reject notification action |
| `RequestBd(fdu)` | E21, E22 | |
| `Directive(directive)` | E23–E40 | Initiate AD (without CLCW check / with CLCW check / with Unlock / with Set V(R)), Terminate, Resume, Set V(S), Set K, Set T1_Initial, Set Transmission_Limit, Set Timeout_Type |
| `Clcw(clcw)` | E1–E15, E101–E103 | The engine classifies the CLCW into the event. A CLCW whose bit pattern is invalid under COP-1 (e.g. COP in Effect ≠ `01`, or a non-zero Control Word Type) is E15. A CLCW that matches several events gets the first in this order (OI-62; 232.1 §5.3.2.1 settles only Lockout, N(R), Retransmit, Wait): the invalid bit pattern (E15), then Lockout (E14), then an invalid N(R) (E13), then the Retransmit and Wait Flags. A CLCW for a different VCID SHALL be rejected with `UnknownChannel` without any state change, because it is a routing error, not a COP-1 event |
| `Timeout` | E16–E18, E104 | Single timer T1. The engine classifies it with the state of the timer; a `Timeout` before the deadline changes nothing (API-053) |
| `TransmitDone(kind, Accept\|Reject)` | E41–E46 | Lower-Procedure response for AD/BC/BD frames (Out flags). At most one Transmit Request per kind is outstanding (§5.1.6), so the frame kind is the transmit handle (API-055). Until the response, `Fop1::held_frame(kind)` returns the frame the engine holds for the request of the kind (the master copy on the Sent_Queue), so a caller that waits for a link slot need not copy it. Its `kind` is a `HeldKind`, Type-AD or Type-BC: 232.1 does not retain a Type-BD frame, so one cannot be asked for (RS-020). It is `None` for a request whose copy has left the Sent_Queue, acknowledged by a CLCW or purged (COP-011, API-056) |
| `InvalidClcw` | E15 | A word `Clcw::decode` refuses, such as Control Word Type `1` |
| `InvalidDirective(handle)` | E40 | A directive the caller could not parse; a parsed directive with a value outside its range is also E40 |

`Fop1::decide_event(event, input)` decides the cell of `event` with the parameters of `input` and no classification: the table function of API-058 that the conformance vectors use for the cells no input reaches (COP-005).

### 2.3 Actions

The actions of one input, in the order of the table cell (COP-006). A Type-BC frame in the Sent_Queue is purged without a notification of its own; an Initiate AD directive that still awaits its confirmation gets its Negative Confirm from Alert (§5.2.15 d). A CLCW is classified by the Lockout Flag (E14), then N(R), then the Retransmit and Wait Flags, the order in which §5.3.2.1 lists the checks the table includes; the COP in Effect and VCID checks come before the table (§5.3.2.1 a, b). Where the invalid bit pattern (E15) ranks against E14 and E13 is OI-62 (open); the model puts it first. The frame octets are written to the output area (API-061).

| Action | Content |
|---|---|
| `Transmit` | complete frame octets (range of the output area), kind ∈ {AD, BC, BD}, N(S), retransmission flag, repetitions value, transmit handle. At most one per kind is outstanding (§5.1.6); `Fop1::held_frame(kind)` reads the frame the engine holds for it, for a `HeldKind` (AD or BC) |
| `Notify(TransferNotify)` | request handle + {Accept, Reject, PositiveConfirm, NegativeConfirm} (§4.4, Table 4-5) |
| `Notify(DirectiveNotify)` | directive handle + {Accept, Reject, PositiveConfirm, NegativeConfirm} (§4.2, Table 4-2) |
| `Notify(Alert)` | reason ∈ {Limit, T1, Lockout, Synch, NnR, Clcw, Llif, Term} + event number + prior state (§4.3, Table 4-4) |
| `Notify(Suspend)` | (§4.3) |
| `Abort` | Abort Request to the Lower Procedures, the first action of Initiate AD (or BC) Retransmission (§5.2.7 a, §3.2.3 b); it changes no Out flag. It counts in `N` of FOP-1 (COP-006) |

### 2.4 Requirements

| ID | Requirement | Source | Verif. |
|---|---|---|---|
| COP-010 | FOP-1 SHALL build Type-AD frames with N(S) = V(S), Type-BD frames with N(S) = 0 (a TC header field; a USLP Type-BD frame has no VCF Count, OI-66), and Type-BC frames carrying Unlock or Set V(R) (TC-005, USLP-013). It SHALL use the TC or USLP codec selected by the frame target. | 232.0 §4.1.2.8 note 3; 232.1 §5.2; 732.1 §4.1.2.8 Table 4-1, §4.2.7.4 | V |
| COP-011 | FOP-1 SHALL keep master copies of all unacknowledged AD frames (Sent_Queue) and SHALL retransmit them in order. On retransmission the frames SHALL be byte-identical to the original transmission. | 232.1 §5.1.7 | V |
| COP-012 | FOP-1 SHALL compare N(R) arithmetic modulo 256 using NN(R) and V(S) exactly as the "valid N(R)" conditions in Table 5-1 define. When a CLCW matches several events, E15 ranks before E14 and E14 before E13 (OI-62). | 232.1 §5.1.8, Table 5-1 | V/P |
| COP-013 | The T1 timer SHALL be started, restarted, and cancelled exactly where the cells of Table 5-1 list it, and SHALL be disarmed when it expires, with one exception: in S3, the cells of E16 and E104 (T1 expires, Transmission_Count below the limit), which Table 5-1 marks "Ignore", SHALL re-arm T1 for another T1_Initial, SHALL NOT change the Transmission_Count, and SHALL take no other action (OI-67; the Timer exists so that a lost frame is always discovered). The timer is state, and `next_deadline` SHALL report its deadline (API-053). BD frames SHALL NOT start the timer. | 232.1 §5.1.9.1 | V |
| COP-014 | Suspend/Resume SHALL record and restore states via Suspend_State (SS = 0–4), as specified for E18/E104 and E30–E34. | 232.1 §5.1.11 | V |
| COP-015 | The Set K directive SHALL be rejected (Reject response) if K ∉ 1..=min(255, SENT_QUEUE capacity). | 232.1 §5.1.12 | T/P |
| COP-016 | Systematic retransmission (repetitions) is **outside** FOP-1. The engine SHALL only annotate transmit actions with the configured repetition value (`1` for Type-BD frames, per 232.0 §2.4.2 and 231.0 Annex A3). It SHALL NOT duplicate frames itself. | 232.1 §5.1.9.3 note; 232.0 §2.4.2; 231.0 Annex A3 | T |
| COP-017 | After an Alert, no further Alert other than Llif SHALL occur until an Initiate AD directive is accepted or, when Suspend_State survived the Alert, a Resume directive (OI-65). This SHALL follow from Table 5-1 (every cell that lists Alert goes to S6, and S6 lists no other Alert), not from a filter: every Alert a cell lists SHALL be returned (API-083). | 232.1 §4.3.2, §5.2.15 | T |

## 3. FARM-1 engine

### 3.1 Configuration (managed parameters, §7.3)

`Farm1Config { vc_id, status: ClcwStatus, window: Farm1Window }`, where `Farm1Window` is built by `retransmission_allowed(W)` (PW = NW = W/2, W even 2..=254) or `retransmission_not_allowed(W, PW)` (1 ≤ PW ≤ W ≤ 256, NW = W − PW ≤ 127, Table 7-2), so an invalid pair cannot exist (API-040, RS-020). `Farm1::new(config, v_r)` starts in S1 with the flags and the FARM-B Counter at 0 (OI-58).

The engine holds no delivery buffer: the buffers of 232.1 §3.3.2 belong to the caller, which tells FARM-1 whether a buffer is available (COP-033). The `Internal{depth}` buffer model of earlier drafts is withdrawn with COP-032.

### 3.2 Inputs and actions

| Input | Events |
|---|---|
| `Frame(CheckedFarm1Frame)`, opaque and built only from a checked, SDLS-verified TC frame (`Plain<Checked<TcFrame>>`) by `Farm1Input::from_tc`, or, with the feature `uslp`, from a checked, SDLS-verified USLP frame (`Plain<Checked<UslpFrame>>`) by the fallible `Farm1Input::from_uslp` (Sequence-Controlled is Type-AD with N(S) the one-octet VCF Count, OI-101; Expedited is Type-BD; Protocol Control is Type-BC, whose TFDZ must be exactly one Control Command under UPID "COP-1 Control Commands" and rule `111`, else `ReservedValue` so the caller rejects it and feeds `InvalidFrame` / E9, matching strict TC decoding, OI-100; a truncated frame or another count length is `InvalidField`) | E1–E9, or `UnknownChannel` when `vc_id` is not the configured VCID (COP-037; frames must already have passed Frame Validation Checks, TC-021). `buffer_available` selects E1 or E2 for a Type-AD frame with N(S) = V(R) (COP-033). E1 in S2 is the cell Table 6-1 marks "Not applicable": the step fails with `InvalidState` (COP-005), and the caller feeds `BufferReleased` first |
| `InvalidFrame` | E9: a frame the Lower Procedures rejected. A Type-BC frame carrying neither Unlock nor Set V(R) is `Frame` with no command and is E9 too (COP-031) |
| `BufferReleased` | E10 (COP-033) |
| `clcw(state) -> Clcw` | E11 (a pure query of the state, any time; not an input) |
| `SetPhysicalFlags(no_rf_available, no_bit_lock)` | sets CLCW flags (not part of COP) |

| Action | Content |
|---|---|
| `Deliver` | accepted FDU (AD or BD; range of the output area from offset 0: `Segment Header ‖ User Data` on a TC VC with Segment Headers per 232.0 §4.1.3.2.1.1 b, User Data on a TC VC without Segment Headers, or the TFDF on USLP), frame type, N(S) (0 for BD) |
| `Notify(FrameDiscarded)` | event number + state before: with Table 6-1 they say why (E2 no buffer, E3 gap, E4 duplicate, E5 outside the window, any frame in S3 Lockout; COP-004) |
| `Notify(StateChanged)` | event number, old → new state |
| `Notify(Unlocked)` | an Unlock command was executed, in every state (E7; COP-036) |

`Notify(StateChanged)` is returned when, and only when, the state changes, after the other actions of the cell, which "Finally" updates the state (§6.3.1).

### 3.3 Requirements

| ID | Requirement | Source | Verif. |
|---|---|---|---|
| COP-030 | FARM-1 SHALL classify each Type-AD frame's N(S) relative to V(R) into the E1/E2 (N(S) = V(R)), E3 (positive window), E4 (negative window), or E5 (lockout area) cases, using modulo-256 arithmetic and the configured PW/NW. | 232.1 §6.1.8.3 | V |
| COP-031 | Type-BC frames whose data field is not a valid Unlock or Set V(R) command SHALL be treated as invalid frames (E9). | 232.1 §6.3.2.1 | V |
| COP-032 | Withdrawn: the `Internal{depth}` buffer model put a delivery queue inside FARM-1, which API-059 excludes. The delivery buffer is the caller's (COP-033; OI-56). | — | — |
| COP-033 | "Buffer available" is an **input**. The frame input SHALL carry a buffer-available flag, which the caller sets from its own delivery buffer: true when there is a buffer for the FDU of an accepted Type-AD frame, and false otherwise, which selects E2 instead of E1 (Discard, Retransmit_Flag := 1, Wait_Flag := 1). When Wait_Flag is set, the caller SHALL feed the buffer-released input (E10) once buffer space is available for at least one more maximum-size frame, which clears Wait_Flag. A Type-BD frame is accepted whatever the buffer-available flag says, and an FDU erased in its favour is the caller's to report (the optional Aborted Indication). A caller without flow control SHALL always set the buffer-available flag; FARM-1 then never enters Wait. The engine SHALL report Wait_Flag in its CLCW and status snapshot. | 232.1 §3.3.2, §6.3.2.3, Table 6-1 E1, E2, E10 | T |
| COP-034 | The FARM-B Counter SHALL increment modulo 4 for every accepted Type-B frame. | 232.0 §4.2.1.9 | V |
| COP-035 | The CLCW built from the state SHALL reflect the state after the most recent input. The CLCW SHALL carry COP in Effect = `01`, the configured VCID and Status Field, and the current flags. | 232.0 §4.2.1; 232.1 E11 | V |
| COP-036 | The Unlock command SHALL reset only FARM-1. The engine SHALL return an unlocked notification action so that higher procedures can purge their buffers. | 232.1 §6.3.2.2 note | T |
| COP-037 | The frame input of FARM-1 SHALL carry the frame's Virtual Channel Identifier. FARM-1 serves one Virtual Channel, the one of its configuration (COP-035), and SHALL refuse a frame of another VCID with `UnknownChannel` (field `vc_id`), as a routing error that is no event of Table 6-1: the state is unchanged, no action is produced, and the FARM-B Counter is not incremented (API-058). The Lower Procedures demultiplex frames to the FARM-1 of their VC; the engine does not rely on it. | 232.1 §3.3.1, §6.1.1 | T |

FOP-1 start-up values are OI-59, the effect of a purge on NN(R) is OI-60, and the two Accepts of E21 and E45 are OI-61.

## 4. Interaction and closed-loop testing

| ID | Requirement | Source | Verif. |
|---|---|---|---|
| COP-040 | The test suite SHALL include closed-loop scenarios connecting a FOP-1 and a FARM-1 through a simulated link with configurable loss, duplication, reordering, delay, and CLCW sampling rate. It SHALL assert in-order, complete, duplicate-free delivery, or an Alert, in every scenario; under Timeout Type 1 a third outcome is allowed, a transfer that is suspended, because Resume starts the Timer and clears Suspend_State but does not reset the Transmission_Count, so a frame lost beyond the limit is not retransmitted and no Alert follows. | 232.1 §1 (service guarantee), §5.1.9.3, §5.2.14 c, §5.2.17 | V/F |
| COP-041 | A property test SHALL drive FOP-1 and FARM-1 with random event sequences and assert that no state outside the tables is reachable and that GEN-020 holds. | — | F |
