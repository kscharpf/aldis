# Mutation testing triage (VER-025)

Surviving mutants from `cargo mutants` (`-p ccsds-core -p ccsds-time -p ccsds-epp -p ccsds-spp -p ccsds-aos -p ccsds-tm -p ccsds-tc -p ccsds-uslp -p ccsds-cop1 -p ccsds-link -p ccsds-sync --all-features`) (cargo-mutants 27.1.0), triaged per VER-025. The nightly job `mutants` publishes the full report. Update this file when a new survivor appears.

## 2026-11-06, branch `m5/wp-9-gates-hazards` (M5 WP-9, `ccsds-sync`)

`PROPTEST_CASES=32 cargo mutants -p ccsds-sync --all-features -j 4 --timeout 90` (cargo-mutants 27.1.0, local run): 112 mutants: 93 caught, 15 unviable, 4 missed, 0 timeouts. The four survivors:

| Mutant | Verdict | Action |
|---|---|---|
| `randomizer.rs:50` `RandomizerSequence::period` replaced by 0 | Test gap | Fixed: `the_choice_is_a_period_in_bits` asserts both periods; re-run with `-F period`: 4 caught, 1 unviable |
| `randomizer.rs:99` `randomize`, `mask << 1` `\|` → `^` | Equivalent: the shift leaves bit 0 of the mask clear, so OR and XOR of it with the new bit are the same | None possible |
| `randomizer.rs:100` `randomize`, `reg >> 1` `\|` → `^` | Equivalent: the shift clears the top bit of the register and the feedback is written to that bit only, so the two operands have no bit in common as long as the register stays below 2^width (it does: the seed is below it and each step shifts right and sets only bit width−1) | None possible |
| `search.rs:193` `Phase::advance`, `window << 1` `\|` → `^` | Equivalent: the shift clears bit 0 of the window, where the new bit goes | None possible |

## 2026-11-05, Nightly run 41949461901 (M4 WP-9 exit)

The full report of the `mutants` job ([run 41949461901](https://github.com/kscharpf/metal-ccsds/actions/runs/41949461901)), the first with every `ccsds-link` mutant tested (cargo-mutants 27.1.0, `PROPTEST_CASES=32`; `ccsds-link` in 4 shards, `ccsds-time` and `ccsds-aos` in 2). It ran on branch `ci/mutants-shards` at d3372d2f, which differed from `main` 87c74c02 only in `.github/workflows/nightly.yml` and `xtask/`: the mutated crates are those of `main` at that commit. The line numbers of the report are those of that tree; `ccsds-link/src` has since gained comment-only changes (M4 WP-9), so the `path:line` below are the lines of this branch, and the mutants are identified by their operator and function. This closes the pending note of the [WP-8 entry](#2026-11-04-branch-m4wp-8-gates-m4-wp-8-ccsds-link) (its 737 timeouts were load; the complete run has 10).

| Crate | Total | Caught | Missed | Unviable | Timeouts | Status |
|---|---|---|---|---|---|---|
| `ccsds-core` | 638 | 345 | 8 | 285 | 0 | 6 equivalent as triaged M0 and 2026-10-31 (`bits.rs`, `oid.rs`, `Actions::get`); `OutRange::start` → 1 was a test gap, fixed |
| `ccsds-time` | 654 | 511 | 15 | 128 | 0 | All 15 equivalent, as in the 2026-10-27 entry |
| `ccsds-epp` | 222 | 164 | 3 | 55 | 0 | All 3 equivalent, as in the 2026-10-27 entry |
| `ccsds-spp` | 231 | 148 | 6 | 77 | 0 | 4 equivalent (`header.rs`); `ReassemblerState::resume` `<` → `<=` and `is_assembling` → `false` were test gaps, fixed |
| `ccsds-aos` | 480 | 293 | 10 | 177 | 0 | All 10 equivalent, as in the 2026-10-27 entry |
| `ccsds-tm` | 355 | 187 | 15 | 153 | 0 | All 15 equivalent, as in the 2026-10-27 entry |
| `ccsds-tc` | 406 | 220 | 11 | 175 | 0 | All 11 equivalent, as in the 2026-10-27 entry |
| `ccsds-uslp` | 589 | 337 | 11 | 241 | 0 | 10 equivalent, as in the 2026-10-27 entry; `Intake::next_in` `<` → `<=` (`stream.rs`) was a test gap, fixed |
| `ccsds-cop1` | 223 | 156 | 4 | 63 | 0 | All 4 equivalent, as in the 2026-10-31 entry (`farm1.rs` now at 540 and 541) |
| `ccsds-link` | 1 524 | 1 135 | 56 | 323 | 10 | 31 test-gap mutants fixed; the other 35 are equivalent or hangs, below |

Test gaps fixed, re-run with `cargo mutants -p <crate> --all-features -F <the sites>` (the 31 `ccsds-link` test gaps among its 66 survivors, and `ccsds-core` `engine.rs:100`, `ccsds-spp` `segment.rs:434` and `:456`, `ccsds-uslp` `stream.rs:370`: each now caught):

| Mutant | Test |
|---|---|
| `ccsds-core` `OutRange::start` → 1 | `engine.rs` unit test checks `start()` of a range that starts at 5 |
| `ccsds-spp` `ReassemblerState::resume` `<` → `<=`, `is_assembling` → `false` | `segment.rs` unit test resumes with a buffer of exactly the filled length and checks `is_assembling()` after the first segment |
| `ccsds-uslp` `Intake::next_in` `<` → `<=` | `stream.rs` unit test discards a 7-octet frame of version 0 |
| `ccsds-link` accessors `ChannelMuxConfig::fecf`, `AosChannel::fhec`, `::cycle_in_use`, `UslpVc::cop` (mux and receiver), `UslpVc::served`, `AosVc::ocf`, `TmVc::ocf`, `FrameReceiverConfig::raw_frames`, `TcSegmenterParams::segment_header`, `::fecf` → a constant | `channel_mux_engine.rs`, `frame_receiver.rs`, `map_segmenter_engine.rs`: each accessor is checked on the value the other tests did not use |
| `ccsds-link` frame-length bounds: `mux.rs` `check_capacity`, `opportunity`; `Aos::fits`, `Uslp::fits` (`receiver/*.rs`); `generator.rs` `checked`, `check_capacity`; `extractor.rs` `data_field`; `reassembler.rs` `apply` (two); `MapEntry::with_segmentation` | One test per bound accepts the exact limit: `a_frame_of_the_capacity_is_accepted`, `a_frame_too_short_for_its_parts_is_refused_by_the_configuration`, the exact output area of an opportunity, a generator of exactly `zone + Q`, a first segment and a continuation of exactly the maximum, a SDU of 65 535 |
| `ccsds-link` `Uslp::check_pointer` → `Ok(1)`; `receive` `count_len > 0` → `>=` | `the_protocols_without_cop_have_no_vcf_count_to_take` (the pointer 0); `a_uslp_frame_without_a_count_leaves_the_expected_count_alone` |
| `ccsds-link` `tm_impl` `write_header` `<<` → `>>` (SCID), `uslp_impl` `write_header` `<<` → `>>` (Source-or-Destination) | `a_tm_frame_carries_all_ten_bits_of_the_scid`, `a_uslp_frame_names_the_destination_when_the_channel_is_one` |
| `ccsds-link` `FrameContext::put_bits` delete the arms for 5 and 6 valid bits | `the_valid_bits_of_a_bpdu_are_delivered_and_the_idle_bits_dropped` checks the idle bits of the last octet are zero for every count |
| `ccsds-link` `PacketExtractor::place` guard `fill == 0` → `false` | `no_packet_starts_in_a_field_that_follows_a_packet_boundary` |
| `ccsds-link` `MapSegmenter::next_deadline`, `deadline_of` → `Some(Default::default())`, `step` (Timeout) `>=` → `<` | `uslp_trip` in `map_roundtrip.rs` counted its steps after the `Timeout` that `continue`s, so a deadline that never cleared looped without end (a timeout); the count is now at the top of the loop and the round trip fails with `no end` |

The mutants that remain, `ccsds-link`:

| Mutant | Verdict | Action |
|---|---|---|
| `cltu.rs:413` `add_frame` `frames < max_frames` → `<=` | Equivalent: as in the WP-8 entry, an open unit with `max_frames` frames is closed when its last frame is added | None possible |
| `common.rs:75` `Occupancy::set` `>` → `>=` | Equivalent: the branch assigns the value it compares equal to (WP-8 entry) | None possible |
| `extractor.rs:603` `run` `self.head.total > 0` → `<`, `==`, `>=` | Equivalent: `want` is only how many octets one pass takes. With `total` 0 (`> 0` false) it is 1 either way (`0.saturating_sub(fill).max(1)`); with `total` > 0 the packet needs `total - fill` more octets, and taking one at a time reaches `fill >= total` (`look`, line 669) at the same octet, so the same packets, errors, and `Run` result come out, only slower | None possible |
| `mux.rs` `write_header` `\|` → `^`, 17: TM 1508, 1509 (two), 1513 (three); AOS 1705, 1706, 1711 (two); USLP 1925 to 1928 and 1933 to 1935 | Equivalent: each joins fields masked or bounded to disjoint bits (TM: SCID, VCID, OCF Flag, flags, Segment Length Identifier, pointer; AOS: version `<< 6` and `scid8 >> 2`, `spare << 4` and the cycle `& 0x0F`; USLP: TFVN `<< 28`, SCID `<< 12`, `<< 11`, VCID `<< 5`, MAP `<< 1`, and the flags `<< 7`, `<< 6`, `<< 3`, `& 0b111`), so OR and XOR agree | None possible |
| `policy.rs:104` `Selector::select` `p > b` → `>=` | Equivalent: it matters only for two offered VCs of equal priority, which `ChannelMuxConfig::checked` refuses under fixed priority (`mux.rs:573` to `:579`, `vc_priority`), and `select` is called only by the mux (`mux.rs:1165`) | None possible |
| `reassembler.rs:652` `check` guard `map.service == Service::OctetStream` → `true` | Equivalent: `max_sdu_len()` is `None` only for an octet stream (`reassembler.rs:224` to `:229`), so the guard is true wherever it is reached and the arm after it is unreachable | None possible |
| `receiver/uslp.rs:197` and `:219` `\|` → `^` | Equivalent: the VCID joins `(t2 & 0x07) << 3` and `t3 >> 5`, disjoint bits; the count fold joins `count << 8` and one octet, whose low eight bits are zero | None possible |
| `receiver/uslp.rs:199` `bypass` `!= 0` → `== 0` | Equivalent: `bypass` only chooses which of the two counters of a VC `count_vc` advances (`receiver.rs:682` to `:686`); inverted, the same two classes of frames count on the same two counters, and nothing else reads either (`expect_sequence` is reset only by the AOS Cycle Use Flag, `receiver.rs:708`) | None possible |
| `segmenter.rs:953` `next_fdu` `queue_len == 0` → `!=` | Equivalent: `eligible` returns `None` only when `first_sdu` does (`segmenter.rs:927` to `:939`: while sending it returns `first_sdu`, else it returns the first entry that is not an octet stream, as `first_sdu` does), so `first_sdu().is_none()` is true wherever the condition is reached, and the `Err` arm is unreachable | None possible |
| `generator.rs` `pull_from_queue`: `:717` `<` → `<=` and `&&` → `\|\|`, `:719` `>` → `==` and `>=`; `move_queue_to_zone` → `()` (`:749`) | Timeout, a hang: each leaves a pass that moves no octet (`room` 0, or the `tail > 0` branch taken with `tail` 0, or nothing moved), so `fill < zone_len && queue_len > 0` stays true for ever. The `// bound:` comment of the loop states the progress these remove | Acceptable: a sans-I/O engine that loops without progress cannot report it; the run's timeout detects it (VER-025) |
| `segmenter.rs:509` `Entry::end` → 0, → 1 | Timeout, a hang: `eligible` and `first_sdu` step with `at = e.end()` (`segmenter.rs:933` to `:938`, `:795` to `:800`), which then never moves past the first entry | Acceptable, as above |

The ten timeouts of the report are therefore three that the suite now fails by itself (the `Timeout` input mutants of the segmenter, which looped in the round-trip test, not in the engine) and seven genuine hangs of the engine, caught by the run's timeout. The 35 survivors left (28 missed, 7 timeouts) are equivalent or hangs; `ccsds-link` has no test gap open.

## 2026-11-04, branch `m4/wp-8-gates` (M4 WP-8, `ccsds-link`)

`cargo mutants -p ccsds-link --all-features -j 4` (cargo-mutants 27.1.0, local run on a loaded machine, 20 s test timeout): 1 517 mutants: 459 caught, 317 unviable, 4 missed, 737 timeouts. The timeouts were mostly the machine's load (the build took 100 s or more and the suite hit the 20 s limit), not hung engines, and their result was not triaged in WP-8: the maintainer decided (2026-11-04) that WP-8 closes with them untriaged and that they are triaged at WP-9 from the nightly `mutants` report. **Triaged in the [2026-11-05 entry](#2026-11-05-nightly-run-41949461901-m4-wp-9-exit)** from the complete nightly report: 10 timeouts and 56 missed, none of them load. The four survivors:

| Mutant | Verdict | Action |
|---|---|---|
| `access.rs:102` `with_max_sdu_len` `>` → `>=` (the 65 535 limit) | Test gap | Fixed: `generators_engine.rs` accepts 65 535 |
| `extractor.rs:429` `check_capacity` `<` → `<=` (`M` against `MIN_ASSEMBLY`) | Test gap | Fixed: `engine_housekeeping.rs` accepts `M` = 8 |
| `cltu.rs:347` `add_frame` `frames < max_frames` → `<=` | Equivalent: an open unit with `max_frames` frames is closed when its last frame is added, so no open unit holds that many | None possible |
| `common.rs:73` `Occupancy::set` `>` → `>=` | Equivalent: the branch assigns the value it compares equal to | None possible |

## 2026-10-31, branch `m3/wp-7b-gates` (M3 WP-7, `ccsds-cop1`)

`cargo mutants -p ccsds-cop1 --all-features` (cargo-mutants 27.1.0, the whole crate, local run): 243 mutants: 169 caught, 67 unviable, 7 missed, 0 timeouts. Two survivors were a test gap, fixed and re-run (`cargo mutants -p ccsds-cop1 --all-features -F encode_at -F transmission_count`: both caught): `fop1.rs` `Fop1Target::encode_at` without the match arm that adds the octets already used to `Needed` (`a_frame_a_decision_added_is_emitted_again_by_encoding_it` of `fop1::tests` now asserts the `Needed` detail), and `Fop1::transmission_count` replaced by 1 (`a_timeout_counts_the_transmission_of_the_retransmitted_frames`). The other five are equivalent:

| Mutant | Verdict | Action |
|---|---|---|
| `engine.rs:61` `Actions::get` `<` → `<=` | Equivalent: the slots from `len` on are `None` by construction (`push` fills the slot of index `len` only), so `items.get(len)` gives `None` as the `else` arm does | None possible |
| `farm1.rs:89` `longest_cell` and `fop1.rs:154` `fop1_max_actions` `>` → `>=` | Equivalent: the comparison replaces `longest` by a value equal to it | None possible |
| `farm1.rs:511` delete `kind` of the `Context` of a Type-AD frame in `Farm1::step` | Equivalent: the struct update `..idle` supplies `kind: FduKind::Ad`, the value that was deleted | None possible |
| `farm1.rs:512` delete `sequence_number` of the same `Context` | Equivalent: `..idle` supplies V(R), and the only cell of a Type-AD frame that reads the field is E1 (`DeliverFdu` in `Farm1Output::Deliver`), whose event requires N(S) = V(R) (`ad_event`) | None possible |

## 2026-10-27, Nightly run 40437244324 on main 01e380f (M2 release triage)

Full workspace mutation testing across all eight Layer 1 and Layer 2 crates (`ccsds-core`, `ccsds-time`, `ccsds-epp`, `ccsds-spp`, `ccsds-tm`, `ccsds-tc`, `ccsds-aos`, `ccsds-uslp`), run in the nightly workflow (job `mutants`, [run 40437244324](https://github.com/kscharpf/metal-ccsds/actions/runs/40437244324)). Total: 3,080 mutants tested: 2,092 caught, 76 missed, 912 unviable, 0 timeouts.

| Crate | Total | Caught | Missed | Unviable | Timeouts | Status |
|---|---|---|---|---|---|---|
| `ccsds-aos` | 428 | 291 | 10 | 127 | 0 | All 10 missed are equivalent (bitwise disjunction of non-overlapping bitfields; triaged below) |
| `ccsds-core` | 525 | 317 | 6 | 202 | 0 | All 6 missed are equivalent (CRC / bitwise non-overlapping bitfields; triaged M0) |
| `ccsds-epp` | 220 | 166 | 3 | 51 | 0 | All 3 missed are equivalent (non-overlapping bitfields; triaged M1) |
| `ccsds-spp` | 223 | 148 | 6 | 69 | 0 | All 6 missed are equivalent (non-overlapping bitfields; triaged M1) |
| `ccsds-tc` | 302 | 191 | 11 | 100 | 0 | All 11 missed are equivalent (non-overlapping bitfields; triaged M2) |
| `ccsds-time` | 649 | 512 | 15 | 122 | 0 | All 15 missed are equivalent (calendar/time bitfields and formatting; triaged M0) |
| `ccsds-tm` | 265 | 168 | 15 | 82 | 0 | All 15 missed are equivalent (non-overlapping bitfields; triaged M2) |
| `ccsds-uslp` | 468 | 299 | 10 | 159 | 0 | All 10 missed are equivalent (non-overlapping bitfields; triaged M2) |
| **Total** | **3,080** | **2,092** | **76** | **912** | **0** | **100% viable mutants caught or triaged equivalent (VER-025)** |

## 2026-10-25, branch `m2/hazard-controls` (OI-48 to OI-52, OI-54)

The branch merges the hc agents' work: `resume` of the TM, TC, AOS, and USLP two-phase writers compares the headers `begin` wrote (OI-50, `writer.rs` `start` of each crate, `matches_at` in `ccsds-aos`), the TM frame length cap (OI-51) and the Only Idle Data rule of the decoder (OI-54), the USLP rules for a VC with a truncated frame length (OI-48: `view.rs`, `writer.rs`, `delimit.rs`, `validate.rs`), the C view `kind` of a truncated frame (OI-52), and the panic handler (OI-49). It replaces the entry the OI-50 agent wrote for `m2/hc-finish`, whose 17 mutants are among these. `cargo mutants -p ccsds-tm -p ccsds-tc -p ccsds-aos -p ccsds-uslp -p ccsds-ffi --all-features --in-diff <diff of the five crates' src against 5086748>` (cargo-mutants 27.1.0, with `PROPTEST_CASES=32`): 47 mutants: 33 caught, 12 unviable, 2 missed, 0 timeouts. cargo-mutants makes no mutant of a function named `new`, so the conditions in `TmPhysicalChannelConfig::new` and `Plan::new` have none; the unit and C ABI tests of OI-51 and OI-54 cover them.

| Mutant | Verdict | Action |
|---|---|---|
| `ccsds-ffi` `lib.rs:111` and `:139` `trap` → `()` (the trapping instruction of the panic handler, and its fallback for targets without one) | Not testable by `cargo test`: `trap` is called only by the `#[panic_handler]` of a `no_std` build with the feature `panic-handler`, which no test build contains, and no panic path is reachable (VER-010). The instruction faults by design, so a test could observe it only by crashing | None possible; read in review: `udf`/`brk`/`ebreak`/`ud2` per target (OI-49, c-abi.md §1) |

## 2026-10-25, branch `m2/vector-review` (M2 WP-8, second review of the frame vectors)

`TmFrameWriter::begin_oid` rejects a VC that uses SDLS (`ccsds-tm`), and `VcTable` answers VCID 63 without an entry on a fixed-length channel (`ccsds-uslp`, `config.rs` `given_vc` and `VcLookup::vc`). The mutants of the changed lines, `cargo mutants -p ccsds-tm -p ccsds-uslp --all-features --in-diff <diff against main>` (with `PROPTEST_CASES=32`): 12 mutants: 9 caught, 3 unviable, 0 missed, 0 timeouts. No survivor to triage. The `ccsds-ffi` change (the Galois branch of `ccsds_tm_oid_writer_begin` calls `begin_oid`) is outside the crates this file lists.

After the review of #117 the check moved from `begin_oid` into `Plan::new` (`crates/ccsds-tm/src/writer.rs`), so every writer applies it. `cargo mutants -p ccsds-tm --all-features --in-diff <diff against cf5e035>`: 1 mutant, unviable (`begin_oid` replaced by `Ok(Default::default())`). cargo-mutants makes no mutant of a function named `new`, so the condition in `Plan::new` has none. Unit test `oid_frames_continue_the_sequence` covers it in both directions: `begin`, `resume`, and `encode` reject Only Idle Data on the SDLS VC 0, and `begin_oid` accepts VC 5 without SDLS. Vectors `tm-sec-enc-004`…`007` cover it too.

## 2026-10-25, branch `m2/wp7-tests` (M2 WP-7, review of #116)

`ccsds_aos::PacketPointer::classify` rejects raw values wider than the Issue 4 pointer, `to_raw` and `header_octets` return `Option`, and `writer.rs` `mpdu_header` takes the edition check from them. The mutants of the changed lines of `mpdu.rs` and `writer.rs`, `cargo mutants -p ccsds-aos --all-features --in-diff <diff against 87a48ce>` (cargo-mutants 27.1.0, with `PROPTEST_CASES=32`): 22 mutants: 21 caught, 1 unviable. None missed.

## 2026-10-24, branch `m2/rs020-check` (M2 WP-7, RS-020 check)

The check gave the M_PDU offset its own type, `PacketOffset` (`ccsds-aos`), and the USLP pointer offsets theirs, `TfdzOffset` (`ccsds-uslp`). The mutants of the changed lines, `cargo mutants --in-diff <diff against main>` (with `PROPTEST_CASES=32`): `-p ccsds-aos --all-features`, 21 mutants: 19 caught, 2 unviable; `-p ccsds-uslp --all-features`, 15 mutants: 10 caught, 5 unviable. None missed. The TM packet offset followed (`ccsds_tm::PacketOffset`, with the C ABI's `Fields::checked` in `ccsds-ffi`), against the previous commit: `-p ccsds-tm --all-features`, 12 mutants: 9 caught, 3 unviable; `-p ccsds-ffi --all-features`, 7 mutants: 5 caught, 2 unviable. None missed.

## 2026-10-23, branch `m2/uslp-codec` (M2 WP-5, modules 1–8)

`cargo mutants -p ccsds-uslp --all-features` (with `PROPTEST_CASES=32`): 450 mutants: 283 caught, 155 unviable, 12 missed, 0 timeouts. Two survivors were a test gap, fixed and re-run: `header.rs` `len_u64` replaced by 0 and by 1, which only error details use; `view.rs` `length_errors_on_a_variable_channel` now checks the `OutOfRange` detail of an over-long frame (2 mutants, 2 caught). The other ten are equivalent and are expected in every report.

| Mutant | Verdict | Action |
|---|---|---|
| `header.rs` `start_octets` `\|` → `^`, five places (TFVN `<< 28`, SCID `<< 12`, Source-or-Destination `<< 11`, VCID `<< 5`, MAP ID `<< 1`, End of Frame Primary Header Flag) | Equivalent: every field is masked to its own bits of the 32-bit word, which do not overlap | None possible |
| `header.rs` `primary_octets` `\|` → `^`, three places (the two flags `<< 7` and `<< 6`, the OCF Flag `<< 3`, the VCF Count Length `& 0b111`) | Equivalent: disjoint bits of octet 6 | None possible |
| `header.rs` `read_vcf_count` `\|` → `^` (the count shifted left by 8 and the next octet) | Equivalent: the shift leaves the low eight bits zero, so OR and XOR agree | None possible |
| `tfdf.rs` `TfdfHeader::octets` `\|` → `^` (rule `<< 5` and UPID `& 0x1F`) | Equivalent: disjoint bits | None possible |

## 2026-10-23, branch `m2/aos-codec` (M2 WP-4, modules 2–7)

`cargo mutants -p ccsds-aos --all-features` (cargo-mutants 27.1.0, with `PROPTEST_CASES=32`), the whole crate, the FHEC included: 405 mutants: 273 caught, 124 unviable, 8 missed, 0 timeouts.

| Mutant | Verdict | Action |
|---|---|---|
| `header.rs` `AosPrimaryHeader::parse` `\|` → `^`, two places (the 6 SCID bits of octet 0 `<< 2` and the 2 of octet 1; bits 42–43 `<< 8` and the 8-bit LSBs) | Equivalent: each joins fields shifted into disjoint bits, so OR and XOR agree | None possible |
| `header.rs` `AosPrimaryHeader::to_octets` `\|` → `^`, five places (octet 5: the two flags, bits 42–43 `<< 4`, and the cycle `& 0x0F`; octet 0: version `<< 6` and the SCID LSBs `>> 2`; octet 1: the SCID LSBs `<< 6` and the VCID `& 0x3F`) | Equivalent: every field is masked or bounded to its own bits, which do not overlap | None possible |
| `fhec.rs` `Gf::octet` `\|` → `^` | Equivalent, as triaged for module 1 below | None possible |

The eight survivors are equivalent and are expected in every report.

Re-run 2026-10-24 after the review of #97 gave the B_PDU count its own type, `ValidBitCount` (RS-020): `cargo mutants -p ccsds-aos --all-features --file crates/ccsds-aos/src/bpdu.rs --file crates/ccsds-aos/src/writer.rs` (with `PROPTEST_CASES=32`): 93 mutants: 57 caught, 33 unviable, 3 missed. One was a test gap, fixed and re-run on `bpdu.rs` (43 mutants: 30 caught, 11 unviable, 2 missed); the other two are equivalent.

| Mutant | Verdict | Action |
|---|---|---|
| `bpdu.rs` `From<ValidBitCount> for u16` → `1` | Test gap: `u16::from` was checked only on the count 1 | `valid_bit_counts_are_1_to_0x3ffe` checks it on `0x3FFE`; caught |
| `bpdu.rs` `TryFrom<u16> for ValidBitCount` `<` → `<=` (the bound reported for a rejected count) | Equivalent: the closure runs only for a count `new` rejects, so never for 1, the one value where `<` and `<=` differ | None possible |
| `bpdu.rs` `BitstreamPointer::classify` `index < last_bit` → `<=` | Equivalent: an index equal to the last bit has already returned `InvalidField` | None possible |

## 2026-10-23, branch `m2/tm-codec` (M2 WP-2, modules 1-6)

`cargo mutants -p ccsds-tm --all-features` (cargo-mutants 27.1.0), the whole crate: 256 mutants: 159 caught, 80 unviable, 17 missed, 0 timeouts. Two survivors were test gaps, fixed and re-run (`config.rs`, `TmMasterChannelConfig::fsh` and `::ocf`: 12 mutants, 10 caught, 2 unviable); the other 15 are equivalent and are expected in every report.

| Mutant | Verdict | Action |
|---|---|---|
| `config.rs` `TmMasterChannelConfig::fsh` → `None` | Test gap: `fsh()` was checked only on a master channel without an MC_FSH | `master_channel_rejects_what_132_forbids` checks it on one with an MC_FSH; caught |
| `config.rs` `TmMasterChannelConfig::ocf` → `true` | Test gap: `ocf()` was checked only on a master channel with an MC_OCF | The same test checks it on one without; caught |
| `header.rs` `TmPrimaryHeader::to_octets` `\|` → `^` (8 mutants), `TmPrimaryHeader::decode` `\|` → `^` (2), `FshLen::id_octet` `\|` → `^` (1) | Equivalent: each joins fields shifted into disjoint bits (version, SCID, VCID, OCF Flag; the four flags, the Segment Length Identifier, and the FHP bits; SCID and FHP halves; FSH version and length), so OR and XOR agree | None possible |
| `header.rs` `TmPrimaryHeader::to_octets` `<<` → `>>` on `VERSION`, `FshLen::id_octet` `<<` → `>>` on `FSH_VERSION` | Equivalent: both versions are `00`, and 0 shifted either way is 0 | None possible |
| `header.rs` `TryFrom<u8> for FshLen` `<` → `<=` (the bound reported for a rejected length) | Equivalent: the closure runs only for a length `new` rejects, so never for 2, the one value where `<` and `<=` differ | None possible |
| `config.rs` `VcLookup for NoSdls` `security_layout` → `Ok(Default::default())` | Equivalent: `SecurityLayout::default()` is `SecurityLayout::NONE` | None possible |

## 2026-10-23, branch `m2/tc-codec` (M2 WP-3, modules 1–7)

`cargo mutants -p ccsds-tc --all-features` (with `PROPTEST_CASES=32`): 298 mutants: 189 caught, 98 unviable, 11 missed, 0 timeouts. The first run also missed `len_u64` replaced by 0 and by 1, which only error details use; a unit test of the `OutOfRange` detail of an over-long frame (`writer.rs` `encode_checks`) now catches both.

| Mutant | Verdict | Action |
|---|---|---|
| `header.rs` `SegmentHeader::octet` `\|` → `^` (Sequence Flags `<< 6` and MAP ID `& 0x3F`) | Equivalent: the two fields occupy disjoint bits, so OR and XOR agree | None possible |
| `header.rs` `primary_octets` `\|` → `^`, four places (the two flags `<< 5` and `<< 4`; version `<< 6`, flags, and the SCID's top two bits; VCID `<< 2` and the Frame Length's top two bits) | Equivalent: every field is masked or bounded to its own bits (VCID ≤ 63), which do not overlap | None possible |
| `clcw.rs` `Clcw::to_octets` `\|` → `^`, six places (Status `<< 2` and COP in Effect; the five flags and FARM-B Counter `<< 1`) | Equivalent: disjoint bits, each field bounded by its type | None possible |

The eleven survivors are equivalent and are expected in every report.

## 2026-10-20, branch `m2/aos-fhec` (M2 WP-4, module 1)

`cargo mutants -p ccsds-aos --all-features` (the FHEC, the crate's only code): 39 mutants: 29 caught, 9 unviable, 1 missed, 0 timeouts.

| Mutant | Verdict | Action |
|---|---|---|
| `fhec.rs` `Gf::octet` `\|` → `^` (`high.0 << 4 \| low.0`) | Equivalent: a symbol is below 16 by construction, so the shifted upper symbol and the lower symbol occupy disjoint bits and OR and XOR agree | None possible |

The one survivor is equivalent and is expected in every report.

## 2026-10-21, branch `m2/wp1-ocf` (M2 WP-1, Operational Control Field)

`cargo mutants -p ccsds-core --all-features` on the changed files `ocf.rs` and `field.rs`: 32 mutants: 23 caught, 9 unviable, 0 missed, 0 timeouts. `field.rs` holds only `const` items and yields no mutant. cargo-mutants generated no mutant for the three `new` constructors (none for any function named `new`, as in `ids.rs`), so every report type is classified through `Ocf::decode`, the only reader of the flag bits: the caught mutants include `bit` → `0` or `1`, its `&` → `|` or `^` and `==` → `!=`, the deletion of each explicit match arm of `decode`, and every `to_octets` and `From<…> for [u8; 4]` → `[0; 4]` or `[1; 4]`. The unviable ones replace a value of a type without `Default` (`Ocf`, the report types, `Error`). No survivor. A first run, before the constructors went through `decode`, had 34 mutants: 25 caught, 9 unviable, 0 missed.

## 2026-10-20, branch `m2/wp0a-field-codes` (M2 WP-0a, field codes)

`cargo mutants -p ccsds-core --all-features` on the changed files `error.rs`, `field.rs`, `bits.rs`, `container.rs`, `counter.rs`, `ids.rs`, `layout.rs`, and `security.rs`: 339 mutants: 200 caught, 136 unviable, 3 missed, 0 timeouts. The 3 missed are the equivalent disjoint-bit `|` → `^` mutants of `bits.rs` `get` and `set` already listed below; no new survivor. The new `FieldId` code is covered: `PartialEq::eq` → `true`, → `false`, and `==` → `!=`, `Hash::hash` → `()`, and `FieldId::name` → `""` or `"xyzzy"` are all caught; `FieldId::catalogued` → `Default::default()` and `FieldId::code` → `1` are unviable. `field.rs` holds only `const` items and yields no mutant. The code mapping inside `catalogued` is an inline `const` block, which cargo-mutants does not mutate; `error::tests::field_codes_are_the_catalogue` checks every constant's code against its position in `field::ALL`.

## 2026-10-20, Nightly run 39442459267 on `main` 5f40e8b (M1 release triage)

The full report of the `mutants` job ([run 39442459267](https://github.com/kscharpf/metal-ccsds/actions/runs/39442459267), the M1 pre-release run) over all four crates: 1553 mutants: 1096 caught, 424 unviable, 33 missed, 0 timeouts. 28 of the missed are the equivalent mutants already listed below: the disjoint-bit `|` → `^` mutants (`ccsds-core` `bits.rs` and `oid.rs`; `ccsds-epp` `EncapsulationHeader::octets`; `ccsds-spp` `SpacePacketHeader::octets_with_version`; `ccsds-time` `ccs.rs`, `cds.rs`, `code.rs`, `cuc.rs`) and `ccsds-time` `util.rs` `out_of_bounds` `<` → `<=`. The other 5 are new, all in `ccsds-core`, whose own tests checked these items only with values the mutant also returns:

| Mutant | Verdict | Action |
|---|---|---|
| `container.rs` `FixedVec::eq` → `true` | Test gap: `fixed_vec` compared only equal vectors | `fixed_vec` checks that vectors with different contents are unequal; caught |
| `ids.rs` `SeqCount::get` → `1` | Test gap: `get` was checked only on the count 1 | `packet_identifiers` checks `get` on `SeqCount::MAX`; caught |
| `ids.rs` `From<u8> for FrameSeqNum` → `Default::default()` | Test gap: the conversion was checked only from 0 | `packet_identifiers` converts 200; caught |
| `ids.rs` `From<FrameSeqNum> for u8` → `0` | Test gap: the conversion was checked only on 0 | `packet_identifiers` converts `FrameSeqNum::MAX`; caught |
| `ids.rs` `PacketVersion::get` → `0` | Test gap: `get` was checked only on `SPACE_PACKET` (0) | `packet_identifiers` checks `ENCAPSULATION.get()` is 7; caught |

After the fixes, a re-run on `ids.rs` and `container.rs` (106 mutants: 91 caught, 15 unviable) found no survivors. With them, every surviving mutant of the four crates is equivalent.

## 2026-10-19, branch `m1/spp-part2` (M1 WP-2 part 2)

`cargo mutants -p ccsds-spp --all-features` on `segment.rs`, `secondary.rs`, and `view.rs`: 81 mutants: 46 caught, 34 unviable, 1 missed.

| Mutant | Verdict | Action |
|---|---|---|
| `secondary.rs` `TimeHeaderLayout::has_pfield` → `true` | Test gap: `has_pfield` was checked only on a layout with a P-field | `layouts_hold_only_cuc_or_cds` checks a layout without one; caught |

After the fix, a re-run on `secondary.rs` (24 mutants: 10 caught, 14 unviable) found no survivors.

## 2026-10-19, branch `m1/spp` (M1 WP-2 part 1)

`cargo mutants -p ccsds-spp --all-features`: 157 mutants: 99 caught, 52 unviable, 6 missed, 0 timeouts.

| Mutant | Verdict | Action |
|---|---|---|
| `sequence.rs` `SequenceTracker::is_empty` → `true` | Test gap: `is_empty` was checked only on an empty tracker | `tracker_paths` checks it after tracking an APID; caught |
| `writer.rs` `SpacePacketWriter::begin` `!=` → `==` (the unfinished header's Secondary Header Flag) | Test gap: the unfinished-state test checked only the version and length octets | `unfinished_writer_leaves_an_invalid_packet` checks all 6 octets; caught |
| `header.rs` `SpacePacketHeader::octets_with_version` `\|` → `^` (4): the Packet Identification and Packet Sequence Control words | Equivalent: version (bits 13–15), type (12), flag (11), and APID (0–10) are disjoint, as are the flags (14–15) and the count (0–13), so OR and XOR agree | None possible |

After the fixes, a re-run on `writer.rs` and `sequence.rs` (35 mutants: 25 caught, 10 unviable) found no survivors. The four equivalent mutants remain and are expected in every report.

## 2026-10-19, branch `m1/time-ascii` (M1 WP-1 part 2)

`cargo mutants -p ccsds-time --all-features` on `ascii.rs`, `convert.rs`, `calendar.rs`, `util.rs`: 313 mutants: 270 caught, 42 unviable, 1 missed. The one missed is the equivalent `util.rs` `out_of_bounds` `<` → `<=` already listed below; no new survivor.

## 2026-10-19, branch `fix/rs-020` (issue #22)

`cargo mutants --all-features` on the changed files: `ccsds-core` `security.rs`, `layout.rs`, `anomaly.rs` (180 mutants: 58 caught, 122 unviable, 0 missed); `ccsds-epp` `config.rs`, `header.rs`, `writer.rs` (187: 150 caught, 34 unviable, 3 missed); `ccsds-time` `pfield.rs`, `cuc.rs`, `code.rs` (215: 150 caught, 58 unviable, 7 missed). All 10 missed are the disjoint-bit `|` → `^` equivalents already listed for these files (`EncapsulationHeader::octets`; `CucFormat::pfield`, `AgencyFormat::pfield`, `Cuc::from_t`); no new survivor.

## 2026-10-19, branch `m1/time-types` (parse, don't validate)

`cargo mutants -p ccsds-time --all-features` on `calendar.rs`, `ccs.rs`, `cds.rs`, `util.rs`: 152 mutants: 118 caught, 26 unviable, 8 missed.

| Mutant | Verdict | Action |
|---|---|---|
| `util.rs` `out_of_bounds` `<` → `<=` (`if value < min`) | Equivalent: the helper is called only for out-of-range values, so `value == min` never occurs and both comparisons choose the same bound | None possible |
| `\|` → `^` (7) in `ccs.rs` and `cds.rs` | The equivalent disjoint-bit mutants already listed below | None possible |

## 2026-10-18, branch `m1/time` (M1 WP-1 part 1)

`cargo mutants -p ccsds-time --all-features`: 365 mutants: 275 caught, 74 unviable, 16 missed, 0 timeouts.

| Mutant | Verdict | Action |
|---|---|---|
| `ccs.rs` `CcsFormat::with_tail`: delete field `tail` | Test gap: the round-trip test compared two formats that both lost the tail | `formats` checks `with_tail(t).tail() == t`; caught |
| `cuc.rs` `CucFormat::with_tail` `>` → `>=` | Test gap: no test accepted the largest tail, 6 octets | `format_limits_and_accessors` accepts a 6-octet tail; caught |
| `\|` → `^` (14): P-field octet 1 of CUC, CDS, CCS, and agency codes (`*::pfield`); CUC octet 2; `ccs.rs` `to_bcd`; the big-endian folds in `Cuc::from_t` and `Cds::from_t` | Equivalent: each combines fields in disjoint bits (for example CUC octet 2 puts its three fields in bits 5–6, 2–4, and 0–1), so OR and XOR agree | None possible |

After the fixes, a re-run on `ccs.rs` and `cuc.rs` (187 mutants: 158 caught, 20 unviable) left only the 9 equivalent mutants in those files. The 14 equivalent mutants are expected in every report.

## 2026-10-18, branch `m1/epp` (M1 WP-3)

`cargo mutants -p ccsds-epp --all-features`: 199 mutants: 156 caught, 37 unviable, 6 missed, 0 timeouts.

| Mutant | Verdict | Action |
|---|---|---|
| `config.rs` `EpiSet::with`, `ExtendedEpiSet::with` `\|` → `^` | Test gap: no test added a member that was already present, which `^` would remove | `sets_hold_members` adds a member twice; caught |
| `config.rs` `EppConfig::min_data_len` → `1` | Test gap: the test configuration used a minimum of 1 | `config_is_const_constructible_and_validated` uses a minimum of 3; caught |
| `header.rs` `EncapsulationHeader::octets` `\|` → `^` (three: octet 0 version/EPI/Length of Length, octet 1 User Defined/Extension) | Equivalent: the combined fields occupy disjoint bits, so OR and XOR agree | None possible |

After the fixes, a re-run on `config.rs` found no survivors (45 mutants: 40 caught, 5 unviable). The three equivalent mutants remain and are expected in every report.

## 2026-10-17, branch `m1/core` (M1 WP-0)

`cargo mutants -p ccsds-core --all-features --file crates/ccsds-core/src/anomaly.rs --file crates/ccsds-core/src/mode.rs`

First run (`3b51e87`): 41 mutants: 19 caught, 20 unviable, 0 missed, 2 timeouts. Both timeouts were in `Iter::next` (`while self.bits != 0` → `==`, and `&=` → `|=` when clearing the lowest bit). Each one turned the loop into an infinite one, so the tests hung instead of failing.

[Review round 1](reviews/m1-core.md) finding 7 asked for the loop to be bounded by its structure. `Iter` now keeps a position that only rises over `0..CAPACITY`, so no mutant can make an iteration endless. Re-run after the fix: 53 mutants: 32 caught, 21 unviable, 0 missed, 0 timeouts.

## 2026-10-16, branch `m0/gates`

288 mutants: 198 caught, 81 unviable (do not compile), 9 missed, 0 timeouts.

| Mutant | Verdict | Action |
|---|---|---|
| `container.rs:56` `FixedQueue::is_full` → `true` | Test gap: `is_full` was only asserted on a zero-capacity queue | `fixed_queue` asserts `is_full` before and after filling; caught. `FixedQueue` and that test were deleted in #377 (2026-11-08), so the mutant no longer exists |
| `container.rs:320` `FixedVec::is_empty` → `false` | Test gap: `is_empty` was only asserted on a non-empty vector | `fixed_vec` asserts `is_empty` when new and after `clear`; caught |
| `security.rs:72` `&&` → `\|\|` in `SecurityLayout::is_none` | Test gap: no case had exactly one of header and trailer empty | `layout_limits` checks header-only and trailer-only layouts; caught |
| `bits.rs:69`, `bits.rs:90` `\|` → `^` in `get`/`set` (`(acc << 8) \| octet`) | Equivalent: the shifted accumulator's low 8 bits are zero, so OR and XOR agree | None possible |
| `bits.rs:92` `\|` → `^` in `set` (`(acc & !field_mask) \| (value << shift)`) | Equivalent: the field bits are cleared first, so OR and XOR agree | None possible |
| `oid.rs:29` `\|` → `^` in `next_bit` (`(r << 1) \| new`) | Equivalent: bit 0 of `r << 1` is zero | None possible |
| `oid.rs:35`, `oid.rs:85` `\|` → `^` in `next_octet` (`(octet << 1) \| bit`) | Equivalent: bit 0 of `octet << 1` is zero | None possible |

After the fixes, a re-run on `container.rs` and `security.rs` found no survivors (89 mutants: 71 caught, 18 unviable). The six equivalent mutants remain and are expected in every report.

These test gaps survived 100 % line, region, and branch coverage: the code was executed, but the result was never checked in the distinguishing state.

## 2026-10-29, branch `m3/c-abi-one-shot` (OI-57 convention 1)

The C two-phase writers and the Rust `resume` of `ccsds-tm`, `ccsds-tc`, `ccsds-aos`, and `ccsds-uslp` are deleted, with `matches_at` of `ccsds-aos` and the `write` flag of each `start`; the entries above that triage mutants of that code (the OI-50 comparison in `start`, `matches_at`, the `ccsds_*_writer_finish` and `ccsds_tm_oid_writer_begin` lines) no longer name code that exists. The added code is `encode_oid`, `encode_oid_galois`, and `oid_frame` of `ccsds-tm` and `ccsds-aos`, with `ccsds_tm_encode_oid` and `ccsds_aos_encode_oid` of `ccsds-ffi`. No mutant of the added code is waived: its unit tests (`encode_oid_matches_the_two_phase_frame`, `encode_oid_rejects_without_writing`) and the C ABI tests cover its checks, and any survivor is triaged by the merge run of `cargo xtask verify`.
