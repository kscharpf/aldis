# Work-package checklists

A definition of done for the kinds of work that recur in every milestone. Each item names the requirement or check that enforces it. Items marked **(consistency)** are checked by `cargo xtask consistency`, part of `cargo xtask ci`; items marked **(ci)** by another command of `cargo xtask ci`; the rest by `cargo xtask verify` where a check is named, and otherwise by review. A milestone plan may add items for its own work packages; it does not repeat these.

Every pull request also: changes one track's directories ([roadmap](../08-roadmap.md) §6 rule 2); is titled as a conventional commit, `type(scope)!: description`, which is its changelog entry, and never edits `CHANGELOG.md` (GEN-080; `cargo xtask changelog` generates it at release); updates the requirement table in the same change when behaviour changes, with new IDs taking the next free number (`cargo xtask spec-lint`, **(ci)**); names its work package in the branch or title scope and leaves the State and PRs columns of the plan's work-package table to `cargo xtask status-table` (§6 rule 1); asks the maintainer only what the [decision rights](../process/decision-rights.md) give the maintainer (VER-062); and is merged by the maintainer on a published, passing record of `cargo xtask verify` (VER-058).

## Adding a codec module to an existing crate

- [ ] Wire behaviour taken from the Blue Book clause cited, never from memory; open questions recorded as OIs ([09](../09-open-issues.md)), not settled in code; those the Blue Book does not settle go to the maintainer ([decision rights](../process/decision-rights.md) §2.1, §3).
- [ ] Public items cite their clause and requirement IDs (RS-015, `missing_docs`); range-restricted fields are their own types with checked constructors (RS-020; `cargo xtask rs020` flags a bare integer in a public field or enum payload, which needs a type or a reasoned exemption).
- [ ] No panic, heap, I/O, or `unsafe` (GEN-010, GEN-020, GEN-030, GEN-070): Clippy with the workspace lint set (VER-001, verify check `clippy`).
- [ ] Unit tests with `// req: <ID>` on every test (VER-020; `cargo xtask trace`, **(ci)**); test modules marked `#[cfg_attr(coverage_nightly, coverage(off))]`.
- [ ] Fields the module's errors name are rows of the field catalogue ([03 §9.1](../03-api-model.md#91-field-codes)), regenerated with `cargo xtask fields --write` (API-082; `cargo xtask fields`, **(ci)**). A new error kind is a row of the error catalogue ([03 §9](../03-api-model.md#9-error-catalogue)), added with its `ErrorKind` variant and followed by `cargo xtask status --write` for the C ABI status code (CABI-020; `cargo xtask status`, **(ci)**).
- [ ] Anomaly flags listed with their bit indices in the standard document (API-033, review).
- [ ] Vectors where the Verif. column says V (see below), a property-based round trip drawn from the shared strategies of `ccsds-testkit` (VER-023, VER-054), and the fuzz target the plan names (below).
- [ ] 100 % regions, functions, lines, and branches (VER-024, verify check `coverage`).
- [ ] The exerciser calls every new public function with `black_box` inputs (VER-010, verify checks `exerciser-<target>`).
- [ ] The crate's `README.md` status, and the plan's WP row.

## Adding or activating a crate

A crate *has code* once its `src/` declares a function. In the change that gives it code:

- [ ] Layer assigned in `LAYERS` of `xtask/src/layers.rs` and in [01-architecture.md](../01-architecture.md) §2; dependencies only on lower layers (GEN-001…004, `cargo xtask layers`, **(ci)**).
- [ ] The crate has no `alloc` or `std` feature and no `extern crate alloc`/`std` outside `#[cfg(test)]`. The coverage gate (VER-024) and the `features` check take every Layer 0–2 crate with code and need no edit.
- [ ] In the `-p` list of the nightly `mutants` job, `.github/workflows/nightly.yml` (VER-025) **(consistency)**; survivors triaged in [mutants-triage.md](../verification/mutants-triage.md) before the release.
- [ ] An exerciser dependency in `exerciser/Cargo.toml`, a module calling its API, and a vector group in `exerciser/build.rs` and `Group` (`exerciser/src/vectors.rs`) (VER-010) **(consistency)** for the dependency and the group.
- [ ] A `README.md` in the crate, linked from the root `README.md` **(consistency)**, and the crate named in the root `README.md` status.
- [ ] A facade feature in `crates/metal-ccsds/Cargo.toml` that enables it and the feature in `full` **(consistency)**; the facade docs list it (RS-015).
- [ ] Fuzz crate dependency in `fuzz/Cargo.toml` when it gets a target (below).
- [ ] The records of VER-010 and VER-025 in [`docs/verification/records/`](../verification/records/) name the crate, and the crate lists of the `coverage` and `features` checks include it.

## Adding an engine to a new or an existing crate

An engine is a stateful type `X` of `ccsds-cop1` or `ccsds-link` with its own configuration type `XConfig` (the COP-1 `Fop1` and `Farm1`, the link-layer engines of M4); `cargo xtask consistency` finds engines by that pairing. An engine usually has const-generic capacities (`Fop1`); `Farm1` has none.

- [ ] The engine is built at the `capacities.toml` sizes of `crates/ccsds-ffi` in its first PR, so that `stack` measures its entry points at the sizes a C integrator gets (VER-011; `Fop1::step` needed 41,656 bytes at 16x1024 against the 4,096-byte `rust` budget, which only building it at those sizes showed, #202). A section of `capacities.toml` for the engine, or an exemption with its reason in `ENGINES` of `xtask/src/consistency.rs`, for every engine (`cargo xtask consistency`, **(ci)**); that it is built at those sizes is review.

## Adding a vector file

- [ ] Format of [07](../07-test-vectors.md): every case lists its requirements and operation (TV-001, TV-003); encode outputs as exact hex and every field the view exposes (TV-002); error expectations with the field code where the error names a field (M2 plan D3) (`cargo xtask vectors validate`, **(ci)**).
- [ ] Provenance and a `provenance_note` (TV-020); a hand-derived file's independent model, when it is a program, committed under [`test-vectors/models/`](../../test-vectors/models/README.md) and named in the note, with `--check` (TV-023; `cargo xtask vectors validate` runs it, **(ci)**).
- [ ] Blue Book examples first where they exist; a worked derivation in `docs/verification/derivations/` for at least one case of a hand-derived file; a second review of hand-derived vectors before the release (M1 §5, M2 WP-6).
- [ ] A row in [`test-vectors/README.md`](../../test-vectors/README.md) **(consistency)**.
- [ ] Run by a host test in `crates/<crate>/tests/` through the `ccsds-testkit` exact-match runner and a handler (VER-021, TV-012) **(consistency)** for a test naming the file.
- [ ] Embedded and run by the exerciser when its crate is exercised (VER-010, M1 D6) **(consistency)**.
- [ ] For a codec that has C ABI functions, run through the C ABI by the `ccsds-ffi` vector runner, `crates/ccsds-ffi/tests/vectors.rs` (M2 plan D4) **(consistency)**: every file of `test-vectors/<area>/` for which `crates/ccsds-ffi/src/<area>.rs` exists, and every file of a directory the runner names at least one file of; in `test-vectors/core/`, whose crate has a C ABI for some modules only (M2 plan D14), the files of those modules (`FFI_FILES`).
- [ ] Each case in the file whose name describes it; a case not yet released that does not fit moves to one that does, without asking ([decision rights](../process/decision-rights.md) §2.5).
- [ ] Never edit a released case: add a new case and mark the old one `superseded` (TV-021, `cargo xtask vectors validate`).

## Adding a fuzz target

- [ ] A `[[bin]]` in `fuzz/Cargo.toml` and the target in `fuzz/fuzz_targets/`, asserting no panic, `decode(encode(x)) == x` for accepted inputs, and no state change on rejected inputs (VER-022, GEN-042); against an independent model where one exists. Every file of `fuzz/fuzz_targets/` is the `path` of a `[[bin]]`, and every `[[bin]]` path exists **(consistency)**.
- [ ] The target in the nightly `fuzz` matrix of `.github/workflows/nightly.yml` **(consistency)**.
- [ ] The fuzz crate still builds on stable: `cargo clippy --manifest-path fuzz/Cargo.toml --all-targets` (RS-002).
- [ ] The target named in [`records/VER-022.md`](../verification/records/VER-022.md).
- [ ] At least one CPU-hour per target before the release (VER-022; `nightly.yml` with `fuzz-seconds`).

## Adding C ABI functions

- [ ] Functions in the codec's own module of `crates/ccsds-ffi` (M2 plan §3), named `ccsds_<std>_…` ([C ABI profile](../profiles/c-abi.md)), in the shape of M2 plan D4 and D14 (a convention they do not fix, such as status codes or struct layout, is the maintainer's: [decision rights](../process/decision-rights.md) §2.4); every pointer and length checked (CABI-022); every `unsafe` block with a `// SAFETY:` comment (GEN-070).
- [ ] The generated header `include/ccsds/ccsds.h` regenerated with `cargo xtask header --write`, never merged by hand (CABI-002; verify check `header`).
- [ ] Capacities of stateful helpers in `crates/ccsds-ffi/capacities.toml` (CABI-030); the header is the only report of them. An engine is built at those sizes in its first PR ("Adding an engine", above).
- [ ] A change to a struct or a signature the header publishes bumps `CCSDS_ABI_VERSION_MINOR` (major once it is above 0; CABI-060), because no call can detect a header and a library of different versions; a C integrator compares `ccsds_abi_version()` with `CCSDS_ABI_VERSION` at start-up (ASM-13).
- [ ] The functions called by the exerciser's `ccsds-ffi` group, `exerciser/src/ffi.rs` (M2 plan D16, VER-010; the dependency, the `ffi` group run by `exerciser/src/exercise.rs`, and `REPORTED` in `xtask/src/coverage.rs` **(consistency)**) and compared with the Rust decoders by the `ffi_decode` fuzz target (M2 WP-7).
- [ ] Every vector file of the codec run through the C ABI by the `ccsds-ffi` vector runner (D4); the area follows from the module `crates/ccsds-ffi/src/<area>.rs`; for an `ccsds-core` module, add its file to `FFI_FILES` in `xtask/src/consistency.rs` **(consistency)**.
- [ ] The C++ owner told when the header changes (roadmap §6 rule 4).

## A spec-readings pull request before a codec

Before a codec's work package starts, one pull request settles the Blue Book questions it raises (as `m2/frame-spec`, PR #61, did for the frame codecs):

- [ ] Each reading cites the clause it rests on; no text copied from the Blue Book (AGENTS.md).
- [ ] Requirement tables and the standard document changed in the same pull request; new requirements take the next free ID (`cargo xtask spec-lint`, **(ci)**); new requirements in scope added to the plan's exit table, so that `cargo xtask trace --scope <id>` measures them.
- [ ] OIs answered, updated, or opened in [09](../09-open-issues.md), and what is left to the maintainer named: the readings the Blue Book does not settle ([decision rights](../process/decision-rights.md) §2.1), each asked as one question with a recommended option (§3), and each answer recorded in the pull request that settles it.
- [ ] Anomaly lists and error kinds settled before the codec ships them (API-032, API-033).
- [ ] No code: the codec follows in its own pull request.

## Milestone exit

- [ ] Every exit criterion of the plan's §4 met on `main`, with the evidence in a results column; `cargo xtask trace --scope <id> --strict` passes and replaces the non-strict run in `cargo xtask ci`, `ci.yml`, and the verify check `spec` (VER-020).
- [ ] Coverage at 100 % for the gated crates (VER-024); mutants triaged (VER-025); every fuzz target run one CPU-hour (VER-022); stack sizes published and within their budgets (VER-011, verify check `stack`); the exerciser run on all bare-metal targets (VER-010).
- [ ] Cross-checks run, or the search recorded in [cross-checks.md](../verification/cross-checks.md) (VER-040); the second review of the hand-derived vectors recorded in `docs/verification/reviews/`.
- [ ] Crate docs cite clauses and requirement IDs (RS-015, reviewed); facade features documented.
- [ ] **The process metrics for the milestone reviewed** (`cargo xtask metrics --since <the milestone's start>`, or the pinned issue "Process metrics", [06 §9](../06-verification.md#9-process-metrics)), and the top friction item, such as the file that conflicts most or the check group that costs most, opened as a follow-up issue (VER-063, review); the maintainer reviews that issue at the exit. Note for the M2 exit review: `cargo xtask verify` compiles `fuzz/` via `clippy` but does not execute fuzz corpora or a smoke run when codec/FFI behaviour changes, allowing stale assertions in `fuzz/fuzz_targets/` to pass the merge gate and surface only in the nightly run (#124); addressed in #135 via verify check `fuzz-smoke`.
- [ ] The milestone's small follow-up issues are fixed in one sweep pull request per track whose directories they touch ([roadmap §6](../08-roadmap.md#6-working-in-parallel)), and every other follow-up issue from the milestone's reviews is closed with a reason or deferred to a named target before the exit ([#490](https://github.com/kscharpf/metal-ccsds/issues/490) D-e; maintainer, 2026-11-21).
- [ ] Every earlier release of `CHANGELOG.md` has its `v<version>` tag, or `changelog release` refuses (`git fetch --tags origin`; the tags are the maintainer's).
- [ ] Open issues updated; the roadmap row, the root `README.md` status, and the plan's status updated; `cargo xtask status-table --write` run in the exit pull request, so that no work-package row of a plan called complete or exited reads `planned`, `in review`, or `in progress`, except the exit row, which may read `in progress` while its pull request is open; list the PRs of a row that no title maps to (`WP-0 Plan`) in its PRs cell by hand first. The exemption ends when the next plan of the track is on disk (`a2-` for `a1-`), so the next milestone's plan pull request runs `status-table --write` for the previous plan **(consistency)**.
- [ ] For a track-R milestone: `cargo xtask changelog release <version> <date>`, run by the coordinator at the tag, before it is cut and never skipped: v0.5.0-m4 and v0.6.0-m5 went without it (#294) (generated from the PR titles; check `cargo xtask changelog` for titles it reports as malformed), `cargo xtask status-table --write`, the workspace version (next item), and the release tag, which the maintainer cuts ([decision rights](../process/decision-rights.md) §2.9, logged as `release`); vectors are immutable from then on (TV-021). Track C and A milestones cut no release (roadmap §5).
- [ ] For a track-R milestone, in the release pull request next to `changelog release`: set `version` in the root `Cargo.toml` to the release version without the `-m<N>` suffix (0.6.0 for v0.6.0-m5); refresh every committed lockfile (`git ls-files '*Cargo.lock'`, `cargo update -w --offline` in each workspace); run `cargo xtask fix`. `changelog release` writes only `CHANGELOG.md`; v0.5.0-m4 and v0.6.0-m5 shipped with the version still at 0.4.0.
