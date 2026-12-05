# metal-ccsds: Specification

**Status:** pre-release (0.x); milestones M0–M6 are released ([roadmap](08-roadmap.md)) · **Scope:** v1 (core packets and links) · **Applies to:** the Rust reference implementation, the C ABI over it, and the header-only C++ wrapper `ccsds.hpp`; native C and C++ implementations are deferred to Phase 3

This directory holds the specification for a family of libraries that add CCSDS protocol support to spacecraft flight software and ground systems. The specification is **language-neutral**. Language-specific *profiles* define how each implementation exposes it. A shared **conformance test-vector suite** keeps every implementation behaving the same. For what the project is and how to use it, read the [root README](../README.md) first.

## Reading order

| # | Document | What it defines |
|---|---|---|
| 00 | [Introduction](00-introduction.md) | Purpose, v1 scope, non-goals, terminology, requirement conventions |
| — | [Glossary](glossary.md) | Acronyms and abbreviations (OCF, CLCW, FHP, …) with their Blue Book clauses, metal-ccsds terms (tracks, WPs, provenance, verification run, …), and the Blue Book document numbers. Keep it open while reading the rest |
| 01 | [Architecture](01-architecture.md) | Layers (codecs → engines; the framework layer is outside v1), crate map, dependency rules, data flows |
| 02 | [Design rules](02-design-rules.md) | `no_std`/no-heap, panic freedom, bounded resources, error model, bit conventions |
| — | [Hardware assumptions](hardware-assumptions.md) | What metal-ccsds assumes of the platform: memory protected against single-event upsets (GEN-015), and what an upset in unprotected memory does |
| 03 | [API model](03-api-model.md) | Language-neutral concepts: views, writers, configs, sans-I/O engine step contract, SDLS applied by the caller, error catalogue |
| 04 | [Engines](04-engines.md) | Stateful protocol behavior: packet multiplexing and extraction, channel multiplexing, segmentation |
| 05 | [Framework](05-framework.md) | Outside v1 (release: later; no crate yet): optional layer of transport/clock traits, run loop, reference adapters |
| 06 | [Verification](06-verification.md) | Mission-grade assurance: lints, panic-freedom, fuzzing, coverage, traceability |
| 07 | [Test vectors](07-test-vectors.md) | Shared, language-neutral conformance vector format |
| 08 | [Roadmap](08-roadmap.md) | The tracks (R, Rust reference; A, reference application; C, native C++, retired from v1 and deferred to Phase 3): milestones, entry gates, releases, rules for parallel work; later standards; language rollout; which CCSDS documents and sections each milestone covers (§9) |
| 09 | [Open issues](09-open-issues.md) | Decisions and verifications still pending |

### Verification records

[`verification/analysis-records.md`](verification/analysis-records.md): how requirements verified by a person's judgement (inspection, or analysis no check runs) are recorded, one file per record in [`verification/records/`](verification/records/), read by `cargo xtask trace`.

[`verification/hazards.md`](verification/hazards.md) and [`verification/assurance-case.md`](verification/assurance-case.md): the hazard and failure-mode analysis, one file per frame codec in [`verification/hazards/`](verification/hazards/), and the assurance case that argues from the library's top claims to its evidence (VER-065, VER-066); [`verification/assurance-evidence.md`](verification/assurance-evidence.md) specifies how `cargo xtask assurance` checks their references.

[`verification/formal-verification.md`](verification/formal-verification.md): what the compiler proves by types, the link check, and the gating Verus deductive proofs (OI-42): what each proves, the trusted base, and the gaps.

### Process ([`process/`](process/))

| Document | What it defines |
|---|---|
| [Decision rights](process/decision-rights.md) | Who decides what: the maintainer, the coordinating session, or the agent of a work package, per category (spec readings, scope, plans, API and ABI, vectors, reviews, process, dependencies, releases, merges, housekeeping, approvals); how to ask the maintainer, and what continues meanwhile (VER-062) |
| [Coordinator](process/coordinator.md) | The coordinator's standing rules: planning, dispatch, review, verification, after a merge, reporting, changing the process, and several coordinators at once (agent definitions live in `.claude/agents/`) |
| [Independent review](process/review.md) | Protocol for independent PR review: verification evidence over re-running checks, suppression verification, unautomated review focus, and citation of code file:line |

### Reference ([`reference/`](reference/))

[`reference/header-layouts.md`](reference/header-layouts.md): the bit layout of each frame and packet header (Space Packet, Encapsulation Packet, TM, TC, AOS and USLP frames, the secondary header identification fields, the CLCW, and the first P-field octet of the binary time codes), with the field, bits, width, field code, and clause of each field. It is generated by `cargo xtask layouts --write` from the encoders and decoders of the codec crates, not from a second table, and checked current by `cargo xtask ci` (VER-072).

### Reference application

[`reference-application.md`](reference-application.md): the scenario of the end-to-end flight↔ground application in `refapp/` (track A, area APP): roles, APIDs, link plan, time, link model and faults, golden-trace format, node interface, and implementation rules.

### Milestone plans ([`milestones/`](milestones/))

[Work-package checklists](milestones/checklists.md): the definition of done for recurring work (codec modules, crates, vector files, fuzz targets, C ABI functions, spec-readings PRs, milestone exits), and which items `cargo xtask consistency` checks.

| Document | Milestone |
|---|---|
| [M0 Foundations](milestones/m0-foundations.md) | Repository, CI, verification tooling, `ccsds-core` (complete, `v0.1.0-m0`) |
| [M1 Packets and time](milestones/m1-packets-time.md) | `ccsds-time`, `ccsds-spp`, `ccsds-epp` (complete, `v0.2.0-m1`) |
| [M2 Frame codecs](milestones/m2-frame-codecs.md) | C ABI for the M1 codecs, field codes, shared property-test strategies; `ccsds-tm`, `ccsds-tc`, `ccsds-aos`, `ccsds-uslp` (complete, `v0.3.0-m2`) |
| [M3 COP-1](milestones/m3-cop1.md) | `ccsds-cop1`: FOP-1 and FARM-1, with their C ABI handles (complete, `v0.4.0-m3`) |
| [M4 Link engines](milestones/m4-link-engines.md) | `ccsds-link`: generators, multiplexer, receiver, extractor, segmentation, CLTU packer (complete, `v0.5.0-m4`) |
| [M5 C ABI completion](milestones/m5-c-abi-completion.md) | `ccsds-sync` (ASM, CADU, randomizer), C test harness, ABI versioning, `ccsds.hpp` (complete, `v0.6.0-m5`) |
| [M6 Crate architecture simplification](milestones/m6-architecture.md) | One checking pipeline, one frame-format trait per codec, a generic C ABI over the engines (complete, `v0.7.0-m6`) |
| [C0 Foundations (native C++)](milestones/c0-foundations.md) | Native C++ track foundations (retired; deferred to Phase 3) |
| [A0 Scenario](milestones/a0-scenario.md) | Reference application: scenario specification (area APP) and `refapp/` skeleton (exited) |
| [A1 Packets](milestones/a1-packets.md) | Reference application: housekeeping Space Packets and the first golden trace (exited) |
| [A2 Frames](milestones/a2-frames.md) | Reference application: TM and TC frames through the `ccsds-link` engines (exited) |
| [A3 COP-1](milestones/a3-cop1.md) | Reference application: FOP-1, FARM-1 and the CLCW over a lossy link (exited) |
| [A4 Variants](milestones/a4-variants.md) | Reference application: the AOS and USLP variants on the same engines, with COP-1 over USLP (exited; interim release `v0.8.0-a4`) |
| [AINT Interoperability](milestones/aint-interoperability.md) | The Rust flight node against an independent ground system run as a black box (complete; no release) |
| [ACFS cFS flight side](milestones/acfs-flight-side.md) | Reference application: a cFS flight side over the C ABI, reproducing the golden traces in three phases (plan approved; decisions D1–D19 accepted) |

A5 (C and C++ flight side) and A6 (bare-metal target) have no plan yet; the roadmap ([§3](08-roadmap.md)) lists them. Track-A milestones cut no release, except the interim `v0.8.0-a4` after A4 ([roadmap §5](08-roadmap.md#5-releases)); the tags `v0.N.0-mN` mark the track-R milestones.

### Per-standard specifications ([`standards/`](standards/))

| Document | CCSDS source |
|---|---|
| [Common link features](standards/common-link-features.md) | FECF CRC-16, OCF, OID idle pattern, frame counts, SDLS field placement (shared by 132.0 / 232.0 / 732.0 / 732.1) |
| [Time codes](standards/time-codes.md) | 301.0-B-4 |
| [Space Packet](standards/space-packet.md) | 133.0-B-2 |
| [Encapsulation Packet](standards/encapsulation-packet.md) | 133.1-B-3 |
| [TM frames](standards/tm-frame.md) | 132.0-B-3 |
| [TC frames and CLCW](standards/tc-frame.md) | 232.0-B-4 (+Cor. 1) |
| [AOS frames](standards/aos-frame.md) | 732.0-B-5 |
| [USLP frames](standards/uslp-frame.md) | 732.1-B-3 |
| [COP-1](standards/cop1.md) | 232.1-B-2 (+Cor. 1) |
| [TM synchronization](standards/tm-sync.md) | 131.0-B-6 §9 (ASM, CADU) and §10 (pseudo-randomizer) |
| [TM channel coding](standards/tm-coding.md) | 131.0-B-6 §4.3 (convolutional rate 1/2, K=7) and §5 (Reed-Solomon (255,223)/(255,239) with interleaving) |
| [TC synchronization](standards/tc-sync.md) | 231.0-B-4 §3 (BCH(63,56)), §5 (CLTU), and §6 (TC pseudo-randomizer) |

### Profiles ([`profiles/`](profiles/))

| Document | Defines |
|---|---|
| [Rust profile](profiles/rust.md) | Crate names, API shapes, feature flags, MSRV, lint configuration |
| [Rust lint rationale](profiles/rust-lints.md) | Why each restriction and nursery lint is denied, deferred, or not adopted (for human readers) |
| [C ABI profile](profiles/c-abi.md) | C linkage, naming, memory model (caller-owned storage), status codes, header generation, C++ wrapper guidance, rules for native C/C++ ports |
| [C++ profile](profiles/cpp.md) | Outside v1 (withdrawn; Phase 3): the native C++ implementation's language subset, API shapes, build, lint configuration, and differential testing. The Rust-backed C++ wrapper is in the C ABI profile |

## Source material

- Standards: the CCSDS Blue Books. They are © CCSDS and are **not included in this repository**. [`specs/README.md`](../specs/README.md) explains how to download them into the git-ignored `specs/pdf/` (`specs/fetch.sh`), with checksums in [`specs/manifest.tsv`](../specs/manifest.tsv).
- Every requirement in this specification cites the CCSDS clause it implements. Where the Blue Book and this document disagree, **the Blue Book governs** and the discrepancy is a defect in this document.
