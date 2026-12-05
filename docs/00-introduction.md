# 00 — Introduction

## 1. Purpose

These libraries add **CCSDS space data system protocols** to two kinds of application:

- **Flight software:** bare-metal and RTOS spacecraft processors with static memory and no heap.
- **Ground systems:** mission control systems, ground-station front ends, simulators, test equipment, and analysis tools.

A single **Rust reference implementation** is the source of truth for behavior, and it is the recommended choice: it carries the strongest correctness evidence. It is exposed to C and C++ through a stable **C ABI** and the header-only `ccsds.hpp` wrapper of the engine handles (CABI-072), and later to Java, C#, Python, and Go through bindings over that ABI. Native C/C++ implementations are planned for Phase 3 of the roadmap (see [08](08-roadmap.md)).

## 2. v1 scope

v1 covers the **core packet and link standards**:

| Standard | Title | Library coverage in v1 |
|---|---|---|
| 133.0-B-2 | Space Packet Protocol | Full codec; sequence-count and idle-packet helpers |
| 133.1-B-3 | Encapsulation Packet Protocol | Full codec (all four header lengths) |
| 132.0-B-3 | TM Space Data Link Protocol | Full frame codec; sending/receiving engines; SDLS hooks |
| 232.0-B-4 | TC Space Data Link Protocol | Full frame codec; CLCW; control commands; frame delimiting and validation; MAP segmentation and blocking; SDLS hooks |
| 732.0-B-5 | AOS Space Data Link Protocol | Full frame codec incl. Frame Header Error Control, M_PDU, B_PDU, Insert Zone; Issue ≤4 compatibility; engines; SDLS hooks |
| 732.1-B-3 | Unified Space Data Link Protocol | Full frame codec incl. truncated frames and all TFDZ construction rules; engines; SDLS hooks |
| 232.1-B-2 | Communications Operation Procedure-1 | FOP-1 and FARM-1 as sans-I/O state machines, exact to the state tables |
| 301.0-B-4 | Time Code Formats | CUC, CDS, CCS, and ASCII A/B codecs with P-field handling |

### 2.1 Non-goals for v1

The following are **out of scope for v1** and are planned in the [roadmap](08-roadmap.md):

- Synchronization and channel coding (131.x, 231.0): ASM, CLTU, randomizers, RS/convolutional/LDPC/turbo coding. **v1 operates on whole Transfer Frames**, with one exception: it builds and searches CADUs (the ASM) and applies the TM randomizer (M5, OI-12). The integrator's radio or modem, or a later release, does the rest of the coding.
- SDLS cryptography (355.0/355.1) and the 352.0 algorithms: the 355.0 procedures with the 352.0 baseline algorithms are planned for v1.1 and 355.1 for later ([roadmap](08-roadmap.md) §7, OI-84, OI-85). v1 provides only the **hooks** that reserve and place the Security Header and Trailer (see [03 §7](03-api-model.md#7-security-sdls-applied-by-the-caller)).
- CFDP, DTN (BP/LTP), IP over CCSDS, SLE/CSTS, navigation messages, Proximity-1, COP-P.
- UTC↔TAI conversion and leap-second tables (see [time codes](standards/time-codes.md) §6).
- Concrete OS transports inside the core.
- The framework `ccsds-framework` (a crate to be created, none exists yet; transport and clock traits, stacks, run loop, reference adapters, trace and replay; [05](05-framework.md), area FW): later, after SDLS (v1.1) and TM coding (v1.2) ([roadmap](08-roadmap.md) §7). Its requirements do not count toward v1 (§5.3).

## 3. Users and use cases

| Actor | Typical use |
|---|---|
| Flight software engineer | Build TM/AOS/USLP downlink frames from Space Packets; receive TC/USLP uplink frames through FARM-1; insert CLCWs into the OCF |
| Ground software engineer | Decode downlink frames and extract packets; drive FOP-1 to send telecommands reliably; time-tag data |
| Ground-station / front-end developer | Validate frames, track frame counts, route virtual channels, strip OCFs |
| Test and simulation engineer | Generate spec-exact frames and packets, inject errors, replay recordings |
| Language-binding maintainer | Wrap the C ABI idiomatically while preserving behavior verified by the vectors |

## 4. Terminology

CCSDS terms (Transfer Frame, Virtual Channel, MAP, FHP, OCF, FECF, CLCW, …) are used as in the Blue Books; the [glossary](glossary.md) expands every acronym and cites its defining clause. Terms specific to this specification:

| Term | Meaning |
|---|---|
| **Codec** | Stateless function or type that encodes or decodes one CCSDS data unit. Bytes in, fields/bytes out. Layer 1. |
| **View** | Zero-copy, read-only decoded representation of a data unit that borrows the caller's buffer. |
| **Writer** | Encoder that writes a data unit into a caller-supplied buffer, optionally in two phases (reserve payload, then finalize). |
| **Engine** | Deterministic, stateful protocol machine with a **sans-I/O** interface. It never performs I/O, reads clocks, allocates, or spawns. Layer 2. |
| **Framework** | Optional Layer 3 that drives engines using caller-implemented transport and clock traits. Planned after v1.2, not v1. |
| **Managed parameter** | A CCSDS parameter set by management, not signalled in-band, e.g. frame length or FECF presence. Represented as validated **configuration** objects. |
| **Strict / Lenient decoding** | Strict rejects any deviation from the standard. Lenient accepts deviations in fields the standard says are reserved or ignored, and reports them as **anomalies**. |
| **Profile** | A language-specific binding of this specification (Rust, C ABI, C++, …). |
| **Instant** | Caller-supplied monotonic time: unsigned 64-bit microseconds since an arbitrary epoch. |

## 5. Requirement conventions

### 5.1 Normative language

**SHALL** / **SHALL NOT** mark mandatory requirements. **SHOULD** marks a recommendation. **MAY** marks an option. Text not in a requirement table is informative.

### 5.2 Requirement identifiers

Each requirement has a stable ID: `<AREA>-<NNN>`. IDs are never reused. A withdrawn requirement keeps its ID, and its text becomes `Withdrawn: <reason>`; spec-lint rejects any other form.

| Area | Document |
|---|---|
| GEN | [01 Architecture](01-architecture.md), [02 Design rules](02-design-rules.md) |
| API | [03 API model](03-api-model.md) |
| LNK | [04 Engines](04-engines.md) |
| FW | [05 Framework](05-framework.md) (later, §5.3) |
| VER | [06 Verification](06-verification.md) |
| TV | [07 Test vectors](07-test-vectors.md) |
| CMN | [Common link features](standards/common-link-features.md) |
| TIME | [Time codes](standards/time-codes.md) |
| SPP | [Space Packet](standards/space-packet.md) |
| EPP | [Encapsulation Packet](standards/encapsulation-packet.md) |
| TM | [TM frames](standards/tm-frame.md) |
| TC | [TC frames and CLCW](standards/tc-frame.md) |
| AOS | [AOS frames](standards/aos-frame.md) |
| USLP | [USLP frames](standards/uslp-frame.md) |
| COP | [COP-1](standards/cop1.md) |
| SYNC | [TM synchronization](standards/tm-sync.md), [TC synchronization](standards/tc-sync.md), [TM channel coding](standards/tm-coding.md) |
| RS | [Rust profile](profiles/rust.md) |
| CABI | [C ABI profile](profiles/c-abi.md) |
| CPP | [C++ profile](profiles/cpp.md) |
| APP | [Reference application](reference-application.md) |

### 5.3 Requirement tables

Requirements appear in tables with these columns:

| Column | Content |
|---|---|
| ID | Requirement identifier |
| Requirement | The SHALL statement |
| Source | CCSDS clause (e.g. `133.0 §4.1.3.5.2`) or `—` for library-design requirements |
| Verif. | **T** = unit/integration test · **V** = shared test vector · **F** = fuzzing/property test · **A** = analysis (tooling, e.g. panic-freedom link check) · **I** = inspection/review (records: [06 §8](06-verification.md#8-analysis-and-inspection-records)) · **P** = deductive proof (verified for all inputs without bounds by `cargo xtask verus`) |

Every requirement SHALL be traced to at least one verification artefact (see VER-020).

**Release scope.** A requirement belongs to v1 unless its area is deferred. The deferred areas are listed in `DEFERRED_AREAS` in `xtask/src/spec.rs`: today FW (later, [05](05-framework.md)) and CPP (Phase 3: track C, native C++, was retired from v1; [roadmap](08-roadmap.md) §2, maintainer 2026-11-05). A deferred area's requirements keep their IDs and rows; the unscoped `cargo xtask trace` (the v1 trace) leaves them out and prints how many, and no v1 milestone exit table or the v1.0 gate includes them. `cargo xtask trace --scope <id>` still measures a milestone plan that names them, such as the framework once a plan names them.

## 6. References

- CCSDS Blue Books listed in §2. They are not redistributed; fetch them into `specs/pdf/` as described in [`specs/README.md`](../specs/README.md).
- CCSDS 320.0-M (SCID assignment) and the SANA registries: Packet Version Numbers, APIDs, Encapsulation Protocol IDs, USLP Protocol IDs (UPIDs), Time Systems.
- RFC 2119 (requirement keywords). The verification documents cite further tool references.
