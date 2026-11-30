# Hazards: Space Data Link Security (`aldis-sdls`)

Failure modes of `aldis-sdls` (Security Header/Trailer codecs, normative AAD bit-masking for TM/TC/AOS/USLP, `ApplySecurity` and `ProcessSecurity` with anti-replay window, Clear Mode SAs, and pluggable `AeadProvider`), in the format of [hazards.md](../hazards.md) §1.7. Standard: CCSDS 355.0-B-2. The failure modes common to all crates (panics, loops, stack, single-event upsets) are in [hazards.md](../hazards.md) §3; a hazard here repeats one only where SDLS adds a cause of its own.

`aldis-sdls` is Layer 1, `#![no_std]`, `#![forbid(unsafe_code)]`, and has zero third-party runtime dependencies (`GEN-001`, `GEN-070`). Cryptographic primitives are supplied by the integrator via `AeadProvider`.

## Coverage

| Category | Hazards | State |
|---|---|---|
| `corrupt-accepted` | HZ-SDLS-01, HZ-SDLS-02 | done |
| `valid-rejected` | HZ-SDLS-03 | done |
| `misrouting` | HZ-SDLS-04 | done |
| `truncation` | HZ-SDLS-05 | done |
| `wrong-value` | — | n/a: SDLS fields (SPI, IV, SN, PL, MAC) are checked by typed constructors (`RS-020`) and covered by `hz:HZ-SDLS-01` and `hz:HZ-SDLS-02` |
| `nonconformant-output` | HZ-SDLS-06 | done |
| `unbounded-time` | — | n/a: all loops in `aldis-sdls` are bounded by the frame/AAD/SA table capacities (`hz:HZ-X-03`, `check:spec`, `check:stack`) |
| `memory` | — | n/a: `#![no_std]`, no heap, `#![forbid(unsafe_code)]`; stack bounded by `check:stack` (`hz:HZ-X-01`, `hz:HZ-X-04`) |
| `panic` | — | n/a: `aldis-sdls` adds no panic path beyond `hz:HZ-X-02`; verified by `check:clippy`, `check:stack`, `fuzz:sdls_header`, and `fuzz:sdls_engine` |
| `state-corruption` | HZ-SDLS-07 | done |
| `abi-misuse` | — | n/a: `aldis-sdls` has no C ABI surface yet; the C ABI boundary hazards are in `hz:HZ-X-05` |
| `hidden-deviation` | — | n/a: `aldis-sdls` has no lenient mode; every security verification failure returns an explicit error (`GEN-042`) |

## Hazards

### HZ-SDLS-01 A forged or tampered frame is accepted

| | |
|---|---|
| Category | `corrupt-accepted` |
| Status | `residual` |
| Severity | S1 |
| Failure mode | `ProcessSecurity` accepts a frame whose header, data field, or Security Trailer was modified in transit or forged |
| Cause | A broken or misconfigured `AeadProvider`, a Clear Mode SA configured where authentication was intended, or a defect in tag verification or AAD construction |
| Mission effect | Unauthenticated or corrupted telecommands or telemetry reach the application |
| Requirements | API-070, API-071, API-073, API-074, GEN-042 |
| Evidence | `test:crates/aldis-sdls/tests/sdls_end_to_end.rs::tc_sdls_round_trip_and_aad_tamper`; `test:crates/aldis-sdls/tests/properties.rs::engine_protect_verify_round_trip_and_state_preservation`; `fuzz:sdls_engine` |
| Residual risk | Cryptographic strength and constant-time tag comparison belong to the integrator's `AeadProvider` (outside Layers 0–2, `GEN-001`). Clear Mode SAs intentionally skip cryptographic authentication per 355.0-B-2 §4.2.2.4 |
| Assumptions | `asm:ASM-8`; `asm:ASM-9` |
| Proposals | — |
| Claims | `ac:AC-1.11`; `ac:AC-5` |

### HZ-SDLS-02 AAD bit-masking omits a protected header field or masks the wrong bits

| | |
|---|---|
| Category | `corrupt-accepted` |
| Status | `controlled` |
| Severity | S1 |
| Failure mode | `build_aad` zeroes a field that 355.0-B-2 §4.2.2.6.2 requires to be authenticated, or leaves a mutable field (such as TM MCFC or IV) unmasked |
| Cause | Wrong bit mask for TM, TC, AOS, or USLP primary/security headers |
| Mission effect | Either tampered header fields pass authentication, or valid frames fail authentication |
| Requirements | API-070, API-073, API-074 |
| Evidence | `test:crates/aldis-sdls/tests/sdls_end_to_end.rs::tm_sdls_round_trip_and_mcfc_exclusion`; `test:crates/aldis-sdls/tests/sdls_end_to_end.rs::tc_sdls_round_trip_and_aad_tamper`; `test:crates/aldis-sdls/tests/sdls_end_to_end.rs::aos_sdls_round_trip`; `test:crates/aldis-sdls/tests/sdls_end_to_end.rs::uslp_sdls_round_trip`; `test:crates/aldis-sdls/tests/properties.rs::build_aad_zeroes_iv_and_preserves_spi` |
| Residual risk | Verified against 355.0-B-2 §4.2.2.6.2 by end-to-end and property tests; no independent external SDLS oracle has cross-checked `aldis-sdls` yet (`df:DF-27`) |
| Assumptions | `asm:ASM-8` |
| Proposals | — |
| Claims | `ac:AC-1.11` |

### HZ-SDLS-03 A valid frame is rejected by the anti-replay window or sequence number check

| | |
|---|---|
| Category | `valid-rejected` |
| Status | `residual` |
| Severity | S2 |
| Failure mode | `ProcessSecurity` rejects an authentic frame as replayed or out-of-window |
| Cause | Reordering exceeding the configured `AntiReplayWindow`, sequence-number exhaustion without rekeying, or a mismatched initial sequence number between sender and receiver |
| Mission effect | Authentic telecommands or telemetry frames are dropped |
| Requirements | API-070, API-071, RS-020 |
| Evidence | `test:crates/aldis-sdls/tests/properties.rs::sequence_number_encode_decode_and_window`; `test:crates/aldis-sdls/tests/restricted.rs::anti_replay_window_accepts_positive_u64`; `test:crates/aldis-sdls/tests/restricted.rs::sa_config_enforces_initial_sn_width`; `test:crates/aldis-sdls/tests/sdls_end_to_end.rs::sdls_exhaustive_error_and_branch_coverage` |
| Residual risk | Anti-replay window sizing and timely rekeying before sequence-number exhaustion are operational responsibilities of the mission |
| Assumptions | `asm:ASM-8` |
| Proposals | — |
| Claims | `ac:AC-1.11` |

### HZ-SDLS-04 A frame is processed under the wrong Security Association (SPI confusion)

| | |
|---|---|
| Category | `misrouting` |
| Status | `controlled` |
| Severity | S1 |
| Failure mode | A frame's Security Header SPI selects the wrong SA or an unconfigured SA |
| Cause | Reserved SPI (0 or `0xFFFF`), duplicate SPI in SA table, or mismatched SA table between sender and receiver |
| Mission effect | Authentication failure or decryption with the wrong key/layout |
| Requirements | API-070, API-071, RS-020 |
| Evidence | `test:crates/aldis-sdls/tests/restricted.rs::spi_accepts_non_reserved_u16`; `test:crates/aldis-sdls/tests/restricted.rs::sa_config_enforces_cross_field_invariants`; `test:crates/aldis-sdls/tests/sdls_end_to_end.rs::sdls_header_vectors_and_edge_cases` |
| Residual risk | SA table agreement between flight and ground is a managed-parameter obligation (`asm:ASM-8`) |
| Assumptions | `asm:ASM-8` |
| Proposals | — |
| Claims | `ac:AC-1.11` |

### HZ-SDLS-05 A truncated Security Header or Security Trailer is misparsed

| | |
|---|---|
| Category | `truncation` |
| Status | `controlled` |
| Severity | S2 |
| Failure mode | A buffer shorter than the configured `HeaderFormat` or `MacLen` is accepted or panics |
| Cause | Malformed frame layout or mismatched `SecurityLayout` between codec and SA |
| Mission effect | Wrong IV/SN/MAC slices read or rejected frame |
| Requirements | API-070, API-071, GEN-020, RS-020 |
| Evidence | `test:crates/aldis-sdls/tests/properties.rs::header_encode_decode_round_trip`; `test:crates/aldis-sdls/tests/restricted.rs::iv_len_accepts_0_to_32`; `test:crates/aldis-sdls/tests/restricted.rs::mac_len_accepts_0_or_8_to_64`; `fuzz:sdls_header` |
| Residual risk | Checked at construction and decode boundaries; layout mismatch between sender and receiver is `asm:ASM-8` |
| Assumptions | `asm:ASM-8` |
| Proposals | — |
| Claims | `ac:AC-1.11`; `ac:AC-2` |

### HZ-SDLS-06 Nonce / IV reuse on outgoing protected frames

| | |
|---|---|
| Category | `nonconformant-output` |
| Status | `residual` |
| Severity | S1 |
| Failure mode | Two frames are sealed under the same `(KeyId, FreshNonce)` pair |
| Cause | Engine reset without rekeying or advancing the initial sequence number, or `AeadProvider` ignoring `FreshNonce` |
| Mission effect | Catastrophic loss of AEAD confidentiality and authenticity (e.g., AES-GCM keystream/authentication key recovery) |
| Requirements | API-073, API-074, RS-020 |
| Evidence | `test:crates/aldis-sdls/tests/restricted.rs::sa_config_enforces_header_and_aead_rules`; `test:crates/aldis-sdls/tests/sdls_end_to_end.rs::sdls_exhaustive_error_and_branch_coverage` |
| Residual risk | `SdlsEngine` advances the sequence number monotonically and refuses wrap-around, but persistence of sequence numbers across power cycles or resets is the integrator's responsibility (`asm:ASM-1`) |
| Assumptions | `asm:ASM-1` |
| Proposals | — |
| Claims | `ac:AC-1.11` |

### HZ-SDLS-07 Failed `ProcessSecurity` mutates SA state or SEU corrupts SA table

| | |
|---|---|
| Category | `state-corruption` |
| Status | `controlled` |
| Severity | S2 |
| Failure mode | A rejected frame advances the anti-replay sequence number, or an SEU corrupts SA state in RAM |
| Cause | Advancing anti-replay state before tag verification succeeds, or unprotected RAM |
| Mission effect | Subsequent valid frames rejected or SA state corrupted |
| Requirements | API-073, API-074, GEN-015, GEN-042 |
| Evidence | `test:crates/aldis-sdls/tests/properties.rs::engine_protect_verify_round_trip_and_state_preservation`; `test:crates/aldis-sdls/tests/sdls_end_to_end.rs::tc_sdls_round_trip_and_aad_tamper`; `hz:HZ-X-04` |
| Residual risk | Failed verification leaves SA state unchanged; radiation-induced RAM corruption is governed by `asm:ASM-1` (`hz:HZ-X-04`) |
| Assumptions | `asm:ASM-1` |
| Proposals | — |
| Claims | `ac:AC-1.11`; `ac:AC-5` |

## Proposals

| ID | Kind | Proposal | Status |
|---|---|---|---|
