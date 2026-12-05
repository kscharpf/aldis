//! TM and TC synchronization and channel coding:
//! - CCSDS 131.0-B-6 §9 and §10: the Attached Sync Marker, the Channel Access Data Unit, the
//!   TM pseudo-randomizer, and the ASM search engine (`docs/standards/tm-sync.md`,
//!   SYNC-001…SYNC-020).
//! - CCSDS 131.0-B-6 §4.3 and §5: basic rate-1/2 K=7 convolutional coding and Reed-Solomon
//!   (255,223)/(255,239) with interleaving and virtual fill (`docs/standards/tm-coding.md`,
//!   SYNC-029…SYNC-035).
//! - CCSDS 231.0-B-4 §3, §5, and §6: modified BCH(63,56) coding, CLTU encoding and decoding, and
//!   the TC 255-bit pseudo-randomizer (`docs/standards/tc-sync.md`, SYNC-021…SYNC-028).
//!
//! Layer 1 of metal-ccsds.
//!
//! | Module | Contents | Requirements |
//! |---|---|---|
//! | [`config`] | `SyncProtocol`, `AsmErrors`, `SyncConfig` | SYNC-002, SYNC-016 |
//! | [`asm`] | The ASM and the CADU attach function | SYNC-001, SYNC-003, SYNC-006 |
//! | [`randomizer`] | The two TM pseudo-random sequences and the randomizer | SYNC-004, SYNC-005, SYNC-020 |
//! | [`search`] | The `AsmSearch` engine | SYNC-007…SYNC-015, SYNC-017, SYNC-019 |
//! | [`bch`] | Modified BCH(63,56) encode, decode (TED/SEC), and syndrome | SYNC-021, SYNC-022, SYNC-023 |
//! | [`tc_randomizer`] | The TC 255-bit pseudo-randomizer | SYNC-025 |
//! | [`cltu`] | BCH CLTU configuration, encoding, and decoding | SYNC-023, SYNC-024, SYNC-026…SYNC-028 |
//! | [`rs`] | Reed-Solomon (255,223)/(255,239) with interleaving and virtual fill | SYNC-029…SYNC-032 |
//! | [`conv`] | Basic rate-1/2 K=7 convolutional encoder and Viterbi decoder | SYNC-033…SYNC-035 |
//!
//! The TM sending end randomizes the frame and then attaches the ASM, so that the marker is never
//! randomized; the receiving end finds the ASM with the engine and then derandomizes the unit it
//! returns (SYNC-006). The codec does not combine the two. The engine only searches (SYNC-019):
//! it holds no lock and does not check the spacing of the units.
//!
//! **Status:** TM sync implemented (M5 WP-3; C ABI `ccsds_sync_*` of `ccsds-ffi`, M5 WP-4);
//! TC BCH/CLTU/randomizer implemented (Phase 3, #786).
#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]
#![cfg_attr(docsrs, feature(doc_auto_cfg))]

pub mod asm;
pub mod bch;
pub mod cltu;
pub mod config;
pub mod conv;
pub mod randomizer;
pub mod rs;
pub mod search;
mod tc_kernel;
pub mod tc_randomizer;
mod tm_coding_kernel;

pub use asm::{ASM, ASM_LEN, attach_asm};
pub use bch::{
    BCH_CODEWORD_LEN, BCH_INFO_LEN, BchDecodeMode, BchDecoded, bch_decode, bch_encode, bch_syndrome,
};
pub use cltu::{
    CLTU_FILL_OCTET, CLTU_START_LEN, CLTU_START_SEQUENCE, CLTU_TAIL_LEN, CLTU_TAIL_SEQUENCE,
    CltuConfig, CltuDecoded, CltuRandomize, StartSeqErrors, cltu_decode, cltu_encode,
    cltu_encoded_len,
};
pub use config::{AsmErrors, MAX_ASM_ERRORS, SyncConfig, SyncProtocol};
pub use conv::{ConvolutionalEncoder, conv_decode_terminated, conv_encode, conv_encode_terminated};
pub use randomizer::{RandomizerSequence, randomize};
pub use rs::{
    InterleaveDepth, RS_CODEWORD_LEN, RsCapability, RsConfig, RsDecoded, rs_decode, rs_encode,
};
pub use search::{
    AsmSearch, AsmSearchBuffers, AsmSearchHead, SearchAction, SearchActions, SearchInput,
    SearchState, SearchStatus, max_actions, max_out_len,
};
pub use tc_randomizer::{TC_RANDOMIZER_PERIOD, randomize_tc};

/// Copies `src` over the start of `dst`, as far as both reach. The callers pass slices of the
/// same length; the loop leaves no panic path, unlike `copy_from_slice` (GEN-020).
pub(crate) fn copy_octets(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d = *s;
    }
}

/// Compiles and runs the examples in `README.md` as doctests; not part of the API.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
