//! Modified (63,56) Bose-Chaudhuri-Hocquenghem (BCH) codeword codec of CCSDS 231.0-B-4 §3
//! (SYNC-021, SYNC-022, SYNC-023).
//!
//! Each codeword is 8 octets (64 bits, §3.2.1 Figure 3-1): 7 octets (56 bits, MSB first) of
//! information, 7 complemented parity bits computed with g(x) = x⁷ + x⁶ + x² + 1, and one
//! appended zero Filler Bit (`F0`) in bit 0 of the 8th octet.

use ccsds_core::{Error, ErrorKind, Result};

use crate::tc_kernel;

/// Number of information octets in one BCH(63,56) codeword (231.0-B-4 §3.2.1; SYNC-021).
pub const BCH_INFO_LEN: usize = 7;

/// Total length in octets of one BCH(63,56) codeword including parity and filler bit
/// (231.0-B-4 §3.2.1; SYNC-021).
pub const BCH_CODEWORD_LEN: usize = 8;

/// BCH(63,56) decoding mode managed parameter (231.0-B-4 §3.5, Table 8-2; SYNC-022).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BchDecodeMode {
    /// Triple Error Detection (TED): accepts only zero-syndrome codewords and rejects any
    /// 1-, 2-, or 3-bit error in the 63 codeword bits (231.0-B-4 §3.5; SYNC-022).
    ErrorDetecting,
    /// Single Error Correction (SEC): corrects any 1-bit error in the 63 codeword bits and
    /// rejects any 2-bit error or uncorrectable syndrome including `0x43`
    /// (231.0-B-4 §3.5; SYNC-022).
    ErrorCorrecting,
}

/// Output of decoding one BCH(63,56) codeword (231.0-B-4 §3.5; SYNC-022).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BchDecoded {
    info: [u8; BCH_INFO_LEN],
    corrected_errors: u8,
}

impl BchDecoded {
    /// The 7 decoded (and, in `ErrorCorrecting` mode, possibly corrected) information octets.
    #[must_use]
    pub const fn info(&self) -> &[u8; BCH_INFO_LEN] {
        &self.info
    }

    /// Number of bit errors corrected (`0` or `1`). Always `0` in `ErrorDetecting` mode.
    #[must_use]
    pub const fn corrected_errors(&self) -> u8 {
        self.corrected_errors
    }
}

/// Encodes 7 information octets into an 8-octet modified BCH(63,56) codeword
/// (231.0-B-4 §3.2, §3.3; SYNC-021).
///
/// The 7 parity check bits are complemented and placed in bits 7..1 of octet 7; bit 0 (the
/// Filler Bit `F0`) is set to `0`.
#[must_use]
pub const fn bch_encode(info: [u8; BCH_INFO_LEN]) -> [u8; BCH_CODEWORD_LEN] {
    tc_kernel::bch_encode_raw(info)
}

/// Computes the 7-bit BCH(63,56) syndrome of an 8-octet codeword, ignoring the Filler Bit `F0`
/// (231.0-B-4 §3.5; SYNC-022).
///
/// Returns `0` for an error-free codeword.
#[must_use]
pub const fn bch_syndrome(codeword: [u8; BCH_CODEWORD_LEN]) -> u8 {
    tc_kernel::bch_syndrome(codeword)
}

/// Decodes an 8-octet modified BCH(63,56) codeword under `mode`
/// (231.0-B-4 §3.5, Table 8-2; SYNC-022).
///
/// The appended Filler Bit `F0` (bit 0 of octet 7) is ignored per 231.0-B-4 §3.5.
///
/// # Errors
/// Returns `Malformed` when the codeword has detected or uncorrectable errors (including the
/// CLTU Tail Sequence, SYNC-023).
pub const fn bch_decode(
    codeword: [u8; BCH_CODEWORD_LEN],
    mode: BchDecodeMode,
) -> Result<BchDecoded> {
    let error_correcting = matches!(mode, BchDecodeMode::ErrorCorrecting);
    match tc_kernel::bch_decode_raw(codeword, error_correcting) {
        Some((info, corrected_errors)) => Ok(BchDecoded {
            info,
            corrected_errors,
        }),
        None => Err(Error::new(ErrorKind::Malformed)),
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::{
        BCH_CODEWORD_LEN, BchDecodeMode, BchDecoded, bch_decode, bch_encode, bch_syndrome,
    };
    use crate::cltu::CLTU_TAIL_SEQUENCE;
    use crate::tc_kernel::TAIL_SYNDROME;
    use ccsds_core::ErrorKind;

    fn flip_bit(mut cw: [u8; BCH_CODEWORD_LEN], bit: usize) -> [u8; BCH_CODEWORD_LEN] {
        cw[bit / 8] ^= 1u8 << (7usize.saturating_sub(bit % 8));
        cw
    }

    #[test]
    fn encode_and_decode_round_trip_and_filler_bit() {
        // req: SYNC-021, SYNC-022
        let samples: [[u8; 7]; 4] = [
            [0x00; 7],
            [0xFF; 7],
            [0x20, 0x01, 0x00, 0x05, 0x00, 0x12, 0x34],
            [0xAA, 0x55, 0x01, 0x23, 0x45, 0x67, 0x89],
        ];
        for info in samples {
            let cw = bch_encode(info);
            assert_eq!(cw[7] & 1, 0, "F0 filler bit must be 0 on encode");
            assert_eq!(bch_syndrome(cw), 0);

            for mode in [
                BchDecodeMode::ErrorDetecting,
                BchDecodeMode::ErrorCorrecting,
            ] {
                assert_eq!(
                    bch_decode(cw, mode),
                    Ok(BchDecoded {
                        info,
                        corrected_errors: 0
                    })
                );
                // Flipping filler bit F0 (bit 63) must be ignored on decode.
                let mut with_f0 = cw;
                with_f0[7] |= 1;
                assert_eq!(bch_syndrome(with_f0), 0);
                assert_eq!(
                    bch_decode(with_f0, mode),
                    Ok(BchDecoded {
                        info,
                        corrected_errors: 0
                    })
                );
            }
        }
    }

    #[test]
    fn single_bit_errors_detected_in_ted_and_corrected_in_sec() {
        // req: SYNC-022
        let info = [0x20, 0x15, 0x50, 0x0B, 0x00, 0xDE, 0xAD];
        let cw = bch_encode(info);
        for bit in 0..63 {
            let corrupted = flip_bit(cw, bit);
            assert_ne!(bch_syndrome(corrupted), 0);
            assert_eq!(
                bch_decode(corrupted, BchDecodeMode::ErrorDetecting)
                    .unwrap_err()
                    .kind(),
                ErrorKind::Malformed
            );
            assert_eq!(
                bch_decode(corrupted, BchDecodeMode::ErrorCorrecting),
                Ok(BchDecoded {
                    info,
                    corrected_errors: 1
                })
            );
        }
    }

    #[test]
    fn all_double_bit_errors_rejected_in_both_modes() {
        // req: SYNC-022
        let info = [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD];
        let cw = bch_encode(info);
        for i in 0..63 {
            for j in (i + 1)..63 {
                let corrupted = flip_bit(flip_bit(cw, i), j);
                for mode in [
                    BchDecodeMode::ErrorDetecting,
                    BchDecodeMode::ErrorCorrecting,
                ] {
                    assert_eq!(
                        bch_decode(corrupted, mode).unwrap_err().kind(),
                        ErrorKind::Malformed
                    );
                }
            }
        }
    }

    #[test]
    fn triple_bit_errors_rejected_in_ted_mode() {
        // req: SYNC-022
        let cw = bch_encode([0x5A; 7]);
        for i in (0..63).step_by(7) {
            for j in ((i + 1)..63).step_by(5) {
                for k in ((j + 1)..63).step_by(3) {
                    let corrupted = flip_bit(flip_bit(flip_bit(cw, i), j), k);
                    assert_eq!(
                        bch_decode(corrupted, BchDecodeMode::ErrorDetecting)
                            .unwrap_err()
                            .kind(),
                        ErrorKind::Malformed
                    );
                }
            }
        }
    }

    #[test]
    fn tail_sequence_is_rejected_even_with_single_bit_error() {
        // req: SYNC-023
        assert_eq!(bch_syndrome(CLTU_TAIL_SEQUENCE), TAIL_SYNDROME);
        for mode in [
            BchDecodeMode::ErrorDetecting,
            BchDecodeMode::ErrorCorrecting,
        ] {
            assert_eq!(
                bch_decode(CLTU_TAIL_SEQUENCE, mode).unwrap_err().kind(),
                ErrorKind::Malformed
            );
        }
        for bit in 0..63 {
            let flipped_tail = flip_bit(CLTU_TAIL_SEQUENCE, bit);
            assert_eq!(
                bch_decode(flipped_tail, BchDecodeMode::ErrorCorrecting)
                    .unwrap_err()
                    .kind(),
                ErrorKind::Malformed
            );
        }
    }
}
