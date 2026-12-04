//! Communications Link Transmission Unit (CLTU) encoding and decoding for BCH(63,56) coding
//! (CCSDS 231.0-B-4 §3.4, §5, §6.3, Table 8-2; SYNC-023, SYNC-024, SYNC-026, SYNC-027, SYNC-028).

use ccsds_core::{Error, ErrorKind, Result};

use crate::bch::{BCH_CODEWORD_LEN, BCH_INFO_LEN, BchDecodeMode, bch_decode, bch_encode};
use crate::copy_octets;
use crate::tc_kernel;
use crate::tc_randomizer::{TC_RANDOMIZER_SEED, randomize_tc};

/// Length in octets of the BCH CLTU Start Sequence (231.0-B-4 §5.2.2.2; SYNC-023).
pub const CLTU_START_LEN: usize = 2;

/// Length in octets of the BCH CLTU Tail Sequence (231.0-B-4 §5.2.4.1; SYNC-023).
pub const CLTU_TAIL_LEN: usize = 8;

/// 16-bit BCH CLTU Start Sequence: `11101011 10010000` (`EB 90`; 231.0-B-4 §5.2.2.2; SYNC-023).
pub const CLTU_START_SEQUENCE: [u8; CLTU_START_LEN] = [0xEB, 0x90];

/// 64-bit BCH CLTU Tail Sequence: `C5C5 C5C5 C5C5 C579` (231.0-B-4 §5.2.4.1; SYNC-023).
pub const CLTU_TAIL_SEQUENCE: [u8; CLTU_TAIL_LEN] =
    [0xC5, 0xC5, 0xC5, 0xC5, 0xC5, 0xC5, 0xC5, 0x79];

/// Alternating fill octet `01010101` (`0x55`) appended to complete the last 7-octet BCH
/// information block (231.0-B-4 §3.4.2; SYNC-024).
pub const CLTU_FILL_OCTET: u8 = 0x55;

/// Whether the TC pseudo-randomizer is applied to the Transfer Frame(s) in a CLTU
/// (231.0-B-4 §6.3, Table 8-2; SYNC-025, SYNC-026, SYNC-027).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CltuRandomize {
    /// Randomizer not used (Table 8-2).
    Disabled,
    /// TC 255-bit pseudo-randomizer applied before BCH encoding and removed after BCH decoding
    /// (231.0-B-4 §6.3.1, §6.3.3.2, Table 8-2).
    Enabled,
}

/// Allowed number of bit errors in the 16-bit BCH CLTU Start Sequence
/// (231.0-B-4 §5.3 Note 1, Table 8-2; SYNC-027, SYNC-028).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StartSeqErrors {
    /// Exact 16-bit Start Sequence match required (0 errors).
    Zero,
    /// Up to 1 bit error tolerated in the Start Sequence (permitted only in `ErrorCorrecting`
    /// mode per 231.0-B-4 §5.3 Note 1).
    One,
}

impl StartSeqErrors {
    /// Maximum tolerated Hamming distance in the Start Sequence (`0` or `1`).
    #[must_use]
    pub const fn max_errors(self) -> u8 {
        match self {
            Self::Zero => 0,
            Self::One => 1,
        }
    }
}

/// Validated CLTU reception configuration enforcing CCSDS 231.0-B-4 Table 8-2 and §5.3 Note 1
/// by construction (RS-020; SYNC-027, SYNC-028).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CltuConfig {
    decode_mode: BchDecodeMode,
    start_errors: StartSeqErrors,
    randomize: CltuRandomize,
}

impl CltuConfig {
    /// Creates a validated CLTU configuration (231.0-B-4 Table 8-2, §5.3 Note 1; SYNC-028).
    ///
    /// # Errors
    /// Returns `InvalidConfig` when `start_errors` is [`StartSeqErrors::One`] with
    /// [`BchDecodeMode::ErrorDetecting`] (231.0-B-4 §5.3 Note 1).
    pub const fn new(
        decode_mode: BchDecodeMode,
        start_errors: StartSeqErrors,
        randomize: CltuRandomize,
    ) -> Result<Self> {
        if matches!(decode_mode, BchDecodeMode::ErrorDetecting)
            && matches!(start_errors, StartSeqErrors::One)
        {
            return Err(Error::new(ErrorKind::InvalidConfig));
        }
        Ok(Self {
            decode_mode,
            start_errors,
            randomize,
        })
    }

    /// Configured BCH decoding mode (Table 8-2; SYNC-022).
    #[must_use]
    pub const fn decode_mode(self) -> BchDecodeMode {
        self.decode_mode
    }

    /// Configured allowed Start Sequence bit errors (Table 8-2; SYNC-027).
    #[must_use]
    pub const fn start_errors(self) -> StartSeqErrors {
        self.start_errors
    }

    /// Whether the TC pseudo-randomizer is enabled (Table 8-2; SYNC-025).
    #[must_use]
    pub const fn randomize(self) -> CltuRandomize {
        self.randomize
    }
}

/// Summary returned by [`cltu_decode`] (231.0-B-4 §5.3; SYNC-027).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CltuDecoded {
    data_len: usize,
    codewords: usize,
    start_errors: u8,
    corrected_errors: usize,
    consumed: usize,
    terminated_by_rejection: bool,
}

impl CltuDecoded {
    /// Number of decoded data octets written into `out` (always `7 * codewords`, including any
    /// trailing fill octets per §3.4.2 Note).
    #[must_use]
    pub const fn data_len(&self) -> usize {
        self.data_len
    }

    /// Number of BCH codewords successfully decoded.
    #[must_use]
    pub const fn codewords(&self) -> usize {
        self.codewords
    }

    /// Number of bit errors found in the Start Sequence (`0` or `1`).
    #[must_use]
    pub const fn start_errors(&self) -> u8 {
        self.start_errors
    }

    /// Total number of single-bit codeword errors corrected across all decoded codewords.
    #[must_use]
    pub const fn corrected_errors(&self) -> usize {
        self.corrected_errors
    }

    /// Number of input octets consumed (Start Sequence + decoded codewords + rejecting codeword
    /// if terminated by rejection).
    #[must_use]
    pub const fn consumed(&self) -> usize {
        self.consumed
    }

    /// `true` if decoding stopped on a rejected codeword (normally the Tail Sequence, §5.3 E4);
    /// `false` if input ended cleanly on a codeword boundary without a rejecting codeword.
    #[must_use]
    pub const fn terminated_by_rejection(&self) -> bool {
        self.terminated_by_rejection
    }
}

/// Computes the exact encoded CLTU length in octets for `data_len` input octets:
/// `2 + 8 * ceil(data_len / 7) + 8` (231.0-B-4 §5.2.1; SYNC-026).
///
/// Returns `None` if `data_len == 0` or if the calculation overflows `usize`.
#[must_use]
pub const fn cltu_encoded_len(data_len: usize) -> Option<usize> {
    if data_len == 0 {
        return None;
    }
    let Some(padded) = data_len.checked_add(BCH_INFO_LEN - 1) else {
        return None;
    };
    let codewords = padded / BCH_INFO_LEN;
    let Some(cw_bytes) = codewords.checked_mul(BCH_CODEWORD_LEN) else {
        return None;
    };
    let Some(with_start) = cw_bytes.checked_add(CLTU_START_LEN) else {
        return None;
    };
    with_start.checked_add(CLTU_TAIL_LEN)
}

/// Encodes `data` into a BCH(63,56) CLTU in `out`, returning the number of octets written
/// (231.0-B-4 §3.3, §3.4, §5.2, §6.3.1; SYNC-023, SYNC-024, SYNC-026).
///
/// If `data.len()` is not a multiple of 7, the final 7-octet block is padded with
/// [`CLTU_FILL_OCTET`] (`0x55`) before optional randomization (231.0-B-4 §3.4.3).
///
/// # Errors
/// - `LengthMismatch` if `data` is empty (a CLTU carries at least one codeword).
/// - `OutOfRange` if the encoded length overflows `usize`.
/// - `BufferTooSmall { needed }` if `out.len() < needed`; `out` is left untouched on error
///   (API-022).
pub fn cltu_encode(data: &[u8], randomize: CltuRandomize, out: &mut [u8]) -> Result<usize> {
    if data.is_empty() {
        return Err(Error::new(ErrorKind::LengthMismatch));
    }
    let Some(needed) = cltu_encoded_len(data.len()) else {
        return Err(Error::new(ErrorKind::OutOfRange));
    };
    if out.len() < needed {
        return Err(Error::buffer_too_small(needed));
    }

    let Some((start_dst, rest)) = out.split_at_mut_checked(CLTU_START_LEN) else {
        return Err(Error::buffer_too_small(needed));
    };
    copy_octets(start_dst, &CLTU_START_SEQUENCE);

    let mut reg = TC_RANDOMIZER_SEED;
    let mut cursor = rest;
    for chunk in data.chunks(BCH_INFO_LEN) {
        let mut block = [CLTU_FILL_OCTET; BCH_INFO_LEN];
        copy_octets(&mut block, chunk);
        if matches!(randomize, CltuRandomize::Enabled) {
            for b in &mut block {
                let (next_reg, mask) = tc_kernel::tc_btg_step_byte(reg);
                reg = next_reg;
                *b ^= mask;
            }
        }
        let cw = bch_encode(block);
        let Some((cw_dst, next_cursor)) = cursor.split_at_mut_checked(BCH_CODEWORD_LEN) else {
            return Err(Error::buffer_too_small(needed));
        };
        copy_octets(cw_dst, &cw);
        cursor = next_cursor;
    }

    let Some((tail_dst, _)) = cursor.split_at_mut_checked(CLTU_TAIL_LEN) else {
        return Err(Error::buffer_too_small(needed));
    };
    copy_octets(tail_dst, &CLTU_TAIL_SEQUENCE);

    Ok(needed)
}

/// Decodes a BCH(63,56) CLTU from `input` into `out` according to `config`
/// (231.0-B-4 §3.5, §5.2, §5.3, §6.3.3; SYNC-027).
///
/// Validates the Start Sequence at `input[0..2]`, decodes consecutive 8-octet BCH codewords until
/// a codeword is rejected (normally the Tail Sequence) or fewer than 8 octets remain, and
/// optionally derandomizes the decoded octets after error control bits are removed (§6.3.3.2).
/// Fill octets are not removed (§3.4.2 Note).
///
/// # Errors
/// - `Incomplete { needed }` if `input.len() < 10` (Start Sequence + at least one 8-octet
///   codeword).
/// - `Malformed` if the Start Sequence exceeds the configured error tolerance, or if zero valid
///   codewords precede rejection.
/// - `BufferTooSmall { needed }` if `out.len()` cannot hold the decoded octets; `out` is left
///   untouched on error (API-022).
pub fn cltu_decode(input: &[u8], config: CltuConfig, out: &mut [u8]) -> Result<CltuDecoded> {
    let min_len = CLTU_START_LEN.saturating_add(BCH_CODEWORD_LEN);
    let Some((start, body)) = input.split_at_checked(CLTU_START_LEN) else {
        return Err(Error::incomplete(CLTU_START_LEN));
    };

    let mut start_diff: u32 = 0;
    for (&a, &b) in start.iter().zip(CLTU_START_SEQUENCE.iter()) {
        start_diff = start_diff.saturating_add((a ^ b).count_ones());
    }
    if start_diff > u32::from(config.start_errors().max_errors()) {
        return Err(Error::new(ErrorKind::Malformed));
    }
    // start_diff <= 1 here, so u8 conversion cannot truncate.
    let start_errors = start_diff.to_le_bytes()[0];

    if input.len() < min_len {
        return Err(Error::incomplete(min_len));
    }

    // Pass 1: count valid codewords and check whether decoding terminates on a rejected codeword,
    // without touching `out` so `BufferTooSmall` leaves `out` unmodified (API-022).
    let mut codewords: usize = 0;
    let mut terminated_by_rejection = false;
    let mut scan = body;
    // bound: at most body.len() / 8 iterations (each step advances by 8 octets)
    while let Some((cw_slice, rest)) = scan.split_at_checked(BCH_CODEWORD_LEN) {
        let mut cw = [0u8; BCH_CODEWORD_LEN];
        copy_octets(&mut cw, cw_slice);
        if bch_decode(cw, config.decode_mode()).is_ok() {
            codewords = codewords.saturating_add(1);
            scan = rest;
        } else {
            terminated_by_rejection = true;
            break;
        }
    }

    if codewords == 0 {
        return Err(Error::new(ErrorKind::Malformed));
    }

    let Some(data_len) = codewords.checked_mul(BCH_INFO_LEN) else {
        return Err(Error::new(ErrorKind::OutOfRange));
    };
    if out.len() < data_len {
        return Err(Error::buffer_too_small(data_len));
    }

    // Pass 2: decode and write into `out`.
    let mut corrected_errors: usize = 0;
    let mut src = body;
    let mut dst = &mut *out;
    for _ in 0..codewords {
        let Some((cw_slice, next_src)) = src.split_at_checked(BCH_CODEWORD_LEN) else {
            return Err(Error::new(ErrorKind::InternalError));
        };
        let mut cw = [0u8; BCH_CODEWORD_LEN];
        copy_octets(&mut cw, cw_slice);
        let decoded = bch_decode(cw, config.decode_mode())?;
        corrected_errors = corrected_errors.saturating_add(usize::from(decoded.corrected_errors()));
        let Some((info_dst, next_dst)) = dst.split_at_mut_checked(BCH_INFO_LEN) else {
            return Err(Error::buffer_too_small(data_len));
        };
        copy_octets(info_dst, decoded.info());
        src = next_src;
        dst = next_dst;
    }

    if matches!(config.randomize(), CltuRandomize::Enabled)
        && let Some((decoded_slice, _)) = out.split_at_mut_checked(data_len)
    {
        randomize_tc(decoded_slice);
    }

    let total_cw = codewords.saturating_add(usize::from(terminated_by_rejection));
    let consumed = CLTU_START_LEN.saturating_add(total_cw.saturating_mul(BCH_CODEWORD_LEN));

    Ok(CltuDecoded {
        data_len,
        codewords,
        start_errors,
        corrected_errors,
        consumed,
        terminated_by_rejection,
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::{
        CLTU_FILL_OCTET, CLTU_START_SEQUENCE, CLTU_TAIL_SEQUENCE, CltuConfig, CltuRandomize,
        StartSeqErrors, cltu_decode, cltu_encode, cltu_encoded_len,
    };
    use crate::bch::BchDecodeMode;
    use ccsds_core::{ErrorDetail, ErrorKind};

    #[test]
    fn config_enforces_table_8_2_start_seq_errors_rule() {
        // req: SYNC-028
        assert!(
            CltuConfig::new(
                BchDecodeMode::ErrorDetecting,
                StartSeqErrors::Zero,
                CltuRandomize::Disabled
            )
            .is_ok()
        );
        assert_eq!(
            CltuConfig::new(
                BchDecodeMode::ErrorDetecting,
                StartSeqErrors::One,
                CltuRandomize::Disabled
            )
            .unwrap_err()
            .kind(),
            ErrorKind::InvalidConfig
        );
        let cfg = CltuConfig::new(
            BchDecodeMode::ErrorCorrecting,
            StartSeqErrors::One,
            CltuRandomize::Enabled,
        )
        .unwrap();
        assert_eq!(cfg.decode_mode(), BchDecodeMode::ErrorCorrecting);
        assert_eq!(cfg.start_errors(), StartSeqErrors::One);
        assert_eq!(cfg.randomize(), CltuRandomize::Enabled);
    }

    #[test]
    fn cltu_round_trip_with_fill_and_randomization() {
        // req: SYNC-023, SYNC-024, SYNC-026, SYNC-027
        for randomize in [CltuRandomize::Disabled, CltuRandomize::Enabled] {
            for len in [1usize, 5, 7, 8, 14, 15, 25] {
                let mut payload = [0u8; 25];
                for (i, b) in payload.iter_mut().enumerate() {
                    *b = i.to_le_bytes()[0].wrapping_mul(17).wrapping_add(3);
                }
                let data = &payload[..len];
                let expected_cltu_len = cltu_encoded_len(len).unwrap();
                let mut cltu = [0u8; 64];
                let written = cltu_encode(data, randomize, &mut cltu).unwrap();
                assert_eq!(written, expected_cltu_len);
                assert_eq!(&cltu[..2], &CLTU_START_SEQUENCE);
                assert_eq!(&cltu[written - 8..written], &CLTU_TAIL_SEQUENCE);

                let cfg = CltuConfig::new(
                    BchDecodeMode::ErrorDetecting,
                    StartSeqErrors::Zero,
                    randomize,
                )
                .unwrap();
                let mut out = [0u8; 64];
                let res = cltu_decode(&cltu[..written], cfg, &mut out).unwrap();
                let expected_cws = len.div_ceil(7);
                assert_eq!(res.codewords, expected_cws);
                assert_eq!(res.data_len, expected_cws * 7);
                assert_eq!(res.start_errors, 0);
                assert_eq!(res.corrected_errors, 0);
                assert_eq!(res.consumed, written);
                assert!(res.terminated_by_rejection);
                assert_eq!(&out[..len], data);
                for &fill in &out[len..res.data_len] {
                    assert_eq!(fill, CLTU_FILL_OCTET);
                }
            }
        }
    }

    #[test]
    fn cltu_sec_corrects_start_sequence_and_codeword_bit_errors() {
        // req: SYNC-022, SYNC-027
        let data = [0x20, 0x01, 0x00, 0x09, 0x00, 0xAA, 0xBB, 0xCC, 0xDD];
        let mut cltu = [0u8; 64];
        let n = cltu_encode(&data, CltuRandomize::Enabled, &mut cltu).unwrap();
        // Flip 1 bit in Start Sequence and 1 bit in each of the 2 codewords.
        cltu[0] ^= 0x01;
        cltu[2] ^= 0x80;
        cltu[10] ^= 0x04;

        let ted = CltuConfig::new(
            BchDecodeMode::ErrorDetecting,
            StartSeqErrors::Zero,
            CltuRandomize::Enabled,
        )
        .unwrap();
        let mut out = [0u8; 32];
        assert_eq!(
            cltu_decode(&cltu[..n], ted, &mut out).unwrap_err().kind(),
            ErrorKind::Malformed
        );

        let sec = CltuConfig::new(
            BchDecodeMode::ErrorCorrecting,
            StartSeqErrors::One,
            CltuRandomize::Enabled,
        )
        .unwrap();
        let res = cltu_decode(&cltu[..n], sec, &mut out).unwrap();
        assert_eq!(res.start_errors, 1);
        assert_eq!(res.corrected_errors, 2);
        assert_eq!(res.codewords, 2);
        assert!(res.terminated_by_rejection);
        assert_eq!(&out[..data.len()], &data);
        assert_eq!(&out[data.len()..14], &[CLTU_FILL_OCTET; 5]);
    }

    #[test]
    fn cltu_errors_leave_output_untouched() {
        // req: SYNC-026, SYNC-027
        assert_eq!(cltu_encoded_len(0), None);
        assert_eq!(cltu_encoded_len(usize::MAX), None);

        let mut out = [0xAAu8; 32];
        assert_eq!(
            cltu_encode(&[], CltuRandomize::Disabled, &mut out)
                .unwrap_err()
                .kind(),
            ErrorKind::LengthMismatch
        );
        let err = cltu_encode(&[1, 2, 3], CltuRandomize::Disabled, &mut out[..17]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BufferTooSmall);
        assert_eq!(err.detail(), ErrorDetail::Needed(18));
        assert_eq!(out, [0xAAu8; 32]);

        let cfg = CltuConfig::new(
            BchDecodeMode::ErrorDetecting,
            StartSeqErrors::Zero,
            CltuRandomize::Disabled,
        )
        .unwrap();
        // Too short (< 2 and < 10)
        assert_eq!(
            cltu_decode(&[0xEB], cfg, &mut out).unwrap_err().kind(),
            ErrorKind::Incomplete
        );
        assert_eq!(
            cltu_decode(&[0xEB, 0x90, 0, 0], cfg, &mut out)
                .unwrap_err()
                .kind(),
            ErrorKind::Incomplete
        );
        // Immediate tail -> 0 valid codewords -> Malformed
        let mut imm_tail = [0u8; 10];
        imm_tail[..2].copy_from_slice(&CLTU_START_SEQUENCE);
        imm_tail[2..10].copy_from_slice(&CLTU_TAIL_SEQUENCE);
        assert_eq!(
            cltu_decode(&imm_tail, cfg, &mut out).unwrap_err().kind(),
            ErrorKind::Malformed
        );

        // BufferTooSmall leaves out untouched
        let mut cltu = [0u8; 18];
        let n = cltu_encode(&[1, 2, 3], CltuRandomize::Disabled, &mut cltu).unwrap();
        let err = cltu_decode(&cltu[..n], cfg, &mut out[..6]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BufferTooSmall);
        assert_eq!(err.detail(), ErrorDetail::Needed(7));
        assert_eq!(out, [0xAAu8; 32]);
    }
}
