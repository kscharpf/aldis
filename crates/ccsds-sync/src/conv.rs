//! Basic rate-1/2, constraint-length K=7 convolutional encoder and bounded-stack hard-decision
//! Viterbi decoder of CCSDS 131.0-B-6 §4.3 (SYNC-033, SYNC-034, SYNC-035).
//!
//! Connection vectors: G1 = 171 octal (`1111001`), G2 = 133 octal (`1011011`) with symbol
//! inversion on G2 (§4.3.1, Fig. 4-1). Output symbol sequence is `C1(1), !C2(1), C1(2), !C2(2), …`
//! packed MSB first into octets (2 output octets per input octet).

use ccsds_core::{Error, ErrorKind, Result};

use crate::tm_coding_kernel::conv_step_bit;

/// Number of states in the K=7 convolutional trellis (`2^(K-1) = 64`; 131.0-B-6 §4.3.1).
const NUM_STATES: usize = 64;

/// Sentinel metric for unreachable trellis states (leaves ample headroom below `u16::MAX`).
const INF_METRIC: u16 = 0x7FFF;

/// Streaming basic rate-1/2, K=7 convolutional encoder (131.0-B-6 §4.3.1, Fig. 4-1; SYNC-033).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConvolutionalEncoder {
    /// 6-bit shift register `(D1..D6)` with `D1` at bit 5 and `D6` at bit 0.
    state: u8,
}

impl ConvolutionalEncoder {
    /// Creates a new encoder initialized to the all-zeros state (`0`; SYNC-033).
    #[must_use]
    pub const fn new() -> Self {
        Self { state: 0 }
    }

    /// Current 6-bit shift-register state (`0..64`).
    #[must_use]
    pub const fn state(&self) -> u8 {
        self.state
    }

    /// Resets the encoder shift register to the all-zeros state (`0`).
    pub const fn reset(&mut self) {
        self.state = 0;
    }

    /// Encodes one input octet into two output symbol octets, advancing the internal state
    /// (131.0-B-6 §4.3.1–§4.3.2; SYNC-033).
    #[must_use]
    pub const fn encode_octet(&mut self, octet: u8) -> [u8; 2] {
        let mut s = self.state;
        let mut out0: u8 = 0;
        let mut out1: u8 = 0;

        let mut i: u8 = 0;
        // bound: 4 iterations (i = 0..4, high nibble of octet)
        while i < 4 {
            let shift = 7u8.saturating_sub(i);
            let (ns, c1, c2) = conv_step_bit(s, (octet >> shift) & 1);
            s = ns;
            out0 = (out0 << 2) | (c1 << 1) | c2;
            i = i.saturating_add(1);
        }
        // bound: 4 iterations (i = 4..8, low nibble of octet)
        while i < 8 {
            let shift = 7u8.saturating_sub(i);
            let (ns, c1, c2) = conv_step_bit(s, (octet >> shift) & 1);
            s = ns;
            out1 = (out1 << 2) | (c1 << 1) | c2;
            i = i.saturating_add(1);
        }

        self.state = s;
        [out0, out1]
    }

    /// Encodes `input` octets into `2 * input.len()` octets in `out` (131.0-B-6 §4.3; SYNC-033).
    ///
    /// # Errors
    /// - `OutOfRange` if `2 * input.len()` overflows `usize`.
    /// - `BufferTooSmall { needed }` if `out.len() < needed`, leaving `out` and encoder state
    ///   untouched (API-022).
    pub fn encode_octets(&mut self, input: &[u8], out: &mut [u8]) -> Result<usize> {
        let Some(needed) = input.len().checked_mul(2) else {
            return Err(Error::new(ErrorKind::OutOfRange));
        };
        if out.len() < needed {
            return Err(Error::buffer_too_small(needed));
        }
        let mut cursor = out;
        for &byte in input {
            let pair = self.encode_octet(byte);
            let Some((dst, rest)) = cursor.split_at_mut_checked(2) else {
                return Err(Error::buffer_too_small(needed));
            };
            crate::copy_octets(dst, &pair);
            cursor = rest;
        }
        Ok(needed)
    }

    /// Flushes the encoder with one zero octet (`0x00`, 8 zero bits >= K-1 = 6 tail bits),
    /// returning the shift register to state `0` and writing 2 symbol octets to `out`
    /// (SYNC-033).
    ///
    /// # Errors
    /// Returns `BufferTooSmall { needed: 2 }` if `out.len() < 2`, leaving `out` and state
    /// untouched.
    pub fn flush(&mut self, out: &mut [u8]) -> Result<usize> {
        self.encode_octets(&[0u8], out)
    }
}

impl Default for ConvolutionalEncoder {
    fn default() -> Self {
        Self::new()
    }
}

/// One-shot basic rate-1/2, K=7 convolutional encoding from state `0`, writing `2 * input.len()`
/// symbol octets to `out` (131.0-B-6 §4.3; SYNC-033).
///
/// # Errors
/// - `OutOfRange` if `2 * input.len()` overflows `usize`.
/// - `BufferTooSmall { needed }` if `out.len() < needed`, leaving `out` untouched (API-022).
pub fn conv_encode(input: &[u8], out: &mut [u8]) -> Result<usize> {
    let mut enc = ConvolutionalEncoder::new();
    enc.encode_octets(input, out)
}

/// One-shot terminated rate-1/2, K=7 convolutional encoding from state `0`
/// (131.0-B-6 §4.3; SYNC-033).
///
/// Encodes `input` followed by one zero flush octet (`0x00`) so the trellis terminates in
/// state `0`, writing `2 * (input.len() + 1)` symbol octets to `out`.
///
/// # Errors
/// - `OutOfRange` if `2 * (input.len() + 1)` overflows `usize`.
/// - `BufferTooSmall { needed }` if `out.len() < needed`, leaving `out` untouched (API-022).
pub fn conv_encode_terminated(input: &[u8], out: &mut [u8]) -> Result<usize> {
    let Some(with_flush) = input.len().checked_add(1) else {
        return Err(Error::new(ErrorKind::OutOfRange));
    };
    let Some(needed) = with_flush.checked_mul(2) else {
        return Err(Error::new(ErrorKind::OutOfRange));
    };
    if out.len() < needed {
        return Err(Error::buffer_too_small(needed));
    }
    let mut enc = ConvolutionalEncoder::new();
    let n = enc.encode_octets(input, out)?;
    let Some((_, tail_out)) = out.split_at_mut_checked(n) else {
        return Err(Error::buffer_too_small(needed));
    };
    let f = enc.flush(tail_out)?;
    Ok(n.saturating_add(f))
}

/// Precomputed 2-bit output `(c1 << 1) | c2_inv` for each `(prev_state, in_bit)` transition.
const fn build_output_table() -> [[u8; 2]; NUM_STATES] {
    let mut tbl = [[0u8; 2]; NUM_STATES];
    let mut s: u8 = 0;
    // bound: 64 iterations (s = 0..64, one per K=7 trellis state)
    while s < 64 {
        let (_, c1_0, c2_0) = conv_step_bit(s, 0);
        let (_, c1_1, c2_1) = conv_step_bit(s, 1);
        #[expect(
            clippy::as_conversions,
            clippy::indexing_slicing,
            reason = "const table builder: s < 64 == NUM_STATES"
        )]
        {
            tbl[s as usize] = [(c1_0 << 1) | c2_0, (c1_1 << 1) | c2_1];
        }
        s = s.saturating_add(1);
    }
    tbl
}

const OUTPUT_TABLE: [[u8; 2]; NUM_STATES] = build_output_table();

/// Hard-decision Hamming distance (`0`, `1`, or `2`) between two 2-bit symbol pairs.
#[inline]
const fn pair_distance(rx: u8, expected: u8) -> u16 {
    let diff = (rx ^ expected) & 0x03;
    match diff {
        0 => 0,
        3 => 2,
        _ => 1,
    }
}

/// Writes one decoded bit (`0` or `1`) at bit index `bit_idx` (MSB first) in `out`.
#[inline]
fn set_out_bit(out: &mut [u8], bit_idx: usize, bit: u8) {
    let byte_idx = bit_idx / 8;
    let bit_shift = 7usize.saturating_sub(bit_idx % 8);
    if (bit & 1) != 0
        && let Some(slot) = out.get_mut(byte_idx)
    {
        *slot |= 1u8 << bit_shift;
    }
}

/// Hard-decision Viterbi decoder for a terminated basic rate-1/2, K=7 convolutional symbol stream
/// (131.0-B-6 §4.3; SYNC-034).
///
/// `symbols` must contain `2 * (N + 1)` octets (an even length >= 2, produced by
/// [`conv_encode_terminated`]). Decodes `N` octets into `out[..N]` using bounded stack memory
/// (64-bit sliding traceback window, `no_std`, no heap) and returns `N`.
///
/// # Errors
/// - `Incomplete { needed: 2 }` if `symbols.len() < 2`.
/// - `LengthMismatch` if `symbols.len()` is odd.
/// - `BufferTooSmall { needed }` if `out.len() < (symbols.len() / 2) - 1`, leaving `out`
///   untouched (API-022).
pub fn conv_decode_terminated(symbols: &[u8], out: &mut [u8]) -> Result<usize> {
    if symbols.len() < 2 {
        return Err(Error::incomplete(2));
    }
    if !symbols.len().is_multiple_of(2) {
        return Err(Error::new(ErrorKind::LengthMismatch));
    }
    let total_octets = symbols.len() / 2;
    let info_len = total_octets.saturating_sub(1);
    if out.len() < info_len {
        return Err(Error::buffer_too_small(info_len));
    }

    // Zero output slice before writing bits.
    if let Some((dst, _)) = out.split_at_mut_checked(info_len) {
        for b in dst {
            *b = 0;
        }
    }

    let total_bits = total_octets.saturating_mul(8);
    let info_bits = info_len.saturating_mul(8);

    let mut metrics = [INF_METRIC; NUM_STATES];
    metrics[0] = 0;
    let mut paths = [0u64; NUM_STATES];

    let mut next_metrics = [INF_METRIC; NUM_STATES];
    let mut next_paths = [0u64; NUM_STATES];

    for t in 0..total_bits {
        // Each input bit corresponds to 2 channel bits (MSB first in `symbols`).
        let sym_byte = symbols.get(t / 4).copied().unwrap_or(0);
        let pair_shift = 6usize.saturating_sub((t % 4).saturating_mul(2));
        let rx_pair = (sym_byte >> pair_shift) & 0x03;

        let mut min_m = INF_METRIC;
        let mut best_state: usize = 0;

        for next_s in 0..NUM_STATES {
            // `next_s = (in_bit << 5) | (prev_s >> 1)`, so predecessors are:
            let p0 = (next_s << 1) & 0x3F;
            let p1 = p0 | 1;
            let in_bit = (next_s >> 5) & 1;

            #[expect(
                clippy::indexing_slicing,
                reason = "p0, p1, next_s < 64 == NUM_STATES and in_bit <= 1"
            )]
            let (m0, m1) = {
                let d0 = pair_distance(rx_pair, OUTPUT_TABLE[p0][in_bit]);
                let d1 = pair_distance(rx_pair, OUTPUT_TABLE[p1][in_bit]);
                (
                    metrics[p0].saturating_add(d0),
                    metrics[p1].saturating_add(d1),
                )
            };

            let (chosen_m, chosen_prev) = if m0 <= m1 { (m0, p0) } else { (m1, p1) };

            #[expect(
                clippy::indexing_slicing,
                reason = "next_s, chosen_prev < 64 == NUM_STATES"
            )]
            {
                next_metrics[next_s] = chosen_m;
                next_paths[next_s] = (paths[chosen_prev] << 1) | u64::from(in_bit != 0);
            }

            if chosen_m < min_m {
                min_m = chosen_m;
                best_state = next_s;
            }
        }

        // Renormalize metrics to prevent u16 saturation on long streams.
        if min_m > 0 && min_m < INF_METRIC {
            for m in &mut next_metrics {
                if *m < INF_METRIC {
                    *m = m.saturating_sub(min_m);
                }
            }
        }

        metrics = next_metrics;
        paths = next_paths;

        // Once the 64-bit sliding window is full, emit the oldest bit of the best path.
        if t >= 63 {
            let emit_idx = t.saturating_sub(63);
            if emit_idx < info_bits {
                #[expect(clippy::indexing_slicing, reason = "best_state < 64 == NUM_STATES")]
                let oldest = ((paths[best_state] >> 63) & 1).to_le_bytes()[0];
                set_out_bit(out, emit_idx, oldest);
            }
        }
    }

    // Stream is terminated in state 0; drain remaining bits from `paths[0]`.
    let already_emitted = total_bits.saturating_sub(63);
    let remaining_total = total_bits.saturating_sub(already_emitted);
    let final_path = paths[0];
    for i in 0..remaining_total {
        let bit_idx = already_emitted.saturating_add(i);
        if bit_idx < info_bits {
            let shift = remaining_total.saturating_sub(1).saturating_sub(i);
            let bit = ((final_path >> shift) & 1).to_le_bytes()[0];
            set_out_bit(out, bit_idx, bit);
        }
    }

    Ok(info_len)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::{
        ConvolutionalEncoder, conv_decode_terminated, conv_encode, conv_encode_terminated,
    };
    use ccsds_core::{ErrorDetail, ErrorKind};

    #[test]
    fn encoder_all_zeros_inverts_g2_only() {
        // req: SYNC-033
        // All-zero input gives c1 = 0, !c2 = 1 for every bit -> 0101_0101 = 0x55.
        let mut out = [0u8; 8];
        let n = conv_encode(&[0x00; 4], &mut out).unwrap();
        assert_eq!(n, 8);
        assert_eq!(out, [0x55; 8]);
    }

    #[test]
    fn streaming_encoder_matches_one_shot_and_flushes_to_zero() {
        // req: SYNC-033
        let data = [0x1A, 0xCF, 0xFC, 0x1D, 0x20, 0x01];
        let mut one_shot = [0u8; 14];
        let n1 = conv_encode_terminated(&data, &mut one_shot).unwrap();
        assert_eq!(n1, 14);

        let mut enc = ConvolutionalEncoder::default();
        let mut streamed = [0u8; 14];
        let a = enc.encode_octets(&data[..3], &mut streamed[..6]).unwrap();
        let b = enc.encode_octets(&data[3..], &mut streamed[6..12]).unwrap();
        let c = enc.flush(&mut streamed[12..14]).unwrap();
        assert_eq!(a + b + c, 14);
        assert_eq!(enc.state(), 0);
        assert_eq!(streamed, one_shot);
        enc.reset();
        assert_eq!(enc.state(), 0);
    }

    #[test]
    fn viterbi_decodes_clean_and_corrects_channel_errors() {
        // req: SYNC-033, SYNC-034
        for len in [0usize, 1, 4, 8, 16, 40] {
            let mut data = [0u8; 40];
            for (i, b) in data.iter_mut().enumerate() {
                *b = i.to_le_bytes()[0].wrapping_mul(53).wrapping_add(7);
            }
            let input = &data[..len];
            let mut syms = [0u8; 82];
            let sn = conv_encode_terminated(input, &mut syms).unwrap();
            assert_eq!(sn, 2 * (len + 1));

            let mut decoded = [0u8; 40];
            let dn = conv_decode_terminated(&syms[..sn], &mut decoded[..len]).unwrap();
            assert_eq!(dn, len);
            assert_eq!(&decoded[..len], input);

            // Inject spaced single-bit channel errors (1 every 16 symbol bytes) and verify recovery.
            if len >= 4 {
                let mut noisy = syms;
                for idx in (0..sn).step_by(8) {
                    noisy[idx] ^= 0x10;
                }
                let dn2 = conv_decode_terminated(&noisy[..sn], &mut decoded[..len]).unwrap();
                assert_eq!(dn2, len);
                assert_eq!(&decoded[..len], input);
            }
        }
    }

    #[test]
    fn conv_errors_leave_output_untouched() {
        // req: SYNC-033, SYNC-034
        let mut out = [0xEEu8; 16];
        let err = conv_encode(&[1, 2, 3], &mut out[..5]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BufferTooSmall);
        assert_eq!(err.detail(), ErrorDetail::Needed(6));
        assert_eq!(out, [0xEEu8; 16]);

        let err = conv_encode_terminated(&[1, 2, 3], &mut out[..7]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BufferTooSmall);
        assert_eq!(err.detail(), ErrorDetail::Needed(8));
        assert_eq!(out, [0xEEu8; 16]);

        assert_eq!(
            conv_decode_terminated(&[], &mut out).unwrap_err().kind(),
            ErrorKind::Incomplete
        );
        assert_eq!(
            conv_decode_terminated(&[0x55], &mut out)
                .unwrap_err()
                .kind(),
            ErrorKind::Incomplete
        );
        assert_eq!(
            conv_decode_terminated(&[0x55, 0x55, 0x55], &mut out)
                .unwrap_err()
                .kind(),
            ErrorKind::LengthMismatch
        );
        let err = conv_decode_terminated(&[0x55; 6], &mut out[..1]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BufferTooSmall);
        assert_eq!(err.detail(), ErrorDetail::Needed(2));
        assert_eq!(out, [0xEEu8; 16]);
    }
}
