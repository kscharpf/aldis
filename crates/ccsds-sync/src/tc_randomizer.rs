//! The TC pseudo-randomizer of CCSDS 231.0-B-4 §6 (SYNC-025).
//!
//! The Bit Transition Generator (BTG, §6.2 Figure 6-1) produces a 255-bit sequence from
//! $h(x) = x^8 + x^6 + x^4 + x^3 + x^2 + x + 1$, initialized to all ones (`0xFF`) at the start
//! of every CLTU's Transfer Frame(s) (§6.3.1, §6.3.3.1). Its first 40 bits are
//! `FF 39 9E 5A 68` (§6.2).
//!
//! This polynomial differs from the legacy 255-bit TM randomizer of 131.0-B-6 §10.4.2
//! ([`crate::RandomizerSequence::Period255`]).

use crate::tc_kernel;

/// Period in bits of the TC pseudo-randomizer sequence (231.0-B-4 §6.2; SYNC-025).
pub const TC_RANDOMIZER_PERIOD: u32 = 255;

/// Initial all-ones state of the 8-bit TC Bit Transition Generator (231.0-B-4 §6.3.1; SYNC-025).
pub(crate) const TC_RANDOMIZER_SEED: u8 = 0xFF;

/// Exclusive-ORs `buffer` in place, bit for bit (MSB first), with the 255-bit TC pseudo-random
/// sequence of CCSDS 231.0-B-4 §6.2 (SYNC-025).
///
/// One function serves both randomization and derandomization: applying it twice restores
/// `buffer`. It accepts a buffer of any length, including `0`, never fails, and restarts at the
/// all-ones state on every call (§6.3.1, §6.3.3).
pub fn randomize_tc(buffer: &mut [u8]) {
    let mut reg = TC_RANDOMIZER_SEED;
    for octet in buffer {
        let (next_reg, mask) = tc_kernel::tc_btg_step_byte(reg);
        reg = next_reg;
        *octet ^= mask;
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::{TC_RANDOMIZER_PERIOD, randomize_tc};

    #[test]
    fn first_40_bits_match_blue_book_clause_6_2() {
        // req: SYNC-025
        // 1111 1111 0011 1001 1001 1110 0101 1010 0110 1000
        let mut buf = [0u8; 5];
        randomize_tc(&mut buf);
        assert_eq!(buf, [0xFF, 0x39, 0x9E, 0x5A, 0x68]);
    }

    #[test]
    fn period_is_255_bits_and_involution_holds() {
        // req: SYNC-025
        assert_eq!(TC_RANDOMIZER_PERIOD, 255);
        // 255 octets = 8 full periods of 255 bits; octet 255 must repeat octet 0.
        let mut zeros = [0u8; 260];
        randomize_tc(&mut zeros);
        assert_eq!(zeros[255..260], zeros[0..5]);

        let mut data = [0u8; 100];
        for (i, b) in data.iter_mut().enumerate() {
            *b = i.to_le_bytes()[0] ^ 0xA5;
        }
        let orig = data;
        randomize_tc(&mut data);
        assert_ne!(data, orig);
        randomize_tc(&mut data);
        assert_eq!(data, orig);

        let mut empty: [u8; 0] = [];
        randomize_tc(&mut empty);
    }
}
