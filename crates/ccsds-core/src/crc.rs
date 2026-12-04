//! Frame Error Control Field CRC-16 (CMN-001…CMN-004).
//!
//! Defined identically in 132.0-B-3 §4.1.6, 232.0-B-4 §4.1.4, 732.0-B-5 §4.1.6, and 732.1-B-3
//! Annex B: generator G(X) = X¹⁶ + X¹² + X⁵ + 1 (`0x1021`), register preset to all ones, MSB
//! first, no reflection, no final XOR (catalogue name CRC-16/IBM-3740). The FECF is the final
//! 16 bits of the frame, MSB first.
//!
//! The bitwise implementation is the default. Feature `crc-table` selects a 256-entry table in
//! read-only memory; both produce identical results (CMN-004).

use crate::error::{Error, ErrorKind, Result, u8_to_u16};

const POLY: u16 = 0x1021;

/// A CRC-16 value: the CRC register, a FECF, or a syndrome (CMN-001). Every `u16` is
/// one, so the type only keeps a CRC from being taken for a length or a count at compile time
/// (RS-020, API-004).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Crc16(u16);

impl Crc16 {
    /// The all-zero CRC: the syndrome of a frame in which no error is detected (CMN-003).
    pub const ZERO: Self = Self(0);

    /// The CRC-16 as carried on the wire or held in a register, such as the argument of a
    /// command; no check applies (CMN-001).
    #[must_use]
    pub const fn from_wire(value: u16) -> Self {
        Self(value)
    }

    /// The CRC-16 of two octets, MSB first, as in the FECF (CMN-003).
    #[must_use]
    pub const fn from_be_bytes(octets: [u8; 2]) -> Self {
        Self(u16::from_be_bytes(octets))
    }

    /// The numeric value.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }

    /// The two octets of the FECF, MSB first (CMN-003).
    #[must_use]
    pub const fn to_be_bytes(self) -> [u8; 2] {
        self.0.to_be_bytes()
    }
}

/// Initial CRC-16 register value (all ones, 132.0 §4.1.6.2; CMN-001).
pub const PRESET: Crc16 = Crc16(0xFFFF);

/// One bitwise CRC step for one octet.
const fn step_bitwise(mut crc: u16, octet: u8) -> u16 {
    crc ^= u8_to_u16(octet) << 8;
    let mut bit = 0_u8;
    // bound: exactly 8 passes; `bit` starts at 0 and rises by 1 each pass.
    while bit < 8 {
        crc = if crc & 0x8000 != 0 {
            (crc << 1) ^ POLY
        } else {
            crc << 1
        };
        // wrap: cannot overflow, loop guard ensures `bit < 8`
        bit = bit.wrapping_add(1);
    }
    crc
}

/// Updates an in-progress CRC-16 `crc` (initially [`PRESET`]) over `data`, bit by bit (CMN-001).
#[must_use]
pub const fn crc16_update_bitwise(crc: Crc16, data: &[u8]) -> Crc16 {
    let mut crc = crc.0;
    let mut rest = data;
    // bound: data.len() passes; each pass drops the first octet of `rest`.
    while let [octet, tail @ ..] = rest {
        crc = step_bitwise(crc, *octet);
        rest = tail;
    }
    Crc16(crc)
}

/// CRC-16 of `data`, computed bit by bit (CMN-001, CMN-004).
#[must_use]
pub const fn crc16_bitwise(data: &[u8]) -> Crc16 {
    crc16_update_bitwise(PRESET, data)
}

/// Lookup table: the CRC register contribution of each possible leading octet.
#[cfg(feature = "crc-table")]
static TABLE: [u16; 256] = {
    let mut table = [0_u16; 256];
    let mut i = 0_usize;
    // bound: exactly 256 passes; `i` starts at 0 and rises by 1 each pass.
    while i < 256 {
        #[expect(
            clippy::as_conversions,
            clippy::cast_possible_truncation,
            reason = "i < 256 fits in u8"
        )]
        let entry = step_bitwise(0, i as u8);
        #[expect(clippy::indexing_slicing, reason = "i < 256, the table length")]
        {
            table[i] = entry;
        }
        // wrap: cannot overflow, loop guard ensures `i < 256`
        i = i.wrapping_add(1);
    }
    table
};

/// Updates an in-progress CRC-16 `crc` (initially [`PRESET`]) over `data` with the 256-entry
/// table (CMN-001, CMN-004).
#[cfg(feature = "crc-table")]
#[must_use]
pub fn crc16_update_table(crc: Crc16, data: &[u8]) -> Crc16 {
    Crc16(data.iter().fold(crc.0, |crc, &octet| {
        let [hi, _] = crc.to_be_bytes();
        let index = usize::from(hi ^ octet);
        #[expect(
            clippy::indexing_slicing,
            reason = "a u8 index is always within the 256-entry table"
        )]
        let entry = TABLE[index];
        (crc << 8) ^ entry
    }))
}

/// CRC-16 of `data`, computed with the 256-entry table (CMN-001, CMN-004).
#[cfg(feature = "crc-table")]
#[must_use]
pub fn crc16_table(data: &[u8]) -> Crc16 {
    crc16_update_table(PRESET, data)
}

/// Updates an in-progress CRC-16 `crc` (initially [`PRESET`]) over `data` with the
/// implementation selected at build time (CMN-001, CMN-004).
#[must_use]
#[cfg_attr(
    not(feature = "crc-table"),
    expect(
        clippy::missing_const_for_fn,
        reason = "the `crc-table` path is not const, and `const` must not depend on a feature (RS-019)"
    )
)]
pub fn crc16_update(crc: Crc16, data: &[u8]) -> Crc16 {
    #[cfg(feature = "crc-table")]
    {
        crc16_update_table(crc, data)
    }
    #[cfg(not(feature = "crc-table"))]
    {
        crc16_update_bitwise(crc, data)
    }
}

/// CRC-16 of `data` with the implementation selected at build time (CMN-001, CMN-004).
#[must_use]
pub fn crc16(data: &[u8]) -> Crc16 {
    crc16_update(PRESET, data)
}

/// Splits a frame into the covered octets and its trailing FECF.
fn split_fecf(frame: &[u8]) -> Result<(&[u8], Crc16)> {
    let body_len = frame.len().checked_sub(2).ok_or(Error::incomplete(2))?;
    let (body, fecf) = frame.split_at(body_len);
    Ok((
        body,
        Crc16::from_be_bytes([
            fecf.first().copied().unwrap_or(0),
            fecf.get(1).copied().unwrap_or(0),
        ]),
    ))
}

/// Verifies the FECF in the last two octets of `frame` by recomputing the CRC over the rest
/// (CMN-003, method 1).
///
/// # Errors
/// `Incomplete` if `frame` is shorter than 2 octets; `CrcMismatch` if the FECF is wrong.
pub fn verify_fecf(frame: &[u8]) -> Result<()> {
    let (body, fecf) = split_fecf(frame)?;
    if crc16(body) == fecf {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::CrcMismatch))
    }
}

/// The error-detection syndrome over a whole frame including its FECF: zero exactly when no
/// error is detected (132.0 §4.1.6.3; CMN-003, method 2).
#[must_use]
pub fn syndrome(frame: &[u8]) -> Crc16 {
    crc16(frame)
}

/// Writes the FECF over all but the last two octets into the last two octets of `frame`.
///
/// # Errors
/// `BufferTooSmall` if `frame` is shorter than 2 octets.
pub fn write_fecf(frame: &mut [u8]) -> Result<()> {
    let body_len = frame
        .len()
        .checked_sub(2)
        .ok_or(Error::buffer_too_small(2))?;
    let (body, fecf) = frame.split_at_mut(body_len);
    fecf.copy_from_slice(&crc16(body).to_be_bytes());
    Ok(())
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::{
        Crc16, PRESET, crc16, crc16_bitwise, crc16_update, crc16_update_bitwise, syndrome,
        verify_fecf, write_fecf,
    };
    use crate::error::ErrorKind;

    #[test]
    fn check_value_and_incremental() {
        // req: CMN-001, CMN-002
        const _: () = assert!(crc16_bitwise(b"123456789").get() == 0x29B1);
        assert_eq!(crc16_bitwise(b"123456789"), Crc16::from_wire(0x29B1));
        assert_eq!(crc16(b"123456789"), Crc16::from_wire(0x29B1));
        assert_eq!(crc16(&[]), PRESET);
        let mid = crc16_update(PRESET, b"1234");
        assert_eq!(crc16_update(mid, b"56789"), Crc16::from_wire(0x29B1));
        assert_eq!(
            crc16_update_bitwise(crc16_update_bitwise(PRESET, b"1234"), b"56789"),
            Crc16::from_wire(0x29B1)
        );
    }

    #[test]
    fn crc16_is_a_distinct_type_over_the_wire_value() {
        // req: CMN-001, API-004
        assert_eq!(Crc16::from_wire(0x0C4F).get(), 0x0C4F);
        assert_ne!(Crc16::from_wire(1), Crc16::from_wire(2));
        assert_eq!(Crc16::from_wire(0x29B1).to_be_bytes(), [0x29, 0xB1]);
        assert_eq!(Crc16::from_be_bytes([0x29, 0xB1]), crc16(b"123456789"));
        assert_eq!(Crc16::ZERO.get(), 0);
    }

    #[test]
    fn fecf_write_verify_and_syndrome() {
        // req: CMN-003
        let mut frame = *b"123456789\0\0";
        write_fecf(&mut frame).unwrap();
        assert_eq!(&frame[9..], &[0x29, 0xB1]);
        assert_eq!(verify_fecf(&frame), Ok(()));
        assert_eq!(syndrome(&frame), Crc16::ZERO);
        frame[0] ^= 0x01;
        assert_eq!(
            verify_fecf(&frame).unwrap_err().kind(),
            ErrorKind::CrcMismatch
        );
        assert_ne!(syndrome(&frame), Crc16::ZERO);
        assert_eq!(
            verify_fecf(&[0x00]).unwrap_err().kind(),
            ErrorKind::Incomplete
        );
        assert_eq!(
            write_fecf(&mut [0x00]).unwrap_err().kind(),
            ErrorKind::BufferTooSmall
        );
    }
}
