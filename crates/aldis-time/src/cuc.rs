//! CCSDS Unsegmented Code, CUC (301.0 §3.2; TIME-010…TIME-016).
//!
//! Level 1 CUC counts TAI seconds from 1958 January 1. It is not UTC-based, and the library
//! applies no leap-second correction to it (TIME-014). Level 2 uses an agency-defined epoch;
//! Aldis treats its value the same way and does not interpret the epoch.

use core::num::NonZeroU128;

use aldis_core::time::Instant;
use aldis_core::{Error, ErrorKind, FieldId, Result};

use crate::field;
use crate::pfield::{PField, PFieldTail, TimeCodeId};
use crate::util::{low32, nonzero, octets, wide8};

/// Nanoseconds per second.
const NANOS: u32 = 1_000_000_000;

/// Nanoseconds per second as a divisor that cannot be zero.
const NANOS_DIVISOR: NonZeroU128 = nonzero!(NonZeroU128, 1_000_000_000);

/// Microseconds per second.
const MICROS: u64 = 1_000_000;

/// The epoch of a CUC code (301.0 §3.2.2, TIME-010, TIME-014).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CucEpoch {
    /// 1958 January 1 TAI, Level 1 (time code ID `001`) (301.0 §3.2.2, TIME-014).
    Tai1958,
    /// Agency-defined epoch, Level 2 (time code ID `010`) (301.0 §3.2.2).
    Agency,
}

/// CUC layout: epoch, coarse and fine octet counts, and the P-field details (301.0 §3.2.2;
/// TIME-010, TIME-013).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CucFormat {
    epoch: CucEpoch,
    coarse: u8,
    fine: u8,
    mission: u8,
    octet2: bool,
    tail: PFieldTail,
}

/// `OutOfRange` for `field` with its limit and the value found.
const fn range(field: FieldId, limit: u64, found: u64) -> Error {
    Error::out_of_range(field, limit, found)
}

impl CucFormat {
    /// Most coarse (basic time) octets: 4 in octet 1, 3 more in octet 2 (301.0 §3.2.2, TIME-010).
    pub const MAX_COARSE: u8 = 7;
    /// Most fine (fractional) octets: 3 in octet 1, 7 more in octet 2 (301.0 §3.2.2, TIME-010).
    pub const MAX_FINE: u8 = 10;

    /// A format with `coarse_octets` (1–7) and `fine_octets` (0–10). P-field octet 2 is used
    /// only when the counts need it (above 4 coarse or 3 fine octets).
    ///
    /// # Errors
    /// `OutOfRange` (`coarse_octets` or `fine_octets`) outside those ranges (301.0 §3.2.2,
    /// TIME-010).
    pub const fn new(epoch: CucEpoch, coarse_octets: u8, fine_octets: u8) -> Result<Self> {
        if coarse_octets == 0 || coarse_octets > Self::MAX_COARSE {
            // Report the violated bound: 1 for zero, the maximum otherwise (GEN-041).
            let limit = if coarse_octets == 0 {
                1
            } else {
                Self::MAX_COARSE
            };
            return Err(Error::out_of_range(
                field::COARSE_OCTETS,
                wide8(limit),
                wide8(coarse_octets),
            ));
        }
        if fine_octets > Self::MAX_FINE {
            return Err(Error::out_of_range(
                field::FINE_OCTETS,
                wide8(Self::MAX_FINE),
                wide8(fine_octets),
            ));
        }
        Ok(Self {
            epoch,
            coarse: coarse_octets,
            fine: fine_octets,
            mission: 0,
            octet2: coarse_octets > 4 || fine_octets > 3,
            tail: PFieldTail::EMPTY,
        })
    }

    /// The same format with the mission-defined bits of P-field octet 2 (0–3), which forces
    /// octet 2 (301.0 §3.2.2, TIME-013).
    ///
    /// # Errors
    /// `OutOfRange` (`mission_bits`) above 3.
    pub const fn with_mission_bits(self, bits: u8) -> Result<Self> {
        if bits > 0b11 {
            return Err(Error::out_of_range(field::MISSION_BITS, 3, wide8(bits)));
        }
        Ok(Self {
            mission: bits,
            octet2: true,
            ..self
        })
    }

    /// The same format with P-field octet 2 present even if the counts do not need it (301.0
    /// §3.2.2, TIME-013).
    #[must_use]
    pub const fn with_octet2(self) -> Self {
        Self {
            octet2: true,
            ..self
        }
    }

    /// The same format with undefined P-field octets after octet 2, which forces octet 2
    /// (301.0 §3.2.2, TIME-005).
    ///
    /// # Errors
    /// `InvalidField` (`pfield_tail`) if the tail is longer than 6 octets, which would make the
    /// P-field longer than 8.
    pub const fn with_tail(self, tail: PFieldTail) -> Result<Self> {
        if tail.len() > 6 {
            return Err(Error::new(ErrorKind::InvalidField).with_field(field::PFIELD_TAIL));
        }
        Ok(Self {
            tail,
            octet2: true,
            ..self
        })
    }

    /// The epoch (301.0 §3.2.2, TIME-010).
    #[must_use]
    pub const fn epoch(&self) -> CucEpoch {
        self.epoch
    }

    /// Number of coarse octets, 1–7 (301.0 §3.2.2, TIME-010).
    #[must_use]
    pub const fn coarse_octets(&self) -> u8 {
        self.coarse
    }

    /// Number of fine octets, 0–10 (301.0 §3.2.2, TIME-010).
    #[must_use]
    pub const fn fine_octets(&self) -> u8 {
        self.fine
    }

    /// Mission-defined bits of P-field octet 2 (301.0 §3.2.2, TIME-013).
    #[must_use]
    pub const fn mission_bits(&self) -> u8 {
        self.mission
    }

    /// Whether the P-field has octet 2 (301.0 §3.2.2, TIME-010).
    #[must_use]
    pub const fn has_octet2(&self) -> bool {
        self.octet2
    }

    /// Undefined P-field octets after octet 2 (301.0 §3.2.2, TIME-005).
    #[must_use]
    pub const fn tail(&self) -> PFieldTail {
        self.tail
    }

    /// T-field length in octets (301.0 §3.2.1, TIME-003).
    #[must_use]
    pub const fn t_len(&self) -> usize {
        // wrap: cannot overflow, `coarse <= 7` and `fine <= 10` so `t_len <= 17`
        octets(self.coarse).wrapping_add(octets(self.fine))
    }

    /// The largest coarse value the format's coarse octets hold: its low `coarse` octets all
    /// ones (301.0 §3.2.2, TIME-012). The shift is 8 to 56 for the 1 to 7 coarse octets the
    /// constructors allow, so it stays below 64 and the result is exact.
    pub(crate) fn coarse_max(&self) -> u64 {
        // wrap: cannot overflow, `self.coarse` is in `1..=7` so `8..=56` and `64 - 8*coarse` is `8..=56 < 64`
        u64::MAX.wrapping_shr(64_u32.wrapping_sub(u32::from(self.coarse).wrapping_mul(8)))
    }

    /// The bits of a left-aligned fraction that the format's fine octets hold: its top `fine`
    /// octets all ones, so a fraction has no bit below the resolution if it ANDs to itself
    /// (301.0 §3.2.1, TIME-011). The shift is 0 to 80 for the 0 to 10 fine octets the
    /// constructors allow, so it stays below 128 and the result is exact (0 for no fine octet).
    pub(crate) fn fine_mask(&self) -> u128 {
        // wrap: cannot overflow, `self.fine` is in `0..=10` so `8*fine` is `0..=80 < 128`
        !u128::MAX.wrapping_shr(u32::from(self.fine).wrapping_mul(8))
    }

    /// P-field length in octets: 1, or 2 plus the undefined tail with octet 2 (301.0 §3.2.2,
    /// TIME-003).
    pub(crate) const fn pfield_len(&self) -> usize {
        if self.octet2 {
            // wrap: cannot overflow, `self.tail.len() <= MAX_PFIELD_LEN - 2` (6)
            self.tail.len().wrapping_add(2)
        } else {
            1
        }
    }

    /// The P-field for this format (301.0 §3.2.2, TIME-010, TIME-013). Octet 1 carries as many
    /// coarse (up to 4) and fine (up to 3) octets as it can and octet 2 the rest. A received
    /// P-field that splits the counts differently decodes to the same format and re-encodes in this
    /// canonical form.
    #[must_use]
    pub fn pfield(&self) -> PField {
        let id = match self.epoch {
            CucEpoch::Tai1958 => TimeCodeId::CucLevel1,
            CucEpoch::Agency => TimeCodeId::CucLevel2,
        };
        let c1 = self.coarse.min(4);
        let f1 = self.fine.min(3);
        // wrap: cannot overflow, `self.coarse >= 1` so `c1` is in `1..=4`
        let first = (id.bits() << 4) | (c1.wrapping_sub(1) << 2) | f1;
        if self.has_octet2() {
            // wrap: cannot overflow, `c1 <= self.coarse` and `f1 <= self.fine` by `.min(...)`
            let octet2 = (self.coarse.wrapping_sub(c1) << 5)
                | (self.fine.wrapping_sub(f1) << 2)
                | self.mission;
            PField::build(first, &[octet2], self.tail)
        } else {
            PField::build(first, &[], PFieldTail::EMPTY)
        }
    }

    /// The format a CUC P-field describes; the caller has checked the time code ID.
    pub(crate) fn from_pfield(pfield: &PField) -> Self {
        let first = pfield.first();
        let epoch = match pfield.id() {
            TimeCodeId::CucLevel1 => CucEpoch::Tai1958,
            TimeCodeId::CucLevel2
            | TimeCodeId::Cds
            | TimeCodeId::Ccs
            | TimeCodeId::Agency
            | TimeCodeId::Reserved000
            | TimeCodeId::Reserved011
            | TimeCodeId::Reserved111 => CucEpoch::Agency,
        };
        // wrap: cannot overflow, 2-bit field `((first >> 2) & 0b11) <= 3` so `+ 1 <= 4`
        let coarse = ((first >> 2) & 0b11).wrapping_add(1);
        let fine = first & 0b11;
        match pfield.rest() {
            [] => Self {
                epoch,
                coarse,
                fine,
                mission: 0,
                octet2: false,
                tail: PFieldTail::EMPTY,
            },
            [octet2, tail @ ..] => Self {
                epoch,
                // wrap: cannot overflow, `coarse <= 4` and 2-bit extension `<= 3` so sum `<= 7`
                coarse: coarse.wrapping_add((octet2 >> 5) & 0b11),
                // wrap: cannot overflow, `fine <= 3` and 3-bit extension `<= 7` so sum `<= 10`
                fine: fine.wrapping_add((octet2 >> 2) & 0b111),
                mission: octet2 & 0b11,
                octet2: true,
                tail: PFieldTail::from_chain(tail),
            },
        }
    }
}

/// A CUC value: coarse time and a left-aligned binary fraction of the basic time unit (301.0
/// §3.2.1; TIME-011, M1 D2). Fraction bit 127 is worth ½; a format with `n` fine octets uses the
/// top `8n` bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct CucValue {
    coarse: u64,
    fine: u128,
}

impl CucValue {
    /// A value of `coarse` units and the left-aligned fraction `fine` (301.0 §3.2.1, TIME-011).
    #[must_use]
    pub const fn new(coarse: u64, fine: u128) -> Self {
        Self { coarse, fine }
    }

    /// Coarse time (301.0 §3.2.1, TIME-011).
    #[must_use]
    pub const fn coarse(&self) -> u64 {
        self.coarse
    }

    /// Left-aligned fraction (301.0 §3.2.1, TIME-011).
    #[must_use]
    pub const fn fine(&self) -> u128 {
        self.fine
    }

    /// The value as whole seconds and nanoseconds, truncated toward zero (301.0 §3.2.1, TIME-011).
    ///
    /// [`Cuc::from_seconds_nanos`] truncates too (OI-40), so a round trip never gives a later
    /// time. The round trip value → nanoseconds → value is exact if and only if the value is a
    /// multiple of 2⁻⁹ s: always with 0 or 1 fine octets (2⁻⁸ s is exactly 3 906 250 ns), and
    /// otherwise one unit of the last fine octet lower with 2 or 3 fine octets. With 4 or more
    /// fine octets, finer than a nanosecond, nanoseconds → value → nanoseconds gives the
    /// nanoseconds back if they are a multiple of 1 953 125 (2⁻⁹ s) and one fewer otherwise.
    ///
    /// The basic time unit is taken to be the second, the unit 301.0 §1.2 gives the CCSDS codes and
    /// §3.2.1 recommends; for a Level 2 code ([`CucEpoch::Agency`]) the result is the time in
    /// seconds only if the agency's unit is the second (TIME-011).
    #[must_use]
    pub fn to_seconds_nanos(&self) -> (u64, u32) {
        // floor(fine × 10⁹ / 2¹²⁸) from the two 64-bit halves; each product is below 2⁹⁴.
        let hi = self.fine >> 64;
        let lo = self.fine & u128::from(u64::MAX);
        let nanos = u128::from(NANOS);
        // wrap: cannot overflow, `hi < 2^64`, `lo < 2^64`, `nanos = 10^9 < 2^30`, so each product < 2^94 and sum < 2^94
        let sum = hi
            .wrapping_mul(nanos)
            .wrapping_add(lo.wrapping_mul(nanos) >> 64);
        // fine < 2¹²⁸, so sum >> 64 = floor(fine × 10⁹ / 2¹²⁸) is below 10⁹ < 2³²: `low32` keeps
        // all of it.
        (self.coarse, low32(sum >> 64))
    }
}

/// `OutOfRange` (`coarse`) unless `coarse` fits the format's coarse octets (TIME-012).
fn check_coarse(format: &CucFormat, coarse: u64) -> Result<()> {
    let max = format.coarse_max();
    if coarse > max {
        return Err(range(field::COARSE, max, coarse));
    }
    Ok(())
}

/// `micros` microseconds as nanoseconds.
///
/// # Errors
/// `OutOfRange` (`nanoseconds`) if the result does not fit `u32`; never for a value below 10⁶.
fn micros_to_nanos(micros: u64) -> Result<u32> {
    u32::try_from(micros.saturating_mul(1000))
        .map_err(|_| range(field::NANOSECONDS, u64::from(u32::MAX), micros))
}

/// A CUC time code: format and value (301.0 §3.2, TIME-010, TIME-011).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cuc {
    format: CucFormat,
    value: CucValue,
}

impl Cuc {
    /// A CUC code; the value must be representable in the format (301.0 §3.2.1; TIME-011,
    /// TIME-012).
    ///
    /// # Errors
    /// `OutOfRange` (`coarse`) if the coarse time needs more octets than the format has; it is
    /// never wrapped (TIME-012). `OutOfRange` (`fine`) if the fraction has bits below the
    /// format's resolution.
    pub fn new(format: CucFormat, value: CucValue) -> Result<Self> {
        check_coarse(&format, value.coarse)?;
        if value.fine & !format.fine_mask() != 0 {
            return Err(Error::new(ErrorKind::OutOfRange).with_field(field::FINE));
        }
        Ok(Self { format, value })
    }

    /// The code for `seconds` and `nanos` in `format`: the fraction is rounded **down** to the
    /// representable value at or below `nanos`, so the coarse time is always `seconds` (301.0
    /// §3.2.1; TIME-011, OI-40). Returns a [`Cuc`], so the fit to the format is established once
    /// (RS-020).
    ///
    /// The basic time unit is taken to be the second, the unit 301.0 §1.2 gives the CCSDS codes and
    /// §3.2.1 recommends; for a Level 2 code ([`CucEpoch::Agency`]) `seconds` and `nanos` give the
    /// time only if the agency's unit is the second (TIME-011).
    ///
    /// # Errors
    /// `OutOfRange` (`nanoseconds`) if `nanos` ≥ 10⁹; `OutOfRange` (`coarse`) if `seconds` does
    /// not fit the format (TIME-012).
    pub fn from_seconds_nanos(format: CucFormat, seconds: u64, nanos: u32) -> Result<Self> {
        if nanos >= NANOS {
            return Err(range(field::NANOSECONDS, 999_999_999, u64::from(nanos)));
        }
        check_coarse(&format, seconds)?;
        // nanos < 10⁹ < 2³⁰, so the shifted value stays below 2¹²⁸. The quotient is nanos / 10⁹
        // as a binary fraction of 98 bits (below 2⁹⁸, so shifting it by 30 does not overflow), and
        // the format has at most 80 fine bits: keeping its top bits is the truncation to the
        // format's resolution, the same as shifting nanos left by the fine bits first (OI-40).
        let fraction = (u128::from(nanos) << 98) / NANOS_DIVISOR;
        // The truncated fraction has no bits below the format's resolution.
        Ok(Self {
            format,
            value: CucValue {
                coarse: seconds,
                fine: (fraction << 30) & format.fine_mask(),
            },
        })
    }

    /// The code for the time `epoch_offset` seconds plus `instant` after the code's epoch: the
    /// coarse time is `epoch_offset` plus the whole seconds of `instant`, and the fraction is the
    /// remaining microseconds, rounded down like [`from_seconds_nanos`](Self::from_seconds_nanos)
    /// (301.0 §3.2.1; TIME-011, TIME-015, OI-40).
    ///
    /// `instant` counts microseconds from the caller's own epoch (API-003). `epoch_offset` is the
    /// coarse time, in the basic time unit of `format`, at which that epoch falls, so on-board
    /// time is T0 + `instant` with T0 = `epoch_offset`. Nothing is clamped or wrapped. The basic
    /// time unit is taken to be the second, as for `from_seconds_nanos` (TIME-011).
    ///
    /// # Errors
    /// `OutOfRange` (`coarse`) if `epoch_offset` plus the seconds of `instant` overflows `u64`
    /// (the limit is the largest offset that does not) or does not fit the format's coarse octets
    /// (TIME-012, TIME-015).
    pub fn from_instant(format: CucFormat, epoch_offset: u64, instant: Instant) -> Result<Self> {
        let micros = instant.as_micros();
        let seconds = micros / MICROS;
        let sub_micros = micros % MICROS;
        // wrap: cannot overflow, `seconds <= u64::MAX` so `u64::MAX - seconds` never underflows
        let coarse = epoch_offset
            .checked_add(seconds)
            .ok_or_else(|| range(field::COARSE, u64::MAX.wrapping_sub(seconds), epoch_offset))?;
        micros_to_nanos(sub_micros)
            .and_then(|nanos| Self::from_seconds_nanos(format, coarse, nanos))
    }

    /// The `Instant` of this code when the caller's epoch falls at coarse time `epoch_offset`:
    /// the microseconds from that epoch to the code, with the fraction truncated to whole
    /// microseconds; the counterpart of [`from_instant`](Self::from_instant) (301.0 §3.2.1;
    /// TIME-011, TIME-016).
    ///
    /// `epoch_offset` is T0, the coarse time in the basic time unit of the format at which the
    /// `Instant` clock reads zero, so the library subtracts the offset and the caller does not
    /// handle the epoch. The basic time unit is taken to be the second, as for
    /// [`to_seconds_nanos`](Self::to_seconds_nanos) (TIME-011). Nothing is clamped or wrapped.
    ///
    /// # Errors
    /// `OutOfRange` (`coarse`) if the code is before `epoch_offset` (the limit is the offset), or
    /// if the microseconds do not fit `u64` (the limit is the largest coarse time whose whole
    /// seconds do, which a fraction can still overflow) (TIME-016).
    pub fn to_instant(&self, epoch_offset: u64) -> Result<Instant> {
        let (seconds, nanos) = self.to_seconds_nanos();
        let after = seconds
            .checked_sub(epoch_offset)
            .ok_or_else(|| range(field::COARSE, epoch_offset, seconds))?;
        after
            .checked_mul(MICROS)
            .and_then(|micros| micros.checked_add(u64::from(nanos) / 1000))
            .map(Instant::from_micros)
            .ok_or_else(|| {
                range(
                    field::COARSE,
                    epoch_offset.saturating_add(u64::MAX / MICROS),
                    seconds,
                )
            })
    }

    /// The code as whole seconds and nanoseconds, truncated toward zero; the counterpart of
    /// [`from_seconds_nanos`](Self::from_seconds_nanos) (301.0 §3.2.1, TIME-011). See
    /// [`CucValue::to_seconds_nanos`].
    #[must_use]
    pub fn to_seconds_nanos(&self) -> (u64, u32) {
        self.value.to_seconds_nanos()
    }

    /// The format (301.0 §3.2, TIME-010, TIME-011).
    #[must_use]
    pub const fn format(&self) -> CucFormat {
        self.format
    }

    /// The value (301.0 §3.2, TIME-010, TIME-011).
    #[must_use]
    pub const fn value(&self) -> CucValue {
        self.value
    }

    /// The T-field octets; the first [`CucFormat::t_len`] are used.
    pub(crate) fn t_octets(&self) -> [u8; 17] {
        let mut out = [0_u8; 17];
        let coarse = self.value.coarse.to_be_bytes();
        let fine = self.value.fine.to_be_bytes();
        // wrap: cannot overflow, `self.format.coarse` is in `1..=7 <= 8`
        let skip = 8_usize.wrapping_sub(usize::from(self.format.coarse));
        let octets = coarse
            .iter()
            .skip(skip)
            .chain(fine.iter().take(usize::from(self.format.fine)));
        for (d, s) in out.iter_mut().zip(octets) {
            *d = *s;
        }
        out
    }

    /// Decodes a T-field of exactly [`CucFormat::t_len`] octets.
    pub(crate) fn from_t(format: CucFormat, t: &[u8]) -> Self {
        let co = usize::from(format.coarse);
        let coarse = t
            .iter()
            .take(co)
            .fold(0_u64, |acc, &b| (acc << 8) | u64::from(b));
        // The fine octets, left-aligned: the top octets of the 128-bit fraction.
        let mut be = [0_u8; 16];
        for (d, s) in be
            .iter_mut()
            .zip(t.iter().skip(co).take(usize::from(format.fine)))
        {
            *d = *s;
        }
        let fine = u128::from_be_bytes(be);
        Self {
            format,
            value: CucValue { coarse, fine },
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::{Cuc, CucEpoch, CucFormat, CucValue};
    use crate::pfield::PFieldTail;
    use aldis_core::ErrorKind;

    fn fmt(co: u8, fo: u8) -> CucFormat {
        CucFormat::new(CucEpoch::Tai1958, co, fo).unwrap()
    }

    #[test]
    fn masks_follow_the_octet_counts() {
        // req: TIME-012, TIME-011
        for co in 1..=CucFormat::MAX_COARSE {
            // The definition: the low `co` octets all ones.
            let mut be = [0_u8; 8];
            for octet in be.iter_mut().rev().take(usize::from(co)) {
                *octet = u8::MAX;
            }
            assert_eq!(fmt(co, 0).coarse_max(), u64::from_be_bytes(be), "{co}");
        }
        for fo in 0..=CucFormat::MAX_FINE {
            // The definition: the top `fo` octets all ones.
            let mut be = [0_u8; 16];
            for octet in be.iter_mut().take(usize::from(fo)) {
                *octet = u8::MAX;
            }
            assert_eq!(fmt(1, fo).fine_mask(), u128::from_be_bytes(be), "{fo}");
        }
    }

    #[test]
    fn nanoseconds_truncate_to_the_fine_octets() {
        // req: TIME-011, OI-40
        let edges = [0, 1, 999_999_999, 500_000_000, 3_906_250, 1_953_125];
        let spread =
            (0..2000_u32).map(|i| i.wrapping_mul(499_979).wrapping_add(i * i) % 1_000_000_000);
        let nanos = edges.into_iter().chain(spread);
        for fo in 0..=CucFormat::MAX_FINE {
            let bits = u32::from(fo) * 8;
            for n in nanos.clone() {
                // The definition: scale by 2^bits, divide by 10^9, then left-align.
                let raw = (u128::from(n) << bits) / 1_000_000_000;
                let fine = if fo == 0 { 0 } else { raw << (128 - bits) };
                let code = Cuc::from_seconds_nanos(fmt(1, fo), 1, n).unwrap();
                assert_eq!(code.value().fine(), fine, "{fo} fine octets, {n} ns");
            }
        }
    }

    #[test]
    fn format_limits_and_accessors() {
        // req: TIME-010, TIME-013
        for (co, fo) in [(0, 0), (8, 0), (1, 11)] {
            assert_eq!(
                CucFormat::new(CucEpoch::Agency, co, fo).unwrap_err().kind(),
                ErrorKind::OutOfRange
            );
        }
        assert_eq!(
            fmt(1, 0).with_mission_bits(4).unwrap_err().kind(),
            ErrorKind::OutOfRange
        );
        let tail6 = PFieldTail::new(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x00]).unwrap();
        assert_eq!(
            fmt(1, 0).with_tail(tail6).map(|f| f.tail()),
            Ok(tail6),
            "6 octets fit"
        );
        let tail7 = PFieldTail::new(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00]).unwrap();
        assert_eq!(
            fmt(1, 0).with_tail(tail7).unwrap_err().kind(),
            ErrorKind::InvalidField
        );
        let f = fmt(3, 2).with_mission_bits(2).unwrap();
        assert_eq!(
            (
                f.epoch(),
                f.coarse_octets(),
                f.fine_octets(),
                f.mission_bits()
            ),
            (CucEpoch::Tai1958, 3, 2, 2)
        );
        assert!(f.has_octet2() && f.tail().is_empty());
        assert_eq!(f.t_len(), 5);
        assert!(!fmt(4, 3).has_octet2());
        assert!(
            fmt(5, 0).has_octet2()
                && fmt(1, 4).has_octet2()
                && fmt(1, 0).with_octet2().has_octet2()
        );
        let t = PFieldTail::new(&[0x01]).unwrap();
        let ft = fmt(1, 0).with_tail(t).unwrap();
        assert!(ft.has_octet2() && ft.tail() == t);
    }

    #[test]
    fn errors_report_the_violated_bound() {
        // req: TIME-010, GEN-041
        use aldis_core::ErrorDetail;
        for (co, fo, expected, found) in [(0, 0, 1, 0), (8, 0, 7, 8), (1, 11, 10, 11)] {
            let e = CucFormat::new(CucEpoch::Tai1958, co, fo).unwrap_err();
            assert_eq!(
                e.detail(),
                ErrorDetail::Expected { expected, found },
                "{co} {fo}"
            );
        }
    }

    #[test]
    fn pfield_round_trip() {
        // req: TIME-001, TIME-010, TIME-013
        let tail = PFieldTail::new(&[0x80, 0x05]).unwrap();
        for epoch in [CucEpoch::Tai1958, CucEpoch::Agency] {
            for co in 1..=7 {
                for fo in 0..=10 {
                    let f = CucFormat::new(epoch, co, fo).unwrap();
                    for f in [
                        f,
                        f.with_octet2(),
                        f.with_mission_bits(3).unwrap(),
                        f.with_tail(tail).unwrap(),
                    ] {
                        assert_eq!(CucFormat::from_pfield(&f.pfield()), f, "{f:?}");
                    }
                }
            }
        }
        assert_eq!(fmt(4, 2).pfield().first(), 0x1E);
    }

    #[test]
    fn from_instant() {
        // req: TIME-011, TIME-012, TIME-015
        use aldis_core::time::Instant;
        let f = fmt(4, 2);
        // The scenario's T0 and a multiple of 125 000 us: exact in 2 fine octets.
        let c = Cuc::from_instant(f, 2_100_000_000, Instant::from_micros(3_125_000)).unwrap();
        assert_eq!(c.value().coarse(), 2_100_000_003);
        assert_eq!(c.value().fine(), 1_u128 << 125);
        assert_eq!(c.to_seconds_nanos(), (2_100_000_003, 125_000_000));
        // Same result as the split by hand.
        for micros in [0, 1, 999_999, 1_000_000, 123_456_789, 4_000_000_000_000] {
            let (s, us) = (micros / 1_000_000, micros % 1_000_000);
            assert_eq!(
                Cuc::from_instant(f, 7, Instant::from_micros(micros)),
                Cuc::from_seconds_nanos(f, 7 + s, u32::try_from(us * 1000).unwrap()),
                "{micros}"
            );
        }
        // The fraction rounds down.
        let c = Cuc::from_instant(fmt(4, 0), 0, Instant::from_micros(999_999)).unwrap();
        assert_eq!((c.value().coarse(), c.value().fine()), (0, 0));
        // The largest value that fits 4 coarse octets, and one second more.
        let max = u64::from(u32::MAX);
        assert!(Cuc::from_instant(f, max - 1, Instant::from_micros(1_999_999)).is_ok());
        let e = Cuc::from_instant(f, max - 1, Instant::from_micros(2_000_000)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::OutOfRange);
        assert_eq!(e.field(), Some(crate::field::COARSE));
        // A u64 overflow of the sum is an error too, even with 7 coarse octets.
        let e =
            Cuc::from_instant(fmt(7, 0), u64::MAX, Instant::from_micros(1_000_000)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::OutOfRange);
        assert_eq!(e.field(), Some(crate::field::COARSE));
        // The helper's error path, which no Instant reaches.
        assert_eq!(super::micros_to_nanos(999_999), Ok(999_999_000));
        let e = super::micros_to_nanos(5_000_000).unwrap_err();
        assert_eq!(e.field(), Some(crate::field::NANOSECONDS));
        // The largest Instant with a zero offset.
        let c = Cuc::from_instant(fmt(7, 0), 0, Instant::from_micros(u64::MAX)).unwrap();
        assert_eq!(c.value().coarse(), u64::MAX / 1_000_000);
    }

    #[test]
    fn to_instant() {
        // req: TIME-016
        use aldis_core::time::Instant;
        let f = fmt(4, 2);
        let t0 = 2_100_000_000;
        let c = Cuc::from_instant(f, t0, Instant::from_micros(3_125_000)).unwrap();
        assert_eq!(c.to_instant(t0), Ok(Instant::from_micros(3_125_000)));
        // The code at T0 is the zero Instant; the fraction truncates to whole microseconds.
        let c = Cuc::from_seconds_nanos(fmt(4, 3), t0, 0).unwrap();
        assert_eq!(c.to_instant(t0), Ok(Instant::from_micros(0)));
        let c = Cuc::from_seconds_nanos(fmt(4, 3), t0 + 1, 1_999).unwrap();
        assert_eq!(c.to_instant(t0), Ok(Instant::from_micros(1_000_001)));
        // Before T0.
        let c = Cuc::from_seconds_nanos(f, t0 - 1, 999_000_000).unwrap();
        let e = c.to_instant(t0).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::OutOfRange);
        assert_eq!(e.field(), Some(crate::field::COARSE));
        // The largest second that Instant microseconds hold, with its largest fraction.
        let max = u64::MAX / 1_000_000;
        let c = Cuc::from_seconds_nanos(fmt(7, 0), max, 0).unwrap();
        assert_eq!(c.to_instant(0), Ok(Instant::from_micros(max * 1_000_000)));
        // u64::MAX is 551 615 us into the next second after max seconds.
        let c = Cuc::from_seconds_nanos(fmt(7, 1), max, 550_781_250).unwrap();
        assert_eq!(
            c.to_instant(0),
            Ok(Instant::from_micros(max * 1_000_000 + 550_781))
        );
        let c = Cuc::from_seconds_nanos(fmt(7, 1), max, 554_687_500).unwrap();
        assert!(c.to_instant(0).is_err());
        // One second more overflows.
        let c = Cuc::from_seconds_nanos(fmt(7, 0), max + 1, 0).unwrap();
        let e = c.to_instant(0).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::OutOfRange);
        assert_eq!(e.field(), Some(crate::field::COARSE));
        // The offset moves the limit.
        let c = Cuc::from_seconds_nanos(fmt(7, 0), max + 5, 0).unwrap();
        assert_eq!(c.to_instant(5), Ok(Instant::from_micros(max * 1_000_000)));
        let c = Cuc::from_seconds_nanos(fmt(7, 0), max + 6, 0).unwrap();
        assert!(c.to_instant(5).is_err());
    }

    #[test]
    fn nanosecond_conversions() {
        // req: TIME-011, TIME-012
        assert_eq!(
            CucValue::new(7, 1 << 127).to_seconds_nanos(),
            (7, 500_000_000)
        );
        assert_eq!(
            CucValue::new(0, u128::MAX).to_seconds_nanos(),
            (0, 999_999_999)
        );
        assert_eq!(CucValue::default().to_seconds_nanos(), (0, 0));
        let c = Cuc::from_seconds_nanos(fmt(1, 1), 5, 999_999_999).unwrap();
        assert_eq!(
            (c.format(), c.value().coarse(), c.value().fine()),
            (fmt(1, 1), 5, 0xFF << 120),
            "the fraction rounds down and never carries (OI-40)"
        );
        let top = Cuc::from_seconds_nanos(fmt(1, 1), 255, 999_999_999).unwrap();
        assert_eq!(
            (top.value().coarse(), top.value().fine()),
            (255, 0xFF << 120)
        );
        let v = Cuc::from_seconds_nanos(fmt(1, 0), 5, 999_999_999)
            .unwrap()
            .value();
        assert_eq!(
            (v.coarse(), v.fine()),
            (5, 0),
            "no fine octets: any fraction rounds down"
        );
        let v = Cuc::from_seconds_nanos(fmt(1, 10), 0, 1).unwrap().value();
        assert_eq!(v.fine(), 0x0004_4B82_FA09_B5A5 << 48, "1 ns in 10 octets");
        assert_eq!(
            Cuc::from_seconds_nanos(fmt(1, 0), 5, 0)
                .unwrap()
                .value()
                .coarse(),
            5
        );
        let e = Cuc::from_seconds_nanos(fmt(7, 1), u64::MAX, 999_999_999).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::OutOfRange);
        let e = Cuc::from_seconds_nanos(fmt(7, 1), 0, 1_000_000_000).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::OutOfRange);
        let e = Cuc::from_seconds_nanos(fmt(1, 0), 256, 0).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::OutOfRange);
        assert_eq!(
            Cuc::from_seconds_nanos(fmt(7, 0), 1 << 56, 0)
                .unwrap_err()
                .kind(),
            ErrorKind::OutOfRange
        );
        assert!(Cuc::from_seconds_nanos(fmt(7, 0), (1 << 56) - 1, 0).is_ok());
    }

    #[test]
    fn cuc_round_trips_through_seconds_and_nanos() {
        // req: TIME-011
        let full = Cuc::from_seconds_nanos(fmt(1, 1), 5, 999_999_999).unwrap();
        assert_eq!(full.to_seconds_nanos(), (5, 996_093_750));
        let half = Cuc::from_seconds_nanos(fmt(1, 1), 5, 500_000_000).unwrap();
        assert_eq!(half.to_seconds_nanos(), (5, 500_000_000));
        assert_eq!(half.to_seconds_nanos(), half.value().to_seconds_nanos());
    }

    #[test]
    fn value_round_trip_is_exact_only_on_multiples_of_2_pow_minus_9() {
        // req: TIME-011
        // Every 1- and 2-octet fraction: CucValue → ns → CucValue gives the value back exactly
        // when it is a multiple of 2⁻⁹ s, and otherwise one unit of the last octet less.
        for fo in [1_u8, 2] {
            let bits = u32::from(fo) * 8;
            for raw in 0_u128..1 << bits {
                let fine = raw << (128 - bits);
                let (s, ns) = CucValue::new(9, fine).to_seconds_nanos();
                let back = Cuc::from_seconds_nanos(fmt(1, fo), s, ns).unwrap().value();
                let exact = bits <= 9 || raw.is_multiple_of(1 << (bits - 9));
                let expected = if exact { raw } else { raw - 1 };
                assert_eq!(
                    back,
                    CucValue::new(9, expected << (128 - bits)),
                    "{fo} {raw}"
                );
            }
        }
    }

    #[test]
    fn nanosecond_round_trip_is_one_short_off_multiples_of_2_pow_minus_9() {
        // req: TIME-011
        // With 4 or more fine octets, ns → CucValue → ns gives the nanoseconds back when they are
        // a multiple of 1 953 125 (2⁻⁹ s), and otherwise one fewer.
        for fo in [4_u8, 7, 10] {
            for ns in (0..2_000_000).chain(998_000_000..1_000_000_000).step_by(7) {
                let back = Cuc::from_seconds_nanos(fmt(1, fo), 3, ns)
                    .unwrap()
                    .to_seconds_nanos();
                let expected = if ns.is_multiple_of(1_953_125) {
                    ns
                } else {
                    ns - 1
                };
                assert_eq!(back, (3, expected), "{fo} {ns}");
            }
            for k in 0..512 {
                let ns = k * 1_953_125;
                let c = Cuc::from_seconds_nanos(fmt(1, fo), 3, ns).unwrap();
                assert_eq!(c.to_seconds_nanos(), (3, ns), "{fo} {k}");
            }
        }
    }

    #[test]
    fn cuc_checks_the_value() {
        // req: TIME-012
        assert_eq!(
            Cuc::new(fmt(1, 0), CucValue::new(256, 0))
                .unwrap_err()
                .kind(),
            ErrorKind::OutOfRange
        );
        assert_eq!(
            Cuc::new(fmt(1, 1), CucValue::new(0, 1 << 119))
                .unwrap_err()
                .kind(),
            ErrorKind::OutOfRange
        );
        assert_eq!(
            Cuc::new(fmt(1, 0), CucValue::new(0, 1)).unwrap_err().kind(),
            ErrorKind::OutOfRange
        );
        let c = Cuc::new(fmt(2, 1), CucValue::new(0x0102, 3 << 120)).unwrap();
        assert_eq!((c.format(), c.value().coarse()), (fmt(2, 1), 0x0102));
        assert_eq!(c.t_octets()[..3], [1, 2, 3]);
        assert_eq!(Cuc::from_t(fmt(2, 1), &[1, 2, 3]), c);
        let full = Cuc::new(fmt(7, 10), CucValue::new((1 << 56) - 1, u128::MAX << 48)).unwrap();
        assert_eq!(Cuc::from_t(fmt(7, 10), &full.t_octets()), full);
    }
}
