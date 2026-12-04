//! CCSDS Day Segmented Code, CDS (301.0 §3.3, Annex A; TIME-020…TIME-022).
//!
//! CDS is UTC-based: the milliseconds-of-day segment runs to 86 400 999 on a day with a
//! positive leap second. Leap-second handling is the caller's responsibility; metal-ccsds checks
//! only the counter ranges (TIME-022, `docs/standards/time-codes.md` §6).

use ccsds_core::{Error, ErrorKind, Result};

use crate::field;
use crate::pfield::{PField, PFieldTail, TimeCodeId};
use crate::util::{bounded, reduced, wide, widen16};

/// Milliseconds of day allow one positive leap second: 0 to 86 400 999 (301.0 Annex A, TIME-021).
pub const MAX_MS_OF_DAY: u32 = 86_400_999;

bounded!(
    /// Milliseconds of day, 0 to 86 400 999: one positive leap second is allowed (301.0 Annex
    /// A, TIME-021).
    MsOfDay,
    u32,
    field::MS_OF_DAY,
    0,
    86_400_999
);
bounded!(
    /// Microseconds of millisecond, 0–999 (301.0 Annex A, TIME-021).
    Micros,
    u16,
    field::SUBMS,
    0,
    999
);
bounded!(
    /// Picoseconds of millisecond, 0–999 999 999 (301.0 Annex A, TIME-021).
    Picos,
    u32,
    field::SUBMS,
    0,
    999_999_999
);
reduced!(MsOfDay, u32, 86_400_999);
reduced!(Micros, u16, 999);
reduced!(Picos, u32, 999_999_999);

/// The submillisecond segment of a CDS value; its resolution must match the format's
/// (301.0 §3.3.1, TIME-020).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubMillis {
    /// No submillisecond segment.
    None,
    /// Microseconds of the millisecond.
    Micros(Micros),
    /// Picoseconds of the millisecond.
    Picos(Picos),
}

impl SubMillis {
    /// The resolution this segment has (301.0 §3.3.2 bits 6–7, TIME-020).
    #[must_use]
    pub const fn resolution(self) -> CdsSubMs {
        match self {
            Self::None => CdsSubMs::None,
            Self::Micros(_) => CdsSubMs::Micros,
            Self::Picos(_) => CdsSubMs::Picos,
        }
    }

    /// The segment value: microseconds, picoseconds, or 0 (301.0 §3.3.1, TIME-021).
    #[must_use]
    pub const fn get(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Micros(us) => widen16(us.get()),
            Self::Picos(ps) => ps.get(),
        }
    }
}

/// The epoch of a CDS code (301.0 §3.3.2 bit 4, TIME-020).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CdsEpoch {
    /// 1958 January 1 (Level 1) (301.0 §3.3.2).
    Ccsds1958,
    /// Agency-defined epoch (Level 2) (301.0 §3.3.2).
    Agency,
}

/// Length of the day segment (301.0 §3.3.2 bit 5, TIME-020).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CdsDayLen {
    /// 16-bit day count (301.0 §3.3.2, TIME-020).
    Bits16,
    /// 24-bit day count (301.0 §3.3.2, TIME-020).
    Bits24,
}

/// Resolution of the submillisecond segment (301.0 §3.3.2 bits 6–7). Code `11` is reserved and
/// is an error in both modes (TIME-020).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CdsSubMs {
    /// No submillisecond segment (301.0 §3.3.2, TIME-020).
    None,
    /// 16-bit microseconds of millisecond, 0–999 (301.0 Annex A, TIME-020).
    Micros,
    /// 32-bit picoseconds of millisecond, 0–999 999 999 (301.0 Annex A, TIME-020).
    Picos,
}

impl CdsSubMs {
    /// Segment length in octets.
    const fn octets(self) -> usize {
        match self {
            Self::None => 0,
            Self::Micros => 2,
            Self::Picos => 4,
        }
    }

    /// Largest valid segment value (301.0 Annex A, TIME-021).
    #[must_use]
    pub const fn max(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Micros => 999,
            Self::Picos => 999_999_999,
        }
    }
}

/// CDS layout (301.0 §3.3.2, TIME-020).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CdsFormat {
    epoch: CdsEpoch,
    day: CdsDayLen,
    subms: CdsSubMs,
    tail: PFieldTail,
}

impl CdsFormat {
    /// A format; every combination of day length and resolution is valid (301.0 §3.3.2, TIME-020).
    #[must_use]
    pub const fn new(epoch: CdsEpoch, day: CdsDayLen, subms: CdsSubMs) -> Self {
        Self {
            epoch,
            day,
            subms,
            tail: PFieldTail::EMPTY,
        }
    }

    /// The same format with undefined P-field octets after octet 1 (301.0 §3.3.2, TIME-005).
    #[must_use]
    pub const fn with_tail(self, tail: PFieldTail) -> Self {
        Self { tail, ..self }
    }

    /// The epoch (301.0 §3.3.2, TIME-020).
    #[must_use]
    pub const fn epoch(&self) -> CdsEpoch {
        self.epoch
    }

    /// The day segment length (301.0 §3.3.2, TIME-020).
    #[must_use]
    pub const fn day_len(&self) -> CdsDayLen {
        self.day
    }

    /// The submillisecond resolution (301.0 §3.3.2, TIME-020).
    #[must_use]
    pub const fn subms(&self) -> CdsSubMs {
        self.subms
    }

    /// Undefined P-field octets (301.0 §3.3.2, TIME-005).
    #[must_use]
    pub const fn tail(&self) -> PFieldTail {
        self.tail
    }

    /// Day segment length in octets.
    const fn day_octets(&self) -> usize {
        match self.day {
            CdsDayLen::Bits16 => 2,
            CdsDayLen::Bits24 => 3,
        }
    }

    /// T-field length in octets (301.0 §3.3.1, TIME-003).
    #[must_use]
    pub const fn t_len(&self) -> usize {
        // wrap: cannot overflow, `day_octets` (2..=3) + 4 + `subms.octets()` (0..=4) <= 11
        self.day_octets()
            .wrapping_add(4)
            .wrapping_add(self.subms.octets())
    }

    /// P-field length in octets: octet 1 and the undefined tail (301.0 §3.3.2, TIME-003).
    pub(crate) const fn pfield_len(&self) -> usize {
        // wrap: cannot overflow, `self.tail.len() <= MAX_PFIELD_LEN - 1` (7)
        self.tail.len().wrapping_add(1)
    }

    /// The P-field for this format (301.0 §3.3.2, TIME-020).
    #[must_use]
    pub fn pfield(&self) -> PField {
        let epoch = match self.epoch {
            CdsEpoch::Ccsds1958 => 0,
            CdsEpoch::Agency => 0b1000,
        };
        let day = match self.day {
            CdsDayLen::Bits16 => 0,
            CdsDayLen::Bits24 => 0b0100,
        };
        let subms = match self.subms {
            CdsSubMs::None => 0b00,
            CdsSubMs::Micros => 0b01,
            CdsSubMs::Picos => 0b10,
        };
        PField::build(
            (TimeCodeId::Cds.bits() << 4) | epoch | day | subms,
            &[],
            self.tail,
        )
    }

    /// The format a CDS P-field describes.
    ///
    /// # Errors
    /// `ReservedValue` (`subms`) for submillisecond code `11`, in both modes (TIME-020).
    pub(crate) fn from_pfield(pfield: &PField) -> Result<Self> {
        let first = pfield.first();
        let subms = match first & 0b11 {
            0b00 => CdsSubMs::None,
            0b01 => CdsSubMs::Micros,
            0b10 => CdsSubMs::Picos,
            _ => {
                return Err(Error::new(ErrorKind::ReservedValue).with_field(field::SUBMS));
            }
        };
        Ok(Self {
            epoch: if first & 0b1000 == 0 {
                CdsEpoch::Ccsds1958
            } else {
                CdsEpoch::Agency
            },
            day: if first & 0b0100 == 0 {
                CdsDayLen::Bits16
            } else {
                CdsDayLen::Bits24
            },
            subms,
            tail: PFieldTail::from_chain(pfield.rest()),
        })
    }
}

/// A CDS value (301.0 §3.3.1, TIME-020, TIME-021).
///
/// The millisecond and submillisecond fields hold only values 301.0 allows; whether the value
/// fits a particular [`CdsFormat`] (day segment length and resolution) is checked by
/// [`Cds::new`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CdsValue {
    /// Days since the epoch (301.0 §3.3.1, Annex A; TIME-020).
    pub day: u32,
    /// Milliseconds of the day (301.0 Annex A, TIME-021).
    pub ms_of_day: MsOfDay,
    /// Microseconds or picoseconds of the millisecond, or none (301.0 Annex A, TIME-021).
    pub subms: SubMillis,
}

/// The next `n` octets of `octets` as a big-endian `u32`; fewer octets than `n` leave the high
/// octets zero. Callers pass `n` ≤ 4 (301.0 §3.3.1, TIME-020).
fn take_be<'a>(octets: &mut impl Iterator<Item = &'a u8>, n: usize) -> u32 {
    octets
        .by_ref()
        .take(n)
        .fold(0_u32, |acc, &b| (acc << 8) | u32::from(b))
}

/// The next two octets of `octets` as a big-endian `u16`: the width of the microsecond segment
/// (301.0 Annex A, TIME-021).
fn take_be16<'a>(octets: &mut impl Iterator<Item = &'a u8>) -> u16 {
    octets
        .by_ref()
        .take(2)
        .fold(0_u16, |acc, &b| (acc << 8) | u16::from(b))
}

/// A CDS time code: a format and a value that fits it (301.0 §3.3, TIME-020…TIME-022).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cds {
    format: CdsFormat,
    value: CdsValue,
}

impl Cds {
    /// A CDS code from a format and a value that fits it. The fields of `value` are valid by
    /// construction; only the fit to `format` is checked here (301.0 §3.3.1; TIME-020, TIME-021).
    ///
    /// # Errors
    /// `OutOfRange` (`cds_day`) if the day does not fit the 16- or 24-bit day segment;
    /// `InvalidField` (`subms`) if the value's submillisecond resolution is not the format's.
    pub const fn new(format: CdsFormat, value: CdsValue) -> Result<Self> {
        let max_day = match format.day {
            CdsDayLen::Bits16 => 0xFFFF,
            CdsDayLen::Bits24 => 0xFF_FFFF,
        };
        if value.day > max_day {
            return Err(Error::out_of_range(
                field::CDS_DAY,
                wide(max_day),
                wide(value.day),
            ));
        }
        if !matches!(
            (value.subms, format.subms),
            (SubMillis::None, CdsSubMs::None)
                | (SubMillis::Micros(_), CdsSubMs::Micros)
                | (SubMillis::Picos(_), CdsSubMs::Picos)
        ) {
            return Err(Error::new(ErrorKind::InvalidField).with_field(field::SUBMS));
        }
        Ok(Self { format, value })
    }

    /// The format (301.0 §3.3, TIME-020, TIME-021).
    #[must_use]
    pub const fn format(&self) -> CdsFormat {
        self.format
    }

    /// The value (301.0 §3.3, TIME-020, TIME-021).
    #[must_use]
    pub const fn value(&self) -> CdsValue {
        self.value
    }

    /// The T-field octets; the first [`CdsFormat::t_len`] are used.
    pub(crate) fn t_octets(&self) -> [u8; 11] {
        let mut out = [0_u8; 11];
        let day = self.value.day.to_be_bytes();
        let ms = self.value.ms_of_day.get().to_be_bytes();
        let sub = self.value.subms.get().to_be_bytes();
        // wrap: cannot overflow, `day_octets()` is 2 or 3 and `subms.octets()` is 0, 2, or 4 (all <= 4)
        let octets = day
            .iter()
            .skip(4_usize.wrapping_sub(self.format.day_octets()))
            .chain(ms.iter())
            .chain(
                sub.iter()
                    .skip(4_usize.wrapping_sub(self.format.subms.octets())),
            );
        for (d, s) in out.iter_mut().zip(octets) {
            *d = *s;
        }
        out
    }

    /// Decodes a T-field of exactly [`CdsFormat::t_len`] octets, parsing each segment into its
    /// type; the ranges apply in both modes (TIME-021).
    ///
    /// # Errors
    /// `OutOfRange` (`day`, `ms_of_day`, or `subms`) for a segment outside its range.
    pub(crate) fn from_t(format: CdsFormat, t: &[u8]) -> Result<Self> {
        let mut octets = t.iter();
        let day = take_be(&mut octets, format.day_octets());
        let ms_of_day = MsOfDay::try_from(take_be(&mut octets, 4))?;
        // Each sub-millisecond segment is read at its own width, so `Micros` gets its two octets
        // as a `u16` and no narrowing is needed.
        let subms = match format.subms {
            CdsSubMs::None => SubMillis::None,
            CdsSubMs::Micros => SubMillis::Micros(Micros::try_from(take_be16(&mut octets))?),
            CdsSubMs::Picos => SubMillis::Picos(Picos::try_from(take_be(&mut octets, 4))?),
        };
        // The day has at most the format's octets, and the resolution comes from the format.
        Ok(Self {
            format,
            value: CdsValue {
                day,
                ms_of_day,
                subms,
            },
        })
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::{
        Cds, CdsDayLen, CdsEpoch, CdsFormat, CdsSubMs, CdsValue, MAX_MS_OF_DAY, Micros, MsOfDay,
        Picos, SubMillis,
    };
    use crate::field;
    use crate::pfield::{PField, PFieldTail};
    use ccsds_core::{ErrorDetail, ErrorKind};

    const SUBMS: [CdsSubMs; 3] = [CdsSubMs::None, CdsSubMs::Micros, CdsSubMs::Picos];

    fn max_subms(resolution: CdsSubMs) -> SubMillis {
        match resolution {
            CdsSubMs::None => SubMillis::None,
            CdsSubMs::Micros => SubMillis::Micros(Micros::new(Micros::MAX).unwrap()),
            CdsSubMs::Picos => SubMillis::Picos(Picos::new(Picos::MAX).unwrap()),
        }
    }

    #[test]
    fn formats_round_trip_through_the_pfield() {
        // req: TIME-020, TIME-001
        let tail = PFieldTail::new(&[0x7F]).unwrap();
        for epoch in [CdsEpoch::Ccsds1958, CdsEpoch::Agency] {
            for day in [CdsDayLen::Bits16, CdsDayLen::Bits24] {
                for subms in SUBMS {
                    let f = CdsFormat::new(epoch, day, subms);
                    assert_eq!((f.epoch(), f.day_len(), f.subms()), (epoch, day, subms));
                    for f in [f, f.with_tail(tail)] {
                        assert_eq!(CdsFormat::from_pfield(&f.pfield()), Ok(f));
                    }
                }
            }
        }
        let f = CdsFormat::new(CdsEpoch::Ccsds1958, CdsDayLen::Bits24, CdsSubMs::Picos);
        assert_eq!(
            (f.t_len(), f.tail(), f.pfield().first()),
            (11, PFieldTail::EMPTY, 0x46)
        );
        let e = CdsFormat::from_pfield(&PField::parse(&[0x43]).unwrap()).unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (ErrorKind::ReservedValue, Some(field::SUBMS))
        );
        assert_eq!(SUBMS.map(CdsSubMs::max), [0, 999, 999_999_999]);
    }

    #[test]
    fn segments_hold_only_valid_values() {
        // req: TIME-021, GEN-041
        assert_eq!(
            MsOfDay::new(MAX_MS_OF_DAY).map(MsOfDay::get),
            Some(MAX_MS_OF_DAY)
        );
        assert_eq!(MsOfDay::new(MAX_MS_OF_DAY + 1), None);
        assert_eq!(
            (Micros::new(999).map(u16::from), Micros::new(1000)),
            (Some(999), None)
        );
        assert_eq!(Picos::new(1_000_000_000), None);
        for (e, field, expected, found) in [
            (
                MsOfDay::try_from(86_401_000).unwrap_err(),
                field::MS_OF_DAY,
                86_400_999,
                86_401_000,
            ),
            (Micros::try_from(1000).unwrap_err(), field::SUBMS, 999, 1000),
            (
                Picos::try_from(1_000_000_000).unwrap_err(),
                field::SUBMS,
                999_999_999,
                1_000_000_000,
            ),
        ] {
            assert_eq!((e.kind(), e.field()), (ErrorKind::OutOfRange, Some(field)));
            assert_eq!(e.detail(), ErrorDetail::Expected { expected, found });
        }
        for resolution in SUBMS {
            let s = max_subms(resolution);
            assert_eq!((s.resolution(), s.get()), (resolution, resolution.max()));
        }
    }

    #[test]
    fn value_must_fit_the_format() {
        // req: TIME-020, TIME-021
        let f16 = CdsFormat::new(CdsEpoch::Ccsds1958, CdsDayLen::Bits16, CdsSubMs::Micros);
        let f24 = CdsFormat::new(CdsEpoch::Ccsds1958, CdsDayLen::Bits24, CdsSubMs::None);
        let ms = MsOfDay::new(MAX_MS_OF_DAY).unwrap();
        let ok = CdsValue {
            day: 0xFFFF,
            ms_of_day: ms,
            subms: max_subms(CdsSubMs::Micros),
        };
        let c = Cds::new(f16, ok).unwrap();
        assert_eq!((c.format(), c.value()), (f16, ok));
        let e = Cds::new(
            f16,
            CdsValue {
                day: 0x1_0000,
                ..ok
            },
        )
        .unwrap_err();
        assert_eq!(
            (e.field(), e.detail()),
            (
                Some(field::CDS_DAY),
                ErrorDetail::Expected {
                    expected: 0xFFFF,
                    found: 0x1_0000
                }
            )
        );
        let none = CdsValue {
            day: 0x100_0000,
            ms_of_day: ms,
            subms: SubMillis::None,
        };
        assert_eq!(
            Cds::new(f24, none).unwrap_err().kind(),
            ErrorKind::OutOfRange
        );
        assert!(
            Cds::new(
                f24,
                CdsValue {
                    day: 0xFF_FFFF,
                    ..none
                }
            )
            .is_ok()
        );
        for (format, subms) in [
            (f16, SubMillis::None),
            (f24, max_subms(CdsSubMs::Picos)),
            (f16, max_subms(CdsSubMs::Picos)),
        ] {
            let e = Cds::new(
                format,
                CdsValue {
                    day: 1,
                    ms_of_day: ms,
                    subms,
                },
            )
            .unwrap_err();
            assert_eq!(
                (e.kind(), e.field()),
                (ErrorKind::InvalidField, Some(field::SUBMS))
            );
        }
    }

    #[test]
    fn decoding_parses_every_segment() {
        // req: TIME-021, GEN-041
        let fu = CdsFormat::new(CdsEpoch::Ccsds1958, CdsDayLen::Bits16, CdsSubMs::Micros);
        let fp = CdsFormat::new(CdsEpoch::Ccsds1958, CdsDayLen::Bits16, CdsSubMs::Picos);
        for (f, t, field, expected, found) in [
            (
                fu,
                &[0, 0, 0x05, 0x26, 0x5F, 0xE8, 0, 0][..],
                field::MS_OF_DAY,
                86_400_999,
                86_401_000,
            ),
            (fu, &[0, 0, 0, 0, 0, 0, 0x03, 0xE8], field::SUBMS, 999, 1000),
            (
                fu,
                &[0, 0, 0, 0, 0, 0, 0xFF, 0xFF],
                field::SUBMS,
                999,
                65_535,
            ),
            (
                fp,
                &[0, 0, 0, 0, 0, 0, 0x3B, 0x9A, 0xCA, 0x00],
                field::SUBMS,
                999_999_999,
                1_000_000_000,
            ),
        ] {
            let e = Cds::from_t(f, t).unwrap_err();
            assert_eq!((e.kind(), e.field()), (ErrorKind::OutOfRange, Some(field)));
            assert_eq!(e.detail(), ErrorDetail::Expected { expected, found });
        }
    }

    #[test]
    fn t_field_round_trip() {
        // req: TIME-020, API-020
        for day in [CdsDayLen::Bits16, CdsDayLen::Bits24] {
            for subms in SUBMS {
                let f = CdsFormat::new(CdsEpoch::Agency, day, subms);
                let v = CdsValue {
                    day: 0xBEEF,
                    ms_of_day: MsOfDay::new(86_399_999).unwrap(),
                    subms: max_subms(subms),
                };
                let c = Cds::new(f, v).unwrap();
                let t = c.t_octets();
                assert_eq!(Cds::from_t(f, &t[..f.t_len()]), Ok(c));
            }
        }
    }
}
