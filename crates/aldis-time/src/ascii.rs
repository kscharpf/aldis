//! ASCII time codes A and B, and their subsets (301.0 §3.5; TIME-031, TIME-032).
//!
//! The grammar is written down in `docs/standards/time-codes.md` §5.1 (OI-29). Parsing reads
//! octets, not `str`, and formatting writes octets into a caller buffer without `core::fmt`,
//! which would bring formatting machinery with panic paths into flight builds.
//!
//! ASCII codes are UTC-based; second 60 is accepted at any minute, and leap-second handling is
//! the caller's responsibility (TIME-022, TIME-031).

use core::num::NonZeroU64;

use aldis_core::{Error, ErrorKind, FieldId, Result};

use crate::calendar::Day;
use crate::calendar::{CalendarDate, Hour, Minute, Month, Second, Year, days_in_month, is_leap};
use crate::ccs::CcsVariation;
use crate::field;
use crate::util::{len64, nonzero, out_of_bounds, rem10, wide8, wide16};

/// Most fractional digits: 12, down to 10⁻¹² s (301.0 §3.5.1, TIME-031).
pub const MAX_FRACTION_DIGITS: u8 = 12;

/// Longest complete ASCII code in octets: `YYYY-MM-DDThh:mm:ss.`, 12 digits, and `Z` (301.0
/// §3.5.1.1; TIME-031; grammar: time-codes.md §5.1).
pub const MAX_ASCII_LEN: usize = 33;

/// `Malformed` for a structural problem: length, separators, or stray octets (§5.1).
const fn malformed() -> Error {
    Error::new(ErrorKind::Malformed)
}

/// `InvalidField` naming the subfield that holds a non-digit (§5.1).
const fn not_digit(field: FieldId) -> Error {
    Error::new(ErrorKind::InvalidField).with_field(field)
}

/// 10^`n` for `n` = 0–12 (301.0 §3.5.1, TIME-031); 10¹² above 12. Non-zero, so dividing by it
/// has no zero case (RS-020).
const fn pow10(n: u8) -> NonZeroU64 {
    match n {
        0 => NonZeroU64::MIN,
        1 => nonzero!(NonZeroU64, 10),
        2 => nonzero!(NonZeroU64, 100),
        3 => nonzero!(NonZeroU64, 1_000),
        4 => nonzero!(NonZeroU64, 10_000),
        5 => nonzero!(NonZeroU64, 100_000),
        6 => nonzero!(NonZeroU64, 1_000_000),
        7 => nonzero!(NonZeroU64, 10_000_000),
        8 => nonzero!(NonZeroU64, 100_000_000),
        9 => nonzero!(NonZeroU64, 1_000_000_000),
        10 => nonzero!(NonZeroU64, 10_000_000_000),
        11 => nonzero!(NonZeroU64, 100_000_000_000),
        _ => nonzero!(NonZeroU64, 1_000_000_000_000),
    }
}

/// The decimal fraction of a second: up to 12 digits and a value that fits them (301.0 §3.5.1;
/// TIME-031, RS-020). `1234` with 4 digits is 0.1234 s; leading zeros count as digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Fraction {
    digits: u8,
    value: u64,
}

impl Fraction {
    /// No fractional digits: the code has no period (301.0 §3.5.1, TIME-031).
    pub const NONE: Self = Self {
        digits: 0,
        value: 0,
    };

    /// A fraction of `digits` digits (0–12) whose value `value` is below 10^`digits`, or `None`
    /// (301.0 §3.5.1, TIME-031).
    #[must_use]
    pub const fn new(value: u64, digits: u8) -> Option<Self> {
        if digits <= MAX_FRACTION_DIGITS && value < pow10(digits).get() {
            Some(Self { digits, value })
        } else {
            None
        }
    }

    /// Number of digits (301.0 §3.5.1, TIME-031).
    #[must_use]
    pub const fn digits(&self) -> u8 {
        self.digits
    }

    /// The digits as an integer (301.0 §3.5.1, TIME-031).
    #[must_use]
    pub const fn value(&self) -> u64 {
        self.value
    }

    /// The fraction in picoseconds, exactly (301.0 §3.5.1, TIME-033).
    #[must_use]
    pub const fn picos(&self) -> u64 {
        // wrap: cannot overflow, `self.digits <= 12` and `self.value * 10^(12 - digits) < 10^12 <= u64::MAX`
        self.value
            .wrapping_mul(pow10(MAX_FRACTION_DIGITS.wrapping_sub(self.digits)).get())
    }

    /// The fraction with `format`'s digits for `picos` (below 10¹²), truncated toward zero
    /// (TIME-033). Taking the format, not a digit count, keeps the count at most 12 (RS-020).
    pub(crate) fn from_picos(picos: u64, format: AsciiFormat) -> Self {
        let digits = format.fraction_digits;
        Self {
            digits,
            // wrap: cannot overflow, `digits <= MAX_FRACTION_DIGITS` (12) by `AsciiFormat::new`
            value: picos / pow10(MAX_FRACTION_DIGITS.wrapping_sub(digits)),
        }
    }
}

/// Parsing options (301.0 §3.5.1, TIME-031).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AsciiOptions {
    max_fraction_digits: u8,
}

impl AsciiOptions {
    /// Up to 12 fractional digits (301.0 §3.5.1, TIME-031).
    pub const DEFAULT: Self = Self {
        max_fraction_digits: MAX_FRACTION_DIGITS,
    };

    /// Options accepting at most `max_fraction_digits` fractional digits: the configurable
    /// maximum of TIME-031 (301.0 §3.5.1).
    ///
    /// # Errors
    /// `OutOfRange` (`max_fraction_digits`) above 12.
    pub const fn new(max_fraction_digits: u8) -> Result<Self> {
        if max_fraction_digits > MAX_FRACTION_DIGITS {
            return Err(Error::out_of_range(
                field::MAX_FRACTION_DIGITS,
                wide8(MAX_FRACTION_DIGITS),
                wide8(max_fraction_digits),
            ));
        }
        Ok(Self {
            max_fraction_digits,
        })
    }

    /// The maximum number of fractional digits (301.0 §3.5.1, TIME-031).
    #[must_use]
    pub const fn max_fraction_digits(&self) -> u8 {
        self.max_fraction_digits
    }
}

impl Default for AsciiOptions {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// The layout of an ASCII code to produce: code A or B, fractional digits, and `Z`
/// (301.0 §3.5.1; TIME-031, TIME-033).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AsciiFormat {
    variation: CcsVariation,
    fraction_digits: u8,
    utc: bool,
}

impl AsciiFormat {
    /// Code A (`MonthDay`) or B (`DayOfYear`) with `fraction_digits` digits (0–12), ending
    /// with `Z` if `utc` (301.0 §3.5.1.1–2, TIME-031).
    ///
    /// # Errors
    /// `OutOfRange` (`fraction_digits`) above 12.
    pub const fn new(variation: CcsVariation, fraction_digits: u8, utc: bool) -> Result<Self> {
        if fraction_digits > MAX_FRACTION_DIGITS {
            return Err(Error::out_of_range(
                field::FRACTION_DIGITS,
                wide8(MAX_FRACTION_DIGITS),
                wide8(fraction_digits),
            ));
        }
        Ok(Self {
            variation,
            fraction_digits,
            utc,
        })
    }

    /// Code A or B (301.0 §3.5.1.1–2, TIME-031).
    #[must_use]
    pub const fn variation(&self) -> CcsVariation {
        self.variation
    }

    /// Fractional digits (301.0 §3.5.1, TIME-031).
    #[must_use]
    pub const fn fraction_digits(&self) -> u8 {
        self.fraction_digits
    }

    /// Whether the code ends with `Z` (301.0 §3.5.1, TIME-031).
    #[must_use]
    pub const fn utc(&self) -> bool {
        self.utc
    }
}

/// The value of an all-digit subfield of at most 4 digits.
///
/// # Errors
/// `InvalidField` (`field`) for a non-digit octet.
fn number(digits: &[u8], field: FieldId) -> Result<u16> {
    digits.iter().try_fold(0_u16, |acc, &b| {
        if b.is_ascii_digit() {
            // wrap: cannot overflow, `b >= b'0'` and callers pass at most 4 digits so `acc <= 9999`
            Ok(acc
                .wrapping_mul(10)
                .wrapping_add(u16::from(b.wrapping_sub(b'0'))))
        } else {
            Err(not_digit(field))
        }
    })
}

/// The value of an all-digit subfield of 2 digits: at most 99, so it is built in `u8`. Every
/// 2-digit subfield of a shape has exactly 2 digits (301.0 §3.5.1; TIME-031, TIME-032).
///
/// # Errors
/// `InvalidField` (`field`) for a non-digit octet.
fn number2(digits: &[u8], field: FieldId) -> Result<u8> {
    digits.iter().try_fold(0_u8, |acc, &b| {
        if b.is_ascii_digit() {
            // wrap: cannot overflow, `b >= b'0'` and callers pass 2 digits so `acc <= 99`
            Ok(acc.wrapping_mul(10).wrapping_add(b.wrapping_sub(b'0')))
        } else {
            Err(not_digit(field))
        }
    })
}

/// The fraction digits after a `.`: at least one, all digits, at most `max` (§5.1).
///
/// # Errors
/// `Malformed` if empty or containing `Z`; `InvalidField` (`fraction`) for another non-digit;
/// `OutOfRange` (`fraction`) for more than `max` digits.
fn fraction_digits(digits: &[u8], max: u8) -> Result<Fraction> {
    if digits.is_empty() || digits.contains(&b'Z') {
        return Err(malformed());
    }
    if !digits.iter().all(u8::is_ascii_digit) {
        return Err(not_digit(field::FRACTION));
    }
    if digits.len() > usize::from(max) {
        return Err(Error::out_of_range(
            field::FRACTION,
            wide8(max),
            len64(digits.len()),
        ));
    }
    // At most `max` ≤ 12 digits were checked above, so the count stays in `u8`.
    let (count, value) = digits.iter().fold((0_u8, 0_u64), |(n, acc), &b| {
        (
            // wrap: cannot overflow, `digits.len() <= max <= 12` was checked above
            n.wrapping_add(1),
            // wrap: cannot overflow, `b` is an ASCII digit and at most 12 digits give `acc < 10^12 <= u64::MAX`
            acc.wrapping_mul(10)
                .wrapping_add(u64::from(b.wrapping_sub(b'0'))),
        )
    });
    Ok(Fraction {
        digits: count,
        value,
    })
}

/// What follows `ss` in a complete code: nothing, or `.` and digits, then an optional `Z`.
fn parse_tail(tail: &[u8], max: u8) -> Result<(Fraction, bool)> {
    let (body, utc) = match tail {
        [body @ .., b'Z'] => (body, true),
        _ => (tail, false),
    };
    match body {
        [] => Ok((Fraction::NONE, utc)),
        [b'.', digits @ ..] => Ok((fraction_digits(digits, max)?, utc)),
        _ => Err(malformed()),
    }
}

/// Two decimal digits.
const fn dec2(n: u8) -> [u8; 2] {
    // wrap: cannot overflow, each decimal digit is `0..=9` so `b'0' + d <= b'9'` (57)
    [b'0'.wrapping_add(n / 10 % 10), b'0'.wrapping_add(n % 10)]
}

/// Three decimal digits.
fn dec3(n: u16) -> [u8; 3] {
    // wrap: cannot overflow, `rem10(...)` is `0..=9` so `+ b'0' <= b'9'` (57)
    let [h, t, o] = [n / 100, n / 10, n].map(|d| rem10(wide16(d)).wrapping_add(b'0'));
    [h, t, o]
}

/// Four decimal digits.
fn dec4(n: u16) -> [u8; 4] {
    // wrap: cannot overflow, `rem10(...)` is `0..=9` so `+ b'0' <= b'9'` (57)
    [n / 1000, n / 100, n / 10, n].map(|d| rem10(wide16(d)).wrapping_add(b'0'))
}

/// Twelve decimal digits, zero-padded.
fn dec12(mut n: u64) -> [u8; 12] {
    let mut out = [b'0'; 12];
    for slot in out.iter_mut().rev() {
        // wrap: cannot overflow, `rem10(n)` is `0..=9` so `+ b'0' <= b'9'` (57)
        *slot = rem10(n).wrapping_add(b'0');
        n /= 10;
    }
    out
}

/// A complete ASCII time code A or B (301.0 §3.5.1.1–2, TIME-031). Every field is valid by
/// construction (RS-020); code A or B follows the date's variation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AsciiTime {
    /// The date: month and day for code A, day of year for code B (301.0 §3.5.1, TIME-031).
    pub date: CalendarDate,
    /// Hour (301.0 §3.5.1.1, TIME-031).
    pub hour: Hour,
    /// Minute (301.0 §3.5.1.1, TIME-031).
    pub minute: Minute,
    /// Second, 60 for a leap second (301.0 §3.5.1.1, TIME-031).
    pub second: Second,
    /// Decimal fraction of the second; [`Fraction::NONE`] writes no period (301.0 §3.5.1,
    /// TIME-031).
    pub fraction: Fraction,
    /// Whether the code ends with the optional `Z`, preserved on round trip (301.0 §3.5.1,
    /// TIME-031).
    pub utc: bool,
}

/// The date subfields of a complete code, before their values are checked.
enum DateDigits {
    MonthDay([u8; 4], [u8; 2], [u8; 2]),
    Ordinal([u8; 4], [u8; 3]),
}

/// The day subfield values of a complete code, in the narrowest type each fits: a month and day of
/// month are 2 digits, a day of year 3 (301.0 §3.5.1.1–2, TIME-031).
enum DayDigits {
    MonthDay(u8, u8),
    Ordinal(u16),
}

impl AsciiTime {
    /// Parses a complete code A or B; the input must be exactly the code (301.0 §3.5.1.1–2,
    /// TIME-031; grammar: time-codes.md §5.1).
    ///
    /// # Errors
    /// `Malformed` for a separator, length, or trailing-octet problem; `InvalidField` naming a
    /// subfield that holds a non-digit; `OutOfRange` naming a value outside its range, or
    /// `fraction` for more digits than `options` allow.
    pub fn parse(text: &[u8], options: &AsciiOptions) -> Result<Self> {
        let code_a = text.get(4) == Some(&b'-') && text.get(7) == Some(&b'-');
        let (date, rest) = if code_a {
            let [y0, y1, y2, y3, b'-', m0, m1, b'-', d0, d1, b'T', rest @ ..] = text else {
                return Err(malformed());
            };
            (
                DateDigits::MonthDay([*y0, *y1, *y2, *y3], [*m0, *m1], [*d0, *d1]),
                rest,
            )
        } else {
            let [y0, y1, y2, y3, b'-', d0, d1, d2, b'T', rest @ ..] = text else {
                return Err(malformed());
            };
            (
                DateDigits::Ordinal([*y0, *y1, *y2, *y3], [*d0, *d1, *d2]),
                rest,
            )
        };
        let [h0, h1, b':', i0, i1, b':', s0, s1, tail @ ..] = rest else {
            return Err(malformed());
        };
        let (fraction, utc) = parse_tail(tail, options.max_fraction_digits)?;
        // Digits in subfield order, then ranges in the same order (§5.1).
        let (year, day) = match date {
            DateDigits::MonthDay(y, m, d) => {
                let (y, m, d) = (
                    number(&y, field::YEAR)?,
                    number2(&m, field::MONTH)?,
                    number2(&d, field::DAY)?,
                );
                (y, DayDigits::MonthDay(m, d))
            }
            DateDigits::Ordinal(y, d) => (
                number(&y, field::YEAR)?,
                DayDigits::Ordinal(number(&d, field::DAY_OF_YEAR)?),
            ),
        };
        let hour = number2(&[*h0, *h1], field::HOUR)?;
        let minute = number2(&[*i0, *i1], field::MINUTE)?;
        let second = number2(&[*s0, *s1], field::SECOND)?;
        let year = Year::try_from(year)?;
        let date = match day {
            DayDigits::MonthDay(month, day) => {
                CalendarDate::from_month_day(year, Month::try_from(month)?, day)?
            }
            DayDigits::Ordinal(doy) => CalendarDate::from_day_of_year(year, doy)?,
        };
        Ok(Self {
            date,
            hour: Hour::try_from(hour)?,
            minute: Minute::try_from(minute)?,
            second: Second::try_from(second)?,
            fraction,
            utc,
        })
    }

    /// Length of the encoded code in octets, at most [`MAX_ASCII_LEN`] (301.0 §3.5.1, TIME-031).
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        let date: usize = if self.date.month_day().is_some() {
            10
        } else {
            8
        };
        let fraction = if self.fraction.digits > 0 {
            // wrap: cannot overflow, `self.fraction.digits <= 12` so `+ 1 <= 13`
            usize::from(self.fraction.digits).wrapping_add(1)
        } else {
            0
        };
        // `T` and `hh:mm:ss` are 9 octets.
        // wrap: cannot overflow, `date <= 10`, `fraction <= 13`, `utc <= 1`, so total `<= 33` (`MAX_ASCII_LEN`)
        date.wrapping_add(9)
            .wrapping_add(fraction)
            .wrapping_add(usize::from(self.utc))
    }

    /// Writes the code into the start of `out`, without `core::fmt`; returns its length
    /// (301.0 §3.5.1; TIME-031, API-022).
    ///
    /// # Errors
    /// `BufferTooSmall` (`needed` = [`encoded_len`](Self::encoded_len)) if `out` is too short;
    /// `out` is then unchanged.
    pub fn encode(&self, out: &mut (impl aldis_core::OutputBuffer + ?Sized)) -> Result<usize> {
        self.encode_inner(out.as_target())
    }

    fn encode_inner<B: aldis_core::OutputBuffer + ?Sized>(&self, out: &mut B) -> Result<usize> {
        let n = self.encoded_len();
        let dst = out.init_range(0, n).ok_or(Error::buffer_too_small(n))?;
        let [y0, y1, y2, y3] = dec4(self.date.year().get());
        let date = match self.date.day() {
            Day::MonthDay(month, day) => {
                let ([m0, m1], [d0, d1]) = (dec2(month.get()), dec2(day));
                [y0, y1, y2, y3, b'-', m0, m1, b'-', d0, d1]
            }
            Day::Ordinal(doy) => {
                let [d0, d1, d2] = dec3(doy);
                [y0, y1, y2, y3, b'-', d0, d1, d2, 0, 0]
            }
        };
        let ([h0, h1], [i0, i1], [s0, s1]) = (
            dec2(self.hour.get()),
            dec2(self.minute.get()),
            dec2(self.second.get()),
        );
        let clock = [b'T', h0, h1, b':', i0, i1, b':', s0, s1];
        let digits = dec12(self.fraction.value);
        let dot: &[u8] = if self.fraction.digits > 0 { b"." } else { b"" };
        let zulu: &[u8] = if self.utc { b"Z" } else { b"" };
        // wrap: cannot overflow, `self.fraction.digits <= MAX_FRACTION_DIGITS` (12)
        let skip = usize::from(MAX_FRACTION_DIGITS.wrapping_sub(self.fraction.digits));
        let octets = date
            .iter()
            .take(if self.date.month_day().is_some() {
                10
            } else {
                8
            })
            .chain(&clock)
            .chain(dot)
            .chain(digits.iter().skip(skip))
            .chain(zulu);
        for (d, s) in dst.iter_mut().zip(octets) {
            *d = *s;
        }
        Ok(n)
    }
}

/// One subfield of a subset shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    Year,
    Month,
    Day,
    DayOfYear,
    Hour,
    Minute,
    Second,
}

impl Part {
    /// The field that errors about this subfield name (API-082).
    const fn field(self) -> FieldId {
        match self {
            Self::Year => field::YEAR,
            Self::Month => field::MONTH,
            Self::Day => field::DAY,
            Self::DayOfYear => field::DAY_OF_YEAR,
            Self::Hour => field::HOUR,
            Self::Minute => field::MINUTE,
            Self::Second => field::SECOND,
        }
    }
}

/// A subset shape: `-` and `:` are literal, every other octet is a digit position (§5.1).
struct Shape {
    pattern: &'static [u8],
    variation: Option<CcsVariation>,
    /// Subfields as (part, offset, length).
    parts: &'static [(Part, usize, usize)],
    /// Calendar: ends with its last subfield. Time: ends at `ss`, so a fraction may follow.
    ends_full: bool,
    /// Time: starts with `hh`.
    starts_with_hour: bool,
}

const MD: Option<CcsVariation> = Some(CcsVariation::MonthDay);
const DOY: Option<CcsVariation> = Some(CcsVariation::DayOfYear);

/// Calendar shapes of 301.0 §3.5.1.3 (§5.1).
const CALENDAR: [Shape; 8] = [
    Shape {
        pattern: b"YYYY-MM-DD",
        variation: MD,
        parts: &[(Part::Year, 0, 4), (Part::Month, 5, 2), (Part::Day, 8, 2)],
        ends_full: true,
        starts_with_hour: false,
    },
    Shape {
        pattern: b"YYYY-MM",
        variation: MD,
        parts: &[(Part::Year, 0, 4), (Part::Month, 5, 2)],
        ends_full: false,
        starts_with_hour: false,
    },
    Shape {
        pattern: b"YYYY",
        variation: None,
        parts: &[(Part::Year, 0, 4)],
        ends_full: false,
        starts_with_hour: false,
    },
    Shape {
        pattern: b"-MM-DD",
        variation: MD,
        parts: &[(Part::Month, 1, 2), (Part::Day, 4, 2)],
        ends_full: true,
        starts_with_hour: false,
    },
    Shape {
        pattern: b"--DD",
        variation: MD,
        parts: &[(Part::Day, 2, 2)],
        ends_full: true,
        starts_with_hour: false,
    },
    Shape {
        pattern: b"-MM",
        variation: MD,
        parts: &[(Part::Month, 1, 2)],
        ends_full: false,
        starts_with_hour: false,
    },
    Shape {
        pattern: b"YYYY-DDD",
        variation: DOY,
        parts: &[(Part::Year, 0, 4), (Part::DayOfYear, 5, 3)],
        ends_full: true,
        starts_with_hour: false,
    },
    Shape {
        pattern: b"-DDD",
        variation: DOY,
        parts: &[(Part::DayOfYear, 1, 3)],
        ends_full: true,
        starts_with_hour: false,
    },
];

/// Time shapes of 301.0 §3.5.1.3, before any fraction (§5.1).
const TIME: [Shape; 7] = [
    Shape {
        pattern: b"hh:mm:ss",
        variation: None,
        parts: &[
            (Part::Hour, 0, 2),
            (Part::Minute, 3, 2),
            (Part::Second, 6, 2),
        ],
        ends_full: true,
        starts_with_hour: true,
    },
    Shape {
        pattern: b"hh:mm",
        variation: None,
        parts: &[(Part::Hour, 0, 2), (Part::Minute, 3, 2)],
        ends_full: false,
        starts_with_hour: true,
    },
    Shape {
        pattern: b"hh",
        variation: None,
        parts: &[(Part::Hour, 0, 2)],
        ends_full: false,
        starts_with_hour: true,
    },
    Shape {
        pattern: b":mm:ss",
        variation: None,
        parts: &[(Part::Minute, 1, 2), (Part::Second, 4, 2)],
        ends_full: true,
        starts_with_hour: false,
    },
    Shape {
        pattern: b":mm",
        variation: None,
        parts: &[(Part::Minute, 1, 2)],
        ends_full: false,
        starts_with_hour: false,
    },
    Shape {
        pattern: b"::ss",
        variation: None,
        parts: &[(Part::Second, 2, 2)],
        ends_full: true,
        starts_with_hour: false,
    },
    Shape {
        pattern: b"::",
        variation: None,
        parts: &[],
        ends_full: true,
        starts_with_hour: false,
    },
];

/// The shape that `text` has, if any: same length, separators where the shape has them, and no
/// separator anywhere else.
fn shape_of<'s>(text: &[u8], shapes: &'s [Shape]) -> Option<&'s Shape> {
    shapes.iter().find(|shape| {
        shape.pattern.len() == text.len()
            && shape.pattern.iter().zip(text).all(|(&p, &c)| {
                if p == b'-' || p == b':' {
                    c == p
                } else {
                    c != b'-' && c != b':'
                }
            })
    })
}

/// The raw subfield values of a subset, before range checks.
#[derive(Debug, Clone, Copy, Default)]
struct Raw {
    year: Option<u16>,
    month: Option<u8>,
    day: Option<u8>,
    day_of_year: Option<u16>,
    hour: Option<u8>,
    minute: Option<u8>,
    second: Option<u8>,
}

impl Raw {
    /// Reads the digits of every subfield of `shape` from `text`.
    fn read(&mut self, text: &[u8], shape: &Shape) -> Result<()> {
        for &(part, at, len) in shape.parts {
            // wrap: cannot overflow, static `Shape` offsets and lengths sum to at most 19 (`MAX_ASCII_LEN`)
            let digits = text.get(at..at.wrapping_add(len)).unwrap_or_default();
            let field = part.field();
            match part {
                Part::Year => self.year = Some(number(digits, field)?),
                Part::Month => self.month = Some(number2(digits, field)?),
                Part::Day => self.day = Some(number2(digits, field)?),
                Part::DayOfYear => self.day_of_year = Some(number(digits, field)?),
                Part::Hour => self.hour = Some(number2(digits, field)?),
                Part::Minute => self.minute = Some(number2(digits, field)?),
                Part::Second => self.second = Some(number2(digits, field)?),
            }
        }
        Ok(())
    }
}

/// A subset of an ASCII time code: any subfield may be absent (301.0 §3.5.1.3, TIME-032).
///
/// Every present field is valid, using the widest case where context is missing: a day of
/// month without a month is 1–31, with a month but no year it may be February 29, and a day of
/// year without a year is 1–366 (§5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AsciiSubset {
    variation: Option<CcsVariation>,
    year: Option<Year>,
    month: Option<Month>,
    day: Option<u8>,
    day_of_year: Option<u16>,
    hour: Option<Hour>,
    minute: Option<Minute>,
    second: Option<Second>,
    fraction: Option<Fraction>,
    utc: bool,
}

impl AsciiSubset {
    /// Parses a complete code or any subset of 301.0 §3.5.1.3; the explicit subset parser of
    /// TIME-032. The input must be exactly the code.
    ///
    /// # Errors
    /// `Malformed` for a shape §5.1 does not allow, including `Z` without a time part (OI-29);
    /// `InvalidField` naming a subfield that holds a non-digit; `OutOfRange` naming a value
    /// outside its range, or `fraction` for more digits than `options` allow.
    pub fn parse(text: &[u8], options: &AsciiOptions) -> Result<Self> {
        let (text, utc) = match text {
            [body @ .., b'Z'] => (body, true),
            _ => (text, false),
        };
        if text.is_empty() || text.iter().filter(|&&b| b == b'T').nth(1).is_some() {
            return Err(malformed());
        }
        let mut halves = text.splitn(2, |&b| b == b'T');
        let first = halves.next().unwrap_or_default();
        let (calendar, time) = match halves.next() {
            Some(time) if first.is_empty() || time.is_empty() => return Err(malformed()),
            Some(time) => (first, time),
            // Calendar shapes use `-` or four digits, time shapes `:` or two: no overlap.
            None if shape_of(first, &CALENDAR).is_some() => (first, &[][..]),
            None => (&[][..], first),
        };
        let mut raw = Raw::default();
        let mut variation = None;
        let mut fraction = None;
        if !calendar.is_empty() {
            let shape = shape_of(calendar, &CALENDAR).ok_or(malformed())?;
            if !time.is_empty() && !shape.ends_full {
                return Err(malformed());
            }
            variation = shape.variation;
            raw.read(calendar, shape)?;
        }
        if time.is_empty() {
            if utc {
                return Err(malformed());
            }
        } else {
            let mut pieces = time.splitn(2, |&b| b == b'.');
            let clock = pieces.next().unwrap_or_default();
            let digits = pieces.next();
            let shape = shape_of(clock, &TIME).ok_or(malformed())?;
            let bare_separators = shape.parts.is_empty() && digits.is_none();
            let misplaced_fraction = digits.is_some() && !shape.ends_full;
            let truncated_after_t = !calendar.is_empty() && !shape.starts_with_hour;
            if bare_separators || misplaced_fraction || truncated_after_t {
                return Err(malformed());
            }
            raw.read(clock, shape)?;
            if let Some(digits) = digits {
                fraction = Some(fraction_digits(digits, options.max_fraction_digits)?);
            }
        }
        Self::checked(raw, variation, fraction, utc)
    }

    /// Range checks, using the widest case where context is missing (§5.1).
    fn checked(
        raw: Raw,
        variation: Option<CcsVariation>,
        fraction: Option<Fraction>,
        utc: bool,
    ) -> Result<Self> {
        let year = raw.year.map(Year::try_from).transpose()?;
        let month = raw.month.map(Month::try_from).transpose()?;
        let day = match raw.day {
            Some(day) => {
                let last = match (year, month) {
                    (_, None) => 31,
                    // A leap year allows February 29.
                    (None, Some(m)) => days_in_month(2000, m.get()),
                    (Some(y), Some(m)) => days_in_month(y.get(), m.get()),
                };
                if day == 0 || day > last {
                    return Err(out_of_bounds(field::DAY, day.into(), 1, last.into()));
                }
                Some(day)
            }
            None => None,
        };
        let day_of_year = match raw.day_of_year {
            Some(doy) => {
                let last = if year.is_none_or(|y| is_leap(y.get())) {
                    366
                } else {
                    365
                };
                if doy == 0 || doy > last {
                    return Err(out_of_bounds(
                        field::DAY_OF_YEAR,
                        doy.into(),
                        1,
                        last.into(),
                    ));
                }
                Some(doy)
            }
            None => None,
        };
        Ok(Self {
            variation,
            year,
            month,
            day,
            day_of_year,
            hour: raw.hour.map(Hour::try_from).transpose()?,
            minute: raw.minute.map(Minute::try_from).transpose()?,
            second: raw.second.map(Second::try_from).transpose()?,
            fraction,
            utc,
        })
    }

    /// Code A (month/day) or B (day of year), if the subset shows which (301.0 §3.5.1.3, TIME-032).
    #[must_use]
    pub const fn variation(&self) -> Option<CcsVariation> {
        self.variation
    }

    /// Year, if present (301.0 §3.5.1.3, TIME-032).
    #[must_use]
    pub const fn year(&self) -> Option<Year> {
        self.year
    }

    /// Month, if present (301.0 §3.5.1.3, TIME-032).
    #[must_use]
    pub const fn month(&self) -> Option<Month> {
        self.month
    }

    /// Day of month, if present (301.0 §3.5.1.3, TIME-032).
    #[must_use]
    pub const fn day(&self) -> Option<u8> {
        self.day
    }

    /// Day of year, if present (301.0 §3.5.1.3, TIME-032).
    #[must_use]
    pub const fn day_of_year(&self) -> Option<u16> {
        self.day_of_year
    }

    /// Hour, if present (301.0 §3.5.1.3, TIME-032).
    #[must_use]
    pub const fn hour(&self) -> Option<Hour> {
        self.hour
    }

    /// Minute, if present (301.0 §3.5.1.3, TIME-032).
    #[must_use]
    pub const fn minute(&self) -> Option<Minute> {
        self.minute
    }

    /// Second, if present (301.0 §3.5.1.3, TIME-032).
    #[must_use]
    pub const fn second(&self) -> Option<Second> {
        self.second
    }

    /// Fraction of the second, if present (301.0 §3.5.1.3, TIME-032).
    #[must_use]
    pub const fn fraction(&self) -> Option<Fraction> {
        self.fraction
    }

    /// Whether the code ends with `Z` (301.0 §3.5.1.3; TIME-032, OI-29).
    #[must_use]
    pub const fn utc(&self) -> bool {
        self.utc
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::{
        AsciiFormat, AsciiOptions, AsciiSubset, AsciiTime, CALENDAR, Fraction, MAX_ASCII_LEN, Part,
        TIME, dec2, dec3, dec4, dec12, number, number2, pow10,
    };
    use crate::calendar::{CalendarDate, Hour, Minute, Month, Second, Year};
    use crate::ccs::CcsVariation;
    use crate::field;
    use aldis_core::{ErrorDetail, ErrorKind, FieldId};

    fn kind_field(r: Result<AsciiTime, aldis_core::Error>) -> (ErrorKind, Option<FieldId>) {
        let e = r.unwrap_err();
        (e.kind(), e.field())
    }

    fn parse(text: &str) -> Result<AsciiTime, aldis_core::Error> {
        AsciiTime::parse(text.as_bytes(), &AsciiOptions::DEFAULT)
    }

    fn subset(text: &str) -> Result<AsciiSubset, aldis_core::Error> {
        AsciiSubset::parse(text.as_bytes(), &AsciiOptions::DEFAULT)
    }

    #[test]
    fn fractions_hold_only_valid_values() {
        // req: TIME-031, RS-020
        let f = Fraction::new(1234, 4).unwrap();
        assert_eq!(
            (f.digits(), f.value(), f.picos()),
            (4, 1234, 123_400_000_000)
        );
        assert_eq!(Fraction::new(10_000, 4), None);
        assert_eq!(Fraction::new(0, 13), None);
        assert_eq!(
            Fraction::new(999_999_999_999, 12).map(|f| f.picos()),
            Some(999_999_999_999)
        );
        assert_eq!(
            (Fraction::NONE, Fraction::default().picos()),
            (Fraction::new(0, 0).unwrap(), 0)
        );
        let format = |digits| AsciiFormat::new(CcsVariation::MonthDay, digits, false).unwrap();
        assert_eq!(
            Fraction::from_picos(123_456_789_012, format(3)),
            Fraction::new(123, 3).unwrap()
        );
        assert_eq!(Fraction::from_picos(5, format(0)), Fraction::NONE);
        assert_eq!(
            Fraction::from_picos(999_999_999_999, format(12)),
            Fraction::new(999_999_999_999, 12).unwrap()
        );
        for n in 0..=12_u8 {
            assert_eq!(pow10(n).get(), 10_u64.pow(u32::from(n)));
        }
    }

    #[test]
    fn options_and_formats() {
        // req: TIME-031
        assert_eq!(
            AsciiOptions::new(13).unwrap_err().kind(),
            ErrorKind::OutOfRange
        );
        assert_eq!(AsciiOptions::new(3).unwrap().max_fraction_digits(), 3);
        assert_eq!(AsciiOptions::default(), AsciiOptions::DEFAULT);
        assert_eq!(AsciiOptions::DEFAULT.max_fraction_digits(), 12);
        let e = AsciiFormat::new(CcsVariation::MonthDay, 13, false).unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (ErrorKind::OutOfRange, Some(field::FRACTION_DIGITS))
        );
        let f = AsciiFormat::new(CcsVariation::DayOfYear, 6, true).unwrap();
        assert_eq!(
            (f.variation(), f.fraction_digits(), f.utc()),
            (CcsVariation::DayOfYear, 6, true)
        );
    }

    #[test]
    fn shape_parts_lie_inside_their_patterns() {
        // req: TIME-032
        // `Raw::read` slices the text of a shape by these offsets and widths, and reads a
        // 2-digit subfield as a `u8`: the tables must keep both inside the pattern.
        for shape in CALENDAR.iter().chain(&TIME) {
            for &(part, at, len) in shape.parts {
                let width = match part {
                    Part::Year => 4,
                    Part::DayOfYear => 3,
                    Part::Month | Part::Day | Part::Hour | Part::Minute | Part::Second => 2,
                };
                assert_eq!(len, width, "{:?} in {:?}", part, shape.pattern);
                let digits = shape.pattern.get(at..at + len).unwrap();
                assert!(digits.iter().all(|&p| p != b'-' && p != b':'));
            }
        }
    }

    #[test]
    fn helpers() {
        // req: TIME-031
        assert_eq!(number(b"0123", field::YEAR), Ok(123));
        assert_eq!(
            number(b"1a", field::YEAR).unwrap_err().kind(),
            ErrorKind::InvalidField
        );
        assert_eq!(number2(b"07", field::HOUR), Ok(7));
        assert_eq!(number2(b"99", field::HOUR), Ok(99));
        assert_eq!(
            number2(b"1a", field::HOUR).unwrap_err().kind(),
            ErrorKind::InvalidField
        );
        assert_eq!(
            (dec2(7), dec3(42), dec4(9), dec12(1)),
            (*b"07", *b"042", *b"0009", *b"000000000001")
        );
    }

    #[test]
    fn complete_codes_parse() {
        // req: TIME-031
        let a = parse("1988-01-18T17:20:43.123456Z").unwrap();
        assert_eq!(a.date.month_day().map(|(m, d)| (m.get(), d)), Some((1, 18)));
        assert_eq!((a.hour.get(), a.minute.get(), a.second.get()), (17, 20, 43));
        assert_eq!(
            (a.fraction, a.utc),
            (Fraction::new(123_456, 6).unwrap(), true)
        );
        let b = parse("1988-018T17:20:43").unwrap();
        assert_eq!(
            (b.date.day_of_year(), b.fraction, b.utc),
            (Some(18), Fraction::NONE, false)
        );
        assert_eq!(parse("2016-12-31T23:59:60Z").unwrap().second.get(), 60);
        let three = AsciiOptions::new(3).unwrap();
        assert!(AsciiTime::parse(b"2024-01-01T00:00:00.123", &three).is_ok());
        let e = AsciiTime::parse(b"2024-01-01T00:00:00.1234", &three).unwrap_err();
        assert_eq!(
            (e.field(), e.detail()),
            (
                Some(field::FRACTION),
                ErrorDetail::Expected {
                    expected: 3,
                    found: 4
                }
            )
        );
    }

    #[test]
    fn complete_code_errors() {
        // req: TIME-031, GEN-041
        for text in [
            "",
            "2024",
            "2024-01-01T00:00",
            "2024-01-01 00:00:00",
            "2024-01-01T00-00:00",
            "2024-01-01T00:00:00 ",
            "2024-01-01T00:00:00.",
            "2024-01-01T00:00:00.1Z2",
            "2024-01-01T00:00:00Z0",
            "2024-01-01t00:00:00",
            "2024-001 00:00:00",
            "2024-001T00:00",
            "2024-01-01T00:00:00z",
            "2024-01-01T00:00:00x",
        ] {
            assert_eq!(
                parse(text).unwrap_err().kind(),
                ErrorKind::Malformed,
                "{text:?}"
            );
        }
        for (text, field) in [
            ("2O24-01-01T00:00:00", field::YEAR),
            ("2O24-001T00:00:00", field::YEAR),
            ("2024-0x-01T00:00:00", field::MONTH),
            ("2024-01-0xT00:00:00", field::DAY),
            ("2024-0x1T00:00:00", field::DAY_OF_YEAR),
            ("2024-01-01T0x:00:00", field::HOUR),
            ("2024-01-01T00:0x:00", field::MINUTE),
            ("2024-01-01T00:00:0x", field::SECOND),
            ("2024-01-01T00:00:00.1x", field::FRACTION),
        ] {
            assert_eq!(
                kind_field(parse(text)),
                (ErrorKind::InvalidField, Some(field)),
                "{text}"
            );
        }
        for (text, field) in [
            ("0000-01-01T00:00:00", field::YEAR),
            ("2024-13-01T00:00:00", field::MONTH),
            ("2023-02-29T00:00:00", field::DAY),
            ("2023-366T00:00:00", field::DAY_OF_YEAR),
            ("2024-01-01T24:00:00", field::HOUR),
            ("2024-01-01T00:60:00", field::MINUTE),
            ("2024-01-01T00:00:61", field::SECOND),
            ("2024-01-01T00:00:00.1234567890123", field::FRACTION),
        ] {
            assert_eq!(
                kind_field(parse(text)),
                (ErrorKind::OutOfRange, Some(field)),
                "{text}"
            );
        }
    }

    #[test]
    fn encoding() {
        // req: TIME-031, API-022
        for text in [
            "1988-01-18T17:20:43.123456Z",
            "1988-018T17:20:43",
            "2000-01-01T00:00:00.000001",
            "2016-12-31T23:59:60.999999999999Z",
            "0001-001T00:00:00.5",
        ] {
            let t = parse(text).unwrap();
            let mut out = [0_u8; MAX_ASCII_LEN];
            let n = t.encode(&mut out).unwrap();
            assert_eq!((&out[..n], t.encoded_len()), (text.as_bytes(), text.len()));
        }
        let longest = parse("2016-12-31T23:59:60.999999999999Z").unwrap();
        assert_eq!(longest.encoded_len(), MAX_ASCII_LEN);
        let mut short = [0xEE_u8; 10];
        let e = longest.encode(&mut short).unwrap_err();
        assert_eq!(
            (e.kind(), e.detail()),
            (ErrorKind::BufferTooSmall, ErrorDetail::Needed(33))
        );
        assert_eq!(short, [0xEE; 10]);
        let built = AsciiTime {
            date: CalendarDate::from_month_day(
                Year::new(2024).unwrap(),
                Month::new(2).unwrap(),
                29,
            )
            .unwrap(),
            hour: Hour::new(1).unwrap(),
            minute: Minute::new(2).unwrap(),
            second: Second::new(3).unwrap(),
            fraction: Fraction::new(5, 2).unwrap(),
            utc: false,
        };
        let mut out = [0_u8; MAX_ASCII_LEN];
        let n = built.encode(&mut out).unwrap();
        assert_eq!(&out[..n], b"2024-02-29T01:02:03.05");
    }

    #[test]
    fn subsets_parse_every_shape() {
        // req: TIME-032
        let s = subset("1988-01-18").unwrap();
        assert_eq!(
            (
                s.variation(),
                s.year().map(Year::get),
                s.month().map(Month::get),
                s.day()
            ),
            (Some(CcsVariation::MonthDay), Some(1988), Some(1), Some(18))
        );
        assert_eq!(
            (
                s.hour(),
                s.minute(),
                s.second(),
                s.fraction(),
                s.utc(),
                s.day_of_year()
            ),
            (None, None, None, None, false, None)
        );
        assert_eq!(subset("1988").unwrap().variation(), None);
        assert_eq!(subset("1988-01").unwrap().day(), None);
        assert_eq!(subset("-01-18").unwrap().year(), None);
        assert_eq!(subset("--18").unwrap().day(), Some(18));
        assert_eq!(subset("-01").unwrap().month().map(Month::get), Some(1));
        let b = subset("1988-018").unwrap();
        assert_eq!(
            (b.variation(), b.day_of_year()),
            (Some(CcsVariation::DayOfYear), Some(18))
        );
        assert_eq!(subset("-018").unwrap().day_of_year(), Some(18));
        let t = subset("17:20:43.12").unwrap();
        assert_eq!(
            (
                t.hour().map(Hour::get),
                t.minute().map(Minute::get),
                t.second().map(Second::get)
            ),
            (Some(17), Some(20), Some(43))
        );
        assert_eq!(t.fraction(), Fraction::new(12, 2));
        assert_eq!(subset("17:20").unwrap().second(), None);
        assert_eq!(subset("17").unwrap().minute(), None);
        assert_eq!(subset(":20:43").unwrap().hour(), None);
        assert_eq!(subset("::43.5").unwrap().fraction(), Fraction::new(5, 1));
        assert_eq!(subset("::.25").unwrap().second(), None);
        assert_eq!(
            subset("1988-01-18T17").unwrap().hour().map(Hour::get),
            Some(17)
        );
        let z = subset("-01-18T17:20Z").unwrap();
        assert!(z.utc() && z.year().is_none());
        assert!(subset("17:20Z").unwrap().utc());
        assert_eq!(
            subset("1988-01-18T17:20:43.123456Z").unwrap().fraction(),
            Fraction::new(123_456, 6)
        );
    }

    #[test]
    fn subset_errors() {
        // req: TIME-032, GEN-041
        for text in [
            "",
            "Z",
            "1988-01-18Z",
            "1988-01T17",
            "1988-01-18T:20",
            "::",
            "17:.5",
            "T17",
            "1988-01-18T",
            "1988-01-18T17T20",
            "1988-1-18",
            "17:2",
            "17:20:43.",
            "17:20:43.1Z2",
            "1988-01-18T17:20.5",
            // The `T` is needed: without it the text is read as a time, not a calendar. With
            // it, the 5-octet calendar half matches no shape (the `?` of `shape_of`).
            "12-34T10:20:30",
        ] {
            assert_eq!(
                subset(text).unwrap_err().kind(),
                ErrorKind::Malformed,
                "{text:?}"
            );
        }
        for (text, field) in [
            ("19x8", field::YEAR),
            ("-0x", field::MONTH),
            ("--1x", field::DAY),
            ("-0x8", field::DAY_OF_YEAR),
            ("1x", field::HOUR),
            (":2x", field::MINUTE),
            ("::4x", field::SECOND),
            ("::.1x", field::FRACTION),
        ] {
            let e = subset(text).unwrap_err();
            assert_eq!(
                (e.kind(), e.field()),
                (ErrorKind::InvalidField, Some(field)),
                "{text}"
            );
        }
        for (text, field, expected, found) in [
            ("0000", field::YEAR, 1, 0),
            ("-13", field::MONTH, 12, 13),
            ("--32", field::DAY, 31, 32),
            ("--00", field::DAY, 1, 0),
            ("-02-30", field::DAY, 29, 30),
            ("2023-02-29", field::DAY, 28, 29),
            ("-367", field::DAY_OF_YEAR, 366, 367),
            ("2023-366", field::DAY_OF_YEAR, 365, 366),
            ("-000", field::DAY_OF_YEAR, 1, 0),
            ("24", field::HOUR, 23, 24),
            (":60", field::MINUTE, 59, 60),
            ("::61", field::SECOND, 60, 61),
        ] {
            let e = subset(text).unwrap_err();
            assert_eq!(
                (e.kind(), e.field()),
                (ErrorKind::OutOfRange, Some(field)),
                "{text}"
            );
            assert_eq!(
                e.detail(),
                ErrorDetail::Expected { expected, found },
                "{text}"
            );
        }
        assert!(subset("-02-29").is_ok() && subset("--31").is_ok() && subset("-366").is_ok());
        assert!(subset("2024-366").is_ok() && subset("2024-02-29").is_ok());
        let e = AsciiSubset::parse(b"::00.1234", &AsciiOptions::new(3).unwrap()).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::OutOfRange);
    }
}
