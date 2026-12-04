//! C ABI of the time code codec `ccsds-time` (CCSDS 301.0-B-4; M2 plan D4; CABI-010…012,
//! CABI-020…022).
//!
//! A time code format is one flat struct, [`ccsds_time_format_t`], whose `code` selects the
//! fields that apply; a value is one flat struct, [`ccsds_time_value_t`], read the same way. CUC
//! fine time crosses as `uint8_t[10]`, left-aligned as on the wire, with its octet count,
//! because the C ABI has no 128-bit type (CABI-010; M1 D2). ASCII codes are octet buffers with
//! an output length and no terminating NUL. Calls: [`ccsds_time_decode`],
//! [`ccsds_time_decode_implicit`], [`ccsds_time_encode`], [`ccsds_time_pfield_parse`],
//! [`ccsds_time_format_pfield`], [`ccsds_time_format_t_len`], [`ccsds_time_cuc_to_ns`],
//! [`ccsds_time_cuc_from_ns`], [`ccsds_time_ascii_parse`], [`ccsds_time_ascii_format`],
//! [`ccsds_time_ascii_encoded_len`], [`ccsds_time_ascii_subset_parse`], and
//! [`ccsds_time_convert`].

use metal_ccsds::core::field;
use metal_ccsds::core::{AnomalySet, Error, OutputBuffer, Result};
use metal_ccsds::time::{
    Agency, AgencyFormat, AsciiFormat, AsciiOptions, AsciiSubset, AsciiTime, CalendarDate, Ccs,
    CcsFormat, CcsValue, CcsVariation, Cds, CdsDayLen, CdsEpoch, CdsFormat, CdsSubMs, CdsValue,
    Cuc, CucEpoch, CucFormat, CucValue, Day, Decoded, Fraction, Hour, Micros, Minute, Month,
    MsOfDay, PField, PFieldTail, Picos, Second, SubMillis, TimeAnomaly, TimeCode, TimeFormat,
    UtcInstant, Year, decode_implicit, decode_implicit_lenient, decode_with_pfield,
    decode_with_pfield_lenient,
};

use crate::abi::{self, Out, invalid_argument};
use crate::mirror::{mirror, parse};

/// The time code of a format or a value (CCSDS 301.0-B-4 §3.2).
///
/// A `uint32_t` argument or field is one of the enumerators below; the type itself is not a
/// field type of the header (OI-57 convention 2; CABI-010).
///
/// cbindgen:prefix-with-name=false
/// cbindgen:rename-all=None
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    non_camel_case_types,
    reason = "the variants are the C constants (OI-57 convention 2)"
)]
pub enum ccsds_time_code {
    /// [`ccsds_time_format_t::code`]: CCSDS Unsegmented Time Code (301.0 §3.2).
    CCSDS_TIME_CUC = 0,
    /// [`ccsds_time_format_t::code`]: CCSDS Day Segmented Time Code (301.0 §3.3).
    CCSDS_TIME_CDS = 1,
    /// [`ccsds_time_format_t::code`]: CCSDS Calendar Segmented Time Code (301.0 §3.4).
    CCSDS_TIME_CCS = 2,
    /// [`ccsds_time_format_t::code`]: agency-defined code (301.0 §3.6).
    CCSDS_TIME_AGENCY = 3,
    /// [`ccsds_time_format_t::code`] of a decoded P-field whose time code ID is reserved, decoded
    /// in lenient mode (TIME-002); never accepted as an input format.
    CCSDS_TIME_UNKNOWN = 4,
    /// [`ccsds_time_format_t::code`] for [`ccsds_time_convert`] only: an ASCII code A or B
    /// (301.0 §3.5).
    CCSDS_TIME_ASCII = 5,
}
mirror!(pub ccsds_time_code: u32 { CCSDS_TIME_CUC, CCSDS_TIME_CDS, CCSDS_TIME_CCS, CCSDS_TIME_AGENCY, CCSDS_TIME_UNKNOWN, CCSDS_TIME_ASCII });

/// The day segment of a CDS code (301.0 §3.3).
///
/// A `uint8_t` argument or field is one of the enumerators below; the type itself is not a
/// field type of the header (OI-57 convention 2; CABI-010).
///
/// cbindgen:prefix-with-name=false
/// cbindgen:rename-all=None
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    non_camel_case_types,
    reason = "the variants are the C constants (OI-57 convention 2)"
)]
pub enum ccsds_time_cds_day {
    /// [`ccsds_time_format_t::day_len`]: a 16-bit CDS day segment (301.0 §3.3.2).
    CCSDS_TIME_CDS_DAY_16 = 0,
    /// [`ccsds_time_format_t::day_len`]: a 24-bit CDS day segment (301.0 §3.3.2).
    CCSDS_TIME_CDS_DAY_24 = 1,
}
mirror!(pub ccsds_time_cds_day: u8 { CCSDS_TIME_CDS_DAY_16, CCSDS_TIME_CDS_DAY_24 });
/// The sub-millisecond segment of a CDS code (301.0 §3.3).
///
/// A `uint8_t` argument or field is one of the enumerators below; the type itself is not a
/// field type of the header (OI-57 convention 2; CABI-010).
///
/// cbindgen:prefix-with-name=false
/// cbindgen:rename-all=None
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    non_camel_case_types,
    reason = "the variants are the C constants (OI-57 convention 2)"
)]
pub enum ccsds_time_cds_submillis {
    /// [`ccsds_time_format_t::subms`]: no CDS submillisecond segment (301.0 §3.3.2).
    CCSDS_TIME_CDS_SUBMS_NONE = 0,
    /// [`ccsds_time_format_t::subms`]: microseconds of millisecond, 16 bits (301.0 §3.3.2).
    CCSDS_TIME_CDS_SUBMS_MICROS = 1,
    /// [`ccsds_time_format_t::subms`]: picoseconds of millisecond, 32 bits (301.0 §3.3.2).
    CCSDS_TIME_CDS_SUBMS_PICOS = 2,
}
mirror!(pub ccsds_time_cds_submillis: u8 { CCSDS_TIME_CDS_SUBMS_NONE, CCSDS_TIME_CDS_SUBMS_MICROS, CCSDS_TIME_CDS_SUBMS_PICOS });
/// The calendar variation of a CCS code (301.0 §3.4).
///
/// A `uint8_t` argument or field is one of the enumerators below; the type itself is not a
/// field type of the header (OI-57 convention 2; CABI-010).
///
/// cbindgen:prefix-with-name=false
/// cbindgen:rename-all=None
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    non_camel_case_types,
    reason = "the variants are the C constants (OI-57 convention 2)"
)]
pub enum ccsds_time_ccs_variation {
    /// CCS and ASCII variation: month and day of month, CCS bit 4 = 0, ASCII code A
    /// (301.0 §3.4.2, §3.5.1.1).
    CCSDS_TIME_MONTH_DAY = 0,
    /// CCS and ASCII variation: day of year, CCS bit 4 = 1, ASCII code B (301.0 §3.4.2,
    /// §3.5.1.2).
    CCSDS_TIME_DAY_OF_YEAR = 1,
}
mirror!(pub ccsds_time_ccs_variation: u8 { CCSDS_TIME_MONTH_DAY, CCSDS_TIME_DAY_OF_YEAR });

/// Largest P-field, in octets (301.0 §3.1.1).
pub const CCSDS_TIME_MAX_PFIELD_LEN: u32 = 8;
/// Largest number of CUC fine octets (301.0 §3.2.2).
pub const CCSDS_TIME_CUC_MAX_FINE: u32 = 10;
/// Largest agency-defined T-field, in octets (301.0 §3.6.2).
pub const CCSDS_TIME_MAX_AGENCY_LEN: u32 = 16;
/// Largest ASCII time code, in octets: code A with 12 fraction digits and `Z` (301.0 §3.5.1).
pub const CCSDS_TIME_MAX_ASCII_LEN: u32 = 33;

/// Anomaly bit: reserved time code ID, decoded as `CCSDS_TIME_UNKNOWN` (bit 0 of
/// `TimeAnomaly`; TIME-002, API-032).
pub const CCSDS_TIME_ANOMALY_RESERVED_TIME_CODE_ID: u32 = 1 << 0;
/// Anomaly bit: CCS day of year with a non-zero high nibble (bit 2; 301.0 §3.4.1.2, API-032).
pub const CCSDS_TIME_ANOMALY_NON_ZERO_DOY_HIGH_NIBBLE: u32 = 1 << 2;
/// Anomaly bit: a P-field extension the time code does not define (bit 3; TIME-005, API-032).
pub const CCSDS_TIME_ANOMALY_UNDEFINED_PFIELD_EXTENSION: u32 = 1 << 3;

/// [`ccsds_time_ascii_subset_t::present`]: the variation (code A or B) is known.
pub const CCSDS_TIME_SUBSET_VARIATION: u32 = 1 << 0;
/// [`ccsds_time_ascii_subset_t::present`]: `year` is present.
pub const CCSDS_TIME_SUBSET_YEAR: u32 = 1 << 1;
/// [`ccsds_time_ascii_subset_t::present`]: `month` is present.
pub const CCSDS_TIME_SUBSET_MONTH: u32 = 1 << 2;
/// [`ccsds_time_ascii_subset_t::present`]: `day` is present.
pub const CCSDS_TIME_SUBSET_DAY: u32 = 1 << 3;
/// [`ccsds_time_ascii_subset_t::present`]: `day_of_year` is present.
pub const CCSDS_TIME_SUBSET_DAY_OF_YEAR: u32 = 1 << 4;
/// [`ccsds_time_ascii_subset_t::present`]: `hour` is present.
pub const CCSDS_TIME_SUBSET_HOUR: u32 = 1 << 5;
/// [`ccsds_time_ascii_subset_t::present`]: `minute` is present.
pub const CCSDS_TIME_SUBSET_MINUTE: u32 = 1 << 6;
/// [`ccsds_time_ascii_subset_t::present`]: `second` is present.
pub const CCSDS_TIME_SUBSET_SECOND: u32 = 1 << 7;
/// [`ccsds_time_ascii_subset_t::present`]: `fraction` and `fraction_digits` are present.
pub const CCSDS_TIME_SUBSET_FRACTION: u32 = 1 << 8;

/// A time code format: what a P-field carries, or an implicit format (301.0 §3; TIME-001…006).
///
/// `code` selects the fields that apply; the others are ignored on input and 0 on output.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_time_format_t {
    /// `CCSDS_TIME_CUC`, `_CDS`, `_CCS`, or `_AGENCY` (`_UNKNOWN` on output only).
    pub code: u32,
    /// CUC and CDS: 1 for an agency-defined epoch (CUC Level 2), 0 for 1958 January 1 (CUC
    /// Level 1).
    pub agency_epoch: u8,
    /// CUC: octets of the basic time unit, 1 to 7.
    pub coarse_octets: u8,
    /// CUC: octets of the fractional time unit, 0 to 10.
    pub fine_octets: u8,
    /// CUC: P-field octet 2 bits 6–7, reserved for mission definition, 0 to 3.
    pub mission_bits: u8,
    /// CUC: 1 to write P-field octet 2 even when no field needs it.
    pub octet2: u8,
    /// CDS: `CCSDS_TIME_CDS_DAY_16` or `_24`.
    pub day_len: u8,
    /// CDS: `CCSDS_TIME_CDS_SUBMS_NONE`, `_MICROS`, or `_PICOS`.
    pub subms: u8,
    /// CCS: `CCSDS_TIME_MONTH_DAY` or `CCSDS_TIME_DAY_OF_YEAR`.
    pub variation: u8,
    /// CCS: number of subsecond octets, 0 to 6.
    pub subsecond_octets: u8,
    /// Agency-defined: T-field length, 1 to 16.
    pub t_len: u8,
    /// Number of P-field extension octets in `tail`, 0 to 7 (6 for CUC, after octet 2).
    pub tail_len: u8,
    /// P-field extension octets the code does not define, kept on round trip (TIME-005).
    pub tail: [u8; 7],
}

/// A time code value; `code` of its format selects the fields that apply (301.0 §3;
/// TIME-010…033). Fields that do not apply are ignored on input and 0 on output.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_time_value_t {
    /// CUC: count of basic time units.
    pub coarse: u64,
    /// CCS: subsecond value, two decimal digits per subsecond octet.
    pub subsecond: u64,
    /// CDS: day segment.
    pub day: u32,
    /// CDS: milliseconds of day, at most 86 400 999.
    pub ms_of_day: u32,
    /// CDS: microseconds (at most 999) or picoseconds (at most 999 999 999) of millisecond.
    pub subms: u32,
    /// CCS: year, 1 to 9999.
    pub year: u16,
    /// CCS, day-of-year variation: day of year.
    pub day_of_year: u16,
    /// CUC: fine time, left-aligned as on the wire; octets from `fine_len` on are 0.
    pub fine: [u8; 10],
    /// CUC: number of fine octets, 0 to 10.
    pub fine_len: u8,
    /// CCS: the date's variation, `CCSDS_TIME_MONTH_DAY` or `CCSDS_TIME_DAY_OF_YEAR`.
    pub variation: u8,
    /// CCS, month-day variation: month, 1 to 12.
    pub month: u8,
    /// CCS, month-day variation: day of month.
    pub day_of_month: u8,
    /// CCS: hour, 0 to 23.
    pub hour: u8,
    /// CCS: minute, 0 to 59.
    pub minute: u8,
    /// CCS: second, 0 to 60.
    pub second: u8,
    /// Agency-defined: number of T-field octets in `tfield`.
    pub tfield_len: u8,
    /// Agency-defined: the T-field.
    pub tfield: [u8; 16],
}

/// A decoded time code: its format, value, P-field, and length (301.0 §3; TIME-001…006,
/// API-010, API-032).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_time_decoded_t {
    /// The format, from the P-field or as given; `code` is `CCSDS_TIME_UNKNOWN` for a reserved
    /// time code ID decoded in lenient mode.
    pub format: ccsds_time_format_t,
    /// The value; all 0 for `CCSDS_TIME_UNKNOWN`.
    pub value: ccsds_time_value_t,
    /// The P-field octets as received; `pfield_len` is 0 for an implicit P-field.
    pub pfield: [u8; 8],
    /// Number of P-field octets, 0 to 8.
    pub pfield_len: u8,
    /// Lenient-mode anomaly flags, `CCSDS_TIME_ANOMALY_*`; 0 in strict mode.
    pub anomalies: u32,
    /// Octets consumed: P-field and T-field.
    pub len: usize,
}

/// A parsed P-field (301.0 §3.1.1; TIME-001, TIME-002, TIME-005).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_time_pfield_t {
    /// The octets, first to last.
    pub octets: [u8; 8],
    /// Number of octets, 1 to 8.
    pub len: u8,
    /// Time code identification, octet 1 bits 1–3.
    pub time_code_id: u8,
    /// Whether the time code ID is one CCSDS reserves.
    pub reserved: bool,
}

/// A calendar date (301.0 §3.4.1; TIME-033).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_time_date_t {
    /// Year, 1 to 9999.
    pub year: u16,
    /// Month, 1 to 12.
    pub month: u8,
    /// Day of month.
    pub day: u8,
}

/// A complete ASCII time code A or B (301.0 §3.5.1.1–2; TIME-031).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_time_ascii_t {
    /// Decimal fraction of the second, as an integer of `fraction_digits` digits.
    pub fraction: u64,
    /// Year, 1 to 9999.
    pub year: u16,
    /// Code B: day of year.
    pub day_of_year: u16,
    /// `CCSDS_TIME_MONTH_DAY` (code A) or `CCSDS_TIME_DAY_OF_YEAR` (code B).
    pub variation: u8,
    /// Code A: month.
    pub month: u8,
    /// Code A: day of month.
    pub day: u8,
    /// Hour, 0 to 23.
    pub hour: u8,
    /// Minute, 0 to 59.
    pub minute: u8,
    /// Second, 0 to 60.
    pub second: u8,
    /// Number of fraction digits, 0 to 12; 0 writes no period.
    pub fraction_digits: u8,
    /// 1 if the code ends with `Z`.
    pub utc: u8,
}

/// An ASCII code or subset of 301.0 §3.5.1.3: every field present is valid (TIME-032).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_time_ascii_subset_t {
    /// Which fields are present: `CCSDS_TIME_SUBSET_*` bits.
    pub present: u32,
    /// Decimal fraction of the second.
    pub fraction: u64,
    /// Year.
    pub year: u16,
    /// Day of year.
    pub day_of_year: u16,
    /// `CCSDS_TIME_MONTH_DAY` (code A) or `CCSDS_TIME_DAY_OF_YEAR` (code B).
    pub variation: u8,
    /// Month.
    pub month: u8,
    /// Day of month.
    pub day: u8,
    /// Hour.
    pub hour: u8,
    /// Minute.
    pub minute: u8,
    /// Second.
    pub second: u8,
    /// Number of fraction digits.
    pub fraction_digits: u8,
    /// Whether the code ends with `Z`.
    pub utc: bool,
}

/// Options of the ASCII parsers (301.0 §3.5.1; TIME-031).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_time_ascii_options_t {
    /// Largest number of fraction digits accepted, 0 to 12.
    pub max_fraction_digits: u8,
}

/// The layout of an ASCII code to produce (301.0 §3.5.1; TIME-031, TIME-033).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_time_ascii_format_t {
    /// `CCSDS_TIME_MONTH_DAY` (code A) or `CCSDS_TIME_DAY_OF_YEAR` (code B).
    pub variation: u8,
    /// Fraction digits, 0 to 12.
    pub fraction_digits: u8,
    /// 1 to end the code with `Z`.
    pub utc: u8,
}

/// A time to convert, or a converted time: a CDS or CCS code (`format` and `value`), or an
/// ASCII code (`format.code` = `CCSDS_TIME_ASCII`, and `ascii`) (TIME-033).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_time_instant_t {
    /// The code: `CCSDS_TIME_CDS`, `_CCS`, or `_ASCII`, and for CDS and CCS its format.
    pub format: ccsds_time_format_t,
    /// CDS and CCS: the value.
    pub value: ccsds_time_value_t,
    /// ASCII: the code.
    pub ascii: ccsds_time_ascii_t,
}

/// What [`ccsds_time_convert`] produces (TIME-033).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_time_convert_config_t {
    /// The target: a CDS or CCS format, or `code` = `CCSDS_TIME_ASCII`.
    pub to: ccsds_time_format_t,
    /// For an ASCII target: its layout.
    pub ascii: ccsds_time_ascii_format_t,
    /// 1 if `agency_epoch` gives the epoch of agency-epoch CDS codes, on either side.
    pub has_agency_epoch: u8,
    /// The agency-defined epoch of a CDS code (301.0 §3.3.2).
    pub agency_epoch: ccsds_time_date_t,
}

fn variation(value: u8) -> Result<CcsVariation> {
    match parse::<ccsds_time_ccs_variation>(value)? {
        ccsds_time_ccs_variation::CCSDS_TIME_MONTH_DAY => Ok(CcsVariation::MonthDay),
        ccsds_time_ccs_variation::CCSDS_TIME_DAY_OF_YEAR => Ok(CcsVariation::DayOfYear),
    }
}

const fn variation_code(v: CcsVariation) -> u8 {
    match v {
        CcsVariation::MonthDay => CCSDS_TIME_MONTH_DAY,
        CcsVariation::DayOfYear => CCSDS_TIME_DAY_OF_YEAR,
    }
}

fn tail(f: &ccsds_time_format_t) -> Result<PFieldTail> {
    PFieldTail::new(
        f.tail
            .get(..usize::from(f.tail_len))
            .ok_or_else(invalid_argument)?,
    )
}

/// The time format of a C struct, each characteristic parsed into its type (RS-020).
pub(crate) fn time_format(f: &ccsds_time_format_t) -> Result<TimeFormat> {
    let epoch = abi::flag(f.agency_epoch)?;
    Ok(match parse::<ccsds_time_code>(f.code)? {
        ccsds_time_code::CCSDS_TIME_CUC => {
            let level = if epoch {
                CucEpoch::Agency
            } else {
                CucEpoch::Tai1958
            };
            let mut c = CucFormat::new(level, f.coarse_octets, f.fine_octets)?;
            if f.mission_bits != 0 {
                c = c.with_mission_bits(f.mission_bits)?;
            }
            if abi::flag(f.octet2)? {
                c = c.with_octet2();
            }
            let t = tail(f)?;
            if !t.is_empty() {
                c = c.with_tail(t)?;
            }
            TimeFormat::Cuc(c)
        }
        ccsds_time_code::CCSDS_TIME_CDS => {
            let day = match parse::<ccsds_time_cds_day>(f.day_len)? {
                ccsds_time_cds_day::CCSDS_TIME_CDS_DAY_16 => CdsDayLen::Bits16,
                ccsds_time_cds_day::CCSDS_TIME_CDS_DAY_24 => CdsDayLen::Bits24,
            };
            let subms = match parse::<ccsds_time_cds_submillis>(f.subms)? {
                ccsds_time_cds_submillis::CCSDS_TIME_CDS_SUBMS_NONE => CdsSubMs::None,
                ccsds_time_cds_submillis::CCSDS_TIME_CDS_SUBMS_MICROS => CdsSubMs::Micros,
                ccsds_time_cds_submillis::CCSDS_TIME_CDS_SUBMS_PICOS => CdsSubMs::Picos,
            };
            let epoch = if epoch {
                CdsEpoch::Agency
            } else {
                CdsEpoch::Ccsds1958
            };
            TimeFormat::Cds(CdsFormat::new(epoch, day, subms).with_tail(tail(f)?))
        }
        ccsds_time_code::CCSDS_TIME_CCS => TimeFormat::Ccs(
            CcsFormat::new(variation(f.variation)?, f.subsecond_octets)?.with_tail(tail(f)?),
        ),
        ccsds_time_code::CCSDS_TIME_AGENCY => {
            TimeFormat::Agency(AgencyFormat::new(f.t_len)?.with_tail(tail(f)?))
        }
        // Values of a decoded time only: a reserved code and an ASCII time are not encodable.
        ccsds_time_code::CCSDS_TIME_UNKNOWN | ccsds_time_code::CCSDS_TIME_ASCII => {
            return Err(invalid_argument());
        }
    })
}

fn tail_out(t: PFieldTail, out: &mut ccsds_time_format_t) {
    let bytes = t.as_bytes();
    for (d, s) in out.tail.iter_mut().zip(bytes) {
        *d = *s;
    }
    out.tail_len = u8::try_from(bytes.len()).unwrap_or(0);
}

const fn base_format(code: u32) -> ccsds_time_format_t {
    ccsds_time_format_t {
        code,
        agency_epoch: 0,
        coarse_octets: 0,
        fine_octets: 0,
        mission_bits: 0,
        octet2: 0,
        day_len: 0,
        subms: 0,
        variation: 0,
        subsecond_octets: 0,
        t_len: 0,
        tail_len: 0,
        tail: [0; 7],
    }
}

/// The C struct of a time format.
pub(crate) fn format_out(f: &TimeFormat) -> ccsds_time_format_t {
    match f {
        TimeFormat::Cuc(c) => {
            let mut out = ccsds_time_format_t {
                agency_epoch: u8::from(c.epoch() == CucEpoch::Agency),
                coarse_octets: c.coarse_octets(),
                fine_octets: c.fine_octets(),
                mission_bits: c.mission_bits(),
                octet2: u8::from(c.has_octet2()),
                ..base_format(CCSDS_TIME_CUC)
            };
            tail_out(c.tail(), &mut out);
            out
        }
        TimeFormat::Cds(c) => {
            let mut out = ccsds_time_format_t {
                agency_epoch: u8::from(c.epoch() == CdsEpoch::Agency),
                day_len: match c.day_len() {
                    CdsDayLen::Bits16 => CCSDS_TIME_CDS_DAY_16,
                    CdsDayLen::Bits24 => CCSDS_TIME_CDS_DAY_24,
                },
                subms: match c.subms() {
                    CdsSubMs::None => CCSDS_TIME_CDS_SUBMS_NONE,
                    CdsSubMs::Micros => CCSDS_TIME_CDS_SUBMS_MICROS,
                    CdsSubMs::Picos => CCSDS_TIME_CDS_SUBMS_PICOS,
                },
                ..base_format(CCSDS_TIME_CDS)
            };
            tail_out(c.tail(), &mut out);
            out
        }
        TimeFormat::Ccs(c) => {
            let mut out = ccsds_time_format_t {
                variation: variation_code(c.variation()),
                subsecond_octets: c.subsecond_octets(),
                ..base_format(CCSDS_TIME_CCS)
            };
            tail_out(c.tail(), &mut out);
            out
        }
        TimeFormat::Agency(c) => {
            let mut out = ccsds_time_format_t {
                t_len: u8::try_from(c.t_len()).unwrap_or(0),
                ..base_format(CCSDS_TIME_AGENCY)
            };
            tail_out(c.tail(), &mut out);
            out
        }
    }
}

/// CUC fine time from its C octets: left-aligned, with no octet set from `fine_len` on.
fn fine_in(v: &ccsds_time_value_t) -> Result<u128> {
    let n = usize::from(v.fine_len);
    let (used, rest) = v.fine.split_at_checked(n).ok_or_else(invalid_argument)?;
    if rest.iter().any(|&b| b != 0) {
        return Err(invalid_argument());
    }
    let mut octets = [0_u8; 16];
    for (d, s) in octets.iter_mut().zip(used) {
        *d = *s;
    }
    Ok(u128::from_be_bytes(octets))
}

fn date_in(variation: u8, year: u16, month: u8, day: u8, day_of_year: u16) -> Result<CalendarDate> {
    let year = Year::try_from(year)?;
    match self::variation(variation)? {
        CcsVariation::MonthDay => CalendarDate::from_month_day(year, Month::try_from(month)?, day),
        CcsVariation::DayOfYear => CalendarDate::from_day_of_year(year, day_of_year),
    }
}

/// The time code of a C format and value, each field parsed into its type (RS-020).
pub(crate) fn code_in(format: TimeFormat, v: &ccsds_time_value_t) -> Result<TimeCode> {
    Ok(match format {
        TimeFormat::Cuc(f) => TimeCode::Cuc(Cuc::new(f, CucValue::new(v.coarse, fine_in(v)?))?),
        TimeFormat::Cds(f) => {
            let subms = match f.subms() {
                CdsSubMs::None => SubMillis::None,
                CdsSubMs::Micros => SubMillis::Micros(Micros::try_from(
                    u16::try_from(v.subms).unwrap_or(u16::MAX),
                )?),
                CdsSubMs::Picos => SubMillis::Picos(Picos::try_from(v.subms)?),
            };
            TimeCode::Cds(Cds::new(
                f,
                CdsValue {
                    day: v.day,
                    ms_of_day: MsOfDay::try_from(v.ms_of_day)?,
                    subms,
                },
            )?)
        }
        TimeFormat::Ccs(f) => {
            let date = date_in(v.variation, v.year, v.month, v.day_of_month, v.day_of_year)?;
            TimeCode::Ccs(Ccs::new(
                f,
                CcsValue {
                    date,
                    hour: Hour::try_from(v.hour)?,
                    minute: Minute::try_from(v.minute)?,
                    second: Second::try_from(v.second)?,
                    subsecond: v.subsecond,
                },
            )?)
        }
        TimeFormat::Agency(f) => {
            let t = v
                .tfield
                .get(..usize::from(v.tfield_len))
                .ok_or_else(invalid_argument)?;
            TimeCode::Agency(Agency::new(f, t)?)
        }
    })
}

const fn date_out(date: CalendarDate, out: &mut ccsds_time_value_t) {
    out.year = date.year().get();
    out.variation = variation_code(date.variation());
    // 0 is the C struct's value for the field the variation does not carry.
    match date.day() {
        Day::MonthDay(month, day) => {
            out.month = month.get();
            out.day_of_month = day;
            out.day_of_year = 0;
        }
        Day::Ordinal(day_of_year) => {
            out.month = 0;
            out.day_of_month = 0;
            out.day_of_year = day_of_year;
        }
    }
}

/// The C struct of a time value.
pub(crate) fn value_out(code: &TimeCode) -> ccsds_time_value_t {
    let mut out = ccsds_time_value_t::default();
    match code {
        TimeCode::Cuc(c) => {
            out.coarse = c.value().coarse();
            for (d, s) in out.fine.iter_mut().zip(c.value().fine().to_be_bytes()) {
                *d = s;
            }
            out.fine_len = c.format().fine_octets();
        }
        TimeCode::Cds(c) => {
            let v = c.value();
            out.day = v.day;
            out.ms_of_day = v.ms_of_day.get();
            out.subms = v.subms.get();
        }
        TimeCode::Ccs(c) => {
            let v = c.value();
            date_out(v.date, &mut out);
            out.hour = v.hour.get();
            out.minute = v.minute.get();
            out.second = v.second.get();
            out.subsecond = v.subsecond;
        }
        TimeCode::Agency(c) => {
            let t = c.tfield();
            for (d, s) in out.tfield.iter_mut().zip(t) {
                *d = *s;
            }
            out.tfield_len = u8::try_from(t.len()).unwrap_or(0);
        }
        // A reserved time code ID: no value (TIME-002).
        TimeCode::Unknown(_) => {}
    }
    out
}

fn pfield_octets(p: &PField) -> ([u8; 8], u8) {
    let mut octets = [0_u8; 8];
    for (d, s) in octets
        .iter_mut()
        .zip(core::iter::once(&p.first()).chain(p.rest()))
    {
        *d = *s;
    }
    (octets, u8::try_from(p.len()).unwrap_or(0))
}

/// The C struct of a decoded time code.
pub(crate) fn decoded(d: &Decoded, anomalies: AnomalySet<TimeAnomaly>) -> ccsds_time_decoded_t {
    let code = d.code();
    let (pfield, pfield_len) = d.pfield().map_or(([0; 8], 0), |p| pfield_octets(&p));
    ccsds_time_decoded_t {
        format: code
            .format()
            .map_or(base_format(CCSDS_TIME_UNKNOWN), |f| format_out(&f)),
        value: value_out(&code),
        pfield,
        pfield_len,
        anomalies: anomalies.bits(),
        len: d.len(),
    }
}

fn fraction_in(value: u64, digits: u8) -> Result<Fraction> {
    if digits > metal_ccsds::time::MAX_FRACTION_DIGITS {
        return Err(Error::out_of_range(
            field::FRACTION_DIGITS,
            u64::from(metal_ccsds::time::MAX_FRACTION_DIGITS),
            u64::from(digits),
        ));
    }
    Fraction::new(value, digits).ok_or_else(|| {
        let limit = 10_u64
            .checked_pow(u32::from(digits))
            .map_or(u64::MAX, |p| p.saturating_sub(1));
        Error::out_of_range(field::FRACTION, limit, value)
    })
}

/// The ASCII code of a C struct, each field parsed into its type (RS-020).
fn ascii_in(a: &ccsds_time_ascii_t) -> Result<AsciiTime> {
    Ok(AsciiTime {
        date: date_in(a.variation, a.year, a.month, a.day, a.day_of_year)?,
        hour: Hour::try_from(a.hour)?,
        minute: Minute::try_from(a.minute)?,
        second: Second::try_from(a.second)?,
        fraction: fraction_in(a.fraction, a.fraction_digits)?,
        utc: abi::flag(a.utc)?,
    })
}

fn ascii_out(t: &AsciiTime) -> ccsds_time_ascii_t {
    // 0 is the C struct's value for the field the variation does not carry.
    let (month, day, day_of_year) = match t.date.day() {
        Day::MonthDay(month, day) => (month.get(), day, 0),
        Day::Ordinal(day_of_year) => (0, 0, day_of_year),
    };
    ccsds_time_ascii_t {
        fraction: t.fraction.value(),
        year: t.date.year().get(),
        day_of_year,
        variation: variation_code(t.date.variation()),
        month,
        day,
        hour: t.hour.get(),
        minute: t.minute.get(),
        second: t.second.get(),
        fraction_digits: t.fraction.digits(),
        utc: u8::from(t.utc),
    }
}

fn subset_out(s: &AsciiSubset) -> ccsds_time_ascii_subset_t {
    let mut out = ccsds_time_ascii_subset_t {
        utc: s.utc(),
        ..ccsds_time_ascii_subset_t::default()
    };
    let mut set = |bit: u32, present: bool| {
        if present {
            out.present |= bit;
        }
    };
    set(CCSDS_TIME_SUBSET_VARIATION, s.variation().is_some());
    set(CCSDS_TIME_SUBSET_YEAR, s.year().is_some());
    set(CCSDS_TIME_SUBSET_MONTH, s.month().is_some());
    set(CCSDS_TIME_SUBSET_DAY, s.day().is_some());
    set(CCSDS_TIME_SUBSET_DAY_OF_YEAR, s.day_of_year().is_some());
    set(CCSDS_TIME_SUBSET_HOUR, s.hour().is_some());
    set(CCSDS_TIME_SUBSET_MINUTE, s.minute().is_some());
    set(CCSDS_TIME_SUBSET_SECOND, s.second().is_some());
    set(CCSDS_TIME_SUBSET_FRACTION, s.fraction().is_some());
    out.variation = s.variation().map_or(0, variation_code);
    out.year = s.year().map_or(0, Year::get);
    out.month = s.month().map_or(0, Month::get);
    out.day = s.day().unwrap_or(0);
    out.day_of_year = s.day_of_year().unwrap_or(0);
    out.hour = s.hour().map_or(0, Hour::get);
    out.minute = s.minute().map_or(0, Minute::get);
    out.second = s.second().map_or(0, Second::get);
    out.fraction = s.fraction().map_or(0, |f| f.value());
    out.fraction_digits = s.fraction().map_or(0, |f| f.digits());
    out
}

const fn options(o: ccsds_time_ascii_options_t) -> Result<AsciiOptions> {
    AsciiOptions::new(o.max_fraction_digits)
}

fn convert(
    from: &ccsds_time_instant_t,
    cfg: &ccsds_time_convert_config_t,
) -> Result<ccsds_time_instant_t> {
    let epoch = if abi::flag(cfg.has_agency_epoch)? {
        let e = cfg.agency_epoch;
        Some(date_in(CCSDS_TIME_MONTH_DAY, e.year, e.month, e.day, 0)?)
    } else {
        None
    };
    let instant = if from.format.code == CCSDS_TIME_ASCII {
        UtcInstant::from_ascii(&ascii_in(&from.ascii)?)
    } else {
        match code_in(time_format(&from.format)?, &from.value)? {
            TimeCode::Cds(c) => UtcInstant::from_cds(&c, epoch)?,
            TimeCode::Ccs(c) => UtcInstant::from_ccs(&c),
            TimeCode::Cuc(_) | TimeCode::Agency(_) | TimeCode::Unknown(_) => {
                return Err(invalid_argument());
            }
        }
    };
    if cfg.to.code == CCSDS_TIME_ASCII {
        let a = cfg.ascii;
        let format = AsciiFormat::new(
            variation(a.variation)?,
            a.fraction_digits,
            abi::flag(a.utc)?,
        )?;
        return Ok(ccsds_time_instant_t {
            format: base_format(CCSDS_TIME_ASCII),
            ascii: ascii_out(&instant.to_ascii(format)?),
            ..ccsds_time_instant_t::default()
        });
    }
    let code = match time_format(&cfg.to)? {
        TimeFormat::Cds(f) => TimeCode::Cds(instant.to_cds(f, epoch)?),
        TimeFormat::Ccs(f) => TimeCode::Ccs(instant.to_ccs(f)?),
        TimeFormat::Cuc(_) | TimeFormat::Agency(_) => return Err(invalid_argument()),
    };
    Ok(ccsds_time_instant_t {
        format: code
            .format()
            .map_or(base_format(CCSDS_TIME_UNKNOWN), |f| format_out(&f)),
        value: value_out(&code),
        ..ccsds_time_instant_t::default()
    })
}

fn write_octets(
    octets: &[u8],
    out: &mut crate::abi::UninitBuf<'_>,
    out_len: Out<'_, usize>,
) -> Result<()> {
    let dst = out
        .init_range(0, octets.len())
        .ok_or(Error::buffer_too_small(octets.len()))?;
    dst.copy_from_slice(octets);
    out_len.set(octets.len());
    Ok(())
}

/// Decodes a time code that starts with its P-field (301.0 §3.1; TIME-001…006, TIME-010…030,
/// API-030).
///
/// # Errors
/// `CCSDS_ERR_INCOMPLETE` (with `needed`), `CCSDS_ERR_MALFORMED` (`pfield`) for an extension
/// chain longer than 8 octets, `CCSDS_ERR_RESERVED_VALUE` in strict mode (`time_code_id`,
/// `pfield`, `subms`, `subsecond_octets`, `day_of_year`), and the value errors of each code
/// (`ms_of_day`, `subms`, BCD digits); CABI-022 violations.
///
/// # Safety
/// `bytes` is valid for `len` octets (or `NULL` with 0); `out` is valid for one write; `err` is
/// `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_time_decode(
    bytes: *const u8,
    len: usize,
    mode: u32,
    out: *mut ccsds_time_decoded_t,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `bytes` is valid for reads of `len` octets (or NULL with 0) as `# Safety`
        // states; `abi::bytes` checks NULL and range.
        let bytes_slice = unsafe { abi::bytes(bytes, len) }?;
        let mode = abi::mode(mode)?;
        // SAFETY: `out` is valid for one write as `# Safety` states; `abi::out_disjoint` checks
        // NULL, alignment, and overlap.
        let out = unsafe { abi::out_disjoint(out, &[(bytes, len)]) }?;
        let (d, anomalies) = mode.dispatch(
            || decode_with_pfield(bytes_slice),
            || decode_with_pfield_lenient(bytes_slice),
        )?;
        out.set(decoded(&d, anomalies));
        Ok(())
    })
}

/// Decodes the T-field of a time code whose format is implicit (301.0 §3.1; TIME-003).
///
/// # Errors
/// As [`ccsds_time_decode`], and the errors of the format; CABI-022 violations.
///
/// # Safety
/// `bytes` is valid for `len` octets (or `NULL` with 0); `format` is valid for a read; `out` is
/// valid for one write; `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_time_decode_implicit(
    bytes: *const u8,
    len: usize,
    format: *const ccsds_time_format_t,
    mode: u32,
    out: *mut ccsds_time_decoded_t,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `bytes` is valid for reads of `len` octets (or NULL with 0) as `# Safety`
        // states; `abi::bytes` checks NULL and range.
        let bytes_slice = unsafe { abi::bytes(bytes, len) }?;
        // SAFETY: `format` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let format_val = unsafe { abi::read(format) }?;
        let format = time_format(&format_val)?;
        let mode = abi::mode(mode)?;
        // SAFETY: `out` is valid for one write as `# Safety` states; `abi::out_disjoint` checks
        // NULL, alignment, and overlap.
        let out = unsafe { abi::out_disjoint(out, &[(bytes, len)]) }?;
        let (d, anomalies) = mode.dispatch(
            || decode_implicit(bytes_slice, &format),
            || decode_implicit_lenient(bytes_slice, &format),
        )?;
        out.set(decoded(&d, anomalies));
        Ok(())
    })
}

/// Encodes a time code, with its P-field when `include_pfield` (301.0 §3; TIME-001…033,
/// API-020…022).
///
/// # Errors
/// The errors of the format and value: `CCSDS_ERR_OUT_OF_RANGE` naming the field (`coarse`,
/// `fine`, `cds_day`, `ms_of_day`, `subms`, `year`, `month`, `day`, `day_of_year`, `hour`,
/// `minute`, `second`, `subsecond`), `CCSDS_ERR_INVALID_FIELD` (`subms`, `date`),
/// `CCSDS_ERR_LENGTH_MISMATCH` (`tfield`); `CCSDS_ERR_BUFFER_TOO_SMALL`; CABI-022 violations.
///
/// # Safety
/// `format` and `value` are valid for reads; `out` is valid for `cap` octets; `out_len` is valid
/// for one write; `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_time_encode(
    format: *const ccsds_time_format_t,
    value: *const ccsds_time_value_t,
    include_pfield: u8,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `format` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let format_val = unsafe { abi::read(format) }?;
        let format = time_format(&format_val)?;
        // SAFETY: `value` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let value = unsafe { abi::read(value) }?;
        let include_pfield = abi::flag(include_pfield)?;
        // SAFETY: `out` is valid for writes of `cap` octets as `# Safety` states;
        // `abi::bytes_uninit` checks NULL and range.
        let mut out_buf = unsafe { abi::bytes_uninit(out, cap, &[]) }?;
        // SAFETY: `out_len` is valid for one write as `# Safety` states; `abi::out_disjoint`
        // checks NULL, alignment, and overlap.
        let out_len = unsafe { abi::out_disjoint(out_len, &[(out.cast_const(), cap)]) }?;
        let code = code_in(format, &value)?;
        out_len.set(code.encode(include_pfield, &mut out_buf)?);
        Ok(())
    })
}

/// Parses the P-field that `bytes` begins with (301.0 §3.1.1; TIME-001, TIME-005).
///
/// # Errors
/// `CCSDS_ERR_INCOMPLETE` (with `needed`), `CCSDS_ERR_MALFORMED` (`pfield`); CABI-022
/// violations.
///
/// # Safety
/// `bytes` is valid for `len` octets (or `NULL` with 0); `out` is valid for one write; `err` is
/// `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_time_pfield_parse(
    bytes: *const u8,
    len: usize,
    out: *mut ccsds_time_pfield_t,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `bytes` is valid for reads of `len` octets (or NULL with 0) as `# Safety`
        // states; `abi::bytes` checks NULL and range.
        let bytes_slice = unsafe { abi::bytes(bytes, len) }?;
        // SAFETY: `out` is valid for one write as `# Safety` states; `abi::out_disjoint` checks
        // NULL, alignment, and overlap.
        let out = unsafe { abi::out_disjoint(out, &[(bytes, len)]) }?;
        let p = PField::parse(bytes_slice)?;
        let (octets, len) = pfield_octets(&p);
        out.set(ccsds_time_pfield_t {
            octets,
            len,
            time_code_id: p.id().bits(),
            reserved: p.id().is_reserved(),
        });
        Ok(())
    })
}

/// The P-field octets of a format (301.0 §3.1.1; TIME-001, TIME-005).
///
/// # Errors
/// The errors of the format, `CCSDS_ERR_BUFFER_TOO_SMALL`; CABI-022 violations.
///
/// # Safety
/// `format` is valid for a read; `out` is valid for `cap` octets; `out_len` is valid for one
/// write; `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_time_format_pfield(
    format: *const ccsds_time_format_t,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `format` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let format_val = unsafe { abi::read(format) }?;
        let format = time_format(&format_val)?;
        // SAFETY: `out` is valid for writes of `cap` octets as `# Safety` states;
        // `abi::bytes_uninit` checks NULL and range.
        let mut out_buf = unsafe { abi::bytes_uninit(out, cap, &[]) }?;
        // SAFETY: `out_len` is valid for one write as `# Safety` states; `abi::out_disjoint`
        // checks NULL, alignment, and overlap.
        let out_len = unsafe { abi::out_disjoint(out_len, &[(out.cast_const(), cap)]) }?;
        let (octets, n) = pfield_octets(&format.pfield());
        write_octets(
            octets.get(..usize::from(n)).unwrap_or_default(),
            &mut out_buf,
            out_len,
        )
    })
}

/// The T-field length of a format in octets (301.0 §3; TIME-003).
///
/// # Errors
/// The errors of the format; CABI-022 violations.
///
/// # Safety
/// `format` is valid for a read; `t_len` is valid for one write; `err` is `NULL` or valid for
/// one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_time_format_t_len(
    format: *const ccsds_time_format_t,
    t_len: *mut usize,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `format` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let format_val = unsafe { abi::read(format) }?;
        let format = time_format(&format_val)?;
        // SAFETY: `t_len` is valid for one write as `# Safety` states; `abi::out` checks NULL and
        // alignment.
        unsafe { abi::out(t_len) }?.set(format.t_len());
        Ok(())
    })
}

/// CUC time as seconds and nanoseconds, the fraction truncated (301.0 §3.2; TIME-011). Only
/// `coarse`, `fine`, and `fine_len` of `value` are read.
///
/// The basic time unit is taken to be the second (301.0 §1.2, §3.2.1); for a Level 2 code the
/// result is the time in seconds only if the agency's unit is the second.
///
/// # Errors
/// CABI-022 violations, including a `fine_len` above 10 or fine octets set from `fine_len` on.
///
/// # Safety
/// `value` is valid for a read; `seconds` and `nanoseconds` are valid for one write each; `err`
/// is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_time_cuc_to_ns(
    value: *const ccsds_time_value_t,
    seconds: *mut u64,
    nanoseconds: *mut u32,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `value` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let value = unsafe { abi::read(value) }?;
        // SAFETY: `seconds` is valid for one write as `# Safety` states; `abi::out` checks NULL
        // and alignment.
        let seconds = unsafe { abi::out(seconds) }?;
        // SAFETY: `nanoseconds` is valid for one write as `# Safety` states; `abi::out_disjoint`
        // checks NULL, alignment, and overlap.
        let nanoseconds =
            unsafe { abi::out_disjoint(nanoseconds, &[abi::ptr_range(seconds.as_ptr())]) }?;
        let (s, ns) = CucValue::new(value.coarse, fine_in(&value)?).to_seconds_nanos();
        seconds.set(s);
        nanoseconds.set(ns);
        Ok(())
    })
}

/// CUC time of a CUC format for seconds and nanoseconds, the fraction rounded down to the
/// format's resolution, so the coarse time is always `seconds` (301.0 §3.2; TIME-011, TIME-012,
/// OI-40).
///
/// The basic time unit is taken to be the second (301.0 §1.2, §3.2.1); for a Level 2 format the
/// code is right only if the agency's unit is the second.
///
/// # Errors
/// `CCSDS_ERR_OUT_OF_RANGE` (`nanoseconds`) at 10⁹ or more, or (`coarse`) when the seconds do
/// not fit; the errors of the format; CABI-022 violations, including a format that is not CUC.
///
/// # Safety
/// `format` is valid for a read; `out` is valid for one write; `err` is `NULL` or valid for one
/// write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_time_cuc_from_ns(
    format: *const ccsds_time_format_t,
    seconds: u64,
    nanoseconds: u32,
    out: *mut ccsds_time_value_t,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `format` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let format_val = unsafe { abi::read(format) }?;
        let TimeFormat::Cuc(format) = time_format(&format_val)? else {
            return Err(invalid_argument());
        };
        // SAFETY: `out` is valid for one write as `# Safety` states; `abi::out` checks NULL and
        // alignment.
        let out = unsafe { abi::out(out) }?;
        let cuc = Cuc::from_seconds_nanos(format, seconds, nanoseconds)?;
        out.set(value_out(&TimeCode::Cuc(cuc)));
        Ok(())
    })
}

/// Parses a complete ASCII code A or B; `text` must be exactly the code, without a NUL
/// (301.0 §3.5.1.1–2; TIME-031).
///
/// # Errors
/// `CCSDS_ERR_MALFORMED` for a separator, length, or trailing-octet problem,
/// `CCSDS_ERR_INVALID_FIELD` naming a subfield that holds a non-digit, `CCSDS_ERR_OUT_OF_RANGE`
/// naming a value outside its range, or `fraction` for more digits than `options` allow;
/// CABI-022 violations.
///
/// # Safety
/// `text` is valid for `len` octets (or `NULL` with 0); `options` is valid for a read; `out` is
/// valid for one write; `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_time_ascii_parse(
    text: *const u8,
    len: usize,
    options: *const ccsds_time_ascii_options_t,
    out: *mut ccsds_time_ascii_t,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `text` is valid for reads of `len` octets (or NULL with 0) as `# Safety` states;
        // `abi::bytes` checks NULL and range.
        let text_bytes = unsafe { abi::bytes(text, len) }?;
        // SAFETY: `options` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let options_val = unsafe { abi::read(options) }?;
        let options = self::options(options_val)?;
        // SAFETY: `out` is valid for one write as `# Safety` states; `abi::out_disjoint` checks
        // NULL, alignment, and overlap.
        let out = unsafe { abi::out_disjoint(out, &[(text, len)]) }?;
        out.set(ascii_out(&AsciiTime::parse(text_bytes, &options)?));
        Ok(())
    })
}

/// Writes a complete ASCII code A or B, without a NUL (301.0 §3.5.1; TIME-031, API-022).
///
/// # Errors
/// The errors of the fields (`year`, `month`, `day`, `day_of_year`, `hour`, `minute`,
/// `second`, `fraction`, `fraction_digits`), `CCSDS_ERR_BUFFER_TOO_SMALL` (with `needed`);
/// CABI-022 violations.
///
/// # Safety
/// `time` is valid for a read; `out` is valid for `cap` octets; `out_len` is valid for one
/// write; `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_time_ascii_format(
    time: *const ccsds_time_ascii_t,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `time` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let time_val = unsafe { abi::read(time) }?;
        let time = ascii_in(&time_val)?;
        // SAFETY: `out` is valid for writes of `cap` octets as `# Safety` states;
        // `abi::bytes_uninit` checks NULL and range.
        let mut out_buf = unsafe { abi::bytes_uninit(out, cap, &[]) }?;
        // SAFETY: `out_len` is valid for one write as `# Safety` states; `abi::out_disjoint`
        // checks NULL, alignment, and overlap.
        let out_len = unsafe { abi::out_disjoint(out_len, &[(out.cast_const(), cap)]) }?;
        out_len.set(time.encode(&mut out_buf)?);
        Ok(())
    })
}

/// The length in octets that [`ccsds_time_ascii_format`] writes for `time`, at most
/// `CCSDS_TIME_MAX_ASCII_LEN` (301.0 §3.5.1; TIME-031).
///
/// # Errors
/// The errors of the fields; CABI-022 violations.
///
/// # Safety
/// `time` is valid for a read; `out_len` is valid for one write; `err` is `NULL` or valid for
/// one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_time_ascii_encoded_len(
    time: *const ccsds_time_ascii_t,
    out_len: *mut usize,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `time` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let time_val = unsafe { abi::read(time) }?;
        let time = ascii_in(&time_val)?;
        // SAFETY: `out_len` is valid for one write as `# Safety` states; `abi::out` checks NULL
        // and alignment.
        unsafe { abi::out(out_len) }?.set(time.encoded_len());
        Ok(())
    })
}

/// Parses a complete ASCII code or any subset of 301.0 §3.5.1.3; `text` must be exactly the
/// code (TIME-032).
///
/// # Errors
/// `CCSDS_ERR_MALFORMED` for a shape §5.1 of time-codes.md does not allow,
/// `CCSDS_ERR_INVALID_FIELD`, `CCSDS_ERR_OUT_OF_RANGE` as [`ccsds_time_ascii_parse`];
/// CABI-022 violations.
///
/// # Safety
/// `text` is valid for `len` octets (or `NULL` with 0); `options` is valid for a read; `out` is
/// valid for one write; `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_time_ascii_subset_parse(
    text: *const u8,
    len: usize,
    options: *const ccsds_time_ascii_options_t,
    out: *mut ccsds_time_ascii_subset_t,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `text` is valid for reads of `len` octets (or NULL with 0) as `# Safety` states;
        // `abi::bytes` checks NULL and range.
        let text_bytes = unsafe { abi::bytes(text, len) }?;
        // SAFETY: `options` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let options_val = unsafe { abi::read(options) }?;
        let options = self::options(options_val)?;
        // SAFETY: `out` is valid for one write as `# Safety` states; `abi::out_disjoint` checks
        // NULL, alignment, and overlap.
        let out = unsafe { abi::out_disjoint(out, &[(text, len)]) }?;
        out.set(subset_out(&AsciiSubset::parse(text_bytes, &options)?));
        Ok(())
    })
}

/// Converts a CDS, CCS, or ASCII time to another of the three through UTC, exactly where the
/// target's resolution allows and truncated otherwise (301.0 §3.3–3.5; TIME-033).
///
/// # Errors
/// `CCSDS_ERR_INVALID_CONFIG` (`agency_epoch`) for an agency-epoch CDS code without
/// `has_agency_epoch`; `CCSDS_ERR_OUT_OF_RANGE` (`cds_day`) before the CDS epoch, (`second`) for
/// a leap second that is not 23:59:60, (`year`) outside 1 to 9999; the errors of the formats and
/// values; CABI-022 violations.
///
/// # Safety
/// `from` and `cfg` are valid for reads; `out` is valid for one write; `err` is `NULL` or valid
/// for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_time_convert(
    from: *const ccsds_time_instant_t,
    cfg: *const ccsds_time_convert_config_t,
    out: *mut ccsds_time_instant_t,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `from` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let from = unsafe { abi::read(from) }?;
        // SAFETY: `cfg` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let cfg = unsafe { abi::read(cfg) }?;
        // SAFETY: `out` is valid for one write as `# Safety` states; `abi::out` checks NULL and
        // alignment.
        let out = unsafe { abi::out(out) }?;
        out.set(convert(&from, &cfg)?);
        Ok(())
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use metal_ccsds::core::Anomaly as _;
    use metal_ccsds::core::ErrorKind;
    use metal_ccsds::time::TimeAnomaly;

    /// A CABI-022 rejection.
    const ARG: Error = Error::new(ErrorKind::InvalidField);

    #[test]
    fn anomaly_constants_are_the_flag_bits() {
        // req: GEN-043, API-033
        assert_eq!(
            CCSDS_TIME_ANOMALY_RESERVED_TIME_CODE_ID,
            1 << TimeAnomaly::ReservedTimeCodeId.bit()
        );
        assert_eq!(
            CCSDS_TIME_ANOMALY_NON_ZERO_DOY_HIGH_NIBBLE,
            1 << TimeAnomaly::NonZeroDoyHighNibble.bit()
        );
        assert_eq!(
            CCSDS_TIME_ANOMALY_UNDEFINED_PFIELD_EXTENSION,
            1 << TimeAnomaly::UndefinedPFieldExtension.bit()
        );
    }

    #[test]
    fn limits_are_the_crate_values() {
        // req: CABI-010
        assert_eq!(
            usize::try_from(CCSDS_TIME_MAX_PFIELD_LEN).ok(),
            Some(metal_ccsds::time::pfield::MAX_PFIELD_LEN)
        );
        assert_eq!(
            usize::try_from(CCSDS_TIME_MAX_ASCII_LEN).ok(),
            Some(metal_ccsds::time::MAX_ASCII_LEN)
        );
        assert_eq!(u32::from(CucFormat::MAX_FINE), CCSDS_TIME_CUC_MAX_FINE);
        assert_eq!(
            u32::from(metal_ccsds::time::code::MAX_AGENCY_LEN),
            CCSDS_TIME_MAX_AGENCY_LEN
        );
    }

    #[test]
    fn fine_octets_beyond_the_count_are_rejected() {
        // req: CABI-022, CABI-010
        let mut v = ccsds_time_value_t {
            fine_len: 1,
            ..ccsds_time_value_t::default()
        };
        v.fine[0] = 0x80;
        assert_eq!(fine_in(&v), Ok(1_u128 << 127));
        v.fine[1] = 1;
        assert_eq!(fine_in(&v), Err(ARG));
        v.fine_len = 11;
        assert_eq!(fine_in(&v), Err(ARG));
    }

    #[test]
    fn fractions_are_checked() {
        // req: TIME-031, CABI-022
        assert_eq!(fraction_in(5, 1).map(|f| f.value()), Ok(5));
        assert_eq!(
            fraction_in(10, 1),
            Err(Error::out_of_range(field::FRACTION, 9, 10))
        );
        assert_eq!(
            fraction_in(0, 13),
            Err(Error::out_of_range(field::FRACTION_DIGITS, 12, 13))
        );
    }
}
