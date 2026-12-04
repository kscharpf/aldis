//! Time codes with an explicit or implicit P-field: decode, encode, agency-defined codes
//! (301.0 §3, §3.6; TIME-001…TIME-003, TIME-005…TIME-007).

use ccsds_core::{AnomalySet, DecodeMode, Error, ErrorDetail, ErrorKind, Lenient, Result};

use crate::anomaly::TimeAnomaly;
use crate::ccs::{Ccs, CcsFormat};
use crate::cds::{Cds, CdsFormat};
use crate::cuc::{Cuc, CucFormat};
use crate::field;
use crate::pfield::{MAX_PFIELD_LEN, PField, PFieldTail, ReservedPField, TimeCodeId};
use crate::util::{octets, wide8};

/// Longest agency-defined T-field, 16 octets (301.0 §3.6.2, TIME-006).
pub const MAX_AGENCY_LEN: u8 = 16;

/// Longest T-field of any supported code: CUC with 7 + 10 octets.
const MAX_T_LEN: usize = 17;

/// Layout of an agency-defined code: its T-field length (301.0 §3.6.2, TIME-006).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AgencyFormat {
    t_len: u8,
    tail: PFieldTail,
}

impl AgencyFormat {
    /// A format with a T-field of `t_len` octets, 1–16 (301.0 §3.6.2, TIME-006).
    ///
    /// # Errors
    /// `OutOfRange` (`t_len`) outside 1–16.
    pub const fn new(t_len: u8) -> Result<Self> {
        if t_len == 0 || t_len > MAX_AGENCY_LEN {
            // Report the violated bound: 1 for zero, the maximum otherwise (GEN-041).
            let limit = if t_len == 0 { 1 } else { MAX_AGENCY_LEN };
            return Err(Error::out_of_range(
                field::T_LEN,
                wide8(limit),
                wide8(t_len),
            ));
        }
        Ok(Self {
            t_len,
            tail: PFieldTail::EMPTY,
        })
    }

    /// The same format with undefined P-field octets after octet 1 (301.0 §3.6.2, TIME-005).
    #[must_use]
    pub const fn with_tail(self, tail: PFieldTail) -> Self {
        Self { tail, ..self }
    }

    /// T-field length in octets (301.0 §3.6.2, TIME-006).
    #[must_use]
    pub const fn t_len(&self) -> usize {
        octets(self.t_len)
    }

    /// P-field length in octets: octet 1 and the undefined tail (301.0 §3.6.2, TIME-003).
    pub(crate) const fn pfield_len(&self) -> usize {
        // wrap: cannot overflow, `self.tail.len() <= MAX_PFIELD_LEN - 1` (7)
        self.tail.len().wrapping_add(1)
    }

    /// Undefined P-field octets (301.0 §3.6.2, TIME-005).
    #[must_use]
    pub const fn tail(&self) -> PFieldTail {
        self.tail
    }

    /// The P-field: bits 4–7 hold the T-field length minus one (301.0 §3.6.2, TIME-006).
    #[must_use]
    pub fn pfield(&self) -> PField {
        // wrap: cannot overflow, `self.t_len` is validated in `1..=16` by `AgencyFormat::new`
        PField::build(
            (TimeCodeId::Agency.bits() << 4) | (self.t_len.wrapping_sub(1) & 0x0F),
            &[],
            self.tail,
        )
    }

    /// The format an agency-defined P-field describes.
    fn from_pfield(pfield: &PField) -> Self {
        Self {
            // wrap: cannot overflow, 4-bit field `(first & 0x0F) <= 15` so `+ 1 <= 16`
            t_len: (pfield.first() & 0x0F).wrapping_add(1),
            tail: PFieldTail::from_chain(pfield.rest()),
        }
    }
}

/// An agency-defined code: its raw T-field (301.0 §3.6, TIME-006).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Agency {
    format: AgencyFormat,
    t: [u8; 16],
}

impl Agency {
    /// An agency-defined code with T-field `t` (301.0 §3.6.1, TIME-006).
    ///
    /// # Errors
    /// `LengthMismatch` (`tfield`) if `t` is not exactly the format's T-field length.
    pub fn new(format: AgencyFormat, t: &[u8]) -> Result<Self> {
        if t.len() != format.t_len() {
            return Err(Error::new(ErrorKind::LengthMismatch)
                .with_field(field::TFIELD)
                .with_detail(ErrorDetail::Expected {
                    expected: u64::from(format.t_len),
                    found: u64::try_from(t.len()).unwrap_or(u64::MAX),
                }));
        }
        Ok(Self::from_t(format, t))
    }

    /// Copies a T-field of the right length.
    fn from_t(format: AgencyFormat, t: &[u8]) -> Self {
        let mut octets = [0_u8; 16];
        for (d, s) in octets.iter_mut().zip(t) {
            *d = *s;
        }
        Self { format, t: octets }
    }

    /// The format (301.0 §3.6, TIME-006).
    #[must_use]
    pub const fn format(&self) -> AgencyFormat {
        self.format
    }

    /// The raw T-field (301.0 §3.6.1, TIME-006).
    #[must_use]
    pub fn tfield(&self) -> &[u8] {
        self.t.get(..self.format.t_len()).unwrap_or_default()
    }
}

/// The layout of a binary time code, for decoding with an implicit P-field (301.0 §3.1.1, TIME-001,
/// TIME-003).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TimeFormat {
    /// CUC (§3.2).
    Cuc(CucFormat),
    /// CDS (§3.3).
    Cds(CdsFormat),
    /// CCS (§3.4).
    Ccs(CcsFormat),
    /// Agency-defined (§3.6).
    Agency(AgencyFormat),
}

impl TimeFormat {
    /// T-field length in octets (301.0 §3.1.2, TIME-003).
    #[must_use]
    pub const fn t_len(&self) -> usize {
        match self {
            Self::Cuc(f) => f.t_len(),
            Self::Cds(f) => f.t_len(),
            Self::Ccs(f) => f.t_len(),
            Self::Agency(f) => f.t_len(),
        }
    }

    /// Length in octets of a time code of this format as [`TimeCode::encode`] writes it: the
    /// P-field (with its octet 2 and undefined tail, if the format has them) if `include_pfield`,
    /// then the T-field. A caller sizes a buffer, or the secondary header of a Space Packet, from
    /// the format alone, without a trial encode; in a `const` context the length is a compile-time
    /// constant (301.0 §3.1.1, §3.1.2; TIME-003, TIME-007).
    #[must_use]
    pub const fn encoded_len(&self, include_pfield: bool) -> usize {
        let p_len = if include_pfield {
            match self {
                Self::Cuc(f) => f.pfield_len(),
                Self::Cds(f) => f.pfield_len(),
                Self::Ccs(f) => f.pfield_len(),
                Self::Agency(f) => f.pfield_len(),
            }
        } else {
            0
        };
        // wrap: cannot overflow, `p_len <= MAX_PFIELD_LEN` (8) and `t_len() <= 16` so sum <= 24
        p_len.wrapping_add(self.t_len())
    }

    /// The P-field describing this format (301.0 §3.1.1, TIME-001).
    #[must_use]
    pub fn pfield(&self) -> PField {
        match self {
            Self::Cuc(f) => f.pfield(),
            Self::Cds(f) => f.pfield(),
            Self::Ccs(f) => f.pfield(),
            Self::Agency(f) => f.pfield(),
        }
    }

    /// Whether the format carries undefined P-field octets (TIME-005).
    const fn has_tail(&self) -> bool {
        match self {
            Self::Cuc(f) => !f.tail().is_empty(),
            Self::Cds(f) => !f.tail().is_empty(),
            Self::Ccs(f) => !f.tail().is_empty(),
            Self::Agency(f) => !f.tail().is_empty(),
        }
    }
}

/// A binary time code (301.0 §3.2–3.4, §3.6; TIME-001, TIME-002, TIME-006).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TimeCode {
    /// CUC (301.0 §3.2).
    Cuc(Cuc),
    /// CDS (301.0 §3.3).
    Cds(Cds),
    /// CCS (301.0 §3.4).
    Ccs(Ccs),
    /// Agency-defined (301.0 §3.6, TIME-006).
    Agency(Agency),
    /// A reserved time code ID, returned in lenient mode with its P-field only; the T-field
    /// length is undefined, so the caller parses it (TIME-002).
    Unknown(ReservedPField),
}

/// A successful decode: the code and the octets consumed (301.0 §3.1; TIME-003). A lenient
/// decode returns it in a [`Lenient`] with its anomalies (API-032, GEN-043).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decoded {
    code: TimeCode,
    pfield: Option<PField>,
    len: usize,
}

impl Decoded {
    /// The time code (301.0 §3.1.1, TIME-001).
    #[must_use]
    pub const fn code(&self) -> TimeCode {
        self.code
    }

    /// The P-field exactly as received, for [`decode_with_pfield`]; `None` for [`decode_implicit`]
    /// (301.0 §3.1.1; TIME-001, TIME-005). [`TimeCode::pfield`] gives the canonical P-field of the
    /// code, which differs only for a CUC P-field that splits its octet counts non-canonically.
    #[must_use]
    pub const fn pfield(&self) -> Option<PField> {
        self.pfield
    }

    /// Octets consumed: P-field (if explicit) plus T-field, or the P-field alone for
    /// [`TimeCode::Unknown`] (301.0 §3.1, TIME-003).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Always `false`: a decode consumes at least one octet (301.0 §3.1, TIME-003).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }
}

/// Decodes the T-field `t` (exactly `format.t_len()` octets).
fn decode_t(
    format: TimeFormat,
    t: &[u8],
    mode: DecodeMode,
    anomalies: &mut AnomalySet<TimeAnomaly>,
) -> Result<TimeCode> {
    Ok(match format {
        TimeFormat::Cuc(f) => TimeCode::Cuc(Cuc::from_t(f, t)),
        TimeFormat::Cds(f) => TimeCode::Cds(Cds::from_t(f, t)?),
        TimeFormat::Ccs(f) => TimeCode::Ccs(Ccs::from_t(f, t, mode, anomalies)?),
        TimeFormat::Agency(f) => TimeCode::Agency(Agency::from_t(f, t)),
    })
}

/// The T-field starting at `start` of `bytes`, `len` octets long.
fn t_field(bytes: &[u8], start: usize, len: usize) -> Result<&[u8]> {
    let end = start.saturating_add(len);
    bytes.get(start..end).ok_or(Error::incomplete(end))
}

/// Decodes a time code whose P-field is present at the start of `bytes`, in strict mode; octets
/// after the T-field are ignored (301.0 §3.1; TIME-001…TIME-003, TIME-005, TIME-006, API-031).
///
/// # Errors
/// - `Incomplete` if `bytes` ends inside the P-field or the T-field.
/// - `Malformed` for a P-field longer than 8 octets (TIME-005).
/// - `ReservedValue` for a reserved time code ID (TIME-002) or undefined P-field extension
///   octets (TIME-005).
/// - `ReservedValue` for CDS submillisecond code `11` or CCS resolution `111`.
/// - The range and BCD errors of the code (TIME-021, TIME-030, TIME-034).
pub fn decode_with_pfield(bytes: &[u8]) -> Result<Decoded> {
    pfield_in(bytes, DecodeMode::Strict).map(|(decoded, _)| decoded)
}

/// Decodes a time code as [`decode_with_pfield`] does, in lenient mode (API-032).
///
/// A reserved time code ID gives [`TimeCode::Unknown`] and undefined P-field extension octets
/// are kept, each with an anomaly flag (TIME-002, TIME-005).
///
/// # Errors
/// As for [`decode_with_pfield`], except the deviations that are anomalies.
pub fn decode_with_pfield_lenient(bytes: &[u8]) -> Result<Lenient<Decoded, TimeAnomaly>> {
    pfield_in(bytes, DecodeMode::Lenient)
        .map(|(decoded, anomalies)| Lenient::new(decoded, anomalies))
}

fn pfield_in(bytes: &[u8], mode: DecodeMode) -> Result<(Decoded, AnomalySet<TimeAnomaly>)> {
    let pfield = PField::parse(bytes)?;
    let mut anomalies = AnomalySet::empty();
    let format = match pfield.id() {
        TimeCodeId::CucLevel1 | TimeCodeId::CucLevel2 => {
            TimeFormat::Cuc(CucFormat::from_pfield(&pfield))
        }
        TimeCodeId::Cds => TimeFormat::Cds(CdsFormat::from_pfield(&pfield)?),
        TimeCodeId::Ccs => TimeFormat::Ccs(CcsFormat::from_pfield(&pfield)?),
        TimeCodeId::Agency => TimeFormat::Agency(AgencyFormat::from_pfield(&pfield)),
        TimeCodeId::Reserved000 | TimeCodeId::Reserved011 | TimeCodeId::Reserved111 => {
            return match mode {
                DecodeMode::Strict => {
                    Err(Error::new(ErrorKind::ReservedValue).with_field(field::TIME_CODE_ID))
                }
                DecodeMode::Lenient => Ok((
                    Decoded {
                        code: TimeCode::Unknown(ReservedPField::from_reserved(pfield)),
                        pfield: Some(pfield),
                        len: pfield.len(),
                    },
                    AnomalySet::from_flags(&[TimeAnomaly::ReservedTimeCodeId]),
                )),
            };
        }
    };
    if format.has_tail() {
        match mode {
            DecodeMode::Strict => {
                return Err(Error::new(ErrorKind::ReservedValue).with_field(field::PFIELD));
            }
            DecodeMode::Lenient => anomalies.insert(TimeAnomaly::UndefinedPFieldExtension),
        }
    }
    let t = t_field(bytes, pfield.len(), format.t_len())?;
    let code = decode_t(format, t, mode, &mut anomalies)?;
    let decoded = Decoded {
        code,
        pfield: Some(pfield),
        len: pfield.len().saturating_add(t.len()),
    };
    Ok((decoded, anomalies))
}

/// Decodes a T-field at the start of `bytes` whose layout is known from management (implicit
/// P-field, 301.0 §3.1.1), in strict mode; octets after it are ignored (TIME-003).
///
/// # Errors
/// `Incomplete` if `bytes` is shorter than the T-field; the range and BCD errors of the code.
pub fn decode_implicit(bytes: &[u8], format: &TimeFormat) -> Result<Decoded> {
    implicit_in(bytes, format, DecodeMode::Strict).map(|(decoded, _)| decoded)
}

/// Decodes a T-field as [`decode_implicit`] does, in lenient mode (API-032).
///
/// # Errors
/// As for [`decode_implicit`], except the deviations that are anomalies.
pub fn decode_implicit_lenient(
    bytes: &[u8],
    format: &TimeFormat,
) -> Result<Lenient<Decoded, TimeAnomaly>> {
    implicit_in(bytes, format, DecodeMode::Lenient)
        .map(|(decoded, anomalies)| Lenient::new(decoded, anomalies))
}

fn implicit_in(
    bytes: &[u8],
    format: &TimeFormat,
    mode: DecodeMode,
) -> Result<(Decoded, AnomalySet<TimeAnomaly>)> {
    let t = t_field(bytes, 0, format.t_len())?;
    let mut anomalies = AnomalySet::empty();
    let code = decode_t(*format, t, mode, &mut anomalies)?;
    let decoded = Decoded {
        code,
        pfield: None,
        len: t.len(),
    };
    Ok((decoded, anomalies))
}

impl TimeCode {
    /// The format, or `None` for [`TimeCode::Unknown`] (301.0 §3.1.1, TIME-001).
    #[must_use]
    pub const fn format(&self) -> Option<TimeFormat> {
        match self {
            Self::Cuc(c) => Some(TimeFormat::Cuc(c.format())),
            Self::Cds(c) => Some(TimeFormat::Cds(c.format())),
            Self::Ccs(c) => Some(TimeFormat::Ccs(c.format())),
            Self::Agency(c) => Some(TimeFormat::Agency(c.format())),
            Self::Unknown(_) => None,
        }
    }

    /// The P-field that describes this code (301.0 §3.1.1; TIME-001, TIME-002).
    #[must_use]
    pub fn pfield(&self) -> PField {
        match self {
            Self::Cuc(c) => c.format().pfield(),
            Self::Cds(c) => c.format().pfield(),
            Self::Ccs(c) => c.format().pfield(),
            Self::Agency(c) => c.format().pfield(),
            Self::Unknown(p) => p.pfield(),
        }
    }

    /// The T-field octets and their count.
    fn t_octets(&self) -> ([u8; MAX_T_LEN], usize) {
        let mut out = [0_u8; MAX_T_LEN];
        let (src, n): (&[u8], usize) = match self {
            Self::Cuc(c) => (&c.t_octets(), c.format().t_len()),
            Self::Cds(c) => (&c.t_octets(), c.format().t_len()),
            Self::Ccs(c) => (&c.t_octets(), c.format().t_len()),
            Self::Agency(c) => (c.tfield(), c.format().t_len()),
            Self::Unknown(_) => (&[], 0),
        };
        for (d, s) in out.iter_mut().zip(src) {
            *d = *s;
        }
        (out, n)
    }

    /// Encodes the code into the start of `out`, with its P-field first if `include_pfield`;
    /// returns the length written. Undefined P-field octets kept by a lenient decode are written
    /// back (301.0 §3.1, TIME-005).
    ///
    /// # Errors
    /// `BufferTooSmall` if `out` is too short (`out` is then unchanged); `InvalidField`
    /// (`pfield`) for [`TimeCode::Unknown`] without its P-field, which would write nothing.
    pub fn encode(
        &self,
        include_pfield: bool,
        out: &mut (impl ccsds_core::OutputBuffer + ?Sized),
    ) -> Result<usize> {
        self.encode_inner(include_pfield, out.as_target())
    }

    fn encode_inner<B: ccsds_core::OutputBuffer + ?Sized>(
        &self,
        include_pfield: bool,
        out: &mut B,
    ) -> Result<usize> {
        if !include_pfield && matches!(self, Self::Unknown(_)) {
            return Err(Error::new(ErrorKind::InvalidField).with_field(field::PFIELD));
        }
        let pfield = self.pfield();
        let (p_octets, p_len) = if include_pfield {
            (pfield.octets(), pfield.len())
        } else {
            ([0; MAX_PFIELD_LEN], 0)
        };
        let (t_octets, t_len) = self.t_octets();
        let total = p_len.saturating_add(t_len);
        let dst = out
            .init_range(0, total)
            .ok_or(Error::buffer_too_small(total))?;
        let octets = p_octets
            .iter()
            .take(p_len)
            .chain(t_octets.iter().take(t_len));
        for (d, s) in dst.iter_mut().zip(octets) {
            *d = *s;
        }
        Ok(total)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::{
        Agency, AgencyFormat, TimeCode, TimeFormat, decode_implicit, decode_implicit_lenient,
        decode_with_pfield, decode_with_pfield_lenient,
    };
    use crate::anomaly::TimeAnomaly;
    use crate::calendar::{CalendarDate, Hour, Minute, Month, Second, Year};
    use crate::ccs::{Ccs, CcsFormat, CcsValue, CcsVariation};
    use crate::cds::{
        Cds, CdsDayLen, CdsEpoch, CdsFormat, CdsSubMs, CdsValue, MsOfDay, Picos, SubMillis,
    };
    use crate::cuc::{Cuc, CucEpoch, CucFormat, CucValue};
    use crate::field;
    use crate::pfield::{MAX_PFIELD_LEN, PField, PFieldTail};
    use ccsds_core::{ErrorDetail, ErrorKind};

    /// The encoded length of a Level 1 CUC with 4 + 2 octets, as a compile-time constant.
    const LEN: usize = match CucFormat::new(CucEpoch::Tai1958, 4, 2) {
        Ok(f) => TimeFormat::Cuc(f).encoded_len(true),
        Err(_) => 0,
    };

    fn check_len(f: TimeFormat) {
        let p = f.pfield().len();
        assert_eq!(f.encoded_len(true), p.wrapping_add(f.t_len()), "{f:?}");
        assert_eq!(f.encoded_len(false), f.t_len(), "{f:?}");
        assert!(f.encoded_len(true) <= MAX_PFIELD_LEN.wrapping_add(super::MAX_T_LEN));
        if let TimeFormat::Cuc(c) = f {
            let code = TimeCode::Cuc(Cuc::new(c, CucValue::new(0, 0)).unwrap());
            for include in [false, true] {
                let mut out = [0_u8; 64];
                assert_eq!(code.encode(include, &mut out), Ok(f.encoded_len(include)));
            }
        }
    }

    #[test]
    fn encoded_len_matches_encode() {
        // req: TIME-003, TIME-007
        let tail = PFieldTail::new(&[0x80, 0x01]).unwrap();
        for epoch in [CucEpoch::Tai1958, CucEpoch::Agency] {
            for co in 1..=7 {
                for fo in 0..=10 {
                    let f = CucFormat::new(epoch, co, fo).unwrap();
                    for f in [f, f.with_octet2(), f.with_tail(tail).unwrap()] {
                        check_len(TimeFormat::Cuc(f));
                    }
                }
            }
        }
        for epoch in [CdsEpoch::Ccsds1958, CdsEpoch::Agency] {
            for day in [CdsDayLen::Bits16, CdsDayLen::Bits24] {
                for subms in [CdsSubMs::None, CdsSubMs::Micros, CdsSubMs::Picos] {
                    let f = CdsFormat::new(epoch, day, subms);
                    check_len(TimeFormat::Cds(f));
                    check_len(TimeFormat::Cds(f.with_tail(tail)));
                }
            }
        }
        for variation in [CcsVariation::MonthDay, CcsVariation::DayOfYear] {
            for n in 0..=6 {
                let f = CcsFormat::new(variation, n).unwrap();
                check_len(TimeFormat::Ccs(f));
                check_len(TimeFormat::Ccs(f.with_tail(tail)));
            }
        }
        for n in 1..=16 {
            let f = AgencyFormat::new(n).unwrap();
            check_len(TimeFormat::Agency(f));
            check_len(TimeFormat::Agency(f.with_tail(tail)));
        }
        // Against a real encode, for every kind of code `samples` builds.
        for code in samples() {
            let f = code.format().unwrap();
            for include in [false, true] {
                let mut out = [0_u8; 64];
                assert_eq!(code.encode(include, &mut out), Ok(f.encoded_len(include)));
            }
        }
        // A `const` context gives a compile-time buffer size.
        assert_eq!(LEN, 7);
    }

    fn samples() -> [TimeCode; 4] {
        let tail = PFieldTail::new(&[0x01]).unwrap();
        let cuc = CucFormat::new(CucEpoch::Agency, 2, 1).unwrap();
        let cds =
            CdsFormat::new(CdsEpoch::Ccsds1958, CdsDayLen::Bits24, CdsSubMs::Picos).with_tail(tail);
        let ccs = CcsFormat::new(CcsVariation::MonthDay, 1).unwrap();
        let agency = AgencyFormat::new(3).unwrap().with_tail(tail);
        [
            TimeCode::Cuc(Cuc::new(cuc, CucValue::new(0x0102, 3 << 120)).unwrap()),
            TimeCode::Cds(
                Cds::new(
                    cds,
                    CdsValue {
                        day: 5,
                        ms_of_day: MsOfDay::new(6).unwrap(),
                        subms: SubMillis::Picos(Picos::new(7).unwrap()),
                    },
                )
                .unwrap(),
            ),
            TimeCode::Ccs(
                Ccs::new(
                    ccs,
                    CcsValue {
                        date: CalendarDate::from_month_day(
                            Year::new(2001).unwrap(),
                            Month::new(2).unwrap(),
                            3,
                        )
                        .unwrap(),
                        hour: Hour::new(4).unwrap(),
                        minute: Minute::new(5).unwrap(),
                        second: Second::new(6).unwrap(),
                        subsecond: 78,
                    },
                )
                .unwrap(),
            ),
            TimeCode::Agency(Agency::new(agency, &[0xA, 0xB, 0xC]).unwrap()),
        ]
    }

    #[test]
    fn agency_format_and_value() {
        // req: TIME-006
        for bad in [0, 17] {
            assert_eq!(
                AgencyFormat::new(bad).unwrap_err().kind(),
                ErrorKind::OutOfRange
            );
        }
        let f = AgencyFormat::new(16).unwrap();
        assert_eq!(
            (f.t_len(), f.tail(), f.pfield().first()),
            (16, PFieldTail::EMPTY, 0x6F)
        );
        let e = Agency::new(f, &[1, 2]).unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (ErrorKind::LengthMismatch, Some(field::TFIELD))
        );
        let a = Agency::new(AgencyFormat::new(2).unwrap(), &[1, 2]).unwrap();
        assert_eq!((a.tfield(), a.format().t_len()), (&[1, 2][..], 2));
    }

    #[test]
    fn errors_report_the_violated_bound() {
        // req: TIME-006, GEN-041
        for (t_len, expected) in [(0, 1), (17, 16)] {
            let e = AgencyFormat::new(t_len).unwrap_err();
            assert_eq!(
                e.detail(),
                ErrorDetail::Expected {
                    expected,
                    found: u64::from(t_len)
                }
            );
        }
        let e = Agency::new(AgencyFormat::new(4).unwrap(), &[1, 2]).unwrap_err();
        assert_eq!(
            e.detail(),
            ErrorDetail::Expected {
                expected: 4,
                found: 2
            }
        );
    }

    #[test]
    fn every_code_round_trips_with_and_without_pfield() {
        // req: TIME-001, TIME-003, TIME-005, API-020
        for code in samples() {
            let format = code.format().unwrap();
            assert_eq!(format.pfield(), code.pfield());
            let mut out = [0_u8; 32];
            let n = code.encode(true, &mut out).unwrap();
            let lenient = decode_with_pfield_lenient(&out[..n]).unwrap();
            assert_eq!(
                (lenient.code(), lenient.len(), lenient.is_empty()),
                (code, n, false)
            );
            assert_eq!(lenient.pfield(), Some(code.pfield()));
            let tail = matches!(format, TimeFormat::Cds(_) | TimeFormat::Agency(_));
            assert_eq!(
                lenient
                    .anomalies()
                    .contains(TimeAnomaly::UndefinedPFieldExtension),
                tail
            );
            let strict = decode_with_pfield(&out[..n]);
            if tail {
                let e = strict.unwrap_err();
                assert_eq!(
                    (e.kind(), e.field()),
                    (ErrorKind::ReservedValue, Some(field::PFIELD))
                );
            } else {
                assert_eq!(strict.unwrap().code(), code);
            }
            let m = code.encode(false, &mut out).unwrap();
            assert_eq!(m, format.t_len());
            let implicit = decode_implicit(&out[..m], &format).unwrap();
            assert_eq!(
                (implicit.code(), implicit.len(), implicit.pfield()),
                (code, m, None)
            );
            let e = code.encode(true, &mut out[..n - 1]).unwrap_err();
            assert_eq!(
                (e.kind(), e.detail()),
                (ErrorKind::BufferTooSmall, ErrorDetail::Needed(n))
            );
        }
    }

    #[test]
    fn reserved_ids_and_unknown_codes() {
        // req: TIME-002, TIME-003, API-032
        let e = decode_with_pfield(&[0x30, 0]).unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (ErrorKind::ReservedValue, Some(field::TIME_CODE_ID))
        );
        let d = decode_with_pfield_lenient(&[0xB0, 0x01, 0xFF]).unwrap();
        assert_eq!(d.len(), 2);
        assert!(d.anomalies().contains(TimeAnomaly::ReservedTimeCodeId));
        let TimeCode::Unknown(reserved) = d.code() else {
            panic!("not unknown")
        };
        let p = reserved.pfield();
        assert_eq!(d.code().format(), None);
        assert_eq!(d.code().pfield(), p);
        let mut out = [0_u8; 4];
        assert_eq!(d.code().encode(true, &mut out), Ok(2));
        assert_eq!(out[..2], [0xB0, 0x01]);
        let e = d.code().encode(false, &mut out).unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (ErrorKind::InvalidField, Some(field::PFIELD))
        );
        assert_eq!(PField::parse(&[0xB0, 0x01]).unwrap(), p);
    }

    #[test]
    fn decode_errors() {
        // req: TIME-003, TIME-020, TIME-030, API-032
        let e = decode_with_pfield(&[0x1E, 0, 0]).unwrap_err();
        assert_eq!(
            (e.kind(), e.detail()),
            (ErrorKind::Incomplete, ErrorDetail::Needed(7))
        );
        assert_eq!(
            decode_with_pfield_lenient(&[0x43]).unwrap_err().kind(),
            ErrorKind::ReservedValue
        );
        assert_eq!(
            decode_with_pfield_lenient(&[0x57]).unwrap_err().kind(),
            ErrorKind::ReservedValue
        );
        let cds = TimeFormat::Cds(CdsFormat::new(
            CdsEpoch::Ccsds1958,
            CdsDayLen::Bits16,
            CdsSubMs::None,
        ));
        let e = decode_implicit_lenient(&[0, 0, 0xFF, 0xFF, 0xFF, 0xFF], &cds).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::OutOfRange);
        assert_eq!(
            decode_implicit(&[0], &cds).unwrap_err().kind(),
            ErrorKind::Incomplete
        );
        let clean = [0, 1, 0, 0, 0, 0, 0xEE];
        let ok = decode_implicit_lenient(&clean, &cds).unwrap();
        assert_eq!(*ok, decode_implicit(&clean, &cds).unwrap());
        assert!(ok.anomalies().is_empty());
        assert_eq!(ok.len(), 6);
        assert_eq!(cds.t_len(), 6);
    }
}
