//! Communications Link Control Word (232.0 §4.2; TC-030, TC-031, CMN-011).
//!
//! The CLCW travels as a Type-1 Report in the Operational Control Field of TM, AOS, and USLP
//! frames, which `ccsds-core` classifies without decoding ([`Ocf`], CMN-010, CMN-011).
//! [`Clcw::decode_report`] decodes it; [`Clcw::to_ocf`] encodes it for a frame writer.

use ccsds_core::ids::FrameSeqNum;
use ccsds_core::ocf::{OCF_LEN, Ocf, Type1Report};
use ccsds_core::{AnomalySet, DecodeMode, Error, ErrorDetail, ErrorKind, FieldId, Lenient, Result};

use crate::anomaly::TcAnomaly;
use crate::field;
use crate::header::{TcVcId, reserved};

/// Defines a CLCW field of `BITS` bits (`$max` = 2^BITS − 1) with a checked constructor.
macro_rules! clcw_field {
    ($(#[$doc:meta])* $name:ident, $max:literal, $field:expr) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
        pub struct $name(u8);

        impl $name {
            /// Largest value.
            pub const MAX: u8 = $max;

            /// The value, or `None` if it does not fit the field (API-001).
            #[must_use]
            pub const fn new(value: u8) -> Option<$name> {
                if value <= $name::MAX { Some($name(value)) } else { None }
            }

            /// The numeric value.
            #[must_use]
            pub const fn get(self) -> u8 {
                self.0
            }

            /// The low bits of `bits`, as the decoder reads them.
            const fn masked(bits: u8) -> $name {
                $name(bits & $name::MAX)
            }
        }

        impl TryFrom<u8> for $name {
            type Error = Error;

            /// # Errors
            /// `OutOfRange` naming the field if `value` does not fit.
            fn try_from(value: u8) -> Result<$name> {
                $name::new(value).ok_or(Error::out_of_range(
                    $field,
                    u64::from($name::MAX),
                    u64::from(value),
                ))
            }
        }

        impl From<$name> for u8 {
            fn from(v: $name) -> u8 {
                v.0
            }
        }
    };
}

clcw_field!(
    /// Status Field, 3 bits, mission-specific and passed through unchanged (232.0 §4.2.1.4;
    /// TC-031).
    ClcwStatus,
    0b111,
    field::CLCW_STATUS
);
clcw_field!(
    /// COP in Effect, 2 bits: `01` is COP-1 (232.0 §4.2.1.5). The decoder accepts and exposes
    /// every value; FOP-1 rejects the others itself (TC-030).
    CopInEffect,
    0b11,
    field::COP_IN_EFFECT
);
clcw_field!(
    /// FARM-B Counter, 2 bits: the two low bits of the FARM-B counter (232.0 §4.2.1.9).
    FarmBCounter,
    0b11,
    field::FARM_B_COUNTER
);

impl FarmBCounter {
    /// The next count, modulo 4: FARM-1 increments the counter for every valid Type-B frame
    /// (232.0 §4.2.1.9; 232.1 §6.1.6; COP-034).
    #[must_use]
    pub const fn next(self) -> Self {
        // wrap: modular, 2-bit FARM-B Counter modulo 4 (232.0 §4.2.1.9)
        Self(self.0.wrapping_add(1) & Self::MAX)
    }
}

impl CopInEffect {
    /// COP-1, `01` (232.0 §4.2.1.5.2).
    pub const COP_1: Self = Self(0b01);
}

/// A Communications Link Control Word (232.0 §4.2.1; TC-030, TC-031).
///
/// The Control Word Type, the CLCW Version Number, and the two Reserved Spare fields are not
/// held: the encoder writes them as `0`, `00`, and zeros (GEN-052).
#[expect(
    clippy::struct_excessive_bools,
    reason = "the five independent one-bit Flags of 232.0 §4.2.1.8, each a field of the CLCW"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Clcw {
    /// Status Field (232.0 §4.2.1.4; TC-031).
    pub status: ClcwStatus,
    /// COP in Effect (232.0 §4.2.1.5).
    pub cop_in_effect: CopInEffect,
    /// Virtual Channel Identification (232.0 §4.2.1.6).
    pub vc_id: TcVcId,
    /// No RF Available Flag (232.0 §4.2.1.8.2).
    pub no_rf_available: bool,
    /// No Bit Lock Flag (232.0 §4.2.1.8.3).
    pub no_bit_lock: bool,
    /// Lockout Flag (232.0 §4.2.1.8.4).
    pub lockout: bool,
    /// Wait Flag (232.0 §4.2.1.8.5).
    pub wait: bool,
    /// Retransmit Flag (232.0 §4.2.1.8.6).
    pub retransmit: bool,
    /// FARM-B Counter (232.0 §4.2.1.9).
    pub farm_b_counter: FarmBCounter,
    /// Report Value N(R), FARM-1's V(R) (232.0 §4.2.1.11).
    pub report_value: FrameSeqNum,
}

/// The fields of the CLCW by bit position (232.0 §4.2.1; GEN-051).
mod layout {
    use ccsds_core::bits::Field;
    use ccsds_core::ocf::OCF_LEN as N;

    pub(super) type ControlWordType = Field<N, 0, 1>;
    pub(super) type Version = Field<N, 1, 2>;
    pub(super) type Status = Field<N, 3, 3>;
    pub(super) type CopInEffect = Field<N, 6, 2>;
    pub(super) type VcId = Field<N, 8, 6>;
    pub(super) type Spare14_15 = Field<N, 14, 2>;
    pub(super) type NoRfAvailable = Field<N, 16, 1>;
    pub(super) type NoBitLock = Field<N, 17, 1>;
    pub(super) type Lockout = Field<N, 18, 1>;
    pub(super) type Wait = Field<N, 19, 1>;
    pub(super) type Retransmit = Field<N, 20, 1>;
    pub(super) type FarmBCounter = Field<N, 21, 2>;
    pub(super) type Spare23 = Field<N, 23, 1>;
    pub(super) type ReportValue = Field<N, 24, 8>;
}

/// `InvalidField` or `UnsupportedVersion` naming `field`, a fixed CLCW field that holds
/// `found`.
fn fixed(kind: ErrorKind, field: FieldId, found: u8) -> Error {
    Error::new(kind)
        .with_field(field)
        .with_detail(ErrorDetail::Expected {
            expected: 0,
            found: u64::from(found),
        })
}

impl Clcw {
    /// Decodes the four CLCW octets (232.0 §4.2.1; TC-030, TC-031). Any COP in Effect is
    /// accepted and exposed; the Status Field is passed through.
    ///
    /// # Errors
    /// - `InvalidField` (`control_word_type`) for a Control Word Type of `1`, which is not a
    ///   CLCW, and `UnsupportedVersion` (`clcw_version`) for a version other than `00`, in both
    ///   modes (API-032).
    /// - `ReservedValue` (`clcw_spare_14_15`, `clcw_spare_23`) for a Reserved Spare that is
    ///   not zero; [`decode_lenient`](Self::decode_lenient) reports
    ///   [`TcAnomaly::ClcwSpareSet`] instead.
    pub fn decode(octets: [u8; OCF_LEN]) -> Result<Self> {
        Self::parse(octets, DecodeMode::Strict).map(|(clcw, _)| clcw)
    }

    /// Decodes the four CLCW octets as [`decode`](Self::decode) does, in lenient mode: a
    /// Reserved Spare that is not zero is accepted and reported as [`TcAnomaly::ClcwSpareSet`]
    /// (TC-030, API-032).
    ///
    /// # Errors
    /// As for [`decode`](Self::decode), except the Reserved Spares.
    pub fn decode_lenient(octets: [u8; OCF_LEN]) -> Result<Lenient<Self, TcAnomaly>> {
        Self::parse(octets, DecodeMode::Lenient)
            .map(|(clcw, anomalies)| Lenient::new(clcw, anomalies))
    }

    /// The decode of both modes.
    fn parse(octets: [u8; OCF_LEN], mode: DecodeMode) -> Result<(Self, AnomalySet<TcAnomaly>)> {
        let h = &octets;
        if layout::ControlWordType::flag(h) {
            return Err(fixed(ErrorKind::InvalidField, field::CONTROL_WORD_TYPE, 1));
        }
        let version = layout::Version::get_u8(h);
        if version != 0 {
            return Err(fixed(
                ErrorKind::UnsupportedVersion,
                field::CLCW_VERSION,
                version,
            ));
        }
        let mut anomalies = AnomalySet::empty();
        for (set, fld) in [
            (layout::Spare14_15::get_u8(h) != 0, field::CLCW_SPARE_14_15),
            (layout::Spare23::flag(h), field::CLCW_SPARE_23),
        ] {
            if set {
                match mode {
                    DecodeMode::Strict => return Err(reserved(fld)),
                    DecodeMode::Lenient => anomalies.insert(TcAnomaly::ClcwSpareSet),
                }
            }
        }
        let clcw = Self {
            status: ClcwStatus::masked(layout::Status::get_u8(h)),
            cop_in_effect: CopInEffect::masked(layout::CopInEffect::get_u8(h)),
            vc_id: layout::VcId::vc_id(h),
            no_rf_available: layout::NoRfAvailable::flag(h),
            no_bit_lock: layout::NoBitLock::flag(h),
            lockout: layout::Lockout::flag(h),
            wait: layout::Wait::flag(h),
            retransmit: layout::Retransmit::flag(h),
            farm_b_counter: FarmBCounter::masked(layout::FarmBCounter::get_u8(h)),
            report_value: FrameSeqNum::new(layout::ReportValue::get_u8(h)),
        };
        Ok((clcw, anomalies))
    }

    /// Decodes the CLCW of a Type-1 Report taken from an Operational Control Field (232.0
    /// §4.2.1; TC-030, CMN-011).
    ///
    /// # Errors
    /// The errors of [`decode`](Self::decode).
    pub fn decode_report(report: Type1Report) -> Result<Self> {
        Self::decode(report.to_octets())
    }

    /// Decodes the CLCW of a Type-1 Report as [`decode_lenient`](Self::decode_lenient) does.
    ///
    /// # Errors
    /// The errors of [`decode_lenient`](Self::decode_lenient).
    pub fn decode_report_lenient(report: Type1Report) -> Result<Lenient<Self, TcAnomaly>> {
        Self::decode_lenient(report.to_octets())
    }

    /// The four CLCW octets: Control Word Type `0`, version `00`, spares zero (232.0 §4.2.1;
    /// TC-030, TC-031, GEN-052).
    #[must_use]
    pub const fn to_octets(&self) -> [u8; OCF_LEN] {
        let mut h = [0; OCF_LEN];
        layout::Status::put_u8(&mut h, self.status.get());
        layout::CopInEffect::put_u8(&mut h, self.cop_in_effect.get());
        layout::VcId::put_u8(&mut h, self.vc_id.get());
        layout::NoRfAvailable::put_flag(&mut h, self.no_rf_available);
        layout::NoBitLock::put_flag(&mut h, self.no_bit_lock);
        layout::Lockout::put_flag(&mut h, self.lockout);
        layout::Wait::put_flag(&mut h, self.wait);
        layout::Retransmit::put_flag(&mut h, self.retransmit);
        layout::FarmBCounter::put_u8(&mut h, self.farm_b_counter.get());
        layout::ReportValue::put_u8(&mut h, self.report_value.get());
        h
    }

    /// The CLCW as a 32-bit word, bit 0 the most significant (232.0 §4.2.1; M2 plan D14).
    #[must_use]
    pub const fn to_word(&self) -> u32 {
        u32::from_be_bytes(self.to_octets())
    }

    /// The Operational Control Field that carries this CLCW, a Type-1 Report (232.0 §4.2.1.2;
    /// CMN-010, CMN-011).
    #[must_use]
    pub const fn to_ocf(&self) -> Ocf {
        Ocf::decode(self.to_octets())
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::{Clcw, ClcwStatus, CopInEffect, FarmBCounter};
    use crate::anomaly::TcAnomaly;
    use crate::field;
    use crate::header::TcVcId;
    use ccsds_core::ErrorKind;
    use ccsds_core::ids::FrameSeqNum;
    use ccsds_core::ocf::{Ocf, Type1Report};

    fn example() -> Clcw {
        Clcw {
            status: ClcwStatus::default(),
            cop_in_effect: CopInEffect::COP_1,
            vc_id: TcVcId::new(5).unwrap(),
            no_rf_available: false,
            no_bit_lock: false,
            lockout: false,
            wait: false,
            retransmit: true,
            farm_b_counter: FarmBCounter::new(2).unwrap(),
            report_value: FrameSeqNum::new(42),
        }
    }

    #[test]
    fn encode_and_decode() {
        // req: TC-030, TC-031, CMN-011
        let c = example();
        assert_eq!(c.to_octets(), [0x01, 0x14, 0x0C, 0x2A]);
        assert_eq!(c.to_word(), 0x0114_0C2A);
        let Ocf::Clcw(report) = c.to_ocf() else {
            panic!("a CLCW is a Type-1 Report")
        };
        assert_eq!(Clcw::decode_report(report).unwrap(), c);
        let lenient = Clcw::decode_report_lenient(report).unwrap();
        assert_eq!((*lenient, lenient.anomalies().is_empty()), (c, true));
        let all = Clcw {
            status: ClcwStatus::new(7).unwrap(),
            cop_in_effect: CopInEffect::new(3).unwrap(),
            vc_id: TcVcId::new(63).unwrap(),
            no_rf_available: true,
            no_bit_lock: true,
            lockout: true,
            wait: true,
            retransmit: true,
            farm_b_counter: FarmBCounter::new(3).unwrap(),
            report_value: FrameSeqNum::new(255),
        };
        assert_eq!(all.to_octets(), [0x1F, 0xFC, 0xFE, 0xFF]);
        assert_eq!(Clcw::decode(all.to_octets()).unwrap(), all);
    }

    #[test]
    fn every_vc_id_decodes() {
        // req: TC-030, API-001, API-002, RS-020
        // The 6-bit field holds nothing but valid identifiers: no value is an error.
        for vc in 0..=TcVcId::MAX {
            let octets = [0x01, vc << 2, 0, 0];
            assert_eq!(Clcw::decode(octets).unwrap().vc_id.get(), vc);
            assert_eq!(Clcw::decode_lenient(octets).unwrap().vc_id.get(), vc);
        }
    }

    #[test]
    fn decode_errors_and_anomalies() {
        // req: TC-030, API-031, API-032, GEN-041
        for decode in [
            |o| Clcw::decode(o).map(drop),
            |o| Clcw::decode_lenient(o).map(drop),
        ] {
            let e = decode([0x81, 0, 0, 0]).unwrap_err();
            assert_eq!(
                (e.kind(), e.field()),
                (ErrorKind::InvalidField, Some(field::CONTROL_WORD_TYPE))
            );
            let e = decode([0x41, 0, 0, 0]).unwrap_err();
            assert_eq!(
                (e.kind(), e.field()),
                (ErrorKind::UnsupportedVersion, Some(field::CLCW_VERSION))
            );
        }
        let e = Clcw::decode([0x01, 0x01, 0, 0]).unwrap_err();
        assert_eq!(e.field(), Some(field::CLCW_SPARE_14_15));
        let e = Clcw::decode([0x01, 0, 0x01, 0]).unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (ErrorKind::ReservedValue, Some(field::CLCW_SPARE_23))
        );
        let c = Clcw::decode_lenient([0x01, 0x03, 0x01, 9]).unwrap();
        assert!(c.anomalies().iter().eq([TcAnomaly::ClcwSpareSet]));
        assert_eq!((c.vc_id.get(), c.report_value.get()), (0, 9));
        let report = Type1Report::new([0x01, 0x14, 0x0C, 0x2A]).unwrap();
        assert!(Clcw::decode_report(report).is_ok());
    }

    #[test]
    fn field_types() {
        // req: TC-030, API-001, COP-034
        assert_eq!(ClcwStatus::new(8), None);
        assert_eq!(CopInEffect::new(4), None);
        assert_eq!(FarmBCounter::new(4), None);
        assert_eq!(CopInEffect::COP_1.get(), 1);
        let e = ClcwStatus::try_from(9).unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (ErrorKind::OutOfRange, Some(field::CLCW_STATUS))
        );
        assert_eq!(
            CopInEffect::try_from(4).unwrap_err().field(),
            Some(field::COP_IN_EFFECT)
        );
        assert_eq!(
            FarmBCounter::try_from(5).unwrap_err().field(),
            Some(field::FARM_B_COUNTER)
        );
        assert_eq!(u8::from(ClcwStatus::try_from(5).unwrap()), 5);
        assert_eq!(u8::from(FarmBCounter::masked(0xFF)), 3);
        // The FARM-B Counter wraps modulo 4 (232.1 §6.1.6; COP-034).
        let counts: [u8; 5] = [0, 1, 2, 3, 0].map(|v| FarmBCounter::masked(v).next().get());
        assert_eq!(counts, [1, 2, 3, 0, 1]);
    }
}
