//! Range-checked identifier types (API-001, API-002, RS-010).
//!
//! Identifiers are constructed only through validating functions, so an encoder can never
//! emit an out-of-range field. Widths that differ between protocols are type parameters
//! (API-002): for example `SpacecraftId<10>` (TM, TC, AOS Issue 5), `SpacecraftId<8>`
//! (AOS Issue ≤4), and `SpacecraftId<16>` (USLP).

use crate::counter::{Continuity, ModCounter, classify_masked, from_valid};
use crate::error::{Error, Result, u8_to_u64, u16_to_u64};
use crate::field;

/// Defines an unsigned identifier whose valid values are `0..=2^BITS - 1`.
macro_rules! width_id {
    ($(#[$doc:meta])* $name:ident, $field:expr, $repr:ty, $max_bits:literal) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name<const BITS: u32>($repr);

        impl<const BITS: u32> $name<BITS> {
            const VALID_WIDTH: () = assert!(BITS >= 1 && BITS <= $max_bits, "unsupported identifier width");

            /// Largest valid value, `2^BITS - 1`.
            pub const MAX: $repr = {
                let () = Self::VALID_WIDTH;
                <$repr>::MAX >> ($max_bits - BITS)
            };

            /// The identifier, or `None` if `value` needs more than `BITS` bits.
            #[must_use]
            pub const fn new(value: $repr) -> Option<Self> {
                if value <= Self::MAX { Some(Self(value)) } else { None }
            }

            /// The identifier for a constant `N`, checked at compile time: a value that needs
            /// more than `BITS` bits fails the build, so there is no error path and no panic at
            /// run time (RS-010, RS-020).
            ///
            /// ```compile_fail
            /// use aldis_core::ids::VcId;
            /// let _ = VcId::<3>::from_const::<8>();
            /// ```
            #[must_use]
            pub const fn from_const<const N: $repr>() -> Self {
                const { assert!(N <= Self::MAX, "identifier constant out of range") };
                Self(N)
            }

            /// The numeric value.
            #[must_use]
            pub const fn get(self) -> $repr {
                self.0
            }
        }

        impl<const BITS: u32> TryFrom<$repr> for $name<BITS> {
            type Error = Error;

            fn try_from(value: $repr) -> Result<Self> {
                Self::new(value).ok_or_else(|| {
                    Error::out_of_range($field, u64::from(Self::MAX), u64::from(value))
                })
            }
        }

        impl<const BITS: u32> From<$name<BITS>> for $repr {
            fn from(id: $name<BITS>) -> $repr {
                id.0
            }
        }
    };
}

width_id!(
    /// Spacecraft Identifier of `BITS` width (132.0 §4.1.2.2.3, 232.0 §4.1.2.5, 732.0 §4.1.2.2.3,
    /// 732.1 §4.1.2.2.3).
    SpacecraftId,
    field::SPACECRAFT_ID,
    u16,
    16
);
width_id!(
    /// Virtual Channel Identifier of `BITS` width: 3 (TM) or 6 (TC, AOS, USLP).
    VcId,
    field::VC_ID,
    u8,
    8
);
width_id!(
    /// Multiplexer Access Point Identifier of `BITS` width: 6 (TC Segment Header) or 4 (USLP).
    MapId,
    field::MAP_ID,
    u8,
    8
);

impl<const BITS: u32> SpacecraftId<BITS> {
    /// The identifier of a field of exactly `BITS` bits: the mask of the field is the range of
    /// the type, so no value is out of range and nothing falls back (API-001, API-002, RS-020).
    /// Used by [`Field::spacecraft_id`](crate::bits::Field::spacecraft_id), which checks the
    /// width when the code is compiled.
    pub(crate) const fn from_field(value: u16) -> Self {
        Self(value & Self::MAX)
    }
}

impl PacketVersion {
    /// The version in a field of exactly 3 bits: the mask of the field is the range of the type,
    /// so no value is out of range and nothing falls back (API-001, RS-020). Used by
    /// [`Field::packet_version`](crate::bits::Field::packet_version), which checks the width when
    /// the code is compiled.
    pub(crate) const fn from_field(value: u8) -> Self {
        Self(value & Self::MAX)
    }
}

impl<const BITS: u32> VcId<BITS> {
    /// The identifier of a field of exactly `BITS` bits: the mask of the field is the range of
    /// the type, so no value is out of range and nothing falls back (API-001, API-002, RS-020).
    /// Used by [`Field::vc_id`](crate::bits::Field::vc_id), which checks the width when the
    /// code is compiled.
    pub(crate) const fn from_field(value: u8) -> Self {
        Self(value & Self::MAX)
    }
}

impl<const BITS: u32> MapId<BITS> {
    /// The identifier of a field of exactly `BITS` bits: the mask of the field is the range of
    /// the type, so no value is out of range and nothing falls back (API-001, API-002, RS-020).
    /// Used by [`Field::map_id`](crate::bits::Field::map_id), which checks the width when the
    /// code is compiled.
    pub(crate) const fn from_field(value: u8) -> Self {
        Self(value & Self::MAX)
    }
}

/// Application Process Identifier, 0–2047 (133.0 §4.1.3.3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Apid(u16);

impl Apid {
    /// Largest APID.
    pub const MAX: u16 = 0x07FF;
    /// APID reserved for Idle Packets: all ones (133.0 §4.1.3.3.4.4).
    pub const IDLE: Self = Self(Self::MAX);

    /// The APID, or `None` if `value` exceeds 11 bits.
    #[must_use]
    pub const fn new(value: u16) -> Option<Self> {
        if value <= Self::MAX {
            Some(Self(value))
        } else {
            None
        }
    }

    /// The APID for a constant `N`, checked at compile time: a value above [`Apid::MAX`]
    /// fails the build, so there is no error path and no panic at run time (RS-010, RS-020).
    ///
    /// ```compile_fail
    /// use aldis_core::ids::Apid;
    /// let _ = Apid::from_const::<2048>();
    /// ```
    #[must_use]
    pub const fn from_const<const N: u16>() -> Self {
        const { assert!(N <= Self::MAX, "APID constant out of range") };
        Self(N)
    }

    /// The numeric value.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }

    /// Whether this is the Idle Packet APID.
    #[must_use]
    pub const fn is_idle(self) -> bool {
        self.0 == Self::MAX
    }

    /// The APID of an 11-bit field: the mask of the field is the range of the type, so no value
    /// is out of range and nothing falls back (API-001, RS-020). Used by
    /// [`Field::apid`](crate::bits::Field::apid), which checks the width when the code is
    /// compiled.
    pub(crate) const fn from_field(value: u16) -> Self {
        Self(value & Self::MAX)
    }
}

impl TryFrom<u16> for Apid {
    type Error = Error;

    fn try_from(value: u16) -> Result<Self> {
        Self::new(value)
            .ok_or_else(|| Error::out_of_range(field::APID, u64::from(Self::MAX), u64::from(value)))
    }
}

impl From<Apid> for u16 {
    fn from(id: Apid) -> Self {
        id.0
    }
}

/// Space Packet Sequence Count or Packet Name, 0–16383, wrapping (133.0 §4.1.3.4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct SeqCount(u16);

impl SeqCount {
    /// Largest value.
    pub const MAX: u16 = 0x3FFF;

    /// The count, or `None` if `value` exceeds 14 bits.
    #[must_use]
    pub const fn new(value: u16) -> Option<Self> {
        if value <= Self::MAX {
            Some(Self(value))
        } else {
            None
        }
    }

    /// The sequence count for a constant `N`, checked at compile time: a value above [`SeqCount::MAX`]
    /// fails the build, so there is no error path and no panic at run time (RS-010, RS-020).
    ///
    /// ```compile_fail
    /// use aldis_core::ids::SeqCount;
    /// let _ = SeqCount::from_const::<16384>();
    /// ```
    #[must_use]
    pub const fn from_const<const N: u16>() -> Self {
        const { assert!(N <= Self::MAX, "sequence count constant out of range") };
        Self(N)
    }

    /// The numeric value.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }

    /// The count of a 14-bit field: the mask of the field is the range of the type, so no value
    /// is out of range and nothing falls back (API-001, RS-020). Used by
    /// [`Field::seq_count`](crate::bits::Field::seq_count), which checks the width when the code
    /// is compiled.
    pub(crate) const fn from_field(value: u16) -> Self {
        Self(value & Self::MAX)
    }

    /// The next count, modulo 16384 (133.0 §4.1.3.4.3.4).
    #[must_use]
    pub const fn next(self) -> Self {
        // wrap: modular, 14-bit Sequence Count modulo 16384 (133.0 §4.1.3.4.3.4)
        Self(self.0.wrapping_add(1) & Self::MAX)
    }

    /// Classifies `next` as received after `self` modulo 16384 (133.0 §4.1.3.4.3, CMN-031).
    #[must_use]
    pub const fn classify(self, next: Self) -> Continuity {
        classify_masked(14, u16_to_u64(self.0), u16_to_u64(next.0))
    }
}

impl TryFrom<u16> for SeqCount {
    type Error = Error;

    fn try_from(value: u16) -> Result<Self> {
        Self::new(value).ok_or_else(|| {
            Error::out_of_range(
                field::SEQUENCE_COUNT,
                u64::from(Self::MAX),
                u64::from(value),
            )
        })
    }
}

impl From<SeqCount> for u16 {
    fn from(count: SeqCount) -> Self {
        count.0
    }
}

impl From<SeqCount> for ModCounter {
    fn from(count: SeqCount) -> Self {
        from_valid(14, u64::from(count.0))
    }
}

/// TC Frame Sequence Number N(S), and COP-1 V(S) / V(R): 0–255, wrapping (232.0 §4.1.2.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct FrameSeqNum(u8);

impl FrameSeqNum {
    /// Largest value.
    pub const MAX: u8 = u8::MAX;

    /// The sequence number (`0..=255` all fit in 8 bits).
    #[must_use]
    pub const fn new(value: u8) -> Self {
        Self(value)
    }

    /// The numeric value.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }

    /// The next number, modulo 256.
    #[must_use]
    pub const fn next(self) -> Self {
        // wrap: modular, 8-bit Frame Sequence Number modulo 256 (232.0 §4.1.2.8)
        Self(self.0.wrapping_add(1))
    }

    /// Classifies `next` as received after `self` modulo 256 (CMN-031).
    #[must_use]
    pub const fn classify(self, next: Self) -> Continuity {
        classify_masked(8, u8_to_u64(self.0), u8_to_u64(next.0))
    }
}

impl From<u8> for FrameSeqNum {
    fn from(value: u8) -> Self {
        Self(value)
    }
}

impl From<FrameSeqNum> for u8 {
    fn from(seq: FrameSeqNum) -> Self {
        seq.0
    }
}

impl From<FrameSeqNum> for ModCounter {
    fn from(seq: FrameSeqNum) -> Self {
        from_valid(8, u64::from(seq.0))
    }
}

/// Packet Version Number, 0–7 (SANA Packet Version Number registry; 133.0 §4.1.3.2,
/// 133.1 §4.1.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PacketVersion(u8);

impl PacketVersion {
    /// Largest value.
    pub const MAX: u8 = 7;
    /// Version-1 CCSDS Packet (Space Packet), binary `000`.
    pub const SPACE_PACKET: Self = Self(0);
    /// Version-8 CCSDS Packet (Encapsulation Packet), binary `111`.
    pub const ENCAPSULATION: Self = Self(7);

    /// The version, or `None` if `value` exceeds 3 bits.
    #[must_use]
    pub const fn new(value: u8) -> Option<Self> {
        if value <= Self::MAX {
            Some(Self(value))
        } else {
            None
        }
    }

    /// The packet version for a constant `N`, checked at compile time: a value above [`PacketVersion::MAX`]
    /// fails the build, so there is no error path and no panic at run time (RS-010, RS-020).
    ///
    /// ```compile_fail
    /// use aldis_core::ids::PacketVersion;
    /// let _ = PacketVersion::from_const::<8>();
    /// ```
    #[must_use]
    pub const fn from_const<const N: u8>() -> Self {
        const { assert!(N <= Self::MAX, "version constant out of range") };
        Self(N)
    }

    /// The numeric value.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }
}

impl TryFrom<u8> for PacketVersion {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self> {
        Self::new(value).ok_or_else(|| {
            Error::out_of_range(
                field::PACKET_VERSION,
                u64::from(Self::MAX),
                u64::from(value),
            )
        })
    }
}

impl From<PacketVersion> for u8 {
    fn from(version: PacketVersion) -> Self {
        version.0
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::{Apid, FrameSeqNum, MapId, PacketVersion, SeqCount, SpacecraftId, VcId};
    use crate::counter::{Continuity, ModCounter};
    use crate::error::ErrorKind;
    use crate::field;

    #[test]
    fn widths_are_enforced() {
        // req: API-001, API-002, RS-010
        assert_eq!(SpacecraftId::<10>::MAX, 1023);
        assert_eq!(SpacecraftId::<8>::MAX, 255);
        assert_eq!(SpacecraftId::<16>::MAX, u16::MAX);
        assert!(SpacecraftId::<10>::new(1023).is_some());
        assert!(SpacecraftId::<10>::new(1024).is_none());
        assert!(SpacecraftId::<16>::new(u16::MAX).is_some());
        assert_eq!(VcId::<3>::MAX, 7);
        assert!(VcId::<3>::new(8).is_none());
        assert_eq!(VcId::<6>::MAX, 63);
        assert_eq!(MapId::<4>::MAX, 15);
        assert!(MapId::<6>::new(63).is_some());
        assert!(MapId::<6>::new(64).is_none());
        let e = SpacecraftId::<10>::try_from(2000).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::OutOfRange);
        assert_eq!(e.field(), Some(field::SPACECRAFT_ID));
        assert_eq!(
            VcId::<3>::try_from(8).unwrap_err().field(),
            Some(field::VC_ID)
        );
        assert_eq!(
            MapId::<4>::try_from(16).unwrap_err().field(),
            Some(field::MAP_ID)
        );
        assert_eq!(u16::from(SpacecraftId::<10>::try_from(42).unwrap()), 42);
        assert_eq!(VcId::<6>::new(5).map(VcId::get), Some(5));
        assert_eq!(u8::from(VcId::<6>::try_from(5).unwrap()), 5);
        assert_eq!(MapId::<4>::new(3).map(MapId::get), Some(3));
        assert_eq!(u8::from(MapId::<4>::try_from(3).unwrap()), 3);
    }

    #[test]
    fn constants_are_checked_at_compile_time() {
        // req: API-001, API-002, RS-010
        const APID: Apid = Apid::from_const::<2047>();
        const COUNT: SeqCount = SeqCount::from_const::<16383>();
        const VERSION: PacketVersion = PacketVersion::from_const::<7>();
        assert_eq!(APID, Apid::IDLE);
        assert_eq!(COUNT.get(), SeqCount::MAX);
        assert_eq!(VERSION, PacketVersion::ENCAPSULATION);
        assert_eq!(Apid::from_const::<0>().get(), 0);
        // Called at run time as well, so that coverage sees the bodies (the consts above are
        // evaluated by the compiler).
        assert_eq!(SeqCount::from_const::<5>().get(), 5);
        assert_eq!(PacketVersion::from_const::<0>().get(), 0);
        assert_eq!(SpacecraftId::<10>::from_const::<1023>().get(), 1023);
        assert_eq!(VcId::<3>::from_const::<7>(), VcId::<3>::new(7).unwrap());
        assert_eq!(MapId::<4>::from_const::<0>().get(), 0);
    }

    #[test]
    fn packet_identifiers() {
        // req: API-001, CMN-031
        fn check_apid_and_version() {
            assert!(Apid::new(2047).is_some_and(Apid::is_idle));
            assert!(!Apid::new(0).unwrap().is_idle());
            assert!(Apid::new(2048).is_none());
            assert_eq!(u16::from(Apid::IDLE), 2047);
            assert_eq!(
                Apid::try_from(4096).unwrap_err().kind(),
                ErrorKind::OutOfRange
            );
            assert_eq!(Apid::try_from(7).map(Apid::get), Ok(7));
            assert_eq!(PacketVersion::SPACE_PACKET.get(), 0);
            assert_eq!(PacketVersion::ENCAPSULATION.get(), 7);
            assert_eq!(u8::from(PacketVersion::ENCAPSULATION), 7);
            assert!(PacketVersion::new(8).is_none());
            assert_eq!(
                PacketVersion::try_from(9).unwrap_err().kind(),
                ErrorKind::OutOfRange
            );
            assert_eq!(PacketVersion::try_from(7), Ok(PacketVersion::ENCAPSULATION));
        }

        const SEQ_CONT: Continuity = SeqCount::new(SeqCount::MAX)
            .unwrap()
            .classify(SeqCount::new(0).unwrap());
        const FSN_CONT: Continuity =
            FrameSeqNum::new(FrameSeqNum::MAX).classify(FrameSeqNum::new(0));
        assert_eq!(SEQ_CONT, Continuity::InSequence);
        assert_eq!(FSN_CONT, Continuity::InSequence);
        check_apid_and_version();
        let s_max = SeqCount::new(SeqCount::MAX).unwrap();
        let s0 = SeqCount::new(0).unwrap();
        assert_eq!(s_max.next(), s0);
        assert_eq!(s_max.classify(s0), Continuity::InSequence);
        assert_eq!(ModCounter::from(s_max).value(), u64::from(SeqCount::MAX));
        assert_eq!(u16::from(SeqCount::new(5).unwrap().next()), 6);
        assert!(SeqCount::new(16384).is_none());
        assert_eq!(
            SeqCount::try_from(20000).unwrap_err().kind(),
            ErrorKind::OutOfRange
        );
        assert_eq!(SeqCount::try_from(1).map(SeqCount::get), Ok(1));
        assert_eq!(s_max.get(), SeqCount::MAX);
        let f_max = FrameSeqNum::new(FrameSeqNum::MAX);
        assert_eq!(f_max.get(), 255);
        assert_eq!(f_max.next(), FrameSeqNum::from(0));
        assert_eq!(u8::from(f_max.next()), 0);
        assert_eq!(FrameSeqNum::from(200).get(), 200);
        assert_eq!(u8::from(f_max), 255);
        assert_eq!(f_max.classify(FrameSeqNum::new(0)), Continuity::InSequence);
        assert_eq!(ModCounter::from(f_max).value(), 255);
    }
}
