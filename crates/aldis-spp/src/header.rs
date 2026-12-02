//! Packet Primary Header (133.0 §4.1.3; SPP-001…003, SPP-009, API-014, API-021).

use crate::field;
use aldis_core::ids::{Apid, SeqCount};
use aldis_core::{Error, ErrorDetail, ErrorKind, FieldId, Result};

/// Length of the Packet Primary Header in octets (133.0 §4.1.3.1, SPP-003).
pub const PRIMARY_HEADER_LEN: usize = 6;

/// Shortest Space Packet: the primary header and one data octet (133.0 §4.1.2.2, SPP-002).
pub const MIN_PACKET_LEN: usize = 7;

/// Longest Space Packet: the primary header and 65 536 data octets (133.0 §4.1.2.2; SPP-002,
/// SPP-006).
pub const MAX_PACKET_LEN: usize = 65_542;

/// Longest Packet Data Field (133.0 §4.1.3.5).
pub(crate) const MAX_DATA_LEN: usize = 65_536;

/// The fields of the Packet Primary Header by bit position (133.0 §4.1.3; GEN-051).
mod layout {
    use aldis_core::bits::Field;

    use super::PRIMARY_HEADER_LEN as N;

    pub(super) type Version = Field<N, 0, 3>;
    pub(super) type Type = Field<N, 3, 1>;
    pub(super) type SecondaryHeader = Field<N, 4, 1>;
    pub(super) type Apid = Field<N, 5, 11>;
    pub(super) type Flags = Field<N, 16, 2>;
    pub(super) type Count = Field<N, 18, 14>;
    pub(super) type Length = Field<N, 32, 16>;
}

/// Packet Version Number of a Space Packet, `000` (133.0 §4.1.3.2.2).
const VERSION: u8 = 0;

/// Version field written by an unfinished two-phase writer, which every decoder rejects
/// (API-023).
pub(crate) const UNFINISHED_VERSION: u8 = 0b111;

/// Packet Type (133.0 §4.1.3.3.2, SPP-009).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PacketType {
    /// `0`: telemetry or reporting.
    Telemetry,
    /// `1`: telecommand or requesting.
    Telecommand,
}

/// Sequence Flags (133.0 §4.1.3.4.2; SPP-012, SPP-013).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SequenceFlags {
    /// `00`: a continuation segment of user data.
    Continuation,
    /// `01`: the first segment of user data.
    First,
    /// `10`: the last segment of user data.
    Last,
    /// `11`: unsegmented user data.
    Unsegmented,
}

impl SequenceFlags {
    /// The flags in the low two bits of `bits`; the other bits are ignored (133.0 §4.1.3.4.2,
    /// SPP-013).
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0b11 {
            0b00 => Self::Continuation,
            0b01 => Self::First,
            0b10 => Self::Last,
            _ => Self::Unsegmented,
        }
    }

    /// The 2-bit field value (133.0 §4.1.3.4.2, SPP-013).
    #[must_use]
    pub const fn bits(self) -> u8 {
        match self {
            Self::Continuation => 0b00,
            Self::First => 0b01,
            Self::Last => 0b10,
            Self::Unsegmented => 0b11,
        }
    }
}

/// The primary header fields a sender chooses (133.0 §4.1.3). The Secondary Header Flag and
/// the Packet Data Length are derived by the encoders (API-021).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PacketFields {
    /// Packet Type (133.0 §4.1.3.3.2; SPP-009, API-021).
    pub packet_type: PacketType,
    /// Application Process Identifier (133.0 §4.1.3.3.4, API-021).
    pub apid: Apid,
    /// Sequence Flags (133.0 §4.1.3.4.2; SPP-013, API-021).
    pub sequence_flags: SequenceFlags,
    /// Packet Sequence Count or Packet Name (133.0 §4.1.3.4.3; SPP-011, API-021).
    pub sequence_count: SeqCount,
}

/// `InvalidField` naming `field`.
pub(crate) const fn invalid(field: FieldId) -> Error {
    Error::new(ErrorKind::InvalidField).with_field(field)
}

/// `usize` → `u64` for error details; saturates on (hypothetical) wider targets.
pub(crate) fn len_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// A Packet Primary Header as plain values (133.0 §4.1.3, API-014). The Packet Data Length is
/// stored as the data field length it encodes, 1–65 536 octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SpacePacketHeader {
    fields: PacketFields,
    secondary_header: bool,
    data_len: u32,
}

impl SpacePacketHeader {
    /// Builds a header; `data_len` must be 1–65 536, which the crate's callers guarantee.
    pub(crate) fn new(fields: PacketFields, secondary_header: bool, data_len: usize) -> Self {
        Self {
            fields,
            secondary_header,
            data_len: u32::try_from(data_len).unwrap_or(1),
        }
    }

    /// Decodes the Packet Primary Header from the first 6 octets of `bytes` (133.0 §4.1.3.1;
    /// SPP-001, SPP-003, API-014).
    ///
    /// Only the primary header is read; octets after it are neither inspected nor required, so a
    /// caller can route on [`apid`](Self::apid) without decoding the packet. The Packet Data
    /// Length is not checked against `bytes`: [`SpacePacket::decode`](crate::SpacePacket::decode)
    /// does that. This is the one place the primary header is validated; `SpacePacket::decode`
    /// and `peek_length` call it.
    ///
    /// # Errors
    /// `Incomplete` (`needed` = 6) if `bytes` is shorter; `UnsupportedVersion` if the Packet
    /// Version Number is not `000` (133.0 §4.1.3.2.2, SPP-001).
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let Some(h) = bytes.first_chunk::<PRIMARY_HEADER_LEN>() else {
            return Err(Error::incomplete(PRIMARY_HEADER_LEN));
        };
        let version = layout::Version::get_u8(h);
        if version != VERSION {
            return Err(Error::new(ErrorKind::UnsupportedVersion)
                .with_field(field::PACKET_VERSION)
                .with_detail(ErrorDetail::Expected {
                    expected: 0,
                    found: version.into(),
                }));
        }
        Ok(Self {
            fields: PacketFields {
                packet_type: if layout::Type::flag(h) {
                    PacketType::Telecommand
                } else {
                    PacketType::Telemetry
                },
                apid: layout::Apid::apid(h),
                sequence_flags: SequenceFlags::from_bits(layout::Flags::get_u8(h)),
                sequence_count: layout::Count::seq_count(h),
            },
            secondary_header: layout::SecondaryHeader::flag(h),
            // wrap: cannot overflow, 16-bit wire length field + 1 <= 65536 fits in u32 (133.0 §4.1.3.5.3)
            data_len: u32::from(layout::Length::get_u16(h)).wrapping_add(1),
        })
    }

    /// The 6 header octets with `version` in bits 0–2 (133.0 §4.1.3).
    pub(crate) fn octets_with_version(&self, version: u8) -> [u8; PRIMARY_HEADER_LEN] {
        let mut h = [0; PRIMARY_HEADER_LEN];
        layout::Version::put_u8(&mut h, version);
        layout::Type::put_flag(&mut h, self.fields.packet_type == PacketType::Telecommand);
        layout::SecondaryHeader::put_flag(&mut h, self.secondary_header);
        layout::Apid::put_u16(&mut h, self.fields.apid.get());
        layout::Flags::put_u8(&mut h, self.fields.sequence_flags.bits());
        layout::Count::put_u16(&mut h, self.fields.sequence_count.get());
        // wrap: cannot overflow, `data_len` is validated in `1..=65536` by `PrimaryHeader::new` (133.0 §4.1.3.5.3)
        let length = u16::try_from(self.data_len.wrapping_sub(1)).unwrap_or(u16::MAX);
        layout::Length::put_u16(&mut h, length);
        h
    }

    /// The 6 header octets as they appear on the wire (133.0 §4.1.3, API-020).
    #[must_use]
    pub fn octets(&self) -> [u8; PRIMARY_HEADER_LEN] {
        self.octets_with_version(VERSION)
    }

    /// The sender-chosen fields (133.0 §4.1.3; API-014, API-021).
    #[must_use]
    pub const fn fields(&self) -> PacketFields {
        self.fields
    }

    /// Packet Type (133.0 §4.1.3.3.2, SPP-009).
    #[must_use]
    pub const fn packet_type(&self) -> PacketType {
        self.fields.packet_type
    }

    /// Secondary Header Flag (133.0 §4.1.3.3.3; SPP-005, API-014).
    #[must_use]
    pub const fn has_secondary_header(&self) -> bool {
        self.secondary_header
    }

    /// Application Process Identifier (133.0 §4.1.3.3.4, API-014).
    #[must_use]
    pub const fn apid(&self) -> Apid {
        self.fields.apid
    }

    /// Whether this is an Idle Packet, APID 2047 (133.0 §4.1.3.3.4.4; SPP-004, SPP-010).
    #[must_use]
    pub const fn is_idle(&self) -> bool {
        self.fields.apid.is_idle()
    }

    /// Sequence Flags (133.0 §4.1.3.4.2; SPP-013, API-014).
    #[must_use]
    pub const fn sequence_flags(&self) -> SequenceFlags {
        self.fields.sequence_flags
    }

    /// The 14-bit Packet Sequence Count or Packet Name, for either packet type (133.0
    /// §4.1.3.4.3.2, SPP-009).
    #[must_use]
    pub const fn sequence_count(&self) -> SeqCount {
        self.fields.sequence_count
    }

    /// The same 14 bits as a Packet Name, for telecommand packets only; `None` for telemetry
    /// packets, which always carry a count (133.0 §4.1.3.4.3.2, SPP-009).
    #[must_use]
    pub const fn packet_name(&self) -> Option<SeqCount> {
        match self.fields.packet_type {
            PacketType::Telecommand => Some(self.fields.sequence_count),
            PacketType::Telemetry => None,
        }
    }

    /// Length of the Packet Data Field, 1–65 536 octets: the Packet Data Length plus one (133.0
    /// §4.1.3.5, SPP-002).
    #[must_use]
    pub fn data_len(&self) -> usize {
        usize::try_from(self.data_len).unwrap_or(MAX_DATA_LEN)
    }

    /// Total packet length, 7–65 542 octets (133.0 §4.1.2.2, SPP-002).
    #[must_use]
    pub fn packet_len(&self) -> usize {
        self.data_len().saturating_add(PRIMARY_HEADER_LEN)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::{PacketFields, PacketType, SequenceFlags, SpacePacketHeader};
    use crate::field;
    use aldis_core::ids::{Apid, SeqCount};
    use aldis_core::{ErrorDetail, ErrorKind};

    fn tc_idle() -> PacketFields {
        PacketFields {
            packet_type: PacketType::Telecommand,
            apid: Apid::IDLE,
            sequence_flags: SequenceFlags::Last,
            sequence_count: SeqCount::default(),
        }
    }

    #[test]
    fn sequence_flags_round_trip() {
        // req: SPP-009
        for bits in 0..=255_u8 {
            assert_eq!(SequenceFlags::from_bits(bits).bits(), bits & 0b11);
        }
    }

    #[test]
    fn decode_and_octets() {
        // req: SPP-001, SPP-002, SPP-003, SPP-009, API-014, GEN-053
        let wire = [0x17, 0xFF, 0x80, 0x00, 0xFF, 0xFF];
        let h = SpacePacketHeader::decode(&wire).unwrap();
        assert_eq!(h.fields(), tc_idle());
        assert!(!h.has_secondary_header() && h.is_idle());
        assert_eq!(
            (h.packet_type(), h.apid(), h.sequence_flags()),
            (PacketType::Telecommand, Apid::IDLE, SequenceFlags::Last)
        );
        assert_eq!(
            (h.sequence_count(), h.packet_name()),
            (SeqCount::default(), Some(SeqCount::default()))
        );
        assert_eq!(
            (h.data_len(), h.packet_len(), h.octets()),
            (65_536, 65_542, wire)
        );
        let tm = SpacePacketHeader::decode(&[0x08, 0x01, 0x3F, 0xFF, 0x00, 0x00]).unwrap();
        assert!(tm.has_secondary_header());
        assert_eq!(
            (
                tm.packet_type(),
                tm.packet_name(),
                tm.sequence_count().get()
            ),
            (PacketType::Telemetry, None, 0x3FFF)
        );
        assert_eq!((tm.data_len(), tm.octets_with_version(7)[0]), (1, 0xE8));
        assert_eq!(
            SpacePacketHeader::new(tc_idle(), true, 3).octets(),
            [0x1F, 0xFF, 0x80, 0x00, 0x00, 0x02]
        );
    }

    #[test]
    fn decode_reads_only_the_primary_header() {
        // req: SPP-003, API-014
        // 6 header octets, then a length field that promises more data than follows.
        let mut buf = [0xAA_u8; 10];
        buf[..6].copy_from_slice(&[0x08, 0x2A, 0xC1, 0x02, 0x00, 0x63]);
        let h = SpacePacketHeader::decode(&buf).unwrap();
        assert_eq!(h.apid().get(), 0x02A);
        assert_eq!(
            (h.packet_type(), h.has_secondary_header()),
            (PacketType::Telemetry, true)
        );
        assert_eq!(h.sequence_flags(), SequenceFlags::Unsegmented);
        assert_eq!(h.sequence_count().get(), 0x0102);
        assert_eq!(h.data_len(), 100);
        assert_eq!(h.octets(), buf[..6]);
        assert_eq!(h, SpacePacketHeader::decode(&buf[..6]).unwrap());
    }

    #[test]
    fn identifiers_read_at_every_limit() {
        // req: SPP-009, GEN-051, RS-020
        // Every bit of the APID (bits 5-15) and Packet Sequence Count (bits 18-31) clear, then
        // set, with the version (bits 0-2, which decode requires to be `000`) clear in both.
        let low = SpacePacketHeader::decode(&[0x00; 6]).unwrap();
        assert_eq!(low.apid().get(), 0);
        assert_eq!(low.sequence_count(), SeqCount::default());
        assert_eq!(low.packet_type(), PacketType::Telemetry);
        let high = SpacePacketHeader::decode(&[0x1F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]).unwrap();
        assert_eq!(high.apid(), Apid::IDLE);
        assert_eq!(high.apid().get(), Apid::MAX);
        assert_eq!(high.sequence_count().get(), SeqCount::MAX);
        assert_eq!(high.packet_name(), Some(high.sequence_count()));
        // Each field alone: its neighbours do not leak into it.
        let apid_only = SpacePacketHeader::decode(&[0x07, 0xFF, 0x00, 0x00, 0x00, 0x00]).unwrap();
        assert_eq!(apid_only.apid().get(), Apid::MAX);
        assert_eq!(apid_only.sequence_count().get(), 0);
        let count_only = SpacePacketHeader::decode(&[0x00, 0x00, 0x3F, 0xFF, 0x00, 0x00]).unwrap();
        assert_eq!(count_only.apid().get(), 0);
        assert_eq!(count_only.sequence_count().get(), SeqCount::MAX);
    }

    #[test]
    fn decode_errors() {
        // req: SPP-001, SPP-003, GEN-041
        let e = SpacePacketHeader::decode(&[0; 5]).unwrap_err();
        assert_eq!(
            (e.kind(), e.detail()),
            (ErrorKind::Incomplete, ErrorDetail::Needed(6))
        );
        let e = SpacePacketHeader::decode(&[0xA0, 0, 0, 0, 0, 0]).unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (ErrorKind::UnsupportedVersion, Some(field::PACKET_VERSION))
        );
        assert_eq!(
            e.detail(),
            ErrorDetail::Expected {
                expected: 0,
                found: 5
            }
        );
    }
}
