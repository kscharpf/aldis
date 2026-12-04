//! Zero-copy Space Packet view (133.0 §4.1; SPP-001…SPP-004, SPP-007, SPP-009, API-010,
//! API-011, API-013, API-014, GEN-013, GEN-043).

use aldis_core::ids::{Apid, SeqCount};
use aldis_core::{AnomalySet, DecodeMode, Error, ErrorDetail, ErrorKind, Lenient, Result};

use crate::anomaly::SppAnomaly;
use crate::field;
use crate::header::{PRIMARY_HEADER_LEN, PacketType, SequenceFlags, SpacePacketHeader, invalid};
use crate::kernel::{self, DecodeDecision};
use crate::secondary::{SecondaryHeaderLayout, SplitPacket};
use crate::segment::as_u64;

/// A decoded Space Packet borrowing its data field from the input (133.0 §4.1; SPP-001…SPP-004,
/// API-010, GEN-013).
///
/// A strict decode returns it alone; a lenient one returns it in a [`Lenient`] with its
/// anomalies (API-030).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpacePacket<'a> {
    header: SpacePacketHeader,
    data: &'a [u8],
}

impl<'a> SpacePacket<'a> {
    /// Decodes one packet from the start of `bytes`, in strict mode; any octets after it are
    /// ignored, so a stream can be parsed packet by packet with [`len`](Self::len) (133.0
    /// §4.1.3.5; SPP-002, API-011).
    ///
    /// # Errors
    /// - `Incomplete` (`needed` = 6) if `bytes` is shorter than the primary header, then
    ///   `needed` = 7 + Packet Data Length if it is shorter than the packet (SPP-002).
    /// - `UnsupportedVersion` if the version is not `000` (SPP-001).
    /// - `InvalidField` (`secondary_header_flag`) for an Idle Packet with the Secondary Header
    ///   Flag set (SPP-004).
    pub fn decode(bytes: &'a [u8]) -> Result<Self> {
        SpacePacket::decode_in(bytes, DecodeMode::Strict).map(|(packet, _)| packet)
    }

    /// Decodes `bytes` as exactly one packet, in strict mode, for a caller whose data unit is
    /// one packet (a link unit): as [`decode`](Self::decode), but octets after the packet are
    /// an error (133.0 §4.1.3.5; SPP-002, API-019).
    ///
    /// # Errors
    /// - `LengthMismatch` (`packet_len`, expected = the packet length, found = `bytes.len()`)
    ///   if `bytes` holds octets after the packet.
    /// - Those of [`decode`](Self::decode), which are reported first.
    pub fn decode_exact(bytes: &'a [u8]) -> Result<Self> {
        SpacePacket::decode_core(bytes, DecodeMode::Strict, true).map(|(packet, _)| packet)
    }

    /// Decodes one packet as [`decode`](Self::decode) does, in lenient mode: an Idle Packet with
    /// the Secondary Header Flag set is accepted and reported as
    /// [`SppAnomaly::IdleWithSecondaryHeader`] (SPP-004, API-032).
    ///
    /// # Errors
    /// As for [`decode`](Self::decode), except the deviation that is an anomaly.
    pub fn decode_lenient(bytes: &'a [u8]) -> Result<Lenient<Self, SppAnomaly>> {
        SpacePacket::decode_in(bytes, DecodeMode::Lenient)
            .map(|(packet, anomalies)| Lenient::new(packet, anomalies))
    }

    fn decode_in(bytes: &'a [u8], mode: DecodeMode) -> Result<(Self, AnomalySet<SppAnomaly>)> {
        SpacePacket::decode_core(bytes, mode, false)
    }

    fn decode_core(
        bytes: &'a [u8],
        mode: DecodeMode,
        exact: bool,
    ) -> Result<(Self, AnomalySet<SppAnomaly>)> {
        let header_result = match bytes.first_chunk::<PRIMARY_HEADER_LEN>() {
            Some(h) => kernel::decode_header_octets(*h),
            None => Err(0),
        };
        match kernel::classify_packet_decode(
            bytes.len(),
            header_result,
            mode == DecodeMode::Strict,
            exact,
        ) {
            DecodeDecision::Incomplete(needed) => Err(Error::incomplete(needed)),
            DecodeDecision::UnsupportedVersion(version) => {
                Err(Error::new(ErrorKind::UnsupportedVersion)
                    .with_field(field::PACKET_VERSION)
                    .with_detail(ErrorDetail::Expected {
                        expected: 0,
                        found: version.into(),
                    }))
            }
            DecodeDecision::InvalidIdleSecondaryHeader => {
                Err(invalid(field::SECONDARY_HEADER_FLAG))
            }
            DecodeDecision::LengthMismatch { expected, found } => {
                Err(Error::new(ErrorKind::LengthMismatch)
                    .with_field(field::PACKET_LEN)
                    .with_detail(ErrorDetail::Expected {
                        expected: as_u64(expected),
                        found: as_u64(found),
                    }))
            }
            DecodeDecision::Ok {
                header: raw,
                packet_len,
                idle_with_secondary_header,
            } => {
                let header = SpacePacketHeader::from_raw(raw);
                // `kernel::classify_packet_decode` proves `PRIMARY_HEADER_LEN < packet_len <= bytes.len()`.
                let data = bytes
                    .get(PRIMARY_HEADER_LEN..packet_len)
                    .unwrap_or_default();
                let mut anomalies = AnomalySet::empty();
                if idle_with_secondary_header {
                    anomalies.insert(SppAnomaly::IdleWithSecondaryHeader);
                }
                Ok((SpacePacket { header, data }, anomalies))
            }
        }
    }

    /// Total length of the packet that starts `prefix`, from its first 6 octets (133.0 §4.1.3.5;
    /// SPP-003, API-013). It applies every check of [`decode`](Self::decode) that needs only the
    /// header and holds in both modes.
    ///
    /// # Errors
    /// `Incomplete` (`needed` = 6) if `prefix` is shorter; `UnsupportedVersion` (SPP-001).
    pub fn peek_length(prefix: &[u8]) -> Result<usize> {
        SpacePacketHeader::decode(prefix).map(|h| h.packet_len())
    }

    /// Splits the data field into the secondary header and the user data with the APID's
    /// layout, which the caller looks up (SPP-007, SPP-008, OI-30). A time code is decoded in
    /// strict mode (API-031); [`split_lenient`](Self::split_lenient) decodes it in lenient mode.
    ///
    /// # Errors
    /// - `InvalidField` (`secondary_header_flag`) if the Secondary Header Flag disagrees with
    ///   the layout: set with [`SecondaryHeaderLayout::Absent`], or clear with a secondary
    ///   header. 133.0 §4.1.3.3.3.3 fixes the flag per APID, so this holds in both modes.
    /// - `LengthMismatch` (`secondary_header`) if the data field is shorter than the secondary
    ///   header, including a time code cut off inside its P-field or T-field.
    /// - With a time layout: `InvalidField` (`time_code_id`) for a P-field with another time
    ///   code ID than the configured one, and the other errors of the time code decoder.
    pub fn split(&self, layout: &SecondaryHeaderLayout) -> Result<SplitPacket<'a>> {
        layout.split(self.header.has_secondary_header(), self.data)
    }

    /// Splits the data field as [`split`](Self::split) does, decoding a time code in lenient mode:
    /// the deviations of `aldis_time::decode_with_pfield_lenient` are accepted and reported
    /// (SPP-008, TIME-002, TIME-005, API-032).
    ///
    /// # Errors
    /// As for [`split`](Self::split), except the deviations that are anomalies.
    #[cfg(feature = "time")]
    pub fn split_lenient(
        &self,
        layout: &SecondaryHeaderLayout,
    ) -> Result<Lenient<SplitPacket<'a>, aldis_time::TimeAnomaly>> {
        layout.split_lenient(self.header.has_secondary_header(), self.data)
    }

    /// The header as plain values (133.0 §4.1.3, API-014).
    #[must_use]
    pub const fn header(&self) -> SpacePacketHeader {
        self.header
    }

    /// Packet Type (133.0 §4.1.3.3.2, SPP-009).
    #[must_use]
    pub const fn packet_type(&self) -> PacketType {
        self.header.packet_type()
    }

    /// Secondary Header Flag (133.0 §4.1.3.3.3; SPP-004, SPP-007).
    #[must_use]
    pub const fn has_secondary_header(&self) -> bool {
        self.header.has_secondary_header()
    }

    /// Application Process Identifier (133.0 §4.1.3.3.4, API-010).
    #[must_use]
    pub const fn apid(&self) -> Apid {
        self.header.apid()
    }

    /// Whether this is an Idle Packet, APID 2047 (133.0 §4.1.3.3.4.4, SPP-004).
    #[must_use]
    pub const fn is_idle(&self) -> bool {
        self.header.is_idle()
    }

    /// Sequence Flags (133.0 §4.1.3.4.2, SPP-013).
    #[must_use]
    pub const fn sequence_flags(&self) -> SequenceFlags {
        self.header.sequence_flags()
    }

    /// The 14-bit Packet Sequence Count or Packet Name (133.0 §4.1.3.4.3.2, SPP-009).
    #[must_use]
    pub const fn sequence_count(&self) -> SeqCount {
        self.header.sequence_count()
    }

    /// The Packet Name of a telecommand packet; `None` for telemetry (133.0 §4.1.3.4.3.2, SPP-009).
    #[must_use]
    pub const fn packet_name(&self) -> Option<SeqCount> {
        self.header.packet_name()
    }

    /// The whole Packet Data Field, borrowed from the input (133.0 §4.1.4; SPP-007, GEN-013).
    #[must_use]
    pub const fn data_field(&self) -> &'a [u8] {
        self.data
    }

    /// Octets consumed from the input: the total packet length (133.0 §4.1.3.5; SPP-002, API-011).
    #[must_use]
    pub fn len(&self) -> usize {
        self.header.packet_len()
    }

    /// Always `false`: a packet has at least 7 octets (133.0 §4.1.2.2, SPP-002).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::SpacePacket;
    use crate::anomaly::SppAnomaly;
    use crate::field;
    use crate::header::{PacketType, SequenceFlags};
    use crate::secondary::SecondaryHeaderLayout;
    use aldis_core::{ErrorDetail, ErrorKind};
    use core::num::NonZeroUsize;

    #[test]
    fn decode_exact_rejects_trailing_octets() {
        // req: SPP-002, API-011, API-019
        let bytes = [0x18, 0x23, 0x40, 0x07, 0x00, 0x01, 0xA0, 0xB0, 0xFF];
        let one = &bytes[..8];
        assert_eq!(SpacePacket::decode_exact(one), SpacePacket::decode(one));
        assert!(SpacePacket::decode(&bytes).is_ok());
        let e = SpacePacket::decode_exact(&bytes).unwrap_err();
        assert_eq!(
            (e.kind(), e.field(), e.detail()),
            (
                ErrorKind::LengthMismatch,
                Some(field::PACKET_LEN),
                ErrorDetail::Expected {
                    expected: 8,
                    found: 9
                }
            )
        );
        assert_eq!(
            SpacePacket::decode_exact(&bytes[..7]).unwrap_err().kind(),
            ErrorKind::Incomplete
        );
    }

    #[test]
    fn view_accessors() {
        // req: SPP-002, SPP-009, API-010, API-011, API-014, GEN-013
        let bytes = [0x18, 0x23, 0x40, 0x07, 0x00, 0x01, 0xA0, 0xB0, 0xFF];
        let p = SpacePacket::decode(&bytes).unwrap();
        assert_eq!(
            (p.packet_type(), p.apid().get(), p.sequence_flags()),
            (PacketType::Telecommand, 0x023, SequenceFlags::First)
        );
        assert_eq!(
            (
                p.sequence_count().get(),
                p.packet_name().map(aldis_core::ids::SeqCount::get)
            ),
            (7, Some(7))
        );
        assert!(p.has_secondary_header() && !p.is_idle() && !p.is_empty());
        assert_eq!((p.data_field(), p.len()), (&[0xA0, 0xB0][..], 8));
        assert_eq!(p.header().packet_len(), 8);
        assert_eq!(SpacePacket::peek_length(&bytes[..6]), Ok(8));
        let s = p
            .split(&SecondaryHeaderLayout::Opaque(NonZeroUsize::MIN))
            .unwrap();
        assert_eq!(
            (s.secondary_header(), s.user_data()),
            (&[0xA0][..], &[0xB0][..])
        );
        // The lenient split of an opaque layout has no time code to deviate (API-032).
        #[cfg(feature = "time")]
        {
            let s = p
                .split_lenient(&SecondaryHeaderLayout::Opaque(NonZeroUsize::MIN))
                .unwrap();
            assert!(s.anomalies().is_empty());
            assert_eq!(s.user_data(), &[0xB0][..]);
        }
    }

    #[test]
    fn errors_and_lenient_idle() {
        // req: SPP-002, SPP-003, SPP-004, API-032, GEN-041
        let e = SpacePacket::decode(&[0; 5]).unwrap_err();
        assert_eq!(
            (e.kind(), e.detail()),
            (ErrorKind::Incomplete, ErrorDetail::Needed(6))
        );
        let e = SpacePacket::decode(&[0, 1, 0xC0, 0, 0, 2, 1, 2]).unwrap_err();
        assert_eq!(
            (e.kind(), e.detail()),
            (ErrorKind::Incomplete, ErrorDetail::Needed(9))
        );
        let idle = [0x0F, 0xFF, 0xC0, 0, 0, 0, 0];
        let e = SpacePacket::decode(&idle).unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (ErrorKind::InvalidField, Some(field::SECONDARY_HEADER_FLAG))
        );
        let p = SpacePacket::decode_lenient(&idle).unwrap();
        assert!(p.is_idle() && p.anomalies().contains(SppAnomaly::IdleWithSecondaryHeader));
        assert_eq!(SpacePacket::peek_length(&idle), Ok(7));
    }
}
