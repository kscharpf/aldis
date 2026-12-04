//! Protocol types and parameters shared by the link engines (LNK-001).
//!
//! Each engine is a single concrete type configured with a closed protocol-channel enum over the
//! frame protocols it serves (TM, TC, AOS, USLP — gated by features `tm`, `tc`, `aos`, `uslp`,
//! GEN-009). An engine instance serves one protocol for its lifetime (LNK-003).
//!
//! [`PacketProtocolConfig`] and [`PacketChannel`] carry what `PacketGenerator` and
//! `PacketExtractor` need: where the First Header Pointer is, what its values mean, and the data
//! field header that carries it (docs/04-engines.md §2.1). They exist with feature `spp` or `epp`
//! (GEN-009); TM and AOS are available with either, and USLP only with `epp`, because USLP fills a
//! fixed-length TFDZ with an Encapsulation Idle Packet and the extractor delimits one (732.1
//! §4.1.4.3.4; LNK-013, LNK-063).

use ccsds_core::ids::MapId;
#[cfg(all(
    any(feature = "spp", feature = "epp"),
    any(
        feature = "tm",
        feature = "aos",
        all(feature = "uslp", feature = "epp")
    )
))]
use ccsds_core::{Error, FrameFormat, Result};

#[cfg(all(
    any(feature = "spp", feature = "epp"),
    any(
        feature = "tm",
        feature = "aos",
        all(feature = "uslp", feature = "epp")
    )
))]
use crate::common::IdlePacketKind;
use crate::common::Qos;

/// The frame protocol a link engine serves (LNK-001; field `link_protocol`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinkProtocol {
    /// TM Space Data Link Protocol (132.0-B-3).
    Tm,
    /// TC Space Data Link Protocol (232.0-B-4).
    Tc,
    /// AOS Space Data Link Protocol (732.0-B-5).
    Aos,
    /// Unified Space Data Link Protocol (732.1-B-3).
    Uslp,
}

impl LinkProtocol {
    /// Const-evaluable equality on [`LinkProtocol`].
    #[cfg(any(feature = "tm", feature = "tc", feature = "aos", feature = "uslp"))]
    pub(crate) const fn eq(self, other: Self) -> bool {
        matches!(
            (self, other),
            (Self::Tm, Self::Tm)
                | (Self::Tc, Self::Tc)
                | (Self::Aos, Self::Aos)
                | (Self::Uslp, Self::Uslp)
        )
    }

    /// Rejects a reconfiguration that attempts to change an engine's protocol (LNK-003).
    #[cfg(any(feature = "tm", feature = "tc", feature = "aos", feature = "uslp"))]
    pub(crate) const fn check_same(self, next: Self) -> ccsds_core::Result<()> {
        if self.eq(next) {
            Ok(())
        } else {
            Err(ccsds_core::Error::new(ccsds_core::ErrorKind::InvalidConfig)
                .with_field(ccsds_core::field::LINK_PROTOCOL))
        }
    }

    /// Rejects a frame whose protocol does not match the receiver's configured protocol (LNK-001).
    #[cfg(any(feature = "tm", feature = "tc", feature = "aos", feature = "uslp"))]
    pub(crate) const fn check_frame(self, frame: Self) -> ccsds_core::Result<()> {
        if self.eq(frame) {
            Ok(())
        } else {
            Err(ccsds_core::Error::new(ccsds_core::ErrorKind::InvalidField)
                .with_field(ccsds_core::field::LINK_PROTOCOL))
        }
    }
}

/// What a First Header Pointer says about the packets of a data field (132.0 §4.1.2.7.6; 732.0
/// §4.1.4.2.2; 732.1 §4.1.4.2.4; LNK-011, LNK-064).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Pointer {
    /// The first packet that starts in the field starts at this octet of the packet zone,
    /// counted from 0.
    StartsAt(usize),
    /// No packet starts in the field (all ones).
    NoStart,
    /// The field holds only idle data (TM, AOS: all ones minus one; USLP: UPID Only Idle Data).
    OnlyIdle,
}

/// The packet zone of a data field and its pointer, as an extractor reads it (LNK-060).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedField<'a> {
    /// What the pointer says.
    pub pointer: Pointer,
    /// The octets after the data field header (TM data field, AOS Packet Zone, USLP TFDZ).
    pub zone: &'a [u8],
}

/// The MAP and quality of service a USLP data field is sent on (732.1 §4.1.2.8; LNK-043).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Route {
    /// The MAP ID of the field.
    pub map: MapId<4>,
    /// The quality of service of the field.
    pub qos: Qos,
}

/// How a protocol builds the field that holds only idle data (LNK-014).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IdleField {
    /// A field of idle packets with the pointer to the first (TM, USLP).
    Packets,
    /// A field whose packet zone is the idle pattern and whose pointer says "only idle data"
    /// (AOS).
    Pattern,
}

/// Protocol-specific parameters for packet engines (`PacketGenerator` and `PacketExtractor`)
/// (LNK-001, RS-020; docs/04-engines.md §2.1).
#[cfg(all(
    any(feature = "spp", feature = "epp"),
    any(
        feature = "tm",
        feature = "aos",
        all(feature = "uslp", feature = "epp")
    )
))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PacketProtocolConfig {
    /// TM Space Data Link Protocol (132.0-B-3).
    #[cfg(feature = "tm")]
    Tm,
    /// AOS Space Data Link Protocol (732.0-B-5).
    #[cfg(feature = "aos")]
    Aos(AosParams),
    /// Unified Space Data Link Protocol (732.1-B-3, rule `000`, requires `epp`).
    #[cfg(all(feature = "uslp", feature = "epp"))]
    Uslp(UslpParams),
}

/// The protocol and Virtual Channel a `PacketGenerator` serves (LNK-001, RS-020).
#[cfg(all(
    any(feature = "spp", feature = "epp"),
    any(
        feature = "tm",
        feature = "aos",
        all(feature = "uslp", feature = "epp")
    )
))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PacketChannel {
    /// TM Virtual Channel (0 to 7).
    #[cfg(feature = "tm")]
    Tm {
        /// Virtual Channel Identifier.
        vc: ccsds_core::ids::VcId<3>,
    },
    /// AOS Virtual Channel (0 to 63) and edition.
    #[cfg(feature = "aos")]
    Aos {
        /// Virtual Channel Identifier.
        vc: ccsds_core::ids::VcId<6>,
        /// AOS edition parameters.
        params: AosParams,
    },
    /// USLP Virtual Channel (0 to 63) and UPID/MAP/QoS parameters (rule `000`, requires `epp`).
    #[cfg(all(feature = "uslp", feature = "epp"))]
    Uslp {
        /// Virtual Channel Identifier.
        vc: ccsds_core::ids::VcId<6>,
        /// USLP TFDF parameters.
        params: UslpParams,
    },
}

#[cfg(all(
    any(feature = "spp", feature = "epp"),
    any(
        feature = "tm",
        feature = "aos",
        all(feature = "uslp", feature = "epp")
    )
))]
impl PacketChannel {
    /// The frame protocol of this channel (LNK-001).
    #[must_use]
    pub const fn protocol(&self) -> LinkProtocol {
        self.protocol_config().protocol()
    }

    /// The protocol-specific parameters of this channel.
    #[must_use]
    pub const fn protocol_config(&self) -> PacketProtocolConfig {
        match *self {
            #[cfg(feature = "tm")]
            Self::Tm { .. } => PacketProtocolConfig::Tm,
            #[cfg(feature = "aos")]
            Self::Aos { params, .. } => PacketProtocolConfig::Aos(params),
            #[cfg(all(feature = "uslp", feature = "epp"))]
            Self::Uslp { params, .. } => PacketProtocolConfig::Uslp(params),
        }
    }

    /// The raw Virtual Channel Identifier.
    #[must_use]
    pub const fn vc_id(&self) -> u8 {
        match *self {
            #[cfg(feature = "tm")]
            Self::Tm { vc } => vc.get(),
            #[cfg(feature = "aos")]
            Self::Aos { vc, .. } => vc.get(),
            #[cfg(all(feature = "uslp", feature = "epp"))]
            Self::Uslp { vc, .. } => vc.get(),
        }
    }
}

#[cfg(all(
    any(feature = "spp", feature = "epp"),
    any(
        feature = "tm",
        feature = "aos",
        all(feature = "uslp", feature = "epp")
    )
))]
impl PacketProtocolConfig {
    /// The frame protocol identifier (LNK-001).
    #[must_use]
    pub const fn protocol(&self) -> LinkProtocol {
        match self {
            #[cfg(feature = "tm")]
            Self::Tm => LinkProtocol::Tm,
            #[cfg(feature = "aos")]
            Self::Aos(_) => LinkProtocol::Aos,
            #[cfg(all(feature = "uslp", feature = "epp"))]
            Self::Uslp(_) => LinkProtocol::Uslp,
        }
    }

    /// The data field header length in octets (TM: 0, AOS `M_PDU`: 2, USLP rule `000`: 3).
    pub(crate) const fn packet_header_len(self) -> usize {
        match self {
            #[cfg(feature = "tm")]
            Self::Tm => ccsds_tm::TmFormat::PACKET_HEADER_LEN,
            #[cfg(feature = "aos")]
            Self::Aos(_) => ccsds_aos::AosFormat::PACKET_HEADER_LEN,
            #[cfg(all(feature = "uslp", feature = "epp"))]
            Self::Uslp(_) => ccsds_uslp::UslpFormat::PACKET_HEADER_LEN,
        }
    }

    /// Whether the extractor delimits an Encapsulation Idle Packet whatever the valid-PVN set
    /// (USLP rule `000`, 732.1 §4.1.4.3.4; LNK-063).
    #[cfg(feature = "epp")]
    pub(crate) const fn delimits_idle_eip(self) -> bool {
        match self {
            #[cfg(feature = "tm")]
            Self::Tm => false,
            #[cfg(feature = "aos")]
            Self::Aos(_) => false,
            #[cfg(all(feature = "uslp", feature = "epp"))]
            Self::Uslp(_) => true,
        }
    }

    /// The fixed idle packet kind of the protocol, or `None` where the VC chooses (LNK-013).
    pub(crate) const fn idle_kind(self) -> Option<IdlePacketKind> {
        match self {
            #[cfg(feature = "tm")]
            Self::Tm => None,
            #[cfg(feature = "aos")]
            Self::Aos(_) => None,
            #[cfg(all(feature = "uslp", feature = "epp"))]
            Self::Uslp(_) => Some(IdlePacketKind::Encapsulation),
        }
    }

    /// How the field of only idle data is built (LNK-014).
    pub(crate) const fn idle_field(self) -> IdleField {
        match self {
            #[cfg(feature = "tm")]
            Self::Tm => IdleField::Packets,
            #[cfg(feature = "aos")]
            Self::Aos(_) => IdleField::Pattern,
            #[cfg(all(feature = "uslp", feature = "epp"))]
            Self::Uslp(_) => IdleField::Packets,
        }
    }

    /// The longest packet zone whose every offset has a pointer value of the protocol
    /// (132.0 §4.1.2.7.6.3–5; 732.0 §4.1.4.2.2.3–5; 732.1 §4.1.4.2.4.3–4).
    #[expect(
        clippy::as_conversions,
        reason = "lossless widening u16 -> usize on 16-bit+ targets"
    )]
    pub(crate) const fn max_zone_len(self) -> usize {
        match self {
            #[cfg(feature = "tm")]
            Self::Tm => (ccsds_tm::PacketOffset::MAX as usize).saturating_add(1),
            #[cfg(feature = "aos")]
            Self::Aos(p) => {
                (ccsds_aos::PacketPointer::max_offset(p.edition) as usize).saturating_add(1)
            }
            #[cfg(all(feature = "uslp", feature = "epp"))]
            Self::Uslp(_) => (ccsds_uslp::TfdzOffset::MAX as usize).saturating_add(1),
        }
    }

    /// The MAP and `QoS` the field is sent on (USLP only).
    pub(crate) const fn route(self) -> Option<Route> {
        match self {
            #[cfg(feature = "tm")]
            Self::Tm => None,
            #[cfg(feature = "aos")]
            Self::Aos(_) => None,
            #[cfg(all(feature = "uslp", feature = "epp"))]
            Self::Uslp(p) => Some(Route {
                map: p.map(),
                qos: p.qos(),
            }),
        }
    }

    /// Encodes `pointer`, writes the data field header into `header` (nothing for TM), and
    /// returns the raw pointer value (LNK-011, LNK-076).
    pub(crate) fn encode_pointer(self, pointer: Pointer) -> Result<u16> {
        match self {
            #[cfg(feature = "tm")]
            Self::Tm => {
                use ccsds_core::field;
                use ccsds_tm::{FirstHeaderPointer, PacketOffset, PacketPointer};
                let raw = match pointer {
                    Pointer::StartsAt(n) => u16::try_from(n)
                        .ok()
                        .and_then(PacketOffset::new)
                        .map(|offset| PacketPointer::StartsAt(offset).to_raw())
                        .ok_or(Error::out_of_range(
                            field::FIRST_HEADER_POINTER,
                            u64::from(PacketOffset::MAX),
                            crate::common::len_u64(n),
                        ))?,
                    Pointer::NoStart => FirstHeaderPointer::NO_PACKET_START,
                    Pointer::OnlyIdle => FirstHeaderPointer::ONLY_IDLE_DATA,
                };
                Ok(raw.get())
            }
            #[cfg(feature = "aos")]
            Self::Aos(params) => {
                use ccsds_aos::{PacketOffset, PacketPointer};
                use ccsds_core::field;
                let edition = params.edition;
                match pointer {
                    Pointer::StartsAt(n) => {
                        let offset = u16::try_from(n)
                            .ok()
                            .filter(|&n| n <= PacketPointer::max_offset(edition))
                            .and_then(PacketOffset::new)
                            .ok_or(Error::out_of_range(
                                field::FIRST_HEADER_POINTER,
                                u64::from(PacketPointer::max_offset(edition)),
                                crate::common::len_u64(n),
                            ))?;
                        Ok(offset.get())
                    }
                    Pointer::NoStart => Ok(PacketPointer::no_packet_start_raw(edition)),
                    Pointer::OnlyIdle => Ok(PacketPointer::only_idle_data_raw(edition)),
                }
            }
            #[cfg(all(feature = "uslp", feature = "epp"))]
            Self::Uslp(_) => {
                use ccsds_core::{ErrorKind, field};
                use ccsds_uslp::{FirstHeaderPointer, TfdzOffset};
                let fhp = match pointer {
                    Pointer::StartsAt(n) => u16::try_from(n)
                        .ok()
                        .and_then(TfdzOffset::new)
                        .map(FirstHeaderPointer::PacketStartsAt)
                        .ok_or(Error::out_of_range(
                            field::FHP_LVO_POINTER,
                            u64::from(TfdzOffset::MAX),
                            crate::common::len_u64(n),
                        ))?,
                    Pointer::NoStart => FirstHeaderPointer::NoPacketStartOrEnd,
                    Pointer::OnlyIdle => return Err(Error::new(ErrorKind::InvalidState)),
                };
                Ok(fhp.raw())
            }
        }
    }

    /// Writes the data field header for `raw_pointer` (from [`Self::encode_pointer`]) into
    /// `header`; writes nothing for TM.
    pub(crate) fn write_header(self, raw_pointer: u16, header: &mut [u8]) {
        let _ = (raw_pointer, &header);
        match self {
            #[cfg(feature = "tm")]
            Self::Tm => {}
            #[cfg(feature = "aos")]
            Self::Aos(_) => {
                for (d, s) in header.iter_mut().zip(raw_pointer.to_be_bytes()) {
                    *d = s;
                }
            }
            #[cfg(all(feature = "uslp", feature = "epp"))]
            Self::Uslp(params) => {
                use ccsds_uslp::{FirstHeaderPointer, TfdfHeader, TfdzRule};
                let fhp = FirstHeaderPointer::from_raw(raw_pointer);
                let h = TfdfHeader {
                    rule: TfdzRule::PacketsSpanningFrames(fhp),
                    upid: params.upid(),
                };
                for (d, s) in header.iter_mut().zip(h.octets()) {
                    *d = s;
                }
            }
        }
    }

    /// Reads a data field: the pointer and the packet zone (LNK-060, LNK-064).
    ///
    /// `header_pointer` is the 11-bit First Header Pointer of the TM frame header (required for
    /// TM, ignored for AOS and USLP).
    pub(crate) fn parse(
        self,
        header_pointer: Option<u16>,
        field: &[u8],
    ) -> Result<ParsedField<'_>> {
        let _ = header_pointer;
        match self {
            #[cfg(feature = "tm")]
            Self::Tm => {
                use ccsds_core::{ErrorKind, field};
                use ccsds_tm::{FirstHeaderPointer, PacketPointer};
                let raw = header_pointer.and_then(FirstHeaderPointer::new).ok_or(
                    Error::new(ErrorKind::InvalidField).with_field(field::FIRST_HEADER_POINTER),
                )?;
                let pointer = match PacketPointer::classify(raw, field.len())? {
                    PacketPointer::StartsAt(n) => Pointer::StartsAt(usize::from(n.get())),
                    PacketPointer::NoPacketStart => Pointer::NoStart,
                    PacketPointer::OnlyIdleData => Pointer::OnlyIdle,
                };
                Ok(ParsedField {
                    pointer,
                    zone: field,
                })
            }
            #[cfg(feature = "aos")]
            Self::Aos(params) => {
                use ccsds_aos::{Mpdu, PacketPointer};
                let mpdu = Mpdu::decode(field, params.edition)?;
                let pointer = match mpdu.pointer() {
                    PacketPointer::StartsAt(n) => Pointer::StartsAt(usize::from(n.get())),
                    PacketPointer::NoPacketStart => Pointer::NoStart,
                    PacketPointer::OnlyIdleData => Pointer::OnlyIdle,
                };
                Ok(ParsedField {
                    pointer,
                    zone: mpdu.packet_zone(),
                })
            }
            #[cfg(all(feature = "uslp", feature = "epp"))]
            Self::Uslp(_) => {
                use ccsds_uslp::{FirstHeaderPointer, PacketField, TfdfHeader};
                Ok(match TfdfHeader::parse_packet_field(field)? {
                    PacketField::OnlyIdle { zone } => ParsedField {
                        pointer: Pointer::OnlyIdle,
                        zone,
                    },
                    PacketField::Packets {
                        pointer: FirstHeaderPointer::PacketStartsAt(n),
                        zone,
                    } => ParsedField {
                        pointer: Pointer::StartsAt(usize::from(n.get())),
                        zone,
                    },
                    PacketField::Packets {
                        pointer: FirstHeaderPointer::NoPacketStartOrEnd,
                        zone,
                    } => ParsedField {
                        pointer: Pointer::NoStart,
                        zone,
                    },
                })
            }
        }
    }
}

#[cfg(feature = "aos")]
mod aos_impl {
    use ccsds_aos::AosEdition;

    /// The parameters of an AOS VC that the packet engines need: the edition of the standard,
    /// which sets the width of the First Header Pointer (732.0 §4.1.4.2.1.4; AOS-003).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct AosParams {
        /// 732.0-B-5 (default) or the Issue 4 pointer of 11 bits.
        pub edition: AosEdition,
    }
}

#[cfg(feature = "aos")]
pub use aos_impl::AosParams;

#[cfg(feature = "uslp")]
mod uslp_impl {
    use ccsds_core::ids::MapId;
    use ccsds_core::{Error, ErrorKind, Result, field};
    use ccsds_uslp::Upid;

    use crate::common::Qos;

    /// The parameters of a USLP VC or MAP that the packet engines need: the UPID of its TFDFs and
    /// the MAP and `QoS` they are sent on (732.1 §4.1.4.2.3, §4.1.2.8; LNK-043).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct UslpParams {
        upid: Upid,
        map: MapId<4>,
        qos: Qos,
    }

    impl UslpParams {
        /// The parameters of a USLP VC or MAP (732.1 §4.1.4.2.3, §4.1.2.8).
        ///
        /// # Errors
        /// `InvalidConfig` (`upid`) for "Only Idle Data": that UPID of the SANA registry marks a
        /// TFDZ of idle data (732.1 §4.1.4.2.3, §4.1.4.1.9), so no packet could be carried in
        /// it.
        pub const fn new(upid: Upid, map: MapId<4>, qos: Qos) -> Result<Self> {
            if matches!(upid, Upid::OnlyIdleData) {
                Err(Error::new(ErrorKind::InvalidConfig).with_field(field::UPID))
            } else {
                Ok(Self { upid, map, qos })
            }
        }

        /// The USLP Protocol Identifier of the TFDFs (732.1 §4.1.4.2.3); never "Only Idle Data".
        #[must_use]
        pub const fn upid(&self) -> Upid {
            self.upid
        }

        /// The MAP ID the fields are sent on (732.1 §4.1.2.7).
        #[must_use]
        pub const fn map(&self) -> MapId<4> {
            self.map
        }

        /// The quality of service of the fields.
        ///
        /// Requirements: LNK-001, LNK-010, LNK-060; docs/04-engines.md §2.1.
        #[must_use]
        pub const fn qos(&self) -> Qos {
            self.qos
        }
    }
}

#[cfg(feature = "uslp")]
pub use uslp_impl::UslpParams;

#[cfg(all(test, feature = "tm", feature = "uslp", feature = "epp"))]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use ccsds_core::ErrorKind;
    use ccsds_core::ids::MapId;
    use ccsds_uslp::Upid;

    use super::{PacketProtocolConfig, Pointer, UslpParams};
    use crate::common::Qos;

    #[test]
    fn only_idle_pointer_encoding_for_tm_and_uslp() {
        // req: LNK-014
        assert_eq!(
            PacketProtocolConfig::Tm
                .encode_pointer(Pointer::OnlyIdle)
                .unwrap(),
            ccsds_tm::FirstHeaderPointer::ONLY_IDLE_DATA.get()
        );
        let uslp = UslpParams::new(
            Upid::Packets,
            MapId::<4>::new(0).unwrap(),
            Qos::SequenceControlled,
        )
        .unwrap();
        let err = PacketProtocolConfig::Uslp(uslp)
            .encode_pointer(Pointer::OnlyIdle)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidState);
    }
}
