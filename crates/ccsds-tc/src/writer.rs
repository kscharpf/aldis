//! Encoders: one-shot [`encode`] and the two-phase [`TcFrameWriter`].
//!
//! The writer has a finishing typestate (232.0 §4.1, §6.3; TC-004, TC-007, TC-008, API-020…API-023, API-070, API-072,
//! API-074, RS-023, GEN-014, GEN-052).

use crate::config::MapConfig;
use crate::config::PhysicalChannelConfig;
use crate::config::VcConfig;
use crate::header::TcMapId;
use crate::header::TcSpacecraftId;
use crate::header::TcVcId;
use ccsds_core::lookup::ChannelLookup;
use ccsds_core::lookup::MapLookup;
use ccsds_core::lookup::PhysicalLookup;

use ccsds_core::finishing::Unprotected;
use ccsds_core::layout::{FECF_LEN, FrameLayout, LayoutSpec};
use ccsds_core::security::SecurityLayout;
use ccsds_core::writer::{FinishPlan, FramePlan, FrameWriter, Variable, VariablePlan};
use ccsds_core::{Error, Result};

use crate::control::{ControlCommand, ControlOctets};
use crate::field;
use crate::header::{
    FrameFields, PRIMARY_HEADER_LEN, SegmentHeader, UNFINISHED_VERSION, invalid, len_u64,
    primary_octets, unknown,
};

/// Transfer Frame Version Number `00` (232.0 §4.1.2.2.2).
const VERSION: u8 = 0;

/// The content of a frame's data field (232.0 §4.1.3.1.3; TC-004, TC-005).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameData<'a> {
    /// A Frame Data Unit of a Type-D frame: the Segment Header, given exactly when the Virtual
    /// Channel has one, and the User Data, at least one octet (232.0 §4.1.3.2).
    Fdu {
        /// The Segment Header (232.0 §4.1.3.2.2).
        segment_header: Option<SegmentHeader>,
        /// The User Data.
        user_data: &'a [u8],
    },
    /// The Control Command of a Type-C frame (232.0 §4.1.3.3).
    Control(ControlCommand),
}

/// Where the fields of a frame go, checked against the channels (232.0 §4.1, §6.3).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Plan {
    fields: FrameFields,
    segment_header: Option<SegmentHeader>,
    /// The frame with its data field of `data_len` octets.
    layout: FrameLayout,
}

impl Plan {
    /// Checks `fields` and a data field of `data_len` octets against the channels (232.0
    /// §4.1, §5, §6.3; TC-004, TC-007, API-001).
    ///
    /// # Errors
    /// `UnknownChannel` (`spacecraft_id`, `vc_id`, `map_id`); `InvalidField`
    /// (`control_command_flag`) when the frame type and the content disagree;
    /// `InvalidField` (`segment_header`) when a Segment Header is given on a Virtual Channel
    /// without them or missing on one with them; `InvalidField` (`frame_data_field`) for no
    /// data; `OutOfRange` (`frame_len`) above the channel's Maximum Transfer Frame Length.
    fn new<
        L: ChannelLookup<TcSpacecraftId, TcVcId, Vc = VcConfig>
            + MapLookup<TcSpacecraftId, TcVcId, TcMapId, Map = MapConfig>
            + PhysicalLookup<Physical = PhysicalChannelConfig>
            + ?Sized,
    >(
        channels: &L,
        fields: FrameFields,
        segment_header: Option<SegmentHeader>,
        control: bool,
        data_len: usize,
    ) -> Result<Self> {
        let (scid, vcid) = (fields.spacecraft_id, fields.vc_id);
        if !channels.has_spacecraft(scid) {
            return Err(unknown(field::SPACECRAFT_ID));
        }
        let vc = channels.vc(scid, vcid).ok_or(unknown(field::VC_ID))?;
        if control != fields.frame_type.control_command_flag() {
            return Err(invalid(field::CONTROL_COMMAND_FLAG));
        }
        if !control && segment_header.is_some() != vc.has_segment_header() {
            return Err(invalid(field::SEGMENT_HEADER));
        }
        let security = match segment_header {
            Some(sh) => channels
                .map(scid, vcid, sh.map_id)
                .ok_or(unknown(field::MAP_ID))?
                .security(),
            None if control => SecurityLayout::NONE,
            None => vc.security(),
        };
        let physical = channels.physical_channel();
        let secondary_len = usize::from(segment_header.is_some());
        let total = PRIMARY_HEADER_LEN
            .saturating_add(secondary_len)
            .saturating_add(security.header_len())
            .saturating_add(data_len)
            .saturating_add(security.trailer_len())
            .saturating_add(if physical.fecf() { FECF_LEN } else { 0 });
        let layout = FrameLayout::compute(&LayoutSpec {
            frame_len: total,
            primary_header_len: PRIMARY_HEADER_LEN,
            secondary_len,
            security,
            ocf: false,
            fecf: physical.fecf(),
        })
        .map_err(|_| invalid(field::FRAME_DATA_FIELD))?;
        let limit = vc.max_frame_len().min(physical.max_frame_len());
        if total > limit {
            return Err(Error::out_of_range(
                field::FRAME_LEN,
                len_u64(limit),
                len_u64(total),
            ));
        }
        Ok(Self {
            fields,
            segment_header,
            layout,
        })
    }
}

/// Encodes a frame into the start of `out`; returns its length (232.0 §4.1; TC-007).
///
/// The Frame Length and the FECF are computed, the Reserved Spare is `00`, and a Security
/// Header and Trailer are written as zeros for the SDLS layer to fill (API-072); the
/// [`TcFrameWriter`] exposes them in place (TC-004, TC-005, TC-008, API-020, API-021).
///
/// # Errors
/// - `UnknownChannel` (`spacecraft_id`, `vc_id`, `map_id`) for a channel the channels do not
///   have.
/// - `InvalidField` (`control_command_flag`) for a Type-BC frame with a Frame Data Unit, or a
///   Type-AD or Type-BD frame with a Control Command (232.0 Table 4-1).
/// - `InvalidField` (`segment_header`) for a Segment Header on a Virtual Channel without
///   them, or none on a Virtual Channel with them (TC-004).
/// - `InvalidField` (`frame_data_field`) for empty User Data (CMN-041).
/// - `OutOfRange` (`frame_len`) above the channel's Maximum Transfer Frame Length, which is
///   at most 1024 octets, so the data field is at most 1019 octets, 1017 with the FECF
///   (TC-007).
/// - `BufferTooSmall` if `out` is shorter than the frame.
///
/// On error `out` is unchanged (API-022).
pub fn encode<
    L: ChannelLookup<TcSpacecraftId, TcVcId, Vc = VcConfig>
        + MapLookup<TcSpacecraftId, TcVcId, TcMapId, Map = MapConfig>
        + PhysicalLookup<Physical = PhysicalChannelConfig>
        + ?Sized,
>(
    channels: &L,
    fields: FrameFields,
    data: FrameData<'_>,
    out: &mut (impl ccsds_core::OutputBuffer + ?Sized),
) -> Result<usize> {
    encode_inner(channels, fields, data, out.as_target())
}

fn encode_inner<
    L: ChannelLookup<TcSpacecraftId, TcVcId, Vc = VcConfig>
        + MapLookup<TcSpacecraftId, TcVcId, TcMapId, Map = MapConfig>
        + PhysicalLookup<Physical = PhysicalChannelConfig>
        + ?Sized,
    B: ccsds_core::OutputBuffer + ?Sized,
>(
    channels: &L,
    fields: FrameFields,
    data: FrameData<'_>,
    out: &mut B,
) -> Result<usize> {
    let (segment_header, control, octets) = match data {
        FrameData::Fdu {
            segment_header,
            user_data,
        } => (segment_header, None, user_data),
        FrameData::Control(command) => (None, Some(command.to_octets()), &[][..]),
    };
    let payload = control.as_ref().map_or(octets, ControlOctets::as_slice);
    let plan = Plan::new(
        channels,
        fields,
        segment_header,
        control.is_some(),
        payload.len(),
    )?;
    let mut w = start_buf(out, plan)?;
    for (d, s) in w.data_mut().iter_mut().zip(payload) {
        *d = *s;
    }
    // The one-shot encoders take the Security Header and Trailer as given (API-072).
    w.taken_as_given(payload.len(), TcOneShot(()))
        .map(|w| w.finalize().len())
}

/// The proof that a caller is a one-shot encoder of this module (API-072).
///
/// The one-shot encoders take the Security Header and Trailer as given; only this module builds
/// the proof, so no other caller finishes a frame without the SDLS step (RS-023, API-073).
///
/// ```compile_fail
/// let _ = ccsds_tc::writer::TcOneShot(());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcOneShot(());

/// The plan of a TC frame for [`FrameWriter`] (232.0 §4.1, §6.3; TC-007).
///
/// Variable-length: its Primary Header is rewritten with the Frame Length when the User Data
/// length is fixed (232.0 §4.1.2.7). Its associated functions start the writer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcPlan {
    fields: FrameFields,
}

impl FramePlan for TcPlan {}

impl FinishPlan for TcPlan {
    type OneShot = TcOneShot;
}

impl VariablePlan for TcPlan {
    fn write_header(&self, frame: &mut [u8], total: usize, finished: bool) {
        let version = if finished {
            VERSION
        } else {
            UNFINISHED_VERSION
        };
        for (d, s) in frame
            .iter_mut()
            .zip(primary_octets(version, self.fields, total))
        {
            *d = s;
        }
    }

    fn check_data_len(&self, _: usize) -> Result<()> {
        Ok(())
    }
}

/// Two-phase writer of a Type-D frame (232.0 §4.1, §6.3; API-020…API-023, API-072, API-074, RS-023).
///
/// [`TcPlan::begin`] reserves the frame for up to a maximum of User Data and returns the writer
/// [`Unprotected`]; the caller fills the User Data (`data_mut`) and, with SDLS, the Security
/// Header and Trailer in place. `protect` (or `unsecured` without SDLS) fixes the length of the
/// User Data, which decides where the Security Trailer lies and the Frame Length, writes the
/// header, and applies SDLS; the writer is then [`Protected`](ccsds_core::finishing::Protected). `finalize` computes the FECF,
/// last, and gives the [`Finalized`](ccsds_core::finishing::Finalized) writer, the only state that exposes the frame's octets.
/// Each step consumes the writer, so a step out of order does not compile (RS-023, RS-021). The
/// steps are those of the core [`FrameWriter`].
///
/// Until `protect` or `unsecured`, the buffer holds a Primary Header whose version field is `11`
/// and whose Frame Length is the reserved frame length, which every decoder rejects with
/// `UnsupportedVersion`, so an unfinished frame cannot be mistaken for a valid one (API-023).
pub type TcFrameWriter<'b, S = Unprotected> = FrameWriter<'b, Variable, TcPlan, S>;

impl TcPlan {
    /// Reserves a Type-D frame with room for up to `max_user_len` octets of User Data (232.0
    /// §4.1; TC-004, TC-007, API-020).
    ///
    /// # Errors
    /// The errors of [`encode`] for a frame with `max_user_len` octets of User Data:
    /// `InvalidField` (`control_command_flag`) for a Type-BC frame; `BufferTooSmall` if `out`
    /// cannot hold the largest frame. On error `out` is unchanged.
    pub fn begin<
        'b,
        L: ChannelLookup<TcSpacecraftId, TcVcId, Vc = VcConfig>
            + MapLookup<TcSpacecraftId, TcVcId, TcMapId, Map = MapConfig>
            + PhysicalLookup<Physical = PhysicalChannelConfig>
            + ?Sized,
    >(
        out: &'b mut [u8],
        channels: &L,
        fields: FrameFields,
        segment_header: Option<SegmentHeader>,
        max_user_len: usize,
    ) -> Result<TcFrameWriter<'b>> {
        let plan = Plan::new(channels, fields, segment_header, false, max_user_len)?;
        start(out, plan)
    }

    /// Reserves a Type-BC frame for a Control Command of `command_len` octets (232.0 §4.1.3.3;
    /// TC-004, TC-007, API-020): the frame [`begin`](Self::begin) refuses. The caller writes the
    /// command octets into the data field and fixes its length with `unsecured`, since a Control
    /// Command frame has no Segment Header and no SDLS fields.
    ///
    /// # Errors
    /// The errors of [`encode`] for a Control Command frame: `InvalidField`
    /// (`control_command_flag`) for a Type-AD or Type-BD frame; `BufferTooSmall` if `out` cannot
    /// hold the frame. On error `out` is unchanged.
    pub fn begin_control<
        'b,
        L: ChannelLookup<TcSpacecraftId, TcVcId, Vc = VcConfig>
            + MapLookup<TcSpacecraftId, TcVcId, TcMapId, Map = MapConfig>
            + PhysicalLookup<Physical = PhysicalChannelConfig>
            + ?Sized,
    >(
        out: &'b mut [u8],
        channels: &L,
        fields: FrameFields,
        command_len: usize,
    ) -> Result<TcFrameWriter<'b>> {
        let plan = Plan::new(channels, fields, None, true, command_len)?;
        start(out, plan)
    }
}

/// The writer of a checked plan (API-023): writes the unfinished header, the Segment Header, and
/// zeros in the Security Header and Trailer.
fn start(out: &mut [u8], plan: Plan) -> Result<TcFrameWriter<'_>> {
    Ok(finish_start(
        FrameWriter::reserve_variable(
            out,
            plan.layout,
            TcPlan {
                fields: plan.fields,
            },
        )?,
        plan.segment_header,
    ))
}

fn start_buf<B: ccsds_core::OutputBuffer + ?Sized>(
    out: &mut B,
    plan: Plan,
) -> Result<TcFrameWriter<'_>> {
    Ok(finish_start(
        FrameWriter::reserve_variable_buf(
            out,
            plan.layout,
            TcPlan {
                fields: plan.fields,
            },
        )?,
        plan.segment_header,
    ))
}

fn finish_start(
    mut writer: TcFrameWriter<'_>,
    segment_header: Option<SegmentHeader>,
) -> TcFrameWriter<'_> {
    let segment = segment_header.map(SegmentHeader::octet);
    for (d, s) in writer.secondary_mut().iter_mut().zip(segment) {
        *d = s;
    }
    writer
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::{FrameData, TcPlan, encode};
    use crate::config::tests::{mapid, scid, standard, vcid};
    use crate::control::ControlCommand;
    use crate::field;
    use crate::header::{FrameFields, FrameType, SegmentHeader, SequenceFlags};
    use crate::view::TcFrame;
    use ccsds_core::crc::syndrome;
    use ccsds_core::ids::FrameSeqNum;
    use ccsds_core::security::{
        FrameCtx, HookLayout, NoSecurity, PreFilledSecurity, SecuredFields, SecurityHook,
    };
    use ccsds_core::{ErrorDetail, ErrorKind, Result};

    fn fields(frame_type: FrameType, vc: u8) -> FrameFields {
        FrameFields {
            frame_type,
            spacecraft_id: scid(0x155),
            vc_id: vcid(vc),
            sequence_number: FrameSeqNum::new(9),
        }
    }

    fn fdu(segment_header: Option<SegmentHeader>, user_data: &[u8]) -> FrameData<'_> {
        FrameData::Fdu {
            segment_header,
            user_data,
        }
    }

    #[test]
    fn encode_round_trips() {
        // req: TC-001, TC-005, TC-007, TC-008, API-020, API-021, GEN-052
        let t = standard(true);
        let mut out = [0_u8; 32];
        let n = encode(&t, fields(FrameType::Bd, 1), fdu(None, &[7, 8]), &mut out).unwrap();
        assert_eq!(n, 9);
        let f = TcFrame::decode(&out[..n], &t).unwrap();
        assert_eq!(
            (f.frame_type(), f.sequence_number().get()),
            (FrameType::Bd, 9)
        );
        assert_eq!(f.data_field(), [7, 8]);
        let set = ControlCommand::SetVr(FrameSeqNum::new(3));
        let n = encode(
            &t,
            fields(FrameType::Bc, 2),
            FrameData::Control(set),
            &mut out,
        )
        .unwrap();
        let f = TcFrame::decode(&out[..n], &t).unwrap();
        assert_eq!((f.control_command(), f.segment_header()), (Some(set), None));
    }

    #[test]
    fn encode_checks() {
        // req: TC-004, TC-007, API-001, API-022
        let t = standard(true);
        let mut out = [0xEE_u8; 16];
        let sh = SegmentHeader {
            sequence_flags: SequenceFlags::First,
            map_id: mapid(5),
        };
        let mut bad = fields(FrameType::Ad, 1);
        bad.spacecraft_id = scid(1);
        let unlock = FrameData::Control(ControlCommand::Unlock);
        let cases = [
            (
                bad,
                fdu(None, &[1]),
                ErrorKind::UnknownChannel,
                field::SPACECRAFT_ID,
            ),
            (
                fields(FrameType::Ad, 9),
                fdu(None, &[1]),
                ErrorKind::UnknownChannel,
                field::VC_ID,
            ),
            (
                fields(FrameType::Ad, 1),
                unlock,
                ErrorKind::InvalidField,
                field::CONTROL_COMMAND_FLAG,
            ),
            (
                fields(FrameType::Bc, 1),
                fdu(None, &[0]),
                ErrorKind::InvalidField,
                field::CONTROL_COMMAND_FLAG,
            ),
            (
                fields(FrameType::Ad, 1),
                fdu(Some(sh), &[1]),
                ErrorKind::InvalidField,
                field::SEGMENT_HEADER,
            ),
            (
                fields(FrameType::Ad, 2),
                fdu(None, &[1]),
                ErrorKind::InvalidField,
                field::SEGMENT_HEADER,
            ),
            (
                fields(FrameType::Ad, 2),
                fdu(
                    Some(SegmentHeader {
                        map_id: mapid(4),
                        ..sh
                    }),
                    &[1],
                ),
                ErrorKind::UnknownChannel,
                field::MAP_ID,
            ),
            (
                fields(FrameType::Ad, 1),
                fdu(None, &[]),
                ErrorKind::InvalidField,
                field::FRAME_DATA_FIELD,
            ),
            (
                fields(FrameType::Ad, 1),
                fdu(None, &[0; 1018]),
                ErrorKind::OutOfRange,
                field::FRAME_LEN,
            ),
        ];
        for (f, d, kind, fld) in cases {
            let e = encode(&t, f, d, &mut out).unwrap_err();
            assert_eq!((e.kind(), e.field()), (kind, Some(fld)), "{f:?} {d:?}");
        }
        let e = encode(&t, fields(FrameType::Ad, 1), fdu(None, &[0; 10]), &mut out).unwrap_err();
        assert_eq!(
            (e.kind(), e.detail()),
            (ErrorKind::BufferTooSmall, ErrorDetail::Needed(17))
        );
        assert_eq!(out, [0xEE; 16], "no partial frame is written");
        let e = encode(
            &t,
            fields(FrameType::Ad, 1),
            fdu(None, &[0; 1018]),
            &mut out,
        )
        .unwrap_err();
        assert_eq!(
            e.detail(),
            ErrorDetail::Expected {
                expected: 1024,
                found: 1025
            }
        );
    }

    #[test]
    fn two_phase_writer_with_sdls() {
        // req: API-023, API-070, API-072, GEN-014
        let t = standard(true);
        let mut out = [0xEE_u8; 32];
        let sh = SegmentHeader {
            sequence_flags: SequenceFlags::Unsegmented,
            map_id: mapid(9),
        };
        let mut w = TcPlan::begin(&mut out, &t, fields(FrameType::Ad, 2), Some(sh), 5).unwrap();
        assert_eq!(w.security_header_mut(), [0, 0, 0]);
        assert_eq!(w.security_trailer_mut(), [0]);
        assert_eq!(w.data_mut().len(), 5);
        w.security_header_mut().copy_from_slice(&[0xA, 0xB, 0xC]);
        w.security_trailer_mut().copy_from_slice(&[0xD]);
        w.data_mut()[..2].copy_from_slice(&[1, 2]);
        let ctx = FrameCtx::Tc {
            scid: scid(0x155),
            vcid: vcid(2),
            map_id: None,
        };
        let done = w
            .protect(2, &mut PreFilledSecurity, &ctx)
            .unwrap()
            .finalize();
        let n = done.len();
        assert_eq!((n, done.octets().len()), (5 + 1 + 3 + 2 + 1 + 2, n));
        assert!(!done.is_empty());
        let f = TcFrame::decode(&out[..n], &t).unwrap();
        assert_eq!(f.security_header(), [0xA, 0xB, 0xC]);
        assert_eq!(
            (f.data_field(), f.security_trailer()),
            (&[1, 2][..], &[0xD][..])
        );
    }

    /// A hook that checks the frame state it is called in, and fills the Security fields.
    struct OrderHook;

    impl SecurityHook for OrderHook {
        fn layout(&self) -> HookLayout {
            HookLayout::Any
        }

        fn protect(
            &mut self,
            _: &FrameCtx,
            frame: &mut [u8],
            fields: &SecuredFields,
        ) -> Result<()> {
            // The Frame Length is final, the Security Trailer follows the 2 octets of User Data,
            // and the FECF is not yet computed: the buffer still holds its fill.
            if frame.len() != 14
                || (fields.header(), fields.data(), fields.trailer()) != (6..9, 9..11, 11..12)
                || frame.last_chunk::<2>() != Some(&[0xEE, 0xEE])
            {
                return Err(ccsds_core::Error::new(ccsds_core::ErrorKind::Security));
            }
            frame[fields.header()].fill(0xA5);
            frame[fields.trailer()].fill(0x5A);
            Ok(())
        }

        fn verify(
            &mut self,
            _: &FrameCtx,
            _: &mut [u8],
            fields: &SecuredFields,
        ) -> Result<core::ops::Range<usize>> {
            Ok(fields.data())
        }
    }

    /// A hook whose protection fails.
    struct Refuse;

    impl SecurityHook for Refuse {
        fn layout(&self) -> HookLayout {
            HookLayout::Any
        }

        fn protect(&mut self, _: &FrameCtx, _: &mut [u8], _: &SecuredFields) -> Result<()> {
            Err(ccsds_core::Error::new(ErrorKind::Security))
        }

        fn verify(
            &mut self,
            _: &FrameCtx,
            _: &mut [u8],
            fields: &SecuredFields,
        ) -> Result<core::ops::Range<usize>> {
            Ok(fields.data())
        }
    }

    #[test]
    fn no_security_is_rejected_on_a_channel_with_sdls() {
        // req: RS-023, API-070, API-073
        let t = standard(true);
        let ctx = FrameCtx::Tc {
            scid: scid(0x155),
            vcid: vcid(2),
            map_id: None,
        };
        let sh = SegmentHeader {
            sequence_flags: SequenceFlags::Unsegmented,
            map_id: mapid(9),
        };
        let mut out = [0xEE_u8; 32];
        let w = TcPlan::begin(&mut out, &t, fields(FrameType::Ad, 2), Some(sh), 5).unwrap();
        let e = w.protect(2, &mut NoSecurity, &ctx).unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (
                ErrorKind::InvalidField,
                Some(ccsds_core::field::SECURITY_HEADER_LEN)
            )
        );
        // Nothing was written: the buffer is as `begin` left it.
        let begun = out;
        let mut again = [0xEE_u8; 32];
        {
            let _begun =
                TcPlan::begin(&mut again, &t, fields(FrameType::Ad, 2), Some(sh), 5).unwrap();
        }
        assert_eq!(begun, again);
    }

    #[test]
    fn a_failed_protect_gives_no_frame() {
        // req: RS-023, API-073
        let t = standard(true);
        let ctx = FrameCtx::Tc {
            scid: scid(0x155),
            vcid: vcid(2),
            map_id: None,
        };
        let sh = SegmentHeader {
            sequence_flags: SequenceFlags::Unsegmented,
            map_id: mapid(9),
        };
        let mut out = [0xEE_u8; 32];
        let w = TcPlan::begin(&mut out, &t, fields(FrameType::Ad, 2), Some(sh), 5).unwrap();
        let e = w.protect(2, &mut Refuse, &ctx).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Security);
        // The buffer holds the unfinished header again, which no decoder accepts (API-023).
        let e = TcFrame::decode_lenient(&out, &t).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedVersion);
    }

    #[test]
    fn protect_runs_after_the_length_and_before_the_fecf() {
        // req: RS-023, API-074, API-073, TC-007
        let t = standard(true);
        let ctx = FrameCtx::Tc {
            scid: scid(0x155),
            vcid: vcid(2),
            map_id: None,
        };
        let sh = SegmentHeader {
            sequence_flags: SequenceFlags::Unsegmented,
            map_id: mapid(9),
        };
        let mut out = [0xEE_u8; 32];
        let mut w = TcPlan::begin(&mut out, &t, fields(FrameType::Ad, 2), Some(sh), 5).unwrap();
        w.data_mut()[..2].copy_from_slice(&[1, 2]);
        let octets = w
            .protect(2, &mut OrderHook, &ctx)
            .unwrap()
            .finalize()
            .into_octets();
        assert_eq!(syndrome(octets).get(), 0);
        let f = TcFrame::decode(octets, &t).unwrap();
        assert_eq!(
            (f.security_header(), f.data_field(), f.security_trailer()),
            (&[0xA5; 3][..], &[1, 2][..], &[0x5A][..])
        );
    }

    #[test]
    fn unsecured_needs_a_channel_without_sdls() {
        // req: RS-023, API-070
        let t = standard(true);
        let sh = SegmentHeader {
            sequence_flags: SequenceFlags::Unsegmented,
            map_id: mapid(9),
        };
        let mut out = [0xEE_u8; 32];
        let w = TcPlan::begin(&mut out, &t, fields(FrameType::Ad, 2), Some(sh), 5).unwrap();
        let e = w.unsecured(2).unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (
                ErrorKind::InvalidField,
                Some(ccsds_core::field::SECURITY_HEADER_LEN)
            )
        );
    }

    #[test]
    fn unfinished_and_rejected_finish() {
        // req: API-023, TC-007
        let t = standard(false);
        let mut out = [0_u8; 16];
        let w = TcPlan::begin(&mut out, &t, fields(FrameType::Ad, 1), None, 4).unwrap();
        let e = w.unsecured(5).unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (ErrorKind::OutOfRange, Some(field::USER_LEN))
        );
        let e = TcFrame::decode_lenient(&out, &t).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedVersion);
        let w = TcPlan::begin(&mut out, &t, fields(FrameType::Ad, 1), None, 4).unwrap();
        let e = w.unsecured(0).unwrap_err();
        assert_eq!(e.field(), Some(field::FRAME_DATA_FIELD));
        let e = TcPlan::begin(&mut out, &t, fields(FrameType::Bc, 1), None, 1).unwrap_err();
        assert_eq!(e.field(), Some(field::CONTROL_COMMAND_FLAG));
        let mut w = TcPlan::begin(&mut out, &t, fields(FrameType::Ad, 1), None, 4).unwrap();
        w.data_mut()[0] = 0x42;
        assert_eq!(w.unsecured(1).unwrap().finalize().len(), 6);
        assert_eq!(TcFrame::peek_length(&out), Ok(6));
    }

    #[test]
    fn a_control_command_frame_is_reserved_by_begin_control() {
        // req: API-020, TC-004, TC-007
        let t = standard(true);
        let set = ControlCommand::SetVr(FrameSeqNum::new(3));
        let command = set.to_octets();
        let mut two = [0_u8; 16];
        let mut w = TcPlan::begin_control(
            &mut two,
            &t,
            fields(FrameType::Bc, 1),
            command.as_slice().len(),
        )
        .unwrap();
        w.data_mut().copy_from_slice(command.as_slice());
        let n = w
            .unsecured(command.as_slice().len())
            .unwrap()
            .finalize()
            .len();
        let mut one = [0_u8; 16];
        let encoded = encode(
            &t,
            fields(FrameType::Bc, 1),
            FrameData::Control(set),
            &mut one,
        )
        .unwrap();
        assert_eq!((n, &two[..n]), (encoded, &one[..encoded]));
        let e = TcPlan::begin_control(&mut two, &t, fields(FrameType::Ad, 1), 1).unwrap_err();
        assert_eq!(e.field(), Some(field::CONTROL_COMMAND_FLAG));
    }
}
