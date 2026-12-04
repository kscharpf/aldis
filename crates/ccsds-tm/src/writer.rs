//! Encoders: one-shot [`encode`] and the two-phase [`TmFrameWriter`].
//!
//! The writer has a finishing typestate and writes OID frames ([`TmPlan::begin_oid`]) (132.0-B-3 §4.1, §4.1.4.6, §6.3; TM-009,
//! TM-010, API-020…API-023, API-072, API-074, RS-023, GEN-014, GEN-042, GEN-052).

use ccsds_core::finishing::Unprotected;
use ccsds_core::ids::VcId;
use ccsds_core::layout::FrameLayout;
use ccsds_core::ocf::Ocf;
use ccsds_core::oid::{OidGenerator, OidGeneratorGalois};
use ccsds_core::writer::{FinishPlan, Fixed, FramePlan, FrameWriter};
use ccsds_core::{Error, ErrorKind, Result};

use crate::config::TmMasterChannelConfig;
use crate::field;
use crate::header::{
    DataFieldStatus, FirstHeaderPointer, FshLen, McFrameCount, PacketPointer, SegmentLengthId,
    TmPrimaryHeader, VcFrameCount, len_u64, mismatch,
};

/// The Primary Header fields a caller chooses (132.0 §4.1.2; TM-009).
///
/// The SCID, the OCF Flag, and the Secondary Header Flag come from the configuration (API-021).
/// Frame counts are kept by the engines ([04](../../docs/04-engines.md)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TmFrameFields {
    /// Virtual Channel Identifier, which must be configured (132.0 §4.1.2.3).
    pub vcid: VcId<3>,
    /// Master Channel Frame Count (132.0 §4.1.2.5).
    pub mc_frame_count: McFrameCount,
    /// Virtual Channel Frame Count (132.0 §4.1.2.6).
    pub vc_frame_count: VcFrameCount,
    /// Synchronization Flag and the fields that depend on it (132.0 §4.1.2.7.3–6).
    pub status: DataFieldStatus,
}

impl TmFrameFields {
    /// The fields of a frame of `vcid` with the given counts and status (TM-009).
    #[must_use]
    pub const fn new(
        vcid: VcId<3>,
        mc_frame_count: McFrameCount,
        vc_frame_count: VcFrameCount,
        status: DataFieldStatus,
    ) -> Self {
        Self {
            vcid,
            mc_frame_count,
            vc_frame_count,
            status,
        }
    }

    /// The fields of an Only Idle Data frame of `vcid`: First Header Pointer `0x7FE`, for
    /// [`TmPlan::begin_oid`], [`encode_oid`], and [`encode_oid_galois`] (132.0 §4.1.4.6;
    /// TM-010).
    #[must_use]
    pub const fn oid(
        vcid: VcId<3>,
        mc_frame_count: McFrameCount,
        vc_frame_count: VcFrameCount,
    ) -> Self {
        Self::new(
            vcid,
            mc_frame_count,
            vc_frame_count,
            DataFieldStatus::Packets(PacketPointer::OnlyIdleData),
        )
    }
}

/// The variable fields of a frame for [`encode`], each exactly the length the configuration
/// gives it (132.0 §4.1, §6.3; TM-009, API-072).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TmFrameContent<'d> {
    /// The Secondary Header Data Field, after the Identification Field the writer computes;
    /// empty without a Secondary Header (132.0 §4.1.3.3).
    pub secondary_header_data: &'d [u8],
    /// The Security Header, as a security hook filled it; empty without SDLS (132.0 §6.3.4).
    pub security_header: &'d [u8],
    /// The Transfer Frame Data Field, filling it exactly (132.0 §4.1.4.2).
    pub data: &'d [u8],
    /// The Security Trailer; empty without SDLS (132.0 §6.3.6).
    pub security_trailer: &'d [u8],
    /// The OCF, present exactly when the configuration has one (132.0 §4.1.5).
    pub ocf: Option<Ocf>,
}

impl<'d> TmFrameContent<'d> {
    /// A frame holding `data` and no other variable field.
    #[must_use]
    pub const fn new(data: &'d [u8]) -> Self {
        TmFrameContent {
            secondary_header_data: &[],
            security_header: &[],
            data,
            security_trailer: &[],
            ocf: None,
        }
    }
}

/// A frame checked against its configuration, not yet written.
struct Plan {
    header: TmPrimaryHeader,
    fsh: Option<FshLen>,
    layout: FrameLayout,
}

impl Plan {
    /// The plan of an Only Idle Data frame: `fields.status` must be that of
    /// [`TmFrameFields::oid`], then as [`Plan::new`] (132.0 §4.1.4.6; TM-010).
    fn oid(mc: &TmMasterChannelConfig, fields: &TmFrameFields) -> Result<Self> {
        match fields.status {
            DataFieldStatus::Packets(PacketPointer::OnlyIdleData) => Self::new(mc, fields),
            DataFieldStatus::Packets(pointer) => Err(mismatch(
                ErrorKind::InvalidField,
                field::FIRST_HEADER_POINTER,
                u64::from(FirstHeaderPointer::ONLY_IDLE_DATA.get()),
                u64::from(pointer.to_raw().get()),
            )),
            DataFieldStatus::VcaSdu { .. } => {
                Err(mismatch(ErrorKind::InvalidField, field::SYNC_FLAG, 0, 1))
            }
        }
    }

    /// Checks `fields` against `mc` and derives the header (TM-009, TM-011).
    fn new(mc: &TmMasterChannelConfig, fields: &TmFrameFields) -> Result<Self> {
        let entry = mc
            .entry(fields.vcid)
            .ok_or(Error::new(ErrorKind::UnknownChannel).with_field(field::VC_ID))?;
        let vc = &entry.config;
        let sync = fields.status.sync_flag();
        if sync != vc.content().sync_flag() {
            return Err(mismatch(
                ErrorKind::InvalidField,
                field::SYNC_FLAG,
                u64::from(vc.content().sync_flag()),
                u64::from(sync),
            ));
        }
        let (packet_order_flag, segment_length_id, first_header_pointer) = match fields.status {
            DataFieldStatus::Packets(pointer) => {
                if let PacketPointer::StartsAt(n) = pointer {
                    let limit = entry
                        .layout
                        .data()
                        .len()
                        .min(usize::from(FirstHeaderPointer::ONLY_IDLE_DATA.get()))
                        .saturating_sub(1);
                    if usize::from(n.get()) > limit {
                        return Err(Error::out_of_range(
                            field::FIRST_HEADER_POINTER,
                            len_u64(limit),
                            u64::from(n.get()),
                        ));
                    }
                }
                // An Only Idle Data frame uses a VCID that does not use SDLS (132.0 §6.4.6.2;
                // TM-010), whichever writer builds it.
                if pointer == PacketPointer::OnlyIdleData && !vc.security().is_none() {
                    return Err(Error::new(ErrorKind::InvalidField).with_field(field::VC_ID));
                }
                (false, SegmentLengthId::NO_SEGMENTS, pointer.to_raw())
            }
            DataFieldStatus::VcaSdu {
                packet_order_flag,
                segment_length_id,
                first_header_pointer,
            } => (packet_order_flag, segment_length_id, first_header_pointer),
        };
        let fsh = mc.fsh_of(vc);
        Ok(Self {
            header: TmPrimaryHeader {
                scid: mc.scid(),
                vcid: fields.vcid,
                ocf_flag: mc.ocf_of(vc),
                mc_frame_count: fields.mc_frame_count,
                vc_frame_count: fields.vc_frame_count,
                fsh_flag: fsh.is_some(),
                sync_flag: sync,
                packet_order_flag,
                segment_length_id,
                first_header_pointer,
            },
            fsh,
            layout: entry.layout.clone(),
        })
    }
}

/// Copies `src` into `buf` from octet `at`, as far as both reach.
fn write_at(buf: &mut [u8], at: usize, src: &[u8]) {
    for (d, s) in buf.iter_mut().skip(at).zip(src) {
        *d = *s;
    }
}

/// The proof that a caller is a one-shot encoder of this module (API-072).
///
/// The one-shot encoders take the Security Header and Trailer as given; only this module builds
/// the proof, so no other caller finishes a frame without the SDLS step (RS-023, API-073).
///
/// ```compile_fail
/// let _ = ccsds_tm::writer::TmOneShot(());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TmOneShot(());

/// The plan of a TM frame for [`FrameWriter`] (132.0 §4.1, §4.1.6.2; TM-009).
///
/// Fixed-length, with no step of its own before the FECF. Its associated functions start the
/// writer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TmPlan;

impl FramePlan for TmPlan {
    const SECONDARY_ID_LEN: usize = 1;
}

impl FinishPlan for TmPlan {
    type OneShot = TmOneShot;
}

/// Two-phase frame writer (132.0 §4.1; TM-009, API-020…API-023, API-072, API-074, RS-023).
///
/// [`TmPlan::begin`] writes the Primary Header and the Secondary Header Identification
/// Field and returns the writer [`Unprotected`]; the caller fills the other fields in place and
/// applies SDLS with `protect`, or `unsecured` without it, which gives the writer [`Protected`](ccsds_core::finishing::Protected);
/// `finalize` computes the FECF last and gives it [`Finalized`](ccsds_core::finishing::Finalized), the only state that exposes the
/// frame's octets. Each step consumes the writer, so a step out of order does not compile
/// (RS-023, RS-021). The steps are those of the core [`FrameWriter`].
///
/// `begin` zero-fills every octet after the headers, so until `finalize` the frame is defined:
/// its headers final, the fields the caller has not filled zero, and the FECF, if configured,
/// zero (API-023).
///
/// Skipping `protect` / `unsecured` before `finalize` does not compile:
/// ```compile_fail
/// use ccsds_core::finishing::Unprotected;
/// use ccsds_tm::TmFrameWriter;
/// fn bad(w: TmFrameWriter<'_, Unprotected>) {
///     let _ = w.finalize();
/// }
/// ```
///
/// Exposing octets before `finalize` does not compile:
/// ```compile_fail
/// use ccsds_core::finishing::Protected;
/// use ccsds_tm::TmFrameWriter;
/// fn bad(w: TmFrameWriter<'_, Protected>) {
///     let _ = w.octets();
/// }
/// ```
///
/// Applying `unsecured` twice does not compile:
/// ```compile_fail
/// use ccsds_core::finishing::Protected;
/// use ccsds_tm::TmFrameWriter;
/// fn bad(w: TmFrameWriter<'_, Protected>) {
///     let _ = w.unsecured();
/// }
/// ```
pub type TmFrameWriter<'b, S = Unprotected> = FrameWriter<'b, Fixed, TmPlan, S>;

impl TmPlan {
    /// Starts a frame of `fields.vcid` in the first frame-length octets of `out` (TM-009).
    ///
    /// # Errors
    /// On error `out` is unchanged (API-022, GEN-042):
    /// - `UnknownChannel` (`vc_id`) if the VC is not configured;
    /// - `InvalidField` (`sync_flag`) if `fields.status` does not match the VC's data field
    ///   content (132.0 §4.1.2.7.3.3, §4.1.4.4);
    /// - `OutOfRange` (`first_header_pointer`) for a packet offset outside the data field, with
    ///   the largest valid offset (132.0 §4.1.2.7.6.3);
    /// - `InvalidField` (`vc_id`) for `Packets(OnlyIdleData)`, an Only Idle Data frame, on a VC
    ///   that uses SDLS (132.0 §6.4.6.2; TM-010);
    /// - `BufferTooSmall` (`needed` = frame length) if `out` is shorter than a frame.
    pub fn begin<'b>(
        out: &'b mut [u8],
        mc: &TmMasterChannelConfig,
        fields: &TmFrameFields,
    ) -> Result<TmFrameWriter<'b>> {
        let plan = Plan::new(mc, fields)?;
        start(out, plan)
    }

    /// Starts an Only Idle Data frame of `fields`, built by [`TmFrameFields::oid`]: First Header
    /// Pointer `0x7FE` and the data field filled with the next octets of `oid` (132.0 §4.1.4.6;
    /// TM-010, CMN-020, CMN-021). The Secondary Header and OCF may still be filled with valid
    /// data (132.0 §4.1.4.6.3 note 1).
    ///
    /// # Errors
    /// First, `InvalidField` if `fields` are not those of [`TmFrameFields::oid`]: (`sync_flag`)
    /// for the status of a `VCA_SDU`, (`first_header_pointer`) for another packet pointer than
    /// Only Idle Data (TM-010). Then as for [`begin`](Self::begin), which names these in this
    /// order: `InvalidField` (`sync_flag`) if the VC carries `VCA_SDUs`, since an OID frame uses
    /// a VC that transfers Packets (132.0 §4.1.4.6.3); `InvalidField` (`vc_id`) if the VC uses
    /// SDLS, a nonzero Security Header or Trailer length, since the multiplexing function that
    /// creates an OID frame sets a VCID that does not use SDLS (132.0 §6.4.6.2; TM-010). On error
    /// neither `out` nor `oid` is changed (GEN-042).
    ///
    /// The Idle Data cannot be checked on decode: it depends on where `oid` stands in the
    /// sequence, which a stateless decoder does not know (CMN-021), and receivers discard it
    /// (132.0 §4.1.4.6.2).
    pub fn begin_oid<'b>(
        out: &'b mut [u8],
        mc: &TmMasterChannelConfig,
        fields: &TmFrameFields,
        oid: &mut OidGenerator,
    ) -> Result<TmFrameWriter<'b>> {
        let plan = Plan::oid(mc, fields)?;
        let mut writer = start(out, plan)?;
        oid.fill(writer.data_field_mut());
        Ok(writer)
    }
}

/// Takes up the frame of a checked plan in `out`: zero-fills it and writes the Primary Header and
/// the Identification Field.
fn start(out: &mut [u8], plan: Plan) -> Result<TmFrameWriter<'_>> {
    Ok(finish_start(
        FrameWriter::reserve_fixed(out, plan.layout, TmPlan)?,
        &plan.header.to_octets(),
        plan.fsh,
    ))
}

fn start_buf<B: ccsds_core::OutputBuffer + ?Sized>(
    out: &mut B,
    plan: Plan,
) -> Result<TmFrameWriter<'_>> {
    Ok(finish_start(
        FrameWriter::reserve_fixed_buf(out, plan.layout, TmPlan)?,
        &plan.header.to_octets(),
        plan.fsh,
    ))
}

fn finish_start<'b>(
    mut writer: TmFrameWriter<'b>,
    header: &[u8],
    fsh: Option<FshLen>,
) -> TmFrameWriter<'b> {
    write_at(writer.primary_header_mut(), 0, header);
    if let Some(octet) = fsh.map(FshLen::id_octet) {
        write_at(writer.secondary_mut(), 0, &[octet]);
    }
    writer
}

/// Encodes one frame of `fields.vcid` into the start of `out`; returns the frame length
/// (132.0 §4.1, §6.3; TM-009, API-020…API-022).
///
/// The writer computes the Secondary Header Identification Field, the OCF Flag, and the FECF
/// from the configuration (API-021).
///
/// # Errors
/// On error `out` is unchanged (API-022). The errors of [`TmPlan::begin`], checked
/// first, and then:
/// - `LengthMismatch` (`fsh_len`, `security_header_len`, `frame_data_field`, or
///   `security_trailer_len`) for a field of `content` whose length is not the configured one,
///   with that length;
/// - `InvalidField` (`ocf_flag`) for an OCF given where none is configured, or missing where
///   one is (132.0 §4.1.2.4.3, §4.1.5.3).
pub fn encode(
    mc: &TmMasterChannelConfig,
    fields: &TmFrameFields,
    content: &TmFrameContent<'_>,
    out: &mut (impl ccsds_core::OutputBuffer + ?Sized),
) -> Result<usize> {
    encode_inner(mc, fields, content, out.as_target())
}

fn encode_inner<B: ccsds_core::OutputBuffer + ?Sized>(
    mc: &TmMasterChannelConfig,
    fields: &TmFrameFields,
    content: &TmFrameContent<'_>,
    out: &mut B,
) -> Result<usize> {
    let plan = Plan::new(mc, fields)?;
    let layout = &plan.layout;
    let fsh_data_len = layout.secondary().len().saturating_sub(1);
    for (given, expected, field) in [
        (
            content.secondary_header_data.len(),
            fsh_data_len,
            field::FSH_LEN,
        ),
        (
            content.security_header.len(),
            layout.security_header().len(),
            field::SECURITY_HEADER_LEN,
        ),
        (
            content.data.len(),
            layout.data().len(),
            field::FRAME_DATA_FIELD,
        ),
        (
            content.security_trailer.len(),
            layout.security_trailer().len(),
            field::SECURITY_TRAILER_LEN,
        ),
    ] {
        if given != expected {
            return Err(mismatch(
                ErrorKind::LengthMismatch,
                field,
                len_u64(expected),
                len_u64(given),
            ));
        }
    }
    if content.ocf.is_some() != plan.header.ocf_flag {
        return Err(mismatch(
            ErrorKind::InvalidField,
            field::OCF_FLAG,
            u64::from(plan.header.ocf_flag),
            u64::from(content.ocf.is_some()),
        ));
    }
    let mut writer = start_buf(out, plan)?;
    // Each field has the length checked above, so it fills its range exactly.
    write_at(
        writer.secondary_data_mut(),
        0,
        content.secondary_header_data,
    );
    write_at(writer.security_header_mut(), 0, content.security_header);
    write_at(writer.data_field_mut(), 0, content.data);
    write_at(writer.security_trailer_mut(), 0, content.security_trailer);
    if let Some(ocf) = content.ocf {
        write_at(writer.ocf_mut(), 0, &ocf.to_octets());
    }
    // The one-shot encoders take the Security Header and Trailer as given (API-072).
    Ok(writer.taken_as_given(TmOneShot(())).finalize().len())
}

/// Encodes an Only Idle Data frame of `fields`, built by [`TmFrameFields::oid`], into the start of
/// `out`; returns its length (132.0
/// §4.1.4.6; TM-010, TM-012, CMN-020, CMN-021, API-020).
///
/// The data field is filled with the next octets of `oid`.
///
/// The frame is that of [`TmPlan::begin_oid`] with `secondary_header_data` in the
/// Secondary Header Data Field, empty without a Secondary Header, and `ocf` as the OCF, present
/// exactly when the VC carries one (132.0 §4.1.4.6.3 note 1).
///
/// # Errors
/// The errors of [`TmPlan::begin_oid`], checked first, and then `LengthMismatch`
/// (`fsh_len`) for a `secondary_header_data` of another length than the configured one, and
/// `InvalidField` (`ocf_flag`) for an OCF given where none is configured, or missing where one
/// is. On error neither `out` nor `oid` is changed (GEN-042).
pub fn encode_oid(
    mc: &TmMasterChannelConfig,
    fields: &TmFrameFields,
    secondary_header_data: &[u8],
    ocf: Option<Ocf>,
    oid: &mut OidGenerator,
    out: &mut (impl ccsds_core::OutputBuffer + ?Sized),
) -> Result<usize> {
    oid_frame(
        mc,
        fields,
        secondary_header_data,
        ocf,
        out.as_target(),
        OidSource::Fibonacci(oid),
    )
}

/// Encodes an Only Idle Data frame as [`encode_oid`] does, with the OID generator in its Galois
/// form (132.0 §4.1.4.6; TM-010, CMN-022).
///
/// The two forms give the same sequence, so the frames are the same. For a caller that keeps
/// the Galois form, such as the C ABI's `ccsds_tm_encode_oid` with a generator initialized as
/// `CCSDS_OID_GALOIS`.
///
/// # Errors
/// As for [`encode_oid`]. On error neither `out` nor `oid` is changed (GEN-042).
pub fn encode_oid_galois(
    mc: &TmMasterChannelConfig,
    fields: &TmFrameFields,
    secondary_header_data: &[u8],
    ocf: Option<Ocf>,
    oid: &mut OidGeneratorGalois,
    out: &mut (impl ccsds_core::OutputBuffer + ?Sized),
) -> Result<usize> {
    oid_frame(
        mc,
        fields,
        secondary_header_data,
        ocf,
        out.as_target(),
        OidSource::Galois(oid),
    )
}

enum OidSource<'a> {
    Fibonacci(&'a mut OidGenerator),
    Galois(&'a mut OidGeneratorGalois),
}

impl OidSource<'_> {
    fn fill(self, dst: &mut [u8]) {
        match self {
            Self::Fibonacci(oid) => oid.fill(dst),
            Self::Galois(oid) => oid.fill(dst),
        }
    }
}

/// The OID frame of [`encode_oid`], its data field filled by `oid` once every check has
/// passed, so that a rejected frame leaves the generator unchanged (GEN-042).
fn oid_frame<B: ccsds_core::OutputBuffer + ?Sized>(
    mc: &TmMasterChannelConfig,
    fields: &TmFrameFields,
    secondary_header_data: &[u8],
    ocf: Option<Ocf>,
    out: &mut B,
    oid: OidSource<'_>,
) -> Result<usize> {
    let plan = Plan::oid(mc, fields)?;
    let expected = plan.layout.secondary().len().saturating_sub(1);
    if secondary_header_data.len() != expected {
        return Err(mismatch(
            ErrorKind::LengthMismatch,
            field::FSH_LEN,
            len_u64(expected),
            len_u64(secondary_header_data.len()),
        ));
    }
    if ocf.is_some() != plan.header.ocf_flag {
        return Err(mismatch(
            ErrorKind::InvalidField,
            field::OCF_FLAG,
            u64::from(plan.header.ocf_flag),
            u64::from(ocf.is_some()),
        ));
    }
    let mut writer = start_buf(out, plan)?;
    // Each field has the length checked above, so it fills its range exactly.
    write_at(writer.secondary_data_mut(), 0, secondary_header_data);
    if let Some(ocf) = ocf {
        write_at(writer.ocf_mut(), 0, &ocf.to_octets());
    }
    oid.fill(writer.data_field_mut());
    // The one-shot encoders take the Security Header and Trailer as given (API-072).
    Ok(writer.taken_as_given(TmOneShot(())).finalize().len())
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    extern crate std;
    use std::vec;

    use ccsds_core::Check;

    use super::{TmFrameContent, TmFrameFields, TmPlan, encode, encode_oid, encode_oid_galois};
    use crate::config::{
        DataFieldContent, TmMasterChannelConfig, TmPhysicalChannelConfig, TmVirtualChannelConfig,
    };
    use crate::field;
    use crate::header::tests::starts_at;
    use crate::header::{
        DataFieldStatus, FirstHeaderPointer, FshLen, McFrameCount, PacketPointer, SegmentLengthId,
        VcFrameCount,
    };
    use crate::view::TmFrame;
    use ccsds_core::crc::syndrome;
    use ccsds_core::ids::{SpacecraftId, VcId};
    use ccsds_core::ocf::Ocf;
    use ccsds_core::oid::{OidGenerator, OidGeneratorGalois};
    use ccsds_core::security::SecurityLayout;
    use ccsds_core::security::{
        FrameCtx, HookLayout, NoSecurity, PreFilledSecurity, SecuredFields, SecurityHook,
    };
    use ccsds_core::{ErrorDetail, ErrorKind};

    fn vcid(n: u8) -> VcId<3> {
        VcId::new(n).unwrap()
    }

    fn mcc(n: u8) -> McFrameCount {
        McFrameCount::new(n)
    }

    fn vcc(n: u8) -> VcFrameCount {
        VcFrameCount::new(n)
    }

    fn oid_fields(vc: u8, mc_count: u8, vc_count: u8) -> TmFrameFields {
        TmFrameFields::oid(vcid(vc), mcc(mc_count), vcc(vc_count))
    }

    /// 32-octet frames with FECF; MC 0x0AB with an `MC_OCF`; VC 0 packets with a 4-octet `VC_FSH` and
    /// SDLS 2/1, VC 1 `VCA_SDUs`.
    fn mc() -> TmMasterChannelConfig {
        let pc = TmPhysicalChannelConfig::new(32, true).unwrap();
        TmMasterChannelConfig::new(pc, SpacecraftId::new(0x0AB).unwrap(), None, true)
            .with_vc(
                TmVirtualChannelConfig::new(vcid(0), DataFieldContent::Packets)
                    .with_fsh(FshLen::new(4).unwrap())
                    .with_security(SecurityLayout::new(2, 1).unwrap()),
            )
            .unwrap()
            .with_vc(TmVirtualChannelConfig::new(
                vcid(1),
                DataFieldContent::VcaSdu,
            ))
            .unwrap()
            .with_vc(
                TmVirtualChannelConfig::new(vcid(5), DataFieldContent::Packets)
                    .with_fsh(FshLen::new(4).unwrap()),
            )
            .unwrap()
    }

    fn packets(vc: u8, pointer: PacketPointer) -> TmFrameFields {
        TmFrameFields::new(vcid(vc), mcc(7), vcc(9), DataFieldStatus::Packets(pointer))
    }

    #[test]
    fn secondary_header_data_excludes_the_identification_field() {
        // req: TM-009, GEN-020
        let mc = mc();
        let mut out = [0_u8; 40];
        let sdu = TmFrameFields::new(
            vcid(1),
            mcc(0),
            vcc(0),
            DataFieldStatus::VcaSdu {
                packet_order_flag: false,
                segment_length_id: SegmentLengthId::NO_SEGMENTS,
                first_header_pointer: FirstHeaderPointer::NO_PACKET_START,
            },
        );
        let mut w = TmPlan::begin(&mut out, &mc, &sdu).unwrap();
        assert_eq!(w.layout().secondary().len(), 0);
        assert_eq!(w.secondary_data_mut().len(), 0);
        let mut w = TmPlan::begin(&mut out, &mc, &packets(5, starts_at(0))).unwrap();
        assert_eq!(w.layout().secondary().len(), 4);
        assert_eq!(w.secondary_data_mut().len(), 3);
    }

    #[test]
    fn two_phase_writer_fills_every_field() {
        // req: TM-009, API-020, API-021, API-072, GEN-014
        let mc = mc();
        let mut out = [0xEE_u8; 40];
        let mut w = TmPlan::begin(&mut out, &mc, &packets(0, starts_at(3))).unwrap();
        assert_eq!(w.layout().frame_len(), 32);
        w.secondary_data_mut().copy_from_slice(&[1, 2, 3]);
        w.security_header_mut().copy_from_slice(&[0xA5, 0xA5]);
        assert_eq!(w.data_field_mut().len(), 32 - 6 - 4 - 2 - 1 - 4 - 2);
        w.data_field_mut().fill(0xD0);
        w.security_trailer_mut().copy_from_slice(&[0x5A]);
        w.set_ocf(Ocf::decode([0x01, 0, 0, 0])).unwrap();
        let ctx = FrameCtx::Tm {
            scid: SpacecraftId::new(0x0AB).unwrap(),
            vcid: vcid(0),
        };
        let done = w.protect(&mut PreFilledSecurity, &ctx).unwrap().finalize();
        assert_eq!((done.len(), done.octets().len()), (32, 32));
        assert!(!done.is_empty());
        assert_eq!(out[32..], [0xEE; 8], "nothing written past the frame");
        assert_eq!(syndrome(&out[..32]).get(), 0);
        // SCID 0x0AB, VC 0, OCF 1; FSH 1, sync 0, POF 0, SLID 11, FHP 3; FSH ID 0x03.
        assert_eq!(out[..7], [0x0A, 0xB1, 7, 9, 0x98, 0x03, 0x03]);
        let pc = *mc.pc();
        let f = TmFrame::decode_with(&out[..32], &pc, &mc).unwrap();
        assert_eq!(f.secondary_header_data(), Some(&[1, 2, 3][..]));
        assert_eq!(f.security_header(), &[0xA5, 0xA5]);
        assert_eq!(f.security_trailer(), &[0x5A]);
        assert_eq!(f.ocf(), Some(Ocf::decode([0x01, 0, 0, 0])));
        assert_eq!(
            f.data_field_status(),
            DataFieldStatus::Packets(starts_at(3))
        );
        f.check(&mc).unwrap();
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
        ) -> ccsds_core::Result<()> {
            // The FECF is not yet computed: the last two octets are still zero.
            if frame.last_chunk::<2>() != Some(&[0, 0]) {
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
        ) -> ccsds_core::Result<core::ops::Range<usize>> {
            Ok(fields.data())
        }
    }

    /// A hook whose protection fails.
    struct Refuse;

    impl SecurityHook for Refuse {
        fn layout(&self) -> HookLayout {
            HookLayout::Any
        }

        fn protect(
            &mut self,
            _: &FrameCtx,
            _: &mut [u8],
            _: &SecuredFields,
        ) -> ccsds_core::Result<()> {
            Err(ccsds_core::Error::new(ErrorKind::Security))
        }

        fn verify(
            &mut self,
            _: &FrameCtx,
            _: &mut [u8],
            fields: &SecuredFields,
        ) -> ccsds_core::Result<core::ops::Range<usize>> {
            Ok(fields.data())
        }
    }

    #[test]
    fn no_security_is_rejected_on_a_channel_with_sdls() {
        // req: RS-023, API-070, API-073
        let mc = mc();
        let ctx = FrameCtx::Tm {
            scid: SpacecraftId::new(0x0AB).unwrap(),
            vcid: vcid(0),
        };
        let mut out = [0xEE_u8; 32];
        let w = TmPlan::begin(&mut out, &mc, &packets(0, starts_at(3))).unwrap();
        let e = w.protect(&mut NoSecurity, &ctx).unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (ErrorKind::InvalidField, Some(field::SECURITY_HEADER_LEN))
        );
    }

    #[test]
    fn a_failed_protect_gives_no_frame() {
        // req: RS-023, API-073
        let mc = mc();
        let ctx = FrameCtx::Tm {
            scid: SpacecraftId::new(0x0AB).unwrap(),
            vcid: vcid(0),
        };
        let mut out = [0xEE_u8; 32];
        let w = TmPlan::begin(&mut out, &mc, &packets(0, starts_at(3))).unwrap();
        let e = w.protect(&mut Refuse, &ctx).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Security);
    }

    #[test]
    fn protect_runs_before_the_fecf_is_computed() {
        // req: RS-023, API-074, API-073
        let mc = mc();
        let ctx = FrameCtx::Tm {
            scid: SpacecraftId::new(0x0AB).unwrap(),
            vcid: vcid(0),
        };
        let mut out = [0xEE_u8; 32];
        let w = TmPlan::begin(&mut out, &mc, &packets(0, starts_at(3))).unwrap();
        let octets = w
            .protect(&mut OrderHook, &ctx)
            .unwrap()
            .finalize()
            .into_octets();
        assert_eq!(syndrome(octets).get(), 0);
        let f = TmFrame::decode_with(octets, mc.pc(), &mc).unwrap();
        assert_eq!(
            (f.security_header(), f.security_trailer()),
            (&[0xA5; 2][..], &[0x5A][..])
        );
    }

    #[test]
    fn unsecured_needs_a_channel_without_sdls() {
        // req: RS-023, API-070
        let mc = mc();
        let mut out = [0xEE_u8; 32];
        let w = TmPlan::begin(&mut out, &mc, &packets(0, starts_at(3))).unwrap();
        let e = w.unsecured().unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (ErrorKind::InvalidField, Some(field::SECURITY_HEADER_LEN))
        );
    }

    #[test]
    fn unfinished_frame_is_defined() {
        // req: API-023
        let mc = mc();
        let mut out = [0xEE_u8; 32];
        TmPlan::begin(&mut out, &mc, &packets(0, PacketPointer::NoPacketStart)).unwrap();
        assert_eq!(out[..7], [0x0A, 0xB1, 7, 9, 0x9F, 0xFF, 0x03]);
        assert!(out[7..].iter().all(|&b| b == 0));
    }

    #[test]
    fn begin_rejects_without_writing() {
        // req: TM-009, TM-011, API-022, GEN-042
        let mc = mc();
        let mut out = [0xEE_u8; 32];
        let check = |out: &mut [u8], fields: &TmFrameFields, kind, field| {
            let e = TmPlan::begin(out, &mc, fields).unwrap_err();
            assert_eq!((e.kind(), e.field()), (kind, field));
            assert!(out.iter().all(|&b| b == 0xEE));
            e
        };
        check(
            &mut out,
            &packets(2, PacketPointer::NoPacketStart),
            ErrorKind::UnknownChannel,
            Some(field::VC_ID),
        );
        let e = check(
            &mut out,
            &packets(1, PacketPointer::NoPacketStart),
            ErrorKind::InvalidField,
            Some(field::SYNC_FLAG),
        );
        assert_eq!(
            e.detail(),
            ErrorDetail::Expected {
                expected: 1,
                found: 0
            }
        );
        let vca = TmFrameFields::new(
            vcid(0),
            mcc(0),
            vcc(0),
            DataFieldStatus::VcaSdu {
                packet_order_flag: false,
                segment_length_id: SegmentLengthId::NO_SEGMENTS,
                first_header_pointer: FirstHeaderPointer::NO_PACKET_START,
            },
        );
        check(
            &mut out,
            &vca,
            ErrorKind::InvalidField,
            Some(field::SYNC_FLAG),
        );
        // Data field of VC 0: 13 octets, so offsets 0–12.
        let e = check(
            &mut out,
            &packets(0, starts_at(13)),
            ErrorKind::OutOfRange,
            Some(field::FIRST_HEADER_POINTER),
        );
        assert_eq!(
            e.detail(),
            ErrorDetail::Expected {
                expected: 12,
                found: 13
            }
        );
        let e = TmPlan::begin(&mut out[..31], &mc, &packets(0, starts_at(12))).unwrap_err();
        assert_eq!(
            (e.kind(), e.detail()),
            (ErrorKind::BufferTooSmall, ErrorDetail::Needed(32))
        );
        assert!(TmPlan::begin(&mut out, &mc, &packets(0, starts_at(12))).is_ok());
    }

    #[test]
    fn offsets_stop_below_the_reserved_pointer_values() {
        // req: TM-009, TM-008
        let pc = TmPhysicalChannelConfig::new(2100, false).unwrap();
        let mc = TmMasterChannelConfig::new(pc, SpacecraftId::new(1).unwrap(), None, false)
            .with_vc(TmVirtualChannelConfig::new(
                vcid(0),
                DataFieldContent::Packets,
            ))
            .unwrap();
        let mut out = vec![0; 2100];
        assert!(TmPlan::begin(&mut out, &mc, &packets(0, starts_at(0x7FD))).is_ok());
        // 0x7FE is no offset: the type rejects it where it is parsed (RS-020).
        let e = crate::header::PacketOffset::try_from(0x7FE).unwrap_err();
        assert_eq!(
            (e.kind(), e.detail()),
            (
                ErrorKind::OutOfRange,
                ErrorDetail::Expected {
                    expected: 0x7FD,
                    found: 0x7FE
                }
            )
        );
    }

    #[test]
    fn vca_sdu_fields_are_written_raw() {
        // req: TM-009, TM-007
        let mc = mc();
        let mut out = [0_u8; 32];
        let fields = TmFrameFields::new(
            vcid(1),
            mcc(0xFF),
            vcc(0x80),
            DataFieldStatus::VcaSdu {
                packet_order_flag: true,
                segment_length_id: SegmentLengthId::new(2).unwrap(),
                first_header_pointer: FirstHeaderPointer::new(0x123).unwrap(),
            },
        );
        let data = [0x55; 20];
        let n = encode(
            &mc,
            &fields,
            &TmFrameContent {
                ocf: Some(Ocf::decode([0x80, 1, 2, 3])),
                ..TmFrameContent::new(&data)
            },
            &mut out,
        )
        .unwrap();
        assert_eq!(n, 32);
        // SCID 0x0AB, VC 1, OCF 1; FSH 0, sync 1, POF 1, SLID 10, FHP 0x123.
        assert_eq!(out[..6], [0x0A, 0xB3, 0xFF, 0x80, 0x71, 0x23]);
        assert_eq!(out[26..30], [0x80, 1, 2, 3]);
        let f = TmFrame::decode(&out, mc.pc()).unwrap();
        assert_eq!(f.data_field_status(), fields.status);
        assert_eq!(f.data_field(), &data);
    }

    #[test]
    fn encode_checks_every_length() {
        // req: TM-009, API-021, API-022
        let mc = mc();
        let mut out = [0xEE_u8; 32];
        let data = [0; 13];
        let ok = TmFrameContent {
            secondary_header_data: &[1, 2, 3],
            security_header: &[0, 0],
            data: &data,
            security_trailer: &[0],
            ocf: Some(Ocf::decode([0; 4])),
        };
        let fields = packets(0, starts_at(0));
        for (content, f, expected, found) in [
            (
                TmFrameContent {
                    secondary_header_data: &[1, 2],
                    ..ok
                },
                field::FSH_LEN,
                3,
                2,
            ),
            (
                TmFrameContent {
                    security_header: &[0],
                    ..ok
                },
                field::SECURITY_HEADER_LEN,
                2,
                1,
            ),
            (
                TmFrameContent {
                    data: &data[1..],
                    ..ok
                },
                field::FRAME_DATA_FIELD,
                13,
                12,
            ),
            (
                TmFrameContent {
                    security_trailer: &[],
                    ..ok
                },
                field::SECURITY_TRAILER_LEN,
                1,
                0,
            ),
        ] {
            let e = encode(&mc, &fields, &content, &mut out).unwrap_err();
            assert_eq!(
                (e.kind(), e.field(), e.detail()),
                (
                    ErrorKind::LengthMismatch,
                    Some(f),
                    ErrorDetail::Expected { expected, found }
                )
            );
        }
        let e = encode(&mc, &fields, &TmFrameContent { ocf: None, ..ok }, &mut out).unwrap_err();
        assert_eq!(
            (e.kind(), e.field(), e.detail()),
            (
                ErrorKind::InvalidField,
                Some(field::OCF_FLAG),
                ErrorDetail::Expected {
                    expected: 1,
                    found: 0
                }
            )
        );
        let e = encode(
            &mc,
            &packets(3, PacketPointer::NoPacketStart),
            &ok,
            &mut out,
        )
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnknownChannel);
        let e = encode(&mc, &fields, &ok, &mut out[..10]).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::BufferTooSmall);
        assert!(out.iter().all(|&b| b == 0xEE), "out unchanged on error");
        assert_eq!(encode(&mc, &fields, &ok, &mut out), Ok(32));
    }

    #[test]
    fn set_ocf_without_an_ocf() {
        // req: TM-009
        let pc = TmPhysicalChannelConfig::new(16, false).unwrap();
        let mc = TmMasterChannelConfig::new(pc, SpacecraftId::new(1).unwrap(), None, false)
            .with_vc(TmVirtualChannelConfig::new(
                vcid(0),
                DataFieldContent::Packets,
            ))
            .unwrap();
        let mut out = [0_u8; 16];
        let mut w =
            TmPlan::begin(&mut out, &mc, &packets(0, PacketPointer::NoPacketStart)).unwrap();
        let e = w.set_ocf(Ocf::decode([0; 4])).unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (ErrorKind::InvalidField, Some(field::OCF_FLAG))
        );
        assert_eq!(w.secondary_data_mut().len(), 0);
        assert_eq!(w.unsecured().unwrap().finalize().len(), 16);
        let f = TmFrame::decode(&out, &pc).unwrap();
        assert_eq!((f.fecf(), f.ocf()), (None, None));
        let mut again = [0_u8; 16];
        let content = TmFrameContent::new(&out[6..]);
        let n = encode(
            &mc,
            &packets(0, PacketPointer::NoPacketStart),
            &content,
            &mut again,
        );
        assert_eq!((n, again), (Ok(16), out));
    }

    #[test]
    fn oid_frames_continue_the_sequence() {
        // req: TM-010, CMN-020, CMN-021, CMN-023, GEN-042
        let mc = mc();
        let mut oid = OidGenerator::new();
        let mut first = [0_u8; 32];
        let mut second = [0_u8; 32];
        let writer = TmPlan::begin_oid(&mut first, &mc, &oid_fields(5, 1, 1), &mut oid).unwrap();
        assert_eq!(writer.unsecured().unwrap().finalize().len(), 32);
        let writer = TmPlan::begin_oid(&mut second, &mc, &oid_fields(5, 2, 2), &mut oid).unwrap();
        assert_eq!(writer.unsecured().unwrap().finalize().len(), 32);
        let mut reference = OidGenerator::new();
        let mut expected = [0_u8; 32];
        reference.fill(&mut expected);
        let one = TmFrame::decode_with(&first, mc.pc(), &mc).unwrap();
        let two = TmFrame::decode_with(&second, mc.pc(), &mc).unwrap();
        assert_eq!(one.data_field(), &expected[..16]);
        assert_eq!(two.data_field(), &expected[16..]);
        assert_eq!(one.data_field()[..4], [0xFF; 4]);
        assert_eq!(
            one.data_field_status(),
            DataFieldStatus::Packets(PacketPointer::OnlyIdleData)
        );
        // Rejected on a `VCA_SDU` channel without advancing the generator.
        let before = oid.clone();
        let mut third = [0_u8; 32];
        let e = TmPlan::begin_oid(&mut third, &mc, &oid_fields(1, 3, 3), &mut oid).unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (ErrorKind::InvalidField, Some(field::SYNC_FLAG))
        );
        assert_eq!(oid, before);
        // A buffer that is too short is rejected without advancing the generator.
        let mut short = [0_u8; 31];
        let e = TmPlan::begin_oid(&mut short, &mc, &oid_fields(5, 3, 3), &mut oid).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::BufferTooSmall);
        assert_eq!((short, oid.clone()), ([0; 31], before.clone()));
        // Rejected on a channel that uses SDLS (132.0 §6.4.6.2), also when the buffer is short.
        for cap in [32, 4] {
            let mut fourth = [0_u8; 32];
            let e = TmPlan::begin_oid(&mut fourth[..cap], &mc, &oid_fields(0, 3, 3), &mut oid)
                .unwrap_err();
            assert_eq!(
                (e.kind(), e.field()),
                (ErrorKind::InvalidField, Some(field::VC_ID))
            );
            assert_eq!(fourth, [0; 32]);
        }
        assert_eq!(oid, before);
        // The other writers apply the same check to an Only Idle Data frame (TM-010).
        let idle_sdls = packets(0, PacketPointer::OnlyIdleData);
        let mut out = [0_u8; 32];
        let rejected = |e: super::Error| {
            assert_eq!(
                (e.kind(), e.field()),
                (ErrorKind::InvalidField, Some(field::VC_ID))
            );
        };
        rejected(TmPlan::begin(&mut out, &mc, &idle_sdls).unwrap_err());
        let data = [0_u8; 32];
        rejected(encode(&mc, &idle_sdls, &TmFrameContent::new(&data), &mut out).unwrap_err());
        assert_eq!(out, [0; 32]);
    }

    #[test]
    fn oid_writers_reject_fields_that_are_not_an_oid_frame() {
        // req: TM-010, TM-012, GEN-042
        let mc = mc();
        let mut oid = OidGenerator::new();
        let before = oid.clone();
        let mut out = [0xEE_u8; 32];
        let kf = |e: super::Error| (e.kind(), e.field(), e.detail());
        let pointer = packets(5, starts_at(0));
        let vca = TmFrameFields::new(
            vcid(5),
            mcc(0),
            vcc(0),
            DataFieldStatus::VcaSdu {
                packet_order_flag: false,
                segment_length_id: SegmentLengthId::NO_SEGMENTS,
                first_header_pointer: FirstHeaderPointer::NO_PACKET_START,
            },
        );
        let pointer_error = (
            ErrorKind::InvalidField,
            Some(field::FIRST_HEADER_POINTER),
            ErrorDetail::Expected {
                expected: 0x7FE,
                found: 0,
            },
        );
        let vca_error = (
            ErrorKind::InvalidField,
            Some(field::SYNC_FLAG),
            ErrorDetail::Expected {
                expected: 0,
                found: 1,
            },
        );
        let e = TmPlan::begin_oid(&mut out, &mc, &pointer, &mut oid).unwrap_err();
        assert_eq!(kf(e), pointer_error);
        let e = TmPlan::begin_oid(&mut out, &mc, &vca, &mut oid).unwrap_err();
        assert_eq!(kf(e), vca_error);
        // req: TM-010
        // The status is checked before the channel: the pointer error also on a `VCA_SDU` VC
        // (where the channel check would give `sync_flag`) and on an unconfigured VC (where it
        // would give `UnknownChannel`) (TM-010).
        for vc in [1, 2] {
            let fields = packets(vc, starts_at(0));
            let e = TmPlan::begin_oid(&mut out, &mc, &fields, &mut oid).unwrap_err();
            assert_eq!(kf(e), pointer_error);
        }
        let e = encode_oid(&mc, &pointer, &[1, 2, 3], None, &mut oid, &mut out).unwrap_err();
        assert_eq!(kf(e), pointer_error);
        let e = encode_oid_galois(
            &mc,
            &vca,
            &[1, 2, 3],
            None,
            &mut OidGeneratorGalois::new(),
            &mut out,
        )
        .unwrap_err();
        assert_eq!(kf(e), vca_error);
        assert_eq!((out, oid), ([0xEE; 32], before));
    }

    #[test]
    fn encode_oid_matches_the_two_phase_frame() {
        // req: TM-012, TM-010, CMN-020, CMN-021, CMN-022, API-020
        let mc = mc();
        let ocf = Ocf::decode([0x01, 0, 0, 0]);
        let (mut fib, mut gal, mut two_phase) = (
            OidGenerator::new(),
            OidGeneratorGalois::new(),
            OidGenerator::new(),
        );
        let (mut fib_frame, mut gal_frame, mut two_frame) =
            ([0xEE_u8; 40], [0xEE_u8; 40], [0_u8; 32]);
        let n = encode_oid(
            &mc,
            &oid_fields(5, 1, 2),
            &[1, 2, 3],
            Some(ocf),
            &mut fib,
            &mut fib_frame,
        )
        .unwrap();
        assert_eq!(n, 32);
        let n = encode_oid_galois(
            &mc,
            &oid_fields(5, 1, 2),
            &[1, 2, 3],
            Some(ocf),
            &mut gal,
            &mut gal_frame,
        )
        .unwrap();
        assert_eq!(n, 32);
        let mut writer =
            TmPlan::begin_oid(&mut two_frame, &mc, &oid_fields(5, 1, 2), &mut two_phase).unwrap();
        writer.secondary_data_mut().copy_from_slice(&[1, 2, 3]);
        writer.set_ocf(ocf).unwrap();
        assert_eq!(writer.unsecured().unwrap().finalize().len(), 32);
        assert_eq!(fib_frame[..32], two_frame);
        assert_eq!(gal_frame[..32], two_frame);
        assert_eq!(fib_frame[32..], [0xEE; 8], "nothing written past the frame");
        assert_eq!(syndrome(&two_frame).get(), 0);
        assert_eq!(fib, two_phase);
        assert_eq!(gal.next_octet(), fib.next_octet());
        let frame = TmFrame::decode_with(&two_frame, mc.pc(), &mc).unwrap();
        assert_eq!(frame.secondary_header_data(), Some(&[1, 2, 3][..]));
        assert_eq!(frame.ocf(), Some(ocf));
        assert_eq!(
            frame.data_field_status(),
            DataFieldStatus::Packets(PacketPointer::OnlyIdleData)
        );
    }

    #[test]
    fn encode_oid_rejects_without_writing() {
        // req: TM-012, TM-010, API-022, GEN-042
        let mc = mc();
        let ocf = Some(Ocf::decode([0x01, 0, 0, 0]));
        let mut oid = OidGenerator::new();
        let before = oid.clone();
        let mut out = [0xEE_u8; 32];
        let kf = |e: super::Error| (e.kind(), e.field());
        // The data and checks of `begin_oid`: a VCA_SDU channel, SDLS, an unknown VC.
        let e = encode_oid(&mc, &oid_fields(1, 0, 0), &[], ocf, &mut oid, &mut out).unwrap_err();
        assert_eq!(kf(e), (ErrorKind::InvalidField, Some(field::SYNC_FLAG)));
        let e = encode_oid(
            &mc,
            &oid_fields(0, 0, 0),
            &[1, 2, 3],
            ocf,
            &mut oid,
            &mut out,
        )
        .unwrap_err();
        assert_eq!(kf(e), (ErrorKind::InvalidField, Some(field::VC_ID)));
        let e = encode_oid(
            &mc,
            &oid_fields(2, 0, 0),
            &[1, 2, 3],
            ocf,
            &mut oid,
            &mut out,
        )
        .unwrap_err();
        assert_eq!(kf(e), (ErrorKind::UnknownChannel, Some(field::VC_ID)));
        // The content: a Secondary Header Data Field of another length, an OCF missing.
        let e =
            encode_oid(&mc, &oid_fields(5, 0, 0), &[1, 2], ocf, &mut oid, &mut out).unwrap_err();
        assert_eq!(kf(e), (ErrorKind::LengthMismatch, Some(field::FSH_LEN)));
        let e = encode_oid(
            &mc,
            &oid_fields(5, 0, 0),
            &[1, 2, 3],
            None,
            &mut oid,
            &mut out,
        )
        .unwrap_err();
        assert_eq!(kf(e), (ErrorKind::InvalidField, Some(field::OCF_FLAG)));
        // A buffer shorter than the frame.
        let e = encode_oid(
            &mc,
            &oid_fields(5, 0, 0),
            &[1, 2, 3],
            ocf,
            &mut oid,
            &mut out[..31],
        )
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::BufferTooSmall);
        assert_eq!(out, [0xEE; 32]);
        assert_eq!(oid, before);
    }

    #[test]
    fn encode_oid_on_a_channel_without_an_ocf() {
        // req: TM-012, TM-010, API-021
        let pc = TmPhysicalChannelConfig::new(32, true).unwrap();
        let mc = TmMasterChannelConfig::new(pc, SpacecraftId::new(0x0AB).unwrap(), None, false)
            .with_vc(TmVirtualChannelConfig::new(
                vcid(5),
                DataFieldContent::Packets,
            ))
            .unwrap();
        let mut oid = OidGenerator::new();
        let mut out = [0xEE_u8; 32];
        let n = encode_oid(&mc, &oid_fields(5, 1, 2), &[], None, &mut oid, &mut out).unwrap();
        assert_eq!(n, 32);
        assert_eq!(syndrome(&out).get(), 0);
        let frame = TmFrame::decode_with(&out, mc.pc(), &mc).unwrap();
        assert_eq!(frame.ocf(), None);
        assert_eq!(frame.data_field().len(), 32 - 6 - 2);
        let ocf = Some(Ocf::decode([0x01, 0, 0, 0]));
        let e = encode_oid(&mc, &oid_fields(5, 1, 2), &[], ocf, &mut oid, &mut out).unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (ErrorKind::InvalidField, Some(field::OCF_FLAG))
        );
    }
}
