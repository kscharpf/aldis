//! The C ABI decoders agree with the Rust decoders on the same octets (M2 plan WP-7, D16):
//! `ccsds_spp_decode`, `ccsds_spp_peek_length`, `ccsds_epp_decode`, `ccsds_epp_peek_length`,
//! `ccsds_time_decode`, `ccsds_time_pfield_parse`, and `ccsds_time_ascii_parse`, in both modes.
//! A success carries the same fields, offsets, lengths, and anomaly flags; a failure the same
//! status and the same detail: kind, field code, and values (CABI-012, CABI-020, CABI-021,
//! GEN-020). A decoded time code re-encodes through the C ABI to the octets the Rust encoder
//! writes. The C ABI of `ccsds-core` agrees with it too: `ccsds_crc16`, `ccsds_ocf_classify`,
//! `ccsds_ocf_check`, and the OID generator in both forms; and so does that of `ccsds-tm`:
//! `ccsds_tm_decode`, `ccsds_tm_decode_unchecked`, `ccsds_tm_peek_length`,
//! `ccsds_tm_header_decode`, `ccsds_tm_decode_with`, and `ccsds_tm_validate`; and so does that
//! of `ccsds-tc` and the CLCW (`tc_ffi`), and that of `ccsds-uslp`: `ccsds_uslp_vc_table_check`,
//! `ccsds_uslp_decode`, `ccsds_uslp_peek_length`, and `ccsds_uslp_stream_next`.
//!
//! AOS (M2 WP-4 module 8): every input also runs through the C ABI of `ccsds-aos`, which agrees
//! with it: `ccsds_aos_fhec_encode`, `ccsds_aos_fhec_decode`, `ccsds_aos_mpdu_decode`,
//! `ccsds_aos_bpdu_decode`, `ccsds_aos_peek_length`, `ccsds_aos_header_decode`, and
//! `ccsds_aos_decode`, on a physical channel the selector configures.
#![no_main]

// req: CABI-012, CABI-020, CABI-021, CABI-022, GEN-020, API-010, VER-022, CMN-001, CMN-010, CMN-022, TM-001, API-070
// req: TC-001, TC-020, TC-021, TC-030
// req: AOS-010, AOS-013, AOS-014, AOS-017
// req: USLP-001, USLP-014, USLP-015

use core::ptr::null_mut;

use ccsds_aos::{
    AosAnomaly, AosEdition, AosFrame, AosPhysicalChannelConfig, AosPrimaryHeader,
    AosVirtualChannelConfig, BitstreamPointer, Bpdu, DataUnit, Mpdu, VcTable,
};
use ccsds_core::crc::crc16;
use ccsds_core::ids::VcId;
use ccsds_core::ocf::{FsrReport, OCF_LEN, Ocf, ProjectSpecificReport, Type1Report};
use ccsds_core::oid::OidGenerator;
use ccsds_core::security::SecurityLayout;
use ccsds_core::{AnomalySet, Check, DecodeMode, Error, Lenient};
use ccsds_epp::{EncapsulationPacket, EpiExtension, UserDefined};
use ccsds_ffi::aos::{
    CCSDS_AOS_CONTENT_BPDU, CCSDS_AOS_CONTENT_IDLE_DATA, CCSDS_AOS_CONTENT_MPDU,
    CCSDS_AOS_CONTENT_VCA_SDU, CCSDS_AOS_EDITION_ISSUE4, CCSDS_AOS_EDITION_ISSUE5,
    CCSDS_AOS_POINTER_ALL_VALID, CCSDS_AOS_POINTER_NO_PACKET_START, CCSDS_AOS_POINTER_NONE,
    CCSDS_AOS_POINTER_ONLY_IDLE, CCSDS_AOS_POINTER_ONLY_IDLE_DATA, CCSDS_AOS_POINTER_STARTS_AT,
    CCSDS_AOS_POINTER_VALID_BITS, CCSDS_AOS_TABLE_WORDS, ccsds_aos_bpdu_decode, ccsds_aos_config_t,
    ccsds_aos_corrected_header_t, ccsds_aos_decode, ccsds_aos_fhec_decode, ccsds_aos_fhec_encode,
    ccsds_aos_frame_t, ccsds_aos_header_decode, ccsds_aos_header_t, ccsds_aos_mc_config_t,
    ccsds_aos_mpdu_decode, ccsds_aos_pdu_t, ccsds_aos_peek_length, ccsds_aos_table_deinit,
    ccsds_aos_table_init, ccsds_aos_table_t, ccsds_aos_validate, ccsds_aos_vc_config_t,
};
use ccsds_ffi::crc::ccsds_crc16;
use ccsds_ffi::epp::{ccsds_epp_decode, ccsds_epp_packet_t, ccsds_epp_peek_length};
use ccsds_ffi::error::CCSDS_ERR_INVALID_FIELD;
use ccsds_ffi::ocf::{
    CCSDS_OCF_CLCW, CCSDS_OCF_PROJECT_SPECIFIC, CCSDS_OCF_SDLS_FSR, ccsds_ocf_check,
    ccsds_ocf_classify,
};
use ccsds_ffi::oid::{
    CCSDS_OID_FIBONACCI, CCSDS_OID_GALOIS, CCSDS_OID_GENERATOR_WORDS, ccsds_oid_generator_deinit,
    ccsds_oid_generator_fill, ccsds_oid_generator_init, ccsds_oid_generator_t,
};
use ccsds_ffi::spp::{ccsds_spp_decode, ccsds_spp_packet_t, ccsds_spp_peek_length};
use ccsds_ffi::time::{
    ccsds_time_ascii_options_t, ccsds_time_ascii_parse, ccsds_time_ascii_t, ccsds_time_decode,
    ccsds_time_decoded_t, ccsds_time_encode, ccsds_time_pfield_parse, ccsds_time_pfield_t,
};
use ccsds_ffi::tm::{
    CCSDS_TM_CONTENT_PACKETS, CCSDS_TM_POINTER_NO_PACKET_START, CCSDS_TM_POINTER_NONE,
    CCSDS_TM_POINTER_ONLY_IDLE_DATA, CCSDS_TM_POINTER_STARTS_AT, CCSDS_TM_TABLE_WORDS,
    ccsds_tm_config_t, ccsds_tm_decode, ccsds_tm_decode_unchecked, ccsds_tm_decode_with,
    ccsds_tm_frame_t, ccsds_tm_header_decode, ccsds_tm_header_t, ccsds_tm_mc_config_t,
    ccsds_tm_peek_length, ccsds_tm_table_deinit, ccsds_tm_table_init, ccsds_tm_table_t,
    ccsds_tm_validate, ccsds_tm_vc_config_t,
};
use ccsds_ffi::{CCSDS_MODE_LENIENT, CCSDS_MODE_STRICT, CCSDS_OK, ccsds_error_detail_t};
use ccsds_spp::SpacePacket;
use ccsds_time::{AsciiOptions, AsciiTime, PField, decode_with_pfield, decode_with_pfield_lenient};
use ccsds_tm::{
    DataFieldContent, DataFieldStatus, FshLen, NoSdls, PacketPointer, TmAnomaly, TmFrame,
    TmMasterChannelConfig, TmPhysicalChannelConfig, TmPrimaryHeader, TmVirtualChannelConfig,
    UncheckedTmFrame,
};
// ---- USLP (M2 WP-5 module 9)
use ccsds_ffi::uslp::{
    CCSDS_USLP_FRAME_FIXED, CCSDS_USLP_FRAME_VARIABLE, CCSDS_USLP_KIND_EXPEDITED,
    CCSDS_USLP_KIND_PROTOCOL_CONTROL, CCSDS_USLP_KIND_SEQUENCE_CONTROLLED, CCSDS_USLP_OCF_ABSENT,
    CCSDS_USLP_OCF_ALLOWED, CCSDS_USLP_OCF_REQUIRED, CCSDS_USLP_SECURITY_PER_MAP,
    CCSDS_USLP_SECURITY_VC, CCSDS_USLP_STREAM_ACCEPTED, CCSDS_USLP_STREAM_DISCARDED,
    CCSDS_USLP_STREAM_END, CCSDS_USLP_TABLE_WORDS, ccsds_uslp_config_t, ccsds_uslp_decode,
    ccsds_uslp_frame_t, ccsds_uslp_map_config_t, ccsds_uslp_peek_length, ccsds_uslp_stream_item_t,
    ccsds_uslp_stream_next, ccsds_uslp_table_deinit, ccsds_uslp_table_init, ccsds_uslp_table_t,
    ccsds_uslp_vc_config_t,
};
use ccsds_uslp::{
    FrameKind, FrameStream as UslpFrameStream, IntakeItem as UslpIntakeItem,
    LenientFrameStream as UslpLenientFrameStream, MapConfig, OcfUse, PhysicalChannelConfig,
    SecurityScope, TransferFrameType, TruncatedFrameLen, Upid, UslpAnomaly, UslpFrame, UslpMapId,
    UslpSpacecraftId, UslpVcId, VcConfig, VcParams, VcTable as UslpVcTable, VcfCountLen,
};
// ---- end USLP
use libfuzzer_sys::fuzz_target;

/// The status and detail a C call returns for a Rust result.
fn expect<T>(rust: &Result<T, Error>, status: u32, detail: &ccsds_error_detail_t) {
    match rust {
        Ok(_) => assert_eq!(status, CCSDS_OK),
        Err(e) => {
            assert_eq!(status, u32::from(e.kind().code()));
            assert_eq!(*detail, ccsds_error_detail_t::from(*e));
        }
    }
}

#[expect(unsafe_code, reason = "calls the C ABI with valid pointers")]
fn spp(data: &[u8], mode: DecodeMode, c_mode: u32) {
    let rust = mode.dispatch(
        || SpacePacket::decode(data),
        || SpacePacket::decode_lenient(data),
    );
    let mut view = ccsds_spp_packet_t::default();
    let mut detail = ccsds_error_detail_t::default();
    // SAFETY: `data`, `view`, and `detail` are live.
    let status = unsafe {
        ccsds_spp_decode(
            data.as_ptr(),
            data.len(),
            c_mode,
            &raw mut view,
            &raw mut detail,
        )
    };
    expect(&rust, status, &detail);
    if let Ok((p, anomalies)) = rust {
        assert_eq!(
            (
                view.fields.apid,
                view.fields.sequence_count,
                view.fields.sequence_flags
            ),
            (
                p.apid().get(),
                p.sequence_count().get(),
                p.sequence_flags().bits()
            )
        );
        assert_eq!(
            (view.secondary_header_flag, view.idle, view.anomalies),
            (p.has_secondary_header(), p.is_idle(), anomalies.bits())
        );
        assert_eq!(&data[view.data.offset..][..view.data.len], p.data_field());
        assert_eq!(view.packet_len, p.len());
    }
    let rust = SpacePacket::peek_length(data);
    let mut len = 0;
    // SAFETY: as above.
    let status =
        unsafe { ccsds_spp_peek_length(data.as_ptr(), data.len(), &raw mut len, &raw mut detail) };
    expect(&rust, status, &detail);
    if let Ok(n) = rust {
        assert_eq!(len, n);
    }
}

#[expect(unsafe_code, reason = "calls the C ABI with valid pointers")]
fn epp(data: &[u8], mode: DecodeMode, c_mode: u32) {
    let rust = mode.dispatch(
        || EncapsulationPacket::decode(data),
        || EncapsulationPacket::decode_lenient(data),
    );
    let mut view = ccsds_epp_packet_t::default();
    let mut detail = ccsds_error_detail_t::default();
    // SAFETY: `data`, `view`, and `detail` are live.
    let status = unsafe {
        ccsds_epp_decode(
            data.as_ptr(),
            data.len(),
            c_mode,
            &raw mut view,
            &raw mut detail,
        )
    };
    expect(&rust, status, &detail);
    if let Ok((p, anomalies)) = rust {
        assert_eq!(view.epi, p.epi().get());
        assert_eq!(usize::from(view.header_len), p.header_len().octets());
        assert_eq!(view.has_extension, p.extension().is_some());
        assert_eq!(
            view.epi_extension,
            p.extension().map_or(0, EpiExtension::get)
        );
        assert_eq!(
            view.user_defined,
            p.user_defined().map_or(0, UserDefined::get)
        );
        assert_eq!(view.ccsds_defined, p.ccsds_defined().unwrap_or(0));
        assert_eq!(
            (view.packet_len, view.anomalies),
            (p.header().packet_len(), anomalies.bits())
        );
        assert_eq!(&data[view.data.offset..][..view.data.len], p.data());
    }
    let rust = EncapsulationPacket::peek_length(data);
    let mut len = 0;
    // SAFETY: as above.
    let status =
        unsafe { ccsds_epp_peek_length(data.as_ptr(), data.len(), &raw mut len, &raw mut detail) };
    expect(&rust, status, &detail);
    if let Ok(n) = rust {
        assert_eq!(len, n);
    }
}

#[expect(unsafe_code, reason = "calls the C ABI with valid pointers")]
fn time(data: &[u8], mode: DecodeMode, c_mode: u32) {
    let rust = mode.dispatch(
        || decode_with_pfield(data),
        || decode_with_pfield_lenient(data),
    );
    let mut d = ccsds_time_decoded_t::default();
    let mut detail = ccsds_error_detail_t::default();
    // SAFETY: `data`, `d`, and `detail` are live.
    let status = unsafe {
        ccsds_time_decode(
            data.as_ptr(),
            data.len(),
            c_mode,
            &raw mut d,
            &raw mut detail,
        )
    };
    expect(&rust, status, &detail);
    if let Ok((r, anomalies)) = rust {
        assert_eq!((d.len, d.anomalies), (r.len(), anomalies.bits()));
        assert_eq!(
            &d.pfield[..usize::from(d.pfield_len)],
            &data[..r.pfield().map_or(0, |p| p.len())]
        );
        if r.code().format().is_some() {
            // The C format and value encode to what the Rust code encodes.
            let mut rust_out = [0_u8; 32];
            let n = r.code().encode(true, &mut rust_out).unwrap();
            let mut c_out = [0_u8; 32];
            let mut m = 0;
            // SAFETY: every pointer is to a live local.
            let status = unsafe {
                ccsds_time_encode(
                    &raw const d.format,
                    &raw const d.value,
                    1,
                    c_out.as_mut_ptr(),
                    c_out.len(),
                    &raw mut m,
                    &raw mut detail,
                )
            };
            assert_eq!(status, CCSDS_OK);
            assert_eq!(&c_out[..m], &rust_out[..n]);
        }
    }
    let rust = PField::parse(data);
    let mut p = ccsds_time_pfield_t::default();
    // SAFETY: as above.
    let status =
        unsafe { ccsds_time_pfield_parse(data.as_ptr(), data.len(), &raw mut p, &raw mut detail) };
    expect(&rust, status, &detail);
    if let Ok(r) = rust {
        assert_eq!(usize::from(p.len), r.len());
        assert_eq!(
            (p.time_code_id, p.reserved),
            (r.id().bits(), r.id().is_reserved())
        );
    }
    let rust = AsciiTime::parse(data, &AsciiOptions::DEFAULT);
    let options = ccsds_time_ascii_options_t {
        max_fraction_digits: 12,
    };
    let mut a = ccsds_time_ascii_t::default();
    // SAFETY: as above.
    let status = unsafe {
        ccsds_time_ascii_parse(
            data.as_ptr(),
            data.len(),
            &raw const options,
            &raw mut a,
            &raw mut detail,
        )
    };
    expect(&rust, status, &detail);
    if let Ok(t) = rust {
        assert_eq!(
            (a.year, a.hour, a.minute, a.second),
            (
                t.date.year().get(),
                t.hour.get(),
                t.minute.get(),
                t.second.get()
            )
        );
        assert_eq!(
            (a.fraction, a.fraction_digits, a.utc == 1),
            (t.fraction.value(), t.fraction.digits(), t.utc)
        );
    }
}

/// The C ABI of `ccsds-core` (M2 plan D14): `ccsds_crc16` agrees with `crc16`;
/// `ccsds_ocf_classify` with `Ocf::decode` on four octets and rejects any other length;
/// `ccsds_ocf_check` with the checked report constructors, with the same detail; and a fill of
/// the input's length from each OID form with `OidGenerator::fill` (CMN-001, CMN-010, CMN-020,
/// CMN-022, CMN-023).
#[expect(unsafe_code, reason = "calls the C ABI with valid pointers")]
fn core(data: &[u8]) {
    let mut crc = 0_u16;
    // SAFETY: `data` and `crc` are live; NULL detail is allowed.
    let status = unsafe { ccsds_crc16(data.as_ptr(), data.len(), &raw mut crc, null_mut()) };
    assert_eq!((status, crc), (CCSDS_OK, crc16(data).get()));

    let octets = <[u8; OCF_LEN]>::try_from(data).ok();
    let mut report = u32::MAX;
    let mut detail = ccsds_error_detail_t::default();
    // SAFETY: as above.
    let status =
        unsafe { ccsds_ocf_classify(data.as_ptr(), data.len(), &raw mut report, &raw mut detail) };
    match octets.map(Ocf::decode) {
        Some(ocf) => {
            assert_eq!(status, CCSDS_OK);
            let expected = match ocf {
                Ocf::Clcw(_) => CCSDS_OCF_CLCW,
                Ocf::ProjectSpecific(_) => CCSDS_OCF_PROJECT_SPECIFIC,
                Ocf::SdlsFsr(_) => CCSDS_OCF_SDLS_FSR,
            };
            assert_eq!(report, expected);
        }
        None => assert_eq!(
            (status, report, detail.field),
            (CCSDS_ERR_INVALID_FIELD, u32::MAX, 0)
        ),
    }
    for c_report in [
        CCSDS_OCF_CLCW,
        CCSDS_OCF_PROJECT_SPECIFIC,
        CCSDS_OCF_SDLS_FSR,
    ] {
        let mut detail = ccsds_error_detail_t::default();
        // SAFETY: as above.
        let status =
            unsafe { ccsds_ocf_check(data.as_ptr(), data.len(), c_report, &raw mut detail) };
        match octets {
            Some(o) => {
                let rust = match c_report {
                    CCSDS_OCF_CLCW => Type1Report::try_from(o).map(drop),
                    CCSDS_OCF_PROJECT_SPECIFIC => ProjectSpecificReport::try_from(o).map(drop),
                    _ => FsrReport::try_from(o).map(drop),
                };
                expect(&rust, status, &detail);
            }
            None => assert_eq!((status, detail.field), (CCSDS_ERR_INVALID_FIELD, 0)),
        }
    }

    let mut rust = vec![0_u8; data.len()];
    OidGenerator::new().fill(rust.as_mut_slice());
    for form in [CCSDS_OID_FIBONACCI, CCSDS_OID_GALOIS] {
        let mut storage = ccsds_oid_generator_t {
            words: [0; CCSDS_OID_GENERATOR_WORDS],
        };
        let h = &raw mut storage;
        let mut out = vec![0_u8; data.len()];
        // SAFETY: `h` points to the live storage; `out` is live.
        unsafe {
            let status = ccsds_oid_generator_init(h, form, null_mut());
            assert_eq!(status, CCSDS_OK);
            let status = ccsds_oid_generator_fill(h, out.as_mut_ptr(), out.len(), null_mut());
            assert_eq!(status, CCSDS_OK);
            ccsds_oid_generator_deinit(h);
        }
        assert_eq!(out, rust);
    }
}

/// The C view of a TM frame agrees with the Rust view: header, pointer, Secondary Header
/// length, FECF, anomalies, and every field's offset and length (CABI-012).
fn tm_same(
    view: &ccsds_tm_frame_t,
    frame: &UncheckedTmFrame<'_>,
    anomalies: AnomalySet<TmAnomaly>,
) {
    let rust = frame.header();
    let c_header = &view.header;
    assert_eq!(
        (
            c_header.scid,
            c_header.vcid,
            c_header.ocf_flag,
            c_header.mc_frame_count,
            c_header.vc_frame_count
        ),
        (
            rust.scid.get(),
            rust.vcid.get(),
            rust.ocf_flag,
            rust.mc_frame_count.get(),
            rust.vc_frame_count.get()
        )
    );
    assert_eq!(
        (
            c_header.fsh_flag,
            c_header.sync_flag,
            c_header.packet_order_flag
        ),
        (rust.fsh_flag, rust.sync_flag, rust.packet_order_flag)
    );
    assert_eq!(
        (c_header.segment_length_id, c_header.first_header_pointer),
        (
            rust.segment_length_id.get(),
            rust.first_header_pointer.get()
        )
    );
    let pointer = match frame.data_field_status() {
        DataFieldStatus::Packets(PacketPointer::StartsAt(n)) => {
            (CCSDS_TM_POINTER_STARTS_AT, n.get())
        }
        DataFieldStatus::Packets(PacketPointer::NoPacketStart) => {
            (CCSDS_TM_POINTER_NO_PACKET_START, 0)
        }
        DataFieldStatus::Packets(PacketPointer::OnlyIdleData) => {
            (CCSDS_TM_POINTER_ONLY_IDLE_DATA, 0)
        }
        DataFieldStatus::VcaSdu { .. } => (CCSDS_TM_POINTER_NONE, 0),
    };
    assert_eq!((view.pointer, view.packet_offset), pointer);
    assert_eq!(view.fsh_len, frame.fsh_len().map_or(0, FshLen::get));
    assert_eq!(view.has_fecf.then_some(view.fecf), frame.fecf());
    assert_eq!(view.anomalies, anomalies.bits());
    let c_layout = &view.layout;
    let ranges = frame.layout();
    let span = |at: usize, len: usize| at..at + len;
    assert_eq!(c_layout.frame_len, frame.len());
    let fsh = ranges.secondary();
    assert_eq!(
        span(c_layout.fsh_data.offset, c_layout.fsh_data.len),
        (fsh.start + 1).min(fsh.end)..fsh.end
    );
    assert_eq!(
        span(
            c_layout.security_header.offset,
            c_layout.security_header.len
        ),
        ranges.security_header()
    );
    assert_eq!(span(c_layout.data.offset, c_layout.data.len), ranges.data());
    assert_eq!(
        span(
            c_layout.security_trailer.offset,
            c_layout.security_trailer.len
        ),
        ranges.security_trailer()
    );
    assert_eq!(span(c_layout.ocf.offset, c_layout.ocf.len), ranges.ocf());
    assert_eq!(span(c_layout.fecf.offset, c_layout.fecf.len), ranges.fecf());
}

/// The C ABI of `ccsds-tm` agrees with `ccsds-tm` on a frame of the input's length (M2 plan
/// D14): `ccsds_tm_decode` and `ccsds_tm_decode_unchecked` without SDLS, `ccsds_tm_peek_length`,
/// and `ccsds_tm_header_decode`; and, on a master channel of the frame's SCID whose eight VCs
/// carry packets with SDLS layouts of 0 to 2 header and 0 or 1 trailer octets,
/// `ccsds_tm_decode_with` and `ccsds_tm_validate` (TM-001…TM-008, TM-011, API-070).
#[expect(unsafe_code, reason = "calls the C ABI with valid pointers")]
#[expect(clippy::too_many_lines, reason = "one comparison per C function")]
fn tm(data: &[u8], fecf: bool, mode: DecodeMode, c_mode: u32) {
    let pc = ccsds_tm_config_t {
        fecf: u8::from(fecf),
        frame_len: data.len(),
    };
    let rust_pc = TmPhysicalChannelConfig::new(data.len(), fecf);
    let mut view = ccsds_tm_frame_t::default();
    let mut detail = ccsds_error_detail_t::default();
    let rust = rust_pc.and_then(|p| {
        mode.dispatch(
            || TmFrame::decode(data, &p).map(UncheckedTmFrame::from),
            || TmFrame::decode_lenient(data, &p).map(|l| l.map(UncheckedTmFrame::from)),
        )
    });
    // SAFETY: `data`, `pc`, `view`, and `detail` are live.
    let status = unsafe {
        ccsds_tm_decode(
            data.as_ptr(),
            data.len(),
            &raw const pc,
            c_mode,
            &raw mut view,
            &raw mut detail,
        )
    };
    expect(&rust, status, &detail);
    if let Ok((f, a)) = &rust {
        tm_same(&view, f, *a);
    }
    let rust = rust_pc.and_then(|p| {
        mode.dispatch(
            || TmFrame::decode_unchecked(data, &p, &NoSdls),
            || TmFrame::decode_unchecked_lenient(data, &p, &NoSdls),
        )
    });
    // SAFETY: as above.
    let status = unsafe {
        ccsds_tm_decode_unchecked(
            data.as_ptr(),
            data.len(),
            &raw const pc,
            c_mode,
            &raw mut view,
            &raw mut detail,
        )
    };
    expect(&rust, status, &detail);
    if let Ok((f, a)) = &rust {
        tm_same(&view, f, *a);
    }
    let rust = rust_pc.and_then(|p| TmFrame::peek_length(data, &p));
    let mut len = 0;
    // SAFETY: as above.
    let status = unsafe {
        ccsds_tm_peek_length(
            data.as_ptr(),
            data.len(),
            &raw const pc,
            &raw mut len,
            &raw mut detail,
        )
    };
    expect(&rust, status, &detail);
    if let Ok(n) = rust {
        assert_eq!(len, n);
    }
    let rust = TmPrimaryHeader::decode(data);
    let mut header = ccsds_tm_header_t::default();
    // SAFETY: as above.
    let status = unsafe {
        ccsds_tm_header_decode(data.as_ptr(), data.len(), &raw mut header, &raw mut detail)
    };
    expect(&rust, status, &detail);
    let Ok(h) = rust else {
        return;
    };
    assert_eq!((header.scid, header.vcid), (h.scid.get(), h.vcid.get()));
    // A master channel of the frame's SCID; VC n has a Security Header of n % 3 octets and a
    // Trailer of n % 2.
    let mc = ccsds_tm_mc_config_t {
        scid: h.scid.get(),
        fsh_len: 0,
        ocf: 0,
        pc,
    };
    let vcs: [ccsds_tm_vc_config_t; 8] = core::array::from_fn(|n| ccsds_tm_vc_config_t {
        vcid: u8::try_from(n).unwrap(),
        content: CCSDS_TM_CONTENT_PACKETS,
        fsh_len: 0,
        ocf: 0,
        security_header_len: u8::try_from(n % 3).unwrap(),
        security_trailer_len: u16::try_from(n % 2).unwrap(),
    });
    let rust_master = rust_pc.and_then(|p| {
        let mut m = TmMasterChannelConfig::new(p, h.scid, None, false);
        for n in 0..8_u8 {
            let security = SecurityLayout::new(usize::from(n % 3), usize::from(n % 2))?;
            let vc = TmVirtualChannelConfig::new(VcId::new(n).unwrap(), DataFieldContent::Packets)
                .with_security(security);
            m = m.with_vc(vc)?;
        }
        Ok(m)
    });
    let mut c_table = ccsds_tm_table_t {
        words: [0; CCSDS_TM_TABLE_WORDS],
    };
    // SAFETY: as above; `vcs` holds 8 structs.
    let status = unsafe {
        ccsds_tm_table_init(
            &raw mut c_table,
            &raw const mc,
            vcs.as_ptr(),
            vcs.len(),
            &raw mut detail,
        )
    };
    expect(&rust_master, status, &detail);
    let Ok(m) = rust_master else {
        return;
    };
    let rust = mode.dispatch(
        || TmFrame::decode_with(data, m.pc(), &m).map(UncheckedTmFrame::from),
        || TmFrame::decode_with_lenient(data, m.pc(), &m).map(|l| l.map(UncheckedTmFrame::from)),
    );
    // SAFETY: `c_table` was initialized by `ccsds_tm_table_init`.
    let status = unsafe {
        ccsds_tm_decode_with(
            data.as_ptr(),
            data.len(),
            &raw const c_table,
            c_mode,
            &raw mut view,
            &raw mut detail,
        )
    };
    expect(&rust, status, &detail);
    if let Ok((f, a)) = &rust {
        tm_same(&view, f, *a);
    }
    let rust = mode
        .dispatch(
            || TmFrame::decode_with(data, m.pc(), &m),
            || TmFrame::decode_with_lenient(data, m.pc(), &m),
        )
        .and_then(|(frame, _)| frame.check(&m).map(drop).map_err(Error::from));
    let mut found = 0_u32;
    // SAFETY: as above.
    let status = unsafe {
        ccsds_tm_validate(
            data.as_ptr(),
            data.len(),
            &raw const c_table,
            c_mode,
            &raw mut found,
            &raw mut detail,
        )
    };
    expect(&rust, status, &detail);
    // SAFETY: `c_table` was initialized by `ccsds_tm_table_init`.
    unsafe { ccsds_tm_table_deinit(&raw mut c_table) };
}

// ---------------------------------------------------------------- TC (M2 WP-3 module 8)

/// The C ABI of `ccsds-tc` agrees with `ccsds-tc` on the input (M2 plan D14):
/// `ccsds_tc_peek_length` and `ccsds_tc_header_decode`; on a master channel of the frame's SCID
/// with eight VCs, the odd ones with Segment Headers and four MAPs each, the even ones with
/// SDLS layouts of `n % 5` header and `n % 3` trailer octets, `ccsds_tc_mc_config_check`,
/// `ccsds_tc_decode`, and `ccsds_tc_stream_next` over the input; `ccsds_tc_control_decode`;
/// and `ccsds_clcw_decode` on the first four octets (TC-001…TC-006, TC-020…TC-022, TC-030, API-070).
mod tc_ffi {
    use core::ptr::null_mut;

    use ccsds_core::security::SecurityLayout;
    use ccsds_core::{AnomalySet, DecodeMode, Error, Lenient};
    use ccsds_ffi::tc::{
        CCSDS_TC_CONTROL_NONE, CCSDS_TC_CONTROL_SET_VR, CCSDS_TC_CONTROL_UNLOCK, CCSDS_TC_FRAME_AD,
        CCSDS_TC_FRAME_BC, CCSDS_TC_FRAME_BD, CCSDS_TC_STREAM_ACCEPTED, CCSDS_TC_STREAM_DISCARDED,
        CCSDS_TC_STREAM_END, CCSDS_TC_TABLE_WORDS, ccsds_clcw_decode, ccsds_clcw_t,
        ccsds_tc_config_t, ccsds_tc_control_decode, ccsds_tc_control_t, ccsds_tc_decode,
        ccsds_tc_frame_t, ccsds_tc_header_decode, ccsds_tc_header_t, ccsds_tc_map_config_t,
        ccsds_tc_mc_config_t, ccsds_tc_peek_length, ccsds_tc_stream_item_t, ccsds_tc_stream_next,
        ccsds_tc_table_deinit, ccsds_tc_table_init, ccsds_tc_table_t, ccsds_tc_vc_config_t,
    };
    use ccsds_ffi::{CCSDS_OK, ccsds_error_detail_t};
    use ccsds_tc::{
        Clcw, ControlCommand, FrameStream, FrameType, IntakeItem, LenientFrameStream, MapConfig,
        PhysicalChannelConfig, SegmentHeaderUse, TcAnomaly, TcFrame, TcFrameHeader, TcMapId,
        TcSpacecraftId, TcVcId, VcConfig, VcTable,
    };

    use super::{expect, fill_bound};

    /// The master channel of `scid` as C structs: VC `n` of 0 to 7, VC 0 with frames of at most
    /// 32 octets; MAPs 0 to 3 on each odd VC, MAP `m` with SDLS `m % 3` / `(m + 1) % 2`.
    fn c_channels(
        scid: u16,
        fecf: bool,
    ) -> (
        ccsds_tc_mc_config_t,
        Vec<ccsds_tc_vc_config_t>,
        Vec<ccsds_tc_map_config_t>,
    ) {
        let mc = ccsds_tc_mc_config_t {
            scid,
            pc: ccsds_tc_config_t {
                fecf: u8::from(fecf),
                max_frame_len: 1024,
            },
        };
        let vcs = (0..8_u8)
            .map(|n| ccsds_tc_vc_config_t {
                vcid: n,
                segment_header: n % 2,
                security_header_len: if n % 2 == 0 { n % 5 } else { 0 },
                security_trailer_len: if n % 2 == 0 { u16::from(n % 3) } else { 0 },
                max_frame_len: if n == 0 { 32 } else { 1024 },
            })
            .collect();
        let maps = (0..8_u8)
            .filter(|n| n % 2 == 1)
            .flat_map(|vcid| {
                (0..4_u8).map(move |m| ccsds_tc_map_config_t {
                    vcid,
                    map_id: m,
                    security_header_len: m % 3,
                    security_trailer_len: u16::from((m + 1) % 2),
                })
            })
            .collect();
        (mc, vcs, maps)
    }

    /// The same master channel in Rust.
    fn rust_channels(scid: u16, fecf: bool) -> Result<VcTable<64, 64>, Error> {
        let pc = PhysicalChannelConfig::new(1024, fecf)?;
        let s = TcSpacecraftId::try_from(scid)?;
        let mut vcs = Vec::new();
        for n in 0..8_u8 {
            let use_ = if n % 2 == 1 {
                SegmentHeaderUse::Present
            } else {
                SegmentHeaderUse::Absent(SecurityLayout::new(
                    usize::from(n % 5),
                    usize::from(n % 3),
                )?)
            };
            let max = if n == 0 { 32 } else { 1024 };
            vcs.push(VcConfig::new(s, TcVcId::try_from(n)?, max, use_)?);
        }
        let mut maps = Vec::new();
        for vcid in (0..8_u8).filter(|n| n % 2 == 1) {
            for m in 0..4_u8 {
                let security = SecurityLayout::new(usize::from(m % 3), usize::from((m + 1) % 2))?;
                maps.push(MapConfig::new(
                    s,
                    TcVcId::try_from(vcid)?,
                    TcMapId::try_from(m)?,
                    security,
                ));
            }
        }
        VcTable::new(pc, &vcs, &maps)
    }

    fn same_header(c: &ccsds_tc_header_t, h: &TcFrameHeader) {
        let frame_type = match h.frame_type() {
            FrameType::Ad => CCSDS_TC_FRAME_AD,
            FrameType::Bd => CCSDS_TC_FRAME_BD,
            FrameType::Bc => CCSDS_TC_FRAME_BC,
        };
        assert_eq!(
            (c.frame_type, c.scid, c.vcid, c.sequence_number, c.frame_len),
            (
                frame_type,
                h.spacecraft_id().get(),
                h.vc_id().get(),
                h.sequence_number().get(),
                h.frame_len()
            )
        );
    }

    /// The offset of `part` in `whole`, which holds it.
    fn at(whole: &[u8], part: &[u8]) -> usize {
        part.as_ptr() as usize - whole.as_ptr() as usize
    }

    /// The C view agrees with the Rust view: header, Segment Header, Control Command, FECF,
    /// anomalies, and every field's offset and length (CABI-012).
    fn same(
        view: &ccsds_tc_frame_t,
        data: &[u8],
        f: &TcFrame<'_>,
        anomalies: AnomalySet<TcAnomaly>,
    ) {
        same_header(&view.header, &f.header());
        let sh = f.segment_header();
        assert_eq!(view.has_segment_header, sh.is_some());
        assert_eq!(
            (view.sequence_flags, view.map_id),
            sh.map_or((0, 0), |s| (s.sequence_flags.bits(), s.map_id.get()))
        );
        let control = match f.control_command() {
            None => (CCSDS_TC_CONTROL_NONE, 0),
            Some(ControlCommand::Unlock) => (CCSDS_TC_CONTROL_UNLOCK, 0),
            Some(ControlCommand::SetVr(vr)) => (CCSDS_TC_CONTROL_SET_VR, vr.get()),
        };
        assert_eq!((view.control.command, view.control.set_vr_value), control);
        assert_eq!(view.has_fecf.then_some(view.fecf), f.fecf());
        assert_eq!(view.anomalies, anomalies.bits());
        let l = &view.layout;
        assert_eq!(l.frame_len, f.len());
        assert_eq!(l.segment_header.len, usize::from(sh.is_some()));
        assert_eq!(
            (l.security_header.offset, l.security_header.len),
            (at(data, f.security_header()), f.security_header().len())
        );
        assert_eq!(
            (l.data.offset, l.data.len),
            (at(data, f.data_field()), f.data_field().len())
        );
        assert_eq!(
            (l.security_trailer.offset, l.security_trailer.len),
            (at(data, f.security_trailer()), f.security_trailer().len())
        );
        assert_eq!(l.fecf.offset + l.fecf.len, f.len());
    }

    #[expect(unsafe_code, reason = "calls the C ABI with valid pointers")]
    #[expect(clippy::too_many_lines, reason = "one comparison per C function")]
    pub(super) fn run(data: &[u8], fecf: bool, mode: DecodeMode, c_mode: u32) {
        let mut detail = ccsds_error_detail_t::default();
        let rust = TcFrame::peek_length(data);
        let mut len = 0;
        // SAFETY: `data`, `len`, and `detail` are live.
        let status = unsafe {
            ccsds_tc_peek_length(data.as_ptr(), data.len(), &raw mut len, &raw mut detail)
        };
        expect(&rust, status, &detail);
        if let Ok(n) = rust {
            assert_eq!(len, n);
        }
        let rust = TcFrame::peek_header(data);
        let mut header = ccsds_tc_header_t::default();
        // SAFETY: as above.
        let status = unsafe {
            ccsds_tc_header_decode(data.as_ptr(), data.len(), &raw mut header, &raw mut detail)
        };
        expect(&rust, status, &detail);
        if let Ok(h) = &rust {
            same_header(&header, h);
        }
        // A master channel of the frame's SCID, so that the checks after (b) run.
        let scid = rust.map_or(0x155, |h| h.spacecraft_id().get());
        let (mc, vcs, maps) = c_channels(scid, fecf);
        let table = rust_channels(scid, fecf);
        let mut c_table = ccsds_tc_table_t {
            words: [0; CCSDS_TC_TABLE_WORDS],
        };
        // SAFETY: every pointer is to a live local or vector, with its length.
        let status = unsafe {
            ccsds_tc_table_init(
                &raw mut c_table,
                &raw const mc,
                vcs.as_ptr(),
                vcs.len(),
                maps.as_ptr(),
                maps.len(),
                &raw mut detail,
            )
        };
        expect(&table, status, &detail);
        let table = table.unwrap();
        let rust = mode.dispatch(
            || TcFrame::decode(data, &table),
            || TcFrame::decode_lenient(data, &table),
        );
        let mut view = ccsds_tc_frame_t::default();
        // SAFETY: as above; `c_table` was initialized by `ccsds_tc_table_init`.
        let status = unsafe {
            ccsds_tc_decode(
                data.as_ptr(),
                data.len(),
                &raw const c_table,
                c_mode,
                &raw mut view,
                &raw mut detail,
            )
        };
        expect(&rust, status, &detail);
        if let Ok((f, a)) = &rust {
            same(&view, data, f, *a);
        }

        let mut stream_offset = 0;
        // The longest fill (OI-47): unbounded for a third of the inputs, else drawn from the length.
        let max_fill = fill_bound(data);
        let mut strict_stream = FrameStream::new(data, &table, max_fill);
        let mut lenient_stream = LenientFrameStream::new(data, &table, max_fill);
        loop {
            let mut item = ccsds_tc_stream_item_t::default();
            // SAFETY: as above.
            let status = unsafe {
                ccsds_tc_stream_next(
                    data.as_ptr(),
                    data.len(),
                    &raw mut stream_offset,
                    &raw const c_table,
                    max_fill,
                    c_mode,
                    &raw mut item,
                    null_mut(),
                )
            };
            assert_eq!(status, CCSDS_OK);
            let next = match mode {
                DecodeMode::Strict => strict_stream
                    .next()
                    .map(|item| item.map_frame(|frame| (frame, AnomalySet::empty()))),
                DecodeMode::Lenient => lenient_stream
                    .next()
                    .map(|item| item.map_frame(Lenient::into_parts)),
            };
            match next {
                None => {
                    assert_eq!(item.kind, CCSDS_TC_STREAM_END);
                    break;
                }
                Some(IntakeItem::Accepted {
                    frame: (frame, a), ..
                }) => {
                    assert_eq!(item.kind, CCSDS_TC_STREAM_ACCEPTED);
                    assert_eq!(item.range.len, frame.len());
                    same(&item.frame, frame.octets(), &frame, a);
                }
                Some(IntakeItem::Discarded { reason, octets, .. }) => {
                    assert_eq!(item.kind, CCSDS_TC_STREAM_DISCARDED);
                    assert_eq!(item.range.len, octets.len());
                    assert_eq!(item.discard_reason, u32::from(reason.code()));
                }
            }
        }
        assert_eq!(stream_offset, data.len());
        // SAFETY: `c_table` was initialized by `ccsds_tc_table_init`.
        unsafe { ccsds_tc_table_deinit(&raw mut c_table) };
        let rust = ControlCommand::parse(data);
        let mut control = ccsds_tc_control_t::default();
        // SAFETY: as above.
        let status = unsafe {
            ccsds_tc_control_decode(data.as_ptr(), data.len(), &raw mut control, &raw mut detail)
        };
        assert_eq!(status == CCSDS_OK, rust.is_some());
        if let Some(ControlCommand::SetVr(vr)) = rust {
            assert_eq!(control.set_vr_value, vr.get());
        }
        if let Some(&octets) = data.first_chunk::<4>() {
            let rust = mode.dispatch(|| Clcw::decode(octets), || Clcw::decode_lenient(octets));
            let mut clcw = ccsds_clcw_t::default();
            let mut anomalies = u32::MAX;
            // SAFETY: as above.
            let status = unsafe {
                ccsds_clcw_decode(
                    u32::from_be_bytes(octets),
                    c_mode,
                    &raw mut clcw,
                    &raw mut anomalies,
                    &raw mut detail,
                )
            };
            expect(&rust, status, &detail);
            if let Ok((c, a)) = rust {
                assert_eq!(
                    (clcw.vcid, clcw.report_value, clcw.retransmit == 1),
                    (c.vc_id.get(), c.report_value.get(), c.retransmit)
                );
                assert_eq!(anomalies, a.bits());
            }
        }
    }
}

// ---------------------------------------------------------------- AOS (WP-4 module 8)

/// The C view of an AOS data unit agrees with the Rust one (AOS-017).
fn aos_pdu_same(view: &ccsds_aos_pdu_t, unit: &DataUnit<'_>) {
    let expected = match unit {
        DataUnit::Mpdu(mpdu) => {
            let (kind, value) = match mpdu.pointer() {
                ccsds_aos::PacketPointer::StartsAt(n) => (CCSDS_AOS_POINTER_STARTS_AT, n.get()),
                ccsds_aos::PacketPointer::NoPacketStart => (CCSDS_AOS_POINTER_NO_PACKET_START, 0),
                ccsds_aos::PacketPointer::OnlyIdleData => (CCSDS_AOS_POINTER_ONLY_IDLE_DATA, 0),
            };
            let header = (mpdu.first_header_pointer(), mpdu.issue4_spare());
            (
                CCSDS_AOS_CONTENT_MPDU,
                kind,
                value,
                header,
                if mpdu.issue4_spare() == 0 {
                    0
                } else {
                    AnomalySet::from_flags(&[AosAnomaly::Issue4SpareSet]).bits()
                },
            )
        }
        DataUnit::Bpdu(bpdu) => {
            let (kind, value) = match bpdu.pointer() {
                BitstreamPointer::ValidBits(n) => (CCSDS_AOS_POINTER_VALID_BITS, n.get()),
                BitstreamPointer::AllValid => (CCSDS_AOS_POINTER_ALL_VALID, 0),
                BitstreamPointer::OnlyIdle => (CCSDS_AOS_POINTER_ONLY_IDLE, 0),
            };
            let header = (bpdu.bitstream_data_pointer(), bpdu.spare());
            (
                CCSDS_AOS_CONTENT_BPDU,
                kind,
                value,
                header,
                if bpdu.spare() == 0 {
                    0
                } else {
                    AnomalySet::from_flags(&[AosAnomaly::BpduSpareSet]).bits()
                },
            )
        }
        DataUnit::VcaSdu(_) => (
            CCSDS_AOS_CONTENT_VCA_SDU,
            CCSDS_AOS_POINTER_NONE,
            0,
            (0, 0),
            0,
        ),
        DataUnit::IdleData(_) => (
            CCSDS_AOS_CONTENT_IDLE_DATA,
            CCSDS_AOS_POINTER_NONE,
            0,
            (0, 0),
            0,
        ),
    };
    let header = (view.pointer_raw, view.spare);
    assert_eq!(
        (
            view.content,
            view.pointer,
            view.pointer_value,
            header,
            view.anomalies
        ),
        expected
    );
}

/// The C form of an AOS Primary Header agrees with the Rust one (API-014).
fn aos_header_same(c: &ccsds_aos_header_t, h: &AosPrimaryHeader) {
    assert_eq!(
        (
            c.scid,
            c.vcid,
            c.vc_frame_count,
            c.replay_flag,
            c.cycle_use_flag
        ),
        (
            h.scid().get(),
            h.vcid().get(),
            h.vc_frame_count().get(),
            h.replay_flag(),
            h.cycle_use_flag()
        )
    );
    assert_eq!(
        (c.cycle_field, c.issue4_spare, c.has_fhec.then_some(c.fhec)),
        (h.cycle_field().get(), h.issue4_spare(), h.fhec())
    );
    assert_eq!(
        (c.corrected_symbols, c.octets),
        (h.corrected_symbols().get(), h.to_octets())
    );
}

/// The C view of an AOS frame agrees with the Rust view: header, data unit, FECF, anomalies,
/// and every field's offset and length (CABI-012).
fn aos_same(view: &ccsds_aos_frame_t, frame: &AosFrame<'_>, anomalies: AnomalySet<AosAnomaly>) {
    aos_header_same(&view.header, &frame.header());
    aos_pdu_same(&view.pdu, &frame.data_unit());
    assert_eq!(view.has_fecf.then_some(view.fecf), frame.fecf());
    assert_eq!(view.anomalies, anomalies.bits());
    let c = &view.layout;
    let ranges = frame.layout();
    let span = |at: usize, len: usize| at..at + len;
    assert_eq!(c.frame_len, frame.len());
    assert_eq!(
        span(c.insert_zone.offset, c.insert_zone.len),
        ranges.secondary()
    );
    assert_eq!(
        span(c.security_header.offset, c.security_header.len),
        ranges.security_header()
    );
    assert_eq!(span(c.data.offset, c.data.len), ranges.data());
    let zone = frame.data_unit().zone();
    let zone_start = zone.as_ptr().addr() - frame.as_bytes().as_ptr().addr();
    assert_eq!(
        span(c.zone.offset, c.zone.len),
        span(zone_start, zone.len())
    );
    assert_eq!(
        span(c.security_trailer.offset, c.security_trailer.len),
        ranges.security_trailer()
    );
    assert_eq!(span(c.ocf.offset, c.ocf.len), ranges.ocf());
    assert_eq!(span(c.fecf.offset, c.fecf.len), ranges.fecf());
}

/// The C ABI of `ccsds-aos` agrees with `ccsds-aos` on a frame of the input's length, on a
/// physical channel whose FHEC, FECF, edition, and Insert Zone the selector chooses (M2 plan
/// D14): `ccsds_aos_fhec_encode` and `ccsds_aos_fhec_decode` on the first octets,
/// `ccsds_aos_mpdu_decode` and `ccsds_aos_bpdu_decode` on the input, `ccsds_aos_peek_length`
/// and `ccsds_aos_header_decode`; and, on a master channel of the frame's SCID with every data
/// VCID, VC `n` carrying the content `n % 4` with SDLS layouts of `n % 3` header and `n % 2`
/// trailer octets and an OCF on odd VCIDs, `ccsds_aos_decode` (AOS-010…AOS-017, API-070).
#[expect(unsafe_code, reason = "calls the C ABI with valid pointers")]
#[expect(clippy::too_many_lines, reason = "one comparison per C function")]
fn aos(data: &[u8], selector: u8, mode: DecodeMode, c_mode: u32) {
    let (fhec, fecf) = (selector & 0x40 != 0, selector & 0x80 != 0);
    let (edition, c_edition) = if selector & 0x20 != 0 {
        (AosEdition::Issue4Compatible, CCSDS_AOS_EDITION_ISSUE4)
    } else {
        (AosEdition::Issue5, CCSDS_AOS_EDITION_ISSUE5)
    };
    let insert_zone_len = usize::from((selector >> 3) & 3);
    let mut detail = ccsds_error_detail_t::default();
    // The FHEC on the first six and eight octets (AOS-013, AOS-014).
    if let Some(six) = data.first_chunk::<6>() {
        let mut c = 0_u16;
        // SAFETY: `six`, `c`, and `detail` are live.
        let status = unsafe { ccsds_aos_fhec_encode(six.as_ptr(), 6, &raw mut c, &raw mut detail) };
        assert_eq!(
            (status, c.to_be_bytes()),
            (CCSDS_OK, ccsds_aos::fhec::encode(six))
        );
    }
    if let Some(eight) = data.first_chunk::<8>() {
        let mut c = ccsds_aos_corrected_header_t::default();
        let rust = ccsds_aos::fhec::decode(eight);
        // SAFETY: as above.
        let status =
            unsafe { ccsds_aos_fhec_decode(eight.as_ptr(), 8, &raw mut c, &raw mut detail) };
        expect(&rust, status, &detail);
        if let Ok(r) = rust {
            assert_eq!(
                (c.octets, c.corrected_symbols),
                (r.octets(), r.corrected_symbols().get())
            );
        }
    }
    // The data units on the whole input (AOS-003, AOS-017).
    let mut pdu = ccsds_aos_pdu_t::default();
    let rust = mode.dispatch(
        || Mpdu::decode(data, edition),
        || Mpdu::decode_lenient(data, edition),
    );
    // SAFETY: as above.
    let status = unsafe {
        ccsds_aos_mpdu_decode(
            data.as_ptr(),
            data.len(),
            c_edition,
            c_mode,
            &raw mut pdu,
            &raw mut detail,
        )
    };
    expect(&rust, status, &detail);
    if let Ok((m, _)) = rust {
        aos_pdu_same(&pdu, &DataUnit::Mpdu(m));
    }
    let rust = mode.dispatch(|| Bpdu::decode(data), || Bpdu::decode_lenient(data));
    // SAFETY: as above.
    let status = unsafe {
        ccsds_aos_bpdu_decode(
            data.as_ptr(),
            data.len(),
            c_mode,
            &raw mut pdu,
            &raw mut detail,
        )
    };
    expect(&rust, status, &detail);
    if let Ok((b, _)) = rust {
        aos_pdu_same(&pdu, &DataUnit::Bpdu(b));
    }
    let pc = ccsds_aos_config_t {
        fhec: u8::from(fhec),
        fecf: u8::from(fecf),
        edition: c_edition,
        frame_len: data.len(),
        insert_zone_len,
    };
    let rust_pc = AosPhysicalChannelConfig::new(data.len(), fhec, insert_zone_len, fecf, edition);
    let rust = rust_pc.and_then(|p| AosFrame::peek_length(data, &p));
    let mut len = 0;
    // SAFETY: `data`, `pc`, `len`, and `detail` are live.
    let status = unsafe {
        ccsds_aos_peek_length(
            data.as_ptr(),
            data.len(),
            &raw const pc,
            &raw mut len,
            &raw mut detail,
        )
    };
    expect(&rust, status, &detail);
    if let Ok(n) = rust {
        assert_eq!(len, n);
    }
    let rust = rust_pc.and_then(|p| AosPrimaryHeader::decode(data, &p));
    let mut header = ccsds_aos_header_t::default();
    // SAFETY: as above.
    let status = unsafe {
        ccsds_aos_header_decode(
            data.as_ptr(),
            data.len(),
            &raw const pc,
            &raw mut header,
            &raw mut detail,
        )
    };
    expect(&rust, status, &detail);
    let Ok(h) = rust else {
        return;
    };
    aos_header_same(&header, &h);
    // A master channel of the frame's SCID with every data VCID.
    let mc = ccsds_aos_mc_config_t {
        scid: h.scid().get(),
        pc,
    };
    let contents = [
        (CCSDS_AOS_CONTENT_MPDU, ccsds_aos::DataFieldContent::Mpdu),
        (CCSDS_AOS_CONTENT_BPDU, ccsds_aos::DataFieldContent::Bpdu),
        (
            CCSDS_AOS_CONTENT_VCA_SDU,
            ccsds_aos::DataFieldContent::VcaSdu,
        ),
        (
            CCSDS_AOS_CONTENT_IDLE_DATA,
            ccsds_aos::DataFieldContent::IdleData,
        ),
    ];
    let vcs: [ccsds_aos_vc_config_t; 63] = core::array::from_fn(|n| ccsds_aos_vc_config_t {
        vcid: u8::try_from(n).unwrap(),
        content: contents[n % 4].0,
        ocf: u8::from(n % 2 == 1),
        security_header_len: u8::try_from(n % 3).unwrap(),
        security_trailer_len: u16::try_from(n % 2).unwrap(),
    });
    let table_for = |scid: ccsds_core::ids::SpacecraftId<10>| {
        rust_pc.and_then(|p| {
            let mut list = Vec::new();
            for n in 0..63_u8 {
                let i = usize::from(n);
                let mut vc =
                    AosVirtualChannelConfig::new(scid, VcId::new(n).unwrap(), contents[i % 4].1)?;
                if n % 2 == 1 {
                    vc = vc.with_ocf();
                }
                list.push(vc.with_security(SecurityLayout::new(i % 3, i % 2)?));
            }
            VcTable::<63>::new(p, &list).map(|t| (p, t))
        })
    };
    let rust_table = table_for(h.scid());
    let mut c_table = ccsds_aos_table_t {
        words: [0; CCSDS_AOS_TABLE_WORDS],
    };
    // SAFETY: as above; `vcs` holds 63 structs.
    let status = unsafe {
        ccsds_aos_table_init(
            &raw mut c_table,
            &raw const mc,
            vcs.as_ptr(),
            vcs.len(),
            &raw mut detail,
        )
    };
    expect(&rust_table, status, &detail);
    let Ok((p, t)) = rust_table else {
        return;
    };
    let rust = mode.dispatch(
        || AosFrame::decode(data, &p, &t),
        || AosFrame::decode_lenient(data, &p, &t),
    );
    let mut view = ccsds_aos_frame_t::default();
    // SAFETY: `c_table` was initialized by `ccsds_aos_table_init`.
    let status = unsafe {
        ccsds_aos_decode(
            data.as_ptr(),
            data.len(),
            &raw const c_table,
            c_mode,
            &raw mut view,
            &raw mut detail,
        )
    };
    expect(&rust, status, &detail);
    if let Ok((f, a)) = &rust {
        aos_same(&view, f, *a);
    }
    // SAFETY: `c_table` was initialized by `ccsds_aos_table_init`.
    unsafe { ccsds_aos_table_deinit(&raw mut c_table) };
    // Validation sometimes runs on a master channel of another Spacecraft ID, so that the
    // `spacecraft_id` rejection is fuzzed too (AOS-010, API-017).
    let other = data.len().is_multiple_of(4);
    let v_scid = h.scid().get() ^ u16::from(other);
    let v_mc = ccsds_aos_mc_config_t { scid: v_scid, pc };
    // Flipping bit 0 of a 10-bit value stays in range.
    let v_table = table_for(ccsds_core::ids::SpacecraftId::<10>::new(v_scid).unwrap());
    // SAFETY: as above.
    let status = unsafe {
        ccsds_aos_table_init(
            &raw mut c_table,
            &raw const v_mc,
            vcs.as_ptr(),
            vcs.len(),
            &raw mut detail,
        )
    };
    expect(&v_table, status, &detail);
    let Ok((vp, vt)) = v_table else {
        return;
    };
    let rust_validated = mode
        .dispatch(
            || AosFrame::decode(data, &vp, &vt),
            || AosFrame::decode_lenient(data, &vp, &vt),
        )
        .and_then(|(frame, found)| frame.check(vt.slots()).map(|_| found).map_err(Error::from));
    let mut found = u32::MAX;
    // SAFETY: `c_table` was initialized by `ccsds_aos_table_init`.
    let status = unsafe {
        ccsds_aos_validate(
            data.as_ptr(),
            data.len(),
            &raw const c_table,
            c_mode,
            &raw mut found,
            &raw mut detail,
        )
    };
    expect(&rust_validated.map(|a| ((), a)), status, &detail);
    if let Ok(a) = &rust_validated {
        assert_eq!(found, a.bits());
    }
    // SAFETY: `c_table` was initialized by `ccsds_aos_table_init`.
    unsafe { ccsds_aos_table_deinit(&raw mut c_table) };
}

// ---- USLP (M2 WP-5 module 9)

/// The offset of `part`, a subslice of `whole`, in `whole`.
fn uslp_offset(whole: &[u8], part: &[u8]) -> usize {
    part.as_ptr().addr() - whole.as_ptr().addr()
}

/// The C view of a USLP frame agrees with the Rust view: the tag, the shared fields, the TFDF
/// Header, the full frame's header fields, the FECF, the anomalies, and every field's offset
/// and length (CABI-012; M2 plan D12).
fn uslp_same(
    view: &ccsds_uslp_frame_t,
    frame: &UslpFrame<'_>,
    anomalies: AnomalySet<UslpAnomaly>,
    data: &[u8],
) {
    let ch = frame.channel();
    assert_eq!(view.truncated, frame.is_truncated());
    assert_eq!(
        (
            view.channel.scid,
            view.channel.source_or_destination,
            view.channel.vcid,
            view.channel.map_id
        ),
        (
            ch.spacecraft_id.get(),
            u8::from(ch.source_or_destination.bit()),
            ch.vc_id.get(),
            ch.map_id.get()
        )
    );
    let tfdf = frame.tfdf_header();
    assert_eq!(
        (view.tfdf.rule, view.tfdf.upid, view.tfdf.pointer),
        (
            tfdf.rule.rule().bits(),
            tfdf.upid.bits(),
            tfdf.rule.pointer().unwrap_or(0)
        )
    );
    assert_eq!(view.upid_assigned, !matches!(tfdf.upid, Upid::Other(_)));
    assert_eq!(view.anomalies, anomalies.bits());
    let l = &view.layout;
    let span = |at: usize, len: usize| at..at + len;
    let of = |s: &[u8]| span(uslp_offset(data, s), s.len());
    assert_eq!(l.frame_len, frame.len());
    assert_eq!(
        span(l.security_header.offset, l.security_header.len),
        of(frame.security_header())
    );
    assert_eq!(span(l.tfdz.offset, l.tfdz.len), of(frame.tfdz()));
    assert_eq!(l.tfdf_header.offset + tfdf.len(), l.tfdz.offset);
    assert_eq!(
        span(l.security_trailer.offset, l.security_trailer.len),
        of(frame.security_trailer())
    );
    assert_eq!(
        l.ocf.offset,
        l.security_trailer.offset + l.security_trailer.len
    );
    assert_eq!(l.fecf.offset + l.fecf.len, l.frame_len);
    if let Some(full) = frame.full() {
        let h = full.header();
        assert_eq!(
            (view.ocf_flag, view.vcf_count_len, view.vcf_count),
            (
                h.ocf_flag(),
                h.vcf_count().len().get(),
                h.vcf_count().value()
            )
        );
        let kind = match h.kind() {
            FrameKind::SequenceControlled => CCSDS_USLP_KIND_SEQUENCE_CONTROLLED,
            FrameKind::Expedited => CCSDS_USLP_KIND_EXPEDITED,
            FrameKind::ProtocolControl => CCSDS_USLP_KIND_PROTOCOL_CONTROL,
        };
        assert_eq!(view.kind, kind);
        assert_eq!(
            span(l.insert_zone.offset, l.insert_zone.len),
            of(full.insert_zone())
        );
        assert_eq!(l.ocf.len, if full.ocf().is_some() { OCF_LEN } else { 0 });
        assert_eq!(view.has_fecf.then_some(view.fecf), full.fecf());
    } else {
        assert_eq!(
            (view.kind, view.ocf_flag, view.vcf_count_len, view.vcf_count),
            (CCSDS_USLP_KIND_EXPEDITED, false, 0, 0)
        );
        assert_eq!((l.insert_zone.len, l.ocf.len, l.fecf.len), (0, 0, 0));
        assert!(!view.has_fecf);
    }
}

/// The USLP channels of an input: a physical channel, fixed-length of the input's length or
/// variable-length up to 1024 octets, with the selector's FECF and Insert Zone; one virtual
/// channel on the SCID and VCID the input's first octets name, with the VCF Count Length of
/// its octet 6 for both services, so most frames reach the later checks, and a truncated frame
/// length, an OCF use, and SDLS layouts (per VC or per MAP) drawn from the selector; and its 16
/// MAPs. As C structs and as the `VcTable` the Rust constructors build.
fn uslp_channels(
    data: &[u8],
    selector: u8,
) -> (
    ccsds_uslp_config_t,
    ccsds_uslp_vc_config_t,
    [ccsds_uslp_map_config_t; 16],
) {
    let fixed = selector & 0x80 != 0;
    let fecf = selector & 0x40 != 0;
    let word = data
        .first_chunk::<4>()
        .map_or(0, |b| u32::from_be_bytes(*b));
    let scid = u16::try_from((word >> 12) & 0xFFFF).unwrap();
    let vcid = u8::try_from((word >> 5) & 0x3F).unwrap();
    let count_len = data.get(6).map_or(0, |b| b & 0b111);
    let per_map = selector & 0x20 != 0;
    let frame_type = if fixed {
        CCSDS_USLP_FRAME_FIXED
    } else {
        CCSDS_USLP_FRAME_VARIABLE
    };
    let pc = ccsds_uslp_config_t {
        frame_type,
        fecf: u8::from(fecf),
        frame_len: if fixed { data.len() } else { 1024 },
        insert_zone_len: if fixed {
            usize::from((selector >> 3) & 0b11)
        } else {
            0
        },
    };
    let vc = ccsds_uslp_vc_config_t {
        scid,
        vcid,
        frame_type,
        vcf_count_len_sequence: count_len,
        vcf_count_len_expedited: count_len,
        ocf: match (fixed, selector & 0x10 != 0) {
            (true, true) => CCSDS_USLP_OCF_REQUIRED,
            (false, true) => CCSDS_USLP_OCF_ALLOWED,
            (_, false) => CCSDS_USLP_OCF_ABSENT,
        },
        truncated_frame_len: if !fixed && selector & 0x08 != 0 {
            6 + vcid % 27
        } else {
            0
        },
        security: if per_map {
            CCSDS_USLP_SECURITY_PER_MAP
        } else {
            CCSDS_USLP_SECURITY_VC
        },
        security_header_len: if per_map { 0 } else { vcid % 3 },
        security_trailer_len: if per_map { 0 } else { u32::from(vcid % 2) },
    };
    let maps = core::array::from_fn(|m| {
        let m = u8::try_from(m).unwrap();
        ccsds_uslp_map_config_t {
            scid,
            vcid,
            map_id: m,
            security_header_len: if per_map { m % 3 } else { 0 },
            security_trailer_len: if per_map { u32::from(m % 2) } else { 0 },
        }
    });
    (pc, vc, maps)
}

/// The Rust table of the C structs, built through the `ccsds-uslp` constructors.
fn uslp_table(
    pc: &ccsds_uslp_config_t,
    vc: &ccsds_uslp_vc_config_t,
    maps: &[ccsds_uslp_map_config_t; 16],
) -> Result<UslpVcTable<1, 16>, Error> {
    let frame_type = |t| {
        if t == CCSDS_USLP_FRAME_FIXED {
            TransferFrameType::Fixed
        } else {
            TransferFrameType::Variable
        }
    };
    let physical = PhysicalChannelConfig::new(
        frame_type(pc.frame_type),
        pc.frame_len,
        pc.insert_zone_len,
        pc.fecf == 1,
    )?;
    let scid = UslpSpacecraftId::try_from(vc.scid)?;
    let vcid = UslpVcId::try_from(vc.vcid)?;
    let params = VcParams {
        frame_type: frame_type(vc.frame_type),
        vcf_count_len_sequence: VcfCountLen::new(vc.vcf_count_len_sequence)?,
        vcf_count_len_expedited: VcfCountLen::new(vc.vcf_count_len_expedited)?,
        ocf: match vc.ocf {
            CCSDS_USLP_OCF_REQUIRED => OcfUse::Required,
            CCSDS_USLP_OCF_ALLOWED => OcfUse::Allowed,
            _ => OcfUse::Absent,
        },
        truncated_frame_len: match vc.truncated_frame_len {
            0 => None,
            n => Some(TruncatedFrameLen::new(usize::from(n))?),
        },
        security: if vc.security == CCSDS_USLP_SECURITY_PER_MAP {
            SecurityScope::PerMap
        } else {
            SecurityScope::Vc(SecurityLayout::new(
                usize::from(vc.security_header_len),
                usize::try_from(vc.security_trailer_len).unwrap(),
            )?)
        },
    };
    let mut rust_maps =
        [MapConfig::new(scid, vcid, UslpMapId::new(0).unwrap(), SecurityLayout::NONE); 16];
    for (slot, m) in rust_maps.iter_mut().zip(maps) {
        *slot = MapConfig::new(
            scid,
            vcid,
            UslpMapId::try_from(m.map_id)?,
            SecurityLayout::new(
                usize::from(m.security_header_len),
                usize::try_from(m.security_trailer_len).unwrap(),
            )?,
        );
    }
    UslpVcTable::new(physical, &[VcConfig::new(scid, vcid, params)?], &rust_maps)
}

/// The C ABI of `ccsds-uslp` agrees with `ccsds-uslp` on the input as one frame or data unit
/// (M2 plan D14): `ccsds_uslp_vc_table_check`, `ccsds_uslp_decode`, `ccsds_uslp_peek_length`,
/// and `ccsds_uslp_stream_next` over the whole input (USLP-001…USLP-007, USLP-014…USLP-016, API-070).
#[expect(unsafe_code, reason = "calls the C ABI with valid pointers")]
#[expect(clippy::too_many_lines, reason = "one comparison per C function")]
fn uslp(data: &[u8], selector: u8, mode: DecodeMode, c_mode: u32) {
    let (pc, vc, maps) = uslp_channels(data, selector);
    let rust_table = uslp_table(&pc, &vc, &maps);
    let mut detail = ccsds_error_detail_t::default();
    let mut c_table = ccsds_uslp_table_t {
        words: [0; CCSDS_USLP_TABLE_WORDS],
    };
    // SAFETY: every pointer is to a live local.
    let status = unsafe {
        ccsds_uslp_table_init(
            &raw mut c_table,
            &raw const pc,
            &raw const vc,
            1,
            maps.as_ptr(),
            maps.len(),
            &raw mut detail,
        )
    };
    expect(&rust_table, status, &detail);
    let Ok(table) = rust_table else {
        return;
    };
    let mut view = ccsds_uslp_frame_t::default();
    let rust = mode.dispatch(
        || UslpFrame::decode(data, &table),
        || UslpFrame::decode_lenient(data, &table),
    );
    // SAFETY: as above; `c_table` was initialized by `ccsds_uslp_table_init`.
    let status = unsafe {
        ccsds_uslp_decode(
            data.as_ptr(),
            data.len(),
            &raw const c_table,
            c_mode,
            &raw mut view,
            &raw mut detail,
        )
    };
    expect(&rust, status, &detail);
    if let Ok((f, a)) = &rust {
        uslp_same(&view, f, *a, data);
    }
    let rust = UslpFrame::peek_length(data, &table);
    let mut len = 0;
    // SAFETY: as above.
    let status = unsafe {
        ccsds_uslp_peek_length(
            data.as_ptr(),
            data.len(),
            &raw const c_table,
            &raw mut len,
            &raw mut detail,
        )
    };
    expect(&rust, status, &detail);
    if let Ok(n) = rust {
        assert_eq!(len, n);
    }
    let mut stream_at = 0;
    let max_fill = fill_bound(data);
    let mut strict_stream = UslpFrameStream::new(data, &table, max_fill);
    let mut lenient_stream = UslpLenientFrameStream::new(data, &table, max_fill);
    loop {
        let mut item = ccsds_uslp_stream_item_t::default();
        // SAFETY: as above.
        let status = unsafe {
            ccsds_uslp_stream_next(
                data.as_ptr(),
                data.len(),
                &raw mut stream_at,
                &raw const c_table,
                max_fill,
                c_mode,
                &raw mut item,
                null_mut(),
            )
        };
        assert_eq!(status, CCSDS_OK);
        let next = match mode {
            DecodeMode::Strict => strict_stream
                .next()
                .map(|item| item.map_frame(|frame| (frame, AnomalySet::empty()))),
            DecodeMode::Lenient => lenient_stream
                .next()
                .map(|item| item.map_frame(Lenient::into_parts)),
        };
        match next {
            None => {
                assert_eq!(item.kind, CCSDS_USLP_STREAM_END);
                break;
            }
            Some(UslpIntakeItem::Accepted {
                frame: (frame, a), ..
            }) => {
                assert_eq!(item.kind, CCSDS_USLP_STREAM_ACCEPTED);
                assert_eq!(item.range.len, frame.len());
                uslp_same(&item.frame, &frame, a, frame.octets());
            }
            Some(UslpIntakeItem::Discarded { reason, octets, .. }) => {
                assert_eq!(item.kind, CCSDS_USLP_STREAM_DISCARDED);
                assert_eq!(item.range.len, octets.len());
                assert_eq!(item.discard_reason, u32::from(reason.code()));
            }
        }
    }
    assert_eq!(stream_at, data.len());
    // SAFETY: `c_table` was initialized by `ccsds_uslp_table_init`.
    unsafe { ccsds_uslp_table_deinit(&raw mut c_table) };
}

// ---- end USLP

/// The longest fill the stream functions are given (OI-47): unbounded for a third of the inputs,
/// otherwise a bound of 0 to 39 octets drawn from the length of the input.
const fn fill_bound(data: &[u8]) -> usize {
    if data.len().is_multiple_of(3) {
        usize::MAX
    } else {
        data.len() % 40
    }
}

fuzz_target!(|input: &[u8]| {
    let Some((&selector, data)) = input.split_first() else {
        return;
    };
    let (mode, c_mode) = if selector & 1 == 0 {
        (DecodeMode::Strict, CCSDS_MODE_STRICT)
    } else {
        (DecodeMode::Lenient, CCSDS_MODE_LENIENT)
    };
    // AOS (WP-4 module 8): every input, besides the branch the selector picks.
    aos(data, selector, mode, c_mode);
    match (selector >> 1) % 7 {
        0 => spp(data, mode, c_mode),
        1 => epp(data, mode, c_mode),
        2 => time(data, mode, c_mode),
        3 => tm(data, selector & 0x80 != 0, mode, c_mode),
        4 => tc_ffi::run(data, selector & 0x80 != 0, mode, c_mode),
        // ---- USLP (M2 WP-5 module 9)
        5 => uslp(data, selector, mode, c_mode),
        // ---- end USLP
        _ => core(data),
    }
});
