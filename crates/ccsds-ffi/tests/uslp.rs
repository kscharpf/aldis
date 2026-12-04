//! The contract of the USLP part of the C ABI, called as a C caller calls it: the virtual
//! channel and MAP arrays and their capacities (CABI-030, M2 plan D14), the full and
//! truncated views and their layouts (CABI-012, M2 plan D12), the one-shot encoders and the SDLS
//! fields they leave zero (API-023, API-072), the validation reasons (USLP-014), the
//! stateless delimiter (USLP-015), the OID generator handle (CMN-022), and the argument checks
//! (CABI-022) the vectors do not reach.
#![expect(clippy::unwrap_used, reason = "test-only harness (RS-018)")]
#![expect(unsafe_code, reason = "the tests call the C ABI")]

use core::ptr::{null, null_mut};

use ccsds_ffi::capacities::{CCSDS_USLP_MAX_MAPS, CCSDS_USLP_MAX_VCS};
use ccsds_ffi::error::*;
use ccsds_ffi::field::{
    CCSDS_FIELD_END_OF_FRAME_PRIMARY_HEADER_FLAG, CCSDS_FIELD_FRAME_DATA_FIELD,
    CCSDS_FIELD_FRAME_LEN, CCSDS_FIELD_MAP_ID, CCSDS_FIELD_UPID, CCSDS_FIELD_VC_ID,
};
use ccsds_ffi::oid::*;
use ccsds_ffi::uslp::*;
use ccsds_ffi::{CCSDS_MODE_LENIENT, CCSDS_MODE_STRICT, ccsds_error_detail_t};

fn detail() -> ccsds_error_detail_t {
    ccsds_error_detail_t::default()
}

/// A physical channel with its virtual channels and MAPs, as C structs.
struct Channels {
    pc: ccsds_uslp_config_t,
    vcs: Vec<ccsds_uslp_vc_config_t>,
    maps: Vec<ccsds_uslp_map_config_t>,
}

fn vc(vcid: u8, frame_type: u8) -> ccsds_uslp_vc_config_t {
    ccsds_uslp_vc_config_t {
        scid: 0x155,
        vcid,
        frame_type,
        ..ccsds_uslp_vc_config_t::default()
    }
}

const fn map(vcid: u8, map_id: u8, header: u8, trailer: u32) -> ccsds_uslp_map_config_t {
    ccsds_uslp_map_config_t {
        scid: 0x155,
        vcid,
        map_id,
        security_header_len: header,
        security_trailer_len: trailer,
    }
}

/// Variable-length frames of up to 512 octets with an FECF on SCID 0x155: VC 4 with an
/// expedited VCF Count of 1 octet and an OCF allowed; VC 5 with SDLS per MAP; MAPs 4/0, 4/2,
/// and 5/1 with SDLS 6/16. No VC has a truncated frame length, so each carries non-truncated
/// frames only.
fn variable() -> Channels {
    variable_with(0, 0)
}

/// The channels of [`variable`] with truncated frames of 12 octets on VC 4 and of 28 on VC 5,
/// which then carry only truncated frames (Annex D1.2.1; OI-48).
fn variable_truncated() -> Channels {
    variable_with(12, 28)
}

fn variable_with(truncated4: u8, truncated5: u8) -> Channels {
    let pc = ccsds_uslp_config_t {
        frame_type: CCSDS_USLP_FRAME_VARIABLE,
        fecf: 1,
        frame_len: 512,
        insert_zone_len: 0,
    };
    let vc4 = ccsds_uslp_vc_config_t {
        vcf_count_len_expedited: 1,
        ocf: CCSDS_USLP_OCF_ALLOWED,
        truncated_frame_len: truncated4,
        ..vc(4, CCSDS_USLP_FRAME_VARIABLE)
    };
    let vc5 = ccsds_uslp_vc_config_t {
        truncated_frame_len: truncated5,
        security: CCSDS_USLP_SECURITY_PER_MAP,
        ..vc(5, CCSDS_USLP_FRAME_VARIABLE)
    };
    Channels {
        pc,
        vcs: vec![vc4, vc5],
        maps: vec![map(4, 0, 0, 0), map(4, 2, 0, 0), map(5, 1, 6, 16)],
    }
}

/// Fixed-length frames of 64 octets with a 2-octet Insert Zone and an FECF on SCID 0x155: VC 1
/// with an OCF and VCF Counts of 1 and 2 octets; VC 2 with SDLS 4/2; VC 63 for OID frames;
/// MAPs 1/0, 1/3, and 2/1.
fn fixed() -> Channels {
    let pc = ccsds_uslp_config_t {
        frame_type: CCSDS_USLP_FRAME_FIXED,
        fecf: 1,
        frame_len: 64,
        insert_zone_len: 2,
    };
    let vc1 = ccsds_uslp_vc_config_t {
        vcf_count_len_sequence: 1,
        vcf_count_len_expedited: 2,
        ocf: CCSDS_USLP_OCF_REQUIRED,
        ..vc(1, CCSDS_USLP_FRAME_FIXED)
    };
    let vc2 = ccsds_uslp_vc_config_t {
        security_header_len: 4,
        security_trailer_len: 2,
        ..vc(2, CCSDS_USLP_FRAME_FIXED)
    };
    Channels {
        pc,
        vcs: vec![vc1, vc2, vc(63, CCSDS_USLP_FRAME_FIXED)],
        maps: vec![map(1, 0, 0, 0), map(1, 3, 0, 0), map(2, 1, 0, 0)],
    }
}

const fn fields(vcid: u8, map_id: u8, kind: u8, vcf_count: u64) -> ccsds_uslp_fields_t {
    ccsds_uslp_fields_t {
        channel: ccsds_uslp_channel_t {
            scid: 0x155,
            source_or_destination: CCSDS_USLP_SOURCE,
            vcid,
            map_id,
        },
        kind,
        vcf_count,
    }
}

const fn octet_stream() -> ccsds_uslp_tfdf_t {
    ccsds_uslp_tfdf_t {
        rule: CCSDS_USLP_RULE_OCTET_STREAM,
        upid: CCSDS_USLP_UPID_OCTET_STREAM,
        pointer: 0,
    }
}

struct UslpTable(Box<ccsds_uslp_table_t>);

impl UslpTable {
    fn as_ptr(&self) -> *const ccsds_uslp_table_t {
        &raw const *self.0
    }
}

impl Drop for UslpTable {
    fn drop(&mut self) {
        // SAFETY: `self.0` was initialized by `ccsds_uslp_table_init`.
        unsafe { ccsds_uslp_table_deinit(&raw mut *self.0) };
    }
}

impl Channels {
    fn table(&self) -> UslpTable {
        let mut storage = Box::new(ccsds_uslp_table_t {
            words: [0; CCSDS_USLP_TABLE_WORDS],
        });
        // SAFETY: every pointer is to live storage, struct, or vector.
        let rc = unsafe {
            ccsds_uslp_table_init(
                &raw mut *storage,
                &raw const self.pc,
                self.vcs.as_ptr(),
                self.vcs.len(),
                self.maps.as_ptr(),
                self.maps.len(),
                null_mut(),
            )
        };
        assert_eq!(rc, CCSDS_OK);
        UslpTable(storage)
    }

    fn check(&self) -> u32 {
        let mut storage = ccsds_uslp_table_t {
            words: [0; CCSDS_USLP_TABLE_WORDS],
        };
        // SAFETY: every pointer is to a live struct or vector.
        let rc = unsafe {
            ccsds_uslp_table_init(
                &raw mut storage,
                &raw const self.pc,
                self.vcs.as_ptr(),
                self.vcs.len(),
                self.maps.as_ptr(),
                self.maps.len(),
                null_mut(),
            )
        };
        if rc == CCSDS_OK {
            // SAFETY: `storage` was just initialized by `ccsds_uslp_table_init`.
            unsafe { ccsds_uslp_table_deinit(&raw mut storage) };
        }
        rc
    }

    fn encode(
        &self,
        fl: &ccsds_uslp_fields_t,
        ct: &ccsds_uslp_content_t,
        out: &mut [u8],
        det: &mut ccsds_error_detail_t,
    ) -> (u32, usize) {
        self.encode_raw(fl, ct, out.as_mut_ptr(), out.len(), det)
    }

    /// As `encode`, with the output as a raw pointer, for content that points into it.
    fn encode_raw(
        &self,
        fl: &ccsds_uslp_fields_t,
        ct: &ccsds_uslp_content_t,
        out: *mut u8,
        cap: usize,
        det: &mut ccsds_error_detail_t,
    ) -> (u32, usize) {
        let table = self.table();
        let mut len = 0;
        // SAFETY: every pointer is to a live local, table, or struct, with its length.
        let rc = unsafe { ccsds_uslp_encode(table.as_ptr(), fl, ct, out, cap, &raw mut len, det) };
        (rc, len)
    }

    fn decode(&self, bytes: &[u8], view: &mut ccsds_uslp_frame_t) -> u32 {
        let table = self.table();
        // SAFETY: as for `encode`.
        unsafe {
            ccsds_uslp_decode(
                bytes.as_ptr(),
                bytes.len(),
                table.as_ptr(),
                CCSDS_MODE_STRICT,
                view,
                null_mut(),
            )
        }
    }
}

#[test]
fn vc_and_map_arrays_are_c_arrays() {
    // req: CABI-022, CABI-030, API-040, USLP-017
    let ch = variable();
    let check = |vcs: *const ccsds_uslp_vc_config_t,
                 len: usize,
                 maps: *const ccsds_uslp_map_config_t,
                 mp: usize| {
        let mut storage = ccsds_uslp_table_t {
            words: [0; CCSDS_USLP_TABLE_WORDS],
        };
        // SAFETY: `storage` and `ch.pc` are live; `vcs` and `maps` are NULL or point to `len` and
        // `mp` live structs.
        let rc = unsafe {
            ccsds_uslp_table_init(
                &raw mut storage,
                &raw const ch.pc,
                vcs,
                len,
                maps,
                mp,
                null_mut(),
            )
        };
        if rc == CCSDS_OK {
            // SAFETY: `storage` was just initialized by `ccsds_uslp_table_init`.
            unsafe { ccsds_uslp_table_deinit(&raw mut storage) };
        }
        rc
    };
    assert_eq!(ch.check(), CCSDS_OK);
    // A table with no virtual channel receives nothing (OI-55).
    assert_eq!(check(null(), 0, null(), 0), CCSDS_ERR_INVALID_CONFIG);
    assert_eq!(check(null(), 1, null(), 0), CCSDS_ERR_INVALID_FIELD);
    assert_eq!(check(null(), 0, null(), 1), CCSDS_ERR_INVALID_FIELD);
    // A misaligned array, and a count whose array would wrap the address space.
    let words = [0_u64; 8];
    let misaligned = words.as_ptr().cast::<u8>().wrapping_add(1).cast();
    assert_eq!(check(misaligned, 1, null(), 0), CCSDS_ERR_INVALID_FIELD);
    assert_eq!(
        check(ch.vcs.as_ptr(), usize::MAX / 4, null(), 0),
        CCSDS_ERR_INVALID_FIELD
    );
}

#[test]
fn the_tables_have_the_build_capacities() {
    // req: CABI-030, GEN-011
    let mut ch = variable();
    ch.vcs = (0..=u8::try_from(CCSDS_USLP_MAX_VCS).unwrap())
        .map(|len| vc(len, CCSDS_USLP_FRAME_VARIABLE))
        .collect();
    ch.maps.clear();
    let mut det = detail();
    let mut storage = ccsds_uslp_table_t {
        words: [0; CCSDS_USLP_TABLE_WORDS],
    };
    // SAFETY: every pointer is to a live struct or vector.
    let rc = unsafe {
        ccsds_uslp_table_init(
            &raw mut storage,
            &raw const ch.pc,
            ch.vcs.as_ptr(),
            ch.vcs.len(),
            null(),
            0,
            &raw mut det,
        )
    };
    assert_eq!(
        (rc, det.field),
        (CCSDS_ERR_CAPACITY_EXCEEDED, CCSDS_FIELD_VC_ID)
    );
    ch.vcs.pop();
    assert_eq!(ch.check(), CCSDS_OK, "exactly the capacity");
    ch.vcs.truncate(1);
    ch.maps = (0..=CCSDS_USLP_MAX_MAPS)
        .map(|len| map(0, u8::try_from(len % 16).unwrap(), 0, 0))
        .collect();
    let mut det = detail();
    // SAFETY: as above.
    let rc = unsafe {
        ccsds_uslp_table_init(
            &raw mut storage,
            &raw const ch.pc,
            ch.vcs.as_ptr(),
            1,
            ch.maps.as_ptr(),
            ch.maps.len(),
            &raw mut det,
        )
    };
    assert_eq!(
        (rc, det.field),
        (CCSDS_ERR_CAPACITY_EXCEEDED, CCSDS_FIELD_MAP_ID)
    );
}

#[test]
fn the_encoder_leaves_the_sdls_fields_zero() {
    // req: API-072, USLP-010, USLP-012, CABI-012, CABI-022
    let ch = variable();
    let fl = fields(5, 1, CCSDS_USLP_KIND_SEQUENCE_CONTROLLED, 0);
    let three = [7_u8, 8, 9];
    let ct = ccsds_uslp_content_t {
        tfdf: octet_stream(),
        tfdz: three.as_ptr(),
        tfdz_len: 3,
        ..ccsds_uslp_content_t::default()
    };
    let mut det = detail();
    let mut buf = [0xEE_u8; 64];
    let (rc, len) = ch.encode(&fl, &ct, &mut buf, &mut det);
    assert_eq!((rc, len), (CCSDS_OK, 35));
    let mut view = ccsds_uslp_frame_t::default();
    assert_eq!(ch.decode(&buf[..len], &mut view), CCSDS_OK);
    let lv = view.layout;
    assert_eq!(
        (lv.security_header.offset, lv.security_header.len),
        (7, 6),
        "SDLS 6/16 on VC 5"
    );
    assert_eq!(buf[7..13], [0; 6], "the Security Header is zero");
    assert_eq!(buf[lv.tfdz.offset..][..lv.tfdz.len], [7, 8, 9]);
    assert_eq!(
        (lv.security_trailer.offset, lv.security_trailer.len),
        (17, 16)
    );
    assert_eq!(buf[17..33], [0; 16], "and the Security Trailer");
    assert_eq!((lv.fecf.offset, lv.fecf.len), (33, 2));
    // The same octets as the Rust two-phase writer (typestate) without filling the security fields.
    let tbl = rust_variable();
    let rf = metal_ccsds::uslp::FrameFields {
        spacecraft_id: metal_ccsds::uslp::UslpSpacecraftId::new(0x155).unwrap(),
        source_or_destination: metal_ccsds::uslp::SourceOrDestination::Source,
        vc_id: metal_ccsds::uslp::UslpVcId::new(5).unwrap(),
        map_id: metal_ccsds::uslp::UslpMapId::new(1).unwrap(),
        kind: metal_ccsds::uslp::FrameKind::SequenceControlled,
        vcf_count: 0,
    };
    let rc = metal_ccsds::uslp::FrameContent {
        tfdf: metal_ccsds::uslp::TfdfHeader {
            rule: metal_ccsds::uslp::TfdzRule::OctetStream,
            upid: metal_ccsds::uslp::Upid::OctetStream,
        },
        insert_zone: &[],
        ocf: None,
    };
    let mut rust = [0_u8; 64];
    let mut w = metal_ccsds::uslp::UslpPlan::begin(&mut rust, &tbl, rf, rc, 3).unwrap();
    w.data_mut()[..3].copy_from_slice(&[7, 8, 9]);
    let ctx = metal_ccsds::core::security::FrameCtx::Uslp {
        scid: rf.spacecraft_id,
        vcid: rf.vc_id,
        map_id: Some(rf.map_id),
    };
    let done = w
        .protect(3, &mut metal_ccsds::core::security::PreFilledSecurity, &ctx)
        .unwrap()
        .finalize();
    assert_eq!(done.len(), 35);
    assert_eq!(rust[..35], buf[..35]);
    // Too small an output: nothing written.
    let mut small = [0xEE_u8; 34];
    let (rc, _) = ch.encode(&fl, &ct, &mut small, &mut det);
    assert_eq!(rc, CCSDS_ERR_BUFFER_TOO_SMALL);
    assert_eq!(small, [0xEE; 34]);
}

/// The Rust table of [`variable`].
fn rust_variable() -> metal_ccsds::uslp::VcTable<4, 4> {
    use metal_ccsds::core::security::SecurityLayout;
    use metal_ccsds::uslp::{
        MapConfig, OcfUse, PhysicalChannelConfig, SecurityScope, TransferFrameType, UslpMapId,
        UslpSpacecraftId, UslpVcId, VcConfig, VcParams, VcTable, VcfCountLen,
    };
    let scid = UslpSpacecraftId::new(0x155).unwrap();
    let vcid = |len| UslpVcId::new(len).unwrap();
    let pc = PhysicalChannelConfig::new(TransferFrameType::Variable, 512, 0, true).unwrap();
    let vc4 = VcParams {
        vcf_count_len_expedited: VcfCountLen::new(1).unwrap(),
        ocf: OcfUse::Allowed,
        ..VcParams::new(TransferFrameType::Variable)
    };
    let vc5 = VcParams {
        security: SecurityScope::PerMap,
        ..VcParams::new(TransferFrameType::Variable)
    };
    let map = |vcid_n, map_n, header, trailer| {
        MapConfig::new(
            scid,
            vcid(vcid_n),
            UslpMapId::new(map_n).unwrap(),
            SecurityLayout::new(header, trailer).unwrap(),
        )
    };
    VcTable::new(
        pc,
        &[
            VcConfig::new(scid, vcid(4), vc4).unwrap(),
            VcConfig::new(scid, vcid(5), vc5).unwrap(),
        ],
        &[map(4, 0, 0, 0), map(4, 2, 0, 0), map(5, 1, 6, 16)],
    )
    .unwrap()
}

#[test]
#[expect(clippy::too_many_lines, reason = "one check per field of both views")]
fn full_and_truncated_frames_cross_as_one_tagged_view() {
    // req: USLP-002, USLP-008, CABI-012, M2 plan D12, OI-52
    let ch = fixed();
    let (iz, ocf, tfdz) = ([0xAA_u8, 0xBB], [1_u8, 2, 3, 4], [0xD0_u8; 44]);
    let ct = ccsds_uslp_content_t {
        tfdf: ccsds_uslp_tfdf_t {
            rule: CCSDS_USLP_RULE_PACKETS_SPANNING_FRAMES,
            upid: CCSDS_USLP_UPID_PACKETS,
            pointer: 2,
        },
        insert_zone: iz.as_ptr(),
        insert_zone_len: 2,
        tfdz: tfdz.as_ptr(),
        tfdz_len: tfdz.len(),
        ocf: ocf.as_ptr(),
        ocf_len: 4,
    };
    let fl = fields(1, 3, CCSDS_USLP_KIND_EXPEDITED, 0x1234);
    let mut frame = [0_u8; 64];
    let mut det = detail();
    assert_eq!(ch.encode(&fl, &ct, &mut frame, &mut det), (CCSDS_OK, 64));
    let mut view = ccsds_uslp_frame_t::default();
    assert_eq!(ch.decode(&frame, &mut view), CCSDS_OK);
    assert!(!view.truncated && view.ocf_flag && view.has_fecf && view.upid_assigned);
    assert_eq!(
        (view.kind, view.vcf_count_len, view.vcf_count),
        (CCSDS_USLP_KIND_EXPEDITED, 2, 0x1234)
    );
    assert_eq!(view.channel, fl.channel);
    assert_eq!(view.tfdf, ct.tfdf);
    let lay = view.layout;
    assert_eq!(
        [
            (lay.insert_zone.offset, lay.insert_zone.len),
            (lay.security_header.offset, lay.security_header.len),
            (lay.tfdf_header.offset, lay.tfdf_header.len),
            (lay.tfdz.offset, lay.tfdz.len),
            (lay.security_trailer.offset, lay.security_trailer.len),
            (lay.ocf.offset, lay.ocf.len),
            (lay.fecf.offset, lay.fecf.len),
        ],
        [
            (9, 2),
            (11, 0),
            (11, 3),
            (14, 44),
            (58, 0),
            (58, 4),
            (62, 2)
        ]
    );
    assert_eq!(frame[lay.ocf.offset..][..4], ocf);
    assert_eq!(view.fecf.to_be_bytes(), frame[62..64]);
    // A truncated frame of VC 4 MAP 2: the full frame's members are 0, except the kind, which is
    // expedited (Annex D1.3.1 note 3; OI-52).
    let ch = variable_truncated();
    let table = ch.table();
    let seven = [0x31_u8, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37];
    let channel = ccsds_uslp_channel_t {
        scid: 0x155,
        source_or_destination: CCSDS_USLP_DESTINATION,
        vcid: 4,
        map_id: 2,
    };
    let tc = ccsds_uslp_content_t {
        tfdf: ccsds_uslp_tfdf_t {
            rule: CCSDS_USLP_RULE_NO_SEGMENTATION,
            upid: 0b11110,
            pointer: 0,
        },
        tfdz: seven.as_ptr(),
        tfdz_len: 7,
        ..ccsds_uslp_content_t::default()
    };
    let mut tr = [0_u8; 12];
    let mut len = 0;
    // SAFETY: every pointer is to a live local, table, or struct, with its length.
    let rc = unsafe {
        ccsds_uslp_encode_truncated(
            table.as_ptr(),
            &raw const channel,
            &raw const tc,
            tr.as_mut_ptr(),
            12,
            &raw mut len,
            null_mut(),
        )
    };
    assert_eq!((rc, len), (CCSDS_OK, 12));
    let mut view = ccsds_uslp_frame_t {
        kind: 9,
        vcf_count: 9,
        ..ccsds_uslp_frame_t::default()
    };
    assert_eq!(ch.decode(&tr, &mut view), CCSDS_OK);
    assert!(view.truncated && !view.upid_assigned && !view.ocf_flag && !view.has_fecf);
    assert_eq!(
        (view.kind, view.vcf_count_len, view.vcf_count),
        (CCSDS_USLP_KIND_EXPEDITED, 0, 0)
    );
    assert_eq!(view.channel, channel);
    let lay = view.layout;
    assert_eq!(
        (
            lay.frame_len,
            lay.insert_zone.offset,
            lay.tfdf_header.offset,
            lay.tfdz.offset
        ),
        (12, 4, 4, 5)
    );
    assert_eq!(
        (lay.ocf.offset, lay.ocf.len, lay.fecf.offset, lay.fecf.len),
        (12, 0, 12, 0)
    );
    let mut len = 0;
    // A truncated header is 4 octets; its length comes from the VC (API-013, M2 plan D14).
    // SAFETY: as above.
    let rc =
        unsafe { ccsds_uslp_peek_length(tr.as_ptr(), 4, table.as_ptr(), &raw mut len, null_mut()) };
    assert_eq!((rc, len), (CCSDS_OK, 12));
    // A truncated frame has no Insert Zone or OCF: either in the content struct is an
    // argument error.
    for bad in [
        ccsds_uslp_content_t {
            insert_zone: seven.as_ptr(),
            insert_zone_len: 1,
            ..tc
        },
        ccsds_uslp_content_t {
            ocf: seven.as_ptr(),
            ocf_len: 4,
            ..tc
        },
    ] {
        // SAFETY: as above.
        let rc = unsafe {
            ccsds_uslp_encode_truncated(
                table.as_ptr(),
                &raw const channel,
                &raw const bad,
                tr.as_mut_ptr(),
                12,
                &raw mut len,
                null_mut(),
            )
        };
        assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    }
}

#[test]
fn stream_reports_the_discard_reason() {
    // req: USLP-014, CABI-020, CABI-021
    let ch = variable();
    let table = ch.table();
    let payload = [1_u8, 2, 3];
    let ct = ccsds_uslp_content_t {
        tfdf: octet_stream(),
        tfdz: payload.as_ptr(),
        tfdz_len: 3,
        ..ccsds_uslp_content_t::default()
    };
    let mut frame = [0_u8; 64];
    let mut det = detail();
    let (rc, len) = ch.encode(
        &fields(4, 0, CCSDS_USLP_KIND_EXPEDITED, 7),
        &ct,
        &mut frame,
        &mut det,
    );
    assert_eq!(rc, CCSDS_OK);
    let step = |bytes: &[u8], det| {
        let mut item = ccsds_uslp_stream_item_t::default();
        let mut offset = 0;
        // SAFETY: every pointer is to a live local, table, or slice.
        let status = unsafe {
            ccsds_uslp_stream_next(
                bytes.as_ptr(),
                bytes.len(),
                &raw mut offset,
                table.as_ptr(),
                usize::MAX,
                CCSDS_MODE_STRICT,
                &raw mut item,
                det,
            )
        };
        (status, offset, item)
    };
    let (rc, offset, item) = step(&frame[..len], &raw mut det);
    assert_eq!(rc, CCSDS_OK);
    assert_eq!(item.kind, CCSDS_USLP_STREAM_ACCEPTED);
    assert_eq!(item.discard_reason, CCSDS_USLP_DISCARD_NONE);
    assert_eq!(item.range.len, len);
    assert_eq!(offset, len);

    // Test (e): a wrong FECF discards the frame.
    frame[len - 1] ^= 1;
    let (rc, offset, item) = step(&frame[..len], &raw mut det);
    assert_eq!(rc, CCSDS_OK);
    assert_eq!(item.kind, CCSDS_USLP_STREAM_DISCARDED);
    assert_eq!(item.discard_reason, CCSDS_USLP_DISCARD_FECF_MISMATCH);
    assert_eq!(item.error_code, CCSDS_ERR_CRC_MISMATCH);
    assert_eq!(offset, len);
}

/// A VC with a truncated frame length carries only truncated frames: every C entry point that
/// meets a non-truncated frame on it reports the flag, and the delimiter discards the rest
/// (Annex D1.2.1; USLP-002, USLP-014, USLP-015; OI-48).
#[test]
fn a_vc_with_a_truncated_length_refuses_non_truncated_frames() {
    // req: USLP-002, USLP-014, USLP-015, CABI-020, CABI-021
    let plain = variable();
    let ch = variable_truncated();
    let table = ch.table();
    let payload = [1_u8, 2, 3];
    let ct = ccsds_uslp_content_t {
        tfdf: octet_stream(),
        tfdz: payload.as_ptr(),
        tfdz_len: 3,
        ..ccsds_uslp_content_t::default()
    };
    let fl = fields(4, 0, CCSDS_USLP_KIND_EXPEDITED, 7);
    let mut frame = [0_u8; 64];
    let mut det = detail();
    let (rc, len) = plain.encode(&fl, &ct, &mut frame, &mut det);
    assert_eq!(rc, CCSDS_OK);
    let flag = (
        CCSDS_ERR_INVALID_FIELD,
        CCSDS_FIELD_END_OF_FRAME_PRIMARY_HEADER_FLAG,
    );
    let got = |rc: u32, det: &ccsds_error_detail_t| (rc, det.field);
    // The encoder.
    let mut out = [0_u8; 64];
    let mut det = detail();
    let (rc, _) = ch.encode(&fl, &ct, &mut out, &mut det);
    assert_eq!((got(rc, &det), out), (flag, [0; 64]));
    // The decoder.
    let mut view = ccsds_uslp_frame_t::default();
    let mut det = detail();
    // SAFETY: every pointer is to a live local or table, with its length.
    let rc = unsafe {
        ccsds_uslp_decode(
            frame.as_ptr(),
            len,
            table.as_ptr(),
            CCSDS_MODE_STRICT,
            &raw mut view,
            &raw mut det,
        )
    };
    assert_eq!(got(rc, &det), flag);
    // The stream intake: discarded, reason NON_TRUNCATED_FRAME_NOT_ALLOWED.
    let mut item = ccsds_uslp_stream_item_t::default();
    let mut det = detail();
    let mut offset = 0;
    // SAFETY: as above.
    let rc = unsafe {
        ccsds_uslp_stream_next(
            frame.as_ptr(),
            len,
            &raw mut offset,
            table.as_ptr(),
            usize::MAX,
            CCSDS_MODE_STRICT,
            &raw mut item,
            &raw mut det,
        )
    };
    assert_eq!(rc, CCSDS_OK);
    assert_eq!(
        (
            item.kind,
            item.discard_reason,
            item.range.offset,
            item.range.len,
            offset
        ),
        (
            CCSDS_USLP_STREAM_DISCARDED,
            CCSDS_USLP_DISCARD_NON_TRUNCATED_FRAME_NOT_ALLOWED,
            0,
            len,
            len,
        )
    );
    // The length of the frame that starts the prefix.
    let mut n = 0;
    let mut det = detail();
    // SAFETY: as above.
    let rc = unsafe {
        ccsds_uslp_peek_length(
            frame.as_ptr(),
            len,
            table.as_ptr(),
            &raw mut n,
            &raw mut det,
        )
    };
    assert_eq!(got(rc, &det), flag);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "both generator forms, against the Rust encoder"
)]
fn encode_oid_takes_a_generator_handle() {
    // req: USLP-009, CMN-021, CMN-022, CABI-022, CABI-032, GEN-042
    let ch = fixed();
    let table = ch.table();
    let iz = [0xAA_u8, 0xBB];
    let ct = ccsds_uslp_content_t {
        insert_zone: iz.as_ptr(),
        insert_zone_len: 2,
        ..ccsds_uslp_content_t::default()
    };
    let mut storage = [
        ccsds_oid_generator_t {
            words: [0; CCSDS_OID_GENERATOR_WORDS],
        },
        ccsds_oid_generator_t {
            words: [0; CCSDS_OID_GENERATOR_WORDS],
        },
    ];
    let handles = [&raw mut storage[0], &raw mut storage[1]];
    for (h, form) in handles
        .into_iter()
        .zip([CCSDS_OID_FIBONACCI, CCSDS_OID_GALOIS])
    {
        // SAFETY: `h` points to live storage.
        let rc = unsafe { ccsds_oid_generator_init(h, form, null_mut()) };
        assert_eq!(rc, CCSDS_OK);
    }
    let oid = |fl: &ccsds_uslp_fields_t,
               ct: &ccsds_uslp_content_t,
               hd: *mut ccsds_oid_generator_t,
               out: *mut u8| {
        let mut len = 0;
        // SAFETY: every pointer is to a live local, table, or struct; `out` points to 64 live
        // octets; `hd` is a handle into live storage or invalid.
        let rc = unsafe {
            ccsds_uslp_encode_oid(
                table.as_ptr(),
                fl,
                ct,
                hd,
                out,
                64,
                &raw mut len,
                null_mut(),
            )
        };
        (rc, len)
    };
    let fl = fields(CCSDS_USLP_OID_VCID, 0, CCSDS_USLP_KIND_EXPEDITED, 0);
    // Rejected, and no generator advances: a MAP ID other than 0, a TFDZ in the content
    // struct, and an output inside the generator's storage.
    let mut frames = [[0_u8; 64]; 2];
    for (i, &hd) in handles.iter().enumerate() {
        assert_eq!(
            oid(
                &fields(63, 1, CCSDS_USLP_KIND_EXPEDITED, 0),
                &ct,
                hd,
                frames[i].as_mut_ptr()
            )
            .0,
            CCSDS_ERR_INVALID_FIELD
        );
        let with_tfdz = ccsds_uslp_content_t {
            tfdz: iz.as_ptr(),
            tfdz_len: 2,
            ..ct
        };
        assert_eq!(
            oid(&fl, &with_tfdz, hd, frames[i].as_mut_ptr()).0,
            CCSDS_ERR_INVALID_FIELD
        );
        let in_storage = handles[i].cast::<u8>();
        assert_eq!(oid(&fl, &ct, hd, in_storage).0, CCSDS_ERR_INVALID_FIELD);
    }
    // Both forms give the same frames, from the start of the sequence (CMN-020, CMN-022).
    for _ in 0..2 {
        for (i, &hd) in handles.iter().enumerate() {
            assert_eq!(oid(&fl, &ct, hd, frames[i].as_mut_ptr()), (CCSDS_OK, 64));
        }
        assert_eq!(frames[0], frames[1]);
    }
    let rust = {
        let tbl = metal_ccsds::uslp::VcTable::<4, 4>::new(
            metal_ccsds::uslp::PhysicalChannelConfig::new(
                metal_ccsds::uslp::TransferFrameType::Fixed,
                64,
                2,
                true,
            )
            .unwrap(),
            &[metal_ccsds::uslp::VcConfig::new(
                metal_ccsds::uslp::UslpSpacecraftId::new(0x155).unwrap(),
                metal_ccsds::uslp::UslpVcId::new(63).unwrap(),
                metal_ccsds::uslp::VcParams::new(metal_ccsds::uslp::TransferFrameType::Fixed),
            )
            .unwrap()],
            &[],
        )
        .unwrap();
        let rf = metal_ccsds::uslp::FrameFields {
            spacecraft_id: metal_ccsds::uslp::UslpSpacecraftId::new(0x155).unwrap(),
            source_or_destination: metal_ccsds::uslp::SourceOrDestination::Source,
            vc_id: metal_ccsds::uslp::UslpVcId::new(63).unwrap(),
            map_id: metal_ccsds::uslp::UslpMapId::new(0).unwrap(),
            kind: metal_ccsds::uslp::FrameKind::Expedited,
            vcf_count: 0,
        };
        let mut g = metal_ccsds::core::oid::OidGenerator::new();
        let mut out = [0_u8; 64];
        for _ in 0..2 {
            metal_ccsds::uslp::encode_oid(&tbl, rf, &iz, None, &mut g, &mut out).unwrap();
        }
        out
    };
    assert_eq!(frames[0], rust, "the second frame continues the sequence");
    let mut view = ccsds_uslp_frame_t::default();
    assert_eq!(ch.decode(&frames[0], &mut view), CCSDS_OK);
    assert_eq!(
        (
            view.tfdf.upid,
            view.tfdf.rule,
            usize::from(view.tfdf.pointer)
        ),
        (
            CCSDS_USLP_UPID_ONLY_IDLE_DATA,
            CCSDS_USLP_RULE_SDU_START,
            view.layout.tfdz.len - 1
        )
    );
    // SAFETY: `handles[0]` is a valid handle whose storage is live.
    unsafe { ccsds_oid_generator_deinit(handles[0]) };
    // SAFETY: `handles[1]` is a valid handle whose storage is live.
    unsafe { ccsds_oid_generator_deinit(handles[1]) };
    assert_eq!(
        oid(&fl, &ct, handles[0], frames[0].as_mut_ptr()).0,
        CCSDS_ERR_INVALID_HANDLE
    );
    assert_eq!(
        oid(&fl, &ct, null_mut(), frames[0].as_mut_ptr()).0,
        CCSDS_ERR_INVALID_FIELD
    );
}

#[test]
#[expect(clippy::too_many_lines, reason = "one check per argument")]
fn content_and_fields_are_checked_as_arguments() {
    // req: CABI-022, CABI-011, USLP-007, API-022
    let ch = variable();
    let payload = [1_u8, 2, 3, 4, 5, 6];
    let ct = ccsds_uslp_content_t {
        tfdf: octet_stream(),
        tfdz: payload.as_ptr(),
        tfdz_len: 3,
        ..ccsds_uslp_content_t::default()
    };
    let fl = fields(4, 0, CCSDS_USLP_KIND_EXPEDITED, 0);
    let mut out = [0xEE_u8; 64];
    let mut det = detail();
    assert_eq!(ch.encode(&fl, &ct, &mut out, &mut det).0, CCSDS_OK);
    // Any 5-bit UPID, assigned or not (USLP-007); not above.
    for upid in [0b01001, 0b11110] {
        let u = ccsds_uslp_content_t {
            tfdf: ccsds_uslp_tfdf_t { upid, ..ct.tfdf },
            ..ct
        };
        assert_eq!(ch.encode(&fl, &u, &mut out, &mut det).0, CCSDS_OK);
    }
    let mut zone = [0xEE_u8; 64];
    let checks = [
        (
            ccsds_uslp_content_t {
                tfdf: ccsds_uslp_tfdf_t {
                    upid: CCSDS_USLP_UPID_MAX + 1,
                    ..ct.tfdf
                },
                ..ct
            },
            fl,
            CCSDS_ERR_OUT_OF_RANGE,
            CCSDS_FIELD_UPID,
        ),
        (
            ccsds_uslp_content_t {
                tfdf: ccsds_uslp_tfdf_t { rule: 8, ..ct.tfdf },
                ..ct
            },
            fl,
            CCSDS_ERR_INVALID_FIELD,
            0,
        ),
        (
            ccsds_uslp_content_t {
                ocf: payload.as_ptr(),
                ocf_len: 3,
                ..ct
            },
            fl,
            CCSDS_ERR_INVALID_FIELD,
            0,
        ),
        (
            ct,
            fields(4, 16, CCSDS_USLP_KIND_EXPEDITED, 0),
            CCSDS_ERR_OUT_OF_RANGE,
            CCSDS_FIELD_MAP_ID,
        ),
        (
            ct,
            fields(64, 0, CCSDS_USLP_KIND_EXPEDITED, 0),
            CCSDS_ERR_OUT_OF_RANGE,
            CCSDS_FIELD_VC_ID,
        ),
        (ct, fields(4, 0, 3, 0), CCSDS_ERR_INVALID_FIELD, 0),
    ];
    for (content, fl, status, field) in checks {
        let mut det = detail();
        assert_eq!(ch.encode(&fl, &content, &mut zone, &mut det).0, status);
        assert_eq!(det.field, field);
        assert_eq!(zone, [0xEE; 64], "out unchanged (API-022)");
    }
    // An output overlapping the TFDZ.
    let mut buf = [0_u8; 64];
    let buf_ptr = buf.as_mut_ptr();
    let overlapping = ccsds_uslp_content_t {
        tfdz: buf_ptr.wrapping_add(10).cast_const(),
        tfdz_len: 3,
        ..ct
    };
    assert_eq!(
        ch.encode_raw(&fl, &overlapping, buf_ptr, buf.len(), &mut det)
            .0,
        CCSDS_ERR_INVALID_FIELD
    );
    // NULL fields and content.
    let table = ch.table();
    let mut len = 0;
    // SAFETY: every pointer is to a live local or table, or NULL.
    let rc = unsafe {
        ccsds_uslp_encode(
            table.as_ptr(),
            null(),
            &raw const ct,
            out.as_mut_ptr(),
            64,
            &raw mut len,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // SAFETY: as above.
    let rc = unsafe {
        ccsds_uslp_encode(
            table.as_ptr(),
            &raw const fl,
            null(),
            out.as_mut_ptr(),
            64,
            &raw mut len,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // The decoder agrees with the Rust one on the encoded frame.
    let (rc, len) = ch.encode(&fl, &ct, &mut out, &mut det);
    assert_eq!(rc, CCSDS_OK);
    let rust = metal_ccsds::uslp::UslpFrame::decode(&out[..len], &rust_variable()).unwrap();
    let mut view = ccsds_uslp_frame_t::default();
    assert_eq!(ch.decode(&out[..len], &mut view), CCSDS_OK);
    assert_eq!(view.layout.tfdz.len, rust.tfdz().len());
    assert_eq!(
        view.vcf_count_len, 1,
        "the expedited VCF Count Length of VC 4"
    );
}

#[test]
fn the_uslp_stream_intake_pipeline() {
    // req: USLP-014, USLP-015, CABI-012, CABI-022
    let ch = variable();
    let table = ch.table();
    let data = [0x10, 0x20, 0x30];
    let ct = ccsds_uslp_content_t {
        tfdf: octet_stream(),
        tfdz: data.as_ptr(),
        tfdz_len: data.len(),
        ..ccsds_uslp_content_t::default()
    };
    let fl = fields(4, 0, CCSDS_USLP_KIND_EXPEDITED, 7);
    let mut frame = [0_u8; 64];
    let mut det = detail();
    let (rc, len) = ch.encode(&fl, &ct, &mut frame, &mut det);
    assert_eq!(rc, CCSDS_OK);

    let mut unit = frame[..len].to_vec();
    unit.extend_from_slice(&frame[..len]);
    unit.extend_from_slice(&[0x55, 0x55, 0x55]);

    let mut offset = 0;
    let mut item = ccsds_uslp_stream_item_t::default();
    // SAFETY: pointers point to valid stack, table, and slice buffers.
    let rc = unsafe {
        ccsds_uslp_stream_next(
            unit.as_ptr(),
            unit.len(),
            &raw mut offset,
            table.as_ptr(),
            usize::MAX,
            CCSDS_MODE_STRICT,
            &raw mut item,
            null_mut(),
        )
    };
    assert_eq!(
        (rc, item.kind, item.range.offset, item.range.len, offset),
        (CCSDS_OK, CCSDS_USLP_STREAM_ACCEPTED, 0, len, len)
    );
    assert_eq!(item.frame.channel.scid, 0x155);

    // SAFETY: pointers point to valid stack, table, and slice buffers.
    let rc = unsafe {
        ccsds_uslp_stream_next(
            unit.as_ptr(),
            unit.len(),
            &raw mut offset,
            table.as_ptr(),
            usize::MAX,
            CCSDS_MODE_STRICT,
            &raw mut item,
            null_mut(),
        )
    };
    assert_eq!(
        (rc, item.kind, item.range.offset, item.range.len, offset),
        (CCSDS_OK, CCSDS_USLP_STREAM_ACCEPTED, len, len, len * 2)
    );

    // SAFETY: pointers point to valid stack, table, and slice buffers.
    let rc = unsafe {
        ccsds_uslp_stream_next(
            unit.as_ptr(),
            unit.len(),
            &raw mut offset,
            table.as_ptr(),
            usize::MAX,
            CCSDS_MODE_STRICT,
            &raw mut item,
            null_mut(),
        )
    };
    assert_eq!(
        (
            rc,
            item.kind,
            item.range.offset,
            item.range.len,
            item.discard_reason,
            offset
        ),
        (
            CCSDS_OK,
            CCSDS_USLP_STREAM_DISCARDED,
            len * 2,
            3,
            CCSDS_USLP_DISCARD_FILL,
            unit.len()
        )
    );

    // SAFETY: pointers point to valid stack, table, and slice buffers.
    let rc = unsafe {
        ccsds_uslp_stream_next(
            unit.as_ptr(),
            unit.len(),
            &raw mut offset,
            table.as_ptr(),
            usize::MAX,
            CCSDS_MODE_STRICT,
            &raw mut item,
            null_mut(),
        )
    };
    assert_eq!(
        (rc, item.kind, item.range.len, offset),
        (CCSDS_OK, CCSDS_USLP_STREAM_END, 0, unit.len())
    );
}

#[test]
fn stream_rejects_overlapping_pointers() {
    // req: CABI-022
    let ch = variable();
    let table = ch.table();
    let unit = [0xC0_u8, 0x15, 0x58, 0x85, 0xE5, 1, 2, 3, 4, 5, 6, 7];
    let mut item = ccsds_uslp_stream_item_t::default();

    // 1. offset pointing into unit buffer is rejected
    let mut buffer = [0_usize; 8];
    // The mutable pointer first, the other derived from it: a later borrow of `buffer` would end
    // an earlier one (Stacked Borrows).
    let offset_ptr = buffer.as_mut_ptr();
    let unit_ptr = offset_ptr.cast::<u8>().cast_const();
    // SAFETY: pointers point to valid aligned stack buffer and table.
    let rc = unsafe {
        ccsds_uslp_stream_next(
            unit_ptr,
            buffer.len().saturating_mul(core::mem::size_of::<usize>()),
            offset_ptr,
            table.as_ptr(),
            usize::MAX,
            CCSDS_MODE_STRICT,
            &raw mut item,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);

    // 2. out overlapping offset is rejected (e.g. &item.offset as offset and &item as out)
    // SAFETY: pointers point to valid stack item and table.
    let rc = unsafe {
        ccsds_uslp_stream_next(
            unit.as_ptr(),
            unit.len(),
            &raw mut item.range.offset,
            table.as_ptr(),
            usize::MAX,
            CCSDS_MODE_STRICT,
            &raw mut item,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
}

#[test]
fn fill_above_max_fill_is_reported_as_leftover_fill() {
    // req: USLP-015, CABI-012, CABI-022
    // OI-47: the rest that starts no valid header is CCSDS_USLP_DISCARD_FILL up to `max_fill`
    // octets and CCSDS_USLP_DISCARD_LEFTOVER_FILL above it; both take all of the rest, in both
    // modes. `usize::MAX` is no bound, and 0 reports every octet of fill as leftover. The two
    // items name different fields: Fill the Frame Data Field, LeftoverFill the Frame Length.
    let ch = variable();
    let table = ch.table();
    let unit = [0x55_u8; 7];
    for mode in [CCSDS_MODE_STRICT, CCSDS_MODE_LENIENT] {
        for (max_fill, want, field) in [
            (6, CCSDS_USLP_DISCARD_LEFTOVER_FILL, CCSDS_FIELD_FRAME_LEN),
            (7, CCSDS_USLP_DISCARD_FILL, CCSDS_FIELD_FRAME_DATA_FIELD),
            (
                usize::MAX,
                CCSDS_USLP_DISCARD_FILL,
                CCSDS_FIELD_FRAME_DATA_FIELD,
            ),
            (0, CCSDS_USLP_DISCARD_LEFTOVER_FILL, CCSDS_FIELD_FRAME_LEN),
        ] {
            let mut offset = 0;
            let mut item = ccsds_uslp_stream_item_t::default();
            // SAFETY: pointers point to valid stack, table, and slice buffers.
            let rc = unsafe {
                ccsds_uslp_stream_next(
                    unit.as_ptr(),
                    unit.len(),
                    &raw mut offset,
                    table.as_ptr(),
                    max_fill,
                    mode,
                    &raw mut item,
                    null_mut(),
                )
            };
            assert_eq!(
                (
                    rc,
                    item.kind,
                    item.range.len,
                    item.discard_reason,
                    item.error_field,
                    offset
                ),
                (
                    CCSDS_OK,
                    CCSDS_USLP_STREAM_DISCARDED,
                    7,
                    want,
                    field,
                    unit.len()
                ),
                "mode {mode} max_fill {max_fill}"
            );
        }
    }
    assert_eq!(CCSDS_USLP_DISCARD_LEFTOVER_FILL, 23);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "straight-line table handle lifecycle and overlap checks"
)]
fn table_handle_lifecycle_and_overlap() {
    // req: CABI-031, CABI-032, CABI-022
    assert_eq!(size_of::<ccsds_uslp_table_t>(), 8 * CCSDS_USLP_TABLE_WORDS);
    assert_eq!(align_of::<ccsds_uslp_table_t>(), align_of::<u64>());
    let ch = variable();
    let payload = [1_u8, 2, 3];
    let ct = ccsds_uslp_content_t {
        tfdf: octet_stream(),
        tfdz: payload.as_ptr(),
        tfdz_len: 3,
        ..ccsds_uslp_content_t::default()
    };
    let fl = fields(4, 0, CCSDS_USLP_KIND_EXPEDITED, 7);
    let mut frame = [0_u8; 64];
    let mut det = detail();
    let (rc, frame_len) = ch.encode(&fl, &ct, &mut frame, &mut det);
    assert_eq!(rc, CCSDS_OK);
    let mut view = ccsds_uslp_frame_t::default();
    let mut pair = [
        ccsds_uslp_table_t {
            words: [0; CCSDS_USLP_TABLE_WORDS],
        },
        ccsds_uslp_table_t {
            words: [0; CCSDS_USLP_TABLE_WORDS],
        },
    ];
    let h = pair.as_mut_ptr();
    for bad in [null_mut(), h.wrapping_byte_add(4)] {
        // SAFETY: NULL or misaligned storage is rejected before any write.
        let rc = unsafe {
            ccsds_uslp_table_init(
                bad,
                &raw const ch.pc,
                ch.vcs.as_ptr(),
                ch.vcs.len(),
                ch.maps.as_ptr(),
                ch.maps.len(),
                null_mut(),
            )
        };
        assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    }
    // NULL handle -> INVALID_FIELD (CABI-022); zeroed storage -> INVALID_HANDLE (CABI-032).
    // SAFETY: NULL handle is rejected before any read; `frame` and `view` are live locals.
    let rc = unsafe {
        ccsds_uslp_decode(
            frame.as_ptr(),
            frame_len,
            null(),
            CCSDS_MODE_STRICT,
            &raw mut view,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // SAFETY: `h` is zero-initialized storage; `frame` and `view` are live locals.
    let rc = unsafe {
        ccsds_uslp_decode(
            frame.as_ptr(),
            frame_len,
            h,
            CCSDS_MODE_STRICT,
            &raw mut view,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_HANDLE);
    // SAFETY: `h` and `ch` pointers are live and valid.
    let rc = unsafe {
        ccsds_uslp_table_init(
            h,
            &raw const ch.pc,
            ch.vcs.as_ptr(),
            ch.vcs.len(),
            ch.maps.as_ptr(),
            ch.maps.len(),
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_OK);
    // Copied storage is foreign.
    // SAFETY: offset 1 is within the 2-element `pair` array.
    let moved = unsafe { h.add(1) };
    // SAFETY: `h` and `moved` are non-overlapping elements of `pair`.
    unsafe { core::ptr::copy_nonoverlapping(h, moved, 1) };
    // SAFETY: `moved` has an initialized tag copied from `h`; address mismatch is rejected.
    let rc = unsafe {
        ccsds_uslp_decode(
            frame.as_ptr(),
            frame_len,
            moved,
            CCSDS_MODE_STRICT,
            &raw mut view,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_HANDLE);
    // Output overlapping the table storage is rejected.
    let mut n = 0_usize;
    // SAFETY: output overlapping `h` is rejected before any write.
    let rc = unsafe {
        ccsds_uslp_encode(
            h,
            &raw const fl,
            &raw const ct,
            h.cast::<u8>(),
            64,
            &raw mut n,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // Deinitialized storage -> INVALID_HANDLE; NULL deinit is a no-op.
    // SAFETY: `h` is a valid handle.
    unsafe { ccsds_uslp_table_deinit(h) };
    // SAFETY: `h` has been deinitialized; dead tag is rejected.
    let rc = unsafe {
        ccsds_uslp_decode(
            frame.as_ptr(),
            frame_len,
            h,
            CCSDS_MODE_STRICT,
            &raw mut view,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_HANDLE);
    // SAFETY: NULL is ignored by `deinit`.
    unsafe { ccsds_uslp_table_deinit(null_mut()) };
}
