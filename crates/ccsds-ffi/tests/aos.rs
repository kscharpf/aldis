//! The contract of the AOS part of the C ABI, called as a C caller calls it: the virtual
//! channel arrays of one master channel (M2 plan D14, c-abi.md §11), the frame
//! decoder with the master channel's layouts (API-070), the FHEC and data unit decoders, the
//! one-shot encoders (API-023), and the argument checks (CABI-022) the vectors do not reach.
#![expect(unsafe_code, reason = "the tests call the C ABI")]

use core::ptr::{null, null_mut};

use ccsds_ffi::aos::*;
use ccsds_ffi::error::*;
use ccsds_ffi::field::{
    CCSDS_FIELD_BITSTREAM_DATA_POINTER, CCSDS_FIELD_DATA_FIELD_CONTENT,
    CCSDS_FIELD_FIRST_HEADER_POINTER, CCSDS_FIELD_FRAME_LEN, CCSDS_FIELD_SPACECRAFT_ID,
    CCSDS_FIELD_VC_ID,
};
use ccsds_ffi::oid::*;
use ccsds_ffi::{CCSDS_MODE_LENIENT, CCSDS_MODE_STRICT, ccsds_error_detail_t};
use metal_ccsds::aos::{AosEdition, Bpdu, Mpdu};

fn detail() -> ccsds_error_detail_t {
    ccsds_error_detail_t::default()
}

/// 40-octet frames with the FHEC, a 4-octet Insert Zone, and an FECF, on SCID 0x0AB.
const fn mc() -> ccsds_aos_mc_config_t {
    ccsds_aos_mc_config_t {
        scid: 0x0AB,
        pc: ccsds_aos_config_t {
            fhec: 1,
            fecf: 1,
            edition: CCSDS_AOS_EDITION_ISSUE5,
            frame_len: 40,
            insert_zone_len: 4,
        },
    }
}

/// VC 0 carries `M_PDUs` with an OCF and SDLS 2/1, VC 1 `B_PDUs`, VC 2 `VCA_SDUs`.
const fn vcs() -> [ccsds_aos_vc_config_t; 3] {
    let vc = ccsds_aos_vc_config_t {
        vcid: 0,
        content: CCSDS_AOS_CONTENT_MPDU,
        ocf: 1,
        security_header_len: 2,
        security_trailer_len: 1,
    };
    let plain = ccsds_aos_vc_config_t {
        ocf: 0,
        security_header_len: 0,
        security_trailer_len: 0,
        ..vc
    };
    [
        vc,
        ccsds_aos_vc_config_t {
            vcid: 1,
            content: CCSDS_AOS_CONTENT_BPDU,
            ..plain
        },
        ccsds_aos_vc_config_t {
            vcid: 2,
            content: CCSDS_AOS_CONTENT_VCA_SDU,
            ..plain
        },
    ]
}

const fn fields(vcid: u8, pointer: u8, pointer_value: u16) -> ccsds_aos_fields_t {
    ccsds_aos_fields_t {
        vcid,
        vc_frame_count: 0x12_3456,
        replay_flag: 1,
        cycle_use_flag: 1,
        cycle: 9,
        pointer,
        pointer_value,
    }
}

struct AosTable(Box<ccsds_aos_table_t>);

impl AosTable {
    fn new(mc: &ccsds_aos_mc_config_t, vcs: &[ccsds_aos_vc_config_t]) -> Self {
        let mut storage = Box::new(ccsds_aos_table_t {
            words: [0; CCSDS_AOS_TABLE_WORDS],
        });
        // SAFETY: every pointer is to live storage or slices.
        let status = unsafe {
            ccsds_aos_table_init(&raw mut *storage, mc, vcs.as_ptr(), vcs.len(), null_mut())
        };
        assert_eq!(status, CCSDS_OK);
        Self(storage)
    }

    fn as_ptr(&self) -> *const ccsds_aos_table_t {
        &raw const *self.0
    }
}

impl Drop for AosTable {
    fn drop(&mut self) {
        // SAFETY: `self.0` was initialized by `ccsds_aos_table_init`.
        unsafe { ccsds_aos_table_deinit(&raw mut *self.0) };
    }
}

fn check_mc(
    mc: &ccsds_aos_mc_config_t,
    vcs: *const ccsds_aos_vc_config_t,
    vc_count: usize,
    err: *mut ccsds_error_detail_t,
) -> u32 {
    let mut storage = ccsds_aos_table_t {
        words: [0; CCSDS_AOS_TABLE_WORDS],
    };
    // SAFETY: `storage` and `mc` are live; `vcs` is NULL or points to `vc_count` live structs;
    // `err` is NULL or points to a live detail struct.
    let status = unsafe { ccsds_aos_table_init(&raw mut storage, mc, vcs, vc_count, err) };
    if status == CCSDS_OK {
        // SAFETY: `storage` was just initialized by `ccsds_aos_table_init`.
        unsafe { ccsds_aos_table_deinit(&raw mut storage) };
    }
    status
}

/// A frame of VC 0: Insert Zone `11…`, Security Header `A5…`, Packet Zone `D0…`, Security
/// Trailer `5A`, OCF `01000000`, from `ccsds_aos_encode`.
fn sdls_frame() -> Vec<u8> {
    let table = AosTable::new(&mc(), &vcs());
    let f = fields(0, CCSDS_AOS_POINTER_STARTS_AT, 3);
    let mut frame = vec![0xEE_u8; 40];
    let (iz, sh, zone, st, ocf) = (
        [0x11_u8; 4],
        [0xA5_u8; 2],
        [0xD0_u8; 17],
        [0x5A_u8; 1],
        [0x01_u8, 0, 0, 0],
    );
    let content = ccsds_aos_content_t {
        insert_zone: iz.as_ptr(),
        insert_zone_len: 4,
        security_header: sh.as_ptr(),
        security_header_len: 2,
        zone: zone.as_ptr(),
        zone_len: 17,
        security_trailer: st.as_ptr(),
        security_trailer_len: 1,
        ocf: ocf.as_ptr(),
        ocf_len: 4,
    };
    let mut n = 0;
    // SAFETY: every pointer is to a live local or table.
    unsafe {
        assert_eq!(
            ccsds_aos_encode(
                table.as_ptr(),
                &raw const f,
                &raw const content,
                frame.as_mut_ptr(),
                40,
                &raw mut n,
                null_mut()
            ),
            CCSDS_OK
        );
        assert_eq!(n, 40);
    }
    frame
}

#[test]
fn vc_arrays_are_c_arrays() {
    // req: CABI-022, API-040, AOS-020
    let mc = mc();
    let check = |vcs: *const ccsds_aos_vc_config_t, n: usize| check_mc(&mc, vcs, n, null_mut());
    let base = vcs();
    assert_eq!(check(base.as_ptr(), 3), CCSDS_OK);
    // A master channel with no virtual channel receives nothing (OI-55).
    assert_eq!(check(null(), 0), CCSDS_ERR_INVALID_CONFIG);
    assert_eq!(check(null(), 1), CCSDS_ERR_INVALID_FIELD);
    // A misaligned array, and a count whose array would wrap the address space.
    let words = [0_u32; 8];
    let misaligned = words.as_ptr().cast::<u8>().wrapping_add(1).cast();
    assert_eq!(check(misaligned, 1), CCSDS_ERR_INVALID_FIELD);
    assert_eq!(
        check(base.as_ptr(), usize::MAX / 4),
        CCSDS_ERR_INVALID_FIELD
    );
    // The embedded physical channel's edition and flags take only their constants (CABI-010).
    for small in [
        ccsds_aos_mc_config_t {
            pc: ccsds_aos_config_t {
                edition: 2,
                ..mc.pc
            },
            ..mc
        },
        ccsds_aos_mc_config_t {
            pc: ccsds_aos_config_t { fhec: 2, ..mc.pc },
            ..mc
        },
    ] {
        let r = check_mc(&small, base.as_ptr(), 3, null_mut());
        assert_eq!(r, CCSDS_ERR_INVALID_FIELD);
    }
}

#[test]
fn a_master_channel_holds_vcids_0_to_62() {
    // req: API-040, GEN-011, GEN-060, CABI-030
    let mut mc = mc();
    mc.pc.fhec = 0;
    mc.pc.insert_zone_len = 0;
    let one = ccsds_aos_vc_config_t {
        content: CCSDS_AOS_CONTENT_VCA_SDU,
        ..ccsds_aos_vc_config_t::default()
    };
    let mut all: Vec<ccsds_aos_vc_config_t> = (0..=62_u8)
        .map(|vcid| ccsds_aos_vc_config_t { vcid, ..one })
        .collect();
    let check = |vcs: &[ccsds_aos_vc_config_t]| {
        let mut d = detail();
        let r = check_mc(&mc, vcs.as_ptr(), vcs.len(), &raw mut d);
        (r, d.field)
    };
    assert_eq!(
        check(&all).0,
        CCSDS_OK,
        "every data VCID: no capacity limit"
    );
    // One more names a VCID twice, however long the array (732.0 Table 5-3).
    all.push(ccsds_aos_vc_config_t { vcid: 7, ..one });
    assert_eq!(check(&all), (CCSDS_ERR_INVALID_CONFIG, CCSDS_FIELD_VC_ID));
    all.extend((0..10_u8).map(|vcid| ccsds_aos_vc_config_t { vcid, ..one }));
    assert_eq!(check(&all), (CCSDS_ERR_INVALID_CONFIG, CCSDS_FIELD_VC_ID));
    // A struct that does not parse fails first, wherever it lies.
    all.push(ccsds_aos_vc_config_t { content: 9, ..one });
    assert_eq!(check(&all).0, CCSDS_ERR_INVALID_FIELD);
    // VCID 63 is the OID frames' (Table 5-3 note 2), 64 does not fit six bits.
    let oid = [ccsds_aos_vc_config_t { vcid: 63, ..one }];
    assert_eq!(check(&oid), (CCSDS_ERR_INVALID_CONFIG, CCSDS_FIELD_VC_ID));
    let wide = [ccsds_aos_vc_config_t { vcid: 64, ..one }];
    assert_eq!(check(&wide), (CCSDS_ERR_OUT_OF_RANGE, CCSDS_FIELD_VC_ID));
    // An SCID above 255 in Issue 4 (AOS-002), or above 1023 in any edition.
    let mut issue4 = mc;
    issue4.pc.edition = CCSDS_AOS_EDITION_ISSUE4;
    issue4.scid = 256;
    let mut d = detail();
    let r = check_mc(&issue4, oid.as_ptr(), 0, &raw mut d);
    assert_eq!(
        (r, d.field),
        (CCSDS_ERR_INVALID_CONFIG, CCSDS_FIELD_VC_ID),
        "no VC: rejected before the SCID is held to the edition"
    );
    let first = [one];
    let r = check_mc(&issue4, first.as_ptr(), 1, &raw mut d);
    assert_eq!(
        (r, d.field),
        (CCSDS_ERR_INVALID_CONFIG, CCSDS_FIELD_SPACECRAFT_ID)
    );
    let wide_scid = ccsds_aos_mc_config_t { scid: 1024, ..mc };
    let r = check_mc(&wide_scid, first.as_ptr(), 1, &raw mut d);
    assert_eq!(
        (r, d.field),
        (CCSDS_ERR_OUT_OF_RANGE, CCSDS_FIELD_SPACECRAFT_ID)
    );
}

#[test]
#[expect(clippy::too_many_lines, reason = "one check per lookup rule")]
#[expect(
    clippy::cognitive_complexity,
    reason = "sequential test assertions covering AOS decoder lookup rules"
)]
fn the_decoder_takes_the_master_channels_vcs() {
    // req: AOS-010, AOS-014, AOS-016, AOS-017, API-070, API-072, CABI-012
    let (mc, vcs) = (mc(), vcs());
    let frame = sdls_frame();
    let decode =
        |bytes: &[u8], mc: &ccsds_aos_mc_config_t, vcs: &[ccsds_aos_vc_config_t], mode: u32| {
            let mut view = ccsds_aos_frame_t::default();
            let mut d = detail();
            let mut storage = ccsds_aos_table_t {
                words: [0; CCSDS_AOS_TABLE_WORDS],
            };
            // SAFETY: `storage`, `mc`, `vcs`, and `d` are live locals or slices.
            let init = unsafe {
                ccsds_aos_table_init(&raw mut storage, mc, vcs.as_ptr(), vcs.len(), &raw mut d)
            };
            if init != CCSDS_OK {
                return (init, d.field, view);
            }
            // SAFETY: `bytes`, `storage`, `view`, and `d` are live locals or slices.
            let status = unsafe {
                ccsds_aos_decode(
                    bytes.as_ptr(),
                    bytes.len(),
                    &raw const storage,
                    mode,
                    &raw mut view,
                    &raw mut d,
                )
            };
            // SAFETY: `storage` was initialized by `ccsds_aos_table_init`.
            unsafe { ccsds_aos_table_deinit(&raw mut storage) };
            (status, d.field, view)
        };
    let (status, _, view) = decode(&frame, &mc, &vcs, CCSDS_MODE_STRICT);
    assert_eq!(status, CCSDS_OK);
    assert_eq!(
        (
            view.header.scid,
            view.header.vcid,
            view.header.vc_frame_count
        ),
        (0x0AB, 0, 0x12_3456)
    );
    assert!(view.header.replay_flag && view.header.cycle_use_flag && view.header.has_fhec);
    assert_eq!(
        (view.header.cycle_field, view.header.corrected_symbols),
        (9, 0)
    );
    assert_eq!(view.header.octets[..6], frame[..6]);
    assert_eq!(view.header.fhec, u16::from_be_bytes([frame[6], frame[7]]));
    assert_eq!(
        (
            view.pdu.content,
            view.pdu.pointer,
            view.pdu.pointer_value,
            view.pdu.pointer_raw
        ),
        (CCSDS_AOS_CONTENT_MPDU, CCSDS_AOS_POINTER_STARTS_AT, 3, 3)
    );
    assert_eq!(
        (
            view.layout.security_header.len,
            view.layout.zone.offset,
            view.layout.ocf.len
        ),
        (2, 16, 4)
    );
    assert!(view.has_fecf);
    assert_eq!(view.fecf, u16::from_be_bytes([frame[38], frame[39]]));
    // A symbol hit in the header is corrected; the FECF is checked over the corrected header.
    let mut hit = frame.clone();
    hit[1] ^= 0x01;
    let (status, _, again) = decode(&hit, &mc, &vcs, CCSDS_MODE_LENIENT);
    assert_eq!(status, CCSDS_OK);
    assert_eq!((again.header.vcid, again.header.corrected_symbols), (0, 1));
    assert_eq!(
        again.header.octets, view.header.octets,
        "the corrected octets"
    );
    // Without SDLS on VC 0 the M_PDU Header would be the Security Header `A5A5`, a pointer
    // beyond the Packet Zone: the layouts are the master channel's (API-070).
    let mut no_sdls = vcs;
    no_sdls[0].security_header_len = 0;
    no_sdls[0].security_trailer_len = 0;
    let (status, field, _) = decode(&frame, &mc, &no_sdls, CCSDS_MODE_STRICT);
    assert_eq!(
        (status, field),
        (CCSDS_ERR_MALFORMED, CCSDS_FIELD_FIRST_HEADER_POINTER)
    );
    // As a VCA_SDU without SDLS, the data field starts after the Insert Zone.
    no_sdls[0].content = CCSDS_AOS_CONTENT_VCA_SDU;
    let (status, _, again) = decode(&frame, &mc, &no_sdls, CCSDS_MODE_STRICT);
    assert_eq!(status, CCSDS_OK);
    assert_eq!(
        (
            again.layout.data.offset,
            again.layout.data.len,
            again.layout.zone.offset,
            again.pdu.pointer
        ),
        (12, 22, 12, CCSDS_AOS_POINTER_NONE)
    );
    // Another SCID, an unknown VC: the decoder reads the frame as opaque octets with no OCF and
    // no SDLS fields, and does not reject it (RS-023).
    let other = ccsds_aos_mc_config_t { scid: 0x0AC, ..mc };
    let (status, _, unknown) = decode(&frame, &other, &vcs, CCSDS_MODE_STRICT);
    assert_eq!(status, CCSDS_OK);
    assert_eq!(unknown.pdu.pointer, CCSDS_AOS_POINTER_NONE);
    let (status, _, unknown) = decode(&frame, &mc, &vcs[1..], CCSDS_MODE_STRICT);
    assert_eq!(status, CCSDS_OK);
    assert_eq!(unknown.pdu.pointer, CCSDS_AOS_POINTER_NONE);
    // An OID frame needs a master channel with a VC, as a `VcTable` does (Table 5-1).
    let mut oid = [0_u8; 40];
    let oid_fields = fields(CCSDS_AOS_OID_VCID, CCSDS_AOS_POINTER_NONE, 0);
    let mut storage = ccsds_oid_generator_t {
        words: [0; CCSDS_OID_GENERATOR_WORDS],
    };
    let generator = &raw mut storage;
    let iz = [0_u8; 4];
    let content = ccsds_aos_content_t {
        insert_zone: iz.as_ptr(),
        insert_zone_len: 4,
        ..ccsds_aos_content_t::default()
    };
    let oid_table = AosTable::new(&mc, &vcs);
    // SAFETY: `generator` points to live storage.
    let rc = unsafe { ccsds_oid_generator_init(generator, CCSDS_OID_FIBONACCI, null_mut()) };
    assert_eq!(rc, CCSDS_OK);
    let mut n = 0;
    // SAFETY: `oid_table`, `oid_fields`, `content`, `generator`, `oid`, and `n` are live locals.
    let rc = unsafe {
        ccsds_aos_encode_oid(
            oid_table.as_ptr(),
            &raw const oid_fields,
            &raw const content,
            generator,
            oid.as_mut_ptr(),
            40,
            &raw mut n,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_OK);
    // SAFETY: `generator` is a valid handle.
    unsafe { ccsds_oid_generator_deinit(generator) };
    let (status, _, again) = decode(&oid, &mc, &vcs, CCSDS_MODE_STRICT);
    assert_eq!(status, CCSDS_OK);
    assert_eq!(
        (again.header.vcid, again.pdu.content, again.pdu.pointer),
        (63, CCSDS_AOS_CONTENT_IDLE_DATA, CCSDS_AOS_POINTER_NONE)
    );
    assert_eq!(
        (
            again.layout.data.offset,
            again.layout.zone.offset,
            again.layout.ocf.len
        ),
        (12, 12, 0)
    );
    assert_eq!(oid[12..16], [0xFF; 4]);
    // A master channel with no VC is not a configuration (AOS-020, OI-55).
    let (status, field, _) = decode(&oid, &mc, &[], CCSDS_MODE_STRICT);
    assert_eq!(
        (status, field),
        (CCSDS_ERR_INVALID_CONFIG, CCSDS_FIELD_VC_ID)
    );
    // The mode takes only its constants.
    assert_eq!(decode(&frame, &mc, &vcs, 7).0, CCSDS_ERR_INVALID_FIELD);
}

#[test]
fn the_header_decodes_alone() {
    // req: AOS-002, AOS-013, AOS-014, API-013, API-014, CABI-012
    let (mc, frame) = (mc(), sdls_frame());
    let mut h = ccsds_aos_header_t::default();
    let mut d = detail();
    // SAFETY: `frame`, `mc.pc`, `h`, and `d` are live locals.
    let rc = unsafe {
        ccsds_aos_header_decode(frame.as_ptr(), 7, &raw const mc.pc, &raw mut h, &raw mut d)
    };
    assert_eq!(rc, CCSDS_ERR_INCOMPLETE);
    assert_eq!(d.needed, 8, "the header with its FHEC");
    // SAFETY: `frame`, `mc.pc`, `h`, and `d` are live locals.
    let rc = unsafe {
        ccsds_aos_header_decode(frame.as_ptr(), 8, &raw const mc.pc, &raw mut h, &raw mut d)
    };
    assert_eq!(rc, CCSDS_OK);
    assert_eq!(
        (h.scid, h.vcid, &h.octets[..], h.has_fhec),
        (0x0AB, 0, &frame[..8], true)
    );
    let mut n = 0;
    // SAFETY: `frame`, `mc.pc`, and `n` are live locals.
    let rc = unsafe {
        ccsds_aos_peek_length(frame.as_ptr(), 1, &raw const mc.pc, &raw mut n, null_mut())
    };
    assert_eq!(rc, CCSDS_OK);
    assert_eq!(n, 40);
    // Three symbols hit: beyond what the FHEC corrects (AOS-014).
    let mut bad = frame.clone();
    bad[0] ^= 0x01;
    bad[1] ^= 0x10;
    bad[5] ^= 0x01;
    // SAFETY: `bad`, `mc.pc`, and `h` are live locals.
    let rc = unsafe {
        ccsds_aos_header_decode(bad.as_ptr(), 8, &raw const mc.pc, &raw mut h, null_mut())
    };
    assert_eq!(rc, CCSDS_ERR_HEADER_UNCORRECTABLE);
    // SAFETY: `bad`, `mc.pc`, and `n` are live locals.
    let rc =
        unsafe { ccsds_aos_peek_length(bad.as_ptr(), 8, &raw const mc.pc, &raw mut n, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_HEADER_UNCORRECTABLE);
    // SAFETY: NULL output pointer is rejected before any write.
    let rc = unsafe {
        ccsds_aos_header_decode(frame.as_ptr(), 8, &raw const mc.pc, null_mut(), null_mut())
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
}

#[test]
fn the_fhec_takes_whole_headers() {
    // req: AOS-013, AOS-014, CABI-022
    let frame = sdls_frame();
    let mut fhec = 0_u16;
    let mut c = ccsds_aos_corrected_header_t::default();
    // SAFETY: `frame` and `fhec` are live locals.
    let rc = unsafe { ccsds_aos_fhec_encode(frame.as_ptr(), 6, &raw mut fhec, null_mut()) };
    assert_eq!(rc, CCSDS_OK);
    assert_eq!(fhec.to_be_bytes(), [frame[6], frame[7]]);
    for len in [5, 8] {
        // SAFETY: `frame` and `fhec` are live locals; wrong length is rejected.
        let rc = unsafe { ccsds_aos_fhec_encode(frame.as_ptr(), len, &raw mut fhec, null_mut()) };
        assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    }
    let mut hit = frame[..8].to_vec();
    hit[5] ^= 0x80;
    hit[7] ^= 0x01;
    // SAFETY: `hit` and `c` are live locals.
    let rc = unsafe { ccsds_aos_fhec_decode(hit.as_ptr(), 8, &raw mut c, null_mut()) };
    assert_eq!(rc, CCSDS_OK);
    assert_eq!((&c.octets[..], c.corrected_symbols), (&frame[..8], 2));
    assert_eq!(hit[5], frame[5] ^ 0x80, "the input is not changed");
    for len in [6, 9] {
        // SAFETY: `frame` and `c` are live locals; wrong length is rejected.
        let rc = unsafe { ccsds_aos_fhec_decode(frame.as_ptr(), len, &raw mut c, null_mut()) };
        assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    }
    // SAFETY: NULL with length 0 is rejected as wrong length before any read.
    let rc = unsafe { ccsds_aos_fhec_decode(null(), 0, &raw mut c, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
}

#[test]
fn the_data_units_decode_alone() {
    // req: AOS-003, AOS-017, API-032, GEN-043, CABI-012
    let mut p = ccsds_aos_pdu_t::default();
    let run = |field: &[u8], edition: Option<u8>, mode: u32, p: &mut ccsds_aos_pdu_t| {
        match edition {
            Some(e) => {
                // SAFETY: `field` and `p` are live slice/local.
                unsafe {
                    ccsds_aos_mpdu_decode(field.as_ptr(), field.len(), e, mode, p, null_mut())
                }
            }
            None => {
                // SAFETY: `field` and `p` are live slice/local.
                unsafe { ccsds_aos_bpdu_decode(field.as_ptr(), field.len(), mode, p, null_mut()) }
            }
        }
    };
    // An Issue 4 M_PDU with its spare set: rejected strictly, flagged leniently.
    let issue4 = [0x08_u8, 0x02, 0xAA, 0xBB, 0xCC];
    assert_eq!(
        run(
            &issue4,
            Some(CCSDS_AOS_EDITION_ISSUE4),
            CCSDS_MODE_STRICT,
            &mut p
        ),
        CCSDS_ERR_RESERVED_VALUE
    );
    assert_eq!(
        run(
            &issue4,
            Some(CCSDS_AOS_EDITION_ISSUE4),
            CCSDS_MODE_LENIENT,
            &mut p
        ),
        CCSDS_OK
    );
    let rust = Mpdu::decode_lenient(&issue4, AosEdition::Issue4Compatible).unwrap();
    assert_eq!(
        (
            p.pointer,
            p.pointer_value,
            p.pointer_raw,
            p.spare,
            p.anomalies
        ),
        (
            CCSDS_AOS_POINTER_STARTS_AT,
            2,
            rust.first_header_pointer(),
            rust.issue4_spare(),
            rust.anomalies().bits()
        )
    );
    assert_eq!(p.anomalies, CCSDS_AOS_ANOMALY_ISSUE4_SPARE_SET);
    // In Issue 5 the same octets are a pointer beyond the zone.
    assert_eq!(
        run(
            &issue4,
            Some(CCSDS_AOS_EDITION_ISSUE5),
            CCSDS_MODE_LENIENT,
            &mut p
        ),
        CCSDS_ERR_MALFORMED
    );
    assert_eq!(
        run(&issue4, Some(2), CCSDS_MODE_STRICT, &mut p),
        CCSDS_ERR_INVALID_FIELD
    );
    // A B_PDU: 2 valid bits of a 1-octet zone, with the spare set in lenient mode.
    let bpdu = [0x40_u8, 0x01, 0xC0];
    assert_eq!(run(&bpdu, None, CCSDS_MODE_LENIENT, &mut p), CCSDS_OK);
    let rust = Bpdu::decode_lenient(&bpdu).unwrap();
    assert_eq!(
        (p.content, p.pointer, p.pointer_value, p.spare, p.anomalies),
        (
            CCSDS_AOS_CONTENT_BPDU,
            CCSDS_AOS_POINTER_VALID_BITS,
            2,
            rust.spare(),
            CCSDS_AOS_ANOMALY_BPDU_SPARE_SET
        )
    );
    assert_eq!(
        run(&bpdu, None, CCSDS_MODE_STRICT, &mut p),
        CCSDS_ERR_RESERVED_VALUE
    );
    assert_eq!(
        run(&bpdu[..2], None, CCSDS_MODE_STRICT, &mut p),
        CCSDS_ERR_MALFORMED
    );
}

#[test]
#[expect(clippy::too_many_lines, reason = "one check per argument rule")]
fn encode_arguments_are_checked() {
    // req: CABI-022, CABI-011, API-022, AOS-017, AOS-019
    let table = AosTable::new(&mc(), &vcs());
    let mpdu_fields = fields(0, CCSDS_AOS_POINTER_STARTS_AT, 3);
    let (iz, sh, zone, st, ocf) = (
        [0x11_u8; 4],
        [0xA5_u8; 2],
        [0xD0_u8; 17],
        [0x5A_u8; 1],
        [1_u8, 0, 0, 0],
    );
    let mut frame = [0_u8; 64];
    let encode = |mpdu_fields: *const ccsds_aos_fields_t,
                  content: *const ccsds_aos_content_t,
                  out: *mut u8,
                  cap: usize| {
        let mut len = 0_usize;
        let mut det = detail();
        // SAFETY: every pointer is to a live local, table, or into `frame`; `content` is NULL or
        // points to a live struct whose buffers are live or into `frame`.
        let r = unsafe {
            ccsds_aos_encode(
                table.as_ptr(),
                mpdu_fields,
                content,
                out,
                cap,
                &raw mut len,
                &raw mut det,
            )
        };
        (r, det.field)
    };
    let content = ccsds_aos_content_t {
        insert_zone: iz.as_ptr(),
        insert_zone_len: 4,
        security_header: sh.as_ptr(),
        security_header_len: 2,
        zone: zone.as_ptr(),
        zone_len: 17,
        security_trailer: st.as_ptr(),
        security_trailer_len: 1,
        ocf: ocf.as_ptr(),
        ocf_len: 4,
    };
    let out = frame.as_mut_ptr();
    assert_eq!(
        encode(&raw const mpdu_fields, &raw const content, out, 40).0,
        CCSDS_OK
    );
    assert_eq!(frame[..40], sdls_frame()[..]);
    assert_eq!(
        encode(&raw const mpdu_fields, null(), out, 40).0,
        CCSDS_ERR_INVALID_FIELD
    );
    assert_eq!(
        encode(null(), &raw const content, out, 40).0,
        CCSDS_ERR_INVALID_FIELD
    );
    // A NULL buffer with a length, and an OCF of neither 0 nor 4 octets (CABI-022).
    for bad in [
        ccsds_aos_content_t {
            zone: null(),
            ..content
        },
        ccsds_aos_content_t {
            ocf_len: 2,
            ..content
        },
    ] {
        assert_eq!(
            encode(&raw const mpdu_fields, &raw const bad, out, 40).0,
            CCSDS_ERR_INVALID_FIELD
        );
    }
    // The output overlapping any buffer of the content (CABI-022).
    let inside = frame.as_ptr().wrapping_add(20);
    for overlapping in [
        ccsds_aos_content_t {
            insert_zone: inside,
            ..content
        },
        ccsds_aos_content_t {
            security_header: inside,
            ..content
        },
        ccsds_aos_content_t {
            zone: inside,
            ..content
        },
        ccsds_aos_content_t {
            security_trailer: inside,
            ..content
        },
        ccsds_aos_content_t {
            ocf: inside,
            ..content
        },
    ] {
        assert_eq!(
            encode(&raw const mpdu_fields, &raw const overlapping, out, 40).0,
            CCSDS_ERR_INVALID_FIELD
        );
    }
    // The fields: flags 0 or 1, a pointer constant, a count of valid bits of 1 to 0x3FFE,
    // checked as the `ValidBitCount` they become (AOS-017).
    for bad in [
        ccsds_aos_fields_t {
            replay_flag: 2,
            ..mpdu_fields
        },
        ccsds_aos_fields_t {
            cycle_use_flag: 2,
            ..mpdu_fields
        },
        ccsds_aos_fields_t {
            pointer: 7,
            ..mpdu_fields
        },
    ] {
        assert_eq!(
            encode(&raw const bad, &raw const content, out, 40).0,
            CCSDS_ERR_INVALID_FIELD
        );
    }
    // A packet offset above 0xFFFD, checked as the `PacketOffset` it becomes (AOS-003).
    let wide = fields(0, CCSDS_AOS_POINTER_STARTS_AT, 0xFFFE);
    assert_eq!(
        encode(&raw const wide, &raw const content, out, 40),
        (CCSDS_ERR_OUT_OF_RANGE, CCSDS_FIELD_FIRST_HEADER_POINTER)
    );
    for bits in [0, CCSDS_AOS_VALID_BITS_MAX + 1] {
        let bad = fields(1, CCSDS_AOS_POINTER_VALID_BITS, bits);
        assert_eq!(
            encode(&raw const bad, &raw const content, out, 40),
            (CCSDS_ERR_OUT_OF_RANGE, CCSDS_FIELD_BITSTREAM_DATA_POINTER)
        );
    }
    // A pointer not of the VC's data unit.
    let bpdu_on_mpdu = fields(0, CCSDS_AOS_POINTER_ALL_VALID, 0);
    assert_eq!(
        encode(&raw const bpdu_on_mpdu, &raw const content, out, 40),
        (CCSDS_ERR_INVALID_FIELD, CCSDS_FIELD_DATA_FIELD_CONTENT)
    );
    // The output too small: nothing written.
    frame.fill(0xEE);
    assert_eq!(
        encode(
            &raw const mpdu_fields,
            &raw const content,
            frame.as_mut_ptr(),
            39
        )
        .0,
        CCSDS_ERR_BUFFER_TOO_SMALL
    );
    assert!(frame.iter().all(|&b| b == 0xEE));
    // The writes through `frame` ended the borrow `out` had (Miri, VER-026).
    let out = frame.as_mut_ptr();
    // VCID 63 is the OID encoder's.
    let oid = fields(63, CCSDS_AOS_POINTER_NONE, 0);
    assert_eq!(
        encode(&raw const oid, &raw const content, out, 40),
        (CCSDS_ERR_INVALID_FIELD, CCSDS_FIELD_VC_ID)
    );
    // NULL `out_len` (CABI-022).
    // SAFETY: every pointer is to a live local or table.
    unsafe {
        assert_eq!(
            ccsds_aos_encode(
                table.as_ptr(),
                &raw const mpdu_fields,
                &raw const content,
                out,
                40,
                null_mut(),
                null_mut()
            ),
            CCSDS_ERR_INVALID_FIELD
        );
    }
    // A B_PDU frame: the zone follows the 2-octet header.
    let b = fields(1, CCSDS_AOS_POINTER_VALID_BITS, 9);
    let b_content = ccsds_aos_content_t {
        insert_zone: iz.as_ptr(),
        insert_zone_len: 4,
        zone: zone.as_ptr(),
        zone_len: 24,
        ..ccsds_aos_content_t::default()
    };
    let big_zone = [0xD0_u8; 24];
    let b_content = ccsds_aos_content_t {
        zone: big_zone.as_ptr(),
        ..b_content
    };
    assert_eq!(
        encode(&raw const b, &raw const b_content, out, 40).0,
        CCSDS_OK
    );
    assert_eq!(
        frame[12..14],
        [0x00, 0x08],
        "pointer 8, the index of the ninth bit"
    );
}

#[test]
#[expect(clippy::too_many_lines, reason = "one check per argument rule")]
fn encode_oid_takes_a_generator_handle() {
    // req: AOS-021, AOS-016, CMN-021, CMN-022, CABI-022, CABI-032, GEN-042, API-020
    let table = AosTable::new(&mc(), &vcs());
    let f = fields(CCSDS_AOS_OID_VCID, CCSDS_AOS_POINTER_NONE, 0);
    let mut storage = ccsds_oid_generator_t {
        words: [0; CCSDS_OID_GENERATOR_WORDS],
    };
    let h = &raw mut storage;
    let mut frame = [0_u8; 40];
    let iz = [0x11_u8; 4];
    let content = ccsds_aos_content_t {
        insert_zone: iz.as_ptr(),
        insert_zone_len: 4,
        ..ccsds_aos_content_t::default()
    };
    let encode = |fl: &ccsds_aos_fields_t,
                  content: &ccsds_aos_content_t,
                  oid: *mut ccsds_oid_generator_t,
                  out: *mut u8,
                  cap: usize| {
        let (mut len, mut det) = (0_usize, detail());
        // SAFETY: `table`, `fl`, and `content` are live; `out` points to `cap` live octets
        // or into the generator's storage; `oid` is a handle into live storage or invalid.
        let status = unsafe {
            ccsds_aos_encode_oid(
                table.as_ptr(),
                fl,
                content,
                oid,
                out,
                cap,
                &raw mut len,
                &raw mut det,
            )
        };
        (status, len, det.field)
    };
    // SAFETY: `h` points to live storage.
    unsafe {
        assert_eq!(
            ccsds_oid_generator_init(h, CCSDS_OID_GALOIS, null_mut()),
            CCSDS_OK
        );
    }
    let p = frame.as_mut_ptr();
    // Rejected without advancing the generator: another VCID, a data unit header.
    let data_vc = fields(2, CCSDS_AOS_POINTER_NONE, 0);
    let (s, _, field) = encode(&data_vc, &content, h, p, 40);
    assert_eq!((s, field), (CCSDS_ERR_INVALID_FIELD, CCSDS_FIELD_VC_ID));
    let with_header = ccsds_aos_fields_t {
        pointer: CCSDS_AOS_POINTER_ONLY_IDLE_DATA,
        ..f
    };
    let (s, _, field) = encode(&with_header, &content, h, p, 40);
    assert_eq!(
        (s, field),
        (CCSDS_ERR_INVALID_FIELD, CCSDS_FIELD_DATA_FIELD_CONTENT)
    );
    // An Insert Zone of another length, and buffers an OID frame does not have.
    let short = ccsds_aos_content_t {
        insert_zone_len: 3,
        ..content
    };
    assert_eq!(encode(&f, &short, h, p, 40).0, CCSDS_ERR_LENGTH_MISMATCH);
    let ocf = [1_u8, 0, 0, 0];
    for forbidden in [
        ccsds_aos_content_t {
            zone: iz.as_ptr(),
            zone_len: 4,
            ..content
        },
        ccsds_aos_content_t {
            security_header: iz.as_ptr(),
            security_header_len: 4,
            ..content
        },
        ccsds_aos_content_t {
            security_trailer: iz.as_ptr(),
            security_trailer_len: 4,
            ..content
        },
        ccsds_aos_content_t {
            ocf: ocf.as_ptr(),
            ocf_len: 4,
            ..content
        },
    ] {
        assert_eq!(encode(&f, &forbidden, h, p, 40).0, CCSDS_ERR_INVALID_FIELD);
    }
    assert_eq!(encode(&f, &content, h, p, 39).0, CCSDS_ERR_BUFFER_TOO_SMALL);
    // The output inside the generator's storage, and inside the Insert Zone.
    let in_storage = h.cast::<u8>().wrapping_add(16);
    assert_eq!(
        encode(&f, &content, h, in_storage, 40).0,
        CCSDS_ERR_INVALID_FIELD
    );
    let overlapping = ccsds_aos_content_t {
        insert_zone: frame.as_ptr().wrapping_add(8),
        ..content
    };
    assert_eq!(
        encode(&f, &overlapping, h, p, 40).0,
        CCSDS_ERR_INVALID_FIELD
    );
    assert_eq!(frame, [0; 40]);
    // None of the failures advanced the generator: this is the start of the sequence.
    assert_eq!(encode(&f, &content, h, p, 40).0, CCSDS_OK);
    assert_eq!(frame[8..12], iz);
    // The first octets of the sequence of 132.0 Annex D (CMN-020), in the Galois form.
    assert_eq!(frame[12..18], [0xFF, 0xFF, 0xFF, 0xFF, 0x6D, 0xB6]);
    assert_eq!(frame[1] & 0x3F, 63, "VCID 63");
    // SAFETY: as above.
    unsafe { ccsds_oid_generator_deinit(h) };
    assert_eq!(encode(&f, &content, h, p, 40).0, CCSDS_ERR_INVALID_HANDLE);
    assert_eq!(
        encode(&f, &content, null_mut(), p, 40).0,
        CCSDS_ERR_INVALID_FIELD
    );
}

#[test]
fn encode_oid_forms_give_the_same_frame() {
    // req: AOS-021, AOS-016, CMN-020, CMN-022, API-020
    let table = AosTable::new(&mc(), &vcs());
    let f = fields(CCSDS_AOS_OID_VCID, CCSDS_AOS_POINTER_NONE, 0);
    let iz = [0x11_u8; 4];
    let content = ccsds_aos_content_t {
        insert_zone: iz.as_ptr(),
        insert_zone_len: 4,
        ..ccsds_aos_content_t::default()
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
    for (h, kind) in handles
        .into_iter()
        .zip([CCSDS_OID_FIBONACCI, CCSDS_OID_GALOIS])
    {
        // SAFETY: `h` points to live storage.
        unsafe {
            assert_eq!(ccsds_oid_generator_init(h, kind, null_mut()), CCSDS_OK);
        }
    }
    let mut previous = [0_u8; 40];
    for round in 0..3 {
        let mut frames = [[0_u8; 40]; 2];
        for (frame, h) in frames.iter_mut().zip(handles) {
            let mut n = 0_usize;
            // SAFETY: every pointer is to a live local, table, or into `frame`.
            let s = unsafe {
                ccsds_aos_encode_oid(
                    table.as_ptr(),
                    &raw const f,
                    &raw const content,
                    h,
                    frame.as_mut_ptr(),
                    40,
                    &raw mut n,
                    null_mut(),
                )
            };
            assert_eq!((s, n), (CCSDS_OK, 40));
        }
        assert_eq!(frames[0], frames[1], "round {round}");
        assert_ne!(frames[0][12..38], previous[12..38], "the sequence goes on");
        previous = frames[0];
    }
    // SAFETY: `handles[0]` is a valid handle whose storage is live.
    unsafe { ccsds_oid_generator_deinit(handles[0]) };
    // SAFETY: `handles[1]` is a valid handle whose storage is live.
    unsafe { ccsds_oid_generator_deinit(handles[1]) };
}

#[test]
fn validate_rejects_a_frame_of_an_unconfigured_channel() {
    // req: AOS-010, AOS-016, API-016, API-017, API-070, RS-023
    let (mc, vcs) = (mc(), vcs());
    let frame = sdls_frame();
    let validate = |mc: &ccsds_aos_mc_config_t, vcs: &[ccsds_aos_vc_config_t], mode: u32| {
        let table = AosTable::new(mc, vcs);
        let mut found = u32::MAX;
        let mut d = detail();
        // SAFETY: every pointer is to a live local, table, or slice.
        let status = unsafe {
            ccsds_aos_validate(
                frame.as_ptr(),
                frame.len(),
                table.as_ptr(),
                mode,
                &raw mut found,
                &raw mut d,
            )
        };
        (status, d.field, found)
    };
    for mode in [CCSDS_MODE_STRICT, CCSDS_MODE_LENIENT] {
        let (status, _, found) = validate(&mc, &vcs, mode);
        assert_eq!((status, found), (CCSDS_OK, 0));
    }
    // The decoder accepts what validate rejects: another SCID, and a VC the table lacks.
    let other = ccsds_aos_mc_config_t { scid: 0x0AC, ..mc };
    let (status, field, _) = validate(&other, &vcs, CCSDS_MODE_STRICT);
    assert_eq!(
        (status, field),
        (CCSDS_ERR_UNKNOWN_CHANNEL, CCSDS_FIELD_SPACECRAFT_ID)
    );
    let (status, field, _) = validate(&mc, &vcs[1..], CCSDS_MODE_LENIENT);
    assert_eq!(
        (status, field),
        (CCSDS_ERR_UNKNOWN_CHANNEL, CCSDS_FIELD_VC_ID)
    );
    // A frame that does not decode fails with the decoder's error.
    let mut bad = frame.clone();
    bad[1] ^= 0x40;
    let table = AosTable::new(&mc, &vcs);
    let mut found = u32::MAX;
    let mut d = detail();
    // SAFETY: as above.
    let status = unsafe {
        ccsds_aos_validate(
            bad.as_ptr(),
            bad.len() - 1,
            table.as_ptr(),
            CCSDS_MODE_STRICT,
            &raw mut found,
            &raw mut d,
        )
    };
    assert_eq!(status, CCSDS_ERR_LENGTH_MISMATCH);
    assert_eq!(d.field, CCSDS_FIELD_FRAME_LEN);
    assert_eq!(found, u32::MAX, "an error leaves anomalies unwritten");
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "straight-line table handle lifecycle and overlap checks"
)]
fn table_handle_lifecycle_and_overlap() {
    // req: CABI-031, CABI-032, CABI-022
    assert_eq!(size_of::<ccsds_aos_table_t>(), 8 * CCSDS_AOS_TABLE_WORDS);
    assert_eq!(align_of::<ccsds_aos_table_t>(), align_of::<u64>());
    let (mc, vcs) = (mc(), vcs());
    let frame = sdls_frame();
    let mut view = ccsds_aos_frame_t::default();
    let mut pair = [
        ccsds_aos_table_t {
            words: [0; CCSDS_AOS_TABLE_WORDS],
        },
        ccsds_aos_table_t {
            words: [0; CCSDS_AOS_TABLE_WORDS],
        },
    ];
    let h = pair.as_mut_ptr();
    for bad in [null_mut(), h.wrapping_byte_add(4)] {
        // SAFETY: NULL or misaligned storage is rejected before any write.
        let rc = unsafe {
            ccsds_aos_table_init(bad, &raw const mc, vcs.as_ptr(), vcs.len(), null_mut())
        };
        assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    }
    // NULL handle -> INVALID_FIELD (CABI-022); zeroed storage -> INVALID_HANDLE (CABI-032).
    // SAFETY: NULL handle is rejected before any read; `frame` and `view` are live locals.
    let rc = unsafe {
        ccsds_aos_decode(
            frame.as_ptr(),
            frame.len(),
            null(),
            CCSDS_MODE_STRICT,
            &raw mut view,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // SAFETY: `h` is zero-initialized storage; `frame` and `view` are live locals.
    let rc = unsafe {
        ccsds_aos_decode(
            frame.as_ptr(),
            frame.len(),
            h,
            CCSDS_MODE_STRICT,
            &raw mut view,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_HANDLE);
    // SAFETY: `h`, `mc`, and `vcs` are live and valid.
    let rc = unsafe { ccsds_aos_table_init(h, &raw const mc, vcs.as_ptr(), vcs.len(), null_mut()) };
    assert_eq!(rc, CCSDS_OK);
    // Copied storage is foreign.
    // SAFETY: offset 1 is within the 2-element `pair` array.
    let moved = unsafe { h.add(1) };
    // SAFETY: `h` and `moved` are non-overlapping elements of `pair`.
    unsafe { core::ptr::copy_nonoverlapping(h, moved, 1) };
    // SAFETY: `moved` has an initialized tag copied from `h`; address mismatch is rejected.
    let rc = unsafe {
        ccsds_aos_decode(
            frame.as_ptr(),
            frame.len(),
            moved,
            CCSDS_MODE_STRICT,
            &raw mut view,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_HANDLE);
    // Output overlapping the table storage is rejected.
    let (iz, sh, zone, st, ocf) = (
        [0x11_u8; 4],
        [0xA5_u8; 2],
        [0xD0_u8; 17],
        [0x5A_u8; 1],
        [0x01_u8, 0, 0, 0],
    );
    let content = ccsds_aos_content_t {
        insert_zone: iz.as_ptr(),
        insert_zone_len: 4,
        security_header: sh.as_ptr(),
        security_header_len: 2,
        zone: zone.as_ptr(),
        zone_len: 17,
        security_trailer: st.as_ptr(),
        security_trailer_len: 1,
        ocf: ocf.as_ptr(),
        ocf_len: 4,
    };
    let f = fields(0, CCSDS_AOS_POINTER_STARTS_AT, 3);
    let mut n = 0_usize;
    // SAFETY: output overlapping `h` is rejected before any write.
    let rc = unsafe {
        ccsds_aos_encode(
            h,
            &raw const f,
            &raw const content,
            h.cast::<u8>(),
            40,
            &raw mut n,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // Deinitialized storage -> INVALID_HANDLE; NULL deinit is a no-op.
    // SAFETY: `h` is a valid handle.
    unsafe { ccsds_aos_table_deinit(h) };
    // SAFETY: `h` has been deinitialized; dead tag is rejected.
    let rc = unsafe {
        ccsds_aos_decode(
            frame.as_ptr(),
            frame.len(),
            h,
            CCSDS_MODE_STRICT,
            &raw mut view,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_HANDLE);
    // SAFETY: NULL is ignored by `deinit`.
    unsafe { ccsds_aos_table_deinit(null_mut()) };
}
