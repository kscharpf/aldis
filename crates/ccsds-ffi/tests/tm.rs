//! The contract of the TM part of the C ABI, called as a C caller calls it: the virtual channel
//! arrays (M2 plan D14), the security layout variants (API-070), the one-shot
//! encoders (API-023), and the argument checks (CABI-022) the vectors do not reach.
#![expect(unsafe_code, reason = "the tests call the C ABI")]

use core::ptr::{null, null_mut};

use ccsds_ffi::error::*;
use ccsds_ffi::field::{
    CCSDS_FIELD_FIRST_HEADER_POINTER, CCSDS_FIELD_FRAME_LEN, CCSDS_FIELD_FSH_LEN,
    CCSDS_FIELD_OCF_FLAG, CCSDS_FIELD_SPACECRAFT_ID, CCSDS_FIELD_SYNC_FLAG, CCSDS_FIELD_VC_ID,
};
use ccsds_ffi::oid::*;
use ccsds_ffi::tm::*;
use ccsds_ffi::{CCSDS_MODE_LENIENT, CCSDS_MODE_STRICT, ccsds_error_detail_t};

fn detail() -> ccsds_error_detail_t {
    ccsds_error_detail_t::default()
}

/// 40-octet frames with an FECF on SCID 677.
const fn mc() -> ccsds_tm_mc_config_t {
    ccsds_tm_mc_config_t {
        scid: 677,
        fsh_len: 0,
        ocf: 0,
        pc: ccsds_tm_config_t {
            fecf: 1,
            frame_len: 40,
        },
    }
}

/// VC 4 carries packets with a Security Header of 6 octets and a Trailer of 8; VC 5 `VCA_SDUs`.
fn vcs() -> [ccsds_tm_vc_config_t; 2] {
    let vc = ccsds_tm_vc_config_t {
        vcid: 4,
        content: CCSDS_TM_CONTENT_PACKETS,
        security_header_len: 6,
        security_trailer_len: 8,
        ..ccsds_tm_vc_config_t::default()
    };
    [
        vc,
        ccsds_tm_vc_config_t {
            vcid: 5,
            content: CCSDS_TM_CONTENT_VCA_SDU,
            security_header_len: 0,
            security_trailer_len: 0,
            ..vc
        },
    ]
}

fn packets(vcid: u8) -> ccsds_tm_fields_t {
    ccsds_tm_fields_t {
        vcid,
        pointer: CCSDS_TM_POINTER_STARTS_AT,
        ..ccsds_tm_fields_t::default()
    }
}

struct TmTable(Box<ccsds_tm_table_t>);

impl TmTable {
    fn new(mc: &ccsds_tm_mc_config_t, vcs: &[ccsds_tm_vc_config_t]) -> Self {
        let mut storage = Box::new(ccsds_tm_table_t {
            words: [0; CCSDS_TM_TABLE_WORDS],
        });
        // SAFETY: every pointer is to live storage or slices.
        let status = unsafe {
            ccsds_tm_table_init(&raw mut *storage, mc, vcs.as_ptr(), vcs.len(), null_mut())
        };
        assert_eq!(status, CCSDS_OK);
        Self(storage)
    }

    fn as_ptr(&self) -> *const ccsds_tm_table_t {
        &raw const *self.0
    }
}

impl Drop for TmTable {
    fn drop(&mut self) {
        // SAFETY: `self.0` was initialized by `ccsds_tm_table_init`.
        unsafe { ccsds_tm_table_deinit(&raw mut *self.0) };
    }
}

/// A frame of VC 4: Security Header `A5…`, data `D0…`, Security Trailer `5A…`.
fn sdls_frame() -> Vec<u8> {
    let table = TmTable::new(&mc(), &vcs());
    let fields = packets(4);
    let mut frame = vec![0_u8; 40];
    let (sh, data, st) = ([0xA5_u8; 6], [0xD0_u8; 18], [0x5A_u8; 8]);
    let content = ccsds_tm_content_t {
        security_header: sh.as_ptr(),
        security_header_len: 6,
        data: data.as_ptr(),
        data_len: 18,
        security_trailer: st.as_ptr(),
        security_trailer_len: 8,
        ..ccsds_tm_content_t::default()
    };
    let mut n = 0;
    // SAFETY: every pointer is to a live local or table.
    unsafe {
        assert_eq!(
            ccsds_tm_encode(
                table.as_ptr(),
                &raw const fields,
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
    // req: CABI-022, API-070
    let mc = mc();
    let check = |vcs: *const ccsds_tm_vc_config_t, n: usize| {
        let mut storage = ccsds_tm_table_t {
            words: [0; CCSDS_TM_TABLE_WORDS],
        };
        // SAFETY: `storage` and `mc` are live; `vcs` is NULL or points to `n` live structs.
        let status =
            unsafe { ccsds_tm_table_init(&raw mut storage, &raw const mc, vcs, n, null_mut()) };
        if status == CCSDS_OK {
            // SAFETY: `storage` was just initialized by `ccsds_tm_table_init`.
            unsafe { ccsds_tm_table_deinit(&raw mut storage) };
        }
        status
    };
    let base = vcs();
    assert_eq!(check(base.as_ptr(), 2), CCSDS_OK);
    assert_eq!(check(null(), 0), CCSDS_OK);
    assert_eq!(check(null(), 1), CCSDS_ERR_INVALID_FIELD);
    // A misaligned array.
    let words = [0_u32; 8];
    let misaligned = words.as_ptr().cast::<u8>().wrapping_add(1).cast();
    assert_eq!(check(misaligned, 1), CCSDS_ERR_INVALID_FIELD);
    // A count whose array would wrap the address space.
    assert_eq!(
        check(base.as_ptr(), usize::MAX / 4),
        CCSDS_ERR_INVALID_FIELD
    );
}

#[test]
#[expect(clippy::too_many_lines, reason = "one check per decoder and lookup")]
fn the_with_functions_take_the_vc_security_layout() {
    // req: API-070, API-072, API-032, TM-005, TM-011, CABI-012, CABI-021
    let (mc, vcs, frame) = (mc(), vcs(), sdls_frame());
    let table = TmTable::new(&mc, &vcs);
    let mut v = ccsds_tm_frame_t::default();
    let mut d = detail();
    let mut found = 0_u32;
    // SAFETY: `frame`, `table`, `v`, and `d` are live locals.
    let rc = unsafe {
        ccsds_tm_decode_with(
            frame.as_ptr(),
            40,
            table.as_ptr(),
            CCSDS_MODE_STRICT,
            &raw mut v,
            &raw mut d,
        )
    };
    assert_eq!(rc, CCSDS_OK);
    let l = v.layout;
    assert_eq!(
        (
            l.security_header.len,
            l.data.offset,
            l.data.len,
            l.security_trailer.len
        ),
        (6, 12, 18, 8)
    );
    assert!(v.has_fecf && v.header.scid == 677 && v.header.vcid == 4);
    // Validation decodes with VC 4's layout, so the frame matches its channel (c-abi.md §11).
    // SAFETY: `frame`, `table`, `found`, and `d` are live locals.
    let rc = unsafe {
        ccsds_tm_validate(
            frame.as_ptr(),
            40,
            table.as_ptr(),
            CCSDS_MODE_STRICT,
            &raw mut found,
            &raw mut d,
        )
    };
    assert_eq!(rc, CCSDS_OK);
    // A lenient validate reports the anomalies of the frame it accepted (API-032).
    let mut order = frame.clone();
    order[4] |= 0x20;
    metal_ccsds::core::crc::write_fecf(&mut order).unwrap();
    found = u32::MAX;
    // SAFETY: `order`, `table`, `found`, and `d` are live locals.
    let rc = unsafe {
        ccsds_tm_validate(
            order.as_ptr(),
            40,
            table.as_ptr(),
            CCSDS_MODE_LENIENT,
            &raw mut found,
            &raw mut d,
        )
    };
    assert_eq!(rc, CCSDS_OK);
    assert_eq!(found, CCSDS_TM_ANOMALY_PACKET_ORDER_FLAG_SET);
    // With VC 4 configured for VCA_SDUs, the Synchronization Flag disagrees.
    let mut vca = vcs;
    vca[0].content = CCSDS_TM_CONTENT_VCA_SDU;
    let vca_table = TmTable::new(&mc, &vca);
    // SAFETY: `frame`, `vca_table`, `found`, and `d` are live locals.
    let rc = unsafe {
        ccsds_tm_validate(
            frame.as_ptr(),
            40,
            vca_table.as_ptr(),
            CCSDS_MODE_STRICT,
            &raw mut found,
            &raw mut d,
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    assert_eq!(
        (d.field, d.expected, d.found),
        (CCSDS_FIELD_SYNC_FLAG, 1, 0)
    );
    // Another SCID is an unknown channel, with the configured and the found SCID.
    let mut other = mc;
    other.scid = 678;
    let other_table = TmTable::new(&other, &vcs);
    // SAFETY: `frame`, `other_table`, `v`, and `d` are live locals.
    let rc = unsafe {
        ccsds_tm_decode_with(
            frame.as_ptr(),
            40,
            other_table.as_ptr(),
            CCSDS_MODE_STRICT,
            &raw mut v,
            &raw mut d,
        )
    };
    assert_eq!(rc, CCSDS_ERR_UNKNOWN_CHANNEL);
    assert_eq!(
        (d.field, d.expected, d.found),
        (CCSDS_FIELD_SPACECRAFT_ID, 678, 677)
    );
    // A corrupted data octet: only the unchecked decoders accept the frame.
    let mut bad = frame.clone();
    bad[20] ^= 1;
    // SAFETY: `bad`, `table`, and `v` are live locals.
    let rc = unsafe {
        ccsds_tm_decode_with(
            bad.as_ptr(),
            40,
            table.as_ptr(),
            CCSDS_MODE_STRICT,
            &raw mut v,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_CRC_MISMATCH);
    // SAFETY: `bad`, `table`, and `v` are live locals.
    let rc = unsafe {
        ccsds_tm_decode_unchecked_with(
            bad.as_ptr(),
            40,
            table.as_ptr(),
            CCSDS_MODE_STRICT,
            &raw mut v,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_OK);
    assert_eq!(
        (v.layout.data.len, v.fecf),
        (18, u16::from_be_bytes([frame[38], frame[39]]))
    );
    // SAFETY: `bad`, `mc.pc`, and `v` are live locals.
    let rc = unsafe {
        ccsds_tm_decode_unchecked(
            bad.as_ptr(),
            40,
            &raw const mc.pc,
            CCSDS_MODE_STRICT,
            &raw mut v,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_OK);
    assert_eq!(v.layout.data.len, 32);
}

#[test]
fn the_header_decodes_alone() {
    // req: TM-002, API-014, CABI-021
    let frame = sdls_frame();
    let mut h = ccsds_tm_header_t::default();
    let mut d = detail();
    // SAFETY: `frame`, `h`, and `d` are live locals.
    let rc = unsafe { ccsds_tm_header_decode(frame.as_ptr(), 6, &raw mut h, &raw mut d) };
    assert_eq!(rc, CCSDS_OK);
    assert_eq!(
        (h.scid, h.vcid, h.fsh_flag, h.first_header_pointer),
        (677, 4, false, 0)
    );
    // SAFETY: `frame` is valid for 5 octets; `h` and `d` are live locals.
    let rc = unsafe { ccsds_tm_header_decode(frame.as_ptr(), 5, &raw mut h, &raw mut d) };
    assert_eq!(rc, CCSDS_ERR_INCOMPLETE);
    assert_eq!((d.detail, d.needed), (CCSDS_DETAIL_NEEDED, 6));
    // SAFETY: NULL output pointer is rejected before any write.
    let rc = unsafe { ccsds_tm_header_decode(frame.as_ptr(), 6, null_mut(), null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
}

#[test]
#[expect(clippy::too_many_lines, reason = "one check per argument rule")]
fn encode_arguments_are_checked() {
    // req: CABI-022, CABI-011, API-022, TM-009
    let (mc, vcs) = (mc(), vcs());
    let table = TmTable::new(&mc, &vcs);
    let fields = packets(4);
    let sh = [0xA5_u8; 6];
    let st = [0x5A_u8; 8];
    let mut frame = [0_u8; 64];
    let mut n = 0_usize;
    let encode = |content: *const ccsds_tm_content_t, out: *mut u8, cap: usize| {
        let mut n = 0_usize;
        // SAFETY: every pointer is to a live local, table, or into `frame`; `content` is NULL or
        // points to a live struct whose buffers are live or into `frame`.
        unsafe {
            ccsds_tm_encode(
                table.as_ptr(),
                &raw const fields,
                content,
                out,
                cap,
                &raw mut n,
                null_mut(),
            )
        }
    };
    let data = [0xD0_u8; 18];
    let content = ccsds_tm_content_t {
        security_header: sh.as_ptr(),
        security_header_len: 6,
        data: data.as_ptr(),
        data_len: 18,
        security_trailer: st.as_ptr(),
        security_trailer_len: 8,
        ..ccsds_tm_content_t::default()
    };
    let out = frame.as_mut_ptr();
    assert_eq!(encode(&raw const content, out, 40), CCSDS_OK);
    assert_eq!(encode(null(), out, 40), CCSDS_ERR_INVALID_FIELD);
    // A NULL buffer with a length (CABI-022).
    let no_data = ccsds_tm_content_t {
        data: null(),
        ..content
    };
    assert_eq!(encode(&raw const no_data, out, 40), CCSDS_ERR_INVALID_FIELD);
    // An OCF of neither 0 nor 4 octets, and one where none is configured: the frame's OCF Flag
    // (132.0 §4.1.2.4.3).
    let ocf = [1_u8, 2, 3, 4];
    for len in [2, 4] {
        let with_ocf = ccsds_tm_content_t {
            ocf: ocf.as_ptr(),
            ocf_len: len,
            ..content
        };
        assert_eq!(
            encode(&raw const with_ocf, out, 40),
            CCSDS_ERR_INVALID_FIELD
        );
    }
    // The output overlapping any buffer of the content (CABI-022).
    let inside = |at: usize| frame.as_ptr().wrapping_add(at);
    for overlapping in [
        ccsds_tm_content_t {
            security_header: inside(6),
            ..content
        },
        ccsds_tm_content_t {
            data: inside(12),
            ..content
        },
        ccsds_tm_content_t {
            security_trailer: inside(30),
            ..content
        },
        ccsds_tm_content_t {
            fsh_data: inside(0),
            fsh_data_len: 1,
            ..content
        },
        ccsds_tm_content_t {
            ocf: inside(36),
            ocf_len: 4,
            ..content
        },
    ] {
        assert_eq!(
            encode(&raw const overlapping, out, 40),
            CCSDS_ERR_INVALID_FIELD
        );
    }
    // The output too small: nothing written.
    frame.fill(0xEE);
    assert_eq!(
        encode(&raw const content, frame.as_mut_ptr(), 39),
        CCSDS_ERR_BUFFER_TOO_SMALL
    );
    assert!(frame.iter().all(|&b| b == 0xEE));
    let mut vca = fields;
    vca.sync_flag = 1;
    let mut view = ccsds_tm_frame_t::default();
    let mut d = detail();
    // SAFETY: `table`, `vca`, `content`, `frame`, `n`, and `d` are live locals.
    let rc = unsafe {
        ccsds_tm_encode(
            table.as_ptr(),
            &raw const vca,
            &raw const content,
            frame.as_mut_ptr(),
            40,
            &raw mut n,
            &raw mut d,
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    assert_eq!(
        (d.field, d.expected, d.found),
        (CCSDS_FIELD_SYNC_FLAG, 0, 1)
    );
    assert!(
        frame.iter().all(|&b| b == 0xEE),
        "encode rejects without writing"
    );
    // A NULL `fields` and a NULL `out_len` (CABI-022).
    for (f, l) in [(null(), &raw mut n), (&raw const fields, null_mut())] {
        // SAFETY: NULL `fields` or `out_len` is rejected before any access.
        let rc = unsafe {
            ccsds_tm_encode(
                table.as_ptr(),
                f,
                &raw const content,
                frame.as_mut_ptr(),
                40,
                l,
                null_mut(),
            )
        };
        assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    }
    let mut pc = mc.pc;
    pc.fecf = 2;
    // SAFETY: `frame`, `pc`, and `n` are live locals.
    let rc =
        unsafe { ccsds_tm_peek_length(frame.as_ptr(), 0, &raw const pc, &raw mut n, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // SAFETY: `mc.pc` is a live local.
    let rc = unsafe { ccsds_tm_config_check(&raw const mc.pc, null_mut()) };
    assert_eq!(rc, CCSDS_OK);
    // SAFETY: `frame`, `mc.pc`, and `view` are live locals; invalid mode is rejected.
    let rc = unsafe {
        ccsds_tm_decode(
            frame.as_ptr(),
            40,
            &raw const mc.pc,
            7,
            &raw mut view,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
}

/// A frame length above 4 095 octets is refused with the maximum (TM-001, OI-51).
#[test]
fn config_check_refuses_a_frame_length_above_4095() {
    // req: TM-001, CABI-022, VER-064
    let mut pc = mc().pc;
    for (len, ok) in [(4095, true), (4096, false)] {
        pc.frame_len = len;
        let mut d = detail();
        // SAFETY: both pointers are to live locals.
        let status = unsafe { ccsds_tm_config_check(&raw const pc, &raw mut d) };
        if ok {
            assert_eq!(status, CCSDS_OK);
        } else {
            assert_eq!(status, CCSDS_ERR_INVALID_CONFIG);
            assert_eq!((d.field, d.expected), (CCSDS_FIELD_FRAME_LEN, 4095));
        }
    }
}

/// VCs 4 (SDLS packets), 5 (`VCA_SDUs`), and 6 (packets without SDLS, the only kind of channel
/// an OID frame may use).
fn oid_setup() -> (ccsds_tm_mc_config_t, [ccsds_tm_vc_config_t; 3]) {
    let (mc, [sdls, vca]) = (mc(), vcs());
    let vcs = [
        sdls,
        vca,
        ccsds_tm_vc_config_t {
            vcid: 6,
            security_header_len: 0,
            security_trailer_len: 0,
            ..sdls
        },
    ];
    (mc, vcs)
}

#[test]
fn encode_oid_takes_a_generator_handle() {
    // req: TM-012, TM-010, CMN-021, CMN-022, CABI-022, CABI-032, GEN-042, API-020
    let (mc, vcs) = oid_setup();
    let table = TmTable::new(&mc, &vcs);
    let mut storage = ccsds_oid_generator_t {
        words: [0; CCSDS_OID_GENERATOR_WORDS],
    };
    let h = &raw mut storage;
    let mut frame = [0_u8; 40];
    let content = ccsds_tm_content_t::default();
    let encode = |vcid: u8,
                  content: *const ccsds_tm_content_t,
                  h: *mut ccsds_oid_generator_t,
                  out: *mut u8,
                  cap: usize| {
        let mut n = 0_usize;
        // SAFETY: `table` and `content` are live; `out` points to `cap` live octets; `h` is
        // a handle into live storage or invalid.
        let status = unsafe {
            ccsds_tm_encode_oid(
                table.as_ptr(),
                vcid,
                0,
                0,
                content,
                h,
                out,
                cap,
                &raw mut n,
                null_mut(),
            )
        };
        (status, n)
    };
    // SAFETY: `h` points to live storage.
    unsafe {
        assert_eq!(
            ccsds_oid_generator_init(h, CCSDS_OID_GALOIS, null_mut()),
            CCSDS_OK
        );
    }
    let c = &raw const content;
    // Rejected: VC 5 carries VCA_SDUs (132.0 §4.1.4.6.3), and the generator does not advance.
    assert_eq!(
        encode(5, c, h, frame.as_mut_ptr(), 40).0,
        CCSDS_ERR_INVALID_FIELD
    );
    // Rejected: VC 4 uses SDLS (132.0 §6.4.6.2), and nothing is written.
    assert_eq!(
        encode(4, c, h, frame.as_mut_ptr(), 40).0,
        CCSDS_ERR_INVALID_FIELD
    );
    assert_eq!(
        encode(3, c, h, frame.as_mut_ptr(), 40).0,
        CCSDS_ERR_UNKNOWN_CHANNEL
    );
    assert_eq!(
        encode(6, c, h, frame.as_mut_ptr(), 39).0,
        CCSDS_ERR_BUFFER_TOO_SMALL
    );
    assert_eq!(
        encode(6, null(), h, frame.as_mut_ptr(), 40).0,
        CCSDS_ERR_INVALID_FIELD
    );
    assert_eq!(frame, [0; 40]);
    // The output inside the generator's storage.
    let in_storage = h.cast::<u8>().wrapping_add(16);
    assert_eq!(encode(6, c, h, in_storage, 40).0, CCSDS_ERR_INVALID_FIELD);
    // None of the failures advanced the generator: this is the start of the sequence.
    assert_eq!(encode(6, c, h, frame.as_mut_ptr(), 40), (CCSDS_OK, 40));
    // The first octets of the sequence of 132.0 Annex D (CMN-020).
    assert_eq!(frame[6..12], [0xFF, 0xFF, 0xFF, 0xFF, 0x6D, 0xB6]);
    assert_eq!(frame[4..6], [0x1F, 0xFE], "Segment Length ID 11, FHP 0x7FE");
    // SAFETY: as above.
    unsafe { ccsds_oid_generator_deinit(h) };
    assert_eq!(
        encode(6, c, h, frame.as_mut_ptr(), 40).0,
        CCSDS_ERR_INVALID_HANDLE
    );
    assert_eq!(
        encode(6, c, null_mut(), frame.as_mut_ptr(), 40).0,
        CCSDS_ERR_INVALID_FIELD
    );
}

#[test]
#[expect(clippy::too_many_lines, reason = "one check per argument rule")]
fn encode_oid_forms_agree_and_check_the_content() {
    // req: TM-012, TM-010, CMN-020, CMN-022, CABI-022, GEN-042, API-020
    let (mut mc, mut vcs) = oid_setup();
    mc.ocf = 1;
    vcs[2].fsh_len = 4;
    let table = TmTable::new(&mc, &vcs);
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
    let (fsh, ocf) = ([1_u8, 2, 3], [0x01_u8, 0, 0, 0]);
    let good = ccsds_tm_content_t {
        fsh_data: fsh.as_ptr(),
        fsh_data_len: 3,
        ocf: ocf.as_ptr(),
        ocf_len: 4,
        ..ccsds_tm_content_t::default()
    };
    let call_raw = |content: &ccsds_tm_content_t, h, out: *mut u8, cap: usize| {
        let (mut n, mut d) = (0_usize, detail());
        // SAFETY: every pointer is to a live local, table, or into `out`.
        let s = unsafe {
            ccsds_tm_encode_oid(
                table.as_ptr(),
                6,
                1,
                2,
                content,
                h,
                out,
                cap,
                &raw mut n,
                &raw mut d,
            )
        };
        (s, n, d)
    };
    let call = |content: &ccsds_tm_content_t, h, out: &mut [u8]| {
        call_raw(content, h, out.as_mut_ptr(), out.len())
    };
    let (mut a, mut b) = ([0_u8; 40], [0_u8; 40]);
    assert_eq!(call(&good, handles[0], &mut a).0, CCSDS_OK);
    assert_eq!(call(&good, handles[1], &mut b).0, CCSDS_OK);
    assert_eq!(a, b, "the Fibonacci and Galois forms give the same frame");
    assert_eq!(a[6..10], [0x03, 1, 2, 3], "Secondary Header");
    assert_eq!(a[34..38], ocf);
    // Rejected content leaves the buffer and the generator untouched.
    let mut out = [0xEE_u8; 40];
    let short = ccsds_tm_content_t {
        fsh_data_len: 2,
        ..good
    };
    let (s, _, d) = call(&short, handles[0], &mut out);
    assert_eq!(
        (s, d.field),
        (CCSDS_ERR_LENGTH_MISMATCH, CCSDS_FIELD_FSH_LEN)
    );
    let no_ocf = ccsds_tm_content_t {
        ocf: null(),
        ocf_len: 0,
        ..good
    };
    let (s, _, d) = call(&no_ocf, handles[0], &mut out);
    assert_eq!(
        (s, d.field),
        (CCSDS_ERR_INVALID_FIELD, CCSDS_FIELD_OCF_FLAG)
    );
    let bad_ocf = ccsds_tm_content_t { ocf_len: 2, ..good };
    assert_eq!(
        call(&bad_ocf, handles[0], &mut out).0,
        CCSDS_ERR_INVALID_FIELD
    );
    // A buffer the call does not take must be empty (CABI-022).
    let junk = [0_u8; 4];
    for forbidden in [
        ccsds_tm_content_t {
            data: junk.as_ptr(),
            data_len: 4,
            ..good
        },
        ccsds_tm_content_t {
            security_header: junk.as_ptr(),
            security_header_len: 4,
            ..good
        },
        ccsds_tm_content_t {
            security_trailer: junk.as_ptr(),
            security_trailer_len: 4,
            ..good
        },
    ] {
        assert_eq!(
            call(&forbidden, handles[0], &mut out).0,
            CCSDS_ERR_INVALID_FIELD
        );
    }
    // The output overlapping the content.
    // One raw pointer for both: a second borrow of `out` would end the first (Stacked Borrows).
    let out_ptr = out.as_mut_ptr();
    let overlapping = ccsds_tm_content_t {
        fsh_data: out_ptr.wrapping_add(7).cast_const(),
        ..good
    };
    assert_eq!(
        call_raw(&overlapping, handles[0], out_ptr, out.len()).0,
        CCSDS_ERR_INVALID_FIELD
    );
    assert_eq!(out, [0xEE; 40]);
    // The second frame continues the sequence, equal in both forms.
    let first = a;
    assert_eq!(call(&good, handles[0], &mut a).0, CCSDS_OK);
    assert_eq!(call(&good, handles[1], &mut b).0, CCSDS_OK);
    assert_eq!(a, b);
    assert_ne!(a[10..34], first[10..34]);
    // SAFETY: `handles[0]` is a valid handle whose storage is live.
    unsafe { ccsds_oid_generator_deinit(handles[0]) };
    // SAFETY: `handles[1]` is a valid handle whose storage is live.
    unsafe { ccsds_oid_generator_deinit(handles[1]) };
}

/// One call of `ccsds_tm_encode` with `fields` on `mc`, `vcs` into a fresh 2100-octet buffer:
/// the status and the detail, with the buffer unchanged.
fn write_all(
    mc: &ccsds_tm_mc_config_t,
    vcs: &[ccsds_tm_vc_config_t],
    fields: &ccsds_tm_fields_t,
    data_len: usize,
) -> (u32, ccsds_error_detail_t) {
    let table = TmTable::new(mc, vcs);
    let data = vec![0xD0_u8; data_len];
    let content = ccsds_tm_content_t {
        data: data.as_ptr(),
        data_len,
        ..ccsds_tm_content_t::default()
    };
    let mut frame = vec![0xEE_u8; 2100];
    let (mut d, mut n) = (detail(), 0_usize);
    // SAFETY: every pointer is to a live local or table.
    let status = unsafe {
        ccsds_tm_encode(
            table.as_ptr(),
            fields,
            &raw const content,
            frame.as_mut_ptr(),
            frame.len(),
            &raw mut n,
            &raw mut d,
        )
    };
    assert!(frame.iter().all(|&b| b == 0xEE), "encode wrote on error");
    (status, d)
}

#[test]
fn an_only_idle_data_frame_on_an_sdls_vc_is_refused_or_flagged() {
    // req: TM-010, TM-011, API-031, API-032, CABI-012 (OI-54)
    let (mc, vcs) = (mc(), vcs());
    let table = TmTable::new(&mc, &vcs);
    // The frame of VC 4 with FHP 0x7FE (Synchronization Flag 0, Segment Length ID 11).
    let mut frame = sdls_frame();
    frame[4..6].copy_from_slice(&[0x1F, 0xFE]);
    metal_ccsds::core::crc::write_fecf(&mut frame).unwrap();
    let mut v = ccsds_tm_frame_t::default();
    let mut d = detail();
    let mut found = 0_u32;
    for decode in [ccsds_tm_decode_with, ccsds_tm_decode_unchecked_with] {
        // SAFETY: `frame`, `table`, `v`, and `d` are live locals.
        let rc = unsafe {
            decode(
                frame.as_ptr(),
                40,
                table.as_ptr(),
                CCSDS_MODE_STRICT,
                &raw mut v,
                &raw mut d,
            )
        };
        assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
        assert_eq!(d.field, CCSDS_FIELD_VC_ID);
        // SAFETY: `frame`, `table`, `v`, and `d` are live locals.
        let rc = unsafe {
            decode(
                frame.as_ptr(),
                40,
                table.as_ptr(),
                CCSDS_MODE_LENIENT,
                &raw mut v,
                &raw mut d,
            )
        };
        assert_eq!(rc, CCSDS_OK);
        assert_eq!(v.anomalies, CCSDS_TM_ANOMALY_ONLY_IDLE_DATA_ON_SDLS_VC);
        assert_eq!(v.pointer, CCSDS_TM_POINTER_ONLY_IDLE_DATA);
    }
    // Validation refuses it in both modes: the managed parameters forbid it.
    for mode in [CCSDS_MODE_STRICT, CCSDS_MODE_LENIENT] {
        // SAFETY: `frame`, `table`, `found`, and `d` are live locals.
        let rc = unsafe {
            ccsds_tm_validate(
                frame.as_ptr(),
                40,
                table.as_ptr(),
                mode,
                &raw mut found,
                &raw mut d,
            )
        };
        assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
        assert_eq!(d.field, CCSDS_FIELD_VC_ID);
    }
    // The decoder without the VC array has no SDLS knowledge, so it reads the layout of a
    // channel without SDLS and flags nothing.
    // SAFETY: `frame`, `mc.pc`, `v`, and `d` are live locals.
    let rc = unsafe {
        ccsds_tm_decode(
            frame.as_ptr(),
            40,
            &raw const mc.pc,
            CCSDS_MODE_LENIENT,
            &raw mut v,
            &raw mut d,
        )
    };
    assert_eq!(rc, CCSDS_OK);
    assert_eq!(v.anomalies, 0);
}

#[test]
fn packet_offsets_above_0x7fd_fail_as_the_encoder_checks_them() {
    // req: TM-009, CABI-020, CABI-022, RS-020
    let (mc, vcs) = (mc(), vcs());
    let beyond = |vcid| ccsds_tm_fields_t {
        packet_offset: 0x7FE,
        ..packets(vcid)
    };
    // Inside the 18-octet data field of VC 4: the largest valid offset, 17.
    let (status, d) = write_all(&mc, &vcs, &beyond(4), 18);
    assert_eq!(
        (status, d.field, d.detail, d.expected, d.found),
        (
            CCSDS_ERR_OUT_OF_RANGE,
            CCSDS_FIELD_FIRST_HEADER_POINTER,
            CCSDS_DETAIL_EXPECTED,
            17,
            0x7FE
        )
    );
    for offset in [0x7FF, u16::MAX] {
        let f = ccsds_tm_fields_t {
            packet_offset: offset,
            ..packets(4)
        };
        let (status, d) = write_all(&mc, &vcs, &f, 18);
        assert_eq!(
            (status, d.expected, d.found),
            (CCSDS_ERR_OUT_OF_RANGE, 17, u64::from(offset))
        );
    }
    // A data field longer than the pointer reaches: the largest offset, 0x7FD.
    let big = ccsds_tm_mc_config_t {
        pc: ccsds_tm_config_t {
            fecf: 0,
            frame_len: 2100,
        },
        ..mc
    };
    let plain = [ccsds_tm_vc_config_t {
        security_header_len: 0,
        security_trailer_len: 0,
        ..vcs[0]
    }];
    let (status, d) = write_all(&big, &plain, &beyond(4), 2094);
    assert_eq!(
        (status, d.field, d.expected, d.found),
        (
            CCSDS_ERR_OUT_OF_RANGE,
            CCSDS_FIELD_FIRST_HEADER_POINTER,
            0x7FD,
            0x7FE
        )
    );
    // The checks before the pointer's come first: the VC, then the Synchronization Flag.
    let (status, d) = write_all(&mc, &vcs, &beyond(3), 18);
    assert_eq!(
        (status, d.field),
        (CCSDS_ERR_UNKNOWN_CHANNEL, CCSDS_FIELD_VC_ID)
    );
    let (status, d) = write_all(&mc, &vcs, &beyond(5), 18);
    assert_eq!(
        (status, d.field, d.expected, d.found),
        (CCSDS_ERR_INVALID_FIELD, CCSDS_FIELD_SYNC_FLAG, 1, 0)
    );
}

#[test]
fn table_handle_lifecycle_and_overlap() {
    // req: CABI-031, CABI-032, CABI-022
    assert_eq!(size_of::<ccsds_tm_table_t>(), 8 * CCSDS_TM_TABLE_WORDS);
    assert_eq!(align_of::<ccsds_tm_table_t>(), align_of::<u64>());
    let (mc, vcs) = (mc(), vcs());
    let frame = sdls_frame();
    let mut v = ccsds_tm_frame_t::default();
    let mut pair = [
        ccsds_tm_table_t {
            words: [0; CCSDS_TM_TABLE_WORDS],
        },
        ccsds_tm_table_t {
            words: [0; CCSDS_TM_TABLE_WORDS],
        },
    ];
    let h = pair.as_mut_ptr();
    for bad in [null_mut(), h.wrapping_byte_add(4)] {
        // SAFETY: NULL or misaligned storage is rejected before any write.
        let rc =
            unsafe { ccsds_tm_table_init(bad, &raw const mc, vcs.as_ptr(), vcs.len(), null_mut()) };
        assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    }
    // NULL handle -> INVALID_FIELD (CABI-022); zeroed storage -> INVALID_HANDLE (CABI-032).
    // SAFETY: NULL handle is rejected before any read; `frame` and `v` are live locals.
    let rc = unsafe {
        ccsds_tm_decode_with(
            frame.as_ptr(),
            frame.len(),
            null(),
            CCSDS_MODE_STRICT,
            &raw mut v,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // SAFETY: `h` is zero-initialized storage; `frame` and `v` are live locals.
    let rc = unsafe {
        ccsds_tm_decode_with(
            frame.as_ptr(),
            frame.len(),
            h,
            CCSDS_MODE_STRICT,
            &raw mut v,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_HANDLE);
    // SAFETY: `h`, `mc`, and `vcs` are live and valid.
    let rc = unsafe { ccsds_tm_table_init(h, &raw const mc, vcs.as_ptr(), vcs.len(), null_mut()) };
    assert_eq!(rc, CCSDS_OK);
    // Copied storage is foreign.
    // SAFETY: offset 1 is within the 2-element `pair` array.
    let moved = unsafe { h.add(1) };
    // SAFETY: `h` and `moved` are non-overlapping elements of `pair`.
    unsafe { core::ptr::copy_nonoverlapping(h, moved, 1) };
    // SAFETY: `moved` has an initialized tag copied from `h`; address mismatch is rejected.
    let rc = unsafe {
        ccsds_tm_decode_with(
            frame.as_ptr(),
            frame.len(),
            moved,
            CCSDS_MODE_STRICT,
            &raw mut v,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_HANDLE);
    // Output overlapping the table storage is rejected.
    let (sh, data, st) = ([0xA5_u8; 6], [0xD0_u8; 18], [0x5A_u8; 8]);
    let content = ccsds_tm_content_t {
        security_header: sh.as_ptr(),
        security_header_len: 6,
        data: data.as_ptr(),
        data_len: 18,
        security_trailer: st.as_ptr(),
        security_trailer_len: 8,
        ..ccsds_tm_content_t::default()
    };
    let f = packets(4);
    let mut n = 0_usize;
    // SAFETY: output overlapping `h` is rejected before any write.
    let rc = unsafe {
        ccsds_tm_encode(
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
    unsafe { ccsds_tm_table_deinit(h) };
    // SAFETY: `h` has been deinitialized; dead tag is rejected.
    let rc = unsafe {
        ccsds_tm_decode_with(
            frame.as_ptr(),
            frame.len(),
            h,
            CCSDS_MODE_STRICT,
            &raw mut v,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_HANDLE);
    // SAFETY: NULL is ignored by `deinit`.
    unsafe { ccsds_tm_table_deinit(null_mut()) };
}
