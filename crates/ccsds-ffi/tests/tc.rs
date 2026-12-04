//! The contract of the TC part of the C ABI, called as a C caller calls it: the virtual channel
//! and MAP arrays (M2 plan D14), the security layouts of a VC or a MAP (API-070), the
//! one-shot encoder and delimiter (API-023, TC-020), the validation reasons (TC-021), the
//! Control Commands and the CLCW (TC-005, TC-030), and the argument checks (CABI-022) the
//! vectors do not reach.
#![expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test-only harness (RS-018)"
)]
#![expect(unsafe_code, reason = "the tests call the C ABI")]

use core::ptr::{null, null_mut};

use ccsds_ffi::capacities::CCSDS_TC_MAX_MAPS;
use ccsds_ffi::error::*;
use ccsds_ffi::field::{
    CCSDS_FIELD_CONTROL_COMMAND, CCSDS_FIELD_CONTROL_COMMAND_FLAG, CCSDS_FIELD_FRAME_DATA_FIELD,
    CCSDS_FIELD_FRAME_LEN, CCSDS_FIELD_MAP_ID, CCSDS_FIELD_SEGMENT_HEADER,
    CCSDS_FIELD_SPACECRAFT_ID, CCSDS_FIELD_VC_ID,
};
use ccsds_ffi::tc::*;
use ccsds_ffi::{CCSDS_MODE_LENIENT, CCSDS_MODE_STRICT, ccsds_error_detail_t};

fn detail() -> ccsds_error_detail_t {
    ccsds_error_detail_t::default()
}

/// Frames of at most 64 octets with an FECF on SCID 0x155.
const fn mc() -> ccsds_tc_mc_config_t {
    ccsds_tc_mc_config_t {
        scid: 0x155,
        pc: ccsds_tc_config_t {
            fecf: 1,
            max_frame_len: 64,
        },
    }
}

/// VC 1 without SDLS, VC 2 with Segment Headers, VC 3 with a Security Header of 4 octets and a
/// Trailer of 2.
const fn vcs() -> [ccsds_tc_vc_config_t; 3] {
    let vc = ccsds_tc_vc_config_t {
        vcid: 1,
        segment_header: 0,
        security_header_len: 0,
        security_trailer_len: 0,
        max_frame_len: 64,
    };
    [
        vc,
        ccsds_tc_vc_config_t {
            vcid: 2,
            segment_header: 1,
            ..vc
        },
        ccsds_tc_vc_config_t {
            vcid: 3,
            security_header_len: 4,
            security_trailer_len: 2,
            ..vc
        },
    ]
}

/// MAP 0 of VC 2 without SDLS, MAP 9 with a Security Header of 3 octets and a Trailer of 1.
const fn maps() -> [ccsds_tc_map_config_t; 2] {
    let map = ccsds_tc_map_config_t {
        vcid: 2,
        map_id: 0,
        security_header_len: 0,
        security_trailer_len: 0,
    };
    [
        map,
        ccsds_tc_map_config_t {
            map_id: 9,
            security_header_len: 3,
            security_trailer_len: 1,
            ..map
        },
    ]
}

/// A Type-AD frame of `vcid`, with a Segment Header for `map` if given.
fn ad(vcid: u8, map: Option<u8>) -> ccsds_tc_fields_t {
    ccsds_tc_fields_t {
        frame_type: CCSDS_TC_FRAME_AD,
        scid: 0x155,
        vcid,
        sequence_number: 7,
        segment_header: u8::from(map.is_some()),
        sequence_flags: CCSDS_TC_SEQ_UNSEGMENTED,
        map_id: map.unwrap_or(0),
    }
}

struct TcTable(Box<ccsds_tc_table_t>);

impl TcTable {
    fn new(
        mc: &ccsds_tc_mc_config_t,
        vcs: &[ccsds_tc_vc_config_t],
        maps: &[ccsds_tc_map_config_t],
    ) -> Self {
        let mut storage = Box::new(ccsds_tc_table_t {
            words: [0; CCSDS_TC_TABLE_WORDS],
        });
        // SAFETY: every pointer is to live storage or slices.
        let status = unsafe {
            ccsds_tc_table_init(
                &raw mut *storage,
                mc,
                vcs.as_ptr(),
                vcs.len(),
                maps.as_ptr(),
                maps.len(),
                null_mut(),
            )
        };
        assert_eq!(status, CCSDS_OK);
        Self(storage)
    }

    fn as_ptr(&self) -> *const ccsds_tc_table_t {
        &raw const *self.0
    }
}

impl Drop for TcTable {
    fn drop(&mut self) {
        // SAFETY: `self.0` was initialized by `ccsds_tc_table_init`.
        unsafe { ccsds_tc_table_deinit(&raw mut *self.0) };
    }
}

fn check_mc(
    mc: &ccsds_tc_mc_config_t,
    vcs: *const ccsds_tc_vc_config_t,
    vc_count: usize,
    maps: *const ccsds_tc_map_config_t,
    map_count: usize,
    err: &mut ccsds_error_detail_t,
) -> u32 {
    let mut storage = ccsds_tc_table_t {
        words: [0; CCSDS_TC_TABLE_WORDS],
    };
    // SAFETY: `storage`, `mc`, and `err` are live; `vcs` and `maps` are NULL or point to their
    // counts of live structs.
    let status =
        unsafe { ccsds_tc_table_init(&raw mut storage, mc, vcs, vc_count, maps, map_count, err) };
    if status == CCSDS_OK {
        // SAFETY: `storage` was just initialized by `ccsds_tc_table_init`.
        unsafe { ccsds_tc_table_deinit(&raw mut storage) };
    }
    status
}

fn decode(bytes: &[u8], mode: u32, out: &mut ccsds_tc_frame_t) -> u32 {
    let table = TcTable::new(&mc(), &vcs(), &maps());
    // SAFETY: every pointer is to a live local or table, with its length.
    unsafe {
        ccsds_tc_decode(
            bytes.as_ptr(),
            bytes.len(),
            table.as_ptr(),
            mode,
            out,
            null_mut(),
        )
    }
}

/// A frame from `ccsds_tc_encode` with `user` as the User Data, its Security Header (zeros from
/// the encoder) filled in place with `A5`, its Trailer with `5A`, and the FECF computed again
/// as a security layer does (API-072); with its layout from the decoder.
fn written(fields: &ccsds_tc_fields_t, user: &[u8]) -> (Vec<u8>, ccsds_tc_layout_t) {
    let table = TcTable::new(&mc(), &vcs(), &maps());
    let mut frame = vec![0xEE_u8; 64];
    let content = ccsds_tc_content_t {
        user_data: user.as_ptr(),
        user_data_len: user.len(),
        control: ccsds_tc_control_t::default(),
    };
    let mut n = 0_usize;
    // SAFETY: every pointer is to a live local, table, or vector, with its length.
    let encoded = unsafe {
        ccsds_tc_encode(
            table.as_ptr(),
            fields,
            &raw const content,
            frame.as_mut_ptr(),
            frame.len(),
            &raw mut n,
            null_mut(),
        )
    };
    assert_eq!(encoded, CCSDS_OK);
    frame.truncate(n);
    let mut view = ccsds_tc_frame_t::default();
    assert_eq!(decode(&frame, CCSDS_MODE_STRICT, &mut view), CCSDS_OK);
    let l = view.layout;
    assert!(
        frame[l.security_header.offset..][..l.security_header.len]
            .iter()
            .chain(&frame[l.security_trailer.offset..][..l.security_trailer.len])
            .all(|&b| b == 0),
        "the encoder leaves the security fields zero"
    );
    frame[l.security_header.offset..][..l.security_header.len].fill(0xA5);
    frame[l.security_trailer.offset..][..l.security_trailer.len].fill(0x5A);
    metal_ccsds::core::crc::write_fecf(&mut frame).unwrap();
    (frame, l)
}

#[test]
fn channel_arrays_are_c_arrays() {
    // req: CABI-022, CABI-030, GEN-011, API-040, TC-024
    let mc = mc();
    let (base, base_maps) = (vcs(), maps());
    let mut e = detail();
    assert_eq!(
        check_mc(&mc, base.as_ptr(), 3, base_maps.as_ptr(), 2, &mut e),
        CCSDS_OK
    );
    // A master channel with no virtual channel receives nothing (OI-55).
    assert_eq!(
        check_mc(&mc, null(), 0, null(), 0, &mut e),
        CCSDS_ERR_INVALID_CONFIG
    );
    assert_eq!(e.field, CCSDS_FIELD_VC_ID);
    assert_eq!(
        check_mc(&mc, null(), 1, null(), 0, &mut e),
        CCSDS_ERR_INVALID_FIELD
    );
    // A VC with Segment Headers takes its SDLS lengths from its MAPs (232.0 Table 6-3).
    let mut sdls = base;
    sdls[1].security_header_len = 2;
    assert_eq!(
        check_mc(&mc, sdls.as_ptr(), 3, null(), 0, &mut e),
        CCSDS_ERR_INVALID_FIELD
    );
    // More than the 64 VCIDs of a master channel, or than CCSDS_TC_MAX_MAPS MAPs.
    let many = [base[0]; CCSDS_TC_MAX_VCS + 1];
    assert_eq!(
        check_mc(&mc, many.as_ptr(), many.len(), null(), 0, &mut e),
        CCSDS_ERR_CAPACITY_EXCEEDED
    );
    assert_eq!(e.field, CCSDS_FIELD_VC_ID);
    let too_many = [base_maps[0]; CCSDS_TC_MAX_MAPS + 1];
    assert_eq!(
        check_mc(
            &mc,
            base.as_ptr(),
            3,
            too_many.as_ptr(),
            too_many.len(),
            &mut e
        ),
        CCSDS_ERR_CAPACITY_EXCEEDED
    );
    assert_eq!(e.field, CCSDS_FIELD_MAP_ID);
    // All 64 VCIDs fit; a VCID twice is the codec's InvalidConfig.
    let all: [ccsds_tc_vc_config_t; CCSDS_TC_MAX_VCS] =
        core::array::from_fn(|n| ccsds_tc_vc_config_t {
            vcid: u8::try_from(n).unwrap(),
            ..base[0]
        });
    assert_eq!(
        check_mc(&mc, all.as_ptr(), all.len(), null(), 0, &mut e),
        CCSDS_OK
    );
    assert_eq!(
        check_mc(&mc, many.as_ptr(), 2, null(), 0, &mut e),
        CCSDS_ERR_INVALID_CONFIG
    );
    assert_eq!(e.field, CCSDS_FIELD_VC_ID);
    // A MAP of a VC without Segment Headers.
    let mut stray = base_maps;
    stray[0].vcid = 1;
    assert_eq!(
        check_mc(&mc, base.as_ptr(), 3, stray.as_ptr(), 2, &mut e),
        CCSDS_ERR_INVALID_CONFIG
    );
    assert_eq!(e.field, CCSDS_FIELD_MAP_ID);
}

#[test]
fn security_layouts_come_from_the_vc_or_its_map() {
    // req: API-070, API-072, TC-004, CABI-012
    // VC 3: Security Header 4, Trailer 2; two octets of User Data.
    let (frame, l) = written(&ad(3, None), &[1, 2]);
    assert_eq!(
        (l.security_header.offset, l.data.offset, l.data.len),
        (5, 9, 2)
    );
    assert_eq!((l.security_trailer.offset, l.frame_len), (11, 15));
    assert_eq!(frame.len(), 5 + 4 + 2 + 2 + 2);
    let mut view = ccsds_tc_frame_t::default();
    assert_eq!(decode(&frame, CCSDS_MODE_STRICT, &mut view), CCSDS_OK);
    let v = view.layout;
    assert_eq!(
        &frame[v.security_header.offset..][..v.security_header.len],
        [0xA5; 4]
    );
    assert_eq!(&frame[v.data.offset..][..v.data.len], [1, 2]);
    assert_eq!(
        &frame[v.security_trailer.offset..][..v.security_trailer.len],
        [0x5A; 2]
    );
    assert!(!view.has_segment_header && view.has_fecf && v.fecf.len == 2);
    // VC 2, MAP 9: the Segment Header, then the MAP's Security Header 3 and Trailer 1.
    let (frame, l) = written(&ad(2, Some(9)), &[7, 8, 9]);
    assert_eq!((l.segment_header.offset, l.segment_header.len), (5, 1));
    assert_eq!((l.security_header.offset, l.security_header.len), (6, 3));
    assert_eq!(frame[5], 0xC9, "Sequence Flags 11, MAP 9");
    assert_eq!(decode(&frame, CCSDS_MODE_STRICT, &mut view), CCSDS_OK);
    assert!(view.has_segment_header);
    assert_eq!(
        (view.sequence_flags, view.map_id),
        (CCSDS_TC_SEQ_UNSEGMENTED, 9)
    );
    assert_eq!(view.layout, l);
    // MAP 0 of the same VC has no SDLS.
    let (frame, _) = written(&ad(2, Some(0)), &[7, 8, 9]);
    assert_eq!(decode(&frame, CCSDS_MODE_STRICT, &mut view), CCSDS_OK);
    assert_eq!(
        (view.layout.security_header.len, view.layout.data.offset),
        (0, 6)
    );
}

#[test]
fn the_header_and_length_peek_alone() {
    // req: API-013, API-014, TC-001, TC-002
    // A frame of SCID 0x2AA, which the master channel does not have: the header still decodes.
    let frame = [0x22, 0xAA, 0x08, 0x05, 0x03, 0x00];
    let mut h = ccsds_tc_header_t::default();
    let mut n = 0_usize;
    let mut e = detail();
    // SAFETY: `frame`, `h`, and `e` are live locals.
    let rc = unsafe { ccsds_tc_header_decode(frame.as_ptr(), 6, &raw mut h, &raw mut e) };
    assert_eq!(rc, CCSDS_OK);
    // SAFETY: `frame`, `n`, and `e` are live locals.
    let rc = unsafe { ccsds_tc_peek_length(frame.as_ptr(), 5, &raw mut n, &raw mut e) };
    assert_eq!(rc, CCSDS_OK);
    // SAFETY: `frame` is valid for 4 octets; `h` and `e` are live locals.
    let rc = unsafe { ccsds_tc_header_decode(frame.as_ptr(), 4, &raw mut h, &raw mut e) };
    assert_eq!(rc, CCSDS_ERR_INCOMPLETE);
    assert_eq!((e.detail, e.needed), (CCSDS_DETAIL_NEEDED, 5));
    // SAFETY: NULL output pointer is rejected before any write.
    let rc = unsafe { ccsds_tc_header_decode(frame.as_ptr(), 6, null_mut(), null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    assert_eq!(
        (h.frame_type, h.scid, h.vcid, h.sequence_number, h.frame_len),
        (CCSDS_TC_FRAME_BD, 0x2AA, 2, 3, 6)
    );
    assert_eq!(n, 6);
    // The decoder no longer rejects a channel it does not hold (RS-023): the first error of this
    // frame is its length, 6 octets, which cannot hold the FECF of the physical channel.
    let mut view = ccsds_tc_frame_t::default();
    assert_eq!(
        decode(&frame, CCSDS_MODE_STRICT, &mut view),
        CCSDS_ERR_INVALID_FIELD
    );
}

#[test]
fn stream_reports_the_discard_reason() {
    // req: TC-021, TC-022, TC-023, CABI-020, CABI-021
    let (mc, vcs, maps) = (mc(), vcs(), maps());
    let step = |frame: &[u8], table: &TcTable| {
        let mut item = ccsds_tc_stream_item_t::default();
        let mut offset = 0;
        let mut e = detail();
        // SAFETY: every pointer is to a live local or table, with its length.
        let status = unsafe {
            ccsds_tc_stream_next(
                frame.as_ptr(),
                frame.len(),
                &raw mut offset,
                table.as_ptr(),
                usize::MAX,
                CCSDS_MODE_STRICT,
                &raw mut item,
                &raw mut e,
            )
        };
        (status, offset, item)
    };
    let table = TcTable::new(&mc, &vcs, &maps);
    let (frame, _) = written(&ad(1, None), &[1, 2]);
    let (status, offset, item) = step(&frame, &table);
    assert_eq!(status, CCSDS_OK);
    assert_eq!(item.kind, CCSDS_TC_STREAM_ACCEPTED);
    assert_eq!(item.discard_reason, CCSDS_TC_DISCARD_NONE);
    assert_eq!(item.range.len, frame.len());
    assert_eq!(item.frame.layout.frame_len, frame.len());
    assert_eq!(offset, frame.len());

    // Another Spacecraft ID: check (b).
    let other = ccsds_tc_mc_config_t { scid: 0x156, ..mc };
    let other_table = TcTable::new(&other, &vcs, &maps);
    let (status, offset, item) = step(&frame, &other_table);
    assert_eq!(status, CCSDS_OK);
    assert_eq!(item.kind, CCSDS_TC_STREAM_DISCARDED);
    assert_eq!(item.discard_reason, CCSDS_TC_DISCARD_UNEXPECTED_SPACECRAFT);
    assert_eq!(item.error_field, CCSDS_FIELD_SPACECRAFT_ID);
    assert_eq!(item.range.len, frame.len());
    assert_eq!(offset, frame.len());

    // A configuration error fails table initialization with an error code.
    let bad = ccsds_tc_mc_config_t { scid: 0x400, ..mc };
    let mut e = detail();
    assert_eq!(
        check_mc(
            &bad,
            vcs.as_ptr(),
            vcs.len(),
            maps.as_ptr(),
            maps.len(),
            &mut e
        ),
        CCSDS_ERR_OUT_OF_RANGE
    );
}

#[test]
#[expect(clippy::too_many_lines, reason = "one check per argument rule")]
fn encode_arguments_are_checked() {
    // req: CABI-022, CABI-011, API-022, TC-004, TC-005, TC-007
    let table = TcTable::new(&mc(), &vcs(), &maps());
    let mut frame = [0xEE_u8; 64];
    let user = [0xD0_u8; 4];
    let encode = |fields: &ccsds_tc_fields_t,
                  content: *const ccsds_tc_content_t,
                  out: *mut u8,
                  cap: usize| {
        let mut n = 0_usize;
        let mut e = detail();
        // SAFETY: every pointer is to a live local, table, or into `frame`; `content` is NULL or
        // points to a live struct whose buffer is live or into `frame`.
        let status = unsafe {
            ccsds_tc_encode(
                table.as_ptr(),
                fields,
                content,
                out,
                cap,
                &raw mut n,
                &raw mut e,
            )
        };
        (status, e)
    };
    let content = ccsds_tc_content_t {
        user_data: user.as_ptr(),
        user_data_len: user.len(),
        control: ccsds_tc_control_t::default(),
    };
    let out = frame.as_mut_ptr();
    let fields = ad(1, None);
    assert_eq!(encode(&fields, &raw const content, out, 64).0, CCSDS_OK);
    assert_eq!(encode(&fields, null(), out, 64).0, CCSDS_ERR_INVALID_FIELD);
    // Too small an output: `needed`, and the output unchanged (API-022).
    frame.fill(0xEE);
    let (status, e) = encode(&fields, &raw const content, frame.as_mut_ptr(), 10);
    assert_eq!((status, e.needed), (CCSDS_ERR_BUFFER_TOO_SMALL, 11));
    assert!(frame.iter().all(|&b| b == 0xEE));
    // The output overlapping the User Data.
    // One raw pointer for both: a second borrow of `frame` would end the first (Stacked Borrows).
    let frame_ptr = frame.as_mut_ptr();
    let inside = ccsds_tc_content_t {
        user_data: frame_ptr.wrapping_add(8).cast_const(),
        ..content
    };
    assert_eq!(
        encode(&fields, &raw const inside, frame_ptr, 64).0,
        CCSDS_ERR_INVALID_FIELD
    );
    // A Control Command with User Data, or with a Segment Header; an unknown command.
    let unlock = ccsds_tc_control_t {
        command: CCSDS_TC_CONTROL_UNLOCK,
        set_vr_value: 0,
    };
    let bc = ccsds_tc_fields_t {
        frame_type: CCSDS_TC_FRAME_BC,
        ..fields
    };
    let both = ccsds_tc_content_t {
        control: unlock,
        ..content
    };
    assert_eq!(
        encode(&bc, &raw const both, frame.as_mut_ptr(), 64).0,
        CCSDS_ERR_INVALID_FIELD
    );
    let command = ccsds_tc_content_t {
        control: unlock,
        ..ccsds_tc_content_t::default()
    };
    assert_eq!(
        encode(&bc, &raw const command, frame.as_mut_ptr(), 64).0,
        CCSDS_OK
    );
    let segmented = ccsds_tc_fields_t {
        segment_header: 1,
        ..bc
    };
    assert_eq!(
        encode(&segmented, &raw const command, frame.as_mut_ptr(), 64).0,
        CCSDS_ERR_INVALID_FIELD
    );
    // The codec's own checks: a frame type that does not match the content, a Segment Header
    // on a VC without them.
    let (status, e) = encode(&fields, &raw const command, frame.as_mut_ptr(), 64);
    assert_eq!(
        (status, e.field),
        (CCSDS_ERR_INVALID_FIELD, CCSDS_FIELD_CONTROL_COMMAND_FLAG)
    );
    let (status, e) = encode(&ad(1, Some(0)), &raw const content, frame.as_mut_ptr(), 64);
    assert_eq!(
        (status, e.field),
        (CCSDS_ERR_INVALID_FIELD, CCSDS_FIELD_SEGMENT_HEADER)
    );
    // A frame above the channel's maximum of 64 octets (TC-007).
    let big = [0_u8; 60];
    let too_big = ccsds_tc_content_t {
        user_data: big.as_ptr(),
        user_data_len: 60,
        ..content
    };
    let mut roomy = [0xEE_u8; 128];
    let (status, _) = encode(&fields, &raw const too_big, roomy.as_mut_ptr(), 128);
    assert_eq!(status, CCSDS_ERR_OUT_OF_RANGE);
    assert!(roomy.iter().all(|&b| b == 0xEE));
    // An empty User Data on a Type-D frame (TC-004).
    let empty = ccsds_tc_content_t {
        user_data_len: 0,
        ..content
    };
    let (status, e) = encode(&fields, &raw const empty, frame.as_mut_ptr(), 64);
    assert_eq!(
        (status, e.field),
        (CCSDS_ERR_INVALID_FIELD, CCSDS_FIELD_FRAME_DATA_FIELD)
    );
}

#[test]
fn control_commands() {
    // req: TC-005, CABI-022
    let mut c = ccsds_tc_control_t::default();
    let mut e = detail();
    let mut octets = [0xEE_u8; 3];
    let mut n = 0_usize;
    let set_vr = ccsds_tc_control_t {
        command: CCSDS_TC_CONTROL_SET_VR,
        set_vr_value: 0x2A,
    };
    // SAFETY: input slice, `c`, and `e` are live locals.
    let rc =
        unsafe { ccsds_tc_control_decode([0x82, 0, 0x2A].as_ptr(), 3, &raw mut c, &raw mut e) };
    assert_eq!(rc, CCSDS_OK);
    assert_eq!(c, set_vr);
    // SAFETY: input slice, `c`, and `e` are live locals.
    let rc = unsafe { ccsds_tc_control_decode([0x82, 0].as_ptr(), 2, &raw mut c, &raw mut e) };
    assert_eq!(rc, CCSDS_ERR_RESERVED_VALUE);
    assert_eq!(e.field, CCSDS_FIELD_CONTROL_COMMAND);
    // SAFETY: `set_vr`, `octets`, `n`, and `e` are live locals.
    let rc = unsafe {
        ccsds_tc_control_encode(
            &raw const set_vr,
            octets.as_mut_ptr(),
            2,
            &raw mut n,
            &raw mut e,
        )
    };
    assert_eq!(rc, CCSDS_ERR_BUFFER_TOO_SMALL);
    assert_eq!((e.needed, octets), (3, [0xEE; 3]));
    // SAFETY: `set_vr`, `octets`, `n`, and `e` are live locals.
    let rc = unsafe {
        ccsds_tc_control_encode(
            &raw const set_vr,
            octets.as_mut_ptr(),
            3,
            &raw mut n,
            &raw mut e,
        )
    };
    assert_eq!(rc, CCSDS_OK);
    assert_eq!((n, octets), (3, [0x82, 0, 0x2A]));
    let none = ccsds_tc_control_t::default();
    // SAFETY: `none`, `octets`, `n`, and `e` are live locals.
    let rc = unsafe {
        ccsds_tc_control_encode(
            &raw const none,
            octets.as_mut_ptr(),
            3,
            &raw mut n,
            &raw mut e,
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
}

#[test]
fn the_clcw_crosses_as_a_word() {
    // req: TC-030, TC-031, CABI-022, API-032
    let mut e = detail();
    // A CLCW round trip as a word, and its spares in lenient mode.
    let clcw = ccsds_clcw_t {
        cop_in_effect: CCSDS_CLCW_COP_1,
        vcid: 5,
        retransmit: 1,
        farm_b_counter: 2,
        report_value: 42,
        ..ccsds_clcw_t::default()
    };
    let mut word = 0_u32;
    let mut back = ccsds_clcw_t::default();
    let mut anomalies = u32::MAX;
    // SAFETY: `clcw`, `word`, and `e` are live locals.
    let rc = unsafe { ccsds_clcw_encode(&raw const clcw, &raw mut word, &raw mut e) };
    assert_eq!(rc, CCSDS_OK);
    assert_eq!(word, 0x0114_0C2A);
    // SAFETY: `back`, `anomalies`, and `e` are live locals.
    let decoded = unsafe {
        ccsds_clcw_decode(
            word,
            CCSDS_MODE_STRICT,
            &raw mut back,
            &raw mut anomalies,
            &raw mut e,
        )
    };
    assert_eq!((decoded, back, anomalies), (CCSDS_OK, clcw, 0));
    // SAFETY: `back`, `anomalies`, and `e` are live locals.
    let spare = unsafe {
        ccsds_clcw_decode(
            word | 0x0100,
            CCSDS_MODE_STRICT,
            &raw mut back,
            &raw mut anomalies,
            &raw mut e,
        )
    };
    assert_eq!(spare, CCSDS_ERR_RESERVED_VALUE);
    // SAFETY: `back`, `anomalies`, and `e` are live locals.
    let lenient = unsafe {
        ccsds_clcw_decode(
            word | 0x0100,
            CCSDS_MODE_LENIENT,
            &raw mut back,
            &raw mut anomalies,
            &raw mut e,
        )
    };
    assert_eq!(
        (lenient, anomalies),
        (CCSDS_OK, CCSDS_TC_ANOMALY_CLCW_SPARE_SET)
    );
    // SAFETY: `back`, `anomalies`, and `e` are live locals; invalid mode is rejected.
    let rc = unsafe { ccsds_clcw_decode(word, 2, &raw mut back, &raw mut anomalies, &raw mut e) };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // SAFETY: NULL anomalies pointer is rejected before any write.
    let rc = unsafe {
        ccsds_clcw_decode(
            word,
            CCSDS_MODE_STRICT,
            &raw mut back,
            null_mut(),
            &raw mut e,
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    let flag = ccsds_clcw_t { lockout: 2, ..clcw };
    // SAFETY: `flag`, `word`, and `e` are live locals.
    let rc = unsafe { ccsds_clcw_encode(&raw const flag, &raw mut word, &raw mut e) };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    let vcid = ccsds_clcw_t { vcid: 64, ..clcw };
    // SAFETY: `vcid`, `word`, and `e` are live locals.
    let rc = unsafe { ccsds_clcw_encode(&raw const vcid, &raw mut word, &raw mut e) };
    assert_eq!(rc, CCSDS_ERR_OUT_OF_RANGE);
    assert_eq!(e.field, CCSDS_FIELD_VC_ID);
}

#[test]
fn the_stream_intake_pipeline() {
    // req: TC-020, TC-021, CABI-012, CABI-022
    let table = TcTable::new(&mc(), &vcs(), &maps());
    let (frame, _) = written(&ad(1, None), &[1, 2]);
    let mut unit = frame.clone();
    unit.extend_from_slice(&frame);
    unit.extend_from_slice(&[0x55, 0x55, 0x55]);

    let mut offset = 0;
    let mut item = ccsds_tc_stream_item_t::default();
    // SAFETY: pointers point to valid stack, table, and slice buffers.
    let status = unsafe {
        ccsds_tc_stream_next(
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
        (status, item.kind, item.range.offset, item.range.len, offset),
        (
            CCSDS_OK,
            CCSDS_TC_STREAM_ACCEPTED,
            0,
            frame.len(),
            frame.len()
        )
    );
    assert_eq!(item.frame.header.scid, 0x155);

    // SAFETY: pointers point to valid stack, table, and slice buffers.
    let status = unsafe {
        ccsds_tc_stream_next(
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
        (status, item.kind, item.range.offset, item.range.len, offset),
        (
            CCSDS_OK,
            CCSDS_TC_STREAM_ACCEPTED,
            frame.len(),
            frame.len(),
            frame.len() * 2
        )
    );

    // SAFETY: pointers point to valid stack, table, and slice buffers.
    let status = unsafe {
        ccsds_tc_stream_next(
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
            status,
            item.kind,
            item.range.offset,
            item.range.len,
            item.discard_reason,
            offset
        ),
        (
            CCSDS_OK,
            CCSDS_TC_STREAM_DISCARDED,
            frame.len() * 2,
            3,
            CCSDS_TC_DISCARD_FILL,
            unit.len()
        )
    );

    // SAFETY: pointers point to valid stack, table, and slice buffers.
    let status = unsafe {
        ccsds_tc_stream_next(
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
        (status, item.kind, item.range.len, offset),
        (CCSDS_OK, CCSDS_TC_STREAM_END, 0, unit.len())
    );
}

#[test]
fn stream_rejects_overlapping_pointers() {
    // req: CABI-022
    let table = TcTable::new(&mc(), &vcs(), &maps());
    let unit = [0x31_u8, 0x55, 0x04, 0x05, 0x00, 0x00];
    let mut item = ccsds_tc_stream_item_t::default();

    // 1. offset pointing into unit buffer is rejected
    let mut buffer = [0_usize; 8];
    // The mutable pointer first, the other derived from it: a later borrow of `buffer` would end
    // an earlier one (Stacked Borrows).
    let offset_ptr = buffer.as_mut_ptr();
    let unit_ptr = offset_ptr.cast::<u8>().cast_const();
    // SAFETY: pointers point to valid aligned stack buffer and table.
    let status = unsafe {
        ccsds_tc_stream_next(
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
    assert_eq!(status, CCSDS_ERR_INVALID_FIELD);

    // 2. out overlapping offset is rejected (e.g. &item.offset as offset and &item as out)
    // SAFETY: pointers point to valid stack item and table.
    let status = unsafe {
        ccsds_tc_stream_next(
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
    assert_eq!(status, CCSDS_ERR_INVALID_FIELD);
}

#[test]
fn fill_above_max_fill_is_reported_as_leftover_fill() {
    // req: TC-020, CABI-012, CABI-022
    // OI-47: the rest that starts no valid header is CCSDS_TC_DISCARD_FILL up to `max_fill`
    // octets and CCSDS_TC_DISCARD_LEFTOVER_FILL above it; both take all of the rest, in both
    // modes. `usize::MAX` is no bound, and 0 reports every octet of fill as leftover. The two
    // items name different fields: Fill the Frame Data Field, LeftoverFill the Frame Length.
    let table = TcTable::new(&mc(), &vcs(), &maps());
    let (frame, _) = written(&ad(1, None), &[1, 2]);
    let mut unit = frame.clone();
    unit.extend_from_slice(&[0x55; 7]);
    for mode in [CCSDS_MODE_STRICT, CCSDS_MODE_LENIENT] {
        for (max_fill, want, field) in [
            (6, CCSDS_TC_DISCARD_LEFTOVER_FILL, CCSDS_FIELD_FRAME_LEN),
            (7, CCSDS_TC_DISCARD_FILL, CCSDS_FIELD_FRAME_DATA_FIELD),
            (
                usize::MAX,
                CCSDS_TC_DISCARD_FILL,
                CCSDS_FIELD_FRAME_DATA_FIELD,
            ),
            (0, CCSDS_TC_DISCARD_LEFTOVER_FILL, CCSDS_FIELD_FRAME_LEN),
        ] {
            let mut offset = frame.len();
            let mut item = ccsds_tc_stream_item_t::default();
            // SAFETY: pointers point to valid stack, table, and slice buffers.
            let status = unsafe {
                ccsds_tc_stream_next(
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
                    status,
                    item.kind,
                    item.range.len,
                    item.discard_reason,
                    item.error_field,
                    offset
                ),
                (
                    CCSDS_OK,
                    CCSDS_TC_STREAM_DISCARDED,
                    7,
                    want,
                    field,
                    unit.len()
                ),
                "mode {mode} max_fill {max_fill}"
            );
        }
    }
    assert_eq!(CCSDS_TC_DISCARD_LEFTOVER_FILL, 22);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "straight-line table handle lifecycle and overlap checks"
)]
fn table_handle_lifecycle_and_overlap() {
    // req: CABI-031, CABI-032, CABI-022
    assert_eq!(size_of::<ccsds_tc_table_t>(), 8 * CCSDS_TC_TABLE_WORDS);
    assert_eq!(align_of::<ccsds_tc_table_t>(), align_of::<u64>());
    let (mc, vcs, maps) = (mc(), vcs(), maps());
    let (frame, _) = written(&ad(1, None), &[1, 2]);
    let mut view = ccsds_tc_frame_t::default();
    let mut pair = [
        ccsds_tc_table_t {
            words: [0; CCSDS_TC_TABLE_WORDS],
        },
        ccsds_tc_table_t {
            words: [0; CCSDS_TC_TABLE_WORDS],
        },
    ];
    let h = pair.as_mut_ptr();
    // NULL and misaligned storage rejected by init.
    for bad in [null_mut(), h.wrapping_byte_add(4)] {
        // SAFETY: NULL or misaligned storage is rejected before any write.
        let rc = unsafe {
            ccsds_tc_table_init(
                bad,
                &raw const mc,
                vcs.as_ptr(),
                vcs.len(),
                maps.as_ptr(),
                maps.len(),
                null_mut(),
            )
        };
        assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    }
    // NULL handle -> INVALID_FIELD (CABI-022); zeroed storage -> INVALID_HANDLE (CABI-032).
    // SAFETY: NULL handle is rejected before any read; `frame` and `view` are live locals.
    let rc = unsafe {
        ccsds_tc_decode(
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
        ccsds_tc_decode(
            frame.as_ptr(),
            frame.len(),
            h,
            CCSDS_MODE_STRICT,
            &raw mut view,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_HANDLE);
    // SAFETY: `h`, `mc`, `vcs`, and `maps` are live and valid.
    let rc = unsafe {
        ccsds_tc_table_init(
            h,
            &raw const mc,
            vcs.as_ptr(),
            vcs.len(),
            maps.as_ptr(),
            maps.len(),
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
        ccsds_tc_decode(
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
    let user = [1_u8, 2];
    let content = ccsds_tc_content_t {
        user_data: user.as_ptr(),
        user_data_len: user.len(),
        control: ccsds_tc_control_t::default(),
    };
    let f = ad(1, None);
    let mut n = 0_usize;
    // SAFETY: output overlapping `h` is rejected before any write.
    let rc = unsafe {
        ccsds_tc_encode(
            h,
            &raw const f,
            &raw const content,
            h.cast::<u8>(),
            64,
            &raw mut n,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // Deinitialized storage -> INVALID_HANDLE; NULL deinit is a no-op.
    // SAFETY: `h` is a valid handle.
    unsafe { ccsds_tc_table_deinit(h) };
    // SAFETY: `h` has been deinitialized; dead tag is rejected.
    let rc = unsafe {
        ccsds_tc_decode(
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
    unsafe { ccsds_tc_table_deinit(null_mut()) };
}
