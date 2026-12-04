//! The contract of the C ABI itself, called as a C caller calls it: argument checks
//! (CABI-022), error detail (CABI-020, CABI-021), and the
//! storage and handles of the stateful helpers (CABI-031, CABI-032).
#![expect(clippy::unwrap_used, reason = "test-only harness (RS-018)")]
#![expect(unsafe_code, reason = "the tests call the C ABI")]

use core::ptr::{null, null_mut};

use ccsds_ffi::capacities::CCSDS_SPP_TRACKER_MAX_APIDS;
use ccsds_ffi::error::*;
use ccsds_ffi::oid::*;
use ccsds_ffi::spp::*;
use ccsds_ffi::spp_state::*;
use ccsds_ffi::time::*;
use ccsds_ffi::{
    CCSDS_ABI_VERSION, CCSDS_ABI_VERSION_MAJOR, CCSDS_ABI_VERSION_MINOR, CCSDS_ABI_VERSION_PATCH,
    CCSDS_MODE_STRICT, ccsds_abi_version, ccsds_error_detail_t,
};

fn size<T>() -> u32 {
    u32::try_from(size_of::<T>()).unwrap()
}

const fn spp_cfg() -> ccsds_spp_config_t {
    ccsds_spp_config_t {
        max_packet_len: CCSDS_SPP_MAX_PACKET_LEN,
    }
}

const fn fields(apid: u16) -> ccsds_spp_fields_t {
    ccsds_spp_fields_t {
        packet_type: CCSDS_SPP_TELEMETRY,
        sequence_flags: CCSDS_SPP_SEQ_UNSEGMENTED,
        apid,
        sequence_count: 0,
    }
}

const PACKET: [u8; 7] = [0x00, 0x05, 0xC0, 0x00, 0x00, 0x00, 0xAA];

#[test]
fn null_pointers_are_invalid_arguments() {
    // req: CABI-022, CABI-021
    let mut view = ccsds_spp_packet_t::default();
    let mut n = 0;
    let mut d = ccsds_error_detail_t::default();
    // SAFETY: NULL input with non-zero length is rejected before any read.
    let rc = unsafe { ccsds_spp_decode(null(), 7, CCSDS_MODE_STRICT, &raw mut view, &raw mut d) };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    assert_eq!((d.kind, d.field, d.detail), (6, 0, CCSDS_DETAIL_NONE));
    // SAFETY: NULL output pointer is rejected before any write.
    let rc = unsafe {
        ccsds_spp_decode(
            PACKET.as_ptr(),
            7,
            CCSDS_MODE_STRICT,
            null_mut(),
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // An empty buffer may be NULL: the decoder then reports what it needs.
    // SAFETY: NULL with length 0 is permitted; `n` and `d` are live locals.
    let rc = unsafe { ccsds_spp_peek_length(null(), 0, &raw mut n, &raw mut d) };
    assert_eq!(rc, CCSDS_ERR_INCOMPLETE);
    assert_eq!((d.kind, d.detail, d.needed), (2, CCSDS_DETAIL_NEEDED, 6));
    let cfg = spp_cfg();
    let f = fields(5);
    // SAFETY: NULL config is rejected before any read.
    let rc = unsafe {
        ccsds_spp_encode(
            null(),
            &raw const f,
            null(),
            0,
            PACKET.as_ptr(),
            1,
            null_mut(),
            0,
            &raw mut n,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // SAFETY: NULL fields pointer is rejected before any read.
    let rc = unsafe {
        ccsds_spp_encode(
            &raw const cfg,
            null(),
            null(),
            0,
            PACKET.as_ptr(),
            1,
            null_mut(),
            0,
            &raw mut n,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // The output buffer of 0 octets may be NULL: too small, with `needed`.
    // SAFETY: NULL output with cap 0 is permitted; `cfg`, `f`, `n`, and `d` are live locals.
    let rc = unsafe {
        ccsds_spp_encode(
            &raw const cfg,
            &raw const f,
            null(),
            0,
            PACKET.as_ptr(),
            1,
            null_mut(),
            0,
            &raw mut n,
            &raw mut d,
        )
    };
    assert_eq!(rc, CCSDS_ERR_BUFFER_TOO_SMALL);
    assert_eq!((d.kind, d.needed), (1, 7));
    // An unknown mode constant.
    // SAFETY: `PACKET` and `view` are live locals; unknown mode is rejected.
    let rc = unsafe { ccsds_spp_decode(PACKET.as_ptr(), 7, 2, &raw mut view, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
}

#[test]
fn outputs_must_not_overlap_inputs() {
    // req: CABI-022
    let cfg = spp_cfg();
    let f = fields(5);
    let mut buf = [0_u8; 32];
    let mut n = 0;
    let base = buf.as_mut_ptr();
    // SAFETY: offset 2 is within the 32-byte `buf` allocation.
    let out_overlap = unsafe { base.add(2) };
    // SAFETY: overlapping input and output ranges are rejected before any slice is created.
    let rc = unsafe {
        ccsds_spp_encode(
            &raw const cfg,
            &raw const f,
            null(),
            0,
            base.cast_const(),
            4,
            out_overlap,
            16,
            &raw mut n,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // SAFETY: offset 4 is within the 32-byte `buf` allocation.
    let out_disjoint = unsafe { base.add(4) };
    // SAFETY: `base..base+4` and `out_disjoint..out_disjoint+16` are disjoint ranges inside `buf`.
    let rc = unsafe {
        ccsds_spp_encode(
            &raw const cfg,
            &raw const f,
            null(),
            0,
            base.cast_const(),
            4,
            out_disjoint,
            16,
            &raw mut n,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_OK);
    assert_eq!(n, 10);
}

#[test]
fn errors_carry_their_field_code_and_values() {
    // req: CABI-021, API-082
    let cfg = spp_cfg();
    let f = fields(4096);
    let mut out = [0_u8; 16];
    let mut n = 0;
    let mut d = ccsds_error_detail_t::default();
    // SAFETY: every pointer is to a live local.
    let status = unsafe {
        ccsds_spp_encode(
            &raw const cfg,
            &raw const f,
            null(),
            0,
            PACKET.as_ptr(),
            1,
            out.as_mut_ptr(),
            out.len(),
            &raw mut n,
            &raw mut d,
        )
    };
    assert_eq!(status, CCSDS_ERR_OUT_OF_RANGE);
    assert_eq!(
        d,
        ccsds_error_detail_t {
            kind: 5,
            field: ccsds_ffi::field::CCSDS_FIELD_APID,
            detail: CCSDS_DETAIL_EXPECTED,
            needed: 0,
            expected: 2047,
            found: 4096,
        }
    );
    // The detail is written only on failure.
    let ok_fields = fields(5);
    // SAFETY: as above.
    let ok = unsafe {
        ccsds_spp_encode(
            &raw const cfg,
            &raw const ok_fields,
            null(),
            0,
            PACKET.as_ptr(),
            1,
            out.as_mut_ptr(),
            out.len(),
            &raw mut n,
            &raw mut d,
        )
    };
    assert_eq!((ok, d.found), (CCSDS_OK, 4096));
}

#[test]
fn configurations_are_checked_where_they_are_parsed() {
    // req: CABI-022
    let ok = spp_cfg();
    // SAFETY: `ok` is a live local.
    let rc = unsafe { ccsds_spp_config_check(&raw const ok, null_mut()) };
    assert_eq!(rc, CCSDS_OK);
    // SAFETY: NULL is rejected before any read.
    let rc = unsafe { ccsds_spp_config_check(core::ptr::null(), null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    let bad = ccsds_spp_config_t { max_packet_len: 6 };
    let mut d = ccsds_error_detail_t::default();
    // SAFETY: `bad` and `d` are live locals.
    let rc = unsafe { ccsds_spp_config_check(&raw const bad, &raw mut d) };
    assert_eq!(rc, CCSDS_ERR_INVALID_CONFIG);
    assert_eq!(d.field, ccsds_ffi::field::CCSDS_FIELD_MAX_PACKET_LEN);
    let format = ccsds_time_format_t {
        code: CCSDS_TIME_CDS,
        ..ccsds_time_format_t::default()
    };
    let mut t_len = 0;
    // SAFETY: `format` and `t_len` are live locals.
    let rc = unsafe { ccsds_time_format_t_len(&raw const format, &raw mut t_len, null_mut()) };
    assert_eq!(rc, CCSDS_OK);
    assert_eq!(t_len, 6);
    let flag = ccsds_time_format_t {
        agency_epoch: 2,
        ..format
    };
    // SAFETY: `flag` and `t_len` are live locals.
    let rc = unsafe { ccsds_time_format_t_len(&raw const flag, &raw mut t_len, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
}

const fn tracker_storage() -> ccsds_spp_tracker_t {
    ccsds_spp_tracker_t {
        words: [0; CCSDS_SPP_TRACKER_WORDS],
    }
}

#[test]
fn storage_is_typed() {
    // req: CABI-031, CABI-030
    let cfg = ccsds_spp_tracker_config_t { capacity: 2 };
    // The C compiler supplies size and alignment: the type is its words, at the alignment of
    // `uint64_t`.
    assert_eq!(
        size_of::<ccsds_spp_tracker_t>(),
        8 * CCSDS_SPP_TRACKER_WORDS
    );
    assert_eq!(
        size_of::<ccsds_spp_segmenter_t>(),
        8 * CCSDS_SPP_SEGMENTER_WORDS
    );
    assert_eq!(
        size_of::<ccsds_spp_reassembler_t>(),
        8 * CCSDS_SPP_REASSEMBLER_WORDS
    );
    assert_eq!(
        size_of::<ccsds_oid_generator_t>(),
        8 * CCSDS_OID_GENERATOR_WORDS
    );
    for align in [
        align_of::<ccsds_spp_tracker_t>(),
        align_of::<ccsds_spp_segmenter_t>(),
        align_of::<ccsds_spp_reassembler_t>(),
        align_of::<ccsds_oid_generator_t>(),
    ] {
        assert_eq!(align, align_of::<u64>());
    }
    let mut tracker = tracker_storage();
    let odd = (&raw mut tracker).wrapping_byte_add(4);
    for storage in [odd, null_mut()] {
        // SAFETY: misaligned or NULL storage is rejected before any write.
        let rc = unsafe { ccsds_spp_tracker_init(storage, &raw const cfg, null_mut()) };
        assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    }
    // The other helpers reject the same pointers through their own `_init`.
    let seg_cfg = ccsds_spp_segmenter_config_t {
        packet_type: CCSDS_SPP_TELEMETRY,
        apid: 9,
        max_user_len: 2,
    };
    let spp = spp_cfg();
    let sdu = [1_u8];
    let mut seg = ccsds_spp_segmenter_t {
        words: [0; CCSDS_SPP_SEGMENTER_WORDS],
    };
    let mut rea = ccsds_spp_reassembler_t {
        words: [0; CCSDS_SPP_REASSEMBLER_WORDS],
    };
    for storage in [(&raw mut seg).wrapping_byte_add(4), null_mut()] {
        // SAFETY: misaligned or NULL storage is rejected before any write.
        let rc = unsafe {
            ccsds_spp_segmenter_init(
                storage,
                &raw const spp,
                &raw const seg_cfg,
                sdu.as_ptr(),
                1,
                null_mut(),
            )
        };
        assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    }
    for storage in [(&raw mut rea).wrapping_byte_add(4), null_mut()] {
        // SAFETY: misaligned or NULL storage is rejected before any write.
        let rc = unsafe { ccsds_spp_reassembler_init(storage, 7, null_mut()) };
        assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    }
    let zero = ccsds_spp_tracker_config_t { capacity: 0 };
    // SAFETY: `tracker` and `zero` are live locals.
    let rc = unsafe { ccsds_spp_tracker_init(&raw mut tracker, &raw const zero, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_CONFIG);
    let big = ccsds_spp_tracker_config_t {
        capacity: u32::try_from(CCSDS_SPP_TRACKER_MAX_APIDS).unwrap() + 1,
    };
    // SAFETY: `tracker` and `big` are live locals.
    let rc = unsafe { ccsds_spp_tracker_init(&raw mut tracker, &raw const big, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_CAPACITY_EXCEEDED);
    // SAFETY: `tracker` and `cfg` are live locals.
    let rc = unsafe { ccsds_spp_tracker_init(&raw mut tracker, &raw const cfg, null_mut()) };
    assert_eq!(rc, CCSDS_OK);
}

#[test]
fn handles_are_tagged() {
    // req: CABI-032
    let cfg = ccsds_spp_tracker_config_t { capacity: 1 };
    let mut storage = tracker_storage();
    let h = &raw mut storage;
    let mut t = ccsds_spp_tracked_t::default();
    let mut len = 0;
    // Never initialized.
    // SAFETY: `h` is zero-initialized storage; `len` is a live local.
    let rc = unsafe { ccsds_spp_tracker_len(h, &raw mut len, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_HANDLE);
    // SAFETY: `h` and `cfg` are live locals.
    let rc = unsafe { ccsds_spp_tracker_init(h, &raw const cfg, null_mut()) };
    assert_eq!(rc, CCSDS_OK);
    // SAFETY: `h` is an initialized handle and `t` is a live local.
    let rc = unsafe { ccsds_spp_tracker_track(h, 5, 1, &raw mut t, null_mut()) };
    assert_eq!(rc, CCSDS_OK);
    assert_eq!(t.continuity, CCSDS_SPP_TRACK_FIRST);
    // The capacity the caller chose.
    let mut d = ccsds_error_detail_t::default();
    // SAFETY: `h`, `t`, and `d` are live locals.
    let rc = unsafe { ccsds_spp_tracker_track(h, 6, 1, &raw mut t, &raw mut d) };
    assert_eq!(rc, CCSDS_ERR_CAPACITY_EXCEEDED);
    assert_eq!(
        (d.field, d.expected, d.found),
        (ccsds_ffi::field::CCSDS_FIELD_APID, 1, 2)
    );
    let (mut known, mut count) = (false, 0_u16);
    // SAFETY: `h`, `known`, and `count` are live locals.
    let rc = unsafe { ccsds_spp_tracker_last(h, 5, &raw mut known, &raw mut count, null_mut()) };
    assert_eq!(rc, CCSDS_OK);
    assert_eq!((known, count), (true, 1));
    // Foreign: a tracker is not a segmenter or a reassembler.
    let mut remaining = 0;
    // SAFETY: `h` has a tracker tag, rejected by segmenter before access.
    let rc = unsafe { ccsds_spp_segmenter_remaining(h.cast(), &raw mut remaining, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_HANDLE);
    let mut assembling = false;
    // SAFETY: `h` has a tracker tag, rejected by reassembler before access.
    let rc =
        unsafe { ccsds_spp_reassembler_is_assembling(h.cast(), &raw mut assembling, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_HANDLE);
    // A NULL handle is an invalid argument (CABI-022).
    // SAFETY: NULL handle is rejected before any read.
    let rc = unsafe { ccsds_spp_tracker_len(null_mut(), &raw mut len, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // Deinitialized.
    // SAFETY: `h` is a valid handle.
    unsafe { ccsds_spp_tracker_deinit(h) };
    // SAFETY: `h` has been deinitialized; dead tag is rejected.
    let rc = unsafe { ccsds_spp_tracker_len(h, &raw mut len, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_HANDLE);
    let mut forgot = true;
    // SAFETY: `h` has been deinitialized; dead tag is rejected.
    let rc = unsafe { ccsds_spp_tracker_forget(h, 5, &raw mut forgot, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_HANDLE);
    // SAFETY: NULL is ignored by `deinit`.
    unsafe { ccsds_spp_tracker_deinit(null_mut()) };
}

#[test]
fn a_moved_storage_is_foreign() {
    // req: CABI-032
    let mut pair = [
        ccsds_spp_reassembler_t {
            words: [0; CCSDS_SPP_REASSEMBLER_WORDS],
        },
        ccsds_spp_reassembler_t {
            words: [0; CCSDS_SPP_REASSEMBLER_WORDS],
        },
    ];
    let h = pair.as_mut_ptr();
    let mut assembling = true;
    // SAFETY: `h` points to live storage in `pair`.
    let rc = unsafe { ccsds_spp_reassembler_init(h, 7, null_mut()) };
    assert_eq!(rc, CCSDS_OK);
    // SAFETY: `h` is an initialized handle and `assembling` is a live local.
    let rc = unsafe { ccsds_spp_reassembler_is_assembling(h, &raw mut assembling, null_mut()) };
    assert_eq!(rc, CCSDS_OK);
    assert!(!assembling);
    // SAFETY: offset 1 is within the 2-element `pair` array.
    let moved = unsafe { h.add(1) };
    // SAFETY: `h` and `moved` are non-overlapping elements of `pair`.
    unsafe { core::ptr::copy_nonoverlapping(h, moved, 1) };
    // SAFETY: `moved` has an initialized tag copied from `h`; address mismatch is rejected.
    let rc = unsafe { ccsds_spp_reassembler_is_assembling(moved, &raw mut assembling, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_HANDLE);
    // SAFETY: `moved` has an initialized tag copied from `h`; address mismatch is rejected.
    let rc = unsafe { ccsds_spp_reassembler_reset(moved, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_HANDLE);
    // SAFETY: `h` is a valid handle.
    let rc = unsafe { ccsds_spp_reassembler_reset(h, null_mut()) };
    assert_eq!(rc, CCSDS_OK);
    // SAFETY: `h` is a valid handle.
    unsafe { ccsds_spp_reassembler_deinit(h) };
    // SAFETY: `h` has been deinitialized; dead tag is rejected.
    let rc = unsafe { ccsds_spp_reassembler_reset(h, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_HANDLE);
}

#[test]
fn the_oid_generator_follows_the_handle_pattern() {
    // req: CABI-031, CABI-032, CABI-022, CMN-021, CMN-023
    let new = || ccsds_oid_generator_t {
        words: [0; CCSDS_OID_GENERATOR_WORDS],
    };
    let mut pair = [new(), new()];
    let h = pair.as_mut_ptr();
    let mut out = [0_u8; 4];
    // Never initialized.
    // SAFETY: `h` is zero-initialized storage; `out` is a live local.
    let rc = unsafe { ccsds_oid_generator_fill(h, out.as_mut_ptr(), 4, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_HANDLE);
    let odd = h.wrapping_byte_add(4);
    for (storage, form) in [
        (odd, CCSDS_OID_FIBONACCI),
        (null_mut(), CCSDS_OID_FIBONACCI),
        (h, 2),
    ] {
        // SAFETY: invalid storage pointer or form is rejected before any write.
        let rc = unsafe { ccsds_oid_generator_init(storage, form, null_mut()) };
        assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    }
    // SAFETY: `h` points to live storage in `pair`.
    let rc = unsafe { ccsds_oid_generator_init(h, CCSDS_OID_GALOIS, null_mut()) };
    assert_eq!(rc, CCSDS_OK);
    // SAFETY: `h` is an initialized handle and `out` is a live 4-byte buffer.
    let rc = unsafe { ccsds_oid_generator_fill(h, out.as_mut_ptr(), 4, null_mut()) };
    assert_eq!(rc, CCSDS_OK);
    assert_eq!(out, [0xFF; 4]);
    // A rejected fill (the output overlaps the storage) leaves the generator as it was.
    // SAFETY: offset 8 is within the `ccsds_oid_generator_t` allocation.
    let overlap_out = unsafe { h.cast::<u8>().add(8) };
    // SAFETY: output overlapping `h` is rejected before any write.
    let rc = unsafe { ccsds_oid_generator_fill(h, overlap_out, 4, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // A NULL handle is an invalid argument (CABI-022); a tracker is foreign.
    // SAFETY: NULL handle is rejected before any read.
    let rc = unsafe { ccsds_oid_generator_fill(null_mut(), out.as_mut_ptr(), 4, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    let mut len = 0;
    // SAFETY: `h` has an OID tag, rejected by tracker before access.
    let rc = unsafe { ccsds_spp_tracker_len(h.cast(), &raw mut len, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_HANDLE);
    // Moved: a copy of the storage is foreign; the original continues the sequence.
    // SAFETY: offset 1 is within the 2-element `pair` array.
    let moved = unsafe { h.add(1) };
    // SAFETY: `h` and `moved` are non-overlapping elements of `pair`.
    unsafe { core::ptr::copy_nonoverlapping(h, moved, 1) };
    // SAFETY: `moved` has an initialized tag copied from `h`; address mismatch is rejected.
    let rc = unsafe { ccsds_oid_generator_fill(moved, out.as_mut_ptr(), 4, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_HANDLE);
    // SAFETY: `h` is still a valid handle and `out` is a live 4-byte buffer.
    let rc = unsafe { ccsds_oid_generator_fill(h, out.as_mut_ptr(), 4, null_mut()) };
    assert_eq!(rc, CCSDS_OK);
    assert_eq!(
        out,
        [0x6D, 0xB6, 0xD8, 0x61],
        "132.0 Annex D, octets 4 to 7"
    );
    // SAFETY: `h` is a valid handle.
    unsafe { ccsds_oid_generator_deinit(h) };
    // SAFETY: `h` has been deinitialized; dead tag is rejected.
    let rc = unsafe { ccsds_oid_generator_fill(h, out.as_mut_ptr(), 4, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_HANDLE);
    // SAFETY: NULL is ignored by `deinit`.
    unsafe { ccsds_oid_generator_deinit(null_mut()) };
}

#[test]
fn helpers_never_keep_a_buffer() {
    // req: API-060, SPP-013, CABI-022
    let spp = spp_cfg();
    let cfg = ccsds_spp_segmenter_config_t {
        packet_type: CCSDS_SPP_TELEMETRY,
        apid: 9,
        max_user_len: 2,
    };
    let sdu = [1_u8, 2, 3];
    let mut storage = ccsds_spp_segmenter_t {
        words: [0; CCSDS_SPP_SEGMENTER_WORDS],
    };
    let h = &raw mut storage;
    let mut out = [0_u8; 16];
    let (mut n, mut next) = (0, 0_u16);
    let mut d = ccsds_error_detail_t::default();
    // SAFETY: `h`, `spp`, `cfg`, and `sdu` are live locals.
    let rc = unsafe {
        ccsds_spp_segmenter_init(
            h,
            &raw const spp,
            &raw const cfg,
            sdu.as_ptr(),
            3,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_OK);
    // The same SDU, moved elsewhere, is fine; one of another length is not.
    let moved = sdu;
    // SAFETY: `h`, `moved`, `out`, `n`, and `next` are live locals.
    let rc = unsafe {
        ccsds_spp_segmenter_next(
            h,
            moved.as_ptr(),
            3,
            0,
            null(),
            0,
            out.as_mut_ptr(),
            16,
            &raw mut n,
            &raw mut next,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_OK);
    assert_eq!((n, next), (8, 1));
    // SAFETY: `h`, `sdu`, `out`, `n`, `next`, and `d` are live locals.
    let rc = unsafe {
        ccsds_spp_segmenter_next(
            h,
            sdu.as_ptr(),
            2,
            1,
            null(),
            0,
            out.as_mut_ptr(),
            16,
            &raw mut n,
            &raw mut next,
            &raw mut d,
        )
    };
    assert_eq!(rc, CCSDS_ERR_LENGTH_MISMATCH);
    assert_eq!(d.field, ccsds_ffi::field::CCSDS_FIELD_SDU);
    // The output may not overlap the helper's storage.
    // SAFETY: output overlapping `h` is rejected before any write.
    let rc = unsafe {
        ccsds_spp_segmenter_next(
            h,
            sdu.as_ptr(),
            3,
            1,
            null(),
            0,
            h.cast(),
            16,
            &raw mut n,
            &raw mut next,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    let mut remaining = 0;
    // SAFETY: `h` and `remaining` are live locals.
    let rc = unsafe { ccsds_spp_segmenter_remaining(h, &raw mut remaining, null_mut()) };
    assert_eq!(rc, CCSDS_OK);
    assert_eq!(remaining, 1);
    // SAFETY: `h` is a valid handle.
    unsafe { ccsds_spp_segmenter_deinit(h) };
}

#[test]
fn reassembly_takes_the_buffer_on_every_push() {
    // req: API-060, SPP-013
    let first = [0x00_u8, 0x07, 0x40, 0x00, 0x00, 0x01, 0xA1, 0xA2];
    let last = [0x00_u8, 0x07, 0x80, 0x01, 0x00, 0x00, 0xA3];
    let layout = ccsds_spp_secondary_layout_t {
        kind: CCSDS_SPP_SECONDARY_ABSENT,
        time_format: ccsds_time_format_t::default(),
        ..ccsds_spp_secondary_layout_t::default()
    };
    let mut storage = ccsds_spp_reassembler_t {
        words: [0; CCSDS_SPP_REASSEMBLER_WORDS],
    };
    let h = &raw mut storage;
    let mut buf = [0_u8; 8];
    let mut r = ccsds_spp_reassembly_t::default();
    let mut d = ccsds_error_detail_t::default();
    // SAFETY: `h` points to live storage.
    let rc = unsafe { ccsds_spp_reassembler_init(h, 7, null_mut()) };
    assert_eq!(rc, CCSDS_OK);
    // SAFETY: `h`, `first`, `layout`, `buf`, and `r` are live locals.
    let rc = unsafe {
        ccsds_spp_reassembler_push(
            h,
            first.as_ptr(),
            8,
            CCSDS_MODE_STRICT,
            &raw const layout,
            buf.as_mut_ptr(),
            8,
            &raw mut r,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_OK);
    assert_eq!(r.status, CCSDS_SPP_REASSEMBLY_IN_PROGRESS);
    // A buffer too short for the SDU in progress.
    // SAFETY: `h`, `last`, `layout`, `buf`, `r`, and `d` are live locals.
    let rc = unsafe {
        ccsds_spp_reassembler_push(
            h,
            last.as_ptr(),
            7,
            CCSDS_MODE_STRICT,
            &raw const layout,
            buf.as_mut_ptr(),
            1,
            &raw mut r,
            &raw mut d,
        )
    };
    assert_eq!(rc, CCSDS_ERR_BUFFER_TOO_SMALL);
    assert_eq!(d.needed, 2);
    // Another APID.
    let other = [0x00_u8, 0x08, 0xC0, 0x00, 0x00, 0x00, 0x01];
    // SAFETY: `h`, `other`, `layout`, `buf`, `r`, and `d` are live locals.
    let rc = unsafe {
        ccsds_spp_reassembler_push(
            h,
            other.as_ptr(),
            7,
            CCSDS_MODE_STRICT,
            &raw const layout,
            buf.as_mut_ptr(),
            8,
            &raw mut r,
            &raw mut d,
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    assert_eq!(d.field, ccsds_ffi::field::CCSDS_FIELD_APID);
    let mut assembling = false;
    // SAFETY: `h` and `assembling` are live locals.
    let rc = unsafe { ccsds_spp_reassembler_is_assembling(h, &raw mut assembling, null_mut()) };
    assert_eq!(rc, CCSDS_OK);
    assert!(assembling);
    // SAFETY: `h`, `last`, `layout`, `buf`, and `r` are live locals.
    let rc = unsafe {
        ccsds_spp_reassembler_push(
            h,
            last.as_ptr(),
            7,
            CCSDS_MODE_STRICT,
            &raw const layout,
            buf.as_mut_ptr(),
            8,
            &raw mut r,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_OK);
    assert_eq!((r.status, r.sdu_len), (CCSDS_SPP_REASSEMBLY_COMPLETE, 3));
    assert_eq!(&buf[..3], &[0xA1, 0xA2, 0xA3]);
    // SAFETY: `h` is a valid handle.
    let rc = unsafe { ccsds_spp_reassembler_reset(h, null_mut()) };
    assert_eq!(rc, CCSDS_OK);
}

#[test]
fn reassembly_reports_the_octets_discarded() {
    // req: SPP-013
    let first = [0x00_u8, 0x07, 0x40, 0x00, 0x00, 0x01, 0xA1, 0xA2];
    let layout = ccsds_spp_secondary_layout_t {
        kind: CCSDS_SPP_SECONDARY_ABSENT,
        ..ccsds_spp_secondary_layout_t::default()
    };
    let mut storage = ccsds_spp_reassembler_t {
        words: [0; CCSDS_SPP_REASSEMBLER_WORDS],
    };
    let h = &raw mut storage;
    let mut buf = [0_u8; 8];
    let mut r = ccsds_spp_reassembly_t::default();
    // SAFETY: `h` points to live storage.
    let rc = unsafe { ccsds_spp_reassembler_init(h, 7, null_mut()) };
    assert_eq!(rc, CCSDS_OK);
    // A first segment of 2 octets, then an unsegmented packet: the 2 octets are discarded.
    let whole = [0x00_u8, 0x07, 0xC0, 0x01, 0x00, 0x00, 0xA9];
    for (packet, len) in [(&first[..], 8), (&whole[..], 7)] {
        // SAFETY: `h`, `packet`, `layout`, `buf`, and `r` are live locals.
        let rc = unsafe {
            ccsds_spp_reassembler_push(
                h,
                packet.as_ptr(),
                len,
                CCSDS_MODE_STRICT,
                &raw const layout,
                buf.as_mut_ptr(),
                8,
                &raw mut r,
                null_mut(),
            )
        };
        assert_eq!(rc, CCSDS_OK);
    }
    assert_eq!(
        (r.discarded, r.discarded_octets, r.status, r.sdu_len),
        (
            CCSDS_SPP_DISCARD_INTERRUPTED,
            2,
            CCSDS_SPP_REASSEMBLY_COMPLETE,
            1
        )
    );
    // SAFETY: `h` is a valid handle.
    let rc = unsafe { ccsds_spp_reassembler_reset(h, null_mut()) };
    assert_eq!(rc, CCSDS_OK);
}

#[test]
fn counts_and_epi_checks() {
    // req: SPP-011, EPP-010, CABI-020
    let mut next = 0_u16;
    let mut d = ccsds_error_detail_t::default();
    let cfg = ccsds_ffi::epp::ccsds_epp_config_t {
        min_data_len: 1,
        max_data_len: 8,
        valid_epis: 1 << 2,
        valid_extended_epis: 0,
    };
    // SAFETY: `next` is a live local.
    let rc = unsafe { ccsds_spp_sequence_count_next(16_383, &raw mut next, null_mut()) };
    assert_eq!(rc, CCSDS_OK);
    assert_eq!(next, 0);
    // SAFETY: `next` and `d` are live locals.
    let rc = unsafe { ccsds_spp_sequence_count_next(16_384, &raw mut next, &raw mut d) };
    assert_eq!(rc, CCSDS_ERR_OUT_OF_RANGE);
    assert_eq!(d.field, ccsds_ffi::field::CCSDS_FIELD_SEQUENCE_COUNT);
    // SAFETY: `cfg` is a live local.
    let rc = unsafe { ccsds_ffi::epp::ccsds_epp_check(&raw const cfg, 2, 0, 0, 4, null_mut()) };
    assert_eq!(rc, CCSDS_OK);
    // SAFETY: `cfg` and `d` are live locals.
    let rc = unsafe { ccsds_ffi::epp::ccsds_epp_check(&raw const cfg, 3, 0, 0, 4, &raw mut d) };
    assert_eq!(rc, CCSDS_ERR_UNKNOWN_CHANNEL);
    assert_eq!(d.field, ccsds_ffi::field::CCSDS_FIELD_EPI);
    // SAFETY: `cfg` and `d` are live locals.
    let rc = unsafe { ccsds_ffi::epp::ccsds_epp_check(&raw const cfg, 2, 1, 16, 4, &raw mut d) };
    assert_eq!(rc, CCSDS_ERR_OUT_OF_RANGE);
    // SAFETY: `cfg` and `d` are live locals.
    let rc = unsafe { ccsds_ffi::epp::ccsds_epp_check(&raw const cfg, 2, 0, 0, 9, &raw mut d) };
    assert_eq!(rc, CCSDS_ERR_OUT_OF_RANGE);
    assert_eq!(d.field, ccsds_ffi::field::CCSDS_FIELD_DATA_LEN);
}

/// Calls `ccsds_spp_peek_length` on a 3-octet prefix, which fails with `Incomplete`
/// (`needed` = 6), writing the detail into `words`.
fn short_peek(words: &mut [u64]) -> u32 {
    words.fill(u64::MAX);
    let detail = words.as_mut_ptr().cast::<ccsds_error_detail_t>();
    let mut n = 0;
    // SAFETY: `words` is aligned to 8 and holds a whole detail or more.
    unsafe { ccsds_spp_peek_length(PACKET.as_ptr(), 3, &raw mut n, detail) }
}

#[test]
fn the_detail_is_written_whole() {
    // req: CABI-021
    let full = usize::try_from(size::<ccsds_error_detail_t>()).unwrap();
    let mut words = vec![0_u64; 8];
    assert_eq!(short_peek(&mut words), CCSDS_ERR_INCOMPLETE);
    // SAFETY: `words` holds a whole, aligned detail.
    let d = unsafe { words.as_ptr().cast::<ccsds_error_detail_t>().read() };
    assert_eq!(
        (d.kind, d.field, d.detail, d.needed, d.expected, d.found),
        (2, 0, CCSDS_DETAIL_NEEDED, 6, 0, 0)
    );
    // Nothing beyond the struct is written.
    #[expect(
        clippy::host_endian_bytes,
        reason = "inspects raw host-memory bytes of an aligned u64 backing buffer"
    )]
    let o: Vec<u8> = words.iter().flat_map(|w| w.to_ne_bytes()).collect();
    assert!(o[full..].iter().all(|&b| b == 0xFF));
}

#[test]
fn a_date_fills_the_fields_of_its_variation_and_zeroes_the_others() {
    // req: TIME-030, CABI-010, CABI-011
    let options = ccsds_time_ascii_options_t {
        max_fraction_digits: 12,
    };
    let parse = |text: &[u8]| {
        let mut t = ccsds_time_ascii_t::default();
        // SAFETY: every pointer is to a live local or slice.
        let status = unsafe {
            ccsds_time_ascii_parse(
                text.as_ptr(),
                text.len(),
                &raw const options,
                &raw mut t,
                null_mut(),
            )
        };
        assert_eq!(status, 0);
        t
    };
    let a = parse(b"2024-02-29T12:34:56Z");
    assert_eq!(
        (a.variation, a.year, a.month, a.day, a.day_of_year),
        (CCSDS_TIME_MONTH_DAY, 2024, 2, 29, 0)
    );
    let b = parse(b"2024-060T12:34:56Z");
    assert_eq!(
        (b.variation, b.year, b.month, b.day, b.day_of_year),
        (CCSDS_TIME_DAY_OF_YEAR, 2024, 0, 0, 60)
    );

    // A CCS code: P-field 0x50 (month-day) or 0x58 (day of year), BCD fields, no subsecond.
    let decode = |bytes: &[u8]| {
        // Poisoned, so a field the call leaves alone shows.
        let mut d = ccsds_time_decoded_t::default();
        d.value.month = 0xFF;
        d.value.day_of_month = 0xFF;
        d.value.day_of_year = 0xFFFF;
        // SAFETY: every pointer is to a live local or slice.
        let status = unsafe {
            ccsds_time_decode(
                bytes.as_ptr(),
                bytes.len(),
                CCSDS_MODE_STRICT,
                &raw mut d,
                null_mut(),
            )
        };
        assert_eq!(status, 0);
        d.value
    };
    let v = decode(&[0x50, 0x20, 0x24, 0x02, 0x29, 0x12, 0x34, 0x56]);
    assert_eq!(
        (v.variation, v.year, v.month, v.day_of_month, v.day_of_year),
        (CCSDS_TIME_MONTH_DAY, 2024, 2, 29, 0)
    );
    let v = decode(&[0x58, 0x20, 0x24, 0x00, 0x60, 0x12, 0x34, 0x56]);
    assert_eq!(
        (v.variation, v.year, v.month, v.day_of_month, v.day_of_year),
        (CCSDS_TIME_DAY_OF_YEAR, 2024, 0, 0, 60)
    );
}

#[test]
fn the_library_reports_its_abi_version() {
    // req: CABI-060
    let v = ccsds_abi_version();
    assert_eq!(v, CCSDS_ABI_VERSION);
    assert_eq!(v >> 16, CCSDS_ABI_VERSION_MAJOR);
    assert_eq!((v >> 8) & 0xFF, CCSDS_ABI_VERSION_MINOR);
    assert_eq!(v & 0xFF, CCSDS_ABI_VERSION_PATCH);
}

#[test]
fn spp_tracker_rejects_invalid_out_without_mutating() {
    // req: CABI-022, GEN-071
    let cfg = ccsds_spp_tracker_config_t { capacity: 2 };
    let mut storage = tracker_storage();
    let h = &raw mut storage;
    let mut scratch = [0_u64; 4];
    #[expect(
        clippy::cast_ptr_alignment,
        reason = "test passes an intentionally misaligned pointer rejected before any write"
    )]
    let misaligned_tracked = scratch
        .as_mut_ptr()
        .cast::<u8>()
        .wrapping_add(1)
        .cast::<ccsds_spp_tracked_t>();
    // SAFETY: `h` and `cfg` point to live locals.
    let rc = unsafe { ccsds_spp_tracker_init(h, &raw const cfg, null_mut()) };
    assert_eq!(rc, CCSDS_OK);
    // SAFETY: `h` is initialized; null `out` is rejected before any access.
    let rc = unsafe { ccsds_spp_tracker_track(h, 42, 7, null_mut(), null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // SAFETY: `h` is initialized; misaligned `out` is rejected before any access.
    let rc = unsafe { ccsds_spp_tracker_track(h, 42, 7, misaligned_tracked, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // SAFETY: `h` is initialized; `out` aliasing `h` is rejected before any access.
    let rc =
        unsafe { ccsds_spp_tracker_track(h, 42, 7, h.cast::<ccsds_spp_tracked_t>(), null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // Handle state must be untouched (0 APIDs tracked).
    let mut len = 99;
    // SAFETY: `h` is initialized and `len` is a live local.
    let rc = unsafe { ccsds_spp_tracker_len(h, &raw mut len, null_mut()) };
    assert_eq!(rc, CCSDS_OK);
    assert_eq!(len, 0);
    // Multi-output `ccsds_spp_tracker_last`: overlapping `known` and `count` rejected.
    let mut word = 0_u16;
    // SAFETY: `h` is initialized; overlapping `known` and `count` are rejected before write.
    let rc = unsafe {
        ccsds_spp_tracker_last(
            h,
            42,
            (&raw mut word).cast::<bool>(),
            &raw mut word,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
}

#[test]
fn spp_reassembler_rejects_invalid_out_without_mutating() {
    // req: CABI-022, GEN-071
    let mut rea = ccsds_spp_reassembler_t {
        words: [0; CCSDS_SPP_REASSEMBLER_WORDS],
    };
    let rh = &raw mut rea;
    let layout = ccsds_spp_secondary_layout_t {
        kind: CCSDS_SPP_SECONDARY_ABSENT,
        ..ccsds_spp_secondary_layout_t::default()
    };
    // First segment packet for APID 7, seq 0, user data [0xAA, 0xBB].
    let packet: [u8; 8] = [0x00, 0x07, 0x40, 0x00, 0x00, 0x01, 0xAA, 0xBB];
    let mut buf = [0_u8; 16];
    let mut scratch = [0_u64; 8];
    #[expect(
        clippy::cast_ptr_alignment,
        reason = "test passes an intentionally misaligned pointer rejected before any write"
    )]
    let misaligned_reasm = scratch
        .as_mut_ptr()
        .cast::<u8>()
        .wrapping_add(1)
        .cast::<ccsds_spp_reassembly_t>();
    // SAFETY: `rh` points to live aligned handle storage.
    let rc = unsafe { ccsds_spp_reassembler_init(rh, 7, null_mut()) };
    assert_eq!(rc, CCSDS_OK);
    // SAFETY: valid handle/buffers; null `out` is rejected before any access.
    let rc = unsafe {
        ccsds_spp_reassembler_push(
            rh,
            packet.as_ptr(),
            packet.len(),
            CCSDS_MODE_STRICT,
            &raw const layout,
            buf.as_mut_ptr(),
            buf.len(),
            null_mut(),
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // SAFETY: valid handle/buffers; misaligned `out` is rejected before any access.
    let rc = unsafe {
        ccsds_spp_reassembler_push(
            rh,
            packet.as_ptr(),
            packet.len(),
            CCSDS_MODE_STRICT,
            &raw const layout,
            buf.as_mut_ptr(),
            buf.len(),
            misaligned_reasm,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // SAFETY: valid handle/buffers; `out` aliasing `rh` is rejected before any access.
    let rc = unsafe {
        ccsds_spp_reassembler_push(
            rh,
            packet.as_ptr(),
            packet.len(),
            CCSDS_MODE_STRICT,
            &raw const layout,
            buf.as_mut_ptr(),
            buf.len(),
            rh.cast::<ccsds_spp_reassembly_t>(),
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    let mut assembling = true;
    // SAFETY: `rh` is initialized and `assembling` is a live local.
    let rc = unsafe { ccsds_spp_reassembler_is_assembling(rh, &raw mut assembling, null_mut()) };
    assert_eq!(rc, CCSDS_OK);
    assert!(!assembling);
}

#[test]
fn encoder_decoder_and_multi_out_aliasing_is_rejected() {
    // req: CABI-022, GEN-071
    // 1. Encoder `out_len` overlapping `out`.
    let cfg = spp_cfg();
    let fields = ccsds_spp_fields_t {
        packet_type: CCSDS_SPP_TELEMETRY,
        sequence_flags: CCSDS_SPP_SEQ_UNSEGMENTED,
        apid: 10,
        sequence_count: 1,
    };
    let user = [0x42_u8];
    let mut aligned = [0_u64; 8];
    let base = (&raw mut aligned).cast::<u64>();
    let out_ptr = base.cast::<u8>();
    let out_len_alias = base.cast::<usize>();
    // SAFETY: pointers lie inside `aligned`; overlap is rejected before any write.
    unsafe {
        assert_eq!(
            ccsds_spp_encode(
                &raw const cfg,
                &raw const fields,
                null(),
                0,
                user.as_ptr(),
                user.len(),
                out_ptr,
                64,
                out_len_alias,
                null_mut(),
            ),
            CCSDS_ERR_INVALID_FIELD
        );
    }

    // 2. Decoder `out` overlapping input `bytes`.
    let mut decode_buf = [0_u64; 16];
    let base = (&raw mut decode_buf).cast::<u64>();
    // Write a valid 7-byte SPP packet at the start of `decode_buf`.
    let valid_pkt: [u8; 7] = [0x00, 0x0A, 0xC0, 0x01, 0x00, 0x00, 0x42];
    // SAFETY: `decode_buf` is 128 bytes and non-overlapping with `valid_pkt`.
    unsafe {
        core::ptr::copy_nonoverlapping(valid_pkt.as_ptr(), base.cast::<u8>(), valid_pkt.len());
    }
    // SAFETY: `decode_buf` is 128 bytes, aligned for `ccsds_spp_packet_t`; overlap is rejected.
    let rc = unsafe {
        ccsds_spp_decode(
            base.cast::<u8>().cast_const(),
            valid_pkt.len(),
            CCSDS_MODE_STRICT,
            base.cast::<ccsds_spp_packet_t>(),
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);

    // 3. Multi-output `ccsds_clcw_decode`: overlapping `out` and `anomalies`.
    #[cfg(feature = "tc")]
    {
        let mut clcw_buf = [0_u64; 8];
        let clcw_base = (&raw mut clcw_buf).cast::<u64>();
        // SAFETY: aligned buffer; overlapping `out` and `anomalies` are rejected before write.
        unsafe {
            assert_eq!(
                ccsds_ffi::tc::ccsds_clcw_decode(
                    0x0114_0C2A,
                    CCSDS_MODE_STRICT,
                    clcw_base.cast::<ccsds_ffi::tc::ccsds_clcw_t>(),
                    clcw_base.cast::<u32>(),
                    null_mut(),
                ),
                CCSDS_ERR_INVALID_FIELD
            );
        }
    }

    // 4. Multi-output `ccsds_time_cuc_to_ns`: overlapping `seconds` and `nanoseconds`.
    let val = ccsds_time_value_t {
        coarse: 10,
        ..ccsds_time_value_t::default()
    };
    let mut secs = 0_u64;
    let secs_ptr = &raw mut secs;
    // SAFETY: `secs` is aligned for both `u64` and `u32`; overlap is rejected before write.
    unsafe {
        assert_eq!(
            ccsds_time_cuc_to_ns(&raw const val, secs_ptr, secs_ptr.cast::<u32>(), null_mut()),
            CCSDS_ERR_INVALID_FIELD
        );
    }
}

#[test]
fn wrapping_storage_pointers_are_rejected() {
    // req: CABI-022
    let tracker_wrap = core::ptr::without_provenance_mut::<ccsds_spp_tracker_t>(
        usize::MAX & !(align_of::<ccsds_spp_tracker_t>() - 1),
    );
    let tracker_cfg = ccsds_spp_tracker_config_t { capacity: 1 };
    let mut len = 0_usize;
    // `handle::init`
    // SAFETY: aligned wrapping pointer is rejected before any read or write.
    let rc = unsafe { ccsds_spp_tracker_init(tracker_wrap, &raw const tracker_cfg, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // `handle::get`
    // SAFETY: aligned wrapping pointer is rejected before any read or write.
    let rc = unsafe { ccsds_spp_tracker_len(tracker_wrap, &raw mut len, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    #[cfg(all(feature = "cop1", feature = "tc"))]
    {
        let fop1_wrap = core::ptr::without_provenance_mut::<ccsds_ffi::fop1::ccsds_fop1_t>(
            usize::MAX & !(align_of::<ccsds_ffi::fop1::ccsds_fop1_t>() - 1),
        );
        let fop1_cfg = ccsds_ffi::fop1::ccsds_fop1_config_t {
            protocol: ccsds_ffi::fop1::CCSDS_FOP1_PROTOCOL_TC,
            scid: 1,
            vc_id: 1,
            fecf: 1,
            max_frame_len: 64,
            t1_initial_us: 1_000,
            transmission_limit: 3,
            timeout_type: ccsds_ffi::fop1::CCSDS_FOP1_TIMEOUT_TT0,
            sliding_window_k: 2,
            ad_repetitions: 1,
            bc_repetitions: 1,
            map_count: 0,
            map_ids: [0; ccsds_ffi::fop1::CCSDS_FOP1_USLP_MAX_MAPS],
        };
        // SAFETY: aligned wrapping pointer is rejected before any read or write.
        unsafe {
            // `handle::init_with`
            assert_eq!(
                ccsds_ffi::fop1::ccsds_fop1_init(fop1_wrap, &raw const fop1_cfg, null_mut()),
                CCSDS_ERR_INVALID_FIELD
            );
        }
    }
}

#[test]
fn non_binary_flag_arguments_are_rejected() {
    // req: CABI-022
    let mut d = ccsds_error_detail_t::default();
    let mut out = [0_u8; 32];
    let mut out_len = 0_usize;

    // `ccsds_spp_octet_string_encode`: `secondary_header_indicator = 2`
    let spp_cfg = ccsds_spp_config_t {
        max_packet_len: 128,
    };
    let octets = [1_u8, 2, 3];
    let mut next_count = 0_u16;
    // SAFETY: all pointers are to live locals.
    unsafe {
        assert_eq!(
            ccsds_ffi::spp::ccsds_spp_octet_string_encode(
                &raw const spp_cfg,
                ccsds_ffi::spp::CCSDS_SPP_TELEMETRY,
                5,
                0,
                2,
                octets.as_ptr(),
                octets.len(),
                out.as_mut_ptr(),
                out.len(),
                &raw mut out_len,
                &raw mut next_count,
                &raw mut d,
            ),
            CCSDS_ERR_INVALID_FIELD
        );
    }

    // `ccsds_epp_check`: `has_extension = 2`
    let epp_cfg = ccsds_ffi::epp::ccsds_epp_config_t {
        valid_epis: 1_u8 << 2,
        valid_extended_epis: 0,
        min_data_len: 1,
        max_data_len: 8,
    };
    // SAFETY: all pointers are to live locals.
    unsafe {
        assert_eq!(
            ccsds_ffi::epp::ccsds_epp_check(&raw const epp_cfg, 2, 2, 0, 4, &raw mut d),
            CCSDS_ERR_INVALID_FIELD
        );
    }

    // `ccsds_time_encode`: `include_pfield = 2`
    let fmt = ccsds_ffi::time::ccsds_time_format_t {
        code: ccsds_ffi::time::CCSDS_TIME_CUC,
        coarse_octets: 2,
        ..ccsds_ffi::time::ccsds_time_format_t::default()
    };
    let val = ccsds_ffi::time::ccsds_time_value_t::default();
    // SAFETY: all pointers are to live locals.
    unsafe {
        assert_eq!(
            ccsds_ffi::time::ccsds_time_encode(
                &raw const fmt,
                &raw const val,
                2,
                out.as_mut_ptr(),
                out.len(),
                &raw mut out_len,
                &raw mut d,
            ),
            CCSDS_ERR_INVALID_FIELD
        );
    }
}

#[test]
fn uninitialized_output_buffers_have_no_ub() {
    // req: CABI-022, GEN-071
    use core::mem::MaybeUninit;

    // 1. `ccsds_spp_encode` with genuinely uninitialized output buffer.
    let spp_cfg = ccsds_spp_config_t {
        max_packet_len: 128,
    };
    let fields = ccsds_spp_fields_t {
        packet_type: ccsds_ffi::spp::CCSDS_SPP_TELEMETRY,
        apid: 10,
        sequence_flags: ccsds_ffi::spp::CCSDS_SPP_SEQ_UNSEGMENTED,
        sequence_count: 1,
    };
    let user = [0xDE_u8, 0xAD, 0xBE, 0xEF];
    let mut spp_out = [MaybeUninit::<u8>::uninit(); 32];
    let mut spp_len = 0_usize;
    // SAFETY: `spp_out` is valid for writes of 32 octets (uninitialized).
    let rc = unsafe {
        ccsds_spp_encode(
            &raw const spp_cfg,
            &raw const fields,
            null(),
            0,
            user.as_ptr(),
            user.len(),
            spp_out.as_mut_ptr().cast::<u8>(),
            spp_out.len(),
            &raw mut spp_len,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_OK);
    assert_eq!(spp_len, 10);
    // SAFETY: `ccsds_spp_encode` succeeded and initialized the first `spp_len` bytes of `spp_out`.
    let written = unsafe { core::slice::from_raw_parts(spp_out.as_ptr().cast::<u8>(), spp_len) };
    assert_eq!(&written[6..10], &user);

    // 2. `ccsds_time_encode` with genuinely uninitialized output buffer.
    let fmt = ccsds_ffi::time::ccsds_time_format_t {
        code: ccsds_ffi::time::CCSDS_TIME_CUC,
        coarse_octets: 2,
        ..ccsds_ffi::time::ccsds_time_format_t::default()
    };
    let val = ccsds_ffi::time::ccsds_time_value_t {
        coarse: 0x0102,
        ..ccsds_ffi::time::ccsds_time_value_t::default()
    };
    let mut time_out = [MaybeUninit::<u8>::uninit(); 16];
    let mut time_len = 0_usize;
    // SAFETY: `time_out` is valid for writes of 16 octets (uninitialized).
    let rc = unsafe {
        ccsds_ffi::time::ccsds_time_encode(
            &raw const fmt,
            &raw const val,
            1,
            time_out.as_mut_ptr().cast::<u8>(),
            time_out.len(),
            &raw mut time_len,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_OK);
    assert_eq!(time_len, 3);
    // SAFETY: `ccsds_time_encode` succeeded and initialized the first `time_len` bytes of `time_out`.
    let written = unsafe { core::slice::from_raw_parts(time_out.as_ptr().cast::<u8>(), time_len) };
    assert_eq!(&written[1..3], &[0x01, 0x02]);
}

#[cfg(feature = "tm")]
#[test]
fn uninitialized_tm_encode_buffer_has_no_ub() {
    // req: CABI-022, GEN-071
    use core::mem::MaybeUninit;
    {
        let mc = ccsds_ffi::tm::ccsds_tm_mc_config_t {
            scid: 0x155,
            fsh_len: 0,
            ocf: 0,
            pc: ccsds_ffi::tm::ccsds_tm_config_t {
                frame_len: 16,
                fecf: 1,
            },
        };
        let vc = ccsds_ffi::tm::ccsds_tm_vc_config_t {
            vcid: 1,
            content: ccsds_ffi::tm::CCSDS_TM_CONTENT_PACKETS,
            ..ccsds_ffi::tm::ccsds_tm_vc_config_t::default()
        };
        let tm_fields = ccsds_ffi::tm::ccsds_tm_fields_t {
            vcid: 1,
            pointer: ccsds_ffi::tm::CCSDS_TM_POINTER_STARTS_AT,
            ..ccsds_ffi::tm::ccsds_tm_fields_t::default()
        };
        let data = [0x42_u8; 8];
        let content = ccsds_ffi::tm::ccsds_tm_content_t {
            fsh_data: null(),
            fsh_data_len: 0,
            security_header: null(),
            security_header_len: 0,
            data: data.as_ptr(),
            data_len: data.len(),
            security_trailer: null(),
            security_trailer_len: 0,
            ocf: null(),
            ocf_len: 0,
        };
        let mut tm_table = ccsds_ffi::tm::ccsds_tm_table_t {
            words: [0; ccsds_ffi::tm::CCSDS_TM_TABLE_WORDS],
        };
        let mut tm_out = [MaybeUninit::<u8>::uninit(); 32];
        let mut tm_len = 0_usize;
        // SAFETY: `tm_table`, `mc`, and `vc` point to live locals.
        let rc = unsafe {
            ccsds_ffi::tm::ccsds_tm_table_init(
                &raw mut tm_table,
                &raw const mc,
                &raw const vc,
                1,
                null_mut(),
            )
        };
        assert_eq!(rc, CCSDS_OK);
        // SAFETY: `tm_table` is initialized; `tm_out` is valid for writes of 32 octets (uninitialized).
        let rc = unsafe {
            ccsds_ffi::tm::ccsds_tm_encode(
                &raw const tm_table,
                &raw const tm_fields,
                &raw const content,
                tm_out.as_mut_ptr().cast::<u8>(),
                tm_out.len(),
                &raw mut tm_len,
                null_mut(),
            )
        };
        assert_eq!(rc, CCSDS_OK);
        assert_eq!(tm_len, 16);
        // SAFETY: `ccsds_tm_encode` succeeded and initialized the first `tm_len` bytes of `tm_out`.
        let written = unsafe { core::slice::from_raw_parts(tm_out.as_ptr().cast::<u8>(), tm_len) };
        assert_eq!(&written[6..14], &data);
        // SAFETY: `tm_table` was initialized by `ccsds_tm_table_init`.
        unsafe {
            ccsds_ffi::tm::ccsds_tm_table_deinit(&raw mut tm_table);
        }
    }
}

#[cfg(all(feature = "cop1", feature = "tc"))]
#[test]
fn uninitialized_farm1_step_buffer_has_no_ub() {
    // req: CABI-022, GEN-071
    use core::mem::MaybeUninit;
    {
        let mut storage = MaybeUninit::<ccsds_ffi::farm1::ccsds_farm1_t>::uninit();
        let cfg = ccsds_ffi::farm1::ccsds_farm1_config_t {
            scid: 0x155,
            vc_id: 1,
            fecf: 0,
            max_frame_len: 64,
            status: 0,
            retransmission_allowed: 1,
            window: 16,
            positive_window: 0,
            v_r: 0,
        };
        // Minimal valid TC Type-AD frame: SCID 0x155, VCID 1, len = 8 (len_minus_1 = 7), N(S) = 0, payload [0xAA, 0xBB, 0xCC].
        let frame = [0x01_u8, 0x55, 0x04, 0x07, 0x00, 0xAA, 0xBB, 0xCC];
        let input = ccsds_ffi::farm1::ccsds_farm1_input_t {
            kind: ccsds_ffi::farm1::CCSDS_FARM1_INPUT_FRAME,
            data: frame.as_ptr(),
            data_len: frame.len(),
            buffer_available: 1,
            no_rf_available: 0,
            no_bit_lock: 0,
        };
        let mut area = [MaybeUninit::<u8>::uninit(); 32];
        let mut actions = MaybeUninit::<ccsds_ffi::farm1::ccsds_farm1_actions_t>::uninit();
        // SAFETY: `storage` and `cfg` point to live locals.
        let rc = unsafe {
            ccsds_ffi::farm1::ccsds_farm1_init(storage.as_mut_ptr(), &raw const cfg, null_mut())
        };
        assert_eq!(rc, CCSDS_OK);
        // SAFETY: `storage` is initialized; `area` and `actions` are valid for writes.
        let rc = unsafe {
            ccsds_ffi::farm1::ccsds_farm1_step(
                storage.as_mut_ptr(),
                &raw const input,
                0,
                area.as_mut_ptr().cast::<u8>(),
                area.len(),
                actions.as_mut_ptr(),
                null_mut(),
            )
        };
        assert_eq!(rc, CCSDS_OK);
        // SAFETY: `ccsds_farm1_step` succeeded and initialized `actions`.
        let acts = unsafe { actions.assume_init() };
        assert_eq!(acts.count, 1);
        let range = acts.items[0].data;
        assert_eq!((range.offset, range.len), (0, 3));
        // SAFETY: `range.offset` is within `area` (0 <= 32).
        let start = unsafe { area.as_ptr().cast::<u8>().add(range.offset) };
        // SAFETY: `ccsds_farm1_step` initialized `range.len` bytes starting at `start`.
        let delivered = unsafe { core::slice::from_raw_parts(start, range.len) };
        assert_eq!(delivered, &[0xAA, 0xBB, 0xCC]);
        // SAFETY: `storage` was initialized by `ccsds_farm1_init`.
        unsafe {
            ccsds_ffi::farm1::ccsds_farm1_deinit(storage.as_mut_ptr());
        }
    }
}

#[test]
fn uninitialized_spp_reassembler_buffer_preserves_prefix() {
    // req: CABI-022, GEN-071
    use core::mem::MaybeUninit;
    let spp_cfg = ccsds_spp_config_t {
        max_packet_len: 128,
    };
    let encode_seg = |flags: u8, seq: u16, data: &[u8]| -> ([u8; 16], usize) {
        let mut pkt = [0_u8; 16];
        let mut len = 0_usize;
        let fields = ccsds_spp_fields_t {
            packet_type: ccsds_ffi::spp::CCSDS_SPP_TELEMETRY,
            apid: 5,
            sequence_flags: flags,
            sequence_count: seq,
        };
        // SAFETY: all pointers are to live locals.
        unsafe {
            assert_eq!(
                ccsds_spp_encode(
                    &raw const spp_cfg,
                    &raw const fields,
                    null(),
                    0,
                    data.as_ptr(),
                    data.len(),
                    pkt.as_mut_ptr(),
                    pkt.len(),
                    &raw mut len,
                    null_mut(),
                ),
                CCSDS_OK
            );
        }
        (pkt, len)
    };
    let (pkt1, pkt1_len) = encode_seg(ccsds_ffi::spp::CCSDS_SPP_SEQ_FIRST, 1, &[1, 2, 3]);
    let (pkt2, pkt2_len) = encode_seg(ccsds_ffi::spp::CCSDS_SPP_SEQ_LAST, 2, &[4, 5]);
    let mut storage = MaybeUninit::<ccsds_ffi::spp_state::ccsds_spp_reassembler_t>::uninit();
    let layout = ccsds_ffi::spp::ccsds_spp_secondary_layout_t::default();
    let mut sdu_buf = [MaybeUninit::<u8>::uninit(); 32];
    let mut res = ccsds_ffi::spp_state::ccsds_spp_reassembly_t::default();
    // SAFETY: `storage` points to live aligned handle storage.
    let rc = unsafe {
        ccsds_ffi::spp_state::ccsds_spp_reassembler_init(storage.as_mut_ptr(), 5, null_mut())
    };
    assert_eq!(rc, CCSDS_OK);
    for (pkt, pkt_len, want_status) in [
        (
            &pkt1,
            pkt1_len,
            ccsds_ffi::spp_state::CCSDS_SPP_REASSEMBLY_IN_PROGRESS,
        ),
        (
            &pkt2,
            pkt2_len,
            ccsds_ffi::spp_state::CCSDS_SPP_REASSEMBLY_COMPLETE,
        ),
    ] {
        // SAFETY: all pointers are to live locals; `sdu_buf` is valid for writes.
        let rc = unsafe {
            ccsds_ffi::spp_state::ccsds_spp_reassembler_push(
                storage.as_mut_ptr(),
                pkt.as_ptr(),
                pkt_len,
                ccsds_ffi::CCSDS_MODE_STRICT,
                &raw const layout,
                sdu_buf.as_mut_ptr().cast::<u8>(),
                sdu_buf.len(),
                &raw mut res,
                null_mut(),
            )
        };
        assert_eq!(rc, CCSDS_OK);
        assert_eq!(res.status, want_status);
    }
    assert_eq!(res.sdu_len, 5);
    // SAFETY: reassembly completed and initialized the first `res.sdu_len` bytes of `sdu_buf`.
    let sdu = unsafe { core::slice::from_raw_parts(sdu_buf.as_ptr().cast::<u8>(), res.sdu_len) };
    assert_eq!(sdu, &[1, 2, 3, 4, 5]);
    // SAFETY: `storage` was initialized by `ccsds_spp_reassembler_init`.
    unsafe {
        ccsds_ffi::spp_state::ccsds_spp_reassembler_deinit(storage.as_mut_ptr());
    }
}
