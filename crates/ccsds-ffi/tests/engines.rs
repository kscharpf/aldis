//! The contract of the FOP-1 and FARM-1 handles, called as a C caller calls them: storage and
//! tags (CABI-031, CABI-032), argument checks (CABI-022), the step call and the read-only calls
//! (CABI-040), and the capacities of the header (CABI-030). The engines' behaviour is checked by
//! the scenarios of `test-vectors/cop1/` (`vectors.rs`).
#![expect(unsafe_code, reason = "the tests call the C ABI")]
#![expect(
    clippy::too_many_lines,
    clippy::large_stack_arrays,
    clippy::many_single_char_names,
    reason = "test-only harness: one long call sequence per contract, and the 18 KB storage a C caller declares (RS-018)"
)]

use core::ptr::{null, null_mut};

use ccsds_ffi::capacities::{CCSDS_FOP1_MAX_FRAME_OCTETS, CCSDS_FOP1_SENT_QUEUE_FRAMES};
use ccsds_ffi::error::*;
use ccsds_ffi::farm1::*;
use ccsds_ffi::field::CCSDS_FIELD_VC_ID;
use ccsds_ffi::fop1::*;

/// A detail that a failed call must overwrite.
fn detail() -> ccsds_error_detail_t {
    ccsds_error_detail_t {
        kind: 999,
        ..ccsds_error_detail_t::default()
    }
}

use ccsds_ffi::ccsds_error_detail_t;

fn farm1_storage() -> Box<ccsds_farm1_t> {
    Box::new(ccsds_farm1_t {
        words: [0xA5A5_A5A5_A5A5_A5A5; CCSDS_FARM1_WORDS],
    })
}

fn fop1_storage() -> Box<ccsds_fop1_t> {
    Box::new(ccsds_fop1_t {
        words: [0xA5A5_A5A5_A5A5_A5A5; CCSDS_FOP1_WORDS],
    })
}

const fn farm1_config() -> ccsds_farm1_config_t {
    ccsds_farm1_config_t {
        scid: 42,
        vc_id: 1,
        fecf: 0,
        max_frame_len: 64,
        status: 0,
        retransmission_allowed: 1,
        window: 8,
        positive_window: 0,
        v_r: 0,
    }
}

const fn fop1_config() -> ccsds_fop1_config_t {
    ccsds_fop1_config_t {
        protocol: CCSDS_FOP1_PROTOCOL_TC,
        scid: 42,
        vc_id: 1,
        fecf: 1,
        max_frame_len: 64,
        t1_initial_us: 1000,
        transmission_limit: 2,
        timeout_type: CCSDS_FOP1_TIMEOUT_TT0,
        sliding_window_k: 3,
        ad_repetitions: 1,
        bc_repetitions: 1,
        map_count: 0,
        map_ids: [0; CCSDS_FOP1_USLP_MAX_MAPS],
    }
}

fn tc_wire(flags: u8, vc_id: u8, n_s: u8, payload: &[u8]) -> Vec<u8> {
    let total = 5usize.saturating_add(payload.len());
    let len_minus_1 = u16::try_from(total.saturating_sub(1)).unwrap_or(0);
    let vc_len = (u16::from(vc_id) << 10) | len_minus_1;
    let [hi, lo] = vc_len.to_be_bytes();
    let mut out = Vec::with_capacity(total);
    // SCID = 42 (0x02A): upper 2 bits 0, lower 8 bits 0x2A.
    out.extend_from_slice(&[flags, 42, hi, lo, n_s]);
    out.extend_from_slice(payload);
    out
}

const fn farm1_frame_input(wire: &[u8]) -> ccsds_farm1_input_t {
    ccsds_farm1_input_t {
        kind: CCSDS_FARM1_INPUT_FRAME,
        buffer_available: 1,
        no_rf_available: 0,
        no_bit_lock: 0,
        data: wire.as_ptr(),
        data_len: wire.len(),
    }
}

const fn fop1_input(kind: u32) -> ccsds_fop1_input_t {
    ccsds_fop1_input_t {
        kind,
        handle: 7,
        clcw: 0,
        directive: 0,
        value: 0,
        frame_kind: 0,
        accepted: 0,
        map_id: 0,
        tfdf_rule: 0,
        tfdf_upid: 0,
        data: null(),
        data_len: 0,
    }
}

#[test]
fn capacities_are_published_and_match_the_engines() {
    // req: CABI-030, COP-006
    assert_eq!(
        CCSDS_FARM1_MAX_ACTIONS,
        metal_ccsds::cop1::FARM1_MAX_ACTIONS
    );
    assert_eq!(
        CCSDS_FOP1_MAX_ACTIONS,
        metal_ccsds::cop1::fop1_max_actions(CCSDS_FOP1_SENT_QUEUE_FRAMES)
    );
    assert_eq!(CCSDS_FOP1_SENT_QUEUE_FRAMES, 16);
    assert_eq!(CCSDS_FOP1_MAX_FRAME_OCTETS, 1024);
    assert_eq!(size_of::<ccsds_farm1_t>(), CCSDS_FARM1_WORDS * 8);
    assert_eq!(size_of::<ccsds_fop1_t>(), CCSDS_FOP1_WORDS * 8);
    assert_eq!(align_of::<ccsds_fop1_t>(), 8);
}

#[test]
fn storage_is_checked_and_tagged() {
    // req: CABI-031, CABI-032, CABI-022
    let cfg = farm1_config();
    let mut d = detail();
    let mut s = farm1_storage();
    // SAFETY: NULL storage is rejected before any write; `cfg` and `d` are live locals.
    let rc = unsafe { ccsds_farm1_init(null_mut(), &raw const cfg, &raw mut d) };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    assert_eq!(d.kind, CCSDS_ERR_INVALID_FIELD);
    let odd = (&raw mut *s).wrapping_byte_add(4);
    // SAFETY: misaligned storage is rejected before any write; `cfg` is a live local.
    let rc = unsafe { ccsds_farm1_init(odd, &raw const cfg, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // SAFETY: NULL config is rejected before any read; `s` is live storage.
    let rc = unsafe { ccsds_farm1_init(&raw mut *s, null(), null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // An uninitialized object is garbage; the tag does not match.
    let mut status = ccsds_farm1_status_t::default();
    // SAFETY: `s` is zero-initialized storage; `status` is a live local.
    let rc = unsafe { ccsds_farm1_status(&raw mut *s, &raw mut status, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_HANDLE);
    // SAFETY: NULL handle is rejected before any read; `status` is a live local.
    let rc = unsafe { ccsds_farm1_status(null_mut(), &raw mut status, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // SAFETY: `s` and `cfg` are live locals.
    let rc = unsafe { ccsds_farm1_init(&raw mut *s, &raw const cfg, null_mut()) };
    assert_eq!(rc, 0);
    // SAFETY: `s` is an initialized handle and `status` is a live local.
    let rc = unsafe { ccsds_farm1_status(&raw mut *s, &raw mut status, null_mut()) };
    assert_eq!(rc, 0);
    assert_eq!((status.state, status.v_r, status.clcw), (1, 0, 0x0104_0000));
    // A copy of live storage is foreign: the tag holds its own address.
    let mut copy = farm1_storage();
    // A byte copy: the engine inside the words has padding, which a typed copy would read
    // uninitialized (Miri, VER-026).
    // SAFETY: `s` and `copy` are distinct, non-overlapping allocations of the same size.
    unsafe {
        core::ptr::copy_nonoverlapping(
            (&raw const *s).cast::<u8>(),
            (&raw mut *copy).cast::<u8>(),
            size_of_val(&*s),
        );
    }
    // SAFETY: `copy` holds an initialized tag copied from `s`; address mismatch is rejected.
    let rc = unsafe { ccsds_farm1_status(&raw mut *copy, &raw mut status, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_HANDLE);
    // Storage of another engine: the magic differs.
    let foreign = (&raw mut *s).cast::<ccsds_fop1_t>();
    let mut deadline = (0_u8, 0_u64);
    // SAFETY: `foreign` has an initialized tag with another engine's magic; rejected before read.
    let rc = unsafe {
        ccsds_fop1_next_deadline(
            foreign,
            &raw mut deadline.0,
            &raw mut deadline.1,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_HANDLE);
    // `init` replaces whatever the storage holds, live or not.
    // SAFETY: `s` and `cfg` are live locals.
    let rc = unsafe { ccsds_farm1_init(&raw mut *s, &raw const cfg, null_mut()) };
    assert_eq!(rc, 0);
    // SAFETY: `s` is a valid handle.
    unsafe { ccsds_farm1_deinit(&raw mut *s) };
    // SAFETY: `deinit` ignores already-deinitialized storage.
    unsafe { ccsds_farm1_deinit(&raw mut *s) };
    // SAFETY: NULL is ignored by `deinit`.
    unsafe { ccsds_farm1_deinit(null_mut()) };
    // SAFETY: `s` has been deinitialized; dead tag is rejected.
    let rc = unsafe { ccsds_farm1_status(&raw mut *s, &raw mut status, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_HANDLE);
}

#[test]
fn configurations_are_checked_once() {
    // req: CABI-022, COP-015, COP-030, API-040
    let mut s = farm1_storage();
    let mut d = detail();
    let farm = |f: fn(&mut ccsds_farm1_config_t)| {
        let mut cfg = farm1_config();
        f(&mut cfg);
        cfg
    };
    for (cfg, want) in [
        (farm(|c| c.scid = 1024), CCSDS_ERR_OUT_OF_RANGE),
        (farm(|c| c.vc_id = 64), CCSDS_ERR_OUT_OF_RANGE),
        (farm(|c| c.fecf = 2), CCSDS_ERR_INVALID_FIELD),
        (farm(|c| c.max_frame_len = 5), CCSDS_ERR_INVALID_CONFIG),
        (farm(|c| c.max_frame_len = 1025), CCSDS_ERR_INVALID_CONFIG),
        (farm(|c| c.status = 8), CCSDS_ERR_OUT_OF_RANGE),
        (farm(|c| c.window = 7), CCSDS_ERR_INVALID_CONFIG),
        (
            farm(|c| c.retransmission_allowed = 2),
            CCSDS_ERR_INVALID_FIELD,
        ),
        (
            farm(|c| {
                c.retransmission_allowed = 0;
                c.window = 4;
                c.positive_window = 5;
            }),
            CCSDS_ERR_INVALID_CONFIG,
        ),
    ] {
        // SAFETY: `s`, `cfg`, and `d` are live locals.
        let rc = unsafe { ccsds_farm1_init(&raw mut *s, &raw const cfg, &raw mut d) };
        assert_eq!(rc, want);
        assert_eq!(d.kind, want);
    }
    let ok = farm(|c| {
        c.retransmission_allowed = 0;
        c.window = 4;
        c.positive_window = 3;
    });
    // SAFETY: `s` and `ok` are live locals.
    let rc = unsafe { ccsds_farm1_init(&raw mut *s, &raw const ok, null_mut()) };
    assert_eq!(rc, 0);
    let mut s = fop1_storage();
    let fop = |f: fn(&mut ccsds_fop1_config_t)| {
        let mut cfg = fop1_config();
        f(&mut cfg);
        cfg
    };
    for (cfg, want) in [
        (fop(|c| c.scid = 1024), CCSDS_ERR_OUT_OF_RANGE),
        (fop(|c| c.vc_id = 64), CCSDS_ERR_OUT_OF_RANGE),
        (fop(|c| c.fecf = 2), CCSDS_ERR_INVALID_FIELD),
        (fop(|c| c.max_frame_len = 1025), CCSDS_ERR_INVALID_CONFIG),
        (fop(|c| c.max_frame_len = 5), CCSDS_ERR_INVALID_CONFIG),
        (fop(|c| c.t1_initial_us = 0), CCSDS_ERR_INVALID_CONFIG),
        (fop(|c| c.transmission_limit = 0), CCSDS_ERR_INVALID_CONFIG),
        (fop(|c| c.timeout_type = 2), CCSDS_ERR_INVALID_FIELD),
        (fop(|c| c.sliding_window_k = 0), CCSDS_ERR_INVALID_CONFIG),
        (fop(|c| c.ad_repetitions = 0), CCSDS_ERR_INVALID_CONFIG),
        (fop(|c| c.bc_repetitions = 0), CCSDS_ERR_INVALID_CONFIG),
        (fop(|c| c.sliding_window_k = 17), CCSDS_ERR_INVALID_CONFIG),
    ] {
        // SAFETY: `s`, `cfg`, and `d` are live locals.
        let rc = unsafe { ccsds_fop1_init(&raw mut *s, &raw const cfg, &raw mut d) };
        assert_eq!(rc, want, "{cfg:?}");
        assert_eq!(d.kind, want);
    }
    let ok = fop1_config();
    // SAFETY: `s` and `ok` are live locals.
    let rc = unsafe { ccsds_fop1_init(&raw mut *s, &raw const ok, null_mut()) };
    assert_eq!(rc, 0);
    // SAFETY: `s` is a valid handle.
    unsafe { ccsds_fop1_deinit(&raw mut *s) };
}

#[test]
fn a_farm1_step_returns_its_actions_and_leaves_the_state_on_error() {
    // req: CABI-040, COP-002, COP-006, API-058, API-061, API-054
    let mut s = farm1_storage();
    let cfg = farm1_config();
    let mut d = detail();
    let mut out = [0_u8; 8];
    let data = [9_u8, 8, 7];
    let mut actions = ccsds_farm1_actions_t::default();
    // SAFETY: `s` and `cfg` are live locals.
    let rc = unsafe { ccsds_farm1_init(&raw mut *s, &raw const cfg, null_mut()) };
    assert_eq!(rc, 0);
    // E1: Accept, V(R) := 1.
    let wire0 = tc_wire(0x00, 1, 0, &data);
    let input = farm1_frame_input(&wire0);
    // SAFETY: `s`, `input`, `out`, and `actions` are live locals.
    let rc = unsafe {
        ccsds_farm1_step(
            &raw mut *s,
            &raw const input,
            5,
            out.as_mut_ptr(),
            out.len(),
            &raw mut actions,
            null_mut(),
        )
    };
    assert_eq!(rc, 0);
    assert_eq!(actions.count, 1);
    let a = actions.items[0];
    assert_eq!(
        (a.kind, a.fdu_kind, a.sequence_number),
        (CCSDS_FARM1_ACTION_DELIVER, CCSDS_FARM1_FDU_AD, 0)
    );
    assert_eq!((a.data.offset, a.data.len), (0, 3));
    assert_eq!(out[..3], data);
    assert!(
        actions.items[1..]
            .iter()
            .all(|x| *x == ccsds_farm1_action_t::default())
    );
    // A buffer too small: nothing written, the state unchanged.
    actions = ccsds_farm1_actions_t {
        count: 77,
        ..Default::default()
    };
    let wire1 = tc_wire(0x00, 1, 1, &data);
    let input = farm1_frame_input(&wire1);
    // SAFETY: `s`, `input`, `out`, `actions`, and `d` are live locals.
    let rc = unsafe {
        ccsds_farm1_step(
            &raw mut *s,
            &raw const input,
            6,
            out.as_mut_ptr(),
            2,
            &raw mut actions,
            &raw mut d,
        )
    };
    assert_eq!(rc, CCSDS_ERR_BUFFER_TOO_SMALL);
    assert_eq!((d.kind, d.needed), (CCSDS_ERR_BUFFER_TOO_SMALL, 3));
    assert_eq!(actions.count, 77);
    let mut status = ccsds_farm1_status_t::default();
    // SAFETY: `s` and `status` are live locals.
    let rc = unsafe { ccsds_farm1_status(&raw mut *s, &raw mut status, null_mut()) };
    assert_eq!(rc, 0);
    assert_eq!(status.v_r, 1);
    // The same frame with a buffer: accepted.
    // SAFETY: `s`, `input`, `out`, and `actions` are live locals.
    let rc = unsafe {
        ccsds_farm1_step(
            &raw mut *s,
            &raw const input,
            6,
            out.as_mut_ptr(),
            out.len(),
            &raw mut actions,
            null_mut(),
        )
    };
    assert_eq!(rc, 0);
    assert_eq!(actions.count, 1);
    // Set the physical flags: no action, in the CLCW.
    let flags = ccsds_farm1_input_t {
        kind: CCSDS_FARM1_INPUT_SET_PHYSICAL_FLAGS,
        no_rf_available: 1,
        ..farm1_frame_input(&[])
    };
    // SAFETY: `s`, `flags`, and `actions` are live locals; NULL output with cap 0 is permitted.
    let rc = unsafe {
        ccsds_farm1_step(
            &raw mut *s,
            &raw const flags,
            7,
            null_mut(),
            0,
            &raw mut actions,
            null_mut(),
        )
    };
    assert_eq!(rc, 0);
    assert_eq!(actions.count, 0);
    // SAFETY: `s` and `status` are live locals.
    let rc = unsafe { ccsds_farm1_status(&raw mut *s, &raw mut status, null_mut()) };
    assert_eq!(rc, 0);
    assert_eq!(status.clcw, 0x0104_8002);
}

#[test]
fn a_farm1_step_refuses_a_frame_of_another_virtual_channel() {
    // req: COP-037, API-058, CABI-040
    let mut s = farm1_storage();
    let cfg = farm1_config();
    let mut d = detail();
    let mut out = [0_u8; 8];
    let data = [9_u8, 8, 7];
    let mut actions = ccsds_farm1_actions_t::default();
    let mut status = ccsds_farm1_status_t::default();
    // SAFETY: `s` and `cfg` are live locals.
    let rc = unsafe { ccsds_farm1_init(&raw mut *s, &raw const cfg, null_mut()) };
    assert_eq!(rc, 0);
    let step = |s: &mut ccsds_farm1_t,
                input: ccsds_farm1_input_t,
                out: &mut [u8; 8],
                actions: &mut ccsds_farm1_actions_t,
                d: &mut ccsds_error_detail_t| {
        // SAFETY: `s`, `input`, `out`, `actions`, and `d` are live locals.
        unsafe {
            ccsds_farm1_step(
                s,
                &raw const input,
                0,
                out.as_mut_ptr(),
                out.len(),
                actions,
                d,
            )
        }
    };
    // Every frame kind of VC 2 is refused, with the field named, and nothing happens.
    let unlock = [0x00_u8];
    let set_vr = [0x82_u8, 0x00, 0x05];
    let unknown = [0xFF_u8];
    for wire in [
        tc_wire(0x00, 2, 0, &data),
        tc_wire(0x20, 2, 0, &data),
        tc_wire(0x30, 2, 0, &unlock),
        tc_wire(0x30, 2, 0, &set_vr),
        tc_wire(0x30, 2, 0, &unknown),
    ] {
        let input = farm1_frame_input(&wire);
        assert_eq!(
            step(&mut s, input, &mut out, &mut actions, &mut d),
            CCSDS_ERR_UNKNOWN_CHANNEL
        );
        assert_eq!(
            (d.kind, d.field),
            (CCSDS_ERR_UNKNOWN_CHANNEL, CCSDS_FIELD_VC_ID)
        );
    }
    // A frame with a bad FECF on a FECF-enabled channel is refused (TC-021, TC-023).
    let mut s_fecf = farm1_storage();
    let cfg_fecf = ccsds_farm1_config_t { fecf: 1, ..cfg };
    // SAFETY: `s_fecf` and `cfg_fecf` are live locals.
    let rc = unsafe { ccsds_farm1_init(&raw mut *s_fecf, &raw const cfg_fecf, null_mut()) };
    assert_eq!(rc, 0);
    let bad_fecf = tc_wire(0x00, 1, 0, &[9, 8, 7, 0x00, 0x00]);
    assert_eq!(
        step(
            &mut s_fecf,
            farm1_frame_input(&bad_fecf),
            &mut out,
            &mut actions,
            &mut d
        ),
        CCSDS_ERR_CRC_MISMATCH
    );
    // SAFETY: `s_fecf` is a valid handle.
    unsafe { ccsds_farm1_deinit(&raw mut *s_fecf) };
    // The other kinds do not read the frame bytes.
    let release = ccsds_farm1_input_t {
        kind: CCSDS_FARM1_INPUT_BUFFER_RELEASED,
        ..farm1_frame_input(&[])
    };
    assert_eq!(step(&mut s, release, &mut out, &mut actions, &mut d), 0);
    // The state is unchanged: V(R) 0, FARM-B Counter 0, and the frame of VC 1 is accepted.
    // SAFETY: `s` and `status` are live locals.
    let rc = unsafe { ccsds_farm1_status(&raw mut *s, &raw mut status, null_mut()) };
    assert_eq!(rc, 0);
    assert_eq!((status.v_r, status.farm_b_counter), (0, 0));
    let ok_wire = tc_wire(0x00, 1, 0, &data);
    assert_eq!(
        step(
            &mut s,
            farm1_frame_input(&ok_wire),
            &mut out,
            &mut actions,
            &mut d
        ),
        0
    );
}

#[test]
fn a_farm1_step_checks_every_argument() {
    // req: CABI-022, CABI-040, API-058
    let mut s = farm1_storage();
    let cfg = farm1_config();
    let mut out = [0_u8; 8];
    let data = [1_u8, 2];
    let mut actions = ccsds_farm1_actions_t::default();
    let mut d = detail();
    // SAFETY: `s` and `cfg` are live locals.
    let rc = unsafe { ccsds_farm1_init(&raw mut *s, &raw const cfg, null_mut()) };
    assert_eq!(rc, 0);
    let wire = tc_wire(0x00, 1, 0, &data);
    let good = farm1_frame_input(&wire);
    let call = |s: *mut ccsds_farm1_t,
                input: *const ccsds_farm1_input_t,
                out: *mut u8,
                cap: usize,
                actions: *mut ccsds_farm1_actions_t| {
        // SAFETY: every pointer is NULL, to a live local, or (the overlap cases) into live storage
        // that is rejected before any access through it.
        unsafe { ccsds_farm1_step(s, input, 0, out, cap, actions, null_mut()) }
    };
    let (o, n) = (out.as_mut_ptr(), out.len());
    let a = &raw mut actions;
    assert_eq!(call(&raw mut *s, null(), o, n, a), CCSDS_ERR_INVALID_FIELD);
    assert_eq!(
        call(&raw mut *s, &raw const good, o, n, null_mut()),
        CCSDS_ERR_INVALID_FIELD
    );
    assert_eq!(
        call(&raw mut *s, &raw const good, null_mut(), 1, a),
        CCSDS_ERR_INVALID_FIELD
    );
    // Enumeration with no constant, flag that is not 0 or 1.
    for bad in [
        ccsds_farm1_input_t { kind: 99, ..good },
        ccsds_farm1_input_t {
            buffer_available: 2,
            ..good
        },
        ccsds_farm1_input_t {
            kind: CCSDS_FARM1_INPUT_SET_PHYSICAL_FLAGS,
            no_bit_lock: 3,
            ..good
        },
        ccsds_farm1_input_t {
            data: null(),
            data_len: 1,
            ..good
        },
    ] {
        assert_eq!(
            call(&raw mut *s, &raw const bad, o, n, a),
            CCSDS_ERR_INVALID_FIELD
        );
    }
    // An input buffer inside the engine's storage would alias the state (c-abi.md §12.2).
    let inside = (&raw const *s).cast::<u8>().wrapping_add(16);
    let aliased = ccsds_farm1_input_t {
        data: inside,
        data_len: 2,
        ..good
    };
    assert_eq!(
        call(&raw mut *s, &raw const aliased, o, n, a),
        CCSDS_ERR_INVALID_FIELD
    );
    // The output buffer or the actions inside the storage, the actions in the output.
    let inside_mut = (&raw mut *s).cast::<u8>().wrapping_add(16);
    assert_eq!(
        call(&raw mut *s, &raw const good, inside_mut, 4, a),
        CCSDS_ERR_INVALID_FIELD
    );
    assert_eq!(
        call(&raw mut *s, &raw const good, o, n, inside_mut.cast()),
        CCSDS_ERR_INVALID_FIELD
    );
    assert_eq!(
        call(&raw mut *s, &raw const good, a.cast::<u8>(), 8, a),
        CCSDS_ERR_INVALID_FIELD
    );
    // The output buffer overlapping the input buffer.
    let both = ccsds_farm1_input_t {
        data: o.cast_const(),
        data_len: 4,
        ..good
    };
    assert_eq!(
        call(&raw mut *s, &raw const both, o, n, a),
        CCSDS_ERR_INVALID_FIELD
    );
    // A misaligned detail fails before anything happens.
    let odd = (&raw mut d).wrapping_byte_add(1);
    // SAFETY: misaligned detail pointer is rejected before any write.
    let rc = unsafe { ccsds_farm1_step(&raw mut *s, &raw const good, 0, o, n, a, odd) };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // None of it changed the engine.
    let mut status = ccsds_farm1_status_t::default();
    // SAFETY: `s` and `status` are live locals.
    let rc = unsafe { ccsds_farm1_status(&raw mut *s, &raw mut status, null_mut()) };
    assert_eq!(rc, 0);
    assert_eq!(status.v_r, 0);
    // SAFETY: NULL status pointer is rejected before any write.
    let rc = unsafe { ccsds_farm1_status(&raw mut *s, null_mut(), null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // The one cell that is not applicable: S2, E1.
    let wait = ccsds_farm1_input_t {
        buffer_available: 0,
        ..good
    };
    assert_eq!(call(&raw mut *s, &raw const wait, o, n, a), 0);
    // SAFETY: `s`, `good`, `o`, `a`, and `d` are live locals.
    let rc = unsafe { ccsds_farm1_step(&raw mut *s, &raw const good, 0, o, n, a, &raw mut d) };
    assert_eq!(rc, CCSDS_ERR_INVALID_STATE);
    assert_eq!(d.kind, CCSDS_ERR_INVALID_STATE);
}

#[test]
fn a_fop1_run_from_initial_to_a_retransmission() {
    // req: CABI-040, COP-001, COP-010, COP-011, COP-013, API-053, API-054, API-061, CABI-013
    let mut s = fop1_storage();
    let cfg = fop1_config();
    let mut out = [0_u8; 64];
    let mut actions = ccsds_fop1_actions_t::default();
    let mut d = detail();
    let data = [0xDE_u8, 0xAD];
    let step = |s: &mut ccsds_fop1_t,
                input: &ccsds_fop1_input_t,
                now: u64,
                out: &mut [u8],
                actions: *mut ccsds_fop1_actions_t| {
        // SAFETY: `s`, `input`, `out`, and `actions` are live locals.
        unsafe {
            ccsds_fop1_step(
                s,
                input,
                now,
                out.as_mut_ptr(),
                out.len(),
                actions,
                null_mut(),
            )
        }
    };
    // SAFETY: `s` and `cfg` are live locals.
    let rc = unsafe { ccsds_fop1_init(&raw mut *s, &raw const cfg, null_mut()) };
    assert_eq!(rc, 0);
    let mut status = ccsds_fop1_status_t::default();
    // SAFETY: `s` and `status` are live locals.
    let rc = unsafe { ccsds_fop1_status(&raw mut *s, &raw mut status, null_mut()) };
    assert_eq!(rc, 0);
    assert_eq!(
        (status.state, status.sliding_window_k, status.sent_queue_len),
        (6, 3, 0)
    );
    assert_eq!(status.timeout_type, CCSDS_FOP1_TIMEOUT_TT0);
    assert_eq!(status.t1_initial_us, 1000);
    // E23: Initiate AD without CLCW check.
    let initiate = ccsds_fop1_input_t {
        directive: CCSDS_FOP1_DIRECTIVE_INITIATE_AD_WITHOUT_CLCW_CHECK,
        ..fop1_input(CCSDS_FOP1_INPUT_DIRECTIVE)
    };
    assert_eq!(step(&mut s, &initiate, 10, &mut out, &raw mut actions), 0);
    // SAFETY: `s` and `status` are live locals.
    let rc = unsafe { ccsds_fop1_status(&raw mut *s, &raw mut status, null_mut()) };
    assert_eq!(rc, 0);
    assert_eq!(status.state, 1);
    // E19: a request is transmitted and the timer starts.
    let request = ccsds_fop1_input_t {
        data: data.as_ptr(),
        data_len: data.len(),
        ..fop1_input(CCSDS_FOP1_INPUT_REQUEST_AD)
    };
    assert_eq!(step(&mut s, &request, 20, &mut out, &raw mut actions), 0);
    let transmit = actions
        .items
        .iter()
        .take(actions.count)
        .find(|a| a.kind == CCSDS_FOP1_ACTION_TRANSMIT)
        .unwrap();
    assert_eq!(
        (
            transmit.frame_kind,
            transmit.sequence_number,
            transmit.retransmission
        ),
        (CCSDS_FOP1_FRAME_AD, 0, 0)
    );
    // Header (5), data (2), FECF (2).
    assert_eq!((transmit.frame.offset, transmit.frame.len), (0, 9));
    assert_eq!(out[5..7], data);
    let (mut armed, mut at) = (0_u8, 0_u64);
    // SAFETY: `s`, `armed`, and `at` are live locals.
    let rc =
        unsafe { ccsds_fop1_next_deadline(&raw mut *s, &raw mut armed, &raw mut at, null_mut()) };
    assert_eq!(rc, 0);
    assert_eq!((armed, at), (1, 1020));
    // The lower procedure accepts the frame, the timer runs out: a retransmission.
    let done = ccsds_fop1_input_t {
        frame_kind: CCSDS_FOP1_FRAME_AD,
        accepted: 1,
        ..fop1_input(CCSDS_FOP1_INPUT_TRANSMIT_DONE)
    };
    assert_eq!(step(&mut s, &done, 30, &mut out, &raw mut actions), 0);
    out.fill(0);
    let timeout = fop1_input(CCSDS_FOP1_INPUT_TIMEOUT);
    assert_eq!(step(&mut s, &timeout, 1019, &mut out, &raw mut actions), 0);
    assert_eq!(actions.count, 0);
    assert_eq!(step(&mut s, &timeout, 1020, &mut out, &raw mut actions), 0);
    assert!(
        actions
            .items
            .iter()
            .take(actions.count)
            .any(|a| a.kind == CCSDS_FOP1_ACTION_TRANSMIT && a.retransmission == 1)
    );
    assert_eq!(out[5..7], data);
    // A failed call writes no actions and keeps the state.
    actions.count = 77;
    let empty = fop1_input(CCSDS_FOP1_INPUT_REQUEST_AD);
    // SAFETY: `s`, `empty`, `out`, `actions`, and `d` are live locals.
    let rc = unsafe {
        ccsds_fop1_step(
            &raw mut *s,
            &raw const empty,
            1021,
            out.as_mut_ptr(),
            out.len(),
            &raw mut actions,
            &raw mut d,
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    assert_eq!((d.kind, actions.count), (CCSDS_ERR_INVALID_FIELD, 77));
    // SAFETY: `s` is a valid handle.
    unsafe { ccsds_fop1_deinit(&raw mut *s) };
    // SAFETY: `s` has been deinitialized; dead tag is rejected.
    let rc = unsafe {
        ccsds_fop1_step(
            &raw mut *s,
            &raw const empty,
            1022,
            out.as_mut_ptr(),
            out.len(),
            &raw mut actions,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_HANDLE);
}

#[test]
fn a_fop1_step_checks_every_argument() {
    // req: CABI-022, CABI-040, COP-015, API-058
    let mut s = fop1_storage();
    let cfg = fop1_config();
    let mut out = [0_u8; 64];
    let mut actions = ccsds_fop1_actions_t::default();
    let data = [1_u8, 2, 3];
    let ap = &raw mut actions;
    // SAFETY: `s` and `cfg` are live locals.
    let rc = unsafe { ccsds_fop1_init(&raw mut *s, &raw const cfg, null_mut()) };
    assert_eq!(rc, 0);
    let call = |s: *mut ccsds_fop1_t, input: *const ccsds_fop1_input_t, out: &mut [u8]| {
        // SAFETY: every pointer is NULL, to a live local, or (the overlap cases) into live storage
        // that is rejected before any access through it.
        unsafe { ccsds_fop1_step(s, input, 0, out.as_mut_ptr(), out.len(), ap, null_mut()) }
    };
    let request = ccsds_fop1_input_t {
        data: data.as_ptr(),
        data_len: data.len(),
        ..fop1_input(CCSDS_FOP1_INPUT_REQUEST_AD)
    };
    assert_eq!(call(&raw mut *s, null(), &mut out), CCSDS_ERR_INVALID_FIELD);
    for (bad, want) in [
        (fop1_input(99), CCSDS_ERR_INVALID_FIELD),
        (
            ccsds_fop1_input_t {
                directive: 99,
                ..fop1_input(CCSDS_FOP1_INPUT_DIRECTIVE)
            },
            CCSDS_ERR_INVALID_FIELD,
        ),
        (
            ccsds_fop1_input_t {
                frame_kind: 99,
                ..fop1_input(CCSDS_FOP1_INPUT_TRANSMIT_DONE)
            },
            CCSDS_ERR_INVALID_FIELD,
        ),
        (
            ccsds_fop1_input_t {
                accepted: 2,
                ..fop1_input(CCSDS_FOP1_INPUT_TRANSMIT_DONE)
            },
            CCSDS_ERR_INVALID_FIELD,
        ),
        // Control Word Type 0 but a version that is not 0: no CLCW to decode.
        (
            ccsds_fop1_input_t {
                clcw: 0x4000_0000,
                ..fop1_input(CCSDS_FOP1_INPUT_CLCW)
            },
            CCSDS_ERR_UNSUPPORTED_VERSION,
        ),
        (
            ccsds_fop1_input_t {
                data: null(),
                data_len: 1,
                ..request
            },
            CCSDS_ERR_INVALID_FIELD,
        ),
    ] {
        assert_eq!(call(&raw mut *s, &raw const bad, &mut out), want, "{bad:?}");
    }
    // An input buffer inside the storage, and an output buffer inside it.
    let inside = (&raw const *s).cast::<u8>().wrapping_add(64);
    let aliased = ccsds_fop1_input_t {
        data: inside,
        data_len: 2,
        ..request
    };
    assert_eq!(
        call(&raw mut *s, &raw const aliased, &mut out),
        CCSDS_ERR_INVALID_FIELD
    );
    let inside_mut = (&raw mut *s).cast::<u8>().wrapping_add(64);
    // SAFETY: output overlapping storage is rejected before any write.
    let rc = unsafe {
        ccsds_fop1_step(
            &raw mut *s,
            &raw const request,
            0,
            inside_mut,
            8,
            ap,
            null_mut(),
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // A CLCW of another Virtual Channel, and the one of Control Word Type 1 (E15).
    let other = ccsds_fop1_input_t {
        clcw: u32::from_be_bytes([0x01, 9 << 2, 0, 0]),
        ..fop1_input(CCSDS_FOP1_INPUT_CLCW)
    };
    assert_eq!(
        call(&raw mut *s, &raw const other, &mut out),
        CCSDS_ERR_UNKNOWN_CHANNEL
    );
    let own = u32::from_be_bytes([0x01, 1 << 2, 0, 0]);
    let ok = ccsds_fop1_input_t {
        clcw: own,
        ..fop1_input(CCSDS_FOP1_INPUT_CLCW)
    };
    assert_eq!(call(&raw mut *s, &raw const ok, &mut out), 0);
    let invalid = ccsds_fop1_input_t {
        clcw: own | 0x8000_0000,
        ..fop1_input(CCSDS_FOP1_INPUT_CLCW)
    };
    assert_eq!(call(&raw mut *s, &raw const invalid, &mut out), 0);
    // A directive value that does not fit is E40, a notification and no error.
    let too_big = ccsds_fop1_input_t {
        directive: CCSDS_FOP1_DIRECTIVE_SET_K,
        value: 300,
        ..fop1_input(CCSDS_FOP1_INPUT_DIRECTIVE)
    };
    assert_eq!(call(&raw mut *s, &raw const too_big, &mut out), 0);
    assert_eq!(actions.count, 1);
    let notice = actions.items[0];
    assert_eq!(
        (notice.kind, notice.handle, notice.status),
        (
            CCSDS_FOP1_ACTION_DIRECTIVE_NOTIFY,
            7,
            CCSDS_FOP1_NOTICE_REJECT
        )
    );
    // A K of 0 is not a `NonZeroU8`: the same E40 reject, no error (req: COP-015).
    let zero_k = ccsds_fop1_input_t {
        directive: CCSDS_FOP1_DIRECTIVE_SET_K,
        value: 0,
        ..fop1_input(CCSDS_FOP1_INPUT_DIRECTIVE)
    };
    assert_eq!(call(&raw mut *s, &raw const zero_k, &mut out), 0);
    assert_eq!(actions.count, 1);
    assert_eq!(actions.items[0].status, CCSDS_FOP1_NOTICE_REJECT);
    let unparsed = fop1_input(CCSDS_FOP1_INPUT_INVALID_DIRECTIVE);
    assert_eq!(call(&raw mut *s, &raw const unparsed, &mut out), 0);
    assert_eq!(actions.items[0].status, CCSDS_FOP1_NOTICE_REJECT);
    // A frame buffer shorter than the frame.
    let initiate = ccsds_fop1_input_t {
        directive: CCSDS_FOP1_DIRECTIVE_INITIATE_AD_WITHOUT_CLCW_CHECK,
        ..fop1_input(CCSDS_FOP1_INPUT_DIRECTIVE)
    };
    assert_eq!(call(&raw mut *s, &raw const initiate, &mut out), 0);
    assert_eq!(
        call(&raw mut *s, &raw const request, &mut out[..4]),
        CCSDS_ERR_BUFFER_TOO_SMALL
    );
    // The state survived all of it.
    let mut status = ccsds_fop1_status_t::default();
    // SAFETY: `s` and `status` are live locals.
    let rc = unsafe { ccsds_fop1_status(&raw mut *s, &raw mut status, null_mut()) };
    assert_eq!(rc, 0);
    assert_eq!((status.state, status.sent_queue_len), (1, 0));
    // SAFETY: NULL status pointer is rejected before any write.
    let rc = unsafe { ccsds_fop1_status(&raw mut *s, null_mut(), null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    let mut armed = 0_u8;
    // SAFETY: NULL deadline pointer is rejected before any write.
    let rc =
        unsafe { ccsds_fop1_next_deadline(&raw mut *s, &raw mut armed, null_mut(), null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
}

#[test]
fn instants_and_durations_are_u64_microseconds() {
    // req: CABI-013
    // The caller's clock, the deadline the engine reports, and a configured duration are all
    // `uint64_t` microseconds: a function of another type would not coerce to these pointers.
    // `a_fop1_run_from_initial_to_a_retransmission` reads the deadline back as the time of the
    // request plus `t1_initial_us` (20 + 1000 = 1020), and the timeout at 1019 does nothing.
    let step: unsafe extern "C" fn(
        *mut ccsds_fop1_t,
        *const ccsds_fop1_input_t,
        u64,
        *mut u8,
        usize,
        *mut ccsds_fop1_actions_t,
        *mut ccsds_ffi::ccsds_error_detail_t,
    ) -> u32 = ccsds_fop1_step;
    let next: unsafe extern "C" fn(
        *mut ccsds_fop1_t,
        *mut u8,
        *mut u64,
        *mut ccsds_ffi::ccsds_error_detail_t,
    ) -> u32 = ccsds_fop1_next_deadline;
    let duration: u64 = fop1_config().t1_initial_us;
    core::hint::black_box((step, next, duration));
}

#[test]
fn handles_on_distinct_storage_run_on_different_threads_at_once() {
    // req: CABI-050
    // Each thread owns its storage and runs its own engine with no lock; the calls on one handle
    // stay on one thread, as CABI-050 requires of the caller. A shared piece of state in the
    // library would give a thread another thread's count.
    let threads: Vec<_> = (1_u8..=4)
        .map(|n| {
            std::thread::spawn(move || {
                let mut s = farm1_storage();
                let cfg = farm1_config();
                let mut out = [0_u8; 8];
                let data = [n; 3];
                let mut actions = ccsds_farm1_actions_t::default();
                // SAFETY: `s` and `cfg` are live locals of this thread.
                let rc = unsafe { ccsds_farm1_init(&raw mut *s, &raw const cfg, null_mut()) };
                assert_eq!(rc, 0);
                for i in 0..(u32::from(n) * 50) {
                    let wire = tc_wire(0x00, 1, u8::try_from(i % 256).unwrap(), &data);
                    let input = farm1_frame_input(&wire);
                    // SAFETY: `s`, `input`, `out`, and `actions` are live locals of this thread.
                    let rc = unsafe {
                        ccsds_farm1_step(
                            &raw mut *s,
                            &raw const input,
                            u64::from(i),
                            out.as_mut_ptr(),
                            out.len(),
                            &raw mut actions,
                            null_mut(),
                        )
                    };
                    assert_eq!(rc, 0);
                    assert_eq!(actions.items[0].kind, CCSDS_FARM1_ACTION_DELIVER);
                }
                let mut status = ccsds_farm1_status_t::default();
                // SAFETY: `s` and `status` are live locals of this thread.
                let rc = unsafe { ccsds_farm1_status(&raw mut *s, &raw mut status, null_mut()) };
                assert_eq!(rc, 0);
                // SAFETY: `s` is a valid handle owned by this thread.
                unsafe { ccsds_farm1_deinit(&raw mut *s) };
                (u32::from(n) * 50 % 256, u32::from(status.v_r))
            })
        })
        .collect();
    for t in threads {
        let (want, got) = t.join().unwrap();
        assert_eq!(got, want);
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    reason = "end-to-end USLP FOP-1 C ABI config, multi-MAP AD/BD/BC framing, and error checks"
)]
fn fop1_uslp_c_abi_multi_map_and_validation() {
    // req: COP-010, USLP-013, CABI-031, CABI-040
    use ccsds_ffi::field::CCSDS_FIELD_MAP_ID;
    use ccsds_ffi::uslp::{
        CCSDS_USLP_RULE_NO_SEGMENTATION, CCSDS_USLP_RULE_OCTET_STREAM,
        CCSDS_USLP_RULE_PACKETS_SPANNING_FRAMES, CCSDS_USLP_UPID_COP1_CONTROL_COMMANDS,
        CCSDS_USLP_UPID_OCTET_STREAM, CCSDS_USLP_UPID_PACKETS,
    };

    let mut s = fop1_storage();
    let mut d = ccsds_error_detail_t::default();
    let mut cfg = ccsds_fop1_config_t {
        protocol: CCSDS_FOP1_PROTOCOL_USLP,
        scid: 0x1234, // 16-bit USLP SCID (> 1023)
        vc_id: 5,
        fecf: 1,
        max_frame_len: 64,
        map_count: 2,
        ..fop1_config()
    };
    cfg.map_ids[0] = 2; // control MAP
    cfg.map_ids[1] = 7;

    // Config rejections: unknown protocol, 0 MAPs, >16 MAPs, duplicate MAP, out-of-range MAP.
    let init = |s: &mut ccsds_fop1_t, cfg: &ccsds_fop1_config_t, d: &mut ccsds_error_detail_t| {
        // SAFETY: every pointer is to a live local or boxed storage.
        unsafe { ccsds_fop1_init(&raw mut *s, &raw const *cfg, &raw mut *d) }
    };
    let bad_proto = ccsds_fop1_config_t {
        protocol: 99,
        ..cfg
    };
    assert_eq!(init(&mut s, &bad_proto, &mut d), CCSDS_ERR_INVALID_FIELD);
    let no_maps = ccsds_fop1_config_t {
        map_count: 0,
        ..cfg
    };
    assert_eq!(init(&mut s, &no_maps, &mut d), CCSDS_ERR_INVALID_CONFIG);
    assert_eq!(d.field, CCSDS_FIELD_MAP_ID);
    let too_many = ccsds_fop1_config_t {
        map_count: 17,
        ..cfg
    };
    assert_eq!(init(&mut s, &too_many, &mut d), CCSDS_ERR_CAPACITY_EXCEEDED);
    let mut dup = cfg;
    dup.map_ids[1] = 2;
    assert_eq!(init(&mut s, &dup, &mut d), CCSDS_ERR_INVALID_CONFIG);
    let mut oor = cfg;
    oor.map_ids[1] = 16;
    assert_eq!(init(&mut s, &oor, &mut d), CCSDS_ERR_OUT_OF_RANGE);

    // Initialize valid multi-MAP USLP FOP-1.
    assert_eq!(init(&mut s, &cfg, &mut d), 0);

    let mut out = [0_u8; 64];
    let mut actions = ccsds_fop1_actions_t::default();
    let step = |s: &mut ccsds_fop1_t,
                input: &ccsds_fop1_input_t,
                now: u64,
                out: &mut [u8],
                actions: &mut ccsds_fop1_actions_t,
                d: &mut ccsds_error_detail_t| {
        // SAFETY: every pointer is to a live local or boxed storage.
        unsafe {
            ccsds_fop1_step(
                &raw mut *s,
                input,
                now,
                out.as_mut_ptr(),
                out.len(),
                actions,
                d,
            )
        }
    };

    // Initiate AD with Set V(R) = 3: emits a Type-BC USLP frame on control MAP 2.
    let init_bc = ccsds_fop1_input_t {
        directive: CCSDS_FOP1_DIRECTIVE_INITIATE_AD_WITH_SET_VR,
        value: 3,
        ..fop1_input(CCSDS_FOP1_INPUT_DIRECTIVE)
    };
    assert_eq!(
        step(&mut s, &init_bc, 10, &mut out, &mut actions, &mut d),
        0
    );
    let tx_bc = actions.items[..actions.count]
        .iter()
        .find(|a| a.kind == CCSDS_FOP1_ACTION_TRANSMIT)
        .unwrap();
    assert_eq!(tx_bc.frame_kind, CCSDS_FOP1_FRAME_BC);
    let ctrl_bytes = &out[tx_bc.frame.offset..][..tx_bc.frame.len];
    // Decode emitted USLP Type-BC frame via Rust USLP codec to verify wire bytes.
    let pc = metal_ccsds::uslp::PhysicalChannelConfig::new(
        metal_ccsds::uslp::TransferFrameType::Variable,
        64,
        0,
        true,
    )
    .unwrap();
    let scid = metal_ccsds::uslp::UslpSpacecraftId::new(0x1234).unwrap();
    let vcid = metal_ccsds::uslp::UslpVcId::new(5).unwrap();
    let vc = metal_ccsds::uslp::VcConfig::new(
        scid,
        vcid,
        metal_ccsds::uslp::VcParams {
            vcf_count_len_sequence: metal_ccsds::uslp::VcfCountLen::new(1).unwrap(),
            ..metal_ccsds::uslp::VcParams::new(metal_ccsds::uslp::TransferFrameType::Variable)
        },
    )
    .unwrap();
    let m2 = metal_ccsds::uslp::MapConfig::new(
        scid,
        vcid,
        metal_ccsds::uslp::UslpMapId::new(2).unwrap(),
        metal_ccsds::core::security::SecurityLayout::NONE,
    );
    let m7 = metal_ccsds::uslp::MapConfig::new(
        scid,
        vcid,
        metal_ccsds::uslp::UslpMapId::new(7).unwrap(),
        metal_ccsds::core::security::SecurityLayout::NONE,
    );
    let table = metal_ccsds::uslp::VcTable::<4, 4>::new(pc, &[vc], &[m2, m7]).unwrap();
    let decoded_bc = metal_ccsds::uslp::UslpFrame::decode(ctrl_bytes, &table).unwrap();
    let metal_ccsds::uslp::UslpFrame::Full(ctrl_frame) = decoded_bc else {
        panic!("expected full USLP frame");
    };
    assert_eq!(ctrl_frame.header().spacecraft_id().get(), 0x1234);
    assert_eq!(ctrl_frame.header().vc_id().get(), 5);
    assert_eq!(ctrl_frame.header().map_id().get(), 2);
    assert_eq!(
        ctrl_frame.tfdf_header().upid,
        metal_ccsds::uslp::Upid::Cop1ControlCommands
    );

    // Terminate and initiate AD without CLCW check so we enter S1 (Active).
    let term = ccsds_fop1_input_t {
        directive: CCSDS_FOP1_DIRECTIVE_TERMINATE_AD,
        ..fop1_input(CCSDS_FOP1_INPUT_DIRECTIVE)
    };
    assert_eq!(step(&mut s, &term, 11, &mut out, &mut actions, &mut d), 0);
    let init_ad = ccsds_fop1_input_t {
        directive: CCSDS_FOP1_DIRECTIVE_INITIATE_AD_WITHOUT_CLCW_CHECK,
        ..fop1_input(CCSDS_FOP1_INPUT_DIRECTIVE)
    };
    assert_eq!(
        step(&mut s, &init_ad, 12, &mut out, &mut actions, &mut d),
        0
    );

    // Send Type-AD on MAP 7 with rule OctetStream and UPID OctetStream.
    let payload = [0xCA_u8, 0xFE, 0xBA, 0xBE];
    let ad_request = ccsds_fop1_input_t {
        handle: 11,
        map_id: 7,
        tfdf_rule: CCSDS_USLP_RULE_OCTET_STREAM,
        tfdf_upid: CCSDS_USLP_UPID_OCTET_STREAM,
        data: payload.as_ptr(),
        data_len: payload.len(),
        ..fop1_input(CCSDS_FOP1_INPUT_REQUEST_AD)
    };
    assert_eq!(
        step(&mut s, &ad_request, 20, &mut out, &mut actions, &mut d),
        0
    );
    let tx_ad = actions.items[..actions.count]
        .iter()
        .find(|a| a.kind == CCSDS_FOP1_ACTION_TRANSMIT)
        .unwrap();
    assert_eq!(tx_ad.frame_kind, CCSDS_FOP1_FRAME_AD);
    let ad_bytes = &out[tx_ad.frame.offset..][..tx_ad.frame.len];
    let metal_ccsds::uslp::UslpFrame::Full(ad_frame) =
        metal_ccsds::uslp::UslpFrame::decode(ad_bytes, &table).unwrap()
    else {
        panic!("expected full USLP frame");
    };
    assert_eq!(ad_frame.header().map_id().get(), 7);
    assert_eq!(
        ad_frame.tfdf_header().upid,
        metal_ccsds::uslp::Upid::OctetStream
    );
    assert_eq!(ad_frame.tfdz(), &payload);

    // Send Type-BD on MAP 2 with rule NoSegmentation and UPID Packets.
    let expedited_payload = [0x11_u8, 0x22];
    let expedited_req = ccsds_fop1_input_t {
        handle: 12,
        map_id: 2,
        tfdf_rule: CCSDS_USLP_RULE_NO_SEGMENTATION,
        tfdf_upid: CCSDS_USLP_UPID_PACKETS,
        data: expedited_payload.as_ptr(),
        data_len: expedited_payload.len(),
        ..fop1_input(CCSDS_FOP1_INPUT_REQUEST_BD)
    };
    assert_eq!(
        step(&mut s, &expedited_req, 21, &mut out, &mut actions, &mut d),
        0
    );
    let tx_bd = actions.items[..actions.count]
        .iter()
        .find(|a| a.kind == CCSDS_FOP1_ACTION_TRANSMIT)
        .unwrap();
    assert_eq!(tx_bd.frame_kind, CCSDS_FOP1_FRAME_BD);
    let expedited_bytes = &out[tx_bd.frame.offset..][..tx_bd.frame.len];
    let metal_ccsds::uslp::UslpFrame::Full(expedited_frame) =
        metal_ccsds::uslp::UslpFrame::decode(expedited_bytes, &table).unwrap()
    else {
        panic!("expected full USLP frame");
    };
    assert_eq!(expedited_frame.header().map_id().get(), 2);
    assert_eq!(
        expedited_frame.tfdf_header().upid,
        metal_ccsds::uslp::Upid::Packets
    );
    assert_eq!(expedited_frame.tfdz(), &expedited_payload);

    // Input validation errors: unconfigured MAP, out-of-range MAP, invalid rule, invalid UPID.
    let bad_map = ccsds_fop1_input_t {
        map_id: 3,
        ..expedited_req
    };
    assert_eq!(
        step(&mut s, &bad_map, 22, &mut out, &mut actions, &mut d),
        CCSDS_ERR_UNKNOWN_CHANNEL
    );
    let oor_map = ccsds_fop1_input_t {
        map_id: 16,
        ..expedited_req
    };
    assert_eq!(
        step(&mut s, &oor_map, 22, &mut out, &mut actions, &mut d),
        CCSDS_ERR_OUT_OF_RANGE
    );
    let bad_rule = ccsds_fop1_input_t {
        tfdf_rule: CCSDS_USLP_RULE_PACKETS_SPANNING_FRAMES,
        ..expedited_req
    };
    assert_eq!(
        step(&mut s, &bad_rule, 22, &mut out, &mut actions, &mut d),
        CCSDS_ERR_INVALID_FIELD
    );
    let oor_rule = ccsds_fop1_input_t {
        tfdf_rule: 8,
        ..expedited_req
    };
    assert_eq!(
        step(&mut s, &oor_rule, 22, &mut out, &mut actions, &mut d),
        CCSDS_ERR_INVALID_FIELD
    );
    let bad_upid = ccsds_fop1_input_t {
        tfdf_upid: CCSDS_USLP_UPID_COP1_CONTROL_COMMANDS,
        ..expedited_req
    };
    assert_eq!(
        step(&mut s, &bad_upid, 22, &mut out, &mut actions, &mut d),
        CCSDS_ERR_INVALID_FIELD
    );
    let oor_upid = ccsds_fop1_input_t {
        tfdf_upid: 32,
        ..expedited_req
    };
    assert_eq!(
        step(&mut s, &oor_upid, 22, &mut out, &mut actions, &mut d),
        CCSDS_ERR_OUT_OF_RANGE
    );

    // Deadline and status work on USLP handles.
    let (mut armed, mut deadline) = (0_u8, 0_u64);
    assert_eq!(
        // SAFETY: every pointer is to a live local or boxed storage.
        unsafe {
            ccsds_fop1_next_deadline(&raw mut *s, &raw mut armed, &raw mut deadline, &raw mut d)
        },
        0
    );
    assert_eq!((armed, deadline), (1, 1020));
    let mut status = ccsds_fop1_status_t::default();
    assert_eq!(
        // SAFETY: every pointer is to a live local or boxed storage.
        unsafe { ccsds_fop1_status(&raw mut *s, &raw mut status, &raw mut d) },
        0
    );
    assert_eq!((status.state, status.sent_queue_len), (1, 1));

    // SAFETY: `s` is a valid initialized FOP-1 handle.
    unsafe { ccsds_fop1_deinit(&raw mut *s) };
}
