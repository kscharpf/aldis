//! The contract of the `CltuPacker` handle, called as a C caller calls it: storage and tags
//! (CABI-031, CABI-032), argument checks (CABI-022), the protocol chosen in the configuration
//! (D4, LNK-001), the step call and the read-only calls (CABI-040), and the capacities of the
//! header (CABI-030). The rules of the engine are checked by `crates/ccsds-link/tests/
//! cltu_packer.rs`.
#![expect(unsafe_code, reason = "the tests call the C ABI")]
#![expect(
    clippy::borrow_as_ptr,
    clippy::many_single_char_names,
    clippy::too_many_lines,
    reason = "test-only harness: one long call sequence per contract, and the storage a C caller declares (RS-018)"
)]

use core::ptr::{null, null_mut};

use ccsds_ffi::capacities::CCSDS_LINK_MAX_FRAME_OCTETS;
use ccsds_ffi::ccsds_error_detail_t;
use ccsds_ffi::error::*;
use ccsds_ffi::field::{
    CCSDS_FIELD_FRAME_LEN, CCSDS_FIELD_LINK_PROTOCOL, CCSDS_FIELD_MAX_FRAMES_PER_UNIT,
    CCSDS_FIELD_MAX_UNIT_LEN, CCSDS_FIELD_TRUNCATED_FRAME_LEN,
};
use ccsds_ffi::link::cltu::*;
use ccsds_ffi::link::*;

fn detail() -> ccsds_error_detail_t {
    ccsds_error_detail_t {
        kind: 999,
        ..ccsds_error_detail_t::default()
    }
}

fn storage() -> Box<ccsds_cltu_packer_t> {
    Box::new(ccsds_cltu_packer_t {
        words: [0xA5A5_A5A5_A5A5_A5A5; CCSDS_CLTU_PACKER_WORDS],
    })
}

const fn config(protocol: u32) -> ccsds_cltu_packer_config_t {
    ccsds_cltu_packer_config_t {
        channel: ccsds_link_channel_t {
            protocol,
            vc_id: 0,
            aos_edition: 0,
            uslp_upid: 0,
            uslp_map: 0,
            uslp_qos: 0,
        },
        max_frames: 2,
        max_unit_len: 32,
    }
}

const fn input(kind: u32) -> ccsds_cltu_packer_input_t {
    ccsds_cltu_packer_input_t {
        kind,
        data: null(),
        data_len: 0,
        qos: CCSDS_LINK_QOS_SEQUENCE_CONTROLLED,
        repetitions: 1,
        truncated: 0,
        config: config(CCSDS_LINK_PROTOCOL_TC),
    }
}

fn init(
    s: &mut ccsds_cltu_packer_t,
    cfg: &ccsds_cltu_packer_config_t,
    d: &mut ccsds_error_detail_t,
) -> u32 {
    // SAFETY: every pointer is to a live local.
    unsafe { ccsds_cltu_packer_init(s, cfg, d) }
}

fn step(
    h: *mut ccsds_cltu_packer_t,
    input: &ccsds_cltu_packer_input_t,
    out: &mut [u8],
    actions: &mut ccsds_cltu_packer_actions_t,
    err: &mut ccsds_error_detail_t,
) -> u32 {
    // SAFETY: every pointer is to a live local.
    unsafe { ccsds_cltu_packer_step(h, input, out.as_mut_ptr(), out.len(), actions, err) }
}

/// An `ADD_FRAME` input of `frame`.
const fn add(frame: &[u8]) -> ccsds_cltu_packer_input_t {
    let mut i = input(CCSDS_CLTU_PACKER_INPUT_ADD_FRAME);
    i.data = frame.as_ptr();
    i.data_len = frame.len();
    i
}

#[test]
fn capacities_are_published_and_match_the_engine() {
    // req: CABI-030, CABI-031, LNK-074
    assert_eq!(
        CCSDS_CLTU_PACKER_MAX_ACTIONS,
        metal_ccsds::link::cltu::CLTU_PACKER_MAX_ACTIONS
    );
    assert_eq!(
        size_of::<ccsds_cltu_packer_t>(),
        CCSDS_CLTU_PACKER_WORDS * 8
    );
    assert_eq!(align_of::<ccsds_cltu_packer_t>(), 8);
}

#[test]
fn the_storage_is_checked_and_tagged() {
    // req: CABI-031, CABI-032, CABI-022
    let cfg = config(CCSDS_LINK_PROTOCOL_TC);
    let mut d = detail();
    let mut s = storage();
    let mut status = ccsds_cltu_packer_status_t::default();
    // SAFETY: NULL storage is rejected before any write; `cfg` and `d` are live locals.
    let rc = unsafe { ccsds_cltu_packer_init(null_mut(), &raw const cfg, &raw mut d) };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    assert_eq!(d.kind, CCSDS_ERR_INVALID_FIELD);
    let odd = (&raw mut *s).wrapping_byte_add(4);
    // SAFETY: misaligned storage is rejected before any write; `cfg` is a live local.
    let rc = unsafe { ccsds_cltu_packer_init(odd, &raw const cfg, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // SAFETY: NULL config is rejected before any read; `s` is live storage.
    let rc = unsafe { ccsds_cltu_packer_init(&raw mut *s, null(), null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // SAFETY: `s` is zero-initialized storage; `status` is a live local.
    let rc = unsafe { ccsds_cltu_packer_status(&raw mut *s, &raw mut status, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_HANDLE);
    // SAFETY: NULL handle is rejected before any read; `status` is a live local.
    let rc = unsafe { ccsds_cltu_packer_status(null_mut(), &raw mut status, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // SAFETY: `s` and `cfg` are live locals.
    let rc = unsafe { ccsds_cltu_packer_init(&raw mut *s, &raw const cfg, null_mut()) };
    assert_eq!(rc, 0);
    // SAFETY: `s` is an initialized handle and `status` is a live local.
    let rc = unsafe { ccsds_cltu_packer_status(&raw mut *s, &raw mut status, null_mut()) };
    assert_eq!(rc, 0);
    assert_eq!(status, ccsds_cltu_packer_status_t::default());
    // A copy of live storage is foreign: the tag holds its own address.
    let mut copy = storage();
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
    let rc = unsafe { ccsds_cltu_packer_status(&raw mut *copy, &raw mut status, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_HANDLE);
    // The status output must not overlap the storage.
    let inside = (&raw mut *s).cast::<ccsds_cltu_packer_status_t>();
    // SAFETY: overlapping output is rejected before any write.
    let rc = unsafe { ccsds_cltu_packer_status(&raw mut *s, inside, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // SAFETY: `s` is a valid handle.
    unsafe { ccsds_cltu_packer_deinit(&raw mut *s) };
    // SAFETY: NULL is ignored by `deinit`.
    unsafe { ccsds_cltu_packer_deinit(null_mut()) };
    // SAFETY: `s` has been deinitialized; the dead tag is rejected.
    let rc = unsafe { ccsds_cltu_packer_status(&raw mut *s, &raw mut status, null_mut()) };
    assert_eq!(rc, CCSDS_ERR_INVALID_HANDLE);
}

#[test]
fn the_protocol_is_chosen_in_the_configuration() {
    // req: LNK-001, CABI-040, LNK-044, LNK-078, API-040
    let mut s = storage();
    let mut d = detail();
    for protocol in [CCSDS_LINK_PROTOCOL_TC, CCSDS_LINK_PROTOCOL_USLP] {
        assert_eq!(init(&mut s, &config(protocol), &mut d), 0, "{protocol}");
    }
    for protocol in [CCSDS_LINK_PROTOCOL_TM, CCSDS_LINK_PROTOCOL_AOS] {
        assert_eq!(
            init(&mut s, &config(protocol), &mut d),
            CCSDS_ERR_INVALID_CONFIG
        );
        assert_eq!(d.field, CCSDS_FIELD_LINK_PROTOCOL);
    }
    assert_eq!(init(&mut s, &config(9), &mut d), CCSDS_ERR_INVALID_FIELD);
    let mut cfg = config(CCSDS_LINK_PROTOCOL_TC);
    cfg.max_frames = 0;
    assert_eq!(init(&mut s, &cfg, &mut d), CCSDS_ERR_INVALID_CONFIG);
    assert_eq!(d.field, CCSDS_FIELD_MAX_FRAMES_PER_UNIT);
    cfg = config(CCSDS_LINK_PROTOCOL_TC);
    cfg.max_unit_len = 0;
    assert_eq!(init(&mut s, &cfg, &mut d), CCSDS_ERR_INVALID_CONFIG);
    assert_eq!(d.field, CCSDS_FIELD_MAX_UNIT_LEN);
    cfg.max_unit_len = CCSDS_LINK_MAX_FRAME_OCTETS + 1;
    assert_eq!(init(&mut s, &cfg, &mut d), CCSDS_ERR_CAPACITY_EXCEEDED);
    assert_eq!(d.field, CCSDS_FIELD_MAX_UNIT_LEN);
    cfg.max_unit_len = CCSDS_LINK_MAX_FRAME_OCTETS;
    assert_eq!(init(&mut s, &cfg, &mut d), 0);
}

#[test]
#[expect(
    clippy::cognitive_complexity,
    reason = "sequential test assertions for CLTU packer steps and reconfiguration"
)]
fn the_packer_steps_and_reconfigures() {
    // req: CABI-040, LNK-003, LNK-044, LNK-075, API-058
    let mut s = storage();
    let mut d = detail();
    let mut actions = ccsds_cltu_packer_actions_t::default();
    let mut out = [0_u8; 64];
    assert_eq!(init(&mut s, &config(CCSDS_LINK_PROTOCOL_TC), &mut d), 0);
    // Nothing held: a flush gets nothing.
    let flush = input(CCSDS_CLTU_PACKER_INPUT_FLUSH);
    assert_eq!(step(&raw mut *s, &flush, &mut out, &mut actions, &mut d), 0);
    assert_eq!(actions.count, 0);
    // One frame is held; the second fills the unit (two frames), which is returned at once.
    let a = [0xA1_u8; 10];
    let b = [0xB2_u8; 12];
    assert_eq!(
        step(&raw mut *s, &add(&a), &mut out, &mut actions, &mut d),
        0
    );
    assert_eq!(actions.count, 0);
    let mut status = ccsds_cltu_packer_status_t::default();
    // SAFETY: every pointer is to a live local.
    unsafe { ccsds_cltu_packer_status(&mut *s, &mut status, &mut d) };
    assert_eq!(status.pending.current, 10);
    assert_eq!(
        step(&raw mut *s, &add(&b), &mut out, &mut actions, &mut d),
        0
    );
    assert_eq!(actions.count, 1);
    let u = actions.items[0];
    assert_eq!(u.kind, CCSDS_CLTU_PACKER_ACTION_DATA_UNIT);
    assert_eq!((u.frames, u.repetitions, u.truncated), (2, 1, 0));
    assert_eq!(&out[u.unit.offset..u.unit.offset + 10], a);
    assert_eq!(&out[u.unit.offset + 10..u.unit.offset + u.unit.len], b);
    // A frame of the expedited service asks for no repetition, whatever the caller says.
    let mut x = add(&a);
    x.qos = CCSDS_LINK_QOS_EXPEDITED;
    x.repetitions = 3;
    assert_eq!(step(&raw mut *s, &x, &mut out, &mut actions, &mut d), 0);
    assert_eq!(step(&raw mut *s, &flush, &mut out, &mut actions, &mut d), 0);
    assert_eq!(actions.items[0].repetitions, 1);
    let mut r = add(&a);
    r.repetitions = 3;
    assert_eq!(step(&raw mut *s, &r, &mut out, &mut actions, &mut d), 0);
    assert_eq!(step(&raw mut *s, &flush, &mut out, &mut actions, &mut d), 0);
    assert_eq!(actions.items[0].repetitions, 3);
    // Refusals leave the engine unchanged and the actions unwritten.
    actions = ccsds_cltu_packer_actions_t {
        count: 99,
        ..ccsds_cltu_packer_actions_t::default()
    };
    assert_eq!(
        step(&raw mut *s, &add(&[]), &mut out, &mut actions, &mut d),
        CCSDS_ERR_LENGTH_MISMATCH
    );
    assert_eq!(d.field, CCSDS_FIELD_FRAME_LEN);
    assert_eq!(
        step(&raw mut *s, &add(&[0; 33]), &mut out, &mut actions, &mut d),
        CCSDS_ERR_OUT_OF_RANGE
    );
    let mut t = add(&a);
    t.truncated = 1;
    assert_eq!(
        step(&raw mut *s, &t, &mut out, &mut actions, &mut d),
        CCSDS_ERR_INVALID_FIELD
    );
    assert_eq!(d.field, CCSDS_FIELD_TRUNCATED_FRAME_LEN);
    t.truncated = 2;
    assert_eq!(
        step(&raw mut *s, &t, &mut out, &mut actions, &mut d),
        CCSDS_ERR_INVALID_FIELD
    );
    let mut bad = add(&a);
    bad.repetitions = 0;
    assert_eq!(
        step(&raw mut *s, &bad, &mut out, &mut actions, &mut d),
        CCSDS_ERR_INVALID_FIELD
    );
    bad = add(&a);
    bad.qos = 5;
    assert_eq!(
        step(&raw mut *s, &bad, &mut out, &mut actions, &mut d),
        CCSDS_ERR_INVALID_FIELD
    );
    assert_eq!(
        step(&raw mut *s, &input(99), &mut out, &mut actions, &mut d),
        CCSDS_ERR_INVALID_FIELD
    );
    assert_eq!(
        step(&raw mut *s, &add(&a), &mut out[..40], &mut actions, &mut d),
        CCSDS_ERR_BUFFER_TOO_SMALL
    );
    assert_eq!(actions.count, 99);
    // The input data must not overlap the storage or `out`.
    let mut overlap = add(&a);
    overlap.data = (&raw const *s).cast::<u8>();
    assert_eq!(
        step(&raw mut *s, &overlap, &mut out, &mut actions, &mut d),
        CCSDS_ERR_INVALID_FIELD
    );
    // One raw pointer for both: a second borrow of `out` would end the first (Stacked Borrows).
    let out_ptr = out.as_mut_ptr();
    overlap.data = out_ptr.cast_const();
    // SAFETY: every pointer is to a live local; `data` is rejected before any access through it.
    let rc = unsafe {
        ccsds_cltu_packer_step(
            &raw mut *s,
            &overlap,
            out_ptr,
            out.len(),
            &mut actions,
            &mut d,
        )
    };
    assert_eq!(rc, CCSDS_ERR_INVALID_FIELD);
    // A reconfiguration keeps the protocol and discards the unit in progress.
    assert_eq!(
        step(&raw mut *s, &add(&a), &mut out, &mut actions, &mut d),
        0
    );
    let mut reconf = input(CCSDS_CLTU_PACKER_INPUT_RECONFIGURE);
    reconf.config = config(CCSDS_LINK_PROTOCOL_USLP);
    assert_eq!(
        step(&raw mut *s, &reconf, &mut out, &mut actions, &mut d),
        CCSDS_ERR_INVALID_CONFIG
    );
    assert_eq!(d.field, CCSDS_FIELD_LINK_PROTOCOL);
    reconf.config = config(CCSDS_LINK_PROTOCOL_TC);
    reconf.config.max_frames = 0;
    assert_eq!(
        step(&raw mut *s, &reconf, &mut out, &mut actions, &mut d),
        CCSDS_ERR_INVALID_CONFIG
    );
    reconf.config = config(CCSDS_LINK_PROTOCOL_TC);
    reconf.config.channel.protocol = 9;
    assert_eq!(
        step(&raw mut *s, &reconf, &mut out, &mut actions, &mut d),
        CCSDS_ERR_INVALID_FIELD
    );
    reconf.config = config(CCSDS_LINK_PROTOCOL_TC);
    assert_eq!(
        step(&raw mut *s, &reconf, &mut out, &mut actions, &mut d),
        0
    );
    assert_eq!(actions.count, 1);
    assert_eq!(actions.items[0].kind, CCSDS_CLTU_PACKER_ACTION_DISCARDED);
    assert_eq!(actions.items[0].octets, 10);
    // SAFETY: every pointer is to a live local.
    unsafe { ccsds_cltu_packer_status(&mut *s, &mut status, &mut d) };
    assert_eq!(status.discarded_octets, 10);
    assert_eq!(status.units_out, 3);
    assert!(status.refused > 0);
    assert_eq!(status.pending.current, 0);
}

#[test]
fn a_uslp_packer_keeps_truncated_frames_apart() {
    // req: LNK-044, CABI-040
    let mut s = storage();
    let mut d = detail();
    let mut actions = ccsds_cltu_packer_actions_t::default();
    let mut out = [0_u8; 64];
    assert_eq!(init(&mut s, &config(CCSDS_LINK_PROTOCOL_USLP), &mut d), 0);
    let a = [0x11_u8; 8];
    assert_eq!(
        step(&raw mut *s, &add(&a), &mut out, &mut actions, &mut d),
        0
    );
    let mut t = add(&a);
    t.truncated = 1;
    // The truncated frame cannot join the unit: the unit in progress is returned first.
    assert_eq!(step(&raw mut *s, &t, &mut out, &mut actions, &mut d), 0);
    assert_eq!(actions.count, 1);
    assert_eq!(actions.items[0].truncated, 0);
    let flush = input(CCSDS_CLTU_PACKER_INPUT_FLUSH);
    assert_eq!(step(&raw mut *s, &flush, &mut out, &mut actions, &mut d), 0);
    assert_eq!(
        (actions.items[0].truncated, actions.items[0].frames),
        (1, 1)
    );
}

#[test]
fn the_packer_reads_no_member_of_the_channel_but_the_protocol() {
    // req: CABI-040, CABI-022, LNK-001
    type Set = fn(&mut ccsds_link_channel_t);
    let mut s = storage();
    let mut d = detail();
    // The members of other protocols: no protocol the packer serves reads them.
    let sets: [Set; 4] = [
        |c| c.uslp_qos = 99,
        |c| c.aos_edition = 9,
        |c| c.uslp_upid = 32,
        |c| c.uslp_map = 16,
    ];
    for set in sets {
        for protocol in [CCSDS_LINK_PROTOCOL_TC, CCSDS_LINK_PROTOCOL_USLP] {
            let mut cfg = config(protocol);
            set(&mut cfg.channel);
            assert_eq!(init(&mut s, &cfg, &mut d), 0);
        }
        assert_eq!(init(&mut s, &config(CCSDS_LINK_PROTOCOL_TC), &mut d), 0);
        let mut reconf = input(CCSDS_CLTU_PACKER_INPUT_RECONFIGURE);
        reconf.config = config(CCSDS_LINK_PROTOCOL_TC);
        set(&mut reconf.config.channel);
        let mut actions = ccsds_cltu_packer_actions_t::default();
        assert_eq!(step(&raw mut *s, &reconf, &mut [], &mut actions, &mut d), 0);
    }
    // The protocol itself is checked.
    let mut cfg = config(CCSDS_LINK_PROTOCOL_TC);
    cfg.channel.protocol = 9;
    assert_eq!(init(&mut s, &cfg, &mut d), CCSDS_ERR_INVALID_FIELD);
}
