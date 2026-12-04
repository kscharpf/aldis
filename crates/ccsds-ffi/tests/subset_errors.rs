//! The errors a subset library returns for what it does not build (GEN-009; c-abi.md, after
//! CABI-060): the `_init` of a link engine with a protocol whose feature is off is
//! `CCSDS_ERR_INVALID_CONFIG` on `link_protocol` and leaves the storage as the caller had it, and a
//! Space Packet layout with the typed time secondary header without `spp-time` is
//! `CCSDS_ERR_INVALID_CONFIG` on `time_code`. Each test compiles only where its feature is off, so
//! the full build runs none; the subset of `cargo xtask features` (`std,core,spp,tm,tc,link,cop1`)
//! runs them all. This test has no `required-features`.
#![expect(unsafe_code, reason = "the tests call the C ABI")]
#![expect(
    clippy::borrow_as_ptr,
    clippy::undocumented_unsafe_blocks,
    reason = "test-only harness: the storage a C caller declares (RS-018)"
)]
#![cfg_attr(
    all(
        feature = "link",
        feature = "aos",
        feature = "uslp",
        feature = "spp-time"
    ),
    allow(
        unused_imports,
        dead_code,
        reason = "every test is gated on a feature being off"
    )
)]

#[cfg(feature = "link")]
mod link {
    use ccsds_ffi::ccsds_error_detail_t;
    use ccsds_ffi::error::CCSDS_ERR_INVALID_CONFIG;
    use ccsds_ffi::field::CCSDS_FIELD_LINK_PROTOCOL;
    use ccsds_ffi::link::*;

    const SENTINEL: u64 = 0xA5A5_A5A5_A5A5_A5A5;

    fn detail() -> ccsds_error_detail_t {
        ccsds_error_detail_t {
            kind: 999,
            ..ccsds_error_detail_t::default()
        }
    }

    /// Asserts the error of a refused protocol: status, kind, and field.
    fn assert_unsupported(status: u32, d: &ccsds_error_detail_t) {
        assert_eq!(status, CCSDS_ERR_INVALID_CONFIG);
        assert_eq!(d.kind, CCSDS_ERR_INVALID_CONFIG);
        assert_eq!(d.field, CCSDS_FIELD_LINK_PROTOCOL);
    }

    fn receiver(protocol: u32) {
        use receiver::*;
        let mut s = ccsds_frame_receiver_t {
            words: [SENTINEL; CCSDS_FRAME_RECEIVER_WORDS],
        };
        let cfg = ccsds_frame_receiver_config_t {
            protocol,
            ..ccsds_frame_receiver_config_t::default()
        };
        let mut d = detail();
        let st = unsafe { ccsds_frame_receiver_init(&mut s, &cfg, &mut d) };
        assert_unsupported(st, &d);
        assert!(
            s.words.iter().all(|w| *w == SENTINEL),
            "the storage is untouched"
        );
        // The storage holds no engine: a step fails.
        let input = ccsds_frame_receiver_input_t {
            kind: 0,
            data: core::ptr::null(),
            data_len: 0,
            reason: 0,
            config: ccsds_frame_receiver_config_t::default(),
        };
        let mut actions = ccsds_frame_receiver_actions_t::default();
        let mut e = detail();
        let st = unsafe {
            ccsds_frame_receiver_step(
                &mut s,
                &input,
                core::ptr::null_mut(),
                0,
                &mut actions,
                &mut e,
            )
        };
        assert_ne!(st, 0);
    }

    #[expect(
        clippy::large_stack_arrays,
        reason = "the storage a C caller declares (RS-018)"
    )]
    fn mux(protocol: u32) {
        use mux::*;
        let mut s = ccsds_channel_mux_t {
            words: [SENTINEL; CCSDS_CHANNEL_MUX_WORDS],
        };
        let cfg = ccsds_channel_mux_config_t {
            protocol,
            ..ccsds_channel_mux_config_t::default()
        };
        let mut d = detail();
        let st = unsafe { ccsds_channel_mux_init(&mut s, &cfg, &mut d) };
        assert_unsupported(st, &d);
        assert!(s.words.iter().all(|w| *w == SENTINEL));
    }

    fn access(protocol: u32) {
        use access::*;
        let mut s = ccsds_access_generator_t {
            words: [SENTINEL; CCSDS_ACCESS_GENERATOR_WORDS],
        };
        let mut cfg = ccsds_access_generator_config_t::default();
        cfg.channel.protocol = protocol;
        let mut d = detail();
        let st = unsafe { ccsds_access_generator_init(&mut s, &cfg, &mut d) };
        assert_unsupported(st, &d);
        assert!(s.words.iter().all(|w| *w == SENTINEL));
    }

    #[cfg(not(feature = "aos"))]
    #[test]
    fn aos_engines_are_unsupported_without_aos() {
        // req: GEN-009, LNK-001, CABI-031
        let p = CCSDS_LINK_PROTOCOL_AOS;
        receiver(p);
        mux(p);
        access(p);
    }

    #[cfg(not(feature = "uslp"))]
    #[test]
    fn uslp_engines_are_unsupported_without_uslp() {
        // req: GEN-009, LNK-001, CABI-031
        let p = CCSDS_LINK_PROTOCOL_USLP;
        receiver(p);
        mux(p);
        access(p);
    }

    #[cfg(not(feature = "tm"))]
    #[test]
    fn tm_engines_are_unsupported_without_tm() {
        // req: GEN-009, LNK-001, CABI-031
        let p = CCSDS_LINK_PROTOCOL_TM;
        receiver(p);
        mux(p);
        access(p);
    }

    #[cfg(not(feature = "tc"))]
    #[test]
    fn tc_receiver_is_unsupported_without_tc() {
        // req: GEN-009, LNK-001, CABI-031
        receiver(CCSDS_LINK_PROTOCOL_TC);
    }
}

#[cfg(all(feature = "spp", not(feature = "spp-time")))]
mod spp {
    use ccsds_ffi::error::CCSDS_ERR_INVALID_CONFIG;
    use ccsds_ffi::field::CCSDS_FIELD_TIME_CODE;
    use ccsds_ffi::spp::*;
    use ccsds_ffi::{CCSDS_MODE_STRICT, ccsds_error_detail_t};

    #[test]
    fn the_time_layout_is_invalid_config_without_spp_time() {
        // req: GEN-009, SPP-008
        let layout = ccsds_spp_secondary_layout_t {
            kind: CCSDS_SPP_SECONDARY_TIME,
            ..ccsds_spp_secondary_layout_t::default()
        };
        let bytes = [0_u8; 16];
        let mut out = ccsds_spp_split_t::default();
        let mut d = ccsds_error_detail_t {
            kind: 999,
            ..ccsds_error_detail_t::default()
        };
        let st = unsafe {
            ccsds_spp_split(
                bytes.as_ptr(),
                bytes.len(),
                CCSDS_MODE_STRICT,
                &layout,
                &mut out,
                &mut d,
            )
        };
        assert_eq!(st, CCSDS_ERR_INVALID_CONFIG);
        assert_eq!(d.kind, CCSDS_ERR_INVALID_CONFIG);
        assert_eq!(d.field, CCSDS_FIELD_TIME_CODE);
    }
}
