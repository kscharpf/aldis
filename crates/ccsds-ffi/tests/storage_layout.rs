//! The storage structs have the size and alignment of the full build in every library that
//! has them, so that a caller's `ccsds_x_t` is one size for any library it links (CABI-031,
//! GEN-009; c-abi.md, after CABI-060).
//!
//! The header is whole and is generated from the full build. A subset library (`--no-default-features
//! --features …`) has the structs of the features it has: each one is `CCSDS_X_WORDS` 64-bit
//! words of that header, 8-aligned, whatever the engines of the subset need. This test has no
//! `required-features`, so every subset of the matrix of `cargo xtask features` runs it with the
//! structs it has.
#![expect(clippy::unwrap_used, reason = "test-only harness (RS-018)")]

/// The header of the full build, whose literals every subset library must keep.
const HEADER: &str = include_str!("../../../include/ccsds/ccsds.h");

/// The value of `#define <name> <n>` in the header.
fn header_words(name: &str) -> usize {
    let prefix = format!("#define {name} ");
    let value = HEADER.lines().find_map(|l| l.strip_prefix(&prefix));
    assert!(value.is_some(), "{name} is not in the header");
    value.unwrap().trim().parse().unwrap()
}

/// Checks one storage struct: its literal is the header's, its size is that many words, and it is
/// 8-aligned.
macro_rules! storage {
    ($name:ident, $words:path, $ty:path) => {
        #[test]
        fn $name() {
            // req: CABI-031, GEN-009
            let words = header_words(stringify!($words).rsplit("::").next().unwrap());
            assert_eq!($words, words, "the literal is the header's");
            assert_eq!(size_of::<$ty>(), words * 8);
            assert_eq!(align_of::<$ty>(), 8);
        }
    };
}

#[cfg(feature = "core")]
storage!(
    oid_generator,
    ccsds_ffi::oid::CCSDS_OID_GENERATOR_WORDS,
    ccsds_ffi::oid::ccsds_oid_generator_t
);
#[cfg(feature = "spp")]
storage!(
    spp_tracker,
    ccsds_ffi::spp_state::CCSDS_SPP_TRACKER_WORDS,
    ccsds_ffi::spp_state::ccsds_spp_tracker_t
);
#[cfg(feature = "spp")]
storage!(
    spp_segmenter,
    ccsds_ffi::spp_state::CCSDS_SPP_SEGMENTER_WORDS,
    ccsds_ffi::spp_state::ccsds_spp_segmenter_t
);
#[cfg(feature = "spp")]
storage!(
    spp_reassembler,
    ccsds_ffi::spp_state::CCSDS_SPP_REASSEMBLER_WORDS,
    ccsds_ffi::spp_state::ccsds_spp_reassembler_t
);
#[cfg(feature = "sync")]
storage!(
    sync_search,
    ccsds_ffi::sync::CCSDS_SYNC_SEARCH_WORDS,
    ccsds_ffi::sync::ccsds_sync_search_t
);
#[cfg(all(feature = "cop1", feature = "tc"))]
storage!(
    farm1,
    ccsds_ffi::farm1::CCSDS_FARM1_WORDS,
    ccsds_ffi::farm1::ccsds_farm1_t
);
#[cfg(all(feature = "cop1", feature = "tc"))]
storage!(
    fop1,
    ccsds_ffi::fop1::CCSDS_FOP1_WORDS,
    ccsds_ffi::fop1::ccsds_fop1_t
);
#[cfg(all(
    feature = "link",
    any(feature = "tm", feature = "aos", feature = "uslp")
))]
storage!(
    access_generator,
    ccsds_ffi::link::access::CCSDS_ACCESS_GENERATOR_WORDS,
    ccsds_ffi::link::access::ccsds_access_generator_t
);
#[cfg(all(feature = "link", feature = "aos"))]
storage!(
    bitstream_generator,
    ccsds_ffi::link::bitstream::CCSDS_BITSTREAM_GENERATOR_WORDS,
    ccsds_ffi::link::bitstream::ccsds_bitstream_generator_t
);
#[cfg(all(feature = "link", any(feature = "tc", feature = "uslp")))]
storage!(
    cltu_packer,
    ccsds_ffi::link::cltu::CCSDS_CLTU_PACKER_WORDS,
    ccsds_ffi::link::cltu::ccsds_cltu_packer_t
);
#[cfg(all(
    feature = "link",
    any(feature = "spp", feature = "epp"),
    any(
        feature = "tm",
        feature = "aos",
        all(feature = "uslp", feature = "epp")
    )
))]
storage!(
    packet_extractor,
    ccsds_ffi::link::extractor::CCSDS_PACKET_EXTRACTOR_WORDS,
    ccsds_ffi::link::extractor::ccsds_packet_extractor_t
);
#[cfg(all(
    feature = "link",
    any(feature = "spp", feature = "epp"),
    any(
        feature = "tm",
        feature = "aos",
        all(feature = "uslp", feature = "epp")
    )
))]
storage!(
    packet_generator,
    ccsds_ffi::link::generator::CCSDS_PACKET_GENERATOR_WORDS,
    ccsds_ffi::link::generator::ccsds_packet_generator_t
);
#[cfg(all(
    feature = "link",
    any(feature = "tm", feature = "aos", feature = "uslp")
))]
storage!(
    channel_mux,
    ccsds_ffi::link::mux::CCSDS_CHANNEL_MUX_WORDS,
    ccsds_ffi::link::mux::ccsds_channel_mux_t
);
#[cfg(all(
    feature = "link",
    any(feature = "spp", feature = "epp"),
    any(feature = "tc", feature = "uslp")
))]
storage!(
    map_reassembler,
    ccsds_ffi::link::reassembler::CCSDS_MAP_REASSEMBLER_WORDS,
    ccsds_ffi::link::reassembler::ccsds_map_reassembler_t
);
#[cfg(all(
    feature = "link",
    any(feature = "spp", feature = "epp"),
    any(feature = "tc", feature = "uslp")
))]
storage!(
    map_segmenter,
    ccsds_ffi::link::segmenter::CCSDS_MAP_SEGMENTER_WORDS,
    ccsds_ffi::link::segmenter::ccsds_map_segmenter_t
);
#[cfg(all(
    feature = "link",
    any(feature = "tm", feature = "tc", feature = "aos", feature = "uslp")
))]
storage!(
    frame_receiver,
    ccsds_ffi::link::receiver::CCSDS_FRAME_RECEIVER_WORDS,
    ccsds_ffi::link::receiver::ccsds_frame_receiver_t
);
#[cfg(feature = "tm")]
storage!(
    tm_table,
    ccsds_ffi::tm::CCSDS_TM_TABLE_WORDS,
    ccsds_ffi::tm::ccsds_tm_table_t
);
#[cfg(feature = "tc")]
storage!(
    tc_table,
    ccsds_ffi::tc::CCSDS_TC_TABLE_WORDS,
    ccsds_ffi::tc::ccsds_tc_table_t
);
#[cfg(feature = "aos")]
storage!(
    aos_table,
    ccsds_ffi::aos::CCSDS_AOS_TABLE_WORDS,
    ccsds_ffi::aos::ccsds_aos_table_t
);
#[cfg(feature = "uslp")]
storage!(
    uslp_table,
    ccsds_ffi::uslp::CCSDS_USLP_TABLE_WORDS,
    ccsds_ffi::uslp::ccsds_uslp_table_t
);
