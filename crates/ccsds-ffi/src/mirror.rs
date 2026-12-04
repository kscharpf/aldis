//! Mirror enumerations: the one place where an enumeration value from C becomes a Rust value
//! (OI-57 convention 2; CABI-010, CABI-022).
//!
//! A value the caller passes in is a plain `uint8_t` or `uint32_t`; a C `enum` never reaches
//! Rust, because an out-of-range discriminant would be undefined behaviour. For each
//! enumeration this crate declares a fieldless `#[repr(u8)]` or `#[repr(u32)]` *mirror enum*
//! whose variants are named for the `CCSDS_*` constants they define, and lists them in
//! [`mirror!`]. cbindgen emits the variants as enumerators of an `enum` that no field of the
//! header uses, so a field stays a fixed-width integer; the enumerators are the constants of
//! the header. [`parse`] is the single parser: it finds the variant whose value equals the
//! argument, and fails with `InvalidField` when there is none (CABI-022). The caller then
//! converts the mirror enum to the core type with an exhaustive `match`, which the compiler
//! checks, so that a new variant of either enum cannot be forgotten. The same `match` in the
//! other direction gives the value of a field the library writes.

use metal_ccsds::core::Result;

use crate::abi::invalid_argument;

/// A mirror enum: a fieldless enum whose discriminants are the values the C side passes
/// (declared by [`mirror!`]).
pub(crate) trait Mirror: Copy + 'static {
    /// The integer type of the C field, `u8` or `u32`: the `repr` of the enum.
    type Repr: Copy + PartialEq;
    /// Every variant, in declaration order.
    const ALL: &'static [Self];
    /// The discriminant: the value of the `CCSDS_*` constant.
    fn code(self) -> Self::Repr;
}

/// The variant of `E` with the discriminant `value`; `InvalidField` naming no field when there
/// is none (CABI-022). The argument stays an integer until here (RS-020).
pub(crate) fn parse<E: Mirror>(value: E::Repr) -> Result<E> {
    E::ALL
        .iter()
        .copied()
        .find(|variant| variant.code() == value)
        .ok_or_else(invalid_argument)
}

/// Declares what a mirror enum needs, after the enum itself (cbindgen reads the enum, not the
/// macro): its [`Mirror`] implementation, and the Rust constant `CCSDS_*: repr` of each variant,
/// named as the variant with the visibility `$vis` of the enum. The `match` that names every variant makes the compiler reject a
/// variant missing from the list, and the unreachable-pattern lint one listed twice.
macro_rules! mirror {
    ($vis:vis $ty:ident: $repr:ident { $($name:ident),+ $(,)? }) => {
        $(
            #[doc = concat!("The value of [`", stringify!($ty), "::", stringify!($name), "`].")]
            $vis const $name: $repr = $ty::$name as $repr;
        )+

        impl $crate::mirror::Mirror for $ty {
            type Repr = $repr;
            const ALL: &'static [Self] = &[$($ty::$name),+];

            #[expect(
                clippy::as_conversions,
                reason = "the discriminant of a fieldless enum with a fixed `repr`"
            )]
            fn code(self) -> $repr {
                self as $repr
            }
        }

        const _: fn($ty) = |value| match value {
            $($ty::$name => ()),+
        };
    };
}

pub(crate) use mirror;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    /// Two values, `repr(u8)`.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[expect(non_camel_case_types, reason = "the variants are the C constants")]
    enum Pair {
        TEST_ONE = 3,
        TEST_TWO = 9,
    }
    mirror!(Pair: u8 { TEST_ONE, TEST_TWO });

    // req: CABI-010, CABI-022
    #[test]
    fn parse_finds_exactly_the_declared_values() {
        assert_eq!(TEST_ONE, 3);
        assert_eq!(TEST_TWO, 9);
        assert_eq!(parse::<Pair>(3), Ok(Pair::TEST_ONE));
        assert_eq!(parse::<Pair>(9), Ok(Pair::TEST_TWO));
        for value in 0..=u8::MAX {
            assert_eq!(
                parse::<Pair>(value).is_ok(),
                value == 3 || value == 9,
                "value {value}"
            );
        }
    }

    // req: CABI-022
    #[test]
    fn an_unknown_value_is_invalid_field() {
        use metal_ccsds::core::ErrorKind;
        assert_eq!(
            parse::<Pair>(4).unwrap_err().kind(),
            ErrorKind::InvalidField
        );
    }

    // req: CABI-010
    #[test]
    fn all_lists_the_variants_in_order() {
        assert_eq!(Pair::ALL, &[Pair::TEST_ONE, Pair::TEST_TWO]);
        assert_eq!(Pair::TEST_TWO.code(), 9);
    }
    /// Every mirror enum of the header is a mirror enum of the full build: the header is
    /// whole, and the full build is what it is generated from (GEN-009).
    #[cfg(feature = "full")]
    mod header {
        use super::*;
        use crate::abi::ccsds_mode;
        use crate::aos::{ccsds_aos_content, ccsds_aos_edition, ccsds_aos_pointer};
        use crate::error::ccsds_status;
        use crate::farm1::{ccsds_farm1_action, ccsds_farm1_fdu, ccsds_farm1_input};
        use crate::fop1::{
            ccsds_fop1_action, ccsds_fop1_alert, ccsds_fop1_directive, ccsds_fop1_frame,
            ccsds_fop1_input, ccsds_fop1_notice, ccsds_fop1_protocol, ccsds_fop1_timeout,
        };
        use crate::link::access::{ccsds_access_generator_action, ccsds_access_generator_input};
        use crate::link::bitstream::{
            ccsds_bitstream_generator_action, ccsds_bitstream_generator_input,
        };
        use crate::link::cltu::{ccsds_cltu_packer_action, ccsds_cltu_packer_input};
        use crate::link::common::{
            ccsds_link_content, ccsds_link_discard, ccsds_link_scope, ccsds_link_service,
            ccsds_map_framing, ccsds_map_service,
        };
        use crate::link::extractor::{
            ccsds_packet_extractor_action, ccsds_packet_extractor_error,
            ccsds_packet_extractor_input,
        };
        use crate::link::generator::{ccsds_packet_generator_action, ccsds_packet_generator_input};
        use crate::link::mux::{
            ccsds_channel_mux_action, ccsds_channel_mux_input, ccsds_link_frame_class,
            ccsds_link_mux_policy,
        };
        use crate::link::reassembler::{
            ccsds_map_reassembler_action, ccsds_map_reassembler_input, ccsds_map_reassembly_event,
        };
        use crate::link::receiver::{ccsds_frame_receiver_action, ccsds_frame_receiver_input};
        use crate::link::segmenter::{ccsds_map_segmenter_action, ccsds_map_segmenter_input};
        use crate::link::{
            ccsds_link_idle_packet, ccsds_link_idle_policy, ccsds_link_protocol, ccsds_link_qos,
        };
        use crate::ocf::ccsds_ocf_report;
        use crate::oid::ccsds_oid_form;
        use crate::spp::{ccsds_spp_packet_type, ccsds_spp_secondary, ccsds_spp_sequence_flags};
        use crate::spp_state::{ccsds_spp_discard, ccsds_spp_reassembly, ccsds_spp_track};
        use crate::sync::{
            ccsds_sync_search_action, ccsds_sync_search_input, ccsds_sync_search_state,
        };
        use crate::tc::{
            ccsds_tc_control, ccsds_tc_discard, ccsds_tc_frame, ccsds_tc_sequence_flags,
            ccsds_tc_stream,
        };
        use crate::time::{
            ccsds_time_ccs_variation, ccsds_time_cds_day, ccsds_time_cds_submillis, ccsds_time_code,
        };
        use crate::tm::{ccsds_tm_content, ccsds_tm_pointer};
        use crate::uslp::{
            ccsds_uslp_direction, ccsds_uslp_discard, ccsds_uslp_frame, ccsds_uslp_kind,
            ccsds_uslp_ocf, ccsds_uslp_rule, ccsds_uslp_security, ccsds_uslp_stream,
        };

        /// Each variant of a mirror enum, by `Debug` name and value, is an enumerator of the
        /// `enum` of the same name in the generated header, and the header has no other enumerator.
        fn check_enum<E: Mirror + core::fmt::Debug>(
            name: &str,
            header: &str,
            seen: &mut Vec<String>,
        ) where
            E::Repr: Into<u64>,
        {
            seen.push(name.to_owned());
            let (_, after) = header
                .split_once(&format!("\nenum {name}\n"))
                .unwrap_or_else(|| panic!("`enum {name}` is not in the header"));
            let mut listed = Vec::new();
            // The enumerators are the lines that start with `CCSDS_` up to the closing brace; the
            // brace style and the preprocessor lines of the fixed underlying type do not matter.
            for line in after.lines().skip_while(|l| !l.contains('{')) {
                let line = line.trim();
                if line.starts_with('}') {
                    break;
                }
                if line.starts_with("CCSDS_") {
                    let (id, value) = line.trim_end_matches(',').split_once(" = ").unwrap();
                    listed.push((id.to_owned(), value.parse::<u64>().unwrap()));
                }
            }
            let declared: Vec<(String, u64)> = E::ALL
                .iter()
                .map(|v| (format!("{v:?}"), v.code().into()))
                .collect();
            assert_eq!(declared, listed, "enum {name}");
        }

        macro_rules! check_enums {
            ($header:expr, $seen:expr; $($ty:ident),+ $(,)?) => {
                $(check_enum::<$ty>(stringify!($ty), $header, $seen);)+
            };
        }

        // req: CABI-010, CABI-002
        #[test]
        fn every_mirror_enum_is_in_the_header_with_the_same_values() {
            let header = include_str!("../../../include/ccsds/ccsds.h");
            let mut seen = Vec::new();
            check_enums!(header, &mut seen;
                ccsds_aos_content,
                ccsds_aos_edition,
                ccsds_aos_pointer,
                ccsds_farm1_action,
                ccsds_farm1_fdu,
                ccsds_farm1_input,
                ccsds_fop1_action,
                ccsds_fop1_alert,
                ccsds_fop1_directive,
                ccsds_fop1_frame,
                ccsds_fop1_input,
                ccsds_fop1_notice,
                ccsds_fop1_protocol,
                ccsds_fop1_timeout,
                ccsds_access_generator_action,
                ccsds_access_generator_input,
                ccsds_bitstream_generator_action,
                ccsds_bitstream_generator_input,
                ccsds_cltu_packer_action,
                ccsds_cltu_packer_input,
                ccsds_map_framing,
                ccsds_map_reassembler_action,
                ccsds_map_reassembler_input,
                ccsds_map_reassembly_event,
                ccsds_map_segmenter_action,
                ccsds_map_segmenter_input,
                ccsds_map_service,
                ccsds_channel_mux_action,
                ccsds_channel_mux_input,
                ccsds_link_frame_class,
                ccsds_link_mux_policy,
                ccsds_frame_receiver_action,
                ccsds_frame_receiver_input,
                ccsds_link_content,
                ccsds_link_discard,
                ccsds_link_scope,
                ccsds_link_service,
                ccsds_packet_extractor_action,
                ccsds_packet_extractor_error,
                ccsds_packet_extractor_input,
                ccsds_link_idle_packet,
                ccsds_link_idle_policy,
                ccsds_link_protocol,
                ccsds_link_qos,
                ccsds_packet_generator_action,
                ccsds_packet_generator_input,
                ccsds_mode,
                ccsds_ocf_report,
                ccsds_oid_form,
                ccsds_spp_discard,
                ccsds_spp_packet_type,
                ccsds_spp_reassembly,
                ccsds_spp_secondary,
                ccsds_spp_sequence_flags,
                ccsds_spp_track,
                ccsds_status,
                ccsds_sync_search_action,
                ccsds_sync_search_input,
                ccsds_sync_search_state,
                ccsds_tc_control,
                ccsds_tc_discard,
                ccsds_tc_frame,
                ccsds_tc_sequence_flags,
                ccsds_tc_stream,
                ccsds_time_ccs_variation,
                ccsds_time_cds_day,
                ccsds_time_cds_submillis,
                ccsds_time_code,
                ccsds_tm_content,
                ccsds_tm_pointer,
                ccsds_uslp_direction,
                ccsds_uslp_discard,
                ccsds_uslp_frame,
                ccsds_uslp_kind,
                ccsds_uslp_ocf,
                ccsds_uslp_rule,
                ccsds_uslp_security,
                ccsds_uslp_stream,
            );

            // Completeness: the checks above, the `enum`s of the header, and the `include` list of
            // `cbindgen.toml` name the same set, so a new mirror enum left out of any of them fails here.
            seen.sort();
            let mut in_header: Vec<String> = header
                .lines()
                .filter_map(|l| l.strip_prefix("enum ccsds_"))
                .map(|n| format!("ccsds_{}", n.trim()))
                .collect();
            in_header.sort();
            assert_eq!(seen, in_header, "enums of the header");
            let config = include_str!("../cbindgen.toml");
            let mut included: Vec<String> = config
                .lines()
                .filter_map(|l| l.trim().strip_prefix("\"ccsds_"))
                .filter_map(|n| n.strip_suffix("\","))
                .map(|n| format!("ccsds_{n}"))
                .collect();
            included.sort();
            assert_eq!(seen, included, "`include` of cbindgen.toml");
        }
    }
}
